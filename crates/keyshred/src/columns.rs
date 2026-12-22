// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Reading Arrow columns as bytes and building encrypted and decrypted columns.

use crate::Error;
use arrow_array::cast::AsArray;
use arrow_array::types::{
    Int16Type, Int32Type, Int64Type, Int8Type, UInt16Type, UInt32Type, UInt64Type, UInt8Type,
};
use arrow_array::{
    Array, ArrayRef, BinaryArray, BinaryViewArray, LargeBinaryArray, LargeStringArray, StringArray,
    StringViewArray,
};
use arrow_schema::{DataType, Metadata};
use std::sync::Arc;

/// Field metadata key marking a KeyShred-encrypted column, with the value
/// format version.
pub const META_ENCRYPTION: &str = "keyshred.encryption";
/// Field metadata key recording the column's type before encryption.
pub const META_ORIGINAL_TYPE: &str = "keyshred.original_type";
/// Value of [`META_ENCRYPTION`] for format version 1.
pub const ENCRYPTION_V1: &str = "v1";
/// Schema metadata key recording the table name the values are bound to.
pub const META_TABLE: &str = "keyshred.table";
/// Schema metadata key recording the subject column.
pub const META_SUBJECT: &str = "keyshred.subject";

/// Column types that can be encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plain {
    Utf8,
    LargeUtf8,
    Utf8View,
    Binary,
    LargeBinary,
    BinaryView,
}

impl Plain {
    pub(crate) fn of(dt: &DataType) -> Option<Self> {
        Some(match dt {
            DataType::Utf8 => Plain::Utf8,
            DataType::LargeUtf8 => Plain::LargeUtf8,
            DataType::Utf8View => Plain::Utf8View,
            DataType::Binary => Plain::Binary,
            DataType::LargeBinary => Plain::LargeBinary,
            DataType::BinaryView => Plain::BinaryView,
            _ => return None,
        })
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Plain::Utf8 => "Utf8",
            Plain::LargeUtf8 => "LargeUtf8",
            Plain::Utf8View => "Utf8View",
            Plain::Binary => "Binary",
            Plain::LargeBinary => "LargeBinary",
            Plain::BinaryView => "BinaryView",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        [
            Plain::Utf8,
            Plain::LargeUtf8,
            Plain::Utf8View,
            Plain::Binary,
            Plain::LargeBinary,
            Plain::BinaryView,
        ]
        .into_iter()
        .find(|p| p.name() == name)
    }

    pub(crate) fn data_type(self) -> DataType {
        match self {
            Plain::Utf8 => DataType::Utf8,
            Plain::LargeUtf8 => DataType::LargeUtf8,
            Plain::Utf8View => DataType::Utf8View,
            Plain::Binary => DataType::Binary,
            Plain::LargeBinary => DataType::LargeBinary,
            Plain::BinaryView => DataType::BinaryView,
        }
    }

    fn is_text(self) -> bool {
        matches!(self, Plain::Utf8 | Plain::LargeUtf8 | Plain::Utf8View)
    }
}

/// The values of a string or binary column as bytes (`None` for nulls).
pub(crate) fn bytes_of(array: &dyn Array) -> Option<Vec<Option<&[u8]>>> {
    fn collect<'a, I: Iterator<Item = Option<&'a [u8]>>>(it: I) -> Vec<Option<&'a [u8]>> {
        it.collect()
    }
    Some(match array.data_type() {
        DataType::Utf8 => collect(
            array
                .as_string::<i32>()
                .iter()
                .map(|v| v.map(str::as_bytes)),
        ),
        DataType::LargeUtf8 => collect(
            array
                .as_string::<i64>()
                .iter()
                .map(|v| v.map(str::as_bytes)),
        ),
        DataType::Utf8View => collect(array.as_string_view().iter().map(|v| v.map(str::as_bytes))),
        DataType::Binary => collect(array.as_binary::<i32>().iter()),
        DataType::LargeBinary => collect(array.as_binary::<i64>().iter()),
        DataType::BinaryView => collect(array.as_binary_view().iter()),
        _ => return None,
    })
}

/// Canonical subject ids for every row: UTF-8 bytes for text, raw bytes for
/// binary, decimal ASCII for integers. Nulls are an error.
pub(crate) fn subject_ids(array: &dyn Array, column: &str) -> Result<Vec<Vec<u8>>, Error> {
    if let Some(i) = (0..array.len()).find(|&i| array.is_null(i)) {
        return Err(Error::NullSubject {
            column: column.into(),
            row: i,
        });
    }
    macro_rules! ints {
        ($t:ty) => {
            array
                .as_primitive::<$t>()
                .values()
                .iter()
                .map(|v| v.to_string().into_bytes())
                .collect()
        };
    }
    Ok(match array.data_type() {
        DataType::Int8 => ints!(Int8Type),
        DataType::Int16 => ints!(Int16Type),
        DataType::Int32 => ints!(Int32Type),
        DataType::Int64 => ints!(Int64Type),
        DataType::UInt8 => ints!(UInt8Type),
        DataType::UInt16 => ints!(UInt16Type),
        DataType::UInt32 => ints!(UInt32Type),
        DataType::UInt64 => ints!(UInt64Type),
        _ => bytes_of(array)
            .ok_or_else(|| {
                Error::Schema(format!(
                    "subject column '{column}' has type {}; use a string, binary or integer column",
                    array.data_type()
                ))
            })?
            .into_iter()
            .map(|v| v.unwrap_or_default().to_vec())
            .collect(),
    })
}

/// Field metadata for an encrypted column.
pub(crate) fn encrypted_metadata(existing: &Metadata, original: Plain) -> Metadata {
    existing
        .clone()
        .with(META_ENCRYPTION, ENCRYPTION_V1)
        .with(META_ORIGINAL_TYPE, original.name())
}

/// Build a column of the original type from decrypted values.
pub(crate) fn build_plain(
    kind: Plain,
    values: Vec<Option<Vec<u8>>>,
    column: &str,
) -> Result<ArrayRef, Error> {
    if kind.is_text() {
        let texts: Vec<Option<String>> = values
            .into_iter()
            .enumerate()
            .map(|(row, v)| {
                v.map(|b| {
                    String::from_utf8(b).map_err(|_| Error::Integrity {
                        column: column.into(),
                        row,
                    })
                })
                .transpose()
            })
            .collect::<Result<_, _>>()?;
        let it = texts.iter().map(|v| v.as_deref());
        return Ok(match kind {
            Plain::Utf8 => Arc::new(StringArray::from_iter(it)),
            Plain::LargeUtf8 => Arc::new(LargeStringArray::from_iter(it)),
            _ => Arc::new(StringViewArray::from_iter(it)),
        });
    }
    let it = values.iter().map(|v| v.as_deref());
    Ok(match kind {
        Plain::Binary => Arc::new(BinaryArray::from_iter(it)),
        Plain::LargeBinary => Arc::new(LargeBinaryArray::from_iter(it)),
        _ => Arc::new(BinaryViewArray::from_iter(it)),
    })
}
