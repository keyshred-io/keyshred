// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! The KeyShred layout of a Parquet file, read from its `ARROW:schema`
//! key-value entry: for readers that do not decode that entry themselves,
//! such as DuckDB. The entry comes from the file, so it is untrusted input.

use crate::columns::{
    Plain, ENCRYPTION_V1, META_ENCRYPTION, META_ORIGINAL_TYPE, META_SUBJECT, META_TABLE,
};
use crate::Error;
use arrow_schema::Schema;
use base64::Engine;

/// An encrypted column and its type before encryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedColumn {
    /// The column name.
    pub name: String,
    /// `keyshred.original_type` (`Utf8`, `Binary`, ...), or `None` if the
    /// metadata was lost: the values are then returned as binary.
    pub original_type: Option<String>,
}

/// Where the values of a file get their context, from its metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchemaLayout {
    /// `keyshred.table`, the table name bound into every value.
    pub table: Option<String>,
    /// `keyshred.subject`, the subject column.
    pub subject: Option<String>,
    /// The columns marked `keyshred.encryption`, in schema order.
    pub columns: Vec<EncryptedColumn>,
}

impl SchemaLayout {
    /// The layout recorded in an Arrow schema. Fails on an unsupported
    /// encryption version or an unknown original type.
    pub fn from_schema(schema: &Schema) -> Result<Self, Error> {
        let mut columns = Vec::new();
        for field in schema.fields() {
            match field.metadata().get(META_ENCRYPTION) {
                None => continue,
                Some(v) if v == ENCRYPTION_V1 => {}
                Some(v) => {
                    return Err(Error::Schema(format!(
                        "column '{}' uses unsupported encryption '{v}'",
                        field.name()
                    )))
                }
            }
            let original_type = field.metadata().get(META_ORIGINAL_TYPE).cloned();
            if let Some(t) = &original_type {
                if Plain::from_name(t).is_none() {
                    return Err(Error::Schema(format!(
                        "column '{}' has an unknown original type",
                        field.name()
                    )));
                }
            }
            columns.push(EncryptedColumn {
                name: field.name().clone(),
                original_type,
            });
        }
        Ok(Self {
            table: schema.metadata().get(META_TABLE).cloned(),
            subject: schema.metadata().get(META_SUBJECT).cloned(),
            columns,
        })
    }
}

/// The KeyShred layout recorded in a Parquet file's `ARROW:schema` entry
/// (base64 of an Arrow IPC schema message, as pyarrow and arrow-rs write it).
/// Uses no key. Input that is not such an entry is an [`Error::Schema`].
pub fn arrow_schema_layout(entry: &[u8]) -> Result<SchemaLayout, Error> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(entry.trim_ascii())
        .map_err(|_| Error::Schema("ARROW:schema is not valid base64".into()))?;
    let schema = arrow_ipc::convert::try_schema_from_ipc_buffer(&decoded)
        .map_err(|_| Error::Schema("ARROW:schema is not an Arrow IPC schema".into()))?;
    SchemaLayout::from_schema(&schema)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow_schema::{DataType, Field};
    use std::collections::HashMap;

    /// `schema` as a Parquet ARROW:schema entry: base64 of the continuation
    /// marker, the length and the IPC schema message.
    fn entry(schema: &Schema) -> Vec<u8> {
        let gen = arrow_ipc::writer::IpcDataGenerator::default();
        let mut tracker = arrow_ipc::writer::DictionaryTracker::new(true);
        let message = gen.schema_to_bytes_with_dictionary_tracker(
            schema,
            &mut tracker,
            &arrow_ipc::writer::IpcWriteOptions::default(),
        );
        let mut bytes = vec![0xff; 4];
        bytes.extend((message.ipc_message.len() as u32).to_le_bytes());
        bytes.extend(&message.ipc_message);
        base64::engine::general_purpose::STANDARD
            .encode(bytes)
            .into_bytes()
    }

    fn encrypted(name: &str, original: Option<&str>) -> Field {
        let mut meta = HashMap::from([(META_ENCRYPTION.to_string(), ENCRYPTION_V1.to_string())]);
        if let Some(t) = original {
            meta.insert(META_ORIGINAL_TYPE.to_string(), t.to_string());
        }
        Field::new(name, DataType::LargeBinary, true).with_metadata(meta)
    }

    fn customers() -> Schema {
        Schema::new(vec![
            Field::new("customer_id", DataType::Int64, false),
            encrypted("email", Some("Utf8")),
            encrypted("photo", None),
            Field::new("amount", DataType::Float64, true),
        ])
        .with_metadata(HashMap::from([
            (META_TABLE.to_string(), "customers".to_string()),
            (META_SUBJECT.to_string(), "customer_id".to_string()),
        ]))
    }

    #[test]
    fn reads_the_layout() {
        let layout = arrow_schema_layout(&entry(&customers())).unwrap();
        assert_eq!(layout.table.as_deref(), Some("customers"));
        assert_eq!(layout.subject.as_deref(), Some("customer_id"));
        assert_eq!(
            layout.columns,
            vec![
                EncryptedColumn {
                    name: "email".into(),
                    original_type: Some("Utf8".into())
                },
                EncryptedColumn {
                    name: "photo".into(),
                    original_type: None
                },
            ]
        );
    }

    #[test]
    fn plain_schema_has_no_columns() {
        let schema = Schema::new(vec![Field::new("a", DataType::Utf8, true)]);
        assert_eq!(
            arrow_schema_layout(&entry(&schema)).unwrap(),
            SchemaLayout::default()
        );
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [&b"not base64!"[..], b"AAAA", b""] {
            assert!(matches!(arrow_schema_layout(bad), Err(Error::Schema(_))));
        }
        let mut field = encrypted("email", Some("Utf8"));
        field.metadata_mut().insert(META_ENCRYPTION, "v9");
        let schema = Schema::new(vec![field]);
        assert!(arrow_schema_layout(&entry(&schema)).is_err());
        let schema = Schema::new(vec![encrypted("e", Some("Int64"))]);
        assert!(arrow_schema_layout(&entry(&schema)).is_err());
    }

    /// Corrupted entries (the file is untrusted) give an error or a layout,
    /// never a panic. The fuzz target `arrow_schema` goes further.
    #[test]
    fn corrupted_entries_never_panic() {
        let valid = base64::engine::general_purpose::STANDARD
            .decode(entry(&customers()))
            .unwrap();
        // xorshift: deterministic, no extra dependency.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let mut bytes = valid.clone();
            for _ in 0..1 + next() % 8 {
                let i = (next() % bytes.len() as u64) as usize;
                match next() % 3 {
                    0 => bytes[i] = next() as u8,
                    1 => bytes[i] ^= 1 << (next() % 8),
                    _ => bytes.truncate(i.max(1)),
                }
            }
            let text = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let _ = arrow_schema_layout(text.as_bytes());
        }
    }
}
