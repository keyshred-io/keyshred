// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Development KMS: a master key in a local file. Never use it for real data.

use crate::{Kms, KmsError};
use async_trait::async_trait;
use keyshred_core::secret::{open, seal, SealError, SecretKey, SECRET_KEY_LEN};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

/// First bytes of a key wrapped by [`DevKms`].
const BLOB_MAGIC: &[u8; 4] = b"KSDK";
/// Version byte of the wrapped-key format.
const BLOB_VERSION: u8 = 0x01;
/// AAD label in front of the caller's context.
const AAD_LABEL: &[u8] = b"keyshred/dev-kms/v1";
const FILE_FORMAT: &str = "keyshred-dev-kms";
const WARNING: &str =
    "KeyShred DEVELOPMENT master key. Anyone with this file can decrypt. Never use it for real data.";

#[derive(Serialize, Deserialize)]
struct KeyFile {
    warning: String,
    format: String,
    version: u32,
    key: String,
}

/// A development KMS whose master key is stored unencrypted in a local file.
///
/// Prints a warning to standard error when created or opened. It exists for
/// laptops, tests and the quickstart; production deployments use a real KMS.
pub struct DevKms {
    master: SecretKey,
}

fn warn() {
    eprintln!("WARNING: KeyShred is using the DEVELOPMENT KMS. Never use it to protect real data.");
}

impl DevKms {
    /// Open the master key file at `path`, creating it with a new random key
    /// if it does not exist. On Unix the file is created with mode 0600.
    pub fn open_or_create(path: &Path) -> Result<Self, KmsError> {
        match Self::open(path) {
            Ok(kms) => Ok(kms),
            Err(KmsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                match Self::create(path) {
                    Err(KmsError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        Self::open(path) // another process created it first
                    }
                    other => other,
                }
            }
            Err(e) => Err(e),
        }
    }

    fn create(path: &Path) -> Result<Self, KmsError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let master = SecretKey::generate().map_err(|_| KmsError::Rng)?;
        let file = KeyFile {
            warning: WARNING.into(),
            format: FILE_FORMAT.into(),
            version: 1,
            key: hex::encode(master.as_bytes()),
        };
        let json = Zeroizing::new(
            serde_json::to_vec_pretty(&file).map_err(|e| KmsError::Config(e.to_string()))?,
        );
        let mut key_hex = file.key;
        zeroize::Zeroize::zeroize(&mut key_hex);

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options.open(path)?;
        f.write_all(&json)?;
        f.sync_all()?;
        warn();
        Ok(DevKms { master })
    }

    /// Open an existing master key file. Fails with a not-found I/O error if
    /// it does not exist (it is never created here).
    pub fn open(path: &Path) -> Result<Self, KmsError> {
        let bytes = Zeroizing::new(std::fs::read(path)?);
        let mut file: KeyFile = serde_json::from_slice(&bytes)
            .map_err(|_| KmsError::Config("dev KMS key file is not valid".into()))?;
        let decoded = hex::decode(&file.key);
        zeroize::Zeroize::zeroize(&mut file.key);
        if file.format != FILE_FORMAT || file.version != 1 {
            return Err(KmsError::Config(
                "dev KMS key file has an unsupported format".into(),
            ));
        }
        let key = Zeroizing::new(
            decoded.map_err(|_| KmsError::Config("dev KMS key file is not valid".into()))?,
        );
        let key: [u8; SECRET_KEY_LEN] = key
            .as_slice()
            .try_into()
            .map_err(|_| KmsError::Config("dev KMS key has the wrong length".into()))?;
        warn();
        Ok(DevKms {
            master: SecretKey::from_bytes(key),
        })
    }

    /// A development KMS with a random in-memory master key, lost when
    /// dropped. For tests.
    pub fn ephemeral() -> Result<Self, KmsError> {
        Ok(DevKms {
            master: SecretKey::generate().map_err(|_| KmsError::Rng)?,
        })
    }
}

fn aad(context: &[u8]) -> Vec<u8> {
    [AAD_LABEL, context].concat()
}

#[async_trait]
impl Kms for DevKms {
    fn key_ref(&self) -> &str {
        "dev"
    }

    async fn wrap(&self, key: &SecretKey, context: &[u8]) -> Result<Vec<u8>, KmsError> {
        let sealed = seal(&self.master, &aad(context), key.as_bytes()).map_err(|e| match e {
            SealError::Rng => KmsError::Rng,
            SealError::AuthenticationFailed => KmsError::AuthenticationFailed,
        })?;
        let mut out = Vec::with_capacity(5 + sealed.len());
        out.extend_from_slice(BLOB_MAGIC);
        out.push(BLOB_VERSION);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> Result<SecretKey, KmsError> {
        let sealed = wrapped
            .strip_prefix(BLOB_MAGIC.as_slice())
            .and_then(|rest| rest.strip_prefix(&[BLOB_VERSION]))
            .ok_or(KmsError::AuthenticationFailed)?;
        let plain = open(&self.master, &aad(context), sealed)
            .map_err(|_| KmsError::AuthenticationFailed)?;
        let bytes: [u8; SECRET_KEY_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| KmsError::AuthenticationFailed)?;
        Ok(SecretKey::from_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wrap_unwrap_and_context_binding() {
        let kms = DevKms::ephemeral().unwrap();
        let key = SecretKey::generate().unwrap();
        let wrapped = kms.wrap(&key, b"shard 1").await.unwrap();
        assert_eq!(wrapped.len(), 5 + 12 + 32 + 16);
        let back = kms.unwrap(&wrapped, b"shard 1").await.unwrap();
        assert_eq!(back.as_bytes(), key.as_bytes());
        assert!(matches!(
            kms.unwrap(&wrapped, b"shard 2").await,
            Err(KmsError::AuthenticationFailed)
        ));
        let other = DevKms::ephemeral().unwrap();
        assert!(matches!(
            other.unwrap(&wrapped, b"shard 1").await,
            Err(KmsError::AuthenticationFailed)
        ));
    }

    #[tokio::test]
    async fn key_file_persists_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev-master.key");
        let key = SecretKey::generate().unwrap();
        let wrapped = DevKms::open_or_create(&path)
            .unwrap()
            .wrap(&key, b"ctx")
            .await
            .unwrap();
        let reopened = DevKms::open_or_create(&path).unwrap();
        assert_eq!(
            reopened.unwrap(&wrapped, b"ctx").await.unwrap().as_bytes(),
            key.as_bytes()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
