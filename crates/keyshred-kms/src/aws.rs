// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! AWS KMS provider (feature `aws`).

use crate::{Kms, KmsError};
use async_trait::async_trait;
use aws_sdk_kms::error::SdkError;
use aws_sdk_kms::operation::decrypt::DecryptError;
use aws_sdk_kms::primitives::Blob;
use keyshred_core::secret::{SecretKey, SECRET_KEY_LEN};
use zeroize::Zeroize;

/// Encryption-context key under which KeyShred passes its context (hex).
const CONTEXT_KEY: &str = "keyshred-context";

/// Wraps shard keys with a symmetric AWS KMS key (`Encrypt` / `Decrypt`).
///
/// The KeyShred context is passed as KMS encryption context
/// `{"keyshred-context": "<hex>"}`, so a wrapped key only unwraps for the same
/// shard of the same store. Encryption context is logged in CloudTrail; it
/// holds store and shard ids, never personal data.
///
/// Credentials, region and endpoint come from the standard AWS configuration
/// (environment, profile, instance role; `AWS_ENDPOINT_URL_KMS` for an
/// emulator). Note that AWS KMS keeps old key material after automatic
/// rotation; to make old key-store copies unreadable, re-wrap under a new KMS
/// key and schedule deletion of the old one.
pub struct AwsKms {
    client: aws_sdk_kms::Client,
    key_id: String,
}

impl AwsKms {
    /// Use the KMS key `key_id` (a key ARN is recommended; an alias ARN works
    /// but is recorded as given, so changing what it points to is detected as
    /// a different key).
    pub async fn new(key_id: impl Into<String>) -> Result<Self, KmsError> {
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .load()
            .await;
        Ok(Self::with_client(aws_sdk_kms::Client::new(&config), key_id))
    }

    /// Use an existing AWS SDK client.
    pub fn with_client(client: aws_sdk_kms::Client, key_id: impl Into<String>) -> Self {
        AwsKms {
            client,
            key_id: key_id.into(),
        }
    }
}

fn provider_error<E: std::error::Error + Send + Sync + 'static>(e: SdkError<E>) -> KmsError {
    // SDK errors describe the request (codes, messages), never key material.
    KmsError::Provider(aws_sdk_kms::error::DisplayErrorContext(e).to_string())
}

#[async_trait]
impl Kms for AwsKms {
    fn key_ref(&self) -> &str {
        &self.key_id
    }

    async fn wrap(&self, key: &SecretKey, context: &[u8]) -> Result<Vec<u8>, KmsError> {
        let out = self
            .client
            .encrypt()
            .key_id(&self.key_id)
            .plaintext(Blob::new(key.as_bytes().to_vec()))
            .encryption_context(CONTEXT_KEY, hex::encode(context))
            .send()
            .await
            .map_err(provider_error)?;
        out.ciphertext_blob()
            .map(|b| b.as_ref().to_vec())
            .ok_or_else(|| KmsError::Provider("KMS returned no ciphertext".into()))
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> Result<SecretKey, KmsError> {
        let result = self
            .client
            .decrypt()
            .key_id(&self.key_id)
            .ciphertext_blob(Blob::new(wrapped.to_vec()))
            .encryption_context(CONTEXT_KEY, hex::encode(context))
            .send()
            .await;
        let out = match result {
            Ok(out) => out,
            Err(SdkError::ServiceError(e))
                if matches!(
                    e.err(),
                    DecryptError::InvalidCiphertextException(_)
                        | DecryptError::IncorrectKeyException(_)
                ) =>
            {
                return Err(KmsError::AuthenticationFailed)
            }
            Err(e) => return Err(provider_error(e)),
        };
        let mut plain = out.plaintext.map(Blob::into_inner).unwrap_or_default();
        let key: Result<[u8; SECRET_KEY_LEN], _> = plain.as_slice().try_into();
        plain.zeroize();
        Ok(SecretKey::from_bytes(
            key.map_err(|_| KmsError::AuthenticationFailed)?,
        ))
    }
}
