// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! AWS KMS provider against a real KMS or an emulator. Runs only when
//! KEYSHRED_TEST_AWS_KMS_KEY is set (see scripts/test-object-storage.sh).

#![cfg(feature = "aws")]

use keyshred_core::secret::SecretKey;
use keyshred_kms::{AwsKms, Kms, KmsError};

#[tokio::test]
async fn wrap_unwrap_and_context_binding() {
    let Ok(key) = std::env::var("KEYSHRED_TEST_AWS_KMS_KEY") else {
        eprintln!("skipped: KEYSHRED_TEST_AWS_KMS_KEY is not set");
        return;
    };
    let kms = AwsKms::new(key.clone()).await.unwrap();
    assert_eq!(kms.key_ref(), key);
    let secret = SecretKey::generate().unwrap();
    let wrapped = kms.wrap(&secret, b"shard 1").await.unwrap();
    let back = kms.unwrap(&wrapped, b"shard 1").await.unwrap();
    assert_eq!(back.as_bytes(), secret.as_bytes());
    assert!(matches!(
        kms.unwrap(&wrapped, b"shard 2").await,
        Err(KmsError::AuthenticationFailed)
    ));
    let mut tampered = wrapped.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(kms.unwrap(&tampered, b"shard 1").await.is_err());
}
