// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! The operator commands, run as a user would run the binary.

use keyshred::kms::DevKms;
use keyshred::store::{KeyStore, LocalFolder, ShardedKeyStore};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

/// Run `keyshred` with a clean environment and no terminal on stdin.
fn keyshred(args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keyshred"));
    for var in [
        "KEYSHRED_KEY_STORE",
        "KEYSHRED_AUDIT",
        "KEYSHRED_KMS",
        "KEYSHRED_LOCAL",
        "KEYSHRED_ACTOR",
        "KEYSHRED_ALLOW_UNVERIFIED_VERSIONING",
    ] {
        cmd.env_remove(var);
    }
    cmd.args(args)
        .env("USER", "test-operator")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn local(dir: &Path) -> String {
    dir.to_str().unwrap().to_owned()
}

fn store(dir: &Path) -> ShardedKeyStore {
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let kms = Arc::new(DevKms::open(&dir.join("dev-master.key")).unwrap());
        ShardedKeyStore::open(Arc::new(LocalFolder::new(dir.join("store"))), kms)
            .await
            .unwrap()
            .with_cache_ttl(std::time::Duration::ZERO)
    })
}

/// Create keys for `subjects`, as an ingest job would.
fn create_keys(dir: &Path, subjects: &[&[u8]]) {
    let s = store(dir);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(s.get_or_create_many(subjects))
        .unwrap();
}

fn has_key(dir: &Path, subject: &[u8]) -> bool {
    let s = store(dir);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(s.get_many(&[subject]))
        .unwrap()[0]
        .is_some()
}

#[test]
fn init_creates_then_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let first = keyshred(&["--local", &local(&dir), "init", "--shard-count", "16"]);
    assert!(first.status.success(), "{}", stderr(&first));
    let out = stdout(&first);
    assert_eq!(out.matches("created").count(), 2, "{out}");
    assert!(out.contains("16 shards") && out.contains("versioning not applicable"));

    let again = keyshred(&["--local", &local(&dir), "init"]);
    assert!(again.status.success(), "{}", stderr(&again));
    let out = stdout(&again);
    assert_eq!(out.matches("already exists").count(), 2, "{out}");
    assert!(
        out.contains("16 shards"),
        "the existing shard count is kept"
    );
}

#[test]
fn other_commands_never_create_a_store() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("typo");
    let forget = keyshred(&[
        "--local",
        &local(&dir),
        "forget",
        "4711",
        "--reason",
        "r",
        "--yes",
    ]);
    assert_eq!(forget.status.code(), Some(1), "{}", stderr(&forget));
    let verify = keyshred(&["--local", &local(&dir), "audit", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    assert!(stderr(&verify).contains("no audit log found"));
    assert!(
        !dir.exists(),
        "nothing may be created by forget or audit verify"
    );
}

#[test]
fn forget_destroys_keys_and_respects_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let l = local(&dir);
    assert!(keyshred(&["--local", &l, "init"]).status.success());
    create_keys(&dir, &[b"4711", b"4712", b"\x00\xff"]);
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let client = keyshred::Client::local(&dir, "dpo").await.unwrap();
        client
            .place_legal_hold(b"4712", "litigation hold L-17")
            .await
            .unwrap();
    });

    // Unattended without --yes: refused, nothing erased.
    let refused = keyshred(&[
        "--local",
        &l,
        "forget",
        "4711",
        "--reason",
        "erasure request 1",
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(stderr(&refused).contains("--yes"));
    assert!(has_key(&dir, b"4711"));

    let done = keyshred(&[
        "--local",
        &l,
        "forget",
        "4711",
        "--reason",
        "erasure request 1",
        "--yes",
    ]);
    assert!(done.status.success(), "{}", stderr(&done));
    let cert: serde_json::Value = serde_json::from_slice(&done.stdout).unwrap();
    assert_eq!(cert["outcome"], "key_destroyed");
    assert_eq!(cert["actor"], "cli:test-operator");
    assert_eq!(cert["reason"], "erasure request 1");
    assert!(
        !stdout(&done).contains("4711"),
        "the certificate never holds the subject id"
    );
    assert!(!has_key(&dir, b"4711"));

    let again = keyshred(&[
        "--local", &l, "forget", "4711", "--reason", "repeat", "--yes",
    ]);
    assert!(again.status.success());
    assert!(stdout(&again).contains("no_key_found"));

    let held = keyshred(&[
        "--local",
        &l,
        "forget",
        "4712",
        "--reason",
        "erasure request 2",
        "-y",
    ]);
    assert_eq!(held.status.code(), Some(3), "{}", stderr(&held));
    assert!(has_key(&dir, b"4712"));

    // Binary subject ids in hex; certificate to a new file.
    let file = tmp.path().join("cert.json");
    let f = file.to_str().unwrap();
    let hexed = keyshred(&[
        "--local",
        &l,
        "--actor",
        "dpo-jane",
        "forget",
        "00ff",
        "--hex",
        "--reason",
        "erasure request 3",
        "--yes",
        "--output",
        f,
    ]);
    assert!(hexed.status.success(), "{}", stderr(&hexed));
    let cert: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(cert["outcome"], "key_destroyed");
    assert_eq!(cert["actor"], "dpo-jane");
    assert!(!has_key(&dir, b"\x00\xff"));
    // An existing certificate file is never overwritten.
    let clash = keyshred(&[
        "--local", &l, "forget", "1", "--reason", "r", "--yes", "-o", f,
    ]);
    assert_eq!(clash.status.code(), Some(2));

    let bad = keyshred(&[
        "--local", &l, "forget", "zz", "--hex", "--reason", "r", "--yes",
    ]);
    assert_eq!(bad.status.code(), Some(2));
    let empty = keyshred(&["--local", &l, "forget", "1", "--reason", " ", "--yes"]);
    assert_eq!(empty.status.code(), Some(2));
}

#[test]
fn audit_verify_detects_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let l = local(&dir);
    assert!(keyshred(&["--local", &l, "init"]).status.success());
    create_keys(&dir, &[b"1", b"2"]);
    for s in ["1", "2"] {
        assert!(
            keyshred(&["--local", &l, "forget", s, "--reason", "r", "--yes"])
                .status
                .success()
        );
    }

    let ok = keyshred(&["--local", &l, "audit", "verify", "--json"]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    let report: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["entries"], 2);
    assert_eq!(report["head_hash"].as_str().unwrap().len(), 64);

    // Verification needs only the audit location: no key store, no KMS.
    std::fs::remove_file(dir.join("dev-master.key")).unwrap();
    let audit_url = format!("file://{}", dir.join("audit").display());
    let readonly = keyshred(&["--audit", &audit_url, "audit", "verify"]);
    assert!(readonly.status.success(), "{}", stderr(&readonly));
    assert!(stdout(&readonly).contains("ok: 2 entries"));

    let entry = dir.join("audit/v1/log/000000000001.json");
    let altered = std::fs::read_to_string(&entry)
        .unwrap()
        .replace("\"r\"", "\"x\""); // the stated reason

    std::fs::write(&entry, altered).unwrap();
    let tampered = keyshred(&["--audit", &audit_url, "audit", "verify"]);
    assert_eq!(tampered.status.code(), Some(4), "{}", stderr(&tampered));
    assert!(stderr(&tampered).contains("entry 1"));
}

#[test]
fn missing_configuration_is_a_usage_error() {
    let out = keyshred(&["forget", "4711", "--reason", "r", "--yes"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--key-store"));
    let out = keyshred(&["audit", "verify"]);
    assert_eq!(out.status.code(), Some(2));
    let out = keyshred(&["--local", "/tmp/x", "--kms", "dev:///tmp/k", "init"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "--local conflicts with the URLs"
    );
}
