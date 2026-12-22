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

#[test]
fn holds_are_placed_shown_and_released() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let l = local(&dir);
    assert!(keyshred(&["--local", &l, "init"]).status.success());
    create_keys(&dir, &[b"4711"]);

    let none = keyshred(&["--local", &l, "hold", "show", "4711"]);
    assert!(none.status.success());
    assert!(stdout(&none).contains("is not on hold"));

    let placed = keyshred(&[
        "--local",
        &l,
        "--actor",
        "legal",
        "hold",
        "place",
        "4711",
        "--reason",
        "case L-17",
    ]);
    assert!(placed.status.success(), "{}", stderr(&placed));
    assert!(stdout(&placed).contains("hold placed"));
    let shown = stdout(&keyshred(&["--local", &l, "hold", "show", "4711"]));
    assert!(
        shown.contains("\"case L-17\"") && shown.contains("placed by legal"),
        "{shown}"
    );

    // Same reason: no change. Different reason: refused without --replace.
    let same = keyshred(&[
        "--local",
        &l,
        "hold",
        "place",
        "4711",
        "--reason",
        "case L-17",
    ]);
    assert!(same.status.success() && stdout(&same).contains("nothing changed"));
    let other = keyshred(&[
        "--local",
        &l,
        "hold",
        "place",
        "4711",
        "--reason",
        "case L-18",
    ]);
    assert_eq!(other.status.code(), Some(2));
    assert!(stderr(&other).contains("--replace") && stderr(&other).contains("case L-17"));
    let replaced = keyshred(&[
        "--local",
        &l,
        "hold",
        "place",
        "4711",
        "--reason",
        "case L-18",
        "--replace",
    ]);
    assert!(replaced.status.success());
    assert!(stdout(&replaced).contains("previous hold: \"case L-17\""));

    // The hold blocks forget until released.
    let blocked = keyshred(&[
        "--local",
        &l,
        "forget",
        "4711",
        "--reason",
        "erasure request",
        "--yes",
    ]);
    assert_eq!(blocked.status.code(), Some(3));
    let released = keyshred(&[
        "--local",
        &l,
        "hold",
        "release",
        "4711",
        "--reason",
        "cases closed",
    ]);
    assert!(released.status.success());
    assert!(stdout(&released).contains("released; it was \"case L-18\""));
    let again = keyshred(&[
        "--local",
        &l,
        "hold",
        "release",
        "4711",
        "--reason",
        "cases closed",
    ]);
    assert!(stdout(&again).contains("not on hold; nothing changed"));
    assert!(keyshred(&[
        "--local",
        &l,
        "forget",
        "4711",
        "--reason",
        "erasure request",
        "--yes"
    ])
    .status
    .success());

    let empty = keyshred(&["--local", &l, "hold", "place", "1", "--reason", ""]);
    assert_eq!(empty.status.code(), Some(2));
    // Hold commands never create a store either.
    let typo = tmp.path().join("typo");
    let out = keyshred(&["--local", &local(&typo), "hold", "show", "1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!typo.exists());
}

fn export_lines(out: &Output) -> Vec<serde_json::Value> {
    stdout(out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn audit_export_filters_and_refuses_broken_chains() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let l = local(&dir);
    assert!(keyshred(&["--local", &l, "init"]).status.success());
    create_keys(&dir, &[b"1", b"2"]);
    assert!(
        keyshred(&["--local", &l, "hold", "place", "2", "--reason", "case"])
            .status
            .success()
    );
    for s in ["1", "2"] {
        keyshred(&[
            "--local",
            &l,
            "forget",
            s,
            "--reason",
            "erasure request",
            "--yes",
        ]);
    }
    // Entries: hold_placed, forget, forget_refused.

    let all = keyshred(&["--local", &l, "audit", "export"]);
    assert!(all.status.success(), "{}", stderr(&all));
    let lines = export_lines(&all);
    let actions: Vec<&str> = lines
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["hold_placed", "forget", "forget_refused"]);
    assert!(stderr(&all).contains("exported 3 of 3 entries (hash chain verified)"));
    assert!(!stdout(&all).contains("\"1\"") && lines.iter().all(|e| e.get("subject_id").is_none()));

    let forgets = keyshred(&[
        "--local",
        &l,
        "audit",
        "export",
        "--action",
        "forget,forget_refused",
    ]);
    assert_eq!(export_lines(&forgets).len(), 2);
    let after = keyshred(&["--local", &l, "audit", "export", "--after", "2"]);
    let tail = export_lines(&after);
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0]["seq"], 3);
    let bad = keyshred(&["--local", &l, "audit", "export", "--action", "nonsense"]);
    assert_eq!(bad.status.code(), Some(2));

    // To a new file, which is never overwritten; read access only.
    std::fs::remove_file(dir.join("dev-master.key")).unwrap();
    let audit_url = format!("file://{}", dir.join("audit").display());
    let file = tmp.path().join("audit.jsonl");
    let f = file.to_str().unwrap();
    let to_file = keyshred(&["--audit", &audit_url, "audit", "export", "-o", f]);
    assert!(to_file.status.success(), "{}", stderr(&to_file));
    assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 3);
    let clash = keyshred(&["--audit", &audit_url, "audit", "export", "-o", f]);
    assert_eq!(clash.status.code(), Some(2));

    // A broken chain exports nothing, unless --unverified (with a warning).
    std::fs::remove_file(dir.join("audit/v1/log/000000000002.json")).unwrap();
    let broken = keyshred(&["--audit", &audit_url, "audit", "export"]);
    assert_eq!(broken.status.code(), Some(4));
    assert!(stdout(&broken).is_empty());
    let forensic = keyshred(&["--audit", &audit_url, "audit", "export", "--unverified"]);
    assert!(forensic.status.success());
    assert!(stderr(&forensic).contains("warning: audit log integrity check failed"));
    assert!(stderr(&forensic).contains("NOT verified"));
}
