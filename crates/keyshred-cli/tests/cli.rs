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

/// Whether `token` appears in `text` as a whole word, not as part of a longer
/// run of letters and digits such as a random hex hash or key id.
fn holds_token(text: &str, token: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == token)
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
            .place_legal_hold(b"4712", "L-17", "litigation hold")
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
        !holds_token(&stdout(&done), "4711"),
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
fn several_holds_are_placed_shown_and_released() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let l = local(&dir);
    assert!(keyshred(&["--local", &l, "init"]).status.success());
    create_keys(&dir, &[b"4711"]);
    let hold = |args: &[&str]| {
        let mut all = vec!["--local", l.as_str(), "--actor", "legal", "hold"];
        all.extend_from_slice(args);
        keyshred(&all)
    };

    assert!(stdout(&hold(&["show", "4711"])).contains("is not on hold"));
    let placed = hold(&["place", "4711", "--id", "L-17", "--reason", "litigation"]);
    assert!(placed.status.success(), "{}", stderr(&placed));
    assert!(stdout(&placed).contains("hold L-17 placed") && stdout(&placed).contains("1 hold(s)"));
    let second = hold(&[
        "place",
        "4711",
        "--id",
        "R-3",
        "--reason",
        "regulator inquiry",
    ]);
    assert!(stdout(&second).contains("2 hold(s)"));
    let same = hold(&[
        "place",
        "4711",
        "--id",
        "R-3",
        "--reason",
        "regulator inquiry",
    ]);
    assert!(same.status.success() && stdout(&same).contains("nothing changed"));
    let conflict = hold(&["place", "4711", "--id", "R-3", "--reason", "something else"]);
    assert_eq!(conflict.status.code(), Some(2));
    assert!(stderr(&conflict).contains("different reason"));

    let shown = stdout(&hold(&["show", "4711"]));
    assert!(shown.contains("2 hold(s)"), "{shown}");
    assert!(
        shown.contains("L-17: \"litigation\" (placed by legal"),
        "{shown}"
    );
    assert!(shown.contains("R-3: \"regulator inquiry\""), "{shown}");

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
    assert!(stderr(&blocked).contains("L-17, R-3"));

    let released = hold(&["release", "4711", "--id", "L-17", "--reason", "L-17 closed"]);
    assert!(stdout(&released).contains("released hold L-17"));
    assert!(stdout(&released).contains("still on hold: R-3"));
    let again = hold(&["release", "4711", "--id", "L-17", "--reason", "L-17 closed"]);
    assert!(stdout(&again).contains("no hold L-17; nothing changed"));
    let still = keyshred(&[
        "--local",
        &l,
        "forget",
        "4711",
        "--reason",
        "erasure request",
        "--yes",
    ]);
    assert_eq!(still.status.code(), Some(3));
    let last = hold(&["release", "4711", "--id", "R-3", "--reason", "R-3 closed"]);
    assert!(stdout(&last).contains("no holds left"));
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

    for bad in [
        vec!["place", "1", "--id", "L-1", "--reason", ""],
        vec!["place", "1", "--id", " L-1", "--reason", "r"],
        vec!["place", "1", "--reason", "r"],
    ] {
        assert_eq!(hold(&bad).status.code(), Some(2), "{bad:?}");
    }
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
        keyshred(&["--local", &l, "hold", "place", "2", "--id", "C-1", "--reason", "case"])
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

/// Run `keyshred` with `input` on standard input.
fn keyshred_stdin(args: &[&str], input: &str) -> Output {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_keyshred"))
        .args(args)
        .env("USER", "test-operator")
        .env_remove("KEYSHRED_LOCAL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn bulk_holds_from_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let l = local(&dir);
    assert!(keyshred(&["--local", &l, "init"]).status.success());
    // Subject 105 already has L-17 with another reason: a conflict.
    assert!(keyshred(&[
        "--local", &l, "hold", "place", "105", "--id", "L-17", "--reason", "other"
    ])
    .status
    .success());

    // CRLF line endings, a blank line and a duplicate are fine.
    let ids: Vec<String> = (100..110).map(|i| i.to_string()).collect();
    let mut text = ids.join("\r\n");
    text.push_str("\r\n\r\n101\r\n");
    let file = tmp.path().join("matter-L-17.txt");
    std::fs::write(&file, &text).unwrap();
    let f = file.to_str().unwrap();
    let place = |extra: &[&str]| {
        let mut args = vec![
            "--local",
            l.as_str(),
            "hold",
            "place",
            "--id",
            "L-17",
            "--reason",
            "litigation",
        ];
        args.extend_from_slice(extra);
        keyshred(&args)
    };

    let out = place(&["--from-file", f]);
    assert_eq!(out.status.code(), Some(5), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("read 10 subject id(s)")
            && stderr(&out).contains("1 duplicate(s) ignored")
    );
    assert!(
        stdout(&out).contains("placed hold L-17 on 9 subject(s); 0 already had it"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("conflict: 1 subject(s)") && stdout(&out).contains("line(s) 6"));
    let show = stdout(&keyshred(&["--local", &l, "hold", "show", "109"]));
    assert!(show.contains("L-17: \"litigation\""), "{show}");

    // A held subject cannot be forgotten.
    create_keys(&dir, &[b"100"]);
    let blocked = keyshred(&[
        "--local",
        &l,
        "forget",
        "100",
        "--reason",
        "erasure request",
        "--yes",
    ]);
    assert_eq!(blocked.status.code(), Some(3));

    // Re-running is idempotent; the conflict remains until resolved.
    let again = place(&["--from-file", f]);
    assert!(stdout(&again).contains("on 0 subject(s); 9 already had it"));

    // Bad files change nothing.
    let padded = tmp.path().join("padded.txt");
    std::fs::write(&padded, "200\n 201\n").unwrap();
    let bad = place(&["--from-file", padded.to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(stderr(&bad).contains("line 2"));
    assert!(stdout(&keyshred(&["--local", &l, "hold", "show", "200"])).contains("not on hold"));
    let empty = tmp.path().join("empty.txt");
    std::fs::write(&empty, "\n\n").unwrap();
    assert_eq!(
        place(&["--from-file", empty.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        place(&["100", "--from-file", f]).status.code(),
        Some(2),
        "subject and file"
    );
    assert_eq!(
        place(&[]).status.code(),
        Some(2),
        "neither subject nor file"
    );

    // Standard input, and hex for binary ids.
    let piped = keyshred_stdin(
        &[
            "--local",
            &l,
            "hold",
            "place",
            "--id",
            "R-3",
            "--reason",
            "inquiry",
            "--from-file",
            "-",
            "--hex",
        ],
        "00ff\n0a0b\n",
    );
    assert!(piped.status.success(), "{}", stderr(&piped));
    assert!(stderr(&piped).contains("from standard input"));
    let bad_hex = keyshred_stdin(
        &[
            "--local",
            &l,
            "hold",
            "place",
            "--id",
            "R-3",
            "--reason",
            "inquiry",
            "--from-file",
            "-",
            "--hex",
        ],
        "00ff\nzz\n",
    );
    assert_eq!(bad_hex.status.code(), Some(2));

    // Bulk release when the matter closes; other holds stay.
    let release = keyshred(&[
        "--local",
        &l,
        "hold",
        "release",
        "--id",
        "L-17",
        "--reason",
        "settled",
        "--from-file",
        f,
    ]);
    assert!(release.status.success(), "{}", stderr(&release));
    assert!(stdout(&release).contains("released hold L-17 on 10 subject(s); 0 did not have it"));
    assert!(keyshred(&[
        "--local",
        &l,
        "forget",
        "100",
        "--reason",
        "erasure request",
        "--yes"
    ])
    .status
    .success());

    // The audit log has counts, not subject lists.
    let export = keyshred(&["--local", &l, "audit", "export", "--action", "hold_placed"]);
    let bulk: Vec<serde_json::Value> = export_lines(&export)
        .into_iter()
        .filter(|e| e.get("subjects").is_some())
        .collect();
    assert_eq!(bulk[0]["outcome"], "bulk_started");
    assert_eq!(bulk[0]["subjects"], 10);
    assert_eq!(
        bulk[1]["outcome"],
        "bulk_done: changed 9, unchanged 0, conflicts 1, failed 0"
    );
}
