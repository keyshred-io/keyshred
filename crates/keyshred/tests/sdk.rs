// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! End-to-end behaviour of the SDK on a local development store.

use arrow_array::cast::AsArray;
use arrow_array::{
    Array, ArrayRef, BinaryArray, Float64Array, Int64Array, LargeStringArray, RecordBatch,
    StringArray, StringViewArray,
};
use arrow_schema::DataType;
use keyshred::{
    Action, Client, ErasureOutcome, Error, Policy, META_ORIGINAL_TYPE, META_SUBJECT, META_TABLE,
};
use std::path::Path;
use std::sync::Arc;

const POLICY: &str = "
version: 1
tables:
  customers:
    subject: customer_id
    encrypt: [email, phone, photo, nickname]
";

fn policy() -> Policy {
    Policy::from_yaml(POLICY).unwrap()
}

/// Synthetic test data only.
fn batch() -> RecordBatch {
    let cols: Vec<(&str, ArrayRef)> = vec![
        (
            "customer_id",
            Arc::new(Int64Array::from(vec![4711, 4712, 4711])),
        ),
        (
            "email",
            Arc::new(StringArray::from(vec![
                "ada@example.com",
                "bob@example.com",
                "ada@example.org",
            ])),
        ),
        (
            "phone",
            Arc::new(LargeStringArray::from(vec![
                Some("+44 20 7946 0000"),
                None,
                Some("+44 20 7946 0001"),
            ])),
        ),
        (
            "photo",
            Arc::new(BinaryArray::from(vec![
                b"\x89PNG-ada".as_slice(),
                b"\x89PNG-bob",
                b"\x89PNG-ada2",
            ])),
        ),
        (
            "nickname",
            Arc::new(StringViewArray::from(vec!["ada", "bobby", "countess"])),
        ),
        (
            "amount",
            Arc::new(Float64Array::from(vec![10.5, 20.0, 30.25])),
        ),
    ];
    RecordBatch::try_from_iter(cols).unwrap()
}

async fn client(dir: &Path) -> Client {
    Client::local(dir, "test-suite").await.unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Whether `token` appears in `text` as a whole word, not as part of a longer
/// run of letters and digits such as a random hex hash or key id.
fn holds_token(text: &str, token: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == token)
}

fn all_bytes(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

#[tokio::test]
async fn encrypt_and_decrypt_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let original = batch();
    let safe = ks.encrypt(&original, &policy(), "customers").await.unwrap();

    // Protected columns are ciphertext with their original type recorded;
    // other columns are untouched.
    for (name, original_type) in [
        ("email", "Utf8"),
        ("phone", "LargeUtf8"),
        ("photo", "Binary"),
        ("nickname", "Utf8View"),
    ] {
        let field = safe.schema().field_with_name(name).unwrap().clone();
        assert_eq!(field.data_type(), &DataType::LargeBinary, "{name}");
        assert_eq!(
            field.metadata().get(META_ORIGINAL_TYPE).unwrap(),
            original_type
        );
    }
    assert_eq!(
        safe.column_by_name("amount"),
        original.column_by_name("amount")
    );
    assert_eq!(
        safe.column_by_name("customer_id"),
        original.column_by_name("customer_id")
    );
    assert!(
        safe.column_by_name("phone").unwrap().is_null(1),
        "nulls stay null"
    );
    let emails = safe.column_by_name("email").unwrap().as_binary::<i64>();
    for v in emails.iter().flatten() {
        assert!(!contains(v, b"example"), "plaintext leaked into ciphertext");
    }

    let read = ks
        .decrypt(&safe, &policy(), "customers", "unit test")
        .await
        .unwrap();
    assert_eq!(read.batch.columns(), original.columns());
    for (got, want) in read
        .batch
        .schema()
        .fields()
        .iter()
        .zip(original.schema().fields())
    {
        assert_eq!(got.name(), want.name());
        assert_eq!(got.data_type(), want.data_type());
        assert!(got.metadata().is_empty(), "KeyShred metadata removed");
    }
    assert_eq!(read.erased.true_count(), 0);
}

#[tokio::test]
async fn forget_turns_values_into_erased_nulls() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let safe = ks.encrypt(&batch(), &policy(), "customers").await.unwrap();

    let cert = ks
        .forget(b"4711", "erasure request 2026-001")
        .await
        .unwrap();
    assert_eq!(cert.outcome, ErasureOutcome::KeyDestroyed);
    assert!(cert.key_id.is_some());
    assert!(
        !holds_token(&cert.to_json(), "4711"),
        "no subject id in certificate"
    );

    let read = ks
        .decrypt(&safe, &policy(), "customers", "unit test")
        .await
        .unwrap();
    let erased: Vec<bool> = read.erased.iter().map(|v| v.unwrap()).collect();
    assert_eq!(erased, vec![true, false, true]);
    let email = read
        .batch
        .column_by_name("email")
        .unwrap()
        .as_string::<i32>();
    assert!(email.is_null(0) && email.is_null(2));
    assert_eq!(email.value(1), "bob@example.com");
    // Non-personal columns survive erasure.
    assert_eq!(
        read.batch.column_by_name("amount"),
        batch().column_by_name("amount")
    );

    let again = ks.forget(b"4711", "duplicate request").await.unwrap();
    assert_eq!(again.outcome, ErasureOutcome::NoKeyFound);

    // A returning customer gets a new key; old values stay erased.
    let new_rows = ks.encrypt(&batch(), &policy(), "customers").await.unwrap();
    let fresh = ks
        .decrypt(&new_rows, &policy(), "customers", "unit test")
        .await
        .unwrap();
    assert_eq!(fresh.erased.true_count(), 0);
    let old = ks
        .decrypt(&safe, &policy(), "customers", "unit test")
        .await
        .unwrap();
    assert_eq!(old.erased.true_count(), 2);
}

#[tokio::test]
async fn several_holds_block_forget_until_all_are_released() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    ks.encrypt(&batch(), &policy(), "customers").await.unwrap();

    assert!(ks
        .place_legal_hold(b"4711", "R-3", "regulator inquiry")
        .await
        .unwrap());
    assert!(ks
        .place_legal_hold(b"4711", "L-17", "litigation")
        .await
        .unwrap());
    // Same id and reason: nothing changes. Different reason: conflict.
    assert!(!ks
        .place_legal_hold(b"4711", "L-17", "litigation")
        .await
        .unwrap());
    assert!(matches!(
        ks.place_legal_hold(b"4711", "L-17", "another reason").await,
        Err(Error::HoldConflict { hold_id }) if hold_id == "L-17"
    ));
    let holds = ks.legal_holds(b"4711").await.unwrap();
    let ids: Vec<&str> = holds.iter().map(|h| h.hold_id.as_str()).collect();
    assert_eq!(ids, ["L-17", "R-3"], "sorted by hold id");
    assert_eq!(holds[0].reason, "litigation");
    assert_eq!(holds[0].actor, "test-suite");
    assert!(ks.legal_holds(b"4712").await.unwrap().is_empty());

    match ks.forget(b"4711", "erasure request").await {
        Err(Error::OnLegalHold { hold_ids }) => assert_eq!(hold_ids, ["L-17", "R-3"]),
        other => panic!(
            "expected a hold refusal, got {:?}",
            other.map(|c| c.outcome)
        ),
    }
    let refused = ks.audit().entries().await.unwrap().pop().unwrap();
    assert_eq!(refused.action, Action::ForgetRefused);
    assert_eq!(refused.hold_ids.unwrap(), ["L-17", "R-3"]);

    // Releasing one matter leaves the other in force.
    let released = ks
        .release_legal_hold(b"4711", "L-17", "case closed")
        .await
        .unwrap();
    assert_eq!(released.unwrap().reason, "litigation");
    assert!(ks
        .release_legal_hold(b"4711", "L-17", "again")
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        ks.forget(b"4711", "erasure request").await,
        Err(Error::OnLegalHold { hold_ids }) if hold_ids == ["R-3"]
    ));
    assert!(ks
        .release_legal_hold(b"4711", "R-3", "closed")
        .await
        .unwrap()
        .is_some());
    assert!(ks.legal_holds(b"4711").await.unwrap().is_empty());
    assert_eq!(
        ks.forget(b"4711", "erasure request").await.unwrap().outcome,
        ErasureOutcome::KeyDestroyed
    );

    let entries = ks.audit().entries().await.unwrap();
    let placed: Vec<_> = entries
        .iter()
        .filter(|e| e.action == Action::HoldPlaced)
        .collect();
    assert_eq!(
        placed.len(),
        2,
        "re-placing an identical hold is not logged"
    );
    assert_eq!(
        placed[0].hold_ids.as_deref(),
        Some(&["R-3".to_string()][..])
    );
    // Entries without holds do not gain the field (old hashes stay valid).
    let encrypt = serde_json::to_string(&entries[0]).unwrap();
    assert!(!encrypt.contains("hold_ids"));
    assert_eq!(ks.audit().verify().await.unwrap(), entries.len() as u64);
}

#[tokio::test]
async fn hold_ids_and_limits_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let long = "x".repeat(129);
    for bad in ["", " L-17", "L-17 ", "L\n17", long.as_str()] {
        assert!(
            matches!(
                ks.place_legal_hold(b"1", bad, "r").await,
                Err(Error::InvalidHold(_))
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        ks.place_legal_hold(b"1", "L-1", " ").await,
        Err(Error::ReasonRequired)
    ));
    assert!(matches!(
        ks.place_legal_hold(b"1", "L-1", &"r".repeat(1025)).await,
        Err(Error::InvalidHold(_))
    ));
    assert!(ks
        .place_legal_hold(b"1", "ICO-2026/0042 (Ü)", "inquiry")
        .await
        .unwrap());
    for i in 1..keyshred::MAX_HOLDS_PER_SUBJECT {
        ks.place_legal_hold(b"2", &format!("H-{i:03}"), "matter")
            .await
            .unwrap();
    }
    ks.place_legal_hold(b"2", "H-last", "matter").await.unwrap();
    assert!(matches!(
        ks.place_legal_hold(b"2", "H-too-many", "matter").await,
        Err(Error::InvalidHold(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_holds_on_one_subject_are_all_kept() {
    let dir = tempfile::tempdir().unwrap();
    let ks = Arc::new(client(dir.path()).await);
    let tasks: Vec<_> = (0..12)
        .map(|i| {
            let ks = ks.clone();
            tokio::spawn(async move {
                ks.place_legal_hold(b"4711", &format!("M-{i:02}"), "matter")
                    .await
                    .unwrap()
            })
        })
        .collect();
    for t in tasks {
        assert!(t.await.unwrap());
    }
    assert_eq!(ks.legal_holds(b"4711").await.unwrap().len(), 12);
}

#[tokio::test]
async fn unreadable_holds_never_allow_erasure() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    ks.encrypt(&batch(), &policy(), "customers").await.unwrap();
    let hash = ks.audit().subject_hash(b"4711");
    let path = dir.path().join(format!("audit/v1/holds/{hash}.json"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    for body in [
        "not json",
        r#"{"format":"keyshred-holds","version":2,"holds":{}}"#,
        r#"{"format":"keyshred-holds","version":1,"holds":{},"extra":1}"#,
    ] {
        std::fs::write(&path, body).unwrap();
        assert!(
            ks.forget(b"4711", "erasure request").await.is_err(),
            "{body}"
        );
    }
    let read = ks
        .decrypt(
            &ks.encrypt(&batch(), &policy(), "customers").await.unwrap(),
            &policy(),
            "customers",
            "check",
        )
        .await
        .unwrap();
    assert_eq!(read.erased.true_count(), 0, "the key was not destroyed");
}

#[tokio::test]
async fn pre_release_hold_file_is_refused_not_ignored() {
    let dir = tempfile::tempdir().unwrap();
    drop(client(dir.path()).await);
    let legacy = dir.path().join("audit/v1/holds.json");
    std::fs::write(
        &legacy,
        r#"{"version":1,"holds":{"ab12":{"reason":"r","actor":"a","placed_at":"t"}}}"#,
    )
    .unwrap();
    match Client::local(dir.path(), "test-suite").await {
        Err(Error::Audit(msg)) => assert!(msg.contains("pre-release"), "{msg}"),
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("a client opened despite unread holds"),
    }
    std::fs::write(&legacy, r#"{"version":1,"holds":{}}"#).unwrap();
    assert!(Client::local(dir.path(), "test-suite").await.is_ok());
}

#[tokio::test]
async fn moved_or_altered_values_fail_authentication() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let safe = ks.encrypt(&batch(), &policy(), "customers").await.unwrap();

    // Read the same data as if it belonged to another table.
    let other_table = Policy::from_yaml(&POLICY.replace("customers", "leads")).unwrap();
    assert!(matches!(
        ks.decrypt(&safe, &other_table, "leads", "unit test").await,
        Err(Error::Integrity { .. })
    ));

    // Swap two customers' email ciphertexts.
    let emails = safe.column_by_name("email").unwrap().as_binary::<i64>();
    let swapped = arrow_array::LargeBinaryArray::from(vec![
        emails.value(1),
        emails.value(0),
        emails.value(2),
    ]);
    let idx = safe.schema().index_of("email").unwrap();
    let mut cols = safe.columns().to_vec();
    cols[idx] = Arc::new(swapped);
    let tampered = RecordBatch::try_new(safe.schema(), cols).unwrap();
    assert!(matches!(
        ks.decrypt(&tampered, &policy(), "customers", "unit test").await,
        Err(Error::Integrity { column, row: 0 }) if column == "email"
    ));
}

#[tokio::test]
async fn rejects_misuse() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let safe = ks.encrypt(&batch(), &policy(), "customers").await.unwrap();
    assert!(matches!(
        ks.decrypt(&safe, &policy(), "customers", "  ").await,
        Err(Error::PurposeRequired)
    ));
    assert!(matches!(
        ks.forget(b"4711", "").await,
        Err(Error::ReasonRequired)
    ));
    assert!(
        matches!(
            ks.encrypt(&safe, &policy(), "customers").await,
            Err(Error::Schema(_))
        ),
        "double encryption"
    );
    assert!(matches!(
        ks.encrypt(&batch(), &policy(), "orders").await,
        Err(Error::Policy(_))
    ));
    let null_subject = RecordBatch::try_from_iter(vec![
        (
            "customer_id",
            Arc::new(Int64Array::from(vec![Some(1), None])) as ArrayRef,
        ),
        (
            "email",
            Arc::new(StringArray::from(vec!["a", "b"])) as ArrayRef,
        ),
    ])
    .unwrap();
    let p = Policy::from_yaml(
        "version: 1\ntables:\n  t:\n    subject: customer_id\n    encrypt: [email]\n",
    )
    .unwrap();
    assert!(matches!(
        ks.encrypt(&null_subject, &p, "t").await,
        Err(Error::NullSubject { row: 1, .. })
    ));
}

#[tokio::test]
async fn audit_log_is_chained_and_free_of_personal_data() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let ids = Int64Array::from(vec![900_001]);
    let one = RecordBatch::try_from_iter(vec![
        ("customer_id", Arc::new(ids) as ArrayRef),
        (
            "email",
            Arc::new(StringArray::from(vec!["zoe@example.net"])) as ArrayRef,
        ),
    ])
    .unwrap();
    let p = Policy::from_yaml(
        "version: 1\ntables:\n  t:\n    subject: customer_id\n    encrypt: [email]\n",
    )
    .unwrap();
    let safe = ks.encrypt(&one, &p, "t").await.unwrap();
    ks.decrypt(&safe, &p, "t", "fraud review F-3")
        .await
        .unwrap();
    ks.forget(b"900001", "erasure request 2026-002")
        .await
        .unwrap();

    let entries = ks.audit().entries().await.unwrap();
    let actions: Vec<Action> = entries.iter().map(|e| e.action).collect();
    assert_eq!(
        actions,
        vec![Action::Encrypt, Action::Decrypt, Action::Forget]
    );
    assert_eq!(entries[1].purpose.as_deref(), Some("fraud review F-3"));
    assert_eq!(ks.audit().verify().await.unwrap(), 3);

    // Neither the subject id nor any plaintext appears anywhere in the audit
    // log, the key store or the key file.
    for (path, bytes) in all_bytes(dir.path()) {
        assert!(
            !contains(&bytes, b"900001"),
            "subject id in {}",
            path.display()
        );
        assert!(
            !contains(&bytes, b"zoe@example"),
            "plaintext in {}",
            path.display()
        );
    }

    // Altering an entry breaks the chain.
    let entry = dir.path().join("audit/v1/log/000000000002.json");
    let text = std::fs::read_to_string(&entry).unwrap();
    std::fs::write(&entry, text.replace("fraud review F-3", "nothing to see")).unwrap();
    assert!(ks.audit().verify().await.is_err());
}

/// Several writers append at once; every entry gets a unique sequence
/// number and the chain stays valid.
#[test]
fn concurrent_audit_writers_keep_one_chain() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(client(&root)); // initialise once
    let handles: Vec<_> = (0..6)
        .map(|i| {
            let root = root.clone();
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let ks = client(&root).await;
                        for j in 0..5 {
                            let subject = format!("s-{i}-{j}");
                            ks.place_legal_hold(subject.as_bytes(), "H-1", "hold")
                                .await
                                .unwrap();
                        }
                    })
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let ks = client(&root).await;
        assert_eq!(ks.audit().verify().await.unwrap(), 30);
    });
}

#[tokio::test]
async fn open_refuses_bad_locations_without_side_effects() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("dev.key");
    let kms = format!("dev://{}", key.display());
    for (keys, audit, kms) in [
        (
            "file:relative".to_string(),
            "memory://a".to_string(),
            kms.clone(),
        ),
        (
            "memory://k".to_string(),
            "ftp://nope".to_string(),
            kms.clone(),
        ),
        (
            "memory://k".to_string(),
            "memory://a".to_string(),
            "dev://relative.key".to_string(),
        ),
        (
            "memory://same".to_string(),
            "memory://same/".to_string(),
            kms.clone(),
        ),
    ] {
        let config = keyshred::ClientConfig::new(keys, audit, kms, "test");
        assert!(matches!(
            keyshred::Client::open(config).await,
            Err(keyshred::Error::Config(_)) | Err(keyshred::Error::Store(_))
        ));
    }
    assert!(!key.exists(), "a refused configuration created a KMS key");
    assert!(!std::path::Path::new("relative.key").exists());
}

/// `batch` with its schema metadata replaced.
fn with_schema_metadata(batch: &RecordBatch, metadata: &[(&str, &str)]) -> RecordBatch {
    let schema = batch.schema().as_ref().clone().with_metadata(
        metadata
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<arrow_schema::Metadata>(),
    );
    RecordBatch::try_new(Arc::new(schema), batch.columns().to_vec()).unwrap()
}

#[tokio::test]
async fn encrypted_batches_describe_themselves() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let original = batch();
    let safe = ks.encrypt(&original, &policy(), "customers").await.unwrap();
    let meta = safe.schema().metadata().clone();
    assert_eq!(meta.get(META_TABLE).unwrap(), "customers");
    assert_eq!(meta.get(META_SUBJECT).unwrap(), "customer_id");

    // No policy needed: table, subject and columns come from the metadata.
    let read = ks.decrypt_from_metadata(&safe, "unit test").await.unwrap();
    assert_eq!(read.batch.columns(), original.columns());
    assert!(
        read.batch.schema().metadata().is_empty(),
        "metadata removed"
    );
    assert_eq!(read.erased.true_count(), 0);

    ks.forget(b"4711", "erasure request").await.unwrap();
    let after = ks.decrypt_from_metadata(&safe, "unit test").await.unwrap();
    assert_eq!(
        after.erased.iter().flatten().collect::<Vec<_>>(),
        [true, false, true]
    );
    assert_eq!(
        after.batch.column_by_name("amount"),
        original.column_by_name("amount")
    );

    // The audit log records the decryption like a policy-driven one.
    let last = ks.audit().entries().await.unwrap().pop().unwrap();
    assert_eq!(last.action, Action::Decrypt);
    assert_eq!(last.table.as_deref(), Some("customers"));
    assert_eq!(last.purpose.as_deref(), Some("unit test"));
}

#[tokio::test]
async fn self_description_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    let safe = ks.encrypt(&batch(), &policy(), "customers").await.unwrap();

    assert!(matches!(
        ks.decrypt_from_metadata(&safe, " ").await,
        Err(Error::PurposeRequired)
    ));
    // Metadata dropped by another tool: the caller must supply the policy.
    let bare = with_schema_metadata(&safe, &[]);
    assert!(matches!(
        ks.decrypt_from_metadata(&bare, "unit test").await,
        Err(Error::Schema(_))
    ));
    assert!(ks
        .decrypt(&bare, &policy(), "customers", "unit test")
        .await
        .is_ok());
    // Altered metadata never yields plaintext: the AAD still binds the table.
    let moved = with_schema_metadata(
        &safe,
        &[(META_TABLE, "leads"), (META_SUBJECT, "customer_id")],
    );
    assert!(matches!(
        ks.decrypt_from_metadata(&moved, "unit test").await,
        Err(Error::Integrity { .. })
    ));
    // Values already encrypted for one table cannot be relabelled as another.
    let leads = Policy::from_yaml(&POLICY.replace("customers", "leads")).unwrap();
    let partly = with_schema_metadata(&batch(), &[(META_TABLE, "customers")]);
    assert!(matches!(
        ks.encrypt(&partly, &leads, "leads").await,
        Err(Error::Schema(_))
    ));
    // Only clear columns: returned unchanged, no key used, nothing audited.
    let entries = ks.audit().entries().await.unwrap().len();
    let clear = safe.project(&[0, 5]).unwrap();
    let read = ks.decrypt_from_metadata(&clear, "unit test").await.unwrap();
    assert_eq!(read.batch, clear);
    assert_eq!(ks.audit().entries().await.unwrap().len(), entries);
}

fn local_config(dir: &Path) -> keyshred::ClientConfig {
    keyshred::ClientConfig::new(
        format!("file://{}", dir.join("store").display()),
        format!("file://{}", dir.join("audit").display()),
        format!("dev://{}", dir.join("dev-master.key").display()),
        "test-suite",
    )
}

#[tokio::test]
async fn init_reports_and_open_existing_never_creates() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");

    // Nothing there: open_existing fails and creates nothing, not even a key.
    assert!(Client::open_existing(local_config(&dir)).await.is_err());
    assert!(!dir.exists());
    assert!(matches!(
        keyshred::verify_audit(&local_config(&dir).audit).await,
        Err(Error::Audit(_))
    ));

    let mut config = local_config(&dir);
    config.shard_count = 8;
    let (_, report) = Client::init(config).await.unwrap();
    assert!(report.key_store_created && report.audit_created);
    assert_eq!(report.shard_count, 8);
    let (_, again) = Client::init(local_config(&dir)).await.unwrap();
    assert!(!again.key_store_created && !again.audit_created);
    assert_eq!(again.shard_count, 8, "shard count is fixed at creation");

    let ks = Client::open_existing(local_config(&dir)).await.unwrap();
    ks.encrypt(&batch(), &policy(), "customers").await.unwrap();
    ks.forget(b"4711", "erasure request").await.unwrap();
    let summary = keyshred::verify_audit(&local_config(&dir).audit)
        .await
        .unwrap();
    assert_eq!(summary.entries, 2);
    let last = ks.audit().entries().await.unwrap().pop().unwrap();
    assert_eq!(summary.head_hash.as_deref(), Some(last.hash.as_str()));

    // A key store whose audit log is missing is not silently completed.
    std::fs::remove_dir_all(dir.join("audit")).unwrap();
    assert!(matches!(
        Client::open_existing(local_config(&dir)).await,
        Err(Error::Audit(_))
    ));
}

#[tokio::test]
async fn audit_export_reads_and_verifies() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ks");
    let (ks, _) = Client::init(local_config(&dir)).await.unwrap();
    ks.encrypt(&batch(), &policy(), "customers").await.unwrap();
    ks.forget(b"4711", "erasure request").await.unwrap();
    let audit = local_config(&dir).audit;

    let (entries, summary) = keyshred::read_audit(&audit, true).await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(summary.unwrap().entries, 2);
    assert_eq!(entries, ks.audit().entries().await.unwrap());

    let first = dir.join("audit/v1/log/000000000001.json");
    let text = std::fs::read_to_string(&first).unwrap();
    std::fs::write(&first, text.replace("customers", "Customers")).unwrap();
    assert!(matches!(
        keyshred::read_audit(&audit, true).await,
        Err(Error::AuditIntegrity(_))
    ));
    let (raw, none) = keyshred::read_audit(&audit, false).await.unwrap();
    assert_eq!(raw.len(), 2);
    assert!(none.is_none());
}

#[tokio::test]
async fn bulk_holds_report_each_subject_and_audit_counts() {
    use keyshred::HoldOutcome;
    let dir = tempfile::tempdir().unwrap();
    let ks = client(dir.path()).await;
    // Subject 3 already has the hold; subject 5 has the id with another reason.
    ks.place_legal_hold(b"3", "L-17", "litigation")
        .await
        .unwrap();
    ks.place_legal_hold(b"5", "L-17", "something else")
        .await
        .unwrap();
    let before = ks.audit().entries().await.unwrap().len();

    let ids: Vec<String> = (0..40).map(|i| i.to_string()).collect();
    let subjects: Vec<&[u8]> = ids.iter().map(|s| s.as_bytes()).collect();
    let report = ks
        .place_legal_hold_many(&subjects, "L-17", "litigation")
        .await
        .unwrap();
    assert_eq!(report.outcomes.len(), 40);
    assert_eq!(report.outcomes[3], HoldOutcome::Unchanged);
    assert_eq!(report.outcomes[5], HoldOutcome::Conflict);
    assert_eq!(report.count(&HoldOutcome::Changed), 38);
    assert!(!report.is_complete());
    for s in ["0", "17", "39"] {
        assert_eq!(
            ks.legal_holds(s.as_bytes()).await.unwrap()[0].hold_id,
            "L-17"
        );
    }

    // Two audit entries: started (with the number requested) and done.
    let entries = ks.audit().entries().await.unwrap();
    assert_eq!(entries.len(), before + 2);
    let (start, done) = (&entries[before], &entries[before + 1]);
    assert_eq!(start.action, Action::HoldPlaced);
    assert_eq!(start.outcome.as_deref(), Some("bulk_started"));
    assert_eq!(start.subjects, Some(40));
    assert!(
        start.subject_hash.is_none(),
        "no per-subject list in the log"
    );
    assert_eq!(
        done.outcome.as_deref(),
        Some("bulk_done: changed 38, unchanged 1, conflicts 1, failed 0")
    );
    assert_eq!(done.hold_ids.as_deref(), Some(&["L-17".to_string()][..]));

    // Running it again completes nothing new: idempotent.
    let again = ks
        .place_legal_hold_many(&subjects, "L-17", "litigation")
        .await
        .unwrap();
    assert_eq!(again.count(&HoldOutcome::Unchanged), 39);

    // Bulk release removes only this hold id.
    ks.place_legal_hold(b"7", "R-3", "inquiry").await.unwrap();
    let released = ks
        .release_legal_hold_many(&subjects, "L-17", "settled")
        .await
        .unwrap();
    assert_eq!(released.count(&HoldOutcome::Changed), 40);
    assert!(ks.legal_holds(b"0").await.unwrap().is_empty());
    assert_eq!(ks.legal_holds(b"7").await.unwrap()[0].hold_id, "R-3");

    // Invalid input: nothing placed, nothing logged.
    let n = ks.audit().entries().await.unwrap().len();
    assert!(ks
        .place_legal_hold_many(&subjects, " bad", "r")
        .await
        .is_err());
    assert_eq!(ks.audit().entries().await.unwrap().len(), n);
    assert_eq!(ks.audit().verify().await.unwrap(), n as u64);
}
