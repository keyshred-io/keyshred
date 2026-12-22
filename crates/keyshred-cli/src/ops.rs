// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Operator commands: `init`, `forget`, `hold` and `audit`.

use crate::{Failure, Location};
use keyshred::{Client, ClientConfig, ErasureOutcome, Error};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Exit code: a forget was refused because the subject is on legal hold.
pub const EXIT_LEGAL_HOLD: u8 = 3;
/// Exit code: the audit log failed verification (altered, reordered or
/// missing entries).
pub const EXIT_AUDIT_INTEGRITY: u8 = 4;

/// The three locations, resolved from flags, environment or `--local`.
struct Resolved {
    key_store: String,
    audit: String,
    kms: String,
}

fn file_url(dir: &Path, child: &str) -> Result<String, Failure> {
    let abs = std::path::absolute(dir)
        .map_err(|e| Failure::usage(format!("cannot resolve --local path: {e}")))?;
    Ok(format!(
        "{}{}",
        if child == "dev-master.key" {
            "dev://"
        } else {
            "file://"
        },
        abs.join(child).display()
    ))
}

impl Location {
    fn audit_location(&self) -> Result<String, Failure> {
        match (&self.local, &self.audit) {
            (Some(dir), _) => file_url(dir, "audit"),
            (None, Some(audit)) => Ok(audit.clone()),
            (None, None) => Err(Failure::usage(
                "no audit log location: pass --audit (or set KEYSHRED_AUDIT), or --local DIR",
            )),
        }
    }

    fn resolve(&self) -> Result<Resolved, Failure> {
        if let Some(dir) = &self.local {
            // The layout of Client::local, so the CLI works on its folders.
            return Ok(Resolved {
                key_store: file_url(dir, "store")?,
                audit: file_url(dir, "audit")?,
                kms: file_url(dir, "dev-master.key")?,
            });
        }
        let missing: Vec<&str> = [
            ("--key-store (KEYSHRED_KEY_STORE)", &self.key_store),
            ("--audit (KEYSHRED_AUDIT)", &self.audit),
            ("--kms (KEYSHRED_KMS)", &self.kms),
        ]
        .into_iter()
        .filter(|(_, v)| v.is_none())
        .map(|(name, _)| name)
        .collect();
        if !missing.is_empty() {
            return Err(Failure::usage(format!(
                "missing {}; or use --local DIR for a development store",
                missing.join(", ")
            )));
        }
        Ok(Resolved {
            key_store: self.key_store.clone().unwrap_or_default(),
            audit: self.audit.clone().unwrap_or_default(),
            kms: self.kms.clone().unwrap_or_default(),
        })
    }

    /// The actor for audit entries: --actor, KEYSHRED_ACTOR, or the OS user.
    fn actor(&self) -> Result<String, Failure> {
        if let Some(actor) = self.actor.as_deref().filter(|a| !a.trim().is_empty()) {
            return Ok(actor.to_string());
        }
        ["USER", "USERNAME"]
            .iter()
            .find_map(|v| std::env::var(v).ok().filter(|u| !u.is_empty()))
            .map(|user| format!("cli:{user}"))
            .ok_or_else(|| Failure::usage("no actor: pass --actor (or set KEYSHRED_ACTOR)"))
    }

    fn config(&self) -> Result<(ClientConfig, Resolved), Failure> {
        let r = self.resolve()?;
        let mut config = ClientConfig::new(
            r.key_store.clone(),
            r.audit.clone(),
            r.kms.clone(),
            self.actor()?,
        );
        config.allow_unverified_versioning = self.allow_unverified_versioning;
        Ok((config, r))
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all() // cloud SDKs need timers and I/O
        .build()
        .map_err(|e| Failure::error(format!("cannot start runtime: {e}")))
}

fn sdk(e: Error) -> Failure {
    let code = match e {
        Error::OnLegalHold => EXIT_LEGAL_HOLD,
        Error::AuditIntegrity(_) => EXIT_AUDIT_INTEGRITY,
        _ => 1,
    };
    Failure {
        code,
        message: e.to_string(),
    }
}

/// How the key store's versioning was checked, for the init report.
fn versioning_note(key_store: &str, allowed_unverified: bool) -> &'static str {
    match key_store.split("://").next().unwrap_or("") {
        "file" => "not applicable (local folder: for development, see the threat model)",
        "memory" => "not applicable (in memory)",
        "gs" if allowed_unverified => "cannot be checked on GCS; you confirmed it is off",
        _ => "off (checked)",
    }
}

pub fn init(loc: &Location, shard_count: u32) -> Result<(), Failure> {
    let (mut config, r) = loc.config()?;
    config.shard_count = shard_count;
    let (_, report) = runtime()?.block_on(Client::init(config)).map_err(sdk)?;
    let state = |created: bool| if created { "created" } else { "already exists" };
    println!("key store  {}", r.key_store);
    println!(
        "           {} ({} shards); versioning {}",
        state(report.key_store_created),
        report.shard_count,
        versioning_note(&r.key_store, loc.allow_unverified_versioning)
    );
    println!("audit log  {}", r.audit);
    println!("           {}", state(report.audit_created));
    println!("kms        {}", r.kms);
    println!("           reachable (audit key unwrapped)");
    if report.key_store_created && shard_count != keyshred::store::DEFAULT_SHARD_COUNT {
        println!("note: the shard count is fixed for the life of the store");
    }
    if loc.local.is_none() {
        println!();
        println!("To use this store from other commands and jobs:");
        println!("  export KEYSHRED_KEY_STORE={}", r.key_store);
        println!("  export KEYSHRED_AUDIT={}", r.audit);
        println!("  export KEYSHRED_KMS={}", r.kms);
    }
    Ok(())
}

fn subject_bytes(subject: &str, hex_subject: bool) -> Result<Vec<u8>, Failure> {
    if hex_subject {
        hex::decode(subject).map_err(|_| Failure::usage("--hex: subject is not valid hex"))
    } else {
        Ok(subject.as_bytes().to_vec())
    }
}

/// Ask the operator to retype the subject id. Refuses when not interactive.
fn confirm(subject: &str) -> Result<(), Failure> {
    if !std::io::stdin().is_terminal() {
        return Err(Failure::usage(
            "not running interactively: pass --yes to confirm the erasure",
        ));
    }
    eprintln!(
        "This destroys the key of subject {subject}. Every copy of their protected \
         fields becomes permanently unreadable. This cannot be undone."
    );
    eprint!("Type the subject id again to confirm: ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| Failure::error(format!("cannot read confirmation: {e}")))?;
    if line.trim_end_matches(['\r', '\n']) != subject {
        return Err(Failure::usage(
            "confirmation did not match; nothing was erased",
        ));
    }
    Ok(())
}

pub fn forget(
    loc: &Location,
    subject: &str,
    hex_subject: bool,
    reason: &str,
    yes: bool,
    output: Option<&PathBuf>,
) -> Result<(), Failure> {
    if reason.trim().is_empty() {
        return Err(Failure::usage("--reason must not be empty"));
    }
    let subject_bytes = subject_bytes(subject, hex_subject)?;
    let (config, _) = loc.config()?;
    if let Some(path) = output {
        if path.exists() {
            return Err(Failure::usage(format!("{} already exists", path.display())));
        }
    }
    if !yes {
        confirm(subject)?;
    }
    let rt = runtime()?;
    let client = rt.block_on(Client::open_existing(config)).map_err(sdk)?;
    // Create the output file before the irreversible step, so a bad path
    // fails while nothing has been erased.
    let mut out_file = match output {
        None => None,
        Some(path) => Some(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| Failure::error(format!("cannot create {}: {e}", path.display())))?,
        ),
    };
    let cert = match rt.block_on(client.forget(&subject_bytes, reason)) {
        Ok(cert) => cert,
        Err(e) => {
            if let (Some(path), Some(file)) = (output, out_file.take()) {
                drop(file);
                std::fs::remove_file(path).ok();
            }
            return Err(sdk(e));
        }
    };
    let json = cert.to_json();
    match out_file {
        Some(mut file) => {
            file.write_all(json.as_bytes())
                .and_then(|_| file.write_all(b"\n"))
                .map_err(|e| Failure::error(format!("key destroyed, but writing the certificate failed: {e}; it is also in the audit log at entry {}", cert.audit_seq)))?;
        }
        None => println!("{json}"),
    }
    match cert.outcome {
        ErasureOutcome::KeyDestroyed => eprintln!("key destroyed (audit entry {})", cert.audit_seq),
        ErasureOutcome::NoKeyFound => eprintln!(
            "no key found for this subject: nothing was encrypted for it, or it was already \
             erased (audit entry {})",
            cert.audit_seq
        ),
    }
    if let Some(path) = output {
        eprintln!("certificate written to {}", path.display());
    }
    Ok(())
}

pub fn audit_verify(loc: &Location, json: bool) -> Result<(), Failure> {
    let location = loc.audit_location()?;
    let summary = runtime()?
        .block_on(keyshred::verify_audit(&location))
        .map_err(sdk)?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "location": location,
                "entries": summary.entries,
                "head_hash": summary.head_hash,
                "head_at": summary.head_at,
            })
        );
    } else {
        println!("ok: {} entries, hash chain intact", summary.entries);
        if let (Some(hash), Some(at)) = (&summary.head_hash, &summary.head_at) {
            println!("newest entry {at}, hash {hash}");
            println!("(record this hash elsewhere to detect a later truncation)");
        }
    }
    Ok(())
}

/// Audit actions, as stored and as accepted by `audit export --action`.
pub const ACTIONS: [&str; 6] = [
    "encrypt",
    "decrypt",
    "forget",
    "forget_refused",
    "hold_placed",
    "hold_released",
];

fn describe(hold: &keyshred::LegalHold) -> String {
    format!(
        "\"{}\" (placed by {} at {})",
        hold.reason, hold.actor, hold.placed_at
    )
}

/// An existing client for hold commands, and the subject's current hold.
fn hold_context(
    loc: &Location,
    subject: &[u8],
) -> Result<
    (
        tokio::runtime::Runtime,
        Client,
        String,
        Option<keyshred::LegalHold>,
    ),
    Failure,
> {
    let (config, _) = loc.config()?;
    let rt = runtime()?;
    let client = rt.block_on(Client::open_existing(config)).map_err(sdk)?;
    let hash = client.audit().subject_hash(subject);
    let current = rt.block_on(client.audit().legal_hold(&hash)).map_err(sdk)?;
    Ok((rt, client, hash, current))
}

fn require_reason(reason: &str) -> Result<(), Failure> {
    if reason.trim().is_empty() {
        return Err(Failure::usage("--reason must not be empty"));
    }
    Ok(())
}

pub fn hold_place(
    loc: &Location,
    subject: &str,
    hex_subject: bool,
    reason: &str,
    replace: bool,
) -> Result<(), Failure> {
    require_reason(reason)?;
    let bytes = subject_bytes(subject, hex_subject)?;
    let (rt, client, _, current) = hold_context(loc, &bytes)?;
    match &current {
        Some(h) if h.reason == reason => {
            println!("subject {subject} is already on hold for this reason; nothing changed");
            return Ok(());
        }
        Some(h) if !replace => {
            return Err(Failure::usage(format!(
                "subject {subject} is already on hold: {}. A subject has one hold at a \
                 time: pass --replace to replace it",
                describe(h)
            )));
        }
        _ => {}
    }
    rt.block_on(client.place_legal_hold(&bytes, reason))
        .map_err(sdk)?;
    match current {
        Some(previous) => println!(
            "hold on subject {subject} replaced; previous hold: {}",
            describe(&previous)
        ),
        None => println!("hold placed on subject {subject}; forget will refuse it until released"),
    }
    Ok(())
}

pub fn hold_release(
    loc: &Location,
    subject: &str,
    hex_subject: bool,
    reason: &str,
) -> Result<(), Failure> {
    require_reason(reason)?;
    let bytes = subject_bytes(subject, hex_subject)?;
    let (rt, client, _, current) = hold_context(loc, &bytes)?;
    let released = match current {
        None => false,
        Some(_) => rt
            .block_on(client.release_legal_hold(&bytes, reason))
            .map_err(sdk)?,
    };
    match (released, current) {
        (true, Some(h)) => println!(
            "hold on subject {subject} released; it was {}",
            describe(&h)
        ),
        _ => println!("subject {subject} is not on hold; nothing changed"),
    }
    Ok(())
}

pub fn hold_show(loc: &Location, subject: &str, hex_subject: bool) -> Result<(), Failure> {
    let bytes = subject_bytes(subject, hex_subject)?;
    let (_, _, _, current) = hold_context(loc, &bytes)?;
    match current {
        Some(h) => println!("subject {subject} is on hold: {}", describe(&h)),
        None => println!("subject {subject} is not on hold"),
    }
    Ok(())
}

pub fn audit_export(
    loc: &Location,
    output: Option<&PathBuf>,
    after: Option<u64>,
    actions: &[String],
    unverified: bool,
) -> Result<(), Failure> {
    let location = loc.audit_location()?;
    if let Some(path) = output {
        if path.exists() {
            return Err(Failure::usage(format!("{} already exists", path.display())));
        }
    }
    let rt = runtime()?;
    let (entries, summary) = rt
        .block_on(keyshred::read_audit(&location, !unverified))
        .map_err(sdk)?;
    if unverified {
        // Still say whether the chain is intact, without stopping the export.
        if let Err(e) = rt.block_on(keyshred::verify_audit(&location)) {
            eprintln!("warning: {e}");
        }
    }
    let total = entries.len();
    let selected: Vec<&keyshred::AuditRecord> = entries
        .iter()
        .filter(|e| after.is_none_or(|n| e.seq > n))
        .filter(|e| {
            actions.is_empty()
                || serde_json::to_value(e.action)
                    .ok()
                    .and_then(|v| v.as_str().map(|a| actions.iter().any(|x| x == a)))
                    .unwrap_or(false)
        })
        .collect();

    let mut out: Box<dyn Write> = match output {
        None => Box::new(std::io::BufWriter::new(std::io::stdout().lock())),
        Some(path) => Box::new(std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| Failure::error(format!("cannot create {}: {e}", path.display())))?,
        )),
    };
    let write = |out: &mut Box<dyn Write>| -> std::io::Result<()> {
        for e in &selected {
            serde_json::to_writer(&mut *out, e)?;
            out.write_all(b"\n")?;
        }
        out.flush()
    };
    match write(&mut out) {
        Ok(()) => {}
        // The reader stopped early (for example `| head`): not an error.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
        Err(e) => {
            drop(out);
            if let Some(path) = output {
                std::fs::remove_file(path).ok();
            }
            return Err(Failure::error(format!("export failed: {e}")));
        }
    }
    let check = if summary.is_some() {
        "hash chain verified"
    } else {
        "hash chain NOT verified"
    };
    eprintln!("exported {} of {total} entries ({check})", selected.len());
    if let Some(path) = output {
        eprintln!("written to {}", path.display());
    }
    Ok(())
}
