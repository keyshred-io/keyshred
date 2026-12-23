// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! keyshred: command-line tool for KeyShred operators.
//!
//! `init` creates and checks a key store and audit log, `forget` erases a
//! data subject and prints the erasure certificate, `hold` places, releases
//! and shows legal holds, and `audit verify` and `audit export` check and
//! export the audit log. `version`, `selftest` and `dev-key` help with
//! development.

#![forbid(unsafe_code)]

mod ops;
mod selftest;

use clap::{Args, Parser, Subcommand};
use keyshred_core::{Dek, FORMAT_VERSION};
use rand_core::{OsRng, RngCore};
use std::path::PathBuf;
use std::process::ExitCode;

const EXIT_CODES: &str = "\
Exit codes:
  0  success
  1  error
  2  usage error, confirmation refused, or a hold id reused with another reason
  3  forget refused: the subject is on legal hold
  4  audit log integrity check failed (verify, export)
  5  bulk hold: some subjects failed or conflict; the rest succeeded";

#[derive(Parser)]
#[command(
    name = "keyshred",
    version,
    about = "Crypto-shredding for the lakehouse",
    after_help = EXIT_CODES
)]
struct Cli {
    #[command(flatten)]
    location: Location,
    #[command(subcommand)]
    command: Command,
}

/// Where the key store, audit log and KMS are. Flags override environment
/// variables.
#[derive(Args)]
pub struct Location {
    /// Key-store location: s3://bucket/prefix, gs://..., az://..., file:///path
    #[arg(long, env = "KEYSHRED_KEY_STORE", global = true, value_name = "URL")]
    key_store: Option<String>,
    /// Audit-log location (must differ from the key store)
    #[arg(long, env = "KEYSHRED_AUDIT", global = true, value_name = "URL")]
    audit: Option<String>,
    /// KMS: aws-kms://<key ARN>, or dev:///path/to/key (development only)
    #[arg(long, env = "KEYSHRED_KMS", global = true, value_name = "URL")]
    kms: Option<String>,
    /// Use a local development folder (as created by Client.local) instead
    /// of the three URLs
    #[arg(long, env = "KEYSHRED_LOCAL", global = true, value_name = "DIR",
          conflicts_with_all = ["key_store", "audit", "kms"])]
    local: Option<PathBuf>,
    /// Who is acting, recorded in the audit log [default: cli:<OS user>]
    #[arg(long, env = "KEYSHRED_ACTOR", global = true)]
    actor: Option<String>,
    /// Confirm that versioning is off where KeyShred cannot check it (GCS)
    #[arg(long, env = "KEYSHRED_ALLOW_UNVERIFIED_VERSIONING", global = true)]
    allow_unverified_versioning: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Create the key store and audit log if missing, and check storage and KMS
    ///
    /// Safe to run again: existing stores are checked, never replaced.
    Init {
        /// Number of key-store shards, fixed for the life of the store
        #[arg(long, default_value_t = keyshred::store::DEFAULT_SHARD_COUNT)]
        shard_count: u32,
    },
    /// Erase a data subject by destroying their key; prints the certificate
    ///
    /// Checks for a legal hold, destroys the key, writes an audit entry and
    /// prints the erasure certificate (JSON) on standard output. Asks for
    /// confirmation unless --yes is given; refuses to run unattended without
    /// it.
    Forget {
        /// The subject id, as in the subject column (for example 4711)
        subject: String,
        /// Why: an erasure-request reference, recorded in the audit log
        #[arg(long)]
        reason: String,
        /// The subject id is hex (for binary subject columns)
        #[arg(long)]
        hex: bool,
        /// Do not ask for confirmation
        #[arg(long, short = 'y')]
        yes: bool,
        /// Write the certificate to this new file instead of standard output
        #[arg(long, short = 'o', value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Legal holds: keep a subject's data while a legal matter is open
    Hold {
        #[command(subcommand)]
        command: HoldCommand,
    },
    /// Audit-log commands
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Print version and encryption format information
    Version,
    /// Check this build against the shared encryption test vectors
    Selftest,
    /// Generate a random DEK and key id (for local development only)
    DevKey,
}

/// A subject id as written in the subject column, or hex with --hex.
#[derive(Args)]
struct Subject {
    /// The subject id, as in the subject column (for example 4711)
    subject: String,
    /// The subject id is hex (for binary subject columns)
    #[arg(long)]
    hex: bool,
}

/// One subject, or many from a file, for hold place and release.
#[derive(Args)]
struct Subjects {
    /// The subject id, as in the subject column (for example 4711)
    #[arg(required_unless_present = "from_file")]
    subject: Option<String>,
    /// Read subject ids from a file instead, one per line ("-" for standard
    /// input). Only line endings are removed; blank lines are skipped
    #[arg(long, value_name = "FILE", conflicts_with = "subject")]
    from_file: Option<PathBuf>,
    /// The subject ids are hex (for binary subject columns)
    #[arg(long)]
    hex: bool,
}

#[derive(Subcommand)]
enum HoldCommand {
    /// Place a legal hold: forget refuses the subject while it has any hold
    ///
    /// A subject can have several holds, one per legal matter, each released
    /// separately. With --from-file, the hold is placed on every subject in
    /// the file; running the same command again completes a partial run.
    /// Hold ids and reasons are logged in the clear: use a matter reference,
    /// never a person's name.
    Place {
        #[command(flatten)]
        subjects: Subjects,
        /// Hold id: the legal matter's reference (for example L-17)
        #[arg(long = "id", value_name = "HOLD_ID")]
        hold_id: String,
        /// Why the data must be kept
        #[arg(long)]
        reason: String,
    },
    /// Release one legal hold; the subject's other holds stay in force
    ///
    /// With --from-file, the hold is released on every subject in the file.
    Release {
        #[command(flatten)]
        subjects: Subjects,
        /// Hold id to release
        #[arg(long = "id", value_name = "HOLD_ID")]
        hold_id: String,
        /// Why the hold ends (for example "L-17 closed")
        #[arg(long)]
        reason: String,
    },
    /// List a subject's legal holds
    Show {
        #[command(flatten)]
        subject: Subject,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Check the audit log's hash chain
    ///
    /// Needs read access to the audit log only: no KMS and no key store.
    Verify {
        /// Print the result as JSON (for monitoring)
        #[arg(long)]
        json: bool,
    },
    /// Export audit entries as JSON Lines (one entry per line)
    ///
    /// Checks the hash chain first and exports nothing if it is broken.
    /// Needs read access to the audit log only. Entries contain no subject
    /// ids, only pseudonymous subject hashes.
    Export {
        /// Write to this new file instead of standard output
        #[arg(long, short = 'o', value_name = "FILE")]
        output: Option<PathBuf>,
        /// Only entries after this sequence number (for incremental exports)
        #[arg(long, value_name = "SEQ")]
        after: Option<u64>,
        /// Only these actions (repeat, or separate with commas)
        #[arg(long, value_delimiter = ',', value_parser = clap::builder::PossibleValuesParser::new(ops::ACTIONS))]
        action: Vec<String>,
        /// Export even if the hash chain is broken (to investigate a damaged log)
        #[arg(long)]
        unverified: bool,
    },
}

/// A failed command: exit code and message.
pub struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn error(message: impl Into<String>) -> Self {
        Failure {
            code: 1,
            message: message.into(),
        }
    }
    fn usage(message: impl Into<String>) -> Self {
        Failure {
            code: 2,
            message: message.into(),
        }
    }
}

fn run(cli: Cli) -> Result<(), Failure> {
    let loc = &cli.location;
    match &cli.command {
        Command::Init { shard_count } => ops::init(loc, *shard_count),
        Command::Forget {
            subject,
            reason,
            hex,
            yes,
            output,
        } => ops::forget(loc, subject, *hex, reason, *yes, output.as_ref()),
        Command::Hold { command } => match command {
            HoldCommand::Place {
                subjects,
                hold_id,
                reason,
            } => match (&subjects.subject, &subjects.from_file) {
                (Some(one), _) => ops::hold_place(loc, one, subjects.hex, hold_id, reason),
                (None, Some(file)) => {
                    ops::hold_bulk(loc, file, subjects.hex, hold_id, reason, true)
                }
                (None, None) => Err(Failure::usage("give a subject or --from-file")),
            },
            HoldCommand::Release {
                subjects,
                hold_id,
                reason,
            } => match (&subjects.subject, &subjects.from_file) {
                (Some(one), _) => ops::hold_release(loc, one, subjects.hex, hold_id, reason),
                (None, Some(file)) => {
                    ops::hold_bulk(loc, file, subjects.hex, hold_id, reason, false)
                }
                (None, None) => Err(Failure::usage("give a subject or --from-file")),
            },
            HoldCommand::Show { subject } => ops::hold_show(loc, &subject.subject, subject.hex),
        },
        Command::Audit {
            command: AuditCommand::Verify { json },
        } => ops::audit_verify(loc, *json),
        Command::Audit {
            command:
                AuditCommand::Export {
                    output,
                    after,
                    action,
                    unverified,
                },
        } => ops::audit_export(loc, output.as_ref(), *after, action, *unverified),
        Command::Version => {
            println!(
                "keyshred {} (encryption format v{FORMAT_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        Command::Selftest => {
            let n = selftest::run().map_err(|e| Failure::error(format!("selftest failed: {e}")))?;
            println!("ok: {n} test vectors passed");
            Ok(())
        }
        Command::DevKey => {
            let dek = Dek::generate().map_err(|e| Failure::error(e.to_string()))?;
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            eprintln!("Development only: never store real keys in plain text.");
            println!("dek    {}", hex::encode(dek.as_bytes()));
            println!("key_id {}", hex::encode(id));
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("error: {}", f.message);
            ExitCode::from(f.code)
        }
    }
}
