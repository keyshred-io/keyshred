//! keyshred: command-line tool for KeyShred.
//!
//! Early development: today it can print its version, check the encryption
//! format against the shared test vectors, and generate a development key.
//! Key-service commands (init, forget, audit) come next.

use clap::{Parser, Subcommand};
use keyshred_core::{decrypt, encrypt_with_nonce, Context, Dek, KeyId, FORMAT_VERSION};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "keyshred",
    version,
    about = "Crypto-shredding for DuckDB and the lakehouse"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print version and encryption format information
    Version,
    /// Check this build against the shared encryption test vectors
    Selftest,
    /// Generate a random DEK and key id (for local development only)
    DevKey,
}

#[derive(Deserialize)]
struct Doc {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    description: String,
    dek: String,
    key_id: String,
    nonce: String,
    table: String,
    column: String,
    subject_id: String,
    plaintext_hex: String,
    ciphertext: String,
}

const VECTORS: &str = include_str!("../../../testdata/vectors.json");

fn selftest() -> Result<usize, String> {
    let doc: Doc = serde_json::from_str(VECTORS).map_err(|e| e.to_string())?;
    for v in &doc.vectors {
        let fail = |what: &str| format!("{what}: {}", v.description);
        let dek: [u8; 32] = hex::decode(&v.dek)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| fail("bad dek"))?;
        let id: [u8; 16] = hex::decode(&v.key_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| fail("bad key id"))?;
        let nonce: [u8; 12] = hex::decode(&v.nonce)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| fail("bad nonce"))?;
        let pt = hex::decode(&v.plaintext_hex).map_err(|_| fail("bad plaintext"))?;
        let expected = hex::decode(&v.ciphertext).map_err(|_| fail("bad ciphertext"))?;
        let dek = Dek::from_bytes(dek);
        let ctx = Context {
            table: v.table.as_bytes(),
            column: v.column.as_bytes(),
            subject_id: v.subject_id.as_bytes(),
        };
        if encrypt_with_nonce(&dek, &KeyId(id), &ctx, &pt, &nonce) != expected {
            return Err(fail("encryption mismatch"));
        }
        if decrypt(&dek, &ctx, &expected).map_err(|e| fail(&e.to_string()))? != pt {
            return Err(fail("decryption mismatch"));
        }
    }
    Ok(doc.vectors.len())
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Version => {
            println!(
                "keyshred {} (encryption format v{FORMAT_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        Command::Selftest => match selftest() {
            Ok(n) => {
                println!("ok: {n} test vectors passed");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("selftest failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::DevKey => {
            let dek = match Dek::generate() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            eprintln!("Development only: never store real keys in plain text.");
            println!("dek    {}", hex::encode(dek.as_bytes()));
            println!("key_id {}", hex::encode(id));
            ExitCode::SUCCESS
        }
    }
}
