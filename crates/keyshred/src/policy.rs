// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Policies: which column identifies the subject and which columns to encrypt.
//!
//! ```yaml
//! version: 1
//! tables:
//!   customers:
//!     subject: customer_id
//!     encrypt: [email, phone, full_name, address]
//! ```

use crate::Error;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Column-name tokens that indicate PCI DSS sensitive authentication data,
/// which must never be stored after authorisation, even encrypted
/// (PCI DSS 3.3.1).
const SAD_TOKENS: &[&str] = &[
    "cvv",
    "cvv2",
    "cvc",
    "cvc2",
    "cav2",
    "cid",
    "csc",
    "cvn",
    "pin",
    "pinblock",
    "track",
    "track1",
    "track2",
    "trackdata",
    "magstripe",
    "icc",
    "emv",
];
/// Joined forms that are SAD even without separators (e.g. `card_verification_code`).
const SAD_PHRASES: &[&str] = &[
    "cardverification",
    "securitycode",
    "pinblock",
    "trackdata",
    "magneticstripe",
];

/// A validated policy for one or more tables.
#[derive(Clone, Debug)]
pub struct Policy {
    tables: BTreeMap<String, TablePolicy>,
}

/// The policy for one table.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablePolicy {
    /// Column holding the data subject's id (for example `customer_id`). Stays
    /// in the clear.
    pub subject: String,
    /// Columns to encrypt with the subject's key.
    pub encrypt: Vec<String>,
    /// Column names that look like card security data but are not (for
    /// example `pin_code` meaning a postcode). Each one is a deliberate,
    /// reviewed exception to the sensitive-authentication-data check.
    #[serde(default)]
    pub not_sensitive_authentication_data: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    tables: BTreeMap<String, TablePolicy>,
}

impl Policy {
    /// Parse and validate a policy from YAML text.
    pub fn from_yaml(text: &str) -> Result<Self, Error> {
        let file: PolicyFile = serde_saphyr::from_str(text)
            .map_err(|e| Error::Policy(format!("invalid policy YAML: {e}")))?;
        if file.version != 1 {
            return Err(Error::Policy(format!(
                "unsupported policy version {}; expected 1",
                file.version
            )));
        }
        Self::from_tables(file.tables)
    }

    /// Read, parse and validate a policy file.
    pub fn from_yaml_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path.as_ref())
            .map_err(|e| Error::Policy(format!("cannot read policy file: {e}")))?;
        Self::from_yaml(&text)
    }

    /// Build and validate a policy in code.
    pub fn from_tables(tables: BTreeMap<String, TablePolicy>) -> Result<Self, Error> {
        if tables.is_empty() {
            return Err(Error::Policy("policy has no tables".into()));
        }
        for (name, t) in &tables {
            validate_table(name, t)?;
        }
        Ok(Policy { tables })
    }

    /// The policy for `table`, or an error if the policy does not cover it.
    pub fn table(&self, table: &str) -> Result<&TablePolicy, Error> {
        self.tables
            .get(table)
            .ok_or_else(|| Error::Policy(format!("policy has no entry for table '{table}'")))
    }

    /// Names of all tables in the policy.
    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        self.tables.keys().map(String::as_str)
    }
}

fn validate_table(name: &str, t: &TablePolicy) -> Result<(), Error> {
    let err = |msg: String| Err(Error::Policy(format!("table '{name}': {msg}")));
    if name.is_empty() {
        return Err(Error::Policy("table name must not be empty".into()));
    }
    if t.subject.is_empty() {
        return err("subject column must not be empty".into());
    }
    if t.encrypt.is_empty() {
        return err("no columns to encrypt".into());
    }
    let mut seen = BTreeSet::new();
    for col in &t.encrypt {
        if col.is_empty() {
            return err("empty column name in encrypt".into());
        }
        if !seen.insert(col) {
            return err(format!("column '{col}' is listed twice"));
        }
        if *col == t.subject {
            return err(format!(
                "subject column '{col}' cannot be encrypted: it is needed to find the key"
            ));
        }
        if looks_like_sad(col) && !t.not_sensitive_authentication_data.contains(col) {
            return err(format!(
                "column '{col}' looks like card sensitive authentication data (CVV2/CVC2, \
                 PIN, PIN block or track data). PCI DSS 3.3.1 forbids storing it after \
                 authorisation, even encrypted. Do not store it. If the name is a false \
                 match, list it under not_sensitive_authentication_data after review."
            ));
        }
    }
    Ok(())
}

/// Whether a column name looks like sensitive authentication data.
pub fn looks_like_sad(column: &str) -> bool {
    let lower = column.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let joined: String = tokens.concat();
    tokens.iter().any(|t| SAD_TOKENS.contains(t)) || SAD_PHRASES.iter().any(|p| joined.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_policy() {
        let p = Policy::from_yaml(
            "version: 1\ntables:\n  customers:\n    subject: customer_id\n    encrypt: [email, phone]\n",
        )
        .unwrap();
        let t = p.table("customers").unwrap();
        assert_eq!(t.subject, "customer_id");
        assert_eq!(t.encrypt, vec!["email", "phone"]);
        assert!(p.table("orders").is_err());
    }

    #[test]
    fn rejects_bad_policies() {
        for (yaml, why) in [
            ("version: 2\ntables: {}\n", "version"),
            ("version: 1\ntables: {}\n", "no tables"),
            (
                "version: 1\ntables:\n  t:\n    subject: id\n    encrypt: []\n",
                "nothing to encrypt",
            ),
            (
                "version: 1\ntables:\n  t:\n    subject: id\n    encrypt: [id]\n",
                "subject encrypted",
            ),
            (
                "version: 1\ntables:\n  t:\n    subject: id\n    encrypt: [a, a]\n",
                "duplicate",
            ),
            (
                "version: 1\ntables:\n  t:\n    subject: id\n    encrypt: [a]\n    extra: 1\n",
                "unknown key",
            ),
        ] {
            assert!(Policy::from_yaml(yaml).is_err(), "{why}");
        }
    }

    #[test]
    fn refuses_sensitive_authentication_data() {
        for col in [
            "cvv",
            "card_cvc2",
            "PIN",
            "pin_block",
            "track2_data",
            "CardVerificationCode",
        ] {
            let yaml =
                format!("version: 1\ntables:\n  cards:\n    subject: id\n    encrypt: [{col}]\n");
            let err = Policy::from_yaml(&yaml).unwrap_err().to_string();
            assert!(err.contains("PCI DSS 3.3.1"), "{col}: {err}");
        }
        for col in [
            "shipping_address",
            "spinner",
            "email",
            "pan",
            "card_number",
            "tracking_id",
        ] {
            assert!(!looks_like_sad(col), "{col} is not SAD");
        }
        let reviewed = "version: 1\ntables:\n  people:\n    subject: id\n    encrypt: [pin_code]\n    not_sensitive_authentication_data: [pin_code]\n";
        assert!(Policy::from_yaml(reviewed).is_ok());
    }
}
