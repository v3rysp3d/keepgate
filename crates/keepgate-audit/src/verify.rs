use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use keepgate_core::canonical_json;
use serde_json::Value;

use crate::{
    chain::{GENESIS, RECORD_VERSION, record_hash},
    sign::{TrustedKey, checkpoint_message},
};

/// A log that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Number of records in the log.
    pub records: u64,
    /// Hash of the last record, or [`GENESIS`] for an empty log. Store this
    /// somewhere the gateway's user cannot rewrite to detect truncation.
    pub head: String,
    /// Number of checkpoint records.
    pub checkpoints: u64,
    /// How many of them carry a signature that was checked against the
    /// trusted key. Zero when no key was given.
    pub signatures_checked: u64,
    /// Public keys (hex) that signed checkpoints, in order of first
    /// appearance. These are the log's own claims: compare them with a key
    /// you know, or pass that key to verification.
    pub keys_seen: Vec<String>,
    /// Records after the last checkpoint, which no checkpoint vouches for.
    pub after_last_checkpoint: u64,
}

/// Why a log failed verification.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// The log could not be read.
    #[error("cannot read audit log: {0}")]
    Io(#[from] std::io::Error),
    /// A record is damaged or out of place. `line` counts from 1.
    #[error("audit log line {line}: {problem}")]
    Record {
        /// The line the problem was found on.
        line: u64,
        /// What is wrong with it.
        problem: String,
    },
}

/// A parsed record that is internally consistent: canonical, the right
/// version, and with a `hash` that matches its content.
pub(crate) struct CheckedRecord {
    pub(crate) seq: u64,
    pub(crate) prev: String,
    pub(crate) hash: String,
    checkpoint: Option<Checkpoint>,
}

/// The claims of a checkpoint record.
struct Checkpoint {
    records: u64,
    head: String,
    key: Option<String>,
    signature: Option<String>,
}

/// Check one line on its own, without reference to its neighbours.
pub(crate) fn check_line(line: &[u8]) -> Result<CheckedRecord, String> {
    let text = std::str::from_utf8(line).map_err(|_| "not valid UTF-8".to_owned())?;
    let value: Value = serde_json::from_str(text).map_err(|e| format!("not valid JSON: {e}"))?;
    let Value::Object(mut record) = value else {
        return Err("not a JSON object".to_owned());
    };
    // Each record has exactly one valid spelling. Without this, whitespace or
    // an equivalent escape could change the bytes and leave the hash intact.
    let canonical = canonical_json(&record).map_err(|e| format!("cannot canonicalise: {e}"))?;
    if canonical != text {
        return Err("record is not in canonical form".to_owned());
    }

    match record.get("v").and_then(Value::as_u64) {
        Some(RECORD_VERSION) => {}
        Some(other) => return Err(format!("unsupported record version {other}")),
        None => return Err("missing record version `v`".to_owned()),
    }
    let seq = record
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or("missing sequence number `seq`")?;
    let prev = record
        .get("prev")
        .and_then(Value::as_str)
        .ok_or("missing `prev`")?
        .to_owned();
    let Some(Value::String(hash)) = record.remove("hash") else {
        return Err("missing `hash`".to_owned());
    };

    let expected = record_hash(&prev, &record).map_err(|e| format!("cannot hash: {e}"))?;
    if expected != hash {
        return Err("hash does not match the record's content".to_owned());
    }
    let checkpoint = if record.get("kind").and_then(Value::as_str) == Some("checkpoint") {
        let text = |name: &str| record.get(name).and_then(Value::as_str).map(str::to_owned);
        Some(Checkpoint {
            records: record
                .get("records")
                .and_then(Value::as_u64)
                .ok_or("checkpoint without `records`")?,
            head: text("head").ok_or("checkpoint without `head`")?,
            key: text("key"),
            signature: text("signature"),
        })
    } else {
        None
    };
    Ok(CheckedRecord {
        seq,
        prev,
        hash,
        checkpoint,
    })
}

/// Verify a whole log: every record is intact, and the records form one
/// unbroken chain from sequence number 0. Checkpoints are checked for
/// consistency with the chain; their signatures are not checked (see
/// [`verify_with_key`]).
pub fn verify(reader: impl BufRead) -> Result<Verified, VerifyError> {
    verify_with_key(reader, None)
}

/// [`verify`], and with a trusted public key also require every checkpoint
/// to carry a valid signature made with that key. A checkpoint that is
/// unsigned, or signed by another key, fails verification: an attacker who
/// rewrites the log without the key cannot produce checkpoints that pass.
pub fn verify_with_key(
    mut reader: impl BufRead,
    trusted: Option<&TrustedKey>,
) -> Result<Verified, VerifyError> {
    let mut head = GENESIS.to_owned();
    let mut records = 0u64;
    let mut checkpoints = 0u64;
    let mut signatures_checked = 0u64;
    let mut keys_seen: Vec<String> = Vec::new();
    let mut after_last_checkpoint = 0u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let number = records + 1;
        let fail = |problem: String| VerifyError::Record {
            line: number,
            problem,
        };
        let Some(body) = line.strip_suffix(b"\n") else {
            return Err(fail(
                "the log ends in a partial record (no trailing newline)".to_owned(),
            ));
        };
        let record = check_line(body).map_err(fail)?;
        if record.seq != records {
            return Err(fail(format!(
                "sequence number is {} where {records} was expected: records are missing, \
                 duplicated or out of order",
                record.seq
            )));
        }
        if record.prev != head {
            return Err(fail(
                "`prev` does not match the previous record's hash: the chain is broken".to_owned(),
            ));
        }
        if let Some(checkpoint) = &record.checkpoint {
            if checkpoint.records != record.seq || checkpoint.head != record.prev {
                return Err(fail(
                    "checkpoint does not describe the log it sits in".to_owned(),
                ));
            }
            checkpoints += 1;
            after_last_checkpoint = 0;
            if let Some(key) = &checkpoint.key
                && !keys_seen.contains(key)
            {
                keys_seen.push(key.clone());
            }
            if let Some(trusted) = trusted {
                let message = checkpoint_message(checkpoint.records, &checkpoint.head);
                let signed_by_trusted = checkpoint.key.as_deref()
                    == Some(trusted.to_hex().as_str())
                    && checkpoint
                        .signature
                        .as_deref()
                        .is_some_and(|signature| trusted.verify(&message, signature));
                if !signed_by_trusted {
                    return Err(fail(
                        "checkpoint is not signed by the trusted key".to_owned(),
                    ));
                }
                signatures_checked += 1;
            }
        } else {
            after_last_checkpoint += 1;
        }
        head = record.hash;
        records += 1;
    }
    Ok(Verified {
        records,
        head,
        checkpoints,
        signatures_checked,
        keys_seen,
        after_last_checkpoint,
    })
}

/// Verify the log at `path`.
pub fn verify_file(path: &Path) -> Result<Verified, VerifyError> {
    verify(BufReader::new(File::open(path)?))
}

/// Verify the log at `path`, checking checkpoint signatures against `trusted`.
pub fn verify_file_with_key(
    path: &Path,
    trusted: Option<&TrustedKey>,
) -> Result<Verified, VerifyError> {
    verify_with_key(BufReader::new(File::open(path)?), trusted)
}
