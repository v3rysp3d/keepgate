use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use keepgate_core::canonical_json;
use serde_json::Value;

use crate::chain::{GENESIS, RECORD_VERSION, record_hash};

/// A log that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Number of records in the log.
    pub records: u64,
    /// Hash of the last record, or [`GENESIS`] for an empty log. Store this
    /// somewhere the gateway's user cannot rewrite to detect truncation.
    pub head: String,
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
    Ok(CheckedRecord { seq, prev, hash })
}

/// Verify a whole log: every record is intact, and the records form one
/// unbroken chain from sequence number 0.
pub fn verify(mut reader: impl BufRead) -> Result<Verified, VerifyError> {
    let mut head = GENESIS.to_owned();
    let mut records = 0u64;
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
        head = record.hash;
        records += 1;
    }
    Ok(Verified { records, head })
}

/// Verify the log at `path`.
pub fn verify_file(path: &Path) -> Result<Verified, VerifyError> {
    verify(BufReader::new(File::open(path)?))
}
