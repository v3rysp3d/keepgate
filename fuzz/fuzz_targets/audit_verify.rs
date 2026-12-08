//! `keepgate audit verify`, and opening a log to append to it, on
//! arbitrary bytes.
//!
//! Random bytes almost never get past the first record's hash, so the
//! input is used twice: as it is, and "resealed": each line that is a JSON
//! object is given the sequence number, `prev` and `hash` a real record at
//! that place would have (unless the first byte says to leave one of them
//! alone), which lets the fuzzer reach the checks behind the hash: the
//! version, the chain, checkpoints and their signatures.
//!
//! Beyond not panicking:
//! - a log that verifies has as many records as it has lines, and its head
//!   is the last record's hash;
//! - verifying with a key never accepts more than verifying without one;
//! - a log that verifies can be opened and appended to, and still verifies
//!   afterwards with one record more: the verifier and the writer agree on
//!   what a log is;
//! - opening never panics, whatever the file holds.

#![no_main]

use std::io::Write as _;

use keepgate_audit::{AuditLog, Event, GENESIS, TrustedKey, verify, verify_with_key};
use keepgate_core::{canonical_json, sha256_hex};
use keepgate_fuzz::split_selector;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// A fixed public key (32 bytes of hex): any valid one will do, since no
/// input can carry a signature it made.
const KEY: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";

/// Rewrite `bytes` as a log whose hashes are right.
fn reseal(bytes: &[u8], selector: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut head = GENESIS.to_owned();
    let mut seq = 0u64;
    for line in bytes.split(|byte| *byte == b'\n') {
        let Ok(Value::Object(mut record)) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        record.remove("hash");
        if selector & 0x02 == 0 || !record.contains_key("v") {
            record.insert("v".to_owned(), 1.into());
        }
        if selector & 0x04 == 0 || !record.contains_key("seq") {
            record.insert("seq".to_owned(), seq.into());
        }
        if selector & 0x08 == 0 || !record.contains_key("prev") {
            record.insert("prev".to_owned(), head.clone().into());
        }
        if record.get("kind").and_then(Value::as_str) == Some("checkpoint") && selector & 0x10 == 0
        {
            record.insert("records".to_owned(), seq.into());
            record.insert("head".to_owned(), head.clone().into());
        }
        let prev = record
            .get("prev")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let Ok(body) = canonical_json(&record) else {
            continue;
        };
        let hash = sha256_hex(format!("{prev}{body}"));
        record.insert("hash".to_owned(), hash.clone().into());
        let Ok(sealed) = canonical_json(&record) else {
            continue;
        };
        out.extend_from_slice(sealed.as_bytes());
        out.push(b'\n');
        head = hash;
        seq += 1;
    }
    out
}

fn check(log: &[u8], key: &TrustedKey) {
    let plain = verify(log);
    let keyed = verify_with_key(log, Some(key));
    assert!(
        plain.is_ok() || keyed.is_err(),
        "a key made verification accept more"
    );

    let directory = tempfile::tempdir().expect("a temporary directory");
    let path = directory.path().join("audit.jsonl");
    std::fs::File::create(&path)
        .and_then(|mut file| file.write_all(log))
        .expect("the log is written");
    let opened = AuditLog::open(&path);

    let Ok(verified) = plain else {
        // A log that does not verify may or may not open (only its last
        // record is checked then), but must not panic. If it opens,
        // appending must not panic either.
        if let Ok(mut opened) = opened {
            let _ = opened.append(&Event::Checkpoint {
                records: 0,
                head: String::new(),
                key: None,
                signature: None,
            });
        }
        return;
    };
    let lines = log.iter().filter(|byte| **byte == b'\n').count() as u64;
    assert_eq!(verified.records, lines, "records and lines disagree");
    assert!(verified.checkpoints <= verified.records);
    assert!(verified.after_last_checkpoint <= verified.records);
    if lines == 0 {
        assert_eq!(verified.head, GENESIS);
    } else {
        let last = log[..log.len() - 1]
            .rsplit(|byte| *byte == b'\n')
            .next()
            .expect("a last line");
        let last: Value = serde_json::from_slice(last).expect("a verified record is JSON");
        assert_eq!(last["hash"], verified.head.as_str());
    }

    let mut opened = opened.expect("a log that verifies can be opened");
    let receipt = opened
        .append(&Event::ToolsList {
            principal: "fuzz".to_owned(),
            server: "fuzz".to_owned(),
            offered: 0,
            hidden: Vec::new(),
            policy: String::new(),
        })
        .expect("and appended to");
    assert_eq!(receipt.seq, verified.records);
    drop(opened);
    let longer = std::fs::read(&path).expect("the log is read back");
    let after = verify(longer.as_slice()).expect("a verified log still verifies after an append");
    assert_eq!(after.records, verified.records + 1);
    assert_eq!(after.head, receipt.hash);
}

fuzz_target!(|data: &[u8]| {
    let (selector, rest) = split_selector(data);
    let key = TrustedKey::from_hex(KEY).expect("the fixed key is a key");
    let _ = TrustedKey::from_hex(&String::from_utf8_lossy(rest));
    if selector & 0x01 == 0 {
        check(rest, &key);
    } else {
        check(&reseal(rest, selector), &key);
    }
});
