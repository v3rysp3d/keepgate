use std::time::SystemTime;

use keepgate_core::{canonical_json, sha256_hex};
use serde_json::{Map, Value};

use crate::{Event, time::rfc3339_millis};

/// The `prev` of the first record: 64 zeros.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The record format version written to the `v` field.
pub const RECORD_VERSION: u64 = 1;

/// The fields every record has, which an event may not use.
const ENVELOPE_FIELDS: [&str; 6] = ["v", "seq", "ts", "prev", "hash", "observe"];

/// The position of a hash chain: the next sequence number and the hash of
/// the last record. Pure state, no I/O; [`crate::AuditLog`] puts it on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    next_seq: u64,
    head: String,
}

/// Proof of an appended record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The record's sequence number.
    pub seq: u64,
    /// The record's hash, which is the new head of the chain.
    pub hash: String,
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

impl Chain {
    /// An empty chain.
    pub fn new() -> Self {
        Chain {
            next_seq: 0,
            head: GENESIS.to_owned(),
        }
    }

    /// Continue a chain whose last record had this sequence number and hash.
    ///
    /// The highest sequence number there is (`u64::MAX`) is never given to a
    /// record. A chain resumed at or beside it is full: see
    /// [`Chain::is_full`].
    pub fn resume(last_seq: u64, head: String) -> Self {
        Chain {
            // The sequence number comes from a file. A log cannot get this
            // long by being written, but a record can claim anything.
            next_seq: last_seq.saturating_add(1),
            head,
        }
    }

    /// Whether the chain has run out of sequence numbers, so that nothing
    /// more can be sealed onto it.
    pub fn is_full(&self) -> bool {
        self.next_seq == u64::MAX
    }

    /// The hash of the last record, or [`GENESIS`] for an empty chain.
    pub fn head(&self) -> &str {
        &self.head
    }

    /// The sequence number the next record will get.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Turn an event into the next record. Returns the line to write (without
    /// its newline) and advances the chain.
    pub fn seal(
        &mut self,
        event: &Event,
        at: SystemTime,
    ) -> Result<(String, Receipt), serde_json::Error> {
        self.seal_marked(event, at, false)
    }

    /// Like [`Chain::seal`]. With `observe`, the record also carries
    /// `"observe": true`: it was written by a gateway that was deciding and
    /// not enforcing, so what it says was done is what would have been.
    pub fn seal_marked(
        &mut self,
        event: &Event,
        at: SystemTime,
        observe: bool,
    ) -> Result<(String, Receipt), serde_json::Error> {
        if self.is_full() {
            return Err(serde::ser::Error::custom(
                "the chain has run out of sequence numbers",
            ));
        }
        let Value::Object(mut record) = serde_json::to_value(event)? else {
            unreachable!("every Event variant serialises as an object");
        };
        debug_assert!(
            ENVELOPE_FIELDS
                .iter()
                .all(|field| !record.contains_key(*field)),
            "an event field collides with the record envelope"
        );
        record.insert("v".to_owned(), RECORD_VERSION.into());
        record.insert("seq".to_owned(), self.next_seq.into());
        record.insert("ts".to_owned(), rfc3339_millis(at).into());
        record.insert("prev".to_owned(), self.head.clone().into());
        if observe {
            record.insert("observe".to_owned(), true.into());
        }

        let hash = record_hash(&self.head, &record)?;
        record.insert("hash".to_owned(), hash.clone().into());
        let line = canonical_json(&record)?;

        let receipt = Receipt {
            seq: self.next_seq,
            hash: hash.clone(),
        };
        self.next_seq += 1;
        self.head = hash;
        Ok((line, receipt))
    }
}

/// `SHA-256(prev || canonical JSON of the record without "hash")`, in hex.
/// `record` must not contain a `hash` field.
pub(crate) fn record_hash(
    prev: &str,
    record: &Map<String, Value>,
) -> Result<String, serde_json::Error> {
    let mut preimage = String::from(prev);
    preimage.push_str(&canonical_json(record)?);
    Ok(sha256_hex(preimage))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use keepgate_core::Decision;

    use super::*;
    use crate::{Action, Outcome};

    fn at(millis: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(1_801_620_847_193 + millis)
    }

    /// The exact bytes of the format. If this test changes, the audit format
    /// changed, and logs written by earlier versions no longer verify. The
    /// expected hash was computed independently (Python `hashlib` over `prev`
    /// followed by the sorted-key compact JSON), not copied from the output.
    #[test]
    fn record_format_is_stable() {
        let mut chain = Chain::new();
        let (first, receipt) = chain
            .seal(
                &Event::ToolCall {
                    principal: "local:nathan/claude-code".to_owned(),
                    server: "fs".to_owned(),
                    tool: "read_file".to_owned(),
                    args_digest: "sha256:9f2c".to_owned(),
                    decision: Decision::Deny,
                    rules: vec!["fs-never-dotfiles".to_owned()],
                    action: Action::Blocked,
                    policy: "sha256:77aa".to_owned(),
                },
                at(0),
            )
            .unwrap();
        assert_eq!(
            first,
            concat!(
                r#"{"action":"blocked","args_digest":"sha256:9f2c","decision":"deny","#,
                r#""hash":"8e609aa1e7752e86aa5ba2d1ab1e2c80104f1c2270185ae9b6d92abebd1bcd00","#,
                r#""kind":"tool_call","policy":"sha256:77aa","#,
                r#""prev":"0000000000000000000000000000000000000000000000000000000000000000","#,
                r#""principal":"local:nathan/claude-code","rules":["fs-never-dotfiles"],"seq":0,"#,
                r#""server":"fs","tool":"read_file","ts":"2027-02-03T02:14:07.193Z","v":1}"#,
            )
        );
        assert_eq!(receipt.seq, 0);
        assert_eq!(chain.head(), receipt.hash);

        let (second, receipt) = chain
            .seal(
                &Event::ToolResult {
                    server: "fs".to_owned(),
                    tool: "list_dir".to_owned(),
                    call_seq: 0,
                    outcome: Outcome::Result,
                    bytes: 912,
                    upstream_ms: 318,
                },
                at(318),
            )
            .unwrap();
        assert!(second.contains(&format!(
            r#""prev":"{}""#,
            &first[first.find("\"hash\":\"").unwrap() + 8..][..64]
        )));
        assert!(second.contains(r#""kind":"tool_result""#) && second.contains(r#""seq":1"#));
        assert_eq!(receipt.seq, 1);
        assert_eq!(chain.next_seq(), 2);
    }

    #[test]
    fn hash_covers_prev_and_content() {
        let event = Event::ToolsList {
            principal: "p".to_owned(),
            server: "s".to_owned(),
            offered: 3,
            hidden: vec!["x".to_owned()],
            policy: "sha256:00".to_owned(),
        };
        let (_, a) = Chain::new().seal(&event, at(0)).unwrap();
        let (_, same) = Chain::new().seal(&event, at(0)).unwrap();
        let (_, later) = Chain::new().seal(&event, at(1)).unwrap();
        let (_, other_prev) = Chain::resume(41, "ab".repeat(32))
            .seal(&event, at(0))
            .unwrap();
        assert_eq!(a.hash, same.hash);
        assert_ne!(a.hash, later.hash);
        assert_ne!(a.hash, other_prev.hash);
        assert_eq!(other_prev.seq, 42);
    }

    /// Found by the `audit_verify` fuzz target: a last record claiming the
    /// highest sequence number made resuming overflow.
    #[test]
    fn a_chain_resumed_at_the_last_sequence_number_is_full_and_does_not_overflow() {
        let event = Event::ToolsList {
            principal: "p".to_owned(),
            server: "s".to_owned(),
            offered: 0,
            hidden: Vec::new(),
            policy: "sha256:00".to_owned(),
        };
        for last in [u64::MAX, u64::MAX - 1] {
            let mut chain = Chain::resume(last, "ab".repeat(32));
            assert!(chain.is_full());
            assert!(chain.seal(&event, at(0)).is_err());
            assert_eq!(
                chain.head(),
                "ab".repeat(32),
                "a failed seal moved the chain"
            );
        }
        // The last number that is used, and then no more.
        let mut chain = Chain::resume(u64::MAX - 2, "ab".repeat(32));
        assert!(!chain.is_full());
        let (_, receipt) = chain.seal(&event, at(0)).unwrap();
        assert_eq!(receipt.seq, u64::MAX - 1);
        assert!(chain.is_full());
        assert!(chain.seal(&event, at(1)).is_err());
    }
}
