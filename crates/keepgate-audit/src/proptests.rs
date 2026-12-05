//! Property tests for tamper evidence.

use std::{
    io::BufReader,
    time::{Duration, UNIX_EPOCH},
};

use keepgate_core::Decision;
use proptest::prelude::*;

use crate::{Action, Chain, Event, Outcome, Signer, TrustedKey, verify, verify_with_key};

fn arb_event() -> impl Strategy<Value = Event> {
    let name = "[a-z_]{1,8}";
    prop_oneof![
        (
            name,
            name,
            // Names an attacker could choose: quotes, escapes, control
            // characters and non-ASCII text all have to survive the chain.
            "[a-z_\"\\\\\u{1b}\n\u{e9}\u{4e2d}]{0,10}",
            prop::sample::select(&[Decision::Allow, Decision::Ask, Decision::Deny][..]),
            prop::collection::vec(name, 0..3),
            any::<bool>(),
        )
            .prop_map(|(principal, server, tool, decision, rules, forwarded)| {
                Event::ToolCall {
                    principal,
                    server,
                    args_digest: format!("sha256:{}", keepgate_core::sha256_hex(&tool)),
                    tool,
                    decision,
                    rules,
                    action: if forwarded {
                        Action::Forwarded
                    } else {
                        Action::Blocked
                    },
                    policy: "sha256:77aa".to_owned(),
                }
            }),
        (name, name, any::<u32>(), any::<u32>(), any::<u16>()).prop_map(
            |(server, tool, call_seq, bytes, upstream_ms)| Event::ToolResult {
                server,
                tool,
                call_seq: u64::from(call_seq),
                outcome: Outcome::Result,
                bytes: u64::from(bytes),
                upstream_ms: u64::from(upstream_ms),
            }
        ),
        (name, name, prop::collection::vec(name, 0..3)).prop_map(|(principal, server, hidden)| {
            Event::ToolsList {
                principal,
                server,
                offered: 10,
                hidden,
                policy: "sha256:77aa".to_owned(),
            }
        }),
    ]
}

/// A valid log of at least `min` records, as its lines (without newlines).
fn arb_log(min: usize) -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(arb_event(), min..8).prop_map(|events| {
        let mut chain = Chain::new();
        events
            .iter()
            .enumerate()
            .map(|(index, event)| {
                let at = UNIX_EPOCH + Duration::from_millis(1_800_000_000_000 + index as u64 * 37);
                chain.seal(event, at).expect("events serialise").0
            })
            .collect()
    })
}

fn join(lines: &[String]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|line| format!("{line}\n").into_bytes())
        .collect()
}

fn verifies(log: &[u8]) -> bool {
    verify(BufReader::new(log)).is_ok()
}

proptest! {
    #[test]
    fn an_untouched_log_verifies(lines in arb_log(0)) {
        let verified = verify(BufReader::new(join(&lines).as_slice())).unwrap();
        prop_assert_eq!(verified.records, lines.len() as u64);
    }

    /// Changing any one byte, anywhere, to any other value is detected.
    #[test]
    fn any_single_byte_change_is_detected(
        lines in arb_log(1),
        position in any::<prop::sample::Index>(),
        replacement in any::<u8>(),
    ) {
        let mut log = join(&lines);
        let position = position.index(log.len());
        prop_assume!(log[position] != replacement);
        log[position] = replacement;
        prop_assert!(!verifies(&log));
    }

    /// Removing any one byte is detected.
    #[test]
    fn any_single_byte_deletion_is_detected(
        lines in arb_log(1),
        position in any::<prop::sample::Index>(),
    ) {
        let mut log = join(&lines);
        let position = position.index(log.len());
        log.remove(position);
        prop_assert!(!verifies(&log));
    }

    /// Inserting any one byte is detected.
    #[test]
    fn any_single_byte_insertion_is_detected(
        lines in arb_log(1),
        position in any::<prop::sample::Index>(),
        inserted in any::<u8>(),
    ) {
        let mut log = join(&lines);
        let position = position.index(log.len() + 1);
        log.insert(position, inserted);
        prop_assert!(!verifies(&log));
    }

    /// Deleting any record other than the last is detected. (Deleting the
    /// last is tail truncation, which needs an anchor; see the crate docs.)
    #[test]
    fn deleting_a_record_is_detected(
        lines in arb_log(2),
        victim in any::<prop::sample::Index>(),
    ) {
        let mut lines = lines;
        let victim = victim.index(lines.len() - 1);
        lines.remove(victim);
        prop_assert!(!verifies(&join(&lines)));
    }

    /// Swapping any two records is detected.
    #[test]
    fn reordering_records_is_detected(
        lines in arb_log(2),
        a in any::<prop::sample::Index>(),
        b in any::<prop::sample::Index>(),
    ) {
        let mut lines = lines;
        let (a, b) = (a.index(lines.len()), b.index(lines.len()));
        prop_assume!(a != b);
        lines.swap(a, b);
        prop_assert!(!verifies(&join(&lines)));
    }

    /// Repeating any record is detected.
    #[test]
    fn duplicating_a_record_is_detected(
        lines in arb_log(1),
        victim in any::<prop::sample::Index>(),
    ) {
        let mut lines = lines;
        let victim = victim.index(lines.len());
        lines.insert(victim, lines[victim].clone());
        prop_assert!(!verifies(&join(&lines)));
    }
}

/// A log of `events` in which a checkpoint, signed with `signer`, follows
/// every `every` events and ends the log.
fn log_with_checkpoints(events: &[Event], every: usize, signer: &Signer) -> Vec<String> {
    let mut chain = Chain::new();
    let mut lines = Vec::new();
    let at = |index: usize| UNIX_EPOCH + Duration::from_millis(1_800_000_000_000 + index as u64);
    let checkpoint = |chain: &mut Chain, lines: &mut Vec<String>| {
        let (records, head) = (chain.next_seq(), chain.head().to_owned());
        let event = Event::Checkpoint {
            key: Some(signer.public_key()),
            signature: Some(signer.sign(&crate::sign::checkpoint_message(records, &head))),
            records,
            head,
        };
        lines.push(chain.seal(&event, at(lines.len())).unwrap().0);
    };
    for (index, event) in events.iter().enumerate() {
        lines.push(chain.seal(event, at(lines.len())).unwrap().0);
        if (index + 1) % every == 0 {
            checkpoint(&mut chain, &mut lines);
        }
    }
    checkpoint(&mut chain, &mut lines);
    lines
}

proptest! {
    /// With signed checkpoints and the trusted key, any single-byte change
    /// is still detected, and an untouched log passes.
    #[test]
    fn checkpointed_logs_detect_byte_changes(
        events in prop::collection::vec(arb_event(), 1..8),
        every in 1usize..4,
        position in any::<prop::sample::Index>(),
        replacement in any::<u8>(),
    ) {
        let signer = Signer::generate().unwrap();
        let trusted = TrustedKey::from_hex(&signer.public_key()).unwrap();
        let lines = log_with_checkpoints(&events, every, &signer);
        let mut log = join(&lines);

        let verified = verify_with_key(BufReader::new(log.as_slice()), Some(&trusted)).unwrap();
        prop_assert_eq!(verified.records, lines.len() as u64);
        prop_assert_eq!(verified.signatures_checked, verified.checkpoints);
        prop_assert_eq!(verified.after_last_checkpoint, 0);

        let position = position.index(log.len());
        prop_assume!(log[position] != replacement);
        log[position] = replacement;
        prop_assert!(verify_with_key(BufReader::new(log.as_slice()), Some(&trusted)).is_err());
    }

    /// A whole log rewritten from scratch, with every hash recomputed and
    /// checkpoints signed by some other key, fails against the trusted key.
    #[test]
    fn a_rewritten_log_fails_without_the_key(
        events in prop::collection::vec(arb_event(), 1..8),
        every in 1usize..4,
    ) {
        let real = Signer::generate().unwrap();
        let forger = Signer::generate().unwrap();
        let trusted = TrustedKey::from_hex(&real.public_key()).unwrap();
        let forged = join(&log_with_checkpoints(&events, every, &forger));
        // The forgery is a perfectly good chain...
        prop_assert!(verify(BufReader::new(forged.as_slice())).is_ok());
        // ...but not one the real key signed.
        prop_assert!(verify_with_key(BufReader::new(forged.as_slice()), Some(&trusted)).is_err());
    }

    /// Removing a checkpoint record from the middle is detected.
    #[test]
    fn removing_a_checkpoint_is_detected(
        events in prop::collection::vec(arb_event(), 2..8),
    ) {
        let signer = Signer::generate().unwrap();
        let mut lines = log_with_checkpoints(&events, 1, &signer);
        // Every second record is a checkpoint; remove the first.
        lines.remove(1);
        prop_assert!(!verifies(&join(&lines)));
    }
}
