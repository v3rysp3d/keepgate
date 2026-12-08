//! The keepgate audit log: one JSON object per line, hash-chained.
//!
//! # Format
//!
//! Every record carries a sequence number `seq`, the previous record's hash
//! `prev`, and its own `hash`:
//!
//! ```text
//! hash = SHA-256( prev || canonical JSON of the record without "hash" )
//! ```
//!
//! The first record has `seq` 0 and a `prev` of 64 zeros ([`GENESIS`]). Each
//! line is written in canonical JSON, so a line has exactly one valid byte
//! representation.
//!
//! # What the chain proves
//!
//! [`verify`] recomputes the chain. Editing a record, deleting one from the
//! middle or the start, reordering or duplicating records, or changing any
//! single byte makes verification fail; the property tests in this crate
//! check exactly that.
//!
//! It is tamper-evident, not tamper-proof. Two things are out of reach of a
//! bare hash chain, and keepgate says so rather than implying otherwise:
//!
//! * **Truncating the tail** leaves a shorter log that still verifies. The
//!   defence is an anchor: store the head hash that [`verify`] reports
//!   somewhere the gateway's user cannot rewrite, and compare later.
//! * **Rewriting the whole file** from some point on, recomputing every hash,
//!   also verifies. Signed checkpoints and the same anchor cover this.
//!
//! # Checkpoints
//!
//! A checkpoint record states how many records came before it and the hash
//! of the last of them, and may carry an Ed25519 signature over both.
//! Verifying with the public key ([`verify_with_key`]) requires every
//! checkpoint to be signed by it, so whoever rewrites history needs the
//! signing key too. The key sits on the same machine as the log (a file with
//! mode 0600), so this defeats an attacker who can write the log but not
//! read the key, and nobody else. Records after the last checkpoint are not
//! vouched for by it, and a log truncated back to a checkpoint still
//! verifies.

mod chain;
mod event;
mod log;
mod sign;
mod time;
mod verify;

pub use chain::{Chain, GENESIS, RECORD_VERSION, Receipt};
pub use event::{Action, Event, Finding, Outcome};
pub use log::{AuditError, AuditLog, Checkpoints};
pub use sign::{KeyError, Signer, TrustedKey};
pub use time::rfc3339_millis;
pub use verify::{
    Verified, VerifyError, verify, verify_file, verify_file_with_key, verify_with_key,
};

#[cfg(test)]
mod proptests;
