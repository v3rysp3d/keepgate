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
//!   also verifies. Signed checkpoints (planned) and the same anchor cover
//!   this.

mod chain;
mod event;
mod log;
mod time;
mod verify;

pub use chain::{Chain, GENESIS, RECORD_VERSION, Receipt};
pub use event::{Action, Event, Outcome};
pub use log::{AuditError, AuditLog};
pub use verify::{Verified, VerifyError, verify, verify_file};

#[cfg(test)]
mod proptests;
