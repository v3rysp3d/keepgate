//! The part of keepgate that speaks MCP.
//!
//! All use of [`rmcp`], the official Rust SDK, is in this crate, so an SDK
//! change touches one place.
//!
//! # Design: a typed relay, not a second client and server
//!
//! In wrap mode keepgate sits between one client and one server. It does not
//! terminate the protocol: the client and the server still negotiate with
//! each other, and keepgate relays their messages. That is what [`Relay`]
//! does, on top of two `rmcp` transports.
//!
//! * **Typed, not byte-for-byte.** Every message is parsed into `rmcp`'s
//!   model types and serialised again. What is forwarded is exactly what was
//!   inspected, so the gateway and the client cannot disagree about what a
//!   message says. The price is that fields the model types do not carry are
//!   dropped.
//! * **Complete.** Every message in both directions goes through one loop:
//!   requests, responses, notifications, and requests the server makes of the
//!   client. Nothing bypasses it, in either protocol era, because the relay
//!   does not need to know which era is in use.
//! * **Mediated where it matters.** `tools/call` requests are put to the
//!   pins, the policy, the scanners and the rate limits before they are
//!   forwarded; their results are capped in size and scanned; `tools/list`
//!   results are compared with the pinned definitions and have denied,
//!   poisoned and changed tools removed; resources and prompts are scanned,
//!   and so is the other text a server writes for a model or a person: its
//!   JSON-RPC errors, its log and progress notifications, and the sampling
//!   prompts and elicitations it asks the client to show. The result of a
//!   task is mediated as the result of the call the task stands for. A
//!   request whose id is already in use is refused, so an answer is only
//!   ever the answer to one request. Everything else is forwarded as it
//!   is. [`Mediator`] holds that logic and writes the audit log.
//!
//! Gateway mode, with several upstream servers behind one endpoint, will need
//! keepgate to terminate the protocol and merge catalogues; that is a later
//! milestone and a different type.

mod approval;
mod flow;
mod limits;
mod local;
mod mediator;
mod pins;
mod probe;
mod relay;
mod scan;
mod wrap;

pub use approval::printable;
pub use local::{LocalAnswer, LocalApprovals, LocalError, PendingApproval};
pub use mediator::{CatalogPins, DECISION_META_KEY, Mediator, pin_catalog};
pub use pins::{
    Approved, MAX_KEPT_WINDOWS, MAX_TOOLS_PER_SERVER, PINS_FILE, PinEntry, PinError, PinStore,
    Recorded, Sighting, SightingState, StoredReading, definition, definition_digest,
    describe_change,
};
pub use probe::{ProbeError, list_server_tools};
pub use relay::{ClosedBy, Relay, RelayError};
pub use wrap::{WrapError, relay_streams, run_wrapped};
