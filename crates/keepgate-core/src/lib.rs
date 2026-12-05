//! Shared plain-data types for keepgate.
//!
//! This crate does no I/O and knows nothing about the MCP SDK. Everything in
//! it is plain data so that the policy engine and the audit log can be unit
//! tested, property tested and fuzzed without starting a process.

mod canonical;
mod decision;
mod judgement;

pub use canonical::{canonical_json, digest_json, sha256_hex};
pub use decision::Decision;
pub use judgement::Judgement;

/// One `tools/call` as the pipeline sees it.
///
/// `arguments` is the JSON object the client sent. A call without arguments is
/// represented as an empty object, so a JSON Pointer of `""` always resolves.
#[derive(Debug, Clone, Copy)]
pub struct ToolCall<'a> {
    /// Name of the upstream server the call is addressed to.
    pub server: &'a str,
    /// Tool name exactly as the client sent it.
    pub tool: &'a str,
    /// The call's arguments object.
    pub arguments: &'a serde_json::Value,
}
