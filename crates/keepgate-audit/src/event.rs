use keepgate_core::Decision;
use serde::Serialize;

/// What happened, as recorded in the log. Each variant becomes one record
/// whose `kind` field names the variant.
///
/// Payloads are never stored: arguments appear only as a digest. Storing
/// redacted payloads needs the secret detectors, which are a later milestone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// A `tools/call` arrived and the policy decided what to do with it.
    ToolCall {
        /// Who called: the local user and the client's name.
        principal: String,
        /// The upstream server the call was addressed to.
        server: String,
        /// The tool name as the client sent it.
        tool: String,
        /// `sha256:<hex>` of the canonical JSON of the arguments.
        args_digest: String,
        /// The policy's decision.
        decision: Decision,
        /// Ids of the rules that decided. Empty when the default applied.
        rules: Vec<String>,
        /// What the gateway then did.
        action: Action,
        /// Digest of the policy in force.
        policy: String,
    },
    /// The outcome of a call that was forwarded.
    ToolResult {
        /// The upstream server.
        server: String,
        /// The tool name.
        tool: String,
        /// `seq` of the [`Event::ToolCall`] record this completes.
        call_seq: u64,
        /// How the call ended.
        outcome: Outcome,
        /// Size in bytes of the result that was returned to the client.
        bytes: u64,
        /// Milliseconds between forwarding the call and its outcome.
        upstream_ms: u64,
    },
    /// A `tools/list` result passed through and denied tools were removed.
    ToolsList {
        /// Who asked.
        principal: String,
        /// The upstream server.
        server: String,
        /// Number of tools the upstream offered.
        offered: u64,
        /// Names of the tools that were hidden, sorted.
        hidden: Vec<String>,
        /// Digest of the policy in force.
        policy: String,
    },
    /// A checkpoint: a statement that the log held `records` records, ending
    /// in a record with hash `head`, when it was written. Optionally signed.
    Checkpoint {
        /// Number of records before this one.
        records: u64,
        /// Hash of the record before this one.
        head: String,
        /// Public key (hex) the signature was made with.
        #[serde(skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        /// Ed25519 signature (hex) over the records count and head.
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
}

/// What the gateway did with a call after the policy decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Action {
    /// The call was sent to the upstream server.
    Forwarded,
    /// The call was refused and never reached the upstream server.
    Blocked,
}

/// How a forwarded call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Outcome {
    /// The tool returned a result.
    Result,
    /// The tool returned a result marked `isError`.
    ToolError,
    /// The server asked for more input (`input_required`); the call is not
    /// finished.
    InputRequired,
    /// The server answered with a JSON-RPC error.
    ProtocolError,
    /// The server answered with something that is not a tool result. It was
    /// forwarded as received.
    Unrecognised,
    /// The client went away before an answer arrived.
    ClientClosed,
    /// The client cancelled the call before an answer arrived.
    Cancelled,
    /// The upstream server went away before answering.
    UpstreamClosed,
}
