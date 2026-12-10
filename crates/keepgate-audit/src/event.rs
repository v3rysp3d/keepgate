use keepgate_core::Decision;
use serde::Serialize;

/// What happened, as recorded in the log. Each variant becomes one record
/// whose `kind` field names the variant.
///
/// Payloads are never stored: arguments appear only as a digest, and a
/// finding names the kind of thing found and where, never the text.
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
    /// A human was asked about a call and the request was settled, or an
    /// approval presented with a call was checked.
    Approval {
        /// Who called.
        principal: String,
        /// The upstream server.
        server: String,
        /// The tool name.
        tool: String,
        /// `sha256:<hex>` of the canonical JSON of the arguments.
        args_digest: String,
        /// How the human was reached: `elicitation`, `local`, or
        /// `remembered` when an earlier answer still applied.
        channel: String,
        /// What came of it: `allow_once`, `allow_for`, `deny`, `declined`,
        /// `cancelled`, `timeout`, `unavailable`, or `invalid:<why>` for an
        /// approval that did not verify.
        outcome: String,
        /// Milliseconds between asking and the answer, when keepgate held
        /// the call and so knows.
        #[serde(skip_serializing_if = "Option::is_none")]
        latency_ms: Option<u64>,
        /// Digest of the policy in force.
        policy: String,
    },
    /// The scanners found something, or acted, on text passing through.
    Scan {
        /// The upstream server.
        server: String,
        /// What was scanned: `tool_args`, `tool_result`, `tool_definition`,
        /// `resource`, `prompt`, `error` (a JSON-RPC error from the server),
        /// `notification` or `server_request` (a sampling prompt or an
        /// elicitation).
        surface: String,
        /// The tool, resource or prompt concerned; for a notification or
        /// a request of the server's, its method.
        name: String,
        /// `seq` of the [`Event::ToolCall`] record, for a tool result.
        #[serde(skip_serializing_if = "Option::is_none")]
        call_seq: Option<u64>,
        /// The injection score in thousandths (920 is 0.92), when injection
        /// scanning ran.
        #[serde(skip_serializing_if = "Option::is_none")]
        injection_score: Option<u32>,
        /// What was done: `block`, `strip`, `wrap`, `redact`, `flag`,
        /// `deny`, `ask` or `hide`. Several are joined with `+`.
        action: String,
        /// What was found.
        findings: Vec<Finding>,
    },
    /// A tool's definition was pinned, was found to differ from its pin, or
    /// a difference was accepted.
    Pin {
        /// The upstream server.
        server: String,
        /// The tool name.
        tool: String,
        /// What happened: `pinned` (first sight, trusted), `new` (a tool
        /// with no pin on a server that has pins), `changed` (the
        /// definition is not the pinned one), `approved` (a person accepted
        /// the definition with `keepgate pins approve`), `withdrawn` (a
        /// definition pinned before the classifier had read it was read
        /// and found to be an injection, and its pin was dropped).
        event: String,
        /// `sha256:<hex>` of the definition this record is about.
        definition: String,
        /// The pinned digest it was compared with or replaces, if there was
        /// one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pinned: Option<String>,
        /// What keepgate does about it: `pin`, `block`, `ask`, `warn`,
        /// `approve` or `unpin`.
        action: String,
        /// Digest of the policy in force. Absent on a record written by
        /// `keepgate pins approve` without a policy file.
        #[serde(skip_serializing_if = "Option::is_none")]
        policy: Option<String>,
    },
    /// A `[[limit]]` block acted on a result. (A call refused for its rate
    /// is a `tool_call` record whose rule is `limit:<id>`.)
    Limit {
        /// The upstream server.
        server: String,
        /// The tool name.
        tool: String,
        /// `seq` of the [`Event::ToolCall`] record of the call.
        #[serde(skip_serializing_if = "Option::is_none")]
        call_seq: Option<u64>,
        /// The `id` of the limit block.
        limit: String,
        /// What was done: `truncate` or `deny`.
        action: String,
        /// Size of the result the server returned, in bytes.
        bytes: u64,
        /// The limit it was over, in bytes.
        max: u64,
    },
    /// A call went to a tool that a flagged result had asked for. The
    /// result's text is never recorded: only whose it was and which tool
    /// it named.
    Steered {
        /// The upstream server.
        server: String,
        /// The tool that was called, and was named by the result.
        tool: String,
        /// What the flagged text came from: `tool_result`, `resource` or
        /// `prompt`.
        surface: String,
        /// The tool, resource or prompt whose result it was.
        source: String,
        /// `seq` of the [`Event::ToolCall`] record of the call that got the
        /// result, for a tool result.
        #[serde(skip_serializing_if = "Option::is_none")]
        source_seq: Option<u64>,
        /// What keepgate does about the call: `ask` or `deny`. The
        /// `tool_call` record that follows says how it ended.
        action: String,
        /// Digest of the policy in force.
        policy: String,
    },
    /// A call went to a tool that a `[[flow]]` rule watches, after a call to
    /// a tool the rule names as its source. Neither call's arguments or
    /// result are recorded: only the tools and the source call's `seq`.
    Flow {
        /// The upstream server.
        server: String,
        /// The id of the `[[flow]]` rule.
        rule: String,
        /// The tool whose answer started the window.
        source: String,
        /// `seq` of the [`Event::ToolCall`] record of that call.
        #[serde(skip_serializing_if = "Option::is_none")]
        source_seq: Option<u64>,
        /// The tool that was called now.
        sink: String,
        /// What the rule decided: `ask` or `deny`. The `tool_call` record
        /// that follows says how the call ended.
        action: String,
        /// Digest of the policy in force.
        policy: String,
    },
    /// After the server's first complete tool listing: no tool it lists
    /// carries a label that a `[[flow]]` rule needs, so the rule cannot
    /// apply (usually a typo in a `[[label]]` matcher).
    FlowUnlabelled {
        /// The upstream server.
        server: String,
        /// The id of the `[[flow]]` rule.
        rule: String,
        /// The label no listed tool carries.
        label: String,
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

/// One thing a scanner found. The text itself is never recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// `secret`, `injection` or `oversize`.
    pub kind: String,
    /// The kind of secret (`github-token`) or the rule family
    /// (`instruction-override`).
    #[serde(rename = "type")]
    pub what: String,
    /// Where it was: `/body` for an argument, `content/0` for a result's
    /// first content block, `description` for a tool definition.
    #[serde(rename = "where")]
    pub place: String,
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
    /// A human was asked. The call has not been sent; what happens next is
    /// in a later record.
    Asked,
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
