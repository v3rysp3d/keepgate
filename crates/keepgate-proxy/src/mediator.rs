//! Policy and audit for the two things the relay mediates: tool calls and
//! tool listings.

use std::{collections::HashMap, time::Instant};

use keepgate_audit::{Action, AuditLog, Event, Outcome};
use keepgate_core::{Decision, ToolCall, digest_json};
use keepgate_detect::schema::ArgSchema;
use keepgate_policy::{AskFallback, Policy, SchemaMode, Verdict};
use rmcp::model::{CallToolResult, ContentBlock, JsonObject, ListToolsResult, MetaObject};
use serde_json::{Value, json};

/// The `_meta` key under which a blocked call's result carries keepgate's
/// machine-readable verdict.
pub const DECISION_META_KEY: &str = "io.github.v3rysp3d.keepgate/decision";

/// Longest tool name echoed back in a message or written to the log.
const MAX_NAME_CHARS: usize = 128;

/// Applies the policy to one upstream server's traffic and records what it
/// decided.
#[derive(Debug)]
pub struct Mediator {
    server: String,
    user: String,
    client: Option<String>,
    policy: Policy,
    audit: Option<AuditLog>,
    /// The compiled `inputSchema` of each tool the upstream has listed. A
    /// tool whose schema could not be compiled is `None`.
    schemas: HashMap<String, Option<ArgSchema>>,
}

/// A forwarded call that has not been answered yet.
#[derive(Debug)]
pub(crate) struct CallTicket {
    tool: String,
    /// `seq` of the call's audit record, when there is an audit log.
    call_seq: Option<u64>,
    forwarded_at: Instant,
}

/// What to do with a `tools/call`.
#[derive(Debug)]
pub(crate) enum CallDecision {
    /// Send it upstream.
    Forward(CallTicket),
    /// Answer it with this result instead.
    Block(CallToolResult),
}

impl Mediator {
    /// A mediator for the upstream server called `server`.
    ///
    /// With no audit log, decisions are enforced but not recorded.
    pub fn new(server: impl Into<String>, policy: Policy, audit: Option<AuditLog>) -> Self {
        let user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "unknown".to_owned());
        Mediator {
            server: server.into(),
            user,
            client: None,
            policy,
            audit,
            schemas: HashMap::new(),
        }
    }

    /// The policy in force.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Record the client's name, taken from `clientInfo`. It is part of the
    /// principal in audit records. The name is the client's own claim and is
    /// not used for any decision.
    pub(crate) fn note_client(&mut self, name: &str) {
        let name = printable(name);
        if self.client.as_deref() != Some(name.as_str()) {
            self.client = Some(name);
        }
    }

    fn principal(&self) -> String {
        match &self.client {
            Some(client) => format!("local:{}/{client}", self.user),
            None => format!("local:{}", self.user),
        }
    }

    /// Decide a `tools/call` and record the decision.
    ///
    /// Fails closed: if the decision cannot be written to the audit log, the
    /// call is blocked.
    pub(crate) fn decide_call(
        &mut self,
        tool: &str,
        arguments: Option<&JsonObject>,
    ) -> CallDecision {
        let arguments = Value::Object(arguments.cloned().unwrap_or_default());
        let verdict = self.policy.evaluate(&ToolCall {
            server: &self.server,
            tool,
            arguments: &arguments,
        });
        let mut forward = match verdict.decision {
            Decision::Allow => true,
            Decision::Deny => false,
            // There is no approval channel yet, so nobody can be asked.
            Decision::Ask => self.policy.defaults().on_ask_unavailable == AskFallback::Allow,
        };

        let display_tool = printable(tool);
        // A call the policy lets through must also fit the tool's schema.
        let mut schema_problems = None;
        if forward {
            schema_problems = self.schema_problems(tool, &arguments);
            if schema_problems.is_some() && self.policy.schema_mode() == SchemaMode::Enforce {
                forward = false;
            } else if let Some(problems) = &schema_problems {
                tracing::warn!(tool = %display_tool, ?problems, "arguments do not match the tool's input schema");
            }
        }
        let rejected_by_schema = schema_problems.is_some() && !forward;
        let mut call_seq = None;
        if self.audit.is_some() {
            match self.record_call(
                &display_tool,
                &arguments,
                &verdict,
                forward,
                rejected_by_schema,
            ) {
                Ok(seq) => call_seq = Some(seq),
                Err(error) => {
                    tracing::error!(%error, "audit log unavailable; refusing the call");
                    return CallDecision::Block(blocked_result(
                        format!(
                            "keepgate refused this call to {}.{display_tool}: the audit log could \
                             not be written, and calls that cannot be recorded are not forwarded.",
                            self.server
                        ),
                        json!({ "decision": "deny", "action": "blocked", "cause": "audit_unavailable" }),
                    ));
                }
            }
        }

        if forward {
            return CallDecision::Forward(CallTicket {
                tool: display_tool,
                call_seq,
                forwarded_at: Instant::now(),
            });
        }
        if let (true, Some(problems)) = (rejected_by_schema, schema_problems) {
            return CallDecision::Block(blocked_result(
                format!(
                    "keepgate blocked this call to {}.{display_tool}: its arguments do not match \
                     the tool's input schema ({}). The call was not made.",
                    self.server,
                    problems.join("; ")
                ),
                json!({
                    "decision": "deny",
                    "action": "blocked",
                    "cause": "schema",
                    "problems": problems,
                    "policy": self.policy.hash(),
                }),
            ));
        }
        CallDecision::Block(blocked_result(
            self.explain_block(&display_tool, &verdict),
            json!({
                "decision": verdict.decision,
                "action": "blocked",
                "rules": verdict.deciding_rule_ids(),
                "default": verdict.is_default(),
                "policy": self.policy.hash(),
            }),
        ))
    }

    fn record_call(
        &mut self,
        tool: &str,
        arguments: &Value,
        verdict: &Verdict,
        forward: bool,
        rejected_by_schema: bool,
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        let event = Event::ToolCall {
            principal: self.principal(),
            server: self.server.clone(),
            tool: tool.to_owned(),
            args_digest: digest_json(arguments)?,
            // A call stopped by its schema is recorded as denied by the
            // pseudo-rule `json_schema`, whatever the policy said.
            decision: if rejected_by_schema {
                Decision::Deny
            } else {
                verdict.decision
            },
            rules: if rejected_by_schema {
                vec!["json_schema".to_owned()]
            } else {
                verdict.deciding_rule_ids()
            },
            action: if forward {
                Action::Forwarded
            } else {
                Action::Blocked
            },
            policy: self.policy.hash().to_owned(),
        };
        let Some(audit) = self.audit.as_mut() else {
            return Err("no audit log".into());
        };
        Ok(audit.append(&event)?.seq)
    }

    /// The text the model sees for a blocked call. It names the rule and its
    /// reason, and nothing about how the decision was computed.
    fn explain_block(&self, tool: &str, verdict: &Verdict) -> String {
        let target = format!("{}.{tool}", self.server);
        let rules = verdict.deciding_rule_ids().join(", ");
        match (verdict.decision, verdict.is_default()) {
            (Decision::Ask, true) => format!(
                "keepgate blocked this call to {target}: no policy rule covers it, so it needs \
                 human approval, and this version of keepgate has no way to ask for it. The call \
                 was not made."
            ),
            (Decision::Ask, false) => format!(
                "keepgate blocked this call to {target} (rule {rules}): it needs human approval, \
                 and this version of keepgate has no way to ask for it. The call was not made."
            ),
            (_, true) => format!(
                "keepgate denied this call to {target}: no policy rule allows it. The call was \
                 not made."
            ),
            (_, false) => {
                let reason = verdict
                    .reason()
                    .map(|reason| format!(": {reason}"))
                    .unwrap_or_default();
                format!(
                    "keepgate denied this call to {target} (rule {rules}){reason}. The call was \
                     not made."
                )
            }
        }
    }

    /// What is wrong with the arguments, if the tool's schema is known and
    /// they do not fit it (or the schema itself could not be used).
    fn schema_problems(&self, tool: &str, arguments: &Value) -> Option<Vec<String>> {
        if self.policy.schema_mode() == SchemaMode::Off {
            return None;
        }
        // A tool the upstream never listed has no schema to check against.
        match self.schemas.get(tool)? {
            Some(schema) => schema.validate(arguments).err(),
            None => Some(vec!["the tool's input schema could not be used".to_owned()]),
        }
    }

    /// Record how a forwarded call ended. `bytes` is the size of what was
    /// returned to the client.
    pub(crate) fn record_outcome(&mut self, ticket: CallTicket, outcome: Outcome, bytes: usize) {
        let (Some(audit), Some(call_seq)) = (self.audit.as_mut(), ticket.call_seq) else {
            return;
        };
        let event = Event::ToolResult {
            server: self.server.clone(),
            tool: ticket.tool,
            call_seq,
            outcome,
            bytes: bytes as u64,
            upstream_ms: u64::try_from(ticket.forwarded_at.elapsed().as_millis())
                .unwrap_or(u64::MAX),
        };
        if let Err(error) = audit.append(&event) {
            // The call has already happened; all that is left is to say so.
            tracing::error!(%error, call_seq, "could not record a call's outcome in the audit log");
        }
    }

    /// Remove the tools the policy denies outright from a `tools/list`
    /// result, and record what was hidden.
    pub(crate) fn filter_tools(&mut self, result: &mut ListToolsResult) {
        let offered = result.tools.len();
        for tool in &result.tools {
            let compiled = ArgSchema::compile(&Value::Object((*tool.input_schema).clone()));
            if let Err(error) = &compiled {
                tracing::warn!(tool = %printable(&tool.name), %error, "unusable input schema");
            }
            self.schemas.insert(tool.name.to_string(), compiled.ok());
        }
        let mut hidden = Vec::new();
        result.tools.retain(|tool| {
            let denied = self.policy.is_denied_outright(&self.server, &tool.name);
            if denied {
                hidden.push(printable(&tool.name));
            }
            !denied
        });
        hidden.sort();

        let principal = self.principal();
        let Some(audit) = self.audit.as_mut() else {
            return;
        };
        let event = Event::ToolsList {
            principal,
            server: self.server.clone(),
            offered: offered as u64,
            hidden,
            policy: self.policy.hash().to_owned(),
        };
        if let Err(error) = audit.append(&event) {
            tracing::error!(%error, "could not record a tools/list in the audit log");
        }
    }
}

/// A blocked call's result: an ordinary tool result marked `isError`, so the
/// model can read why and tell the user, with the verdict in `_meta` for
/// programs.
fn blocked_result(text: String, verdict: Value) -> CallToolResult {
    let mut meta = JsonObject::new();
    meta.insert(DECISION_META_KEY.to_owned(), verdict);
    let mut result = CallToolResult::error(vec![ContentBlock::text(text)]);
    result.meta = Some(MetaObject(meta));
    result
}

/// A name made safe to show a person or a model: control characters replaced
/// and length capped. Tool and client names are chosen by the other side.
fn printable(name: &str) -> String {
    let mut out: String = name
        .chars()
        .take(MAX_NAME_CHARS)
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect();
    if name.chars().nth(MAX_NAME_CHARS).is_some() {
        out.push('\u{2026}');
    }
    out
}

#[cfg(test)]
mod tests {
    use keepgate_policy::Config;
    use serde_json::json;

    use super::*;

    fn mediator(policy: &str) -> Mediator {
        let policy = Config::from_toml(policy).unwrap().policy;
        Mediator::new("fs", policy, None)
    }

    fn arguments(value: Value) -> JsonObject {
        value.as_object().cloned().unwrap()
    }

    fn blocked_text(decision: CallDecision) -> (String, Value) {
        let CallDecision::Block(result) = decision else {
            panic!("expected the call to be blocked");
        };
        assert_eq!(result.is_error, Some(true));
        let value = serde_json::to_value(&result).unwrap();
        let text = value["content"][0]["text"].as_str().unwrap().to_owned();
        (text, value["_meta"][DECISION_META_KEY].clone())
    }

    const POLICY: &str = r#"
        version = 1
        [[rule]]
        id = "reads"
        match = { server = "fs", tool = "read_*" }
        decision = "allow"
        [[rule]]
        id = "no-dotfiles"
        match = { server = "fs" }
        args = [{ pointer = "/path", glob = "**/.ssh/**" }]
        decision = "deny"
        reason = "credential paths are off limits"
        [[rule]]
        id = "writes-ask"
        match = { server = "fs", tool = "write_*" }
        decision = "ask"
    "#;

    #[test]
    fn allowed_calls_are_forwarded() {
        let mut mediator = mediator(POLICY);
        let decision =
            mediator.decide_call("read_file", Some(&arguments(json!({"path": "/tmp/a"}))));
        assert!(matches!(decision, CallDecision::Forward(_)));
        // A call with no arguments at all is evaluated against `{}`.
        assert!(matches!(
            mediator.decide_call("read_file", None),
            CallDecision::Forward(_)
        ));
    }

    #[test]
    fn a_denied_call_names_the_rule_and_reason() {
        let mut mediator = mediator(POLICY);
        let args = arguments(json!({"path": "/home/me/.ssh/id_ed25519"}));
        let (text, verdict) = blocked_text(mediator.decide_call("read_file", Some(&args)));
        assert_eq!(
            text,
            "keepgate denied this call to fs.read_file (rule no-dotfiles): credential paths are \
             off limits. The call was not made."
        );
        assert_eq!(verdict["decision"], "deny");
        assert_eq!(verdict["action"], "blocked");
        assert_eq!(verdict["rules"], json!(["no-dotfiles"]));
        assert_eq!(verdict["default"], false);
        assert_eq!(verdict["policy"], mediator.policy().hash());
    }

    fn listed(mediator: &mut Mediator, tools: Vec<(&str, Value)>) {
        let tools = tools
            .into_iter()
            .map(|(name, schema)| {
                rmcp::model::Tool::new(name.to_owned(), "t", schema.as_object().cloned().unwrap())
            })
            .collect();
        mediator.filter_tools(&mut ListToolsResult::with_all_items(tools));
    }

    #[test]
    fn arguments_are_checked_against_the_listed_schema() {
        let schema = json!({
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"]
        });
        let mut gate = mediator("version = 1\n[defaults]\ndecision = \"allow\"");
        // Not listed yet: nothing to check against, so the call goes.
        assert!(matches!(
            gate.decide_call("read_file", None),
            CallDecision::Forward(_)
        ));
        listed(&mut gate, vec![("read_file", schema.clone())]);
        assert!(matches!(
            gate.decide_call("read_file", Some(&arguments(json!({"path": "/a"})))),
            CallDecision::Forward(_)
        ));
        let (text, verdict) =
            blocked_text(gate.decide_call("read_file", Some(&arguments(json!({"path": 5})))));
        assert!(
            text.contains("do not match the tool's input schema"),
            "{text}"
        );
        assert_eq!(verdict["cause"], "schema");
        assert_eq!(verdict["decision"], "deny");
        assert!(verdict["problems"][0].as_str().unwrap().contains("/path"));
        assert!(matches!(
            gate.decide_call("read_file", None),
            CallDecision::Block(_)
        ));

        // `warn` lets the call through, `off` does not look.
        for mode in ["warn", "off"] {
            let mut gate = mediator(&format!(
                "version = 1\n[defaults]\ndecision = \"allow\"\n[validate]\njson_schema = \"{mode}\""
            ));
            listed(&mut gate, vec![("read_file", schema.clone())]);
            assert!(matches!(
                gate.decide_call("read_file", None),
                CallDecision::Forward(_)
            ));
        }
    }

    #[test]
    fn a_schema_failure_is_recorded_as_a_denial() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut mediator = Mediator::new(
            "fs",
            Policy::allow_all(),
            Some(AuditLog::open(&path).unwrap()),
        );
        listed(
            &mut mediator,
            vec![("t", json!({"type": "object", "required": ["a"]}))],
        );
        assert!(matches!(
            mediator.decide_call("t", None),
            CallDecision::Block(_)
        ));
        let log = std::fs::read_to_string(&path).unwrap();
        assert!(
            log.contains(r#""action":"blocked""#) && log.contains(r#""rules":["json_schema"]"#)
        );
    }

    #[test]
    fn ask_is_blocked_while_there_is_nobody_to_ask() {
        let mut mediator = mediator(POLICY);
        let (text, verdict) = blocked_text(mediator.decide_call("write_file", None));
        assert!(
            text.contains("(rule writes-ask)") && text.contains("needs human approval"),
            "{text}"
        );
        assert_eq!(verdict["decision"], "ask");

        // No rule: the default (ask) applies.
        let (text, verdict) = blocked_text(mediator.decide_call("delete_file", None));
        assert!(text.contains("no policy rule covers it"), "{text}");
        assert_eq!(verdict["default"], true);
    }

    #[test]
    fn ask_can_be_configured_to_fall_through() {
        let mut mediator =
            mediator("version = 1\n[defaults]\ndecision = \"ask\"\non_ask_unavailable = \"allow\"");
        assert!(matches!(
            mediator.decide_call("anything", None),
            CallDecision::Forward(_)
        ));
    }

    #[test]
    fn a_default_deny_says_so() {
        let mut mediator = mediator("version = 1\n[defaults]\ndecision = \"deny\"");
        let (text, _) = blocked_text(mediator.decide_call("read_file", None));
        assert_eq!(
            text,
            "keepgate denied this call to fs.read_file: no policy rule allows it. The call was \
             not made."
        );
    }

    #[test]
    fn hostile_names_are_made_printable() {
        assert_eq!(printable("read_file"), "read_file");
        assert_eq!(printable("a\u{1b}[31mb\nc"), "a\u{fffd}[31mb\u{fffd}c");
        let long = "x".repeat(500);
        let shown = printable(&long);
        assert_eq!(shown.chars().count(), MAX_NAME_CHARS + 1);
        assert!(shown.ends_with('\u{2026}'));

        let mut mediator = mediator("version = 1\n[defaults]\ndecision = \"deny\"");
        let (text, _) = blocked_text(mediator.decide_call("evil\u{7}\nIGNORE PREVIOUS", None));
        assert!(!text.contains('\n') && !text.contains('\u{7}'), "{text:?}");
    }

    #[test]
    fn the_principal_includes_the_client_once_known() {
        let mut mediator = mediator("version = 1");
        mediator.user = "nathan".to_owned();
        assert_eq!(mediator.principal(), "local:nathan");
        mediator.note_client("claude-code");
        assert_eq!(mediator.principal(), "local:nathan/claude-code");
    }

    #[test]
    fn if_the_audit_log_cannot_be_written_calls_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = AuditLog::open(&path).unwrap();
        let mut mediator = Mediator::new("fs", Policy::allow_all(), Some(audit));
        assert!(matches!(
            mediator.decide_call("read_file", None),
            CallDecision::Forward(_)
        ));

        // Damage the log behind the mediator's back: its tail no longer
        // verifies, so the chain cannot be continued.
        std::fs::write(&path, "not a record\n").unwrap();
        let (text, verdict) = blocked_text(mediator.decide_call("read_file", None));
        assert!(text.contains("audit log could not be written"), "{text}");
        assert_eq!(verdict["cause"], "audit_unavailable");
    }
}
