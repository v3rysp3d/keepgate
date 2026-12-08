//! The whole relay on arbitrary bytes from both sides: the stdio framing
//! (newline-delimited JSON), the decoding of each line into a JSON-RPC
//! message, and everything the relay and the mediator then do with it.
//!
//! Input: one byte that picks the gateway's configuration, then chunks
//! separated by the byte 0xFF (which no UTF-8 text holds), written in turn
//! as the client and as the server.
//!
//! Beyond not panicking and not hanging:
//! - everything the relay writes, to either side, is a line holding one
//!   JSON-RPC 2.0 object, whatever it was sent;
//! - nothing reaches the server as a `tools/call`, a `resources/read` or a
//!   `prompts/get` unless the gateway read it as one: what it could not
//!   inspect, it does not forward. So a forwarded call has a name that is
//!   a string and arguments that are an object;
//! - forwarding those requests is stable: the ones the relay passed on, fed
//!   to a second relay as the client's bytes, are passed on byte for byte
//!   the same. What was inspected is what a second reader sees, and decode
//!   and encode round-trip on the relay's own output. (A method keepgate
//!   does not mediate is passed on as free-form JSON, and may be read more
//!   strictly the second time; those are left out of the comparison.)
//! - under a policy, no call the policy denies reaches the server: not a
//!   tool denied by name, not arguments a wildcard rule denies, not an
//!   argument value that holds a secret;
//! - a server's request to send the user to a URL reaches the client only
//!   if the URL is https, or http on this machine: as a request of its
//!   own, inside a request for input in answer to any request, in the
//!   state of a task, or in an error;
//! - the audit log written while hostile peers were talking verifies.

#![no_main]

use std::sync::LazyLock;

use keepgate_audit::{AuditLog, verify_file};
use keepgate_detect::secrets::SecretScanner;
use keepgate_fuzz::{KNOWN_SECRET, Side, exchange, messages, policy, split_selector, strings};
use keepgate_policy::Policy;
use keepgate_proxy::Mediator;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// A policy with most of the machinery on: a default of `ask`, rules with
/// argument matchers, scanning, pins and limits.
const GUARDED: &str = r#"
version = 1
[defaults]
decision = "ask"
on_ask_unavailable = "deny"
[approvals]
channels = ["elicitation"]
[scan.injection]
tool_definitions = "block"
results = "wrap"
[scan.secrets]
arguments = "deny"
results = "redact"
[pins]
mode = "enforce"
on_first_seen = "trust"
on_change = "block"
[[limit]]
rate = "3/min"
burst = 2
max_result = "1KiB"
on_oversize = "truncate"
[[rule]]
id = "reads"
match = { tool = ["read_*", "get_*", "list_*", "echo"] }
decision = "allow"
[[rule]]
id = "inside"
match = { tool = "read_*" }
unless = [{ pointer = "/path", path_within = ["/srv/project"] }]
decision = "deny"
[[rule]]
id = "steps"
match = { tool = "*" }
args = [{ pointer = "/steps/*/type", in = ["shell"] }]
decision = "deny"
[[rule]]
id = "never"
match = { tool = "delete_*" }
decision = "deny"
"#;

/// Scanning that strips at low thresholds and cuts what is over the scan
/// limit, secrets redacted in arguments, pins that ask, and results that
/// are refused when too large.
const STRICT: &str = r#"
version = 1
[defaults]
decision = "allow"
[scan.injection]
tool_definitions = "block"
results = "strip"
block_threshold = 0.6
flag_threshold = 0.3
oversize = "truncate"
max_scan_bytes = "1KiB"
[scan.secrets]
arguments = "redact"
results = "redact"
[pins]
mode = "enforce"
on_first_seen = "ask"
on_change = "ask"
[[limit]]
max_result = "2KiB"
on_oversize = "deny"
[[rule]]
id = "never"
match = { tool = "delete_*" }
decision = "deny"
"#;

const MEDIATED: [&str; 4] = ["tools/call", "tools/list", "resources/read", "prompts/get"];

fn script(rest: &[u8]) -> Vec<(Side, &[u8])> {
    rest.split(|byte| *byte == 0xff)
        .enumerate()
        .map(|(index, chunk)| {
            let side = if index % 2 == 0 {
                Side::Client
            } else {
                Side::Server
            };
            (side, chunk)
        })
        .collect()
}

fn known() -> Vec<(String, String)> {
    vec![("FUZZ_SECRET".to_owned(), KNOWN_SECRET.to_owned())]
}

fn is_mediated(message: &Value) -> bool {
    message["method"]
        .as_str()
        .is_some_and(|method| MEDIATED.contains(&method))
}

/// Every mediated request the server was sent has the shape the gateway
/// reads it in. Returns the calls among them.
fn inspected(to_server: &[Value]) -> Vec<&Value> {
    let mut calls = Vec::new();
    for message in to_server.iter().filter(|message| is_mediated(message)) {
        assert!(
            message.get("id").is_some(),
            "a notification named for a mediated request went on: {message}"
        );
        let params = &message["params"];
        match message["method"].as_str() {
            Some("tools/call") => {
                assert!(
                    params["name"].is_string(),
                    "a call went on that the gateway could not have read: {message}"
                );
                assert!(
                    matches!(params.get("arguments"), None | Some(Value::Object(_))),
                    "a call went on with arguments that are not an object: {message}"
                );
                calls.push(message);
            }
            Some("resources/read") => assert!(params["uri"].is_string(), "{message}"),
            Some("prompts/get") => assert!(params["name"].is_string(), "{message}"),
            _ => {}
        }
    }
    calls
}

/// Whether a URL the server wants the user sent to is plainly one the
/// gateway refuses: plain http to a host that is not this machine.
/// Deliberately cruder than the gateway's own check; it only has to say
/// yes to what is certainly not allowed.
fn plainly_refused_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && host.bytes().any(|b| b.is_ascii_alphabetic())
        && host != "localhost"
}

fuzz_target!(|data: &[u8]| {
    static SCANNER: LazyLock<SecretScanner> =
        LazyLock::new(|| SecretScanner::new([("FUZZ_SECRET", KNOWN_SECRET)]));
    let (selector, rest) = split_selector(data);
    let script = script(rest);
    match selector % 4 {
        0 => {
            // No policy, no scanning: only the framing and the relay.
            let out = exchange(Mediator::new("fuzz", Policy::allow_all(), None), &script);
            messages(&out.to_client);
            inspected(&messages(&out.to_server));

            // The client's bytes alone, then the relay's own output again.
            let client: Vec<u8> = script
                .iter()
                .filter(|(side, _)| *side == Side::Client)
                .flat_map(|(_, chunk)| chunk.iter().copied())
                .collect();
            let once = exchange(
                Mediator::new("fuzz", Policy::allow_all(), None),
                &[(Side::Client, &client)],
            );
            let twice = exchange(
                Mediator::new("fuzz", Policy::allow_all(), None),
                &[(Side::Client, &once.to_server)],
            );
            let mediated = |stream: &[u8]| -> Vec<String> {
                messages(stream)
                    .iter()
                    .filter(|message| is_mediated(message))
                    .map(Value::to_string)
                    .collect()
            };
            assert_eq!(
                mediated(&twice.to_server),
                mediated(&once.to_server),
                "forwarding its own output, the relay changed it"
            );
        }
        variant => {
            let directory = tempfile::tempdir().expect("a temporary directory");
            let path = directory.path().join("audit.jsonl");
            let audit = AuditLog::open(&path).expect("a new audit log opens");
            let text = if variant == 2 { STRICT } else { GUARDED };
            let observing = variant == 3;
            let mut mediator =
                Mediator::new("fuzz", policy(text), Some(audit)).with_known_secrets(known());
            if observing {
                mediator = mediator.observing();
            }
            let out = exchange(mediator, &script);
            let to_client = messages(&out.to_client);
            let to_server = messages(&out.to_server);
            verify_file(&path).expect("the audit log the gateway wrote verifies");
            if observing {
                // Observe mode forwards everything, and says so.
                return;
            }

            for call in inspected(&to_server) {
                let name = call["params"]["name"].as_str().unwrap_or_default();
                assert!(
                    !name.starts_with("delete_"),
                    "a call the policy denies by name went on: {call}"
                );
                let arguments = &call["params"]["arguments"];
                if variant == 1 {
                    let shell = arguments["steps"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|step| step["type"] == "shell");
                    assert!(!shell, "a call a wildcard rule denies went on: {call}");
                }
                // Denied in one policy, replaced in the other: either way no
                // argument value that reaches the server holds a secret.
                let mut values = Vec::new();
                strings(arguments, &mut values);
                for value in values {
                    assert!(
                        SCANNER.find(value, true).is_empty(),
                        "a secret went to the server in an argument: {call}"
                    );
                }
            }

            for request in &to_client {
                if request["method"] == "elicitation/create" && request["params"]["mode"] == "url" {
                    let url = request["params"]["url"].as_str().unwrap_or_default();
                    assert!(
                        !plainly_refused_url(url),
                        "the client was sent a plain-http URL to show the user: {request}"
                    );
                }
                // The same request, carried in a result that says it asks
                // for input (whatever it answers, and whether or not the
                // gateway could read it as one), or in an error.
                let asks = request["result"]["resultType"] == "input_required"
                    || request["result"]["status"] == "input_required";
                let carried = request["result"]["inputRequests"]
                    .as_object()
                    .filter(|_| asks)
                    .into_iter()
                    .flat_map(|requests| requests.values())
                    .map(|carried| &carried["params"])
                    .chain(
                        request["error"]["data"]["elicitations"]
                            .as_array()
                            .into_iter()
                            .flatten(),
                    );
                for elicitation in carried {
                    let url = elicitation["url"].as_str().unwrap_or_default();
                    assert!(
                        !plainly_refused_url(url),
                        "the client was sent a plain-http URL to show the user: {request}"
                    );
                }
            }
        }
    }
});
