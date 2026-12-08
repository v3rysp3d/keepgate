//! End-to-end tests of the relay with rmcp's own client on one side and
//! rmcp's own server on the other.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use keepgate_audit::{AuditLog, verify_file};
use keepgate_policy::Policy;
use keepgate_proxy::{ClosedBy, DECISION_META_KEY};
use rmcp::{
    ClientHandler, ClientLifecycleMode, ClientServiceExt, ErrorData, RoleClient, ServiceExt,
    model::{
        CallToolRequestParams, ClientRequest, CustomNotification, CustomRequest, CustomResult,
        ProtocolVersion, ResultType, ServerResult,
    },
    service::{NotificationContext, RequestContext, RunningService},
};
use serde_json::{Value, json};

/// A custom notification as received: method and params.
type Received = (String, Option<Value>);

/// A client that answers the fixture's `fixture/whoami` request and records
/// the custom notifications it receives.
#[derive(Clone, Default)]
struct TestClient {
    notifications: Arc<Mutex<Vec<Received>>>,
}

impl ClientHandler for TestClient {
    async fn on_custom_request(
        &self,
        request: CustomRequest,
        _context: RequestContext<RoleClient>,
    ) -> Result<CustomResult, ErrorData> {
        Ok(CustomResult::new(
            json!({ "client": "test-client", "saw": request.method }),
        ))
    }

    async fn on_custom_notification(
        &self,
        notification: CustomNotification,
        _context: NotificationContext<RoleClient>,
    ) {
        self.notifications
            .lock()
            .unwrap()
            .push((notification.method, notification.params));
    }
}

type Client = RunningService<RoleClient, TestClient>;

/// Connect with the legacy `initialize` handshake.
async fn connect(
    policy: Policy,
    audit: Option<AuditLog>,
) -> (Client, TestClient, Fixture, RelayTask) {
    let (client_end, fixture, relay) = spawn_fixture_behind_relay(policy, audit);
    let handler = TestClient::default();
    let client = handler
        .clone()
        .serve(client_end)
        .await
        .expect("initialize through the relay");
    (client, handler, fixture, relay)
}

fn call(tool: &'static str, args: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(tool).with_arguments(arguments(args))
}

const POLICY: &str = r#"
    version = 1

    [defaults]
    decision = "allow"

    [[rule]]
    id = "no-mass-deletion"
    match = { server = "fixture", tool = "delete_*" }
    decision = "deny"
    reason = "destructive tools are disabled"

    [[rule]]
    id = "no-credential-paths"
    match = { server = "fixture", tool = "read_file" }
    args = [{ pointer = "/path", glob = ["**/.ssh/**", "**/.env*"] }]
    decision = "deny"
    reason = "credential paths are never readable through the gateway"
"#;

#[tokio::test]
async fn initialize_list_and_call_round_trip() {
    let (client, _, fixture, relay) = connect(Policy::allow_all(), None).await;

    // The handshake went end to end: the client sees the fixture's own info.
    let server = client.peer_info().expect("server info");
    assert_eq!(
        server.instructions.as_deref(),
        Some("keepgate test fixture")
    );
    assert!(server.capabilities.tools.is_some());

    let tools = client.list_tools(None).await.unwrap();
    let names: Vec<&str> = tools.tools.iter().map(|tool| tool.name.as_ref()).collect();
    assert_eq!(names, TOOL_NAMES);

    let result = client
        .call_tool(call("echo", json!({ "message": "hello" })))
        .await
        .unwrap();
    assert_eq!(first_text(&result), "hello");
    assert_eq!(result.is_error, Some(false));
    assert_eq!(fixture.calls(), ["echo"]);

    client.cancel().await.unwrap();
    assert_eq!(relay.await.unwrap().unwrap(), ClosedBy::Downstream);
}

#[tokio::test]
async fn modern_lifecycle_round_trip() {
    // Protocol 2026-07-28: no initialize, `server/discover` and per-request
    // metadata. The relay does not need to know which era is in use.
    let (client_end, fixture, _relay) = spawn_fixture_behind_relay(policy(POLICY), None);
    let client = TestClient::default()
        .serve_with_lifecycle(
            client_end,
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
        .await
        .expect("discover through the relay");

    let tools = client.list_tools(None).await.unwrap();
    assert!(tools.tools.iter().any(|tool| tool.name == "echo"));
    assert!(
        !tools
            .tools
            .iter()
            .any(|tool| tool.name == "delete_everything")
    );

    let result = client
        .call_tool(call("echo", json!({ "message": "modern" })))
        .await
        .unwrap();
    assert_eq!(first_text(&result), "modern");

    // A blocked call in the modern era carries `resultType`, as every result
    // must there.
    let blocked = client
        .call_tool(call("delete_everything", json!({})))
        .await
        .unwrap();
    assert_eq!(blocked.is_error, Some(true));
    assert_eq!(blocked.result_type, Some(ResultType::COMPLETE));
    assert_eq!(fixture.calls(), ["echo"]);
}

#[tokio::test]
async fn results_through_the_relay_equal_results_from_a_direct_connection() {
    let (direct_client_end, direct_server_end) = tokio::io::duplex(64 * 1024);
    serve_fixture(Fixture::default(), direct_server_end);
    let direct = TestClient::default()
        .serve(direct_client_end)
        .await
        .unwrap();
    let (relayed, ..) = connect(Policy::allow_all(), None).await;

    let as_json = |value| serde_json::to_value(value).unwrap();
    assert_eq!(
        as_json(&*relayed.peer_info().unwrap()),
        as_json(&*direct.peer_info().unwrap())
    );
    assert_eq!(
        serde_json::to_value(relayed.list_tools(None).await.unwrap()).unwrap(),
        serde_json::to_value(direct.list_tools(None).await.unwrap()).unwrap()
    );
    for request in [
        call("echo", json!({ "message": "same" })),
        call("read_file", json!({ "path": "/tmp/a" })),
        call("fail", json!({})),
    ] {
        assert_eq!(
            serde_json::to_value(relayed.call_tool(request.clone()).await.unwrap()).unwrap(),
            serde_json::to_value(direct.call_tool(request).await.unwrap()).unwrap()
        );
    }
    // Protocol errors are relayed as protocol errors.
    let relayed_error = relayed
        .call_tool(call("no_such_tool", json!({})))
        .await
        .unwrap_err();
    let direct_error = direct
        .call_tool(call("no_such_tool", json!({})))
        .await
        .unwrap_err();
    assert_eq!(relayed_error.to_string(), direct_error.to_string());
    assert!(
        relayed_error
            .to_string()
            .contains("unknown tool: no_such_tool")
    );
}

#[tokio::test]
async fn server_requests_and_notifications_reach_the_client() {
    let (client, handler, ..) = connect(Policy::allow_all(), None).await;

    // `whoami` makes the server send the client a request mid-call; the
    // client's answer travels back through the relay.
    let result = client.call_tool(call("whoami", json!({}))).await.unwrap();
    let answer: Value = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(
        answer,
        json!({ "client": "test-client", "saw": "fixture/whoami" })
    );

    let result = client.call_tool(call("poke", json!({}))).await.unwrap();
    assert_eq!(first_text(&result), "poked");
    assert_eq!(
        *handler.notifications.lock().unwrap(),
        [(
            "notifications/fixture/poke".to_owned(),
            Some(json!({ "n": 1 }))
        )]
    );
}

#[tokio::test]
async fn methods_the_relay_does_not_know_pass_through() {
    let (client, ..) = connect(Policy::allow_all(), None).await;
    let request = CustomRequest::new("vendor/extension", Some(json!({ "x": [1, 2, 3] })));
    let response = client
        .send_request(ClientRequest::CustomRequest(request))
        .await
        .unwrap();
    let ServerResult::CustomResult(result) = response else {
        panic!("expected a custom result, got {response:?}");
    };
    assert_eq!(
        result.0,
        json!({ "method": "vendor/extension", "params": { "x": [1, 2, 3] } })
    );
}

#[tokio::test]
async fn a_denied_call_is_blocked_and_never_reaches_the_server() {
    let (client, _, fixture, _relay) = connect(policy(POLICY), None).await;

    let result = client
        .call_tool(call("delete_everything", json!({})))
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(true));
    assert_eq!(
        first_text(&result),
        "keepgate denied this call to fixture.delete_everything (rule no-mass-deletion): \
         destructive tools are disabled. The call was not made."
    );
    let verdict = &result.meta.as_ref().expect("verdict in _meta").0[DECISION_META_KEY];
    assert_eq!(verdict["decision"], "deny");
    assert_eq!(verdict["rules"], json!(["no-mass-deletion"]));
    // A legacy peer gets the pre-2026-07-28 result shape.
    assert_eq!(result.result_type, None);

    // Denied by argument, on a tool that is otherwise allowed.
    let result = client
        .call_tool(call(
            "read_file",
            json!({ "path": "/home/me/.ssh/id_ed25519" }),
        ))
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("(rule no-credential-paths)"));

    // The same tool with a harmless argument goes through.
    let result = client
        .call_tool(call("read_file", json!({ "path": "/tmp/notes" })))
        .await
        .unwrap();
    assert_eq!(first_text(&result), "contents of /tmp/notes");

    // Only the allowed call reached the server.
    assert_eq!(fixture.calls(), ["read_file"]);
}

#[tokio::test]
async fn tools_denied_outright_are_hidden_from_tools_list() {
    let (client, ..) = connect(policy(POLICY), None).await;
    let tools = client.list_tools(None).await.unwrap();
    let names: Vec<&str> = tools.tools.iter().map(|tool| tool.name.as_ref()).collect();
    // `delete_everything` is denied whatever its arguments, so it is gone.
    // `read_file` is only denied for some paths, so it stays.
    assert_eq!(names, ["echo", "read_file", "whoami", "poke"]);
}

#[tokio::test]
async fn every_decision_and_outcome_is_in_the_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let policy = policy(POLICY);
    let policy_hash = policy.hash().to_owned();
    let (client, _, _, relay) = connect(policy, Some(AuditLog::open(&path).unwrap())).await;

    client.list_tools(None).await.unwrap();
    client
        .call_tool(call("echo", json!({ "message": "hi" })))
        .await
        .unwrap();
    client
        .call_tool(call("delete_everything", json!({})))
        .await
        .unwrap();
    client.call_tool(call("fail", json!({}))).await.unwrap();
    client
        .call_tool(call("no_such_tool", json!({})))
        .await
        .unwrap_err();
    client.cancel().await.unwrap();
    relay.await.unwrap().unwrap();

    let verified = verify_file(&path).expect("the chain verifies");
    let records: Vec<Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(verified.records, records.len() as u64);

    // The listing was the first sight of this server: each tool it offered
    // was pinned, and the pins are recorded before the listing is.
    let (pins, records): (Vec<Value>, Vec<Value>) = records
        .into_iter()
        .partition(|record| record["kind"] == "pin");
    assert_eq!(pins.len(), 5);
    assert!(pins.iter().all(|pin| pin["event"] == "pinned"
        && pin["action"] == "pin"
        && pin["definition"].as_str().unwrap().starts_with("sha256:")));

    let summary: Vec<(&str, &str, &str)> = records
        .iter()
        .map(|record| {
            let detail = ["action", "outcome"]
                .iter()
                .find_map(|key| record[*key].as_str())
                .unwrap_or_default();
            (
                record["kind"].as_str().unwrap(),
                record["tool"].as_str().unwrap_or_default(),
                detail,
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("tools_list", "", ""),
            ("tool_call", "echo", "forwarded"),
            ("tool_result", "echo", "result"),
            ("tool_call", "delete_everything", "blocked"),
            ("tool_call", "fail", "forwarded"),
            ("tool_result", "fail", "tool_error"),
            ("tool_call", "no_such_tool", "forwarded"),
            ("tool_result", "no_such_tool", "protocol_error"),
        ]
    );

    assert_eq!(records[0]["offered"], 5);
    assert_eq!(records[0]["hidden"], json!(["delete_everything"]));

    let denied = &records[3];
    assert_eq!(denied["decision"], "deny");
    assert_eq!(denied["rules"], json!(["no-mass-deletion"]));
    assert_eq!(denied["server"], "fixture");
    assert_eq!(denied["policy"], policy_hash.as_str());
    // rmcp's client names itself in `clientInfo`; the principal carries it.
    let principal = denied["principal"].as_str().unwrap();
    assert!(
        principal.starts_with("local:") && principal.contains('/'),
        "{principal}"
    );

    // Arguments are recorded as a digest, never as content.
    let echo = &records[1];
    assert_eq!(
        echo["args_digest"],
        keepgate_core::digest_json(&json!({ "message": "hi" }))
            .unwrap()
            .as_str()
    );
    assert!(!std::fs::read_to_string(&path).unwrap().contains("\"hi\""));
    // A result record points back at its call.
    assert_eq!(records[2]["call_seq"], echo["seq"]);
    assert!(records[2]["bytes"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn many_concurrent_calls_each_get_their_own_answer() {
    let (client, _, fixture, _relay) = connect(policy(POLICY), None).await;
    let client = Arc::new(client);
    let calls: Vec<_> = (0..200)
        .map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                // Every fourth call is one the policy blocks.
                if i % 4 == 0 {
                    let result = client
                        .call_tool(call("delete_everything", json!({})))
                        .await
                        .unwrap();
                    assert_eq!(result.is_error, Some(true));
                } else {
                    let message = format!("message {i}");
                    let result = client
                        .call_tool(call("echo", json!({ "message": message })))
                        .await
                        .unwrap();
                    assert_eq!(first_text(&result), message);
                }
            })
        })
        .collect();
    for call in calls {
        tokio::time::timeout(TIMEOUT, call)
            .await
            .expect("call finished")
            .unwrap();
    }
    assert_eq!(fixture.calls().len(), 150);
    assert!(fixture.calls().iter().all(|tool| tool == "echo"));
}

#[tokio::test]
async fn a_large_result_passes_through_intact() {
    // Larger than the in-memory pipe, so the relay has to apply backpressure
    // rather than buffer.
    let (client, ..) = connect(Policy::allow_all(), None).await;
    let message = "x".repeat(512 * 1024);
    let result = client
        .call_tool(call("echo", json!({ "message": message })))
        .await
        .unwrap();
    assert_eq!(first_text(&result).len(), message.len());
}
