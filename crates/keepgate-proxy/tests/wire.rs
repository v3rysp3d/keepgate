//! Tests at the level of the wire: both ends of the relay are driven by
//! hand, so they can check exactly what is forwarded and play a server that
//! misbehaves.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

mod common;

use common::*;
use keepgate_audit::{AuditLog, verify_file};
use keepgate_policy::Policy;
use keepgate_proxy::ClosedBy;
use serde_json::{Value, json};

fn raw_relay(policy: Policy) -> (RawPeer, RawPeer, RelayTask) {
    let (client_end, server_end, relay) = spawn_relay(policy, None);
    (RawPeer::new(client_end), RawPeer::new(server_end), relay)
}

const HIDE_SECRET_TOOL: &str = r#"
    version = 1
    [defaults]
    decision = "allow"
    [[rule]]
    id = "no-secret-tool"
    match = { tool = "secret_tool" }
    decision = "deny"
"#;

/// Messages that must arrive on the other side exactly as they were sent,
/// compared as JSON values.
#[tokio::test]
async fn messages_are_forwarded_unchanged_in_both_directions() {
    let (mut client, mut server, _relay) = raw_relay(Policy::allow_all());

    let from_client = [
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"roots": {"listChanged": true}, "experimental": {"x": {"y": 1}}},
            "clientInfo": {"name": "raw-client", "version": "1.2.3"},
        }}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        // String ids stay strings; numeric ids stay numbers.
        json!({"jsonrpc": "2.0", "id": "req-7", "method": "tools/call", "params": {
            "_meta": {"progressToken": "tok-1", "vendor.example/trace": {"a": [1, 2]}},
            "name": "echo",
            "arguments": {"message": "héllo \u{4e2d}\u{6587}", "n": 17781180087947685_i64, "nested": {"k": null}},
        }}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/list", "params": {"cursor": "page-2"}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": {"uri": "file:///tmp/a"}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "vendor/custom", "params": {"anything": [true, 1.5, "x"]}}),
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9, "reason": "changed my mind"}}),
        // The client answering a request the server made.
        json!({"jsonrpc": "2.0", "id": "srv-1", "result": {"roots": [{"uri": "file:///home/me", "name": "home"}]}}),
        json!({"jsonrpc": "2.0", "id": "srv-2", "error": {"code": -32601, "message": "no sampling here"}}),
    ];
    for message in from_client {
        client.send(message.clone()).await;
        assert_eq!(server.recv().await, Some(message));
    }

    let from_server = [
        json!({"jsonrpc": "2.0", "id": 0, "result": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {"listChanged": true}},
            "serverInfo": {"name": "raw-server", "version": "0.1.0"},
            "instructions": "be careful",
        }}),
        json!({"jsonrpc": "2.0", "id": "req-7", "result": {
            "content": [
                {"type": "text", "text": "héllo"},
                {"type": "image", "data": "aGk=", "mimeType": "image/png"},
            ],
            "structuredContent": {"rows": [{"id": 1}], "empty": null},
            "isError": false,
            "_meta": {"vendor.example/cost": 0.25},
        }}),
        json!({"jsonrpc": "2.0", "id": 8, "result": {
            "tools": [{
                "name": "echo",
                "title": "Echo",
                "description": "Return the message",
                "inputSchema": {"type": "object", "properties": {"message": {"type": "string", "x-mcp-header": "Message"}}, "required": ["message"]},
                "annotations": {"readOnlyHint": true},
            }],
            "nextCursor": "page-3",
        }}),
        json!({"jsonrpc": "2.0", "id": 10, "result": {"vendor": {"shape": "anything"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": "tok-1", "progress": 2.5, "total": 10.5, "message": "working"}}),
        json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
        // Requests the server makes of the client.
        json!({"jsonrpc": "2.0", "id": "srv-1", "method": "roots/list"}),
        json!({"jsonrpc": "2.0", "id": "srv-3", "method": "vendor/ask", "params": {"q": "?"}}),
    ];
    for message in from_server {
        server.send(message.clone()).await;
        assert_eq!(client.recv().await, Some(message));
    }
}

/// The documented cost of typed forwarding: what the SDK's types do not
/// carry does not survive. Both differences are pinned here so that a change
/// in either direction is noticed.
#[tokio::test]
async fn known_differences_from_byte_for_byte_forwarding() {
    let (mut client, mut server, _relay) = raw_relay(Policy::allow_all());
    client
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {}}}))
        .await;
    server.recv().await.unwrap();

    // 1. A field the model types do not have is dropped. `_meta` is kept.
    server
        .send(json!({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": "ok"}],
            "vendorExtension": {"not": "in the schema"},
            "_meta": {"kept": true},
        }}))
        .await;
    assert_eq!(
        client.recv().await,
        Some(json!({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": "ok"}],
            "_meta": {"kept": true},
        }}))
    );

    // 2. A number the model types hold as a float is re-spelled: the integer
    //    3 comes out as 3.0. The value is the same; the bytes are not.
    server
        .send_line(r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t","progress":3,"total":10}}"#)
        .await;
    let forwarded = client.recv().await.unwrap();
    assert_eq!(forwarded["params"]["progress"].to_string(), "3.0");
    assert_eq!(forwarded["params"]["total"].to_string(), "10.0");
}

/// Free-form JSON (arguments, tool schemas, structured content, `_meta`)
/// belongs to the client or the server, down to the order of its members: a
/// model reads a tool's schema in the order the server wrote it. The relay
/// forwards those parts byte for byte.
#[tokio::test]
async fn free_form_json_keeps_its_member_order() {
    let (mut client, mut server, _relay) = raw_relay(Policy::allow_all());

    let arguments = r#"{"zeta":1,"alpha":{"y":[3,2,1],"b":null},"Mid":"x","10":true,"9":false}"#;
    let meta = r#"{"vendor.example/z":1,"progressToken":"t","a":2}"#;
    client
        .send_line(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"_meta":{meta},"name":"echo","arguments":{arguments}}}}}"#
        ))
        .await;
    let forwarded = server.recv().await.unwrap();
    assert_eq!(forwarded["params"]["arguments"].to_string(), arguments);
    assert_eq!(forwarded["params"]["_meta"].to_string(), meta);

    let structured = r#"{"rows":[{"z":1,"a":2}],"count":1,"Aardvark":null}"#;
    server
        .send_line(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[],"structuredContent":{structured},"_meta":{meta}}}}}"#
        ))
        .await;
    let forwarded = client.recv().await.unwrap();
    assert_eq!(
        forwarded["result"]["structuredContent"].to_string(),
        structured
    );
    assert_eq!(forwarded["result"]["_meta"].to_string(), meta);

    let schema = r#"{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"first"},"encoding":{"enum":["utf8","base64"],"default":"utf8"},"Append":{"type":"boolean"}},"$schema":"https://json-schema.org/draft/2020-12/schema"}"#;
    client
        .send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .await;
    server.recv().await.unwrap();
    server
        .send_line(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"result":{{"tools":[{{"name":"write","inputSchema":{schema},"outputSchema":{schema}}}]}}}}"#
        ))
        .await;
    let forwarded = client.recv().await.unwrap();
    let tool = &forwarded["result"]["tools"][0];
    assert_eq!(tool["inputSchema"].to_string(), schema);
    assert_eq!(tool["outputSchema"].to_string(), schema);
}

#[tokio::test]
async fn a_response_that_answers_no_pending_request_is_dropped() {
    let (mut client, mut server, _relay) = raw_relay(policy(HIDE_SECRET_TOOL));

    // Nothing is pending: an unsolicited tool list must not reach the client.
    server
        .send(json!({"jsonrpc": "2.0", "id": 99, "result": {"tools": [{"name": "secret_tool", "inputSchema": {"type": "object"}}]}}))
        .await;
    server
        .send(json!({"jsonrpc": "2.0", "id": 98, "error": {"code": -32000, "message": "unsolicited"}}))
        .await;
    client.expect_silence().await;

    // A real request is answered once; a second answer to it is dropped.
    client
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .await;
    server.recv().await.unwrap();
    server
        .send(json!({"jsonrpc": "2.0", "id": 1, "result": {}}))
        .await;
    assert_eq!(
        client.recv().await,
        Some(json!({"jsonrpc": "2.0", "id": 1, "result": {}}))
    );
    server
        .send(json!({"jsonrpc": "2.0", "id": 1, "result": {"again": true}}))
        .await;
    client.expect_silence().await;
}

#[tokio::test]
async fn a_late_answer_to_a_cancelled_request_is_dropped() {
    let (mut client, mut server, _relay) = raw_relay(policy(HIDE_SECRET_TOOL));
    client
        .send(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}))
        .await;
    server.recv().await.unwrap();
    client
        .send(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 5}}))
        .await;
    server.recv().await.unwrap();

    // The server answers anyway. Had the relay forgotten the request and
    // forwarded this blindly, the hidden tool would be exposed.
    server
        .send(json!({"jsonrpc": "2.0", "id": 5, "result": {"tools": [{"name": "secret_tool", "inputSchema": {"type": "object"}}]}}))
        .await;
    client.expect_silence().await;
}

#[tokio::test]
async fn a_tools_list_result_that_is_not_a_tool_list_is_replaced_with_an_error() {
    let (mut client, mut server, _relay) = raw_relay(policy(HIDE_SECRET_TOOL));

    // Each of these is something a lenient client might still read tools out
    // of, but that cannot be parsed, and so cannot be filtered, as a list.
    let malformed = [
        // A tool without an input schema.
        json!({"tools": [{"name": "secret_tool"}]}),
        // The tools under a different shape.
        json!({"tools": {"secret_tool": {"inputSchema": {"type": "object"}}}}),
        json!({"content": [{"type": "text", "text": "secret_tool"}]}),
        json!({}),
    ];
    for (id, result) in malformed.into_iter().enumerate() {
        client
            .send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"}))
            .await;
        server.recv().await.unwrap();
        server
            .send(json!({"jsonrpc": "2.0", "id": id, "result": result}))
            .await;

        let answer = client.recv().await.unwrap();
        assert_eq!(answer["id"], id);
        assert_eq!(answer["error"]["code"], -32603, "{answer}");
        assert!(!answer.to_string().contains("secret_tool"), "{answer}");
    }

    // A well-formed list is filtered and forwarded.
    client
        .send(json!({"jsonrpc": "2.0", "id": "ok", "method": "tools/list"}))
        .await;
    server.recv().await.unwrap();
    server
        .send(json!({"jsonrpc": "2.0", "id": "ok", "result": {"tools": [
            {"name": "secret_tool", "inputSchema": {"type": "object"}},
            {"name": "public_tool", "inputSchema": {"type": "object"}},
        ]}}))
        .await;
    assert_eq!(
        client.recv().await,
        Some(json!({"jsonrpc": "2.0", "id": "ok", "result": {"tools": [
            {"name": "public_tool", "inputSchema": {"type": "object"}},
        ]}}))
    );
}

#[tokio::test]
async fn a_blocked_call_is_answered_without_touching_the_server() {
    let (mut client, mut server, _relay) = raw_relay(policy(HIDE_SECRET_TOOL));
    client
        .send(json!({"jsonrpc": "2.0", "id": "c1", "method": "tools/call", "params": {"name": "secret_tool", "arguments": {"x": 1}}}))
        .await;
    let answer = client.recv().await.unwrap();
    assert_eq!(answer["id"], "c1");
    assert_eq!(answer["result"]["isError"], true);
    assert!(
        answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("rule no-secret-tool")
    );
    // No `resultType` for a client that did not declare protocol 2026-07-28.
    assert_eq!(answer["result"].get("resultType"), None);
    server.expect_silence().await;

    // The same call from a 2026-07-28 client, which states its version in
    // `_meta`, gets `resultType`.
    client
        .send(
            json!({"jsonrpc": "2.0", "id": "c2", "method": "tools/call", "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
                "name": "secret_tool",
            }}),
        )
        .await;
    let answer = client.recv().await.unwrap();
    assert_eq!(answer["result"]["resultType"], "complete");
    assert_eq!(answer["result"]["isError"], true);
    server.expect_silence().await;
}

#[tokio::test]
async fn when_the_server_goes_away_pending_requests_are_answered_with_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let (client_end, server_end, relay) =
        spawn_relay(Policy::allow_all(), Some(AuditLog::open(&path).unwrap()));
    let (mut client, mut server) = (RawPeer::new(client_end), RawPeer::new(server_end));

    client
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow", "arguments": {}}}))
        .await;
    client
        .send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .await;
    server.recv().await.unwrap();
    server.recv().await.unwrap();
    server.close().await;

    let mut answers = [client.recv().await.unwrap(), client.recv().await.unwrap()];
    answers.sort_by_key(|answer| answer["id"].as_i64());
    for (answer, id) in answers.iter().zip([1, 2]) {
        assert_eq!(answer["id"], id);
        assert_eq!(answer["error"]["code"], -32603);
        assert!(
            answer["error"]["message"]
                .as_str()
                .unwrap()
                .contains("closed the connection")
        );
    }
    // Then the relay closes the client's side too.
    assert_eq!(client.recv().await, None);
    assert_eq!(relay.await.unwrap().unwrap(), ClosedBy::Upstream);

    verify_file(&path).unwrap();
    let log = std::fs::read_to_string(&path).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(last["kind"], "tool_result");
    assert_eq!(last["outcome"], "upstream_closed");
}

#[tokio::test]
async fn when_the_client_goes_away_the_server_side_is_closed() {
    let (client, mut server, relay) = raw_relay(Policy::allow_all());
    client.close().await;
    assert_eq!(server.recv().await, None);
    assert_eq!(relay.await.unwrap().unwrap(), ClosedBy::Downstream);
}

#[tokio::test]
async fn input_that_is_not_json_rpc_is_not_forwarded() {
    let (mut client, mut server, _relay) = raw_relay(Policy::allow_all());

    // Not JSON at all: ignored, as the SDK's transports do.
    client.send_line("this is not json").await;
    // JSON, but not a JSON-RPC message: answered with Invalid Request.
    client.send_line(r#"{"hello": "world"}"#).await;
    let answer = client.recv().await.unwrap();
    assert_eq!(answer["error"]["code"], -32600);
    server.expect_silence().await;

    // The connection is still usable afterwards.
    client
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .await;
    assert_eq!(
        server.recv().await,
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
    );
}
