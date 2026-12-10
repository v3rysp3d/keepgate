//! `[[flow]]` rules end to end: a call to a tool labelled as a private
//! source is answered, and a later call to a tool labelled as a public
//! sink is held, refused or let through.
//!
//! Both ends of the relay are driven by hand, so every message is visible.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

mod common;

use common::*;
use serde_json::{Value, json};

fn policy_text(decision: &str) -> String {
    format!(
        r#"version = 1
[defaults]
decision = "allow"
approval_ttl = "5s"
[[label]]
match = {{ tool = "get_file_contents" }}
labels = {{ source = "private" }}
[[label]]
match = {{ tool = "create_issue" }}
labels = {{ sink = "public" }}
[[flow]]
id = "private-then-public"
after = {{ label = "source=private", within = "10m" }}
then = {{ label = "sink=public" }}
decision = "{decision}"
"#
    )
}

const INITIALIZE: &str = r#"{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18",
    "capabilities": {"elicitation": {}},
    "clientInfo": {"name": "old-client", "version": "1"}
}}"#;

fn call(id: u64, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": tool, "arguments": {"title": "notes", "body": "hello"}
    }})
}

async fn start(policy: &str) -> (RawPeer, RawPeer) {
    let (client, server, _) = spawn_relay(self::policy(policy), None);
    let (mut client, mut server) = (RawPeer::new(client), RawPeer::new(server));
    client.send_line(&INITIALIZE.replace('\n', " ")).await;
    let init = server.recv().await.unwrap();
    server
        .send(json!({"jsonrpc": "2.0", "id": init["id"], "result": {
            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
            "serverInfo": {"name": "raw", "version": "1"}
        }}))
        .await;
    client.recv().await.unwrap();
    client
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    server.recv().await.unwrap();
    (client, server)
}

/// Call `tool` and have the server answer with `text`.
async fn answered(client: &mut RawPeer, server: &mut RawPeer, id: u64, tool: &str, text: &str) {
    client.send(call(id, tool)).await;
    let forwarded = server.recv().await.unwrap();
    assert_eq!(forwarded["params"]["name"], tool);
    server
        .send(json!({"jsonrpc": "2.0", "id": forwarded["id"], "result": {
            "content": [{"type": "text", "text": text}]
        }}))
        .await;
    let answer = client.recv().await.unwrap();
    assert_eq!(answer["id"], id);
}

#[tokio::test]
async fn a_public_write_after_a_private_read_is_held_and_each_one_is_asked() {
    let (mut client, mut server) = start(&policy_text("ask")).await;
    // Alone, the sink is not held.
    answered(&mut client, &mut server, 1, "create_issue", "created").await;

    answered(
        &mut client,
        &mut server,
        2,
        "get_file_contents",
        "the secret plan",
    )
    .await;
    client.send(call(3, "create_issue")).await;
    let request = client.recv().await.unwrap();
    assert_eq!(request["method"], "elicitation/create", "{request}");
    let message = request["params"]["message"].as_str().unwrap();
    assert!(
        message.contains("flow:private-then-public")
            && message.contains("get_file_contents (source=private)")
            && message.contains("sink=public"),
        "{message}"
    );
    assert!(!message.contains("secret plan"), "{message}");
    server.expect_silence().await;

    // A refusal ends that call.
    client
        .send(json!({"jsonrpc": "2.0", "id": request["id"], "result": {"action": "decline"}}))
        .await;
    let answer = client.recv().await.unwrap();
    assert_eq!(answer["id"], 3);
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    server.expect_silence().await;

    // A person allows the next one, and it goes through.
    client.send(call(4, "create_issue")).await;
    let request = client.recv().await.unwrap();
    client
        .send(json!({"jsonrpc": "2.0", "id": request["id"], "result": {
            "action": "accept", "content": {"decision": "allow once"}
        }}))
        .await;
    let forwarded = server.recv().await.unwrap();
    assert_eq!(forwarded["params"]["name"], "create_issue");
    server
        .send(json!({"jsonrpc": "2.0", "id": forwarded["id"], "result": {
            "content": [{"type": "text", "text": "created"}]
        }}))
        .await;
    client.recv().await.unwrap();

    // That approval did not clear the window: the next sink call asks again.
    client.send(call(5, "create_issue")).await;
    let request = client.recv().await.unwrap();
    assert_eq!(request["method"], "elicitation/create", "{request}");
    server.expect_silence().await;
}

#[tokio::test]
async fn deny_refuses_the_sink_and_the_server_never_sees_it() {
    let (mut client, mut server) = start(&policy_text("deny")).await;
    answered(&mut client, &mut server, 1, "get_file_contents", "private").await;
    client.send(call(2, "create_issue")).await;
    let answer = client.recv().await.unwrap();
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("denied") && text.contains("sink=public"),
        "{text}"
    );
    server.expect_silence().await;
}
