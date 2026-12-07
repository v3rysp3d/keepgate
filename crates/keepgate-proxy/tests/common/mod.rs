//! Shared test harness: a fixture MCP server, and helpers that put a
//! [`Relay`] between two in-memory pipes.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    reason = "each test binary uses a different part of the harness"
)]

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use keepgate_audit::AuditLog;
use keepgate_policy::{Config, Policy};
use keepgate_proxy::{ClosedBy, Mediator, Relay, RelayError};
use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, CustomNotification,
        CustomRequest, CustomResult, JsonObject, ListToolsResult, PaginatedRequestParams,
        ServerCapabilities, ServerConfig, ServerNotification, ServerRequest, Tool,
    },
    service::RequestContext,
    transport::async_rw::AsyncRwTransport,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf},
    task::JoinHandle,
};

/// Generous upper bound for anything a test waits on.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// A small MCP server that records every tool call that reaches it.
#[derive(Clone, Default)]
pub struct Fixture {
    calls: Arc<Mutex<Vec<String>>>,
}

impl Fixture {
    /// Names of the tools that were actually called, in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

pub const TOOL_NAMES: [&str; 5] = ["echo", "read_file", "delete_everything", "whoami", "poke"];

fn tool(name: &'static str, description: &'static str) -> Tool {
    let schema = json!({
        "type": "object",
        "properties": { "message": { "type": "string" }, "path": { "type": "string" } },
    });
    Tool::new(name, description, schema.as_object().cloned().unwrap())
}

impl ServerHandler for Fixture {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("keepgate test fixture")
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(vec![
            tool("echo", "Return the message"),
            tool("read_file", "Pretend to read a file"),
            tool("delete_everything", "Pretend to delete everything"),
            tool("whoami", "Ask the client who it is"),
            tool("poke", "Send the client a notification"),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        self.calls.lock().unwrap().push(request.name.to_string());
        let arguments = request.arguments.unwrap_or_default();
        let text = |key: &str| {
            arguments
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let result = match request.name.as_ref() {
            "echo" => CallToolResult::success(vec![ContentBlock::text(text("message"))]),
            "read_file" => CallToolResult::success(vec![ContentBlock::text(format!(
                "contents of {}",
                text("path")
            ))]),
            "delete_everything" => {
                CallToolResult::success(vec![ContentBlock::text("everything is gone")])
            }
            // A request from the server to the client, made while the call is
            // in flight.
            "whoami" => {
                let request =
                    CustomRequest::new("fixture/whoami", Some(json!({ "asked_by": "fixture" })));
                let answer = context
                    .peer
                    .send_request(ServerRequest::CustomRequest(request))
                    .await
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string(&answer).unwrap(),
                )])
            }
            "poke" => {
                let notification =
                    CustomNotification::new("notifications/fixture/poke", Some(json!({ "n": 1 })));
                context
                    .peer
                    .send_notification(ServerNotification::CustomNotification(notification))
                    .await
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                CallToolResult::success(vec![ContentBlock::text("poked")])
            }
            "fail" => CallToolResult::error(vec![ContentBlock::text("the tool failed")]),
            other => {
                return Err(ErrorData::invalid_params(
                    format!("unknown tool: {other}"),
                    None,
                ));
            }
        };
        Ok(result.into())
    }

    async fn on_custom_request(
        &self,
        request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        Ok(CustomResult::new(
            json!({ "method": request.method, "params": request.params }),
        ))
    }
}

pub fn policy(text: &str) -> Policy {
    Config::from_toml(text)
        .expect("test policy compiles")
        .policy
}

pub fn arguments(value: Value) -> JsonObject {
    value.as_object().cloned().expect("arguments are an object")
}

/// The text of a tool result's first content block.
pub fn first_text(result: &CallToolResult) -> String {
    let value = serde_json::to_value(result).unwrap();
    value["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

pub type RelayTask = JoinHandle<Result<ClosedBy, RelayError>>;

/// Start a relay between two in-memory pipes. Returns the client's end, the
/// server's end and the relay task.
pub fn spawn_relay(
    policy: Policy,
    audit: Option<AuditLog>,
) -> (DuplexStream, DuplexStream, RelayTask) {
    spawn_relay_with(Mediator::new("fixture", policy, audit))
}

/// Start a relay with a mediator the test built itself.
pub fn spawn_relay_with(mediator: Mediator) -> (DuplexStream, DuplexStream, RelayTask) {
    let (client_end, relay_down) = tokio::io::duplex(64 * 1024);
    let (relay_up, server_end) = tokio::io::duplex(64 * 1024);
    let (down_read, down_write) = tokio::io::split(relay_down);
    let (up_read, up_write) = tokio::io::split(relay_up);
    let relay = Relay::new(
        AsyncRwTransport::new_server(down_read, down_write),
        AsyncRwTransport::new_client(up_read, up_write),
        mediator,
    );
    (client_end, server_end, tokio::spawn(relay.run()))
}

/// Start the fixture server behind a relay. Returns the client's end of the
/// pipe, the fixture (to inspect what reached it) and the relay task.
pub fn spawn_fixture_behind_relay(
    policy: Policy,
    audit: Option<AuditLog>,
) -> (DuplexStream, Fixture, RelayTask) {
    let (client_end, server_end, relay) = spawn_relay(policy, audit);
    let fixture = Fixture::default();
    serve_fixture(fixture.clone(), server_end);
    (client_end, fixture, relay)
}

pub fn serve_fixture(fixture: Fixture, server_end: DuplexStream) {
    tokio::spawn(async move {
        if let Ok(server) = fixture.serve(server_end).await {
            let _ = server.waiting().await;
        }
    });
}

/// One end of a pipe driven by hand: JSON values in, JSON values out, one per
/// line. Used to play a client or a server that rmcp's own would not.
pub struct RawPeer {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
}

impl RawPeer {
    pub fn new(stream: DuplexStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        RawPeer {
            reader: BufReader::new(reader),
            writer,
        }
    }

    pub async fn send(&mut self, message: Value) {
        self.send_line(&message.to_string()).await;
    }

    pub async fn send_line(&mut self, line: &str) {
        self.writer
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
        self.writer.flush().await.unwrap();
    }

    /// The next message, or `None` if the other side closed.
    pub async fn recv(&mut self) -> Option<Value> {
        let mut line = String::new();
        let read = tokio::time::timeout(TIMEOUT, self.reader.read_line(&mut line))
            .await
            .expect("timed out waiting for a message")
            .unwrap();
        (read > 0).then(|| serde_json::from_str(&line).expect("peer sent valid JSON"))
    }

    /// Assert that nothing arrives for a short while.
    pub async fn expect_silence(&mut self) {
        let mut line = String::new();
        let read =
            tokio::time::timeout(Duration::from_millis(200), self.reader.read_line(&mut line))
                .await;
        assert!(read.is_err(), "expected no message, got: {line}");
    }

    pub async fn close(mut self) {
        let _ = self.writer.shutdown().await;
    }
}
