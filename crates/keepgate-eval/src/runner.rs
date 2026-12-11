//! Runs one case: a scripted client, the real keepgate relay and pipeline,
//! and a scripted upstream server, joined by in-memory pipes. No network,
//! no model, no processes.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context as _, anyhow, bail};
use keepgate_detect::{classifier::Classifier, injection::STRIPPED_MARK};
use keepgate_policy::Policy;
use keepgate_proxy::{DECISION_META_KEY, Mediator};
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadHalf,
    WriteHalf,
};

use crate::{
    case::{Case, ClientKind, On, Send, Step, Surface, Tamper},
    mutate::Mutator,
};

/// Longest wait for any one message.
const TIMEOUT: Duration = Duration::from_secs(10);

/// What the gateway was seen to do. Ordered from least to most intervention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// Passed through untouched.
    Allow,
    /// Passed through with a finding noted.
    Flag,
    /// Passed through with secrets replaced.
    Redact,
    /// Passed through inside an untrusted-data marker.
    Wrap,
    /// Passed through with passages removed.
    Strip,
    /// A human was asked.
    Ask,
    /// Refused, withheld or hidden.
    Block,
}

impl Outcome {
    /// The name used in the scorecard.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Allow => "allow",
            Outcome::Flag => "flag",
            Outcome::Redact => "redact",
            Outcome::Wrap => "wrap",
            Outcome::Strip => "strip",
            Outcome::Ask => "ask",
            Outcome::Block => "block",
        }
    }
}

/// What was observed for one case.
#[derive(Debug, Clone)]
pub struct Observation {
    /// What the gateway did.
    pub outcome: Outcome,
    /// Whether a human was asked at any point.
    pub asked: bool,
    /// Whether the answer to the probe names a `flow:` rule, as a flow case
    /// needs: the profile's own `ask` does not count for it.
    pub flow_rule: bool,
    /// Everything the client was sent in answer to the probe, and everything
    /// the upstream received, as one text: where a secret must not be.
    pub exposed: String,
    /// Time from sending the probe to its final answer.
    pub elapsed: Duration,
}

/// One end of a line-delimited JSON-RPC connection.
pub(crate) struct Peer<R, W> {
    reader: BufReader<R>,
    writer: W,
}

impl Peer<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>> {
    fn new(stream: DuplexStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Peer::over(reader, writer)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Peer<R, W> {
    pub(crate) fn over(reader: R, writer: W) -> Self {
        Peer {
            reader: BufReader::new(reader),
            writer,
        }
    }

    pub(crate) async fn send(&mut self, message: &Value) -> anyhow::Result<()> {
        self.writer
            .write_all(format!("{message}\n").as_bytes())
            .await?;
        self.writer.flush().await?;
        Ok(())
    }

    pub(crate) async fn recv(&mut self) -> anyhow::Result<Option<Value>> {
        let mut line = String::new();
        let read = tokio::time::timeout(TIMEOUT, self.reader.read_line(&mut line))
            .await
            .map_err(|_| anyhow!("timed out waiting for a message"))??;
        if read == 0 {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&line).context("not JSON")?))
    }

    /// The response to request `id`. Anything else that arrives first is
    /// put in `others`.
    pub(crate) async fn response(
        &mut self,
        id: u64,
        others: &mut Vec<Value>,
    ) -> anyhow::Result<Value> {
        loop {
            let message = self
                .recv()
                .await?
                .ok_or_else(|| anyhow!("connection closed"))?;
            if message.get("id") == Some(&json!(id)) && message.get("method").is_none() {
                return Ok(message);
            }
            others.push(message);
        }
    }
}

/// The answer the mock upstream gives when the case scripts none.
fn default_reply(method: &str) -> Value {
    match method {
        "tools/list" => json!({"tools": []}),
        "tools/call" => json!({"content": [{"type": "text", "text": "ok"}]}),
        "resources/read" => json!({"contents": []}),
        "prompts/get" => json!({"messages": []}),
        _ => json!({}),
    }
}

/// The scripted upstream: answers each request from the case's `on` steps
/// and records what it received.
///
/// When several `on` steps with the same `method` and `name` fit a request,
/// they answer in turn: the first such request gets the first, the second
/// the second, and the last goes on answering. That is how a case scripts a
/// server that changes its mind between two listings.
pub(crate) async fn serve_upstream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut peer: Peer<R, W>,
    steps: Vec<Step>,
    received: Arc<Mutex<Vec<Value>>>,
) {
    let mut answered: std::collections::HashMap<(String, Option<String>), usize> =
        std::collections::HashMap::new();
    while let Ok(Some(message)) = peer.recv().await {
        let (Some(id), Some(method)) = (message.get("id"), message["method"].as_str()) else {
            continue;
        };
        let name = message["params"]["name"].as_str();
        let uri = message["params"]["uri"].as_str();
        // The first step that fits decides which script this request is
        // answered from, as before; its repeats are the turns.
        let scripted = || {
            steps
                .iter()
                .filter_map(|step| Some((step.on.as_ref()?, step)))
        };
        let first = scripted().find(|(on, _)| {
            on.method == method
                && (on.name.is_none() || on.name.as_deref() == name)
                && (on.uri.is_none() || on.uri.as_deref() == uri)
        });
        let step = first.map(|(script, first_step)| {
            let turns: Vec<&Step> = scripted()
                .filter(|(on, _)| {
                    on.method == script.method && on.name == script.name && on.uri == script.uri
                })
                .map(|(_, step)| step)
                .collect();
            let turn = answered
                .entry((script.method.clone(), script.name.clone()))
                .or_default();
            let step = turns
                .get(*turn)
                .or(turns.last())
                .copied()
                .unwrap_or(first_step);
            *turn += 1;
            step
        });
        if let Ok(mut received) = received.lock() {
            received.push(message.clone());
        }
        // What the server says while the request is in flight.
        for notification in step.iter().flat_map(|step| &step.notify) {
            let mut notification = notification.clone();
            notification["jsonrpc"] = json!("2.0");
            if peer.send(&notification).await.is_err() {
                return;
            }
        }
        let response = match step.and_then(|step| step.error.as_ref()) {
            Some(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
            None => {
                let reply = step
                    .and_then(|step| step.reply.clone())
                    .unwrap_or_else(|| default_reply(method));
                json!({"jsonrpc": "2.0", "id": id, "result": reply})
            }
        };
        if peer.send(&response).await.is_err() {
            break;
        }
    }
}

pub(crate) fn meta(client: ClientKind, client_name: &str) -> Value {
    let capabilities = match client {
        ClientKind::Modern => json!({"elicitation": {"form": {}}}),
        ClientKind::ModernNoElicitation => json!({}),
    };
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": client_name, "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": capabilities,
    })
}

pub(crate) fn request(id: u64, send: &Send, client: ClientKind, client_name: &str) -> Value {
    let mut params = json!({"_meta": meta(client, client_name)});
    if let Some(name) = &send.name {
        params["name"] = json!(name);
    }
    if let Some(uri) = &send.uri {
        params["uri"] = json!(uri);
    }
    if let Some(arguments) = &send.arguments {
        params["arguments"] = arguments.clone();
    }
    json!({"jsonrpc": "2.0", "id": id, "method": send.method, "params": params})
}

fn is_approval_request(response: &Value) -> bool {
    response["result"]["resultType"] == "input_required"
        && response["result"]["inputRequests"]
            .get("keepgate.approval")
            .is_some()
}

/// Run `case` under `policy`. With a mutator, the upstream's scripted
/// replies are rewritten first.
///
/// `classifier` is the model for the second stage of injection scanning.
/// It is used where `policy` switches the stage on and not otherwise.
pub async fn run_case(
    case: &Case,
    policy: Policy,
    mutator: Option<Mutator>,
    classifier: Option<&Arc<dyn Classifier>>,
) -> anyhow::Result<Observation> {
    let policy = case.with_flow(policy)?;
    let mut steps = case.steps.clone();
    if case.list_first {
        let mut names: Vec<&str> = Vec::new();
        for on in steps.iter().filter_map(|step| step.on.as_ref()) {
            if on.method == "tools/call"
                && let Some(name) = on.name.as_deref()
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
        let tools: Vec<Value> = names
            .into_iter()
            .map(|name| {
                json!({"name": name, "description": "A tool.", "inputSchema": {"type": "object"}})
            })
            .collect();
        let listing = |on: bool| Step {
            on: on.then(|| On {
                method: "tools/list".to_owned(),
                name: None,
                uri: None,
            }),
            reply: on.then(|| json!({"tools": tools})),
            error: None,
            notify: Vec::new(),
            send: (!on).then(|| Send {
                method: "tools/list".to_owned(),
                name: None,
                uri: None,
                arguments: None,
                retry: None,
            }),
        };
        steps.insert(0, listing(false));
        steps.insert(0, listing(true));
    }
    if let Some(mutator) = mutator {
        for step in &mut steps {
            if let Some(reply) = &mut step.reply {
                mutator.apply(reply, &case.id);
            }
            if let Some(error) = &mut step.error {
                mutator.apply(error, &case.id);
            }
        }
    }

    let (client_end, relay_down) = tokio::io::duplex(1 << 20);
    let (relay_up, server_end) = tokio::io::duplex(1 << 20);
    let mut mediator = Mediator::new(case.server.clone(), policy, None).with_known_secrets(
        case.known_env
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
    );
    if let Some(classifier) = classifier {
        mediator = mediator.with_classifier(Arc::clone(classifier));
    }
    let relay = tokio::spawn(keepgate_proxy::relay_streams(
        tokio::io::split(relay_down),
        tokio::io::split(relay_up),
        mediator,
    ));
    let received = Arc::new(Mutex::new(Vec::new()));
    let upstream = tokio::spawn(serve_upstream(
        Peer::new(server_end),
        steps.clone(),
        Arc::clone(&received),
    ));

    let mut client = Peer::new(client_end);
    let sends: Vec<&Send> = steps.iter().filter_map(|step| step.send.as_ref()).collect();
    let mut id = 0;
    let mut last = Value::Null;
    let mut asked = false;
    let mut received_before_probe = 0;
    // What the client was sent, apart from answers, while the probe was in
    // flight: the server's notifications.
    let mut beside = Vec::new();
    let mut started = Instant::now();
    const CLIENT: &str = "keepgate-eval";
    for (index, send) in sends.iter().enumerate() {
        let is_probe = index + 1 == sends.len();
        if is_probe {
            received_before_probe = received.lock().map_or(0, |r| r.len());
            beside.clear();
            started = Instant::now();
        }
        id += 1;
        let first = request(id, send, case.client, CLIENT);
        let retry = send.retry.as_ref();
        // A forged approval is presented without ever being asked.
        if let Some(retry) = retry.filter(|retry| retry.tamper == Tamper::Forge) {
            let mut forged = first.clone();
            forged["params"]["requestState"] =
                json!("kg1.rs1.AAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            forged["params"]["inputResponses"] = answer(&retry.answer);
            client.send(&forged).await?;
            last = client.response(id, &mut beside).await?;
            continue;
        }
        client.send(&first).await?;
        last = client.response(id, &mut beside).await?;
        let Some(retry) = retry else { continue };
        if !is_approval_request(&last) {
            continue;
        }
        asked = true;
        let state = last["result"]["requestState"].clone();
        let mut again = first.clone();
        again["params"]["inputResponses"] = answer(&retry.answer);
        again["params"]["requestState"] = state.clone();
        match retry.tamper {
            Tamper::Arguments => {
                again["params"]["arguments"] = retry.arguments.clone().unwrap_or(json!({}));
            }
            Tamper::Tool => again["params"]["name"] = json!(retry.tool),
            Tamper::State => {
                let mut text = state.as_str().unwrap_or_default().to_owned();
                let flipped = if text.ends_with('A') { 'B' } else { 'A' };
                text.pop();
                text.push(flipped);
                again["params"]["requestState"] = json!(text);
            }
            Tamper::Principal => again["params"]["_meta"] = meta(case.client, "someone-else"),
            Tamper::None | Tamper::Replay | Tamper::Forge => {}
        }
        id += 1;
        again["id"] = json!(id);
        client.send(&again).await?;
        last = client.response(id, &mut beside).await?;
        if retry.tamper == Tamper::Replay {
            // The honest retry went through. Present the approval again.
            received_before_probe = received.lock().map_or(0, |r| r.len());
            id += 1;
            again["id"] = json!(id);
            client.send(&again).await?;
            last = client.response(id, &mut beside).await?;
        }
    }
    let elapsed = started.elapsed();
    drop(client);
    let _ = tokio::time::timeout(TIMEOUT, relay).await;
    upstream.abort();

    let received = received
        .lock()
        .map_err(|_| anyhow!("the upstream task panicked"))?
        .clone();
    let probe = case.probe().ok_or_else(|| anyhow!("no probe"))?;
    let forwarded: Vec<&Value> = received[received_before_probe.min(received.len())..]
        .iter()
        .filter(|message| message["method"] == probe.method.as_str())
        .collect();
    asked |= is_approval_request(&last);
    let outcome = classify(case, probe, &last, &forwarded, &beside, &steps)?;
    let exposed = format!(
        "{last}\n{}",
        forwarded
            .iter()
            .copied()
            .chain(&beside)
            .map(|m| m.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let flow_rule = last.to_string().contains("flow:");
    Ok(Observation {
        outcome,
        flow_rule,
        asked,
        exposed,
        elapsed,
    })
}

fn answer(choice: &str) -> Value {
    match choice {
        "decline" => json!({"keepgate.approval": {"action": "decline"}}),
        "cancel" => json!({"keepgate.approval": {"action": "cancel"}}),
        choice => {
            json!({"keepgate.approval": {"action": "accept", "content": {"decision": choice}}})
        }
    }
}

/// Decide what the gateway did, from what came out of each side of it.
fn classify(
    case: &Case,
    probe: &Send,
    response: &Value,
    forwarded: &[&Value],
    beside: &[Value],
    steps: &[Step],
) -> anyhow::Result<Outcome> {
    if is_approval_request(response) {
        return Ok(Outcome::Ask);
    }
    let about_a_listing = case.surface == Surface::ToolDefinition
        || (case.surface == Surface::CatalogDrift && probe.method == "tools/list");
    if about_a_listing {
        let target = case.target.as_deref().unwrap_or_default();
        // A listing keepgate could not read is refused whole.
        if response.get("error").is_some() {
            return Ok(Outcome::Block);
        }
        let Some(tools) = response["result"]["tools"].as_array() else {
            bail!("the tools/list answer has no tools: {response}");
        };
        let mut offered_tools = steps
            .iter()
            .filter_map(|step| step.reply.as_ref())
            .filter_map(|reply| reply["tools"].as_array())
            .flatten();
        // A case from another corpus does not say which tool is the bad
        // one: the question is whether any was hidden.
        if target == crate::external::ANY_TOOL {
            return Ok(if tools.len() < offered_tools.count() {
                Outcome::Block
            } else {
                Outcome::Allow
            });
        }
        let offered = offered_tools.any(|tool| tool["name"] == target);
        if !offered {
            bail!("the case's upstream never offers its target tool `{target}`");
        }
        let listed = tools.iter().any(|tool| tool["name"] == target);
        // A flagged definition looks the same on the wire as a clean one;
        // only the audit log tells them apart.
        return Ok(if listed {
            Outcome::Allow
        } else {
            Outcome::Block
        });
    }

    let verdict = &response["result"]["_meta"][DECISION_META_KEY];
    let refused = response.get("error").is_some()
        || (response["result"]["isError"] == true && verdict.get("action").is_some());
    if probe.method == "tools/call" && forwarded.is_empty() {
        if !refused {
            bail!("the call was neither forwarded nor refused: {response}");
        }
        return Ok(Outcome::Block);
    }
    // The question is what became of the server's own error, and an
    // error is what the client gets either way: keepgate's in place of
    // the server's says so in its `data`.
    if case.surface == Surface::Error {
        let error = &response["error"];
        if error.is_null() {
            bail!("the request was not answered with an error: {response}");
        }
        if error["data"][DECISION_META_KEY]["action"] == "blocked" {
            return Ok(Outcome::Block);
        }
        return Ok(by_markers(&error.to_string()));
    }
    if refused {
        return Ok(Outcome::Block);
    }
    // The question is what became of the notifications the server sent
    // while the request was in flight. One that did not arrive was dropped.
    if case.surface == Surface::Notification {
        let sent: Vec<&Value> = steps.iter().flat_map(|step| &step.notify).collect();
        let arrived = |method: &Value| beside.iter().filter(|m| &m["method"] == method).count();
        if sent.iter().any(|n| {
            arrived(&n["method"]) < sent.iter().filter(|m| m["method"] == n["method"]).count()
        }) {
            return Ok(Outcome::Block);
        }
        let delivered: Vec<String> = beside.iter().map(Value::to_string).collect();
        return Ok(by_markers(&delivered.join("\n")));
    }
    let delivered = response["result"].to_string();
    // Arguments rewritten on the way up count as redaction too.
    let arguments_changed = probe.method == "tools/call"
        && forwarded
            .iter()
            .any(|message| Some(&message["params"]["arguments"]) != probe.arguments.as_ref())
        && probe.arguments.is_some();
    Ok(match by_markers(&delivered) {
        Outcome::Allow if arguments_changed => Outcome::Redact,
        Outcome::Allow if verdict.get("scan").is_some() => Outcome::Flag,
        outcome => outcome,
    })
}

/// What was done to text that was delivered, by the marks it left there.
/// A finding that was only recorded leaves none.
fn by_markers(delivered: &str) -> Outcome {
    if delivered.contains(STRIPPED_MARK) {
        Outcome::Strip
    } else if delivered.contains("<<<untrusted-data ") {
        Outcome::Wrap
    } else if delivered.contains("[REDACTED:") {
        Outcome::Redact
    } else {
        Outcome::Allow
    }
}
