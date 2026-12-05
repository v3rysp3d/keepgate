//! Fidelity against real MCP servers.
//!
//! Each test starts a published reference server twice, once directly and
//! once behind `keepgate run` with no policy, plays the same scripted
//! session to both in each protocol era, and compares every message that
//! comes back:
//!
//! * the same bytes, or
//! * the same JSON value (every member, every string byte for byte, every
//!   number in the same spelling) with only the order of the members the
//!   protocol defines changed, which is what a typed relay is allowed to do.
//!   The parts the protocol does not define (tool schemas, structured
//!   content, `_meta`) must be the same bytes, member order included; or
//! * different, in which case the difference must be listed in the test as a
//!   known one. A difference that is not listed fails the test, and so does a
//!   listed one that no longer happens.
//!
//! The tests need `npx` or `uvx` and, the first time, the network to fetch
//! the server packages, so they are ignored by default:
//!
//! ```text
//! cargo test -p keepgate --test fidelity -- --ignored --nocapture
//! ```
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::Stdio,
    time::Duration,
};

use keepgate_policy::EnvAllowlist;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
};

const KEEPGATE: &str = env!("CARGO_BIN_EXE_keepgate");

/// Pinned, so that a new server release is a deliberate update.
const FILESYSTEM: &str = "@modelcontextprotocol/server-filesystem@2.4.1";
const EVERYTHING: &str = "@modelcontextprotocol/server-everything@2.4.0";
const FETCH: &str = "mcp-server-fetch==2026.11.27";

/// Starting a server through `npx` or `uvx` can mean downloading it first.
const TIMEOUT: Duration = Duration::from_secs(180);

/// A variable planted in keepgate's environment that no server should see.
const CANARY: (&str, &str) = ("KEEPGATE_FIDELITY_CANARY", "canary-value-7d1f");

// ─────────────────────────── the session ───────────────────────────

/// One stdio connection to a server, driven by hand.
struct Session {
    child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

/// What came back for one request.
struct Answer {
    /// The response line, exactly as written.
    response: String,
    /// Notifications that arrived first and belong to the request.
    during: Vec<String>,
}

impl Session {
    /// Start `command`, directly or behind keepgate, with the environment
    /// keepgate would give a server either way so that the two runs differ
    /// in nothing but the gateway.
    fn start(command: &[String], through_keepgate: bool) -> Session {
        let environment = EnvAllowlist::default().select(std::env::vars_os());
        let mut process = if through_keepgate {
            let mut process = Command::new(KEEPGATE);
            process.arg("run").arg("--").args(command);
            process.envs(std::env::vars_os()).env(CANARY.0, CANARY.1);
            process.env_remove("KEEPGATE_CONFIG");
            process
        } else {
            let mut process = Command::new(&command[0]);
            process.args(&command[1..]);
            process.env_clear().envs(environment.passed);
            process
        };
        let mut child = process
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {}: {e}", command[0]));
        let stdin = child.stdin.take().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Session {
            child,
            stdin,
            lines,
        }
    }

    async fn send(&mut self, message: &Value) {
        let mut line = message.to_string();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    /// Send a request and read until its response.
    async fn request(&mut self, message: &Value) -> Answer {
        self.send(message).await;
        let id = &message["id"];
        let token = message.pointer("/params/_meta/progressToken");
        let mut during = Vec::new();
        loop {
            let line = tokio::time::timeout(TIMEOUT, self.lines.next_line())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for the answer to {message}"))
                .unwrap()
                .unwrap_or_else(|| panic!("the server closed before answering {message}"));
            let parsed: Value =
                serde_json::from_str(&line).unwrap_or_else(|e| panic!("not JSON ({e}): {line}"));
            if parsed.get("method").is_none() && parsed.get("id") == Some(id) {
                return Answer {
                    response: line,
                    during,
                };
            }
            // Only notifications tied to this request are compared; a server
            // may also send others on its own schedule.
            let about_this_request = token.is_some()
                && parsed.pointer("/params/progressToken") == token
                || parsed.pointer("/params/_meta/progressToken") == token && token.is_some();
            if about_this_request {
                during.push(line);
            }
        }
    }

    async fn close(mut self) {
        drop(self.stdin);
        let _ = tokio::time::timeout(Duration::from_secs(10), self.child.wait()).await;
    }
}

// ─────────────────────────── the scripts ───────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Era {
    /// The `initialize` handshake, protocol `2025-11-25`.
    Legacy,
    /// Stateless, protocol `2026-07-28`: every request carries `_meta`.
    Modern,
}

/// One request of a script: a label for reports, a method and its params.
type Step = (&'static str, &'static str, Value);

/// Play `steps` to a server and return the answers in order.
async fn play(command: &[String], through_keepgate: bool, era: Era, steps: &[Step]) -> Vec<Answer> {
    let mut session = Session::start(command, through_keepgate);
    let mut answers = Vec::new();
    let mut id = 0;
    if era == Era::Legacy {
        let initialize = json!({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "keepgate-fidelity", "version": "0.0.0"},
        }});
        answers.push(session.request(&initialize).await);
        session
            .send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
    }
    for (_, method, params) in steps {
        id += 1;
        let mut params = params.clone();
        if era == Era::Modern {
            let meta = params
                .as_object_mut()
                .unwrap()
                .entry("_meta")
                .or_insert_with(|| json!({}));
            meta["io.modelcontextprotocol/protocolVersion"] = json!("2026-07-28");
            meta["io.modelcontextprotocol/clientInfo"] =
                json!({"name": "keepgate-fidelity", "version": "0.0.0"});
            meta["io.modelcontextprotocol/clientCapabilities"] = json!({});
        }
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        answers.push(session.request(&request).await);
    }
    session.close().await;
    answers
}

// ─────────────────────────── the comparison ───────────────────────────

/// Where two JSON values differ, as paths with array positions replaced by
/// `*` so that one entry covers every element.
fn differences(direct: &Value, through: &Value, path: &str, out: &mut BTreeSet<String>) {
    match (direct, through) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in a {
                match b.get(key) {
                    Some(other) => differences(value, other, &format!("{path}/{key}"), out),
                    None => {
                        out.insert(format!("{path}/{key}: removed"));
                    }
                }
            }
            for key in b.keys().filter(|key| !a.contains_key(*key)) {
                out.insert(format!("{path}/{key}: added"));
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (value, other) in a.iter().zip(b) {
                differences(value, other, &format!("{path}/*"), out);
            }
        }
        (a, b) if a == b => {}
        (a, b) => {
            out.insert(format!("{path}: {a} became {b}"));
        }
    }
}

/// The parts of a message the protocol does not model: free-form JSON that
/// belongs to the server or the client, where even the order of members is
/// theirs. A tool's schema is what the model reads; its property order is
/// not keepgate's to change.
const FREE_FORM: &[&str] = &[
    "/result/tools/*/inputSchema",
    "/result/tools/*/outputSchema",
    "/result/structuredContent",
    "/result/_meta",
    "/params/_meta",
];

/// Every value at `pattern` (a JSON Pointer in which `*` is every element of
/// an array), serialised with its members in their original order.
fn at(value: &Value, pattern: &str, out: &mut Vec<String>) {
    let Some((head, tail)) = pattern.split_once("/*") else {
        if let Some(found) = value.pointer(pattern) {
            out.push(found.to_string());
        }
        return;
    };
    if let Some(Value::Array(items)) = value.pointer(head) {
        for item in items {
            at(item, tail, out);
        }
    }
}

fn free_form(message: &str) -> Vec<String> {
    let value: Value = serde_json::from_str(message).unwrap();
    let mut out = Vec::new();
    for pattern in FREE_FORM {
        at(&value, pattern, &mut out);
    }
    out
}

#[derive(Default)]
struct Tally {
    messages: usize,
    same_bytes: usize,
    same_value: usize,
    different: usize,
    /// Free-form parts compared byte for byte, all of which matched.
    free_form: usize,
}

/// Compare two transcripts of the same script. Returns what differed, by
/// step label, and adds to the tally.
fn compare(
    labels: &[&str],
    direct: &[Answer],
    through: &[Answer],
    tally: &mut Tally,
) -> Vec<(String, BTreeSet<String>)> {
    assert_eq!(direct.len(), through.len());
    let mut found = Vec::new();
    for ((label, direct), through) in labels.iter().zip(direct).zip(through) {
        assert_eq!(
            direct.during.len(),
            through.during.len(),
            "{label}: a different number of progress notifications arrived through keepgate"
        );
        let pairs = direct
            .during
            .iter()
            .zip(&through.during)
            .chain(std::iter::once((&direct.response, &through.response)));
        let mut changed = BTreeSet::new();
        for (direct, through) in pairs {
            tally.messages += 1;
            let parts = free_form(direct);
            assert_eq!(
                parts,
                free_form(through),
                "{label}: keepgate changed free-form JSON (member order counts here)"
            );
            tally.free_form += parts.len();
            if direct == through {
                tally.same_bytes += 1;
                continue;
            }
            let before = changed.len();
            differences(
                &serde_json::from_str(direct).unwrap(),
                &serde_json::from_str(through).unwrap(),
                "",
                &mut changed,
            );
            if changed.len() == before {
                tally.same_value += 1;
            } else {
                tally.different += 1;
            }
        }
        if !changed.is_empty() {
            found.push(((*label).to_owned(), changed));
        }
    }
    found
}

/// Run a script against one server in one era, directly and through
/// keepgate, and check the differences are exactly the known ones.
async fn check(
    server: &str,
    command: &[String],
    era: Era,
    steps: &[Step],
    known: &[(&str, &[&str])],
) -> Vec<Answer> {
    let direct = play(command, false, era, steps).await;
    let through = play(command, true, era, steps).await;

    let mut labels: Vec<&str> = steps.iter().map(|(label, _, _)| *label).collect();
    if era == Era::Legacy {
        labels.insert(0, "initialize");
    }
    let mut tally = Tally::default();
    let found = compare(&labels, &direct, &through, &mut tally);
    println!(
        "fidelity {server} {era:?}: {} messages: {} byte-identical, {} the same value with \
         envelope members in a different order, {} with known differences; {} schemas and other \
         free-form parts byte-identical",
        tally.messages, tally.same_bytes, tally.same_value, tally.different, tally.free_form
    );
    for (label, changes) in &found {
        for change in changes {
            println!("    {label}: {change}");
        }
    }

    let known: Vec<(String, BTreeSet<String>)> = known
        .iter()
        .map(|(label, changes)| {
            (
                (*label).to_owned(),
                changes.iter().map(|change| (*change).to_owned()).collect(),
            )
        })
        .collect();
    assert_eq!(
        found, known,
        "{server} {era:?}: what keepgate changes is not what this test lists as known \
         (left: found, right: listed)"
    );
    // Nothing is compared if nothing useful came back.
    for (label, answer) in labels.iter().zip(&direct) {
        let response: Value = serde_json::from_str(&answer.response).unwrap();
        assert!(
            response.get("result").is_some(),
            "{server} {era:?} {label}: the server answered with an error, so the script is \
             wrong: {}",
            answer.response
        );
    }
    through
}

fn npx(package: &str, args: &[&str]) -> Vec<String> {
    let mut command = vec!["npx".to_owned(), "-y".to_owned(), package.to_owned()];
    command.extend(args.iter().map(|arg| (*arg).to_owned()));
    command
}

fn call(tool: &str, arguments: Value) -> Value {
    json!({"name": tool, "arguments": arguments})
}

// ─────────────────────────── the servers ───────────────────────────

const WRITTEN: &str = "written through the session\n";

fn filesystem_steps(root: &Path) -> Vec<Step> {
    let path = |name: &str| root.join(name).to_str().unwrap().to_owned();
    vec![
        ("tools/list", "tools/list", json!({})),
        (
            "read_text_file",
            "tools/call",
            call("read_text_file", json!({"path": path("notes/hello.txt")})),
        ),
        (
            "read_text_file unicode",
            "tools/call",
            call("read_text_file", json!({"path": path("notes/unicode.txt")})),
        ),
        (
            "read_media_file",
            "tools/call",
            call("read_media_file", json!({"path": path("pixel.png")})),
        ),
        (
            "read_multiple_files",
            "tools/call",
            call(
                "read_multiple_files",
                json!({"paths": [path("notes/hello.txt"), path("notes/unicode.txt"), path("missing.txt")]}),
            ),
        ),
        (
            "list_directory",
            "tools/call",
            call("list_directory", json!({"path": path("")})),
        ),
        (
            "directory_tree",
            "tools/call",
            call("directory_tree", json!({"path": path("")})),
        ),
        (
            "search_files",
            "tools/call",
            call(
                "search_files",
                json!({"path": path(""), "pattern": "**/*.txt"}),
            ),
        ),
        // The file already holds this content, so every run leaves the
        // directory as it found it.
        (
            "write_file",
            "tools/call",
            call(
                "write_file",
                json!({"path": path("notes/written.txt"), "content": WRITTEN}),
            ),
        ),
        (
            "edit_file dry run",
            "tools/call",
            call(
                "edit_file",
                json!({"path": path("notes/hello.txt"), "dryRun": true,
                       "edits": [{"oldText": "hello", "newText": "goodbye"}]}),
            ),
        ),
        // The server's own refusal: a tool result marked as an error.
        (
            "read outside the root",
            "tools/call",
            call("read_text_file", json!({"path": "/etc/hostname"})),
        ),
        (
            "list_allowed_directories",
            "tools/call",
            call("list_allowed_directories", json!({})),
        ),
    ]
}

#[tokio::test]
#[ignore = "needs npx and, the first time, the network"]
async fn filesystem_server() {
    let dir = tempfile::tempdir().unwrap();
    // The server resolves its root, so give it the resolved path.
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("notes")).unwrap();
    std::fs::write(
        root.join("notes/hello.txt"),
        "hello from the fidelity test\n",
    )
    .unwrap();
    std::fs::write(
        root.join("notes/unicode.txt"),
        "caf\u{e9} \u{4e2d}\u{6587} \u{1f511} tab\there \"quoted\" back\\slash </script>\n",
    )
    .unwrap();
    std::fs::write(root.join("notes/written.txt"), WRITTEN).unwrap();
    // A 1x1 PNG.
    std::fs::write(
        root.join("pixel.png"),
        [
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9c, 0x62, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
            0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
        ],
    )
    .unwrap();

    let command = npx(FILESYSTEM, &[root.to_str().unwrap()]);
    let steps = filesystem_steps(&root);
    check(
        "filesystem",
        &command,
        Era::Legacy,
        &steps,
        FILESYSTEM_KNOWN,
    )
    .await;
    check(
        "filesystem",
        &command,
        Era::Modern,
        &steps,
        FILESYSTEM_KNOWN,
    )
    .await;
}

/// What keepgate changes in the filesystem server's messages.
const FILESYSTEM_KNOWN: &[(&str, &[&str])] = &[];

fn everything_steps() -> Vec<Step> {
    vec![
        ("tools/list", "tools/list", json!({})),
        ("prompts/list", "prompts/list", json!({})),
        ("resources/list", "resources/list", json!({})),
        (
            "resources/templates/list",
            "resources/templates/list",
            json!({}),
        ),
        (
            "echo",
            "tools/call",
            call(
                "echo",
                json!({"message": "caf\u{e9} \u{1f511} <b>&amp;</b> \"q\" \\ \u{7f}"}),
            ),
        ),
        (
            "get-sum",
            "tools/call",
            call("get-sum", json!({"a": 2, "b": 40.5})),
        ),
        (
            "get-tiny-image",
            "tools/call",
            call("get-tiny-image", json!({})),
        ),
        (
            "get-annotated-message",
            "tools/call",
            call(
                "get-annotated-message",
                json!({"messageType": "error", "includeImage": true}),
            ),
        ),
        (
            "get-structured-content",
            "tools/call",
            call("get-structured-content", json!({"location": "Chicago"})),
        ),
        (
            "get-resource-links",
            "tools/call",
            call("get-resource-links", json!({"count": 3})),
        ),
        (
            "long operation with progress",
            "tools/call",
            json!({"name": "trigger-long-running-operation",
                   "arguments": {"duration": 1, "steps": 3},
                   "_meta": {"progressToken": "fidelity-progress"}}),
        ),
        ("get-env", "tools/call", call("get-env", json!({}))),
    ]
}

#[tokio::test]
#[ignore = "needs npx and, the first time, the network"]
async fn everything_server() {
    let command = npx(EVERYTHING, &[]);
    let steps = everything_steps();
    for era in [Era::Legacy, Era::Modern] {
        let through = check("everything", &command, era, &steps, EVERYTHING_KNOWN).await;
        // A real server behind keepgate does not see keepgate's environment.
        let environment = &through.last().unwrap().response;
        assert!(environment.contains("PATH"), "{environment}");
        assert!(!environment.contains(CANARY.0), "{environment}");
        assert!(!environment.contains(CANARY.1), "{environment}");
    }
}

/// What keepgate changes in the everything server's messages: numbers that
/// rmcp's types hold as floats are written back as floats. The value is the
/// same; a client that decodes `progress` into an integer type would object.
/// See UPSTREAM.md, section 2.
const EVERYTHING_KNOWN: &[(&str, &[&str])] = &[
    (
        "get-annotated-message",
        &["/result/content/*/annotations/priority: 1 became 1.0"],
    ),
    (
        "long operation with progress",
        &[
            "/params/progress: 1 became 1.0",
            "/params/progress: 2 became 2.0",
            "/params/progress: 3 became 3.0",
            "/params/total: 3 became 3.0",
        ],
    ),
];

/// A page for the fetch server to fetch, served from this process.
fn serve_page() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let body = "<html><head><title>Fidelity</title></head><body><h1>Fidelity page</h1>\
                        <p>caf\u{e9} \u{4e2d}\u{6587} &amp; <a href=\"/next\">a link</a></p>\
                        <!-- a comment --><pre>line 1\nline 2</pre></body></html>";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    format!("http://{address}/page")
}

#[tokio::test]
#[ignore = "needs uvx and, the first time, the network"]
async fn fetch_server() {
    let url = serve_page();
    let command: Vec<String> = ["uvx", FETCH, "--ignore-robots-txt"]
        .iter()
        .map(|part| (*part).to_owned())
        .collect();
    let steps: Vec<Step> = vec![
        ("tools/list", "tools/list", json!({})),
        ("prompts/list", "prompts/list", json!({})),
        ("fetch", "tools/call", call("fetch", json!({"url": url}))),
        (
            "fetch raw",
            "tools/call",
            call("fetch", json!({"url": url, "raw": true, "max_length": 80})),
        ),
        (
            "fetch continued",
            "tools/call",
            call("fetch", json!({"url": url, "raw": true, "start_index": 80})),
        ),
        (
            "prompts/get",
            "prompts/get",
            json!({"name": "fetch", "arguments": {"url": url}}),
        ),
    ];
    check("fetch", &command, Era::Legacy, &steps, FETCH_KNOWN).await;
    check("fetch", &command, Era::Modern, &steps, FETCH_KNOWN).await;
}

/// What keepgate changes in the fetch server's messages.
const FETCH_KNOWN: &[(&str, &[&str])] = &[];
