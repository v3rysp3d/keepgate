//! Client configurations: finding the MCP servers a client is set up with,
//! putting `keepgate run` in front of the stdio ones, taking it out again,
//! and checking which are routed through keepgate.
//!
//! Where the files are and what is in them comes from each client's own
//! documentation, read on 2026-12-08:
//!
//! - Claude Code, <https://code.claude.com/docs/en/mcp>: project scope is
//!   `.mcp.json` in the project root; user scope is `mcpServers` at the top
//!   of `~/.claude.json`; local scope is `projects.<path>.mcpServers` in the
//!   same file. An entry with no `type` is a stdio server (`command`,
//!   `args`, `env`); `type` is otherwise `http` (alias `streamable-http`),
//!   `sse`, `ws` or `sdk`. `${VAR}` and `${VAR:-default}` are expanded in
//!   `command`, `args`, `env`, `url` and `headers`.
//! - Claude Code, <https://code.claude.com/docs/en/managed-mcp>: an
//!   administrator's `managed-mcp.json` is at
//!   `/Library/Application Support/ClaudeCode/` (macOS), `/etc/claude-code/`
//!   (Linux and WSL) or `C:\Program Files\ClaudeCode\` (Windows), in the
//!   format of `.mcp.json`. keepgate reads it and never writes it.
//! - Claude Desktop,
//!   <https://modelcontextprotocol.io/docs/develop/connect-local-servers>:
//!   `~/Library/Application Support/Claude/claude_desktop_config.json`
//!   (macOS), `%APPDATA%\Claude\claude_desktop_config.json` (Windows),
//!   `~/.config/Claude/claude_desktop_config.json` (Linux); servers under
//!   `mcpServers` with `command`, `args` and `env`.
//! - Cursor, <https://cursor.com/docs/context/mcp> (which redirected to
//!   <https://docs.grok.com/build/agents-window/mcp> on that date):
//!   `.cursor/mcp.json` in the project and `~/.cursor/mcp.json`; servers
//!   under `mcpServers`; stdio entries have `command`, `args`, `env` and
//!   `envFile`, remote ones `url` and `headers`; `${env:NAME}` is expanded.
//! - VS Code,
//!   <https://code.visualstudio.com/docs/copilot/reference/mcp-configuration>:
//!   `.vscode/mcp.json` in the workspace; servers under `servers`, each
//!   with a `type` of `stdio`, `http` or `sse`. (The page gives no path for
//!   the user profile's `mcp.json`; pass it with `--client-config`.)
//!
//! A file is changed by replacing the text of the two values that change
//! (`command` and `args`) and nothing else, so everything around them, and
//! every other member of the entry, stays byte for byte as it was. The
//! values of `env` and `headers` are never printed.

use std::{
    collections::HashMap,
    ops::Range,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::Context as _;
use keepgate_detect::secrets::{Redactor, SecretScanner};
use keepgate_policy::{Config, EnvAllowlist};
use keepgate_proxy::{PinStore, printable};
use serde_json::Value;

use crate::{
    cli::{Client, DoctorArgs, InitArgs},
    commands::{expand_home, state_dir},
    doctor::{Level, Report, check_policy, resolve_program, unpinned_package},
    exit,
    init::{is_plain_name, starter_policy},
};

// ---------------------------------------------------------------------------
// Where the files are
// ---------------------------------------------------------------------------

/// One configuration file a client reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Location {
    pub(crate) path: PathBuf,
    /// What the client calls it.
    pub(crate) what: &'static str,
    /// Deployed by an administrator: read, never written.
    pub(crate) managed: bool,
}

/// The directories the locations are worked out from.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    pub(crate) home: Option<PathBuf>,
    pub(crate) cwd: PathBuf,
    /// `%APPDATA%`, on Windows.
    pub(crate) appdata: Option<PathBuf>,
}

impl Places {
    fn here() -> Self {
        Self {
            home: std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from),
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            appdata: std::env::var_os("APPDATA").map(PathBuf::from),
        }
    }
}

impl Client {
    fn name(self) -> &'static str {
        match self {
            Client::ClaudeCode => "claude-code",
            Client::ClaudeDesktop => "claude-desktop",
            Client::Cursor => "cursor",
            Client::Vscode => "vscode",
        }
    }
}

/// Every file `client` reads MCP servers from, whether or not it exists.
/// The sources are in the module documentation.
pub(crate) fn locations(client: Client, places: &Places) -> Vec<Location> {
    let mut out = Vec::new();
    let mut add = |path: PathBuf, what: &'static str, managed: bool| {
        out.push(Location {
            path,
            what,
            managed,
        });
    };
    let home = places.home.as_deref();
    match client {
        Client::ClaudeCode => {
            add(places.cwd.join(".mcp.json"), "project scope", false);
            if let Some(home) = home {
                add(home.join(".claude.json"), "user and local scopes", false);
            }
            let managed = if cfg!(target_os = "macos") {
                "/Library/Application Support/ClaudeCode/managed-mcp.json"
            } else if cfg!(windows) {
                "C:\\Program Files\\ClaudeCode\\managed-mcp.json"
            } else {
                "/etc/claude-code/managed-mcp.json"
            };
            add(PathBuf::from(managed), "managed by an administrator", true);
        }
        Client::ClaudeDesktop => {
            let dir = if cfg!(target_os = "macos") {
                home.map(|home| home.join("Library/Application Support/Claude"))
            } else if cfg!(windows) {
                places
                    .appdata
                    .as_ref()
                    .map(|appdata| appdata.join("Claude"))
            } else {
                home.map(|home| home.join(".config/Claude"))
            };
            if let Some(dir) = dir {
                add(dir.join("claude_desktop_config.json"), "desktop app", false);
            }
        }
        Client::Cursor => {
            add(places.cwd.join(".cursor/mcp.json"), "project", false);
            if let Some(home) = home {
                add(home.join(".cursor/mcp.json"), "global", false);
            }
        }
        Client::Vscode => add(places.cwd.join(".vscode/mcp.json"), "workspace", false),
    }
    out
}

// ---------------------------------------------------------------------------
// What is in them
// ---------------------------------------------------------------------------

/// How a stdio server is started, as its entry says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Launch {
    pub(crate) command: String,
    /// `None` when the entry has no `args` member.
    pub(crate) args: Option<Vec<String>>,
    /// The names in the entry's `env`. Names only.
    pub(crate) env: Vec<String>,
}

impl Launch {
    fn words(&self) -> Vec<String> {
        let mut words = vec![self.command.clone()];
        words.extend(self.args.iter().flatten().cloned());
        words
    }
}

/// The `keepgate run` invocation an entry holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Wrap {
    pub(crate) config: Option<String>,
    pub(crate) server: String,
    pub(crate) inherit_env: Vec<String>,
    pub(crate) observe: bool,
    /// The entry had no `args` member before it was wrapped.
    pub(crate) bare: bool,
    /// The server command and its arguments: what follows `--`.
    pub(crate) original: Vec<String>,
}

/// What kind of entry a server has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Started as a process, not through keepgate.
    Stdio(Launch),
    /// Started through `keepgate run`. The second member is why the
    /// invocation could not be read, when it could not.
    Wrapped(Launch, Result<Wrap, String>),
    /// Reached over the network: `http`, `sse`, `ws`.
    Remote(String),
    /// Anything else, and why.
    Other(String),
}

/// One server found in a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Server {
    /// Set for an entry that belongs to one project inside a shared file
    /// (Claude Code's local scope): the project's path.
    pub(crate) project: Option<String>,
    /// The member names from the top of the document down to the entry.
    pub(crate) pointer: Vec<String>,
    pub(crate) name: String,
    pub(crate) kind: Kind,
}

/// Whether `command` runs keepgate: its file name, without `.exe`, is
/// `keepgate`.
fn is_keepgate(command: &str) -> bool {
    let file = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let lower = file.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower) == "keepgate"
}

/// Read the arguments of a `keepgate run` invocation as `run` would. The
/// environment is not consulted: this is what the entry says.
pub(crate) fn parse_run(args: &[String]) -> Result<Wrap, String> {
    let mut wrap = Wrap {
        server: "default".to_owned(),
        ..Wrap::default()
    };
    let mut words = args.iter().skip(1);
    while let Some(word) = words.next() {
        if word == "--" {
            wrap.original = words.cloned().collect();
            if wrap.original.is_empty() {
                return Err("no server command follows `--`".to_owned());
            }
            return Ok(wrap);
        }
        let (flag, inline) = match word.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_owned())),
            _ => (word.as_str(), None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| words.next().cloned())
                .ok_or_else(|| format!("`{flag}` has no value"))
        };
        match flag {
            "--config" | "-c" => wrap.config = Some(value()?),
            "--server" => wrap.server = value()?,
            "--inherit-env" => wrap
                .inherit_env
                .extend(value()?.split(',').map(str::to_owned)),
            "--audit-log" | "--state-dir" => {
                value()?;
            }
            "--observe" => wrap.observe = true,
            "--init-bare" => wrap.bare = true,
            other => {
                return Err(format!(
                    "`{}` is not an option of `keepgate run`",
                    printable(other, 40)
                ));
            }
        }
    }
    Err("there is no `--` before the server command".to_owned())
}

/// The arguments `init --client` gives `keepgate run` for a server.
fn run_args(policy: &Path, server: &str, inherit_env: &[String], launch: &Launch) -> Vec<String> {
    let mut args = vec![
        "run".to_owned(),
        "--config".to_owned(),
        policy.display().to_string(),
        "--server".to_owned(),
        server.to_owned(),
    ];
    for name in inherit_env {
        args.push("--inherit-env".to_owned());
        args.push(name.clone());
    }
    if launch.args.is_none() {
        args.push("--init-bare".to_owned());
    }
    args.push("--".to_owned());
    args.extend(launch.words());
    args
}

fn classify(entry: &Value) -> Kind {
    let Some(entry) = entry.as_object() else {
        return Kind::Other("its entry is not an object".to_owned());
    };
    let kind = entry.get("type").and_then(Value::as_str);
    match kind {
        Some(remote @ ("http" | "streamable-http" | "sse" | "ws")) => {
            return Kind::Remote(remote.to_owned());
        }
        Some("sdk") => return Kind::Other("it runs inside the client (`sdk`)".to_owned()),
        Some("stdio") | None => {}
        Some(other) => {
            return Kind::Other(format!(
                "keepgate does not know the type `{}`",
                printable(other, 32)
            ));
        }
    }
    if entry.contains_key("url") && !entry.contains_key("command") {
        return Kind::Remote("remote".to_owned());
    }
    let Some(command) = entry.get("command").and_then(Value::as_str) else {
        return Kind::Other("it has no `command` that is a string".to_owned());
    };
    let args = match entry.get("args") {
        None => None,
        Some(Value::Array(items)) => {
            let strings: Option<Vec<String>> = items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect();
            match strings {
                Some(strings) => Some(strings),
                None => return Kind::Other("its `args` are not all strings".to_owned()),
            }
        }
        Some(_) => return Kind::Other("its `args` is not a list".to_owned()),
    };
    let env = entry
        .get("env")
        .and_then(Value::as_object)
        .map(|env| env.keys().cloned().collect())
        .unwrap_or_default();
    let launch = Launch {
        command: command.to_owned(),
        args,
        env,
    };
    let runs_keepgate = is_keepgate(&launch.command)
        && launch
            .args
            .as_ref()
            .is_some_and(|args| args.first().is_some_and(|first| first == "run"));
    if runs_keepgate {
        let wrap = parse_run(launch.args.as_deref().unwrap_or_default());
        Kind::Wrapped(launch, wrap)
    } else {
        Kind::Stdio(launch)
    }
}

/// Every server in a configuration document: under `mcpServers` (Claude
/// Code, Claude Desktop, Cursor), under `servers` (VS Code), and under
/// `projects.<path>.mcpServers` (Claude Code's local scope).
pub(crate) fn servers(document: &Value) -> Vec<Server> {
    let mut out = Vec::new();
    let mut collect = |map: &Value, pointer: &[&str], project: Option<&str>| {
        let Some(map) = map.as_object() else {
            return;
        };
        for (name, entry) in map {
            let mut path: Vec<String> = pointer.iter().map(|part| (*part).to_owned()).collect();
            path.push(name.clone());
            out.push(Server {
                project: project.map(str::to_owned),
                pointer: path,
                name: name.clone(),
                kind: classify(entry),
            });
        }
    };
    collect(&document["mcpServers"], &["mcpServers"], None);
    // `servers` is VS Code's name for the same thing. Only a map of
    // objects is taken for one.
    if document["servers"]
        .as_object()
        .is_some_and(|map| map.values().all(Value::is_object))
    {
        collect(&document["servers"], &["servers"], None);
    }
    if let Some(projects) = document["projects"].as_object() {
        for (path, project) in projects {
            collect(
                &project["mcpServers"],
                &["projects", path, "mcpServers"],
                Some(path),
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Changing the text of a document
// ---------------------------------------------------------------------------

/// One member of an object in the text.
#[derive(Debug)]
struct Member {
    key: String,
    key_start: usize,
    value: Range<usize>,
}

fn skip_ws(bytes: &[u8], mut at: usize) -> usize {
    while bytes
        .get(at)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
    {
        at += 1;
    }
    at
}

/// The index after the string that starts at `at`.
fn skip_string(bytes: &[u8], at: usize) -> Option<usize> {
    let mut at = at + 1;
    loop {
        match bytes.get(at)? {
            b'"' => return Some(at + 1),
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
}

/// The index after the value that starts at `at`.
fn skip_value(bytes: &[u8], at: usize) -> Option<usize> {
    match bytes.get(at)? {
        b'"' => skip_string(bytes, at),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut at = at;
            loop {
                match bytes.get(at)? {
                    b'"' => {
                        at = skip_string(bytes, at)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(at + 1);
                        }
                    }
                    _ => {}
                }
                at += 1;
            }
        }
        _ => {
            let mut at = at;
            while bytes.get(at).is_some_and(|byte| {
                !matches!(byte, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
            }) {
                at += 1;
            }
            Some(at)
        }
    }
}

/// The members of the object whose `{` is at `start`.
fn members(text: &str, start: usize) -> Option<Vec<Member>> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'{') {
        return None;
    }
    let mut out = Vec::new();
    let mut at = skip_ws(bytes, start + 1);
    if bytes.get(at) == Some(&b'}') {
        return Some(out);
    }
    loop {
        let key_start = at;
        if bytes.get(at) != Some(&b'"') {
            return None;
        }
        let key_end = skip_string(bytes, at)?;
        let key: String = serde_json::from_str(text.get(key_start..key_end)?).ok()?;
        at = skip_ws(bytes, key_end);
        if bytes.get(at) != Some(&b':') {
            return None;
        }
        let value_start = skip_ws(bytes, at + 1);
        let value_end = skip_value(bytes, value_start)?;
        out.push(Member {
            key,
            key_start,
            value: value_start..value_end,
        });
        at = skip_ws(bytes, value_end);
        match bytes.get(at)? {
            b',' => at = skip_ws(bytes, at + 1),
            b'}' => return Some(out),
            _ => return None,
        }
    }
}

/// The elements of the array whose `[` is at `start`.
fn elements(text: &str, start: usize) -> Option<Vec<Range<usize>>> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let mut out = Vec::new();
    let mut at = skip_ws(bytes, start + 1);
    if bytes.get(at) == Some(&b']') {
        return Some(out);
    }
    loop {
        let end = skip_value(bytes, at)?;
        out.push(at..end);
        at = skip_ws(bytes, end);
        match bytes.get(at)? {
            b',' => at = skip_ws(bytes, at + 1),
            b']' => return Some(out),
            _ => return None,
        }
    }
}

/// Where in the text the value at `pointer` is. When a name is given more
/// than once the last is taken, as a JSON parser takes it.
fn locate(text: &str, pointer: &[String]) -> Option<Range<usize>> {
    let bytes = text.as_bytes();
    let start = skip_ws(bytes, 0);
    let mut range = start..skip_value(bytes, start)?;
    for name in pointer {
        range = members(text, range.start)?
            .into_iter()
            .rfind(|member| &member.key == name)?
            .value;
    }
    Some(range)
}

/// The white space that ends at `at`.
fn space_before(text: &str, at: usize) -> &str {
    let head = text.get(..at).unwrap_or_default();
    let trimmed = head.trim_end_matches([' ', '\t', '\n', '\r']);
    head.get(trimmed.len()..).unwrap_or_default()
}

/// One step of indentation in the document: what the first indented line
/// starts with. Two spaces when nothing is indented.
fn indent_unit(text: &str) -> &str {
    text.lines()
        .find_map(|line| {
            let rest = line.trim_start_matches([' ', '\t']);
            let indent = line.get(..line.len() - rest.len()).unwrap_or_default();
            (!indent.is_empty() && !rest.is_empty()).then_some(indent)
        })
        .unwrap_or("  ")
}

/// How an array is laid out.
#[derive(Debug, PartialEq, Eq)]
enum Layout {
    /// `["a", "b"]`: what goes between two elements.
    Inline(String),
    /// One element to a line: what goes before each element, and what goes
    /// before the closing bracket.
    Lines { item: String, close: String },
}

fn render(items: &[String], layout: &Layout) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|item| Value::String(item.clone()).to_string())
        .collect();
    match layout {
        _ if quoted.is_empty() => "[]".to_owned(),
        Layout::Inline(between) => format!("[{}]", quoted.join(between)),
        Layout::Lines { item, close } => {
            let body: Vec<String> = quoted.iter().map(|q| format!("{item}{q}")).collect();
            format!("[{}{close}]", body.join(","))
        }
    }
}

/// The layout for a member's array when there is no array to copy it from:
/// like its surroundings. `spaced` says whether the entry puts a space
/// after its colons.
fn layout_beside(key_space: &str, unit: &str, spaced: bool) -> Layout {
    if key_space.contains('\n') {
        Layout::Lines {
            item: format!("{key_space}{unit}"),
            close: key_space.to_owned(),
        }
    } else {
        Layout::Inline(if spaced { ", " } else { "," }.to_owned())
    }
}

/// The layout of the array at `array`, for writing another in its place.
fn layout_of(
    text: &str,
    array: &Range<usize>,
    key_space: &str,
    unit: &str,
    spaced: bool,
) -> Layout {
    let found = elements(text, array.start).unwrap_or_default();
    let (Some(first), Some(last)) = (found.first(), found.last()) else {
        return layout_beside(key_space, unit, spaced);
    };
    let item = text.get(array.start + 1..first.start).unwrap_or_default();
    if item.contains('\n') {
        return Layout::Lines {
            item: item.to_owned(),
            close: text
                .get(last.end..array.end.saturating_sub(1))
                .unwrap_or_default()
                .to_owned(),
        };
    }
    match found.get(1) {
        Some(second) => {
            Layout::Inline(text.get(first.end..second.start).unwrap_or(", ").to_owned())
        }
        None => layout_beside("", unit, spaced),
    }
}

/// A replacement of part of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Edit {
    range: Range<usize>,
    text: String,
}

/// The edits that give the entry at `entry` this `command` and these
/// `args` (`None`: no `args` member at all) and leave the rest alone.
fn set_launch(
    text: &str,
    entry: &Range<usize>,
    command: &str,
    args: Option<&[String]>,
) -> Option<Vec<Edit>> {
    let unit = indent_unit(text);
    let found = members(text, entry.start)?;
    let command_at = found.iter().rposition(|member| member.key == "command")?;
    let command_member = found.get(command_at)?;
    // What the entry puts between a name and its value: `:` or `: `.
    let colon = text
        .get(skip_string(text.as_bytes(), command_member.key_start)?..command_member.value.start)?;
    let spaced = colon.ends_with(' ');
    let mut edits = vec![Edit {
        range: command_member.value.clone(),
        text: Value::String(command.to_owned()).to_string(),
    }];
    let args_at = found.iter().rposition(|member| member.key == "args");
    match (args_at.and_then(|at| Some((at, found.get(at)?))), args) {
        (Some((_, member)), Some(args)) => {
            let layout = layout_of(
                text,
                &member.value,
                space_before(text, member.key_start),
                unit,
                spaced,
            );
            edits.push(Edit {
                range: member.value.clone(),
                text: render(args, &layout),
            });
        }
        (None, Some(args)) => {
            // A new member, straight after `command` and laid out like it.
            let space = space_before(text, command_member.key_start);
            let end = command_member.value.end;
            edits.push(Edit {
                range: end..end,
                text: format!(
                    ",{space}\"args\"{colon}{}",
                    render(args, &layout_beside(space, unit, spaced))
                ),
            });
        }
        (Some((at, member)), None) => {
            // Take the member out together with the comma that joins it to
            // its neighbour.
            let range = if at > 0 {
                found.get(at - 1)?.value.end..member.value.end
            } else {
                member.key_start..found.get(1)?.key_start
            };
            edits.push(Edit {
                range,
                text: String::new(),
            });
        }
        (None, None) => {}
    }
    Some(edits)
}

/// Apply edits that do not overlap.
fn apply(text: &str, mut edits: Vec<Edit>) -> String {
    edits.sort_by_key(|edit| std::cmp::Reverse(edit.range.start));
    let mut out = text.to_owned();
    for edit in edits {
        out.replace_range(edit.range, &edit.text);
    }
    out
}

/// One change to a document: the entry at `pointer` gets this command and
/// these arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Change {
    pub(crate) pointer: Vec<String>,
    pub(crate) command: String,
    pub(crate) args: Option<Vec<String>>,
}

/// The document with `changes` made, as text. The result is parsed again
/// and compared with what the changes should give; any difference is an
/// error and nothing is returned.
pub(crate) fn rewrite(text: &str, changes: &[Change]) -> Result<String, String> {
    let mut expected: Value =
        serde_json::from_str(text).map_err(|error| format!("it is not JSON: {error}"))?;
    let mut edits = Vec::new();
    for change in changes {
        let entry = change
            .pointer
            .iter()
            .try_fold(&mut expected, |value, name| value.get_mut(name))
            .and_then(Value::as_object_mut)
            .ok_or("an entry is no longer where it was")?;
        entry.insert("command".to_owned(), Value::String(change.command.clone()));
        match &change.args {
            Some(args) => {
                entry.insert("args".to_owned(), Value::from(args.clone()));
            }
            None => {
                entry.shift_remove("args");
            }
        }
        let range =
            locate(text, &change.pointer).ok_or("an entry could not be found in the text")?;
        edits.extend(
            set_launch(text, &range, &change.command, change.args.as_deref())
                .ok_or("an entry could not be read in the text")?,
        );
    }
    let out = apply(text, edits);
    match serde_json::from_str::<Value>(&out) {
        Ok(got) if got == expected => Ok(out),
        _ => Err(
            "the rewritten file would not say what was intended; this is a bug in keepgate"
                .to_owned(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Showing things to a person
// ---------------------------------------------------------------------------

/// Words in an option's name that say its value is a secret.
const SECRET_OPTION_WORDS: [&str; 9] = [
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "auth",
    "credential",
    "bearer",
    "header",
];

fn names_a_secret(option: &str) -> bool {
    let lower = option.to_ascii_lowercase();
    option.starts_with('-') && SECRET_OPTION_WORDS.iter().any(|word| lower.contains(word))
}

/// A command line for a person to read. Arguments are where people put
/// tokens, so: the value of an option whose name says it is a secret is
/// not shown, nor the user part or the query of a URL, and whatever the
/// secret detectors recognise is replaced.
pub(crate) fn shown(words: &[String]) -> String {
    let mut out = Vec::new();
    let mut hide_next = false;
    for word in words {
        let mut word = if hide_next {
            "…".to_owned()
        } else {
            word.clone()
        };
        hide_next = false;
        if names_a_secret(&word) {
            match word.split_once('=') {
                Some((option, _)) => word = format!("{option}=…"),
                None => hide_next = true,
            }
        }
        if let Some((scheme, rest)) = word.split_once("://") {
            let (address, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
            let host = address.rsplit_once('@').map_or(address, |(_, host)| host);
            let user = if host.len() < address.len() {
                "…@"
            } else {
                ""
            };
            let (path, query) = match path.split_once('?') {
                Some((path, _)) => (path, "?…"),
                None => (path, ""),
            };
            word = format!("{scheme}://{user}{host}{path}{query}");
        }
        if word.is_empty() || word.contains(char::is_whitespace) {
            word = format!("{word:?}");
        }
        out.push(word);
    }
    let line = out.join(" ");
    let line = Redactor::new()
        .redact(&SecretScanner::default(), &line, true)
        .unwrap_or(line);
    printable(&line, 600)
}

fn name_shown(name: &str) -> String {
    printable(name, 64)
}

fn kind_word(kind: &Kind) -> &str {
    match kind {
        Kind::Stdio(_) | Kind::Wrapped(..) => "stdio",
        Kind::Remote(transport) => transport,
        Kind::Other(_) => "unknown",
    }
}

const NOT_COVERED: &str = "not covered: keepgate cannot stand in front of a server reached over \
                           the network until gateway mode, so its calls do not pass through \
                           keepgate";

// ---------------------------------------------------------------------------
// Reading the files
// ---------------------------------------------------------------------------

/// A configuration file that was read.
struct Loaded {
    location: Location,
    text: String,
    servers: Vec<Server>,
}

/// The files to work on: the one named, or the client's that exist. When
/// there are none, says where it looked and gives `None`.
fn load(
    client: Option<Client>,
    file: Option<&Path>,
    only: &[String],
) -> anyhow::Result<Option<(String, Vec<Loaded>)>> {
    let (label, wanted) = match (file, client) {
        (Some(path), _) => (
            "client configuration".to_owned(),
            vec![Location {
                path: path.to_owned(),
                what: "given with --client-config",
                managed: false,
            }],
        ),
        (None, Some(client)) => (client.name().to_owned(), locations(client, &Places::here())),
        (None, None) => anyhow::bail!("no client was named"),
    };
    let mut loaded = Vec::new();
    for location in &wanted {
        // A file that is not there is not an error for a client: most
        // people use one scope. One named with --client-config must exist.
        if file.is_none() && !location.path.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&location.path)
            .with_context(|| format!("cannot read {}", location.path.display()))?;
        let document: Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "{} is not JSON keepgate can read (a file with comments cannot be rewritten)",
                location.path.display()
            )
        })?;
        let mut found = servers(&document);
        if !only.is_empty() {
            found.retain(|server| only.contains(&server.name));
        }
        loaded.push(Loaded {
            location: location.clone(),
            text,
            servers: found,
        });
    }
    if loaded.is_empty() {
        eprintln!("keepgate: no {label} file was found. Looked for:");
        for location in &wanted {
            eprintln!("  {} ({})", location.path.display(), location.what);
        }
        eprintln!("Name a file with --client-config FILE.");
        return Ok(None);
    }
    Ok(Some((label, loaded)))
}

fn heading(label: &str, location: &Location) -> String {
    format!("{label}, {}: {}", location.what, location.path.display())
}

fn server_title(server: &Server) -> String {
    let project = server
        .project
        .as_ref()
        .map(|path| format!(" [local scope of {}]", printable(path, 120)))
        .unwrap_or_default();
    format!(
        "`{}`{project} ({})",
        name_shown(&server.name),
        kind_word(&server.kind)
    )
}

// ---------------------------------------------------------------------------
// keepgate init --client
// ---------------------------------------------------------------------------

/// A name policy rules can use, made from a client's name for a server.
fn policy_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() || !is_plain_name(&out) {
        out = "server".to_owned();
    }
    out
}

/// Gives each distinct server a policy name of its own: two entries share
/// a name only when they start the same command.
#[derive(Default)]
struct Names {
    taken: HashMap<String, Vec<String>>,
}

impl Names {
    fn claim(&mut self, name: &str, words: &[String]) -> String {
        let base = policy_name(name);
        let mut candidate = base.clone();
        let mut n = 1;
        loop {
            match self.taken.get(&candidate) {
                Some(owner) if owner != words => {
                    n += 1;
                    candidate = format!("{base}-{n}");
                }
                _ => {
                    self.taken.insert(candidate.clone(), words.to_owned());
                    return candidate;
                }
            }
        }
    }
}

/// Expand the references a client would expand before starting a server:
/// `${NAME}` and `${NAME:-default}` (Claude Code) and `${env:NAME}`
/// (Cursor). Anything else in `${…}`, or a variable that is not set, is an
/// error that names it.
pub(crate) fn expand(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(rest.get(..start).unwrap_or_default());
        let after = rest.get(start + 2..).unwrap_or_default();
        let Some(end) = after.find('}') else {
            out.push_str("${");
            rest = after;
            continue;
        };
        let inner = after.get(..end).unwrap_or_default();
        let (name, default) = match inner.strip_prefix("env:") {
            Some(name) => (name, None),
            None => match inner.split_once(":-") {
                Some((name, default)) => (name, Some(default)),
                None => (inner, None),
            },
        };
        let is_name =
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        let value = is_name
            .then(|| lookup(name))
            .flatten()
            .or_else(|| default.filter(|_| is_name).map(str::to_owned))
            .ok_or_else(|| format!("${{{}}}", printable(inner, 64)))?;
        out.push_str(&value);
        rest = after.get(end + 1..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

fn from_environment(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// What `init --client` means to do with one server.
enum Step {
    Wrap {
        policy_name: String,
        policy: PathBuf,
        launch: Launch,
        change: Change,
    },
    Unwrap {
        wrap: Wrap,
        change: Change,
    },
    /// Nothing; the text says why.
    Leave(String),
}

struct Planned<'a> {
    server: &'a Server,
    step: Step,
}

fn plan<'a>(
    args: &InitArgs,
    policy_dir: &Path,
    names: &mut Names,
    location: &Location,
    server: &'a Server,
) -> Planned<'a> {
    let managed = || {
        Step::Leave(
            "left alone: this file is deployed by an administrator and keepgate does not write it"
                .to_owned(),
        )
    };
    let step = match (&server.kind, args.undo) {
        (Kind::Remote(_), _) => Step::Leave(NOT_COVERED.to_owned()),
        (Kind::Other(why), _) => Step::Leave(format!("not covered: {why}")),
        (Kind::Stdio(_), true) => Step::Leave("does not run through keepgate".to_owned()),
        (Kind::Wrapped(_, Err(why)), _) => Step::Leave(format!(
            "runs `keepgate run` in a way keepgate cannot read ({why}); left alone"
        )),
        (Kind::Wrapped(_, Ok(_)), false) => Step::Leave("already runs through keepgate".to_owned()),
        (Kind::Stdio(_) | Kind::Wrapped(..), _) if location.managed => managed(),
        (Kind::Wrapped(_, Ok(wrap)), true) => {
            let (command, rest) = wrap
                .original
                .split_first()
                .map(|(command, rest)| (command.clone(), rest.to_vec()))
                .unwrap_or_default();
            let args = (!(wrap.bare && rest.is_empty())).then_some(rest);
            Step::Unwrap {
                wrap: wrap.clone(),
                change: Change {
                    pointer: server.pointer.clone(),
                    command,
                    args,
                },
            }
        }
        (Kind::Stdio(launch), false) => {
            let policy_name = names.claim(&server.name, &launch.words());
            let policy = policy_dir.join(format!("{policy_name}.toml"));
            let mut inherit = launch.env.clone();
            for name in &args.inherit_env {
                if !inherit.contains(name) {
                    inherit.push(name.clone());
                }
            }
            Step::Wrap {
                change: Change {
                    pointer: server.pointer.clone(),
                    command: args.keepgate_command.clone(),
                    args: Some(run_args(&policy, &policy_name, &inherit, launch)),
                },
                policy_name,
                policy,
                launch: launch.clone(),
            }
        }
    };
    Planned { server, step }
}

fn change_words(change: &Change) -> Vec<String> {
    let mut words = vec![change.command.clone()];
    words.extend(change.args.iter().flatten().cloned());
    words
}

/// A time for a file name: `20261208T031407Z`.
fn stamp(now: SystemTime) -> String {
    keepgate_audit::rfc3339_millis(now)
        .chars()
        .filter(|c| !matches!(c, '-' | ':'))
        .collect::<String>()
        .split('.')
        .next()
        .map(|seconds| format!("{seconds}Z"))
        .unwrap_or_default()
}

/// Copy `path` to a new file beside it named for the time, and give its
/// path. An existing file is never overwritten.
fn back_up(path: &Path) -> anyhow::Result<PathBuf> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stamp = stamp(SystemTime::now());
    for attempt in 0..100 {
        let suffix = if attempt == 0 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let backup = path.with_file_name(format!("{name}.keepgate-backup-{stamp}{suffix}"));
        if backup.exists() {
            continue;
        }
        std::fs::copy(path, &backup)
            .with_context(|| format!("cannot write the backup {}", backup.display()))?;
        return Ok(backup);
    }
    anyhow::bail!("cannot find a free name for a backup of {}", path.display())
}

/// Replace the contents of `path` in one step, keeping its permissions.
fn replace_file(path: &Path, text: &str) -> anyhow::Result<()> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temporary = path.with_file_name(format!(".{name}.keepgate-{}", std::process::id()));
    let write = || -> std::io::Result<()> {
        std::fs::write(&temporary, text)?;
        std::fs::set_permissions(&temporary, std::fs::metadata(path)?.permissions())?;
        std::fs::rename(&temporary, path)
    };
    write().map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        anyhow::Error::new(error).context(format!("cannot write {}", path.display()))
    })
}

/// Write the starter policy for a server from its tool definitions (none,
/// when the server was not asked), and give how many tools it allows
/// without asking and the policy as `run` will read it.
fn write_policy(
    name: &str,
    path: &Path,
    state: &Path,
    state_is_default: bool,
    definitions: &[Value],
) -> anyhow::Result<(usize, Config)> {
    let starter =
        starter_policy(name, definitions, state, state_is_default).map_err(anyhow::Error::msg)?;
    let config = Config::from_toml(&starter.text)
        .context("keepgate wrote a policy it cannot read back; this is a bug")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    std::fs::write(path, &starter.text)
        .with_context(|| format!("cannot write {}", path.display()))?;
    let allowed = starter
        .tools
        .iter()
        .filter(|tool| tool.why_not.is_none())
        .count();
    Ok((allowed, config))
}

/// Where the policies and the state go, and how servers are started.
struct Setup {
    state: PathBuf,
    state_is_default: bool,
    runtime: tokio::runtime::Runtime,
    more_env: Vec<String>,
    timeout: u64,
}

/// Start a server as its client would, ask for its tools, write a starter
/// policy from them and pin them. Gives a line that says what was done.
fn probe_and_write(
    setup: &Setup,
    document: &Value,
    server: &Server,
    launch: &Launch,
    name: &str,
    path: &Path,
) -> Result<String, String> {
    let unset = |what: String| {
        format!("{what} is not something keepgate can fill in here, so the server was not started")
    };
    let command: Vec<String> = launch
        .words()
        .iter()
        .map(|word| expand(word, &from_environment))
        .collect::<Result<_, _>>()
        .map_err(unset)?;
    let entry = server
        .pointer
        .iter()
        .try_fold(document, |value, name| value.get(name));
    let mut given = Vec::new();
    if let Some(env) = entry.and_then(|entry| entry["env"].as_object()) {
        for (name, value) in env {
            // A value that is not a string is not something every client
            // accepts; it is passed as it would print.
            let value = match value {
                Value::String(text) => expand(text, &from_environment).map_err(unset)?,
                Value::Null => continue,
                other => other.to_string(),
            };
            given.push((name.clone(), value));
        }
    }
    let allowlist = EnvAllowlist::default()
        .with(launch.env.iter().chain(&setup.more_env).cloned())
        .map_err(|message| format!("its environment cannot be passed on: {message}"))?;
    let mut environment = allowlist.select(std::env::vars_os()).passed;
    environment.extend(
        given
            .into_iter()
            .map(|(name, value)| (name.into(), value.into())),
    );
    let tools = setup
        .runtime
        .block_on(keepgate_proxy::list_server_tools(
            &command,
            environment,
            Duration::from_secs(setup.timeout),
        ))
        .map_err(|error| error.to_string())?;
    let definitions: Vec<Value> = tools.iter().map(keepgate_proxy::definition).collect();
    let (allowed, config) = write_policy(
        name,
        path,
        &setup.state,
        setup.state_is_default,
        &definitions,
    )
    .map_err(|error| format!("{error:#}"))?;
    let mut store = PinStore::open(&setup.state).map_err(|error| error.to_string())?;
    let pins = keepgate_proxy::pin_catalog(&mut store, name, &config.policy, &tools);
    if let Some(error) = &pins.error {
        return Err(format!(
            "the tool definitions could not be pinned ({error}); `keepgate run` would not start"
        ));
    }
    let mut note = format!(
        "wrote {}: {} tool(s), {allowed} allowed without asking, a person is asked about {}; \
         {} pinned",
        path.display(),
        tools.len(),
        tools.len() - allowed,
        pins.pinned + pins.unchanged,
    );
    let hidden = pins.withheld.len() + pins.unapproved.len();
    if hidden > 0 {
        note.push_str(&format!(
            "; {hidden} will be hidden until looked at (`keepgate pins diff {name}`)"
        ));
    }
    Ok(note)
}

pub(crate) fn init(args: &InitArgs) -> anyhow::Result<u8> {
    let Some((label, loaded)) = load(args.client, args.client_config.as_deref(), &args.only)?
    else {
        return Ok(exit::FAILURE);
    };
    let policy_dir = expand_home(&args.policy_dir);
    let policy_dir = std::path::absolute(&policy_dir).unwrap_or(policy_dir);
    let state = state_dir(args.state_dir.clone(), None);
    let setup = Setup {
        state: std::path::absolute(&state).unwrap_or(state),
        state_is_default: args.state_dir.is_none(),
        runtime: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("cannot start the async runtime")?,
        more_env: args.inherit_env.clone(),
        timeout: args.timeout,
    };

    let mut names = Names::default();
    let (mut done, mut pending, mut failed) = (0usize, 0usize, 0usize);
    for file in &loaded {
        println!("{}", heading(&label, &file.location));
        if file.servers.is_empty() {
            println!("  no MCP servers");
            continue;
        }
        let document: Value = serde_json::from_str(&file.text)?;
        let mut changes = Vec::new();
        for server in &file.servers {
            let planned = plan(args, &policy_dir, &mut names, &file.location, server);
            let title = server_title(planned.server);
            match planned.step {
                Step::Leave(why) => println!("  {title}: {why}"),
                Step::Unwrap { wrap, change } => {
                    println!(
                        "  {title}: {}",
                        if args.write {
                            "taken out from behind keepgate"
                        } else {
                            "would be taken out from behind keepgate"
                        }
                    );
                    if let Kind::Wrapped(launch, _) = &server.kind {
                        println!("      - {}", shown(&launch.words()));
                    }
                    println!("      + {}", shown(&change_words(&change)));
                    if let Some(policy) = &wrap.config {
                        println!("      its policy stays at {}", printable(policy, 300));
                    }
                    changes.push(change);
                }
                Step::Wrap {
                    policy_name,
                    policy,
                    launch,
                    change,
                } => {
                    let mut lines = vec![
                        format!("      - {}", shown(&launch.words())),
                        format!("      + {}", shown(&change_words(&change))),
                    ];
                    if !launch.env.is_empty() {
                        lines.push(format!(
                            "      env: {} (names only; passed on to the server with \
                             --inherit-env)",
                            launch
                                .env
                                .iter()
                                .map(|name| name_shown(name))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    }
                    let kept = policy.exists();
                    if !args.write {
                        println!("  {title}: would be put behind keepgate");
                        lines.push(format!(
                            "      policy: {}{}",
                            policy.display(),
                            if kept {
                                " (already there; kept)"
                            } else if args.no_probe {
                                " (would be written without asking the server for its tools)"
                            } else {
                                " (would be written from the server's tool list)"
                            }
                        ));
                        lines.iter().for_each(|line| println!("{line}"));
                        changes.push(change);
                        continue;
                    }
                    let policy_note = if kept {
                        Ok(format!("kept the policy already at {}", policy.display()))
                    } else if args.no_probe {
                        write_policy(
                            &policy_name,
                            &policy,
                            &setup.state,
                            setup.state_is_default,
                            &[],
                        )
                        .map(|_| {
                            format!(
                                "wrote {}: the server was not asked for its tools, so a person \
                                 is asked about every call",
                                policy.display()
                            )
                        })
                        .map_err(|error| format!("{error:#}"))
                    } else {
                        eprintln!(
                            "keepgate: starting `{}` to ask for its tools",
                            name_shown(&server.name)
                        );
                        probe_and_write(&setup, &document, server, &launch, &policy_name, &policy)
                    };
                    match policy_note {
                        Ok(note) => {
                            println!("  {title}: put behind keepgate");
                            lines.push(format!("      policy: {note}"));
                            lines.iter().for_each(|line| println!("{line}"));
                            changes.push(change);
                        }
                        Err(why) => {
                            failed += 1;
                            println!(
                                "  {title}: NOT put behind keepgate: no policy could be written \
                                 for it ({why}). Its entry was left as it is; --no-probe wraps \
                                 it without starting it"
                            );
                        }
                    }
                }
            }
        }
        if changes.is_empty() {
            continue;
        }
        let rewritten = rewrite(&file.text, &changes)
            .map_err(|why| anyhow::anyhow!("{}: {why}", file.location.path.display()))?;
        if !args.write {
            pending += changes.len();
            continue;
        }
        // The file is a link in some setups; the file it points at is the
        // one replaced.
        let path = std::fs::canonicalize(&file.location.path)
            .unwrap_or_else(|_| file.location.path.clone());
        let now = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if now != file.text {
            anyhow::bail!(
                "{} changed while keepgate was working (is the client running?). Nothing was \
                 written to it; quit the client and run this again",
                path.display()
            );
        }
        let backup = back_up(&path)?;
        replace_file(&path, &rewritten)?;
        done += changes.len();
        println!("  backup: {}", backup.display());
    }

    let target = match (&args.client_config, args.client) {
        (Some(path), _) => format!("--client-config {}", path.display()),
        (None, Some(client)) => format!("--client {}", client.name()),
        (None, None) => String::new(),
    };
    if !args.write {
        if pending == 0 {
            println!("Nothing to change.");
        } else {
            println!(
                "Nothing was changed (a dry run). {pending} server(s) would be {}; run this \
                 again with --write. Each file is backed up first.",
                if args.undo {
                    "taken out from behind keepgate"
                } else {
                    "put behind keepgate"
                }
            );
        }
        return Ok(exit::SUCCESS);
    }
    if args.undo {
        println!(
            "{done} server(s) taken out from behind keepgate. Their policies and pins were left \
             where they are. Restart the client."
        );
    } else {
        println!("{done} server(s) put behind keepgate.");
        if done > 0 {
            if resolve_program(&args.keepgate_command).is_none() {
                println!(
                    "warning: `{}` was not found on PATH, so the client could not start it. \
                     Install keepgate there, or run this again after --undo with \
                     --keepgate-command /full/path/to/keepgate",
                    printable(&args.keepgate_command, 200)
                );
            }
            println!(
                "Read the policies in {}, restart the client, then check with `keepgate doctor \
                 {target}`. To go back: `keepgate init {target} --undo --write`.",
                policy_dir.display()
            );
        }
    }
    Ok(if failed > 0 {
        exit::FAILURE
    } else {
        exit::SUCCESS
    })
}

// ---------------------------------------------------------------------------
// keepgate doctor --client
// ---------------------------------------------------------------------------

/// Check one server that runs through keepgate. Gives whether its policy
/// is invalid.
fn check_wrapped(
    report: &mut Report,
    section: &str,
    title: &str,
    launch: &Launch,
    wrap: &Wrap,
) -> bool {
    let mut invalid = false;
    match resolve_program(&launch.command) {
        Some(found) => report.add(
            section,
            Level::Ok,
            format!(
                "{title} is routed through keepgate ({}) as the server `{}`",
                found.display(),
                name_shown(&wrap.server)
            ),
        ),
        None => report.add(
            section,
            Level::Fail,
            format!(
                "{title} is set to run through keepgate, but `{}` was not found on PATH, so the \
                 client could not start it",
                printable(&launch.command, 200)
            ),
        ),
    }
    if wrap.observe {
        report.add(
            section,
            Level::Warn,
            format!("{title} runs with --observe: everything is recorded and nothing is enforced"),
        );
    }
    let mut allowlist = EnvAllowlist::default();
    match &wrap.config {
        None => report.add(
            section,
            Level::Warn,
            format!(
                "{title} has no policy (--config), so keepgate forwards everything, scans \
                 nothing and pins nothing"
            ),
        ),
        Some(policy) => {
            let path = expand_home(Path::new(policy));
            if path.is_relative() {
                report.add(
                    section,
                    Level::Warn,
                    format!(
                        "{title}: the policy path `{}` is relative, so which file is read \
                         depends on where the client starts keepgate",
                        printable(policy, 200)
                    ),
                );
            }
            match Config::load(&path) {
                Ok(config) => {
                    for finding in check_policy(&config, &wrap.server) {
                        if finding.level != Level::Ok {
                            report.add(
                                section,
                                finding.level,
                                format!("{title}: {}", finding.text),
                            );
                        }
                    }
                    report.add(
                        section,
                        Level::Ok,
                        format!("{title}: the policy {} exists and compiles", path.display()),
                    );
                    if let Some(listed) = config
                        .upstream(&wrap.server)
                        .and_then(|upstream| upstream.inherit_env.clone())
                    {
                        allowlist = listed;
                    }
                }
                Err(error) => {
                    invalid = true;
                    report.add(
                        section,
                        Level::Fail,
                        format!(
                            "{title}: the policy {}: {error}. `keepgate run` refuses to start \
                             the server",
                            path.display()
                        ),
                    );
                }
            }
        }
    }
    match wrap
        .original
        .first()
        .map(|program| (program, expand(program, &from_environment)))
    {
        Some((program, Ok(expanded))) => match resolve_program(&expanded) {
            Some(found) => report.add(
                section,
                Level::Ok,
                format!(
                    "{title}: the server command `{}` is {}",
                    printable(program, 200),
                    found.display()
                ),
            ),
            None => report.add(
                section,
                Level::Fail,
                format!(
                    "{title}: the server command `{}` was not found; keepgate could not start \
                     the server",
                    printable(program, 200)
                ),
            ),
        },
        Some((program, Err(_))) => report.add(
            section,
            Level::Note,
            format!(
                "{title}: the server command `{}` has a reference only the client can fill in; \
                 it was not looked for",
                printable(program, 200)
            ),
        ),
        None => {}
    }
    if let Some(package) = unpinned_package(&wrap.original) {
        report.add(
            section,
            Level::Warn,
            format!(
                "{title}: `{}` is run without a pinned version, so the code behind the server \
                 can change between sessions",
                printable(&package, 96)
            ),
        );
    }
    // What the entry's `env` gives keepgate stops there unless it is named.
    if let Ok(allowlist) = allowlist.with(wrap.inherit_env.iter().cloned()) {
        let stopped: Vec<String> = launch
            .env
            .iter()
            .filter(|name| !allowlist.allows(name))
            .map(|name| name_shown(name))
            .collect();
        if !stopped.is_empty() {
            report.add(
                section,
                Level::Warn,
                format!(
                    "{title}: the entry's `env` sets {}, which keepgate does not pass on to the \
                     server. Add `--inherit-env NAME` before `--` for each the server needs",
                    stopped.join(", ")
                ),
            );
        }
    }
    invalid
}

pub(crate) fn doctor(args: &DoctorArgs) -> anyhow::Result<u8> {
    let Some((label, loaded)) = load(args.client, args.client_config.as_deref(), &[])? else {
        return Ok(exit::FAILURE);
    };
    let target = match (&args.client_config, args.client) {
        (Some(path), _) => format!("--client-config {}", path.display()),
        (None, Some(client)) => format!("--client {}", client.name()),
        (None, None) => String::new(),
    };
    let mut report = Report::default();
    let mut invalid_policy = false;
    for file in &loaded {
        let section = heading(&label, &file.location);
        if file.servers.is_empty() {
            report.add(&section, Level::Note, "no MCP servers");
        }
        for server in &file.servers {
            let title = server_title(server);
            match &server.kind {
                Kind::Stdio(_) => report.add(
                    &section,
                    Level::Fail,
                    format!(
                        "{title} is NOT routed through keepgate: its calls are not checked or \
                         recorded. `keepgate init {target}` shows the change that would route it"
                    ),
                ),
                Kind::Wrapped(_, Err(why)) => report.add(
                    &section,
                    Level::Fail,
                    format!("{title} runs `keepgate run` with arguments it would refuse: {why}"),
                ),
                Kind::Wrapped(launch, Ok(wrap)) => {
                    invalid_policy |= check_wrapped(&mut report, &section, &title, launch, wrap);
                }
                Kind::Remote(_) => {
                    report.add(&section, Level::Warn, format!("{title} is {NOT_COVERED}"));
                }
                Kind::Other(why) => report.add(
                    &section,
                    Level::Warn,
                    format!("{title} is not covered: {why}"),
                ),
            }
        }
    }
    Ok(report.finish(invalid_policy))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use clap::Parser as _;
    use serde_json::json;

    use super::*;

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    fn places() -> Places {
        Places {
            home: Some(PathBuf::from("/home/me")),
            cwd: PathBuf::from("/work/project"),
            appdata: Some(PathBuf::from("C:\\Users\\me\\AppData\\Roaming")),
        }
    }

    #[test]
    fn each_client_is_looked_for_where_its_documentation_says() {
        let paths = |client| -> Vec<String> {
            locations(client, &places())
                .into_iter()
                .map(|location| location.path.display().to_string())
                .collect()
        };
        let claude_code = paths(Client::ClaudeCode);
        assert_eq!(claude_code[0], "/work/project/.mcp.json");
        assert_eq!(claude_code[1], "/home/me/.claude.json");
        assert!(claude_code[2].ends_with("managed-mcp.json"));
        let managed: Vec<bool> = locations(Client::ClaudeCode, &places())
            .iter()
            .map(|location| location.managed)
            .collect();
        assert_eq!(managed, [false, false, true]);
        if cfg!(target_os = "linux") {
            assert_eq!(claude_code[2], "/etc/claude-code/managed-mcp.json");
            assert_eq!(
                paths(Client::ClaudeDesktop),
                ["/home/me/.config/Claude/claude_desktop_config.json"]
            );
        }
        assert_eq!(
            paths(Client::Cursor),
            [
                "/work/project/.cursor/mcp.json",
                "/home/me/.cursor/mcp.json"
            ]
        );
        assert_eq!(paths(Client::Vscode), ["/work/project/.vscode/mcp.json"]);
    }

    #[test]
    fn servers_are_found_in_every_place_a_client_keeps_them() {
        let document = json!({
            "numStartups": 12,
            "mcpServers": {
                "fs": {"command": "npx", "args": ["-y", "pkg"], "env": {"TOKEN": "x"}},
                "remote": {"type": "http", "url": "https://example.com/mcp"},
                "old": {"type": "sse", "url": "https://example.com/sse"},
                "bare-url": {"url": "https://example.com/mcp"},
                "inside": {"type": "sdk"},
                "odd": {"command": ["a", "list"]},
                "numbers": {"command": "x", "args": [1, 2]},
            },
            "projects": {
                "/work/a": {"mcpServers": {"db": {"type": "stdio", "command": "db-server"}}},
                "/work/b": {"allowedTools": []},
            },
            "servers": {
                "code": {"type": "stdio", "command": "uvx", "args": ["thing"]},
            },
        });
        let found = servers(&document);
        let kind = |name: &str| {
            found
                .iter()
                .find(|server| server.name == name)
                .map(|server| server.kind.clone())
                .unwrap()
        };
        assert_eq!(
            kind("fs"),
            Kind::Stdio(Launch {
                command: "npx".to_owned(),
                args: Some(strings(&["-y", "pkg"])),
                env: strings(&["TOKEN"]),
            })
        );
        assert_eq!(kind("remote"), Kind::Remote("http".to_owned()));
        assert_eq!(kind("old"), Kind::Remote("sse".to_owned()));
        assert_eq!(kind("bare-url"), Kind::Remote("remote".to_owned()));
        assert!(matches!(kind("inside"), Kind::Other(_)));
        assert!(matches!(kind("odd"), Kind::Other(_)));
        assert!(matches!(kind("numbers"), Kind::Other(_)));
        assert!(matches!(kind("code"), Kind::Stdio(_)));
        let db = found.iter().find(|server| server.name == "db").unwrap();
        assert_eq!(db.project.as_deref(), Some("/work/a"));
        assert_eq!(
            db.pointer,
            strings(&["projects", "/work/a", "mcpServers", "db"])
        );
        assert_eq!(
            kind("db"),
            Kind::Stdio(Launch {
                command: "db-server".to_owned(),
                args: None,
                env: Vec::new(),
            })
        );
        assert_eq!(found.len(), 9);

        // A `servers` member that is not a map of entries is something else.
        assert!(servers(&json!({"servers": {"count": 3}})).is_empty());
        assert!(servers(&json!([1, 2])).is_empty());
    }

    #[test]
    fn an_entry_that_runs_keepgate_is_recognised_and_read() {
        for command in [
            "keepgate",
            "/usr/local/bin/keepgate",
            "C:\\Tools\\KeepGate.exe",
        ] {
            let entry = json!({"command": command, "args": ["run", "--", "npx", "pkg"]});
            let Kind::Wrapped(_, Ok(wrap)) = classify(&entry) else {
                panic!("{command} was not recognised");
            };
            assert_eq!(wrap.original, strings(&["npx", "pkg"]));
            assert_eq!(wrap.server, "default");
            assert_eq!(wrap.config, None);
        }
        // Another program, or another subcommand, is not a wrap.
        for entry in [
            json!({"command": "keepgate-helper", "args": ["run", "--", "x"]}),
            json!({"command": "keepgate", "args": ["scan"]}),
            json!({"command": "keepgate"}),
        ] {
            assert!(matches!(classify(&entry), Kind::Stdio(_)), "{entry}");
        }
        // A wrap `run` would refuse is said to be one, with the reason.
        for args in [
            strings(&["run", "npx"]),
            strings(&["run", "--"]),
            strings(&["run", "--config"]),
            strings(&["run", "--frobnicate", "--", "x"]),
        ] {
            let entry = json!({"command": "keepgate", "args": args});
            assert!(
                matches!(classify(&entry), Kind::Wrapped(_, Err(_))),
                "{entry}"
            );
        }
        let wrap = parse_run(&strings(&[
            "run",
            "-c",
            "p.toml",
            "--server=fs",
            "--inherit-env",
            "A,B",
            "--inherit-env=C",
            "--state-dir",
            "/s",
            "--audit-log",
            "/a",
            "--observe",
            "--",
            "srv",
            "--",
            "--config",
        ]))
        .unwrap();
        assert_eq!(wrap.config.as_deref(), Some("p.toml"));
        assert_eq!(wrap.server, "fs");
        assert_eq!(wrap.inherit_env, strings(&["A", "B", "C"]));
        assert!(wrap.observe && !wrap.bare);
        assert_eq!(wrap.original, strings(&["srv", "--", "--config"]));
    }

    /// What `init --client` writes is read the same way by `run` itself and
    /// by the reader here.
    #[test]
    fn the_arguments_init_writes_are_ones_run_accepts() {
        for launch in [
            Launch {
                command: "npx".to_owned(),
                args: Some(strings(&["-y", "pkg", "--", "--observe"])),
                env: strings(&["TOKEN", "OTHER"]),
            },
            Launch {
                command: "server".to_owned(),
                args: None,
                env: Vec::new(),
            },
        ] {
            let args = run_args(Path::new("/p/fs.toml"), "fs", &launch.env, &launch);
            let mut line = vec!["keepgate".to_owned()];
            line.extend(args.clone());
            let cli = crate::cli::Cli::try_parse_from(&line).unwrap();
            let crate::cli::Command::Run(run) = cli.command else {
                panic!("not a run");
            };
            let wrap = parse_run(&args).unwrap();
            assert_eq!(run.command, launch.words());
            assert_eq!(wrap.original, launch.words());
            assert_eq!(run.config.as_deref(), Some(Path::new("/p/fs.toml")));
            assert_eq!(wrap.config.as_deref(), Some("/p/fs.toml"));
            assert_eq!(run.server, wrap.server);
            assert_eq!(run.inherit_env, wrap.inherit_env);
            assert_eq!(run.init_bare, launch.args.is_none());
            assert_eq!(wrap.bare, launch.args.is_none());
            assert!(!run.observe && !wrap.observe);
        }
    }

    /// Wrap every stdio server in a document and give the new text.
    fn wrapped(text: &str) -> String {
        let document: Value = serde_json::from_str(text).unwrap();
        let changes: Vec<Change> = servers(&document)
            .into_iter()
            .filter_map(|server| match server.kind {
                Kind::Stdio(launch) => Some(Change {
                    pointer: server.pointer,
                    command: "keepgate".to_owned(),
                    args: Some(run_args(
                        Path::new("/p/policy.toml"),
                        &policy_name(&server.name),
                        &launch.env,
                        &launch,
                    )),
                }),
                _ => None,
            })
            .collect();
        assert!(!changes.is_empty());
        rewrite(text, &changes).unwrap()
    }

    /// Take every wrapped server in a document out again.
    fn unwrapped(text: &str) -> String {
        let document: Value = serde_json::from_str(text).unwrap();
        let changes: Vec<Change> = servers(&document)
            .into_iter()
            .filter_map(|server| match server.kind {
                Kind::Wrapped(_, Ok(wrap)) => {
                    let (command, rest) = wrap.original.split_first().unwrap();
                    Some(Change {
                        pointer: server.pointer,
                        command: command.clone(),
                        args: (!(wrap.bare && rest.is_empty())).then(|| rest.to_vec()),
                    })
                }
                _ => None,
            })
            .collect();
        assert!(!changes.is_empty());
        rewrite(text, &changes).unwrap()
    }

    fn sample() -> Value {
        json!({
            "numStartups": 41,
            "cost": 0.164_388_749_999_999_98,
            "tipsHistory": {"new-user-warmup": 3, "émoji 🎉": 1.0e-9},
            "mcpServers": {
                "fs": {
                    "type": "stdio",
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/me/a b"],
                    "env": {"TOKEN": "s3cr3t \"quoted\" \\ value"}
                },
                "empty-args": {"command": "server", "args": [], "env": {}},
                "no-args": {"command": "/opt/tool/server"},
                "no-args-then-more": {"command": "x", "env": {"A": "1"}, "timeout": 600_000},
                "args-first": {"args": ["a"], "command": "y"},
                "remote": {"type": "http", "url": "https://example.com/mcp", "headers": {"Authorization": "Bearer t"}},
                "we{ird \"name\"": {"command": "z", "args": ["{", "}", "[", "\"", "\\"]}
            },
            "projects": {
                "/work/a": {
                    "allowedTools": [],
                    "mcpServers": {"db": {"type": "stdio", "command": "db-server", "args": ["--port", "5432"], "env": {}}},
                    "lastCost": 1.25
                },
                "/work/b": {"mcpServers": {}}
            }
        })
    }

    /// The round trip the adoption path depends on: wrap, then undo, and
    /// the file is byte for byte what it was, in each way `serde_json`
    /// writes a document.
    #[test]
    fn wrap_then_undo_gives_back_the_same_bytes() {
        let sample = sample();
        let mut texts = vec![
            serde_json::to_string_pretty(&sample).unwrap(),
            serde_json::to_string_pretty(&sample).unwrap() + "\n",
            serde_json::to_string(&sample).unwrap(),
        ];
        for indent in ["    ", "\t"] {
            let mut out = Vec::new();
            let formatter = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
            let mut serializer = serde_json::Serializer::with_formatter(&mut out, formatter);
            serde::Serialize::serialize(&sample, &mut serializer).unwrap();
            texts.push(String::from_utf8(out).unwrap());
        }
        texts.push(texts[0].replace('\n', "\r\n"));
        for text in &texts {
            let wrapped = wrapped(text);
            assert_ne!(&wrapped, text);
            let document: Value = serde_json::from_str(&wrapped).unwrap();
            let stdio_left = servers(&document)
                .iter()
                .filter(|server| matches!(server.kind, Kind::Stdio(_)))
                .count();
            assert_eq!(stdio_left, 0, "{wrapped}");
            assert_eq!(&unwrapped(&wrapped), text, "{wrapped}");
        }
    }

    #[test]
    fn only_the_command_and_its_arguments_change() {
        // A file no serialiser wrote: odd spacing, a number in a form that
        // would not survive being parsed and written, members in an order
        // of their own, an inline list.
        let text = "{ \"cost\" : 1.0e5,\n\n   \"mcpServers\":{\n\t\"fs\" : { \"env\":{\"K\":\"v\"} ,\
                    \"command\":\"npx\",   \"args\": [\"-y\", \"pkg\"] , \"x\":null },\n\
                    \"plain\":{\"command\":\"srv\"}\n}   }\n";
        let wrapped = wrapped(text);
        assert_eq!(
            wrapped,
            "{ \"cost\" : 1.0e5,\n\n   \"mcpServers\":{\n\t\"fs\" : { \"env\":{\"K\":\"v\"} ,\
             \"command\":\"keepgate\",   \"args\": [\"run\", \"--config\", \"/p/policy.toml\", \
             \"--server\", \"fs\", \"--inherit-env\", \"K\", \"--\", \"npx\", \"-y\", \"pkg\"] , \
             \"x\":null },\n\
             \"plain\":{\"command\":\"keepgate\",\"args\":[\"run\",\"--config\",\
             \"/p/policy.toml\",\"--server\",\"plain\",\"--init-bare\",\"--\",\"srv\"]}\n}   }\n"
        );
        assert_eq!(unwrapped(&wrapped), text);
    }

    #[test]
    fn the_pretty_form_of_a_wrapped_entry_is_what_a_serialiser_would_write() {
        let text = serde_json::to_string_pretty(&json!({
            "mcpServers": {"a": {"command": "srv", "args": []}, "b": {"command": "srv2"}}
        }))
        .unwrap();
        let wrapped = wrapped(&text);
        let reparsed: Value = serde_json::from_str(&wrapped).unwrap();
        assert_eq!(serde_json::to_string_pretty(&reparsed).unwrap(), wrapped);
    }

    #[test]
    fn a_change_that_cannot_be_made_exactly_is_refused() {
        let text = r#"{"mcpServers": {"a": {"command": "srv"}}}"#;
        let change = |pointer: &[&str]| Change {
            pointer: strings(pointer),
            command: "keepgate".to_owned(),
            args: None,
        };
        assert!(rewrite(text, &[change(&["mcpServers", "missing"])]).is_err());
        assert!(rewrite("not json", &[change(&["mcpServers", "a"])]).is_err());
        assert!(rewrite(text, &[change(&["mcpServers", "a"])]).is_ok());
        // The name given twice: a parser takes the last, and so is the last
        // the one that is changed.
        let twice = r#"{"mcpServers": {"a": {"command": "one"}, "a": {"command": "two"}}}"#;
        assert_eq!(
            rewrite(twice, &[change(&["mcpServers", "a"])]).unwrap(),
            r#"{"mcpServers": {"a": {"command": "one"}, "a": {"command": "keepgate"}}}"#
        );
    }

    #[test]
    fn references_are_expanded_as_the_clients_expand_them() {
        let lookup = |name: &str| match name {
            "HOME" => Some("/home/me".to_owned()),
            "EMPTY" => Some(String::new()),
            _ => None,
        };
        let expand = |text: &str| expand(text, &lookup);
        assert_eq!(expand("plain").unwrap(), "plain");
        assert_eq!(expand("${HOME}/bin").unwrap(), "/home/me/bin");
        assert_eq!(expand("${env:HOME}/bin").unwrap(), "/home/me/bin");
        assert_eq!(expand("${UNSET:-/opt}/x${HOME}").unwrap(), "/opt/x/home/me");
        // Set to nothing counts as set.
        assert_eq!(expand("a${EMPTY:-d}b").unwrap(), "ab");
        assert_eq!(expand("${UNSET}").unwrap_err(), "${UNSET}");
        assert_eq!(
            expand("${workspaceFolder}/x").unwrap_err(),
            "${workspaceFolder}"
        );
        assert_eq!(expand("${input:api-key}").unwrap_err(), "${input:api-key}");
        assert_eq!(expand("cost: ${ and more").unwrap(), "cost: ${ and more");
    }

    #[test]
    fn a_command_line_is_shown_without_its_secrets() {
        let line = shown(&strings(&[
            "npx",
            "-y",
            "db-server",
            "--api-key",
            "hunter2hunter2",
            "--password=opensesame",
            "postgres://admin:pw123@db.example.com:5432/prod?sslmode=require&token=abc",
            "https://example.com/path",
            "two words",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        ]));
        for secret in [
            "hunter2",
            "opensesame",
            "pw123",
            "admin",
            "token=abc",
            "ghp_0123",
        ] {
            assert!(!line.contains(secret), "{secret} is shown in: {line}");
        }
        assert!(
            line.starts_with("npx -y db-server --api-key … --password=… "),
            "{line}"
        );
        assert!(
            line.contains("postgres://…@db.example.com:5432/prod?…"),
            "{line}"
        );
        assert!(line.contains("https://example.com/path"), "{line}");
        assert!(line.contains("\"two words\""), "{line}");
        // The names of variables passed on are names, and are shown.
        let line = shown(&strings(&[
            "keepgate",
            "run",
            "--inherit-env",
            "GITHUB_TOKEN",
            "--",
            "x",
        ]));
        assert_eq!(line, "keepgate run --inherit-env GITHUB_TOKEN -- x");
    }

    #[test]
    fn policy_names_are_plain_and_distinct_servers_get_their_own() {
        assert_eq!(policy_name("fs"), "fs");
        assert_eq!(policy_name("my server/α"), "my-server--");
        assert_eq!(policy_name(""), "server");
        assert!(is_plain_name(&policy_name(&"x".repeat(500))));
        let mut names = Names::default();
        let npx = strings(&["npx", "a"]);
        let other = strings(&["npx", "b"]);
        assert_eq!(names.claim("db", &npx), "db");
        // The same server under the same name (two projects, say) shares.
        assert_eq!(names.claim("db", &npx), "db");
        assert_eq!(names.claim("db", &other), "db-2");
        assert_eq!(names.claim("db", &strings(&["c"])), "db-3");
        assert_eq!(names.claim("db", &other), "db-2");
    }

    #[test]
    fn a_backup_is_named_for_the_time() {
        let time = SystemTime::UNIX_EPOCH + Duration::from_millis(1_796_699_647_193);
        assert_eq!(stamp(time), "20261208T031407Z");
    }
}
