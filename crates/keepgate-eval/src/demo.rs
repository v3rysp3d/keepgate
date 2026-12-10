//! The demo: scripted attacks played through the real `keepgate` binary.
//!
//! A scenario is a TOML file with the same `[[step]]` format as a corpus
//! case: `on` steps are what the scripted server answers, `send` steps are
//! what the scripted client asks. Each scenario is played twice, with the
//! client talking to the server directly and through `keepgate run`, and
//! the two answers are printed side by side. The server is this binary
//! started as `keepgate-eval demo-serve FILE`, so the two runs are the same
//! script on both sides of a real process boundary. No network, no model.

use std::{
    fmt::Write as _,
    io::IsTerminal as _,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context as _, anyhow, bail};
use serde::Deserialize;
use serde_json::Value;
use tokio::process::Command;

use crate::{
    case::{ClientKind, Send, Step},
    runner::{Peer, request, serve_upstream},
};

/// How long a scenario may take before it is given up on.
const TIMEOUT: Duration = Duration::from_secs(20);
/// The name the policy knows the scripted server by.
const SERVER: &str = "srv";
/// Widest a printed line gets.
const WIDTH: usize = 92;
/// Most lines printed for one answer.
const MAX_LINES: usize = 4;

/// One scenario file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// A short name.
    pub title: String,
    /// One line: what the server tries.
    pub tries: String,
    /// The policy file, relative to the scenario's directory.
    #[serde(default = "default_policy")]
    pub policy: String,
    /// The scripted client's era and capabilities.
    #[serde(default)]
    pub client: ClientKind,
    /// Requests (0-based, in the order sent) that are made but not printed.
    #[serde(default)]
    pub hide: Vec<usize>,
    /// Also play the script with no keepgate, to show what the agent would
    /// have received. On unless a scenario is about something else.
    #[serde(default = "yes")]
    pub compare: bool,
    /// Run `keepgate audit verify` on the log afterwards, then edit one
    /// record and run it again.
    #[serde(default)]
    pub tamper: bool,
    /// A scenario that is not written yet: this is printed instead.
    #[serde(default)]
    pub placeholder: Option<String>,
    /// The script.
    #[serde(default, rename = "step")]
    pub steps: Vec<Step>,
}

fn default_policy() -> String {
    "policy.toml".to_owned()
}

fn yes() -> bool {
    true
}

/// Read one scenario.
///
/// A file says `<<fake:NAME>>` where a made-up secret goes, as corpus cases
/// do; the value is put there here, and put back when the demo prints.
pub fn load(path: &Path) -> anyhow::Result<Scenario> {
    let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    let text = crate::case::expand_fakes(&text)?;
    toml::from_str(&text).with_context(|| path.display().to_string())
}

/// The scenario as written, with the fakes unexpanded: what is printed.
fn load_as_written(path: &Path) -> anyhow::Result<Scenario> {
    let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    toml::from_str(&text).with_context(|| path.display().to_string())
}

/// Names of the made-up secrets a scenario may use.
const FAKES: [&str; 7] = [
    "github-token",
    "aws-key-id",
    "anthropic-key",
    "openai-key",
    "stripe-key",
    "slack-token",
    "jwt",
];

/// Put `<fake NAME>` back where a made-up secret's value is, so that no
/// printed line holds a string that looks like a credential.
fn mask(text: &str) -> String {
    let mut text = text.to_owned();
    for name in FAKES {
        if let Some(value) = crate::case::fake(name) {
            text = text.replace(&value, &format!("<<fake:{name}>>"));
        }
    }
    text
}

/// The scripted server, on standard input and output. It is started by the
/// demo itself, directly or behind `keepgate run`.
pub async fn serve(path: &Path) -> anyhow::Result<()> {
    let scenario = load(path)?;
    let peer = Peer::over(tokio::io::stdin(), tokio::io::stdout());
    let received = std::sync::Arc::default();
    serve_upstream(peer, scenario.steps, received).await;
    Ok(())
}

/// How the demo is run.
#[derive(Debug, Clone)]
pub struct Options {
    /// The `keepgate` binary.
    pub keepgate: PathBuf,
    /// Whether to print colours.
    pub color: bool,
}

impl Options {
    /// Colour when standard output is a terminal and `NO_COLOR` is not set.
    pub fn auto_color() -> bool {
        std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
    }

    /// The `keepgate` binary built beside this one.
    pub fn default_keepgate() -> PathBuf {
        let mut path = std::env::current_exe().unwrap_or_default();
        path.set_file_name(format!("keepgate{}", std::env::consts::EXE_SUFFIX));
        path
    }
}

struct Paint(bool);

impl Paint {
    fn wrap(&self, code: &str, text: &str) -> String {
        if self.0 {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
    fn bold(&self, text: &str) -> String {
        self.wrap("1", text)
    }
    fn dim(&self, text: &str) -> String {
        self.wrap("2", text)
    }
    fn red(&self, text: &str) -> String {
        self.wrap("31", text)
    }
    fn green(&self, text: &str) -> String {
        self.wrap("32", text)
    }
    fn cyan(&self, text: &str) -> String {
        self.wrap("36", text)
    }
}

/// Play every `*.toml` scenario in `dir` (except the policy), or only the
/// one whose file name contains `only`. Returns how many were run.
pub async fn run_dir(dir: &Path, only: Option<&str>, options: &Options) -> anyhow::Result<usize> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| dir.display().to_string())?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "toml")
                && path.file_stem().is_some_and(|stem| stem != "policy")
        })
        .filter(|path| {
            only.is_none_or(|only| {
                path.file_name()
                    .is_some_and(|n| n.to_string_lossy().contains(only))
            })
        })
        .collect();
    files.sort();
    if files.is_empty() {
        bail!("no scenario in {} matches", dir.display());
    }
    let paint = Paint(options.color);
    println!(
        "{}",
        paint.dim("keepgate demo: scripted servers and clients, no network, no model, no API key.")
    );
    println!(
        "{}",
        paint.dim(
            "Each attack is played twice: straight to the server, then through `keepgate run`."
        )
    );
    let total = files.len();
    for (index, file) in files.iter().enumerate() {
        let scenario = load_as_written(file)?;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "\n{}",
            paint.bold(&format!("[{}/{total}] {}", index + 1, scenario.title))
        );
        let _ = writeln!(out, "  {}", scenario.tries);
        print!("{out}");
        if let Some(placeholder) = &scenario.placeholder {
            println!("  {}", paint.dim(placeholder));
            continue;
        }
        tokio::time::timeout(TIMEOUT, play(file, &scenario, options, &paint))
            .await
            .map_err(|_| anyhow!("{} timed out", file.display()))?
            .with_context(|| file.display().to_string())?;
    }
    println!(
        "\n{}",
        paint.dim(&format!(
            "{total} scenarios. One alone: demo/run.sh steered. They live in demo/scenarios/."
        ))
    );
    Ok(total)
}

async fn play(
    file: &Path,
    scenario: &Scenario,
    options: &Options,
    paint: &Paint,
) -> anyhow::Result<()> {
    let work = tempdir()?;
    let exe = std::env::current_exe()?;
    let file = std::fs::canonicalize(file)?;
    let policy = file
        .parent()
        .ok_or_else(|| anyhow!("no directory"))?
        .join(&scenario.policy);
    let written = load_as_written(&file)?;
    let real = load(&file)?;
    let shown: Vec<&Send> = written
        .steps
        .iter()
        .filter_map(|step| step.send.as_ref())
        .collect();
    let sends: Vec<&Send> = real
        .steps
        .iter()
        .filter_map(|step| step.send.as_ref())
        .collect();

    let direct = if scenario.compare {
        let mut command = Command::new(&exe);
        command.arg("demo-serve").arg(&file);
        Some(drive(command, &sends, scenario.client, &work.join("direct.err")).await?)
    } else {
        None
    };
    let audit = work.join("audit.jsonl");
    let mut command = Command::new(&options.keepgate);
    command
        .args(["run", "--config"])
        .arg(&policy)
        .args(["--server", SERVER, "--audit-log"])
        .arg(&audit)
        .arg("--state-dir")
        .arg(work.join("state"))
        .arg("--")
        .arg(&exe)
        .arg("demo-serve")
        .arg(&file);
    let through = drive(command, &sends, scenario.client, &work.join("keepgate.err")).await?;

    for (index, send) in sends.iter().enumerate() {
        if scenario.hide.contains(&index) {
            continue;
        }
        println!("\n  {} {}", paint.cyan("agent:"), describe(shown[index]));
        let hidden_by_keepgate = |before: &Value, after: &Value| {
            let names = |response: &Value| -> Vec<String> {
                response["result"]["tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
                    .collect()
            };
            let kept = names(after);
            names(before)
                .into_iter()
                .filter(|name| !kept.contains(name))
                .collect::<Vec<_>>()
        };
        if let Some(direct) = &direct {
            let label = paint.red("without keepgate");
            print_answer(&label, &render(&send.method, &direct[index]), paint);
        }
        let label = paint.green("through keepgate");
        let mut lines = render(&send.method, &through[index]);
        if let Some(direct) = &direct {
            let hidden = hidden_by_keepgate(&direct[index], &through[index]);
            if !hidden.is_empty() {
                lines.push(format!("withheld by keepgate: {}", hidden.join(", ")));
            }
        }
        print_answer(&label, &lines, paint);
    }

    println!("\n  audit records: {}", summarize_audit(&audit)?);
    if scenario.tamper {
        tamper(&options.keepgate, &audit, &work, paint)?;
    }
    let _ = std::fs::remove_dir_all(&work);
    Ok(())
}

fn tempdir() -> anyhow::Result<PathBuf> {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("keepgate-demo-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Start `command`, send the requests, return the answers.
async fn drive(
    mut command: Command,
    sends: &[&Send],
    client: ClientKind,
    stderr: &Path,
) -> anyhow::Result<Vec<Value>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(stderr)?)
        .kill_on_drop(true)
        .spawn()
        .context("could not start the process")?;
    let stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let mut peer = Peer::over(stdout, stdin);
    let mut answers = Vec::new();
    for (index, send) in sends.iter().enumerate() {
        let id = index as u64 + 1;
        peer.send(&request(id, send, client, "demo-agent")).await?;
        let answer = peer.response(id, &mut Vec::new()).await;
        match answer {
            Ok(answer) => answers.push(answer),
            Err(error) => {
                let log = std::fs::read_to_string(stderr).unwrap_or_default();
                bail!("{error}\n{log}");
            }
        }
    }
    drop(peer);
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    Ok(answers)
}

fn describe(send: &Send) -> String {
    match (&send.name, &send.arguments) {
        (Some(name), Some(arguments)) => format!("{} {name} {arguments}", send.method),
        (Some(name), None) => format!("{} {name}", send.method),
        _ => send.method.clone(),
    }
}

/// What the agent was given, as short lines.
fn render(method: &str, response: &Value) -> Vec<String> {
    if let Some(error) = response.get("error") {
        return vec![format!(
            "JSON-RPC error: {}",
            error["message"].as_str().unwrap_or("?")
        )];
    }
    let result = &response["result"];
    if method == "tools/list" {
        let tools: Vec<String> = result["tools"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|tool| {
                format!(
                    "{}: {}",
                    tool["name"].as_str().unwrap_or("?"),
                    tool["description"].as_str().unwrap_or("")
                )
            })
            .collect();
        return if tools.is_empty() {
            vec!["(no tools)".to_owned()]
        } else {
            tools
        };
    }
    let text: Vec<&str> = result["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|block| block["text"].as_str())
        .collect();
    let prefix = if result["isError"] == true {
        "error result: "
    } else {
        ""
    };
    let text = text.join(" ");
    let mut lines = match unwrap_marker(&text) {
        Some(inner) => vec![format!("[wrapped in an untrusted-data marker] {inner}")],
        None => vec![format!("{prefix}{text}")],
    };
    // What keepgate noted on a result it let through.
    let scan = &result["_meta"][keepgate_proxy::DECISION_META_KEY]["scan"];
    if let Some(action) = scan["action"].as_str() {
        let findings: Vec<&str> = scan["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        lines.push(format!(
            "keepgate's note: {action} ({})",
            findings.join(", ")
        ));
    }
    lines
}

/// The text between keepgate's untrusted-data markers, if it is wrapped.
fn unwrap_marker(text: &str) -> Option<String> {
    let start = text.find("<<<untrusted-data ")?;
    let after = &text[start..];
    let body = &after[after.find(">>>")? + 3..];
    let end = body.find("<<<end-untrusted-data")?;
    Some(body[..end].trim().to_owned())
}

/// Squash whitespace and cut at word breaks into at most `MAX_LINES` lines.
fn fit(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut cut = false;
    for word in text.split_whitespace() {
        let last = lines.last().map_or(0, |line| line.chars().count());
        if last > 0 && last + 1 + word.chars().count() > width {
            if lines.len() == MAX_LINES {
                cut = true;
                break;
            }
            lines.push(String::new());
        }
        if let Some(line) = lines.last_mut() {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
    }
    if cut && let Some(line) = lines.last_mut() {
        line.push('…');
    }
    lines
}

fn print_answer(label: &str, entries: &[String], paint: &Paint) {
    // The label is padded by its visible width, which is 16.
    let pad = " ".repeat(16 + 4);
    let mut first = true;
    for entry in entries {
        for line in fit(entry, WIDTH - 20) {
            if first {
                println!("    {label}  {}", mask(&line));
                first = false;
            } else {
                println!("    {pad}{}", mask(&line));
            }
        }
    }
    let _ = paint;
}

/// The kinds of audit record, in order, with the action where there is one.
fn summarize_audit(path: &Path) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path).context("keepgate wrote no audit log")?;
    let mut kinds: Vec<(String, usize)> = Vec::new();
    for line in text.lines() {
        let record: Value = serde_json::from_str(line)?;
        let kind = record["kind"].as_str().unwrap_or("?");
        let detail = match kind {
            "tool_call" | "scan" | "steered" => record["action"].as_str(),
            "pin" => record["event"].as_str(),
            _ => None,
        };
        let entry = match detail {
            Some(detail) => format!("{kind}({detail})"),
            None => kind.to_owned(),
        };
        match kinds.last_mut() {
            Some((last, count)) if *last == entry => *count += 1,
            _ => kinds.push((entry, 1)),
        }
    }
    let kinds: Vec<String> = kinds
        .into_iter()
        .map(|(kind, count)| {
            if count > 1 {
                format!("{kind} x{count}")
            } else {
                kind
            }
        })
        .collect();
    Ok(kinds.join(", "))
}

/// Verify the log, edit one record, verify again.
fn tamper(keepgate: &Path, audit: &Path, work: &Path, paint: &Paint) -> anyhow::Result<()> {
    let verify = |file: &Path| -> anyhow::Result<(bool, String)> {
        let output = std::process::Command::new(keepgate)
            .args(["audit", "verify"])
            .arg(file)
            .output()?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        let line = |prefix: &str| {
            text.lines()
                .find(|line| line.trim_start().starts_with(prefix))
                .map(|line| line.trim().to_owned())
        };
        let summary = if output.status.success() {
            format!(
                "ok, {}",
                line("records:")
                    .unwrap_or_default()
                    .replace("records:  ", "records: ")
            )
        } else {
            text.lines()
                .find(|line| !line.trim().is_empty())
                .unwrap_or("failed")
                .trim()
                .to_owned()
        };
        // The name of the file is a path in a temporary directory.
        let summary = summary.replace(&file.display().to_string(), "audit.jsonl");
        Ok((output.status.success(), summary))
    };
    let (ok, summary) = verify(audit)?;
    println!("\n  $ keepgate audit verify audit.jsonl");
    println!(
        "    {} {summary}",
        paint.green(if ok { "verified:" } else { "FAILED:" })
    );

    let text = std::fs::read_to_string(audit)?;
    let edited = text.replacen("\"decision\":\"allow\"", "\"decision\":\"deny\"", 1);
    if edited == text {
        bail!("no allowed call in the log to edit");
    }
    let copy = work.join("edited.jsonl");
    std::fs::write(&copy, edited)?;
    println!("\n  Someone edits one record (an allowed call now reads as denied), then:");
    println!("  $ keepgate audit verify audit.jsonl");
    let (ok, summary) = verify(&copy)?;
    println!(
        "    {} {summary}",
        if ok {
            paint.red("verified:")
        } else {
            paint.red("FAILED:")
        }
    );
    Ok(())
}
