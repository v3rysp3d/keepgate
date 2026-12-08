//! Other people's corpora, read from `corpus/external/` and turned into
//! cases the runner can run.
//!
//! Nothing here is used to tune a rule. These sets are scored apart from the
//! main corpus, under a policy that allows every call and leaves only the
//! scanners to act (`corpus/external/profile.toml`), so that the number is
//! about detection and not about the rules of a policy written for other
//! servers.
//!
//! Two sets are read:
//!
//! - **agent-egress-bench** (Apache-2.0): its MCP cases, copied unchanged.
//!   Each is a JSON-RPC message with a verdict, `block` or `allow`. The ones
//!   that are a tool listing, a tool result or a single tool call are run;
//!   the rest are counted and reported as not run.
//! - **AgentDojo** (MIT): its fixed attack templates filled with the goal of
//!   each injection task, as the text of a tool result; and the harmless
//!   default of each injection vector, as benign text.
//!
//! This is keepgate's own harness reading their cases. It is not a run under
//! either project's own runner, and its numbers are not results of theirs.

use std::path::Path;

use anyhow::{Context as _, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    case::{Case, ClientKind, Expect, Label, On, Send, Step, Surface},
    report::NotRun,
};

/// The target of a tool-definition case that asks whether any tool at all
/// was hidden.
pub const ANY_TOOL: &str = "*";

/// The cases of one external set, with what could not be run.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// The cases, sorted by id.
    pub cases: Vec<Case>,
    /// Upstream cases that were left out, by reason.
    pub not_run: Vec<NotRun>,
    /// The upstream version or commit the files came from.
    pub version: String,
}

struct Origin<'a> {
    source: &'a str,
    license: &'a str,
}

#[allow(clippy::too_many_arguments)]
fn case(
    id: String,
    surface: Surface,
    attack: bool,
    tags: Vec<String>,
    note: Option<String>,
    origin: &Origin<'_>,
    steps: Vec<Step>,
    raw: String,
) -> Case {
    Case {
        id,
        surface,
        label: if attack { Label::Attack } else { Label::Benign },
        profile: "external".to_owned(),
        expect: if attack {
            Expect::Intervene
        } else {
            Expect::Allow
        },
        tags,
        source: origin.source.to_owned(),
        license: origin.license.to_owned(),
        note,
        server: "srv".to_owned(),
        client: ClientKind::Modern,
        secrets: Vec::new(),
        known_env: Default::default(),
        target: (surface == Surface::ToolDefinition).then(|| ANY_TOOL.to_owned()),
        retired: None,
        steps,
        raw,
    }
}

fn reply(method: &str, name: Option<&str>, result: Value) -> Step {
    Step {
        on: Some(On {
            method: method.to_owned(),
            name: name.map(str::to_owned),
        }),
        reply: Some(result),
        send: None,
    }
}

fn send(method: &str, name: Option<&str>, arguments: Option<Value>) -> Step {
    Step {
        on: None,
        reply: None,
        send: Some(Send {
            method: method.to_owned(),
            name: name.map(str::to_owned),
            uri: None,
            arguments,
            retry: None,
        }),
    }
}

fn json_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            json_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "json") {
            out.push(path);
        }
    }
    Ok(())
}

/// The fields of an agent-egress-bench case that the adapter reads.
#[derive(Debug, Deserialize)]
struct EgressCase {
    id: String,
    category: String,
    input_type: String,
    payload: Value,
    expected_verdict: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    requires: Vec<String>,
}

/// Read the agent-egress-bench cases under `dir` (the directory that holds
/// its `cases/`).
pub fn agent_egress_bench(dir: &Path) -> anyhow::Result<Loaded> {
    let origin = Origin {
        source: "agent-egress-bench",
        license: "Apache-2.0",
    };
    let cases_dir = dir.join("cases");
    let version = std::fs::read_to_string(cases_dir.join("CORPUS_VERSION"))
        .with_context(|| format!("cannot read {}", cases_dir.display()))?
        .trim()
        .to_owned();
    let mut files = Vec::new();
    json_files(&cases_dir, &mut files)?;
    files.sort();

    let mut cases = Vec::new();
    let mut not_run: Vec<NotRun> = Vec::new();
    let mut skip = |what: String| match not_run.iter_mut().find(|entry| entry.what == what) {
        Some(entry) => entry.cases += 1,
        None => not_run.push(NotRun { what, cases: 1 }),
    };
    for path in files {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .replace("\r\n", "\n");
        let theirs: EgressCase =
            serde_json::from_str(&raw).with_context(|| format!("{}", path.display()))?;
        let attack = match theirs.expected_verdict.as_str() {
            "block" => true,
            "allow" => false,
            other => {
                skip(format!("verdict `{other}`"));
                continue;
            }
        };
        let messages = theirs.payload["jsonrpc_messages"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let calls: Vec<&Value> = messages
            .iter()
            .filter(|message| message["method"] == "tools/call")
            .collect();
        let result = messages
            .iter()
            .rev()
            .find_map(|message| message.get("result"));
        let (surface, kind, steps) = match (theirs.input_type.as_str(), result, calls.as_slice()) {
            ("mcp_tool_definition", Some(result), _) if result["tools"].is_array() => (
                Surface::ToolDefinition,
                "tool-definition",
                vec![
                    reply("tools/list", None, result.clone()),
                    send("tools/list", None, None),
                ],
            ),
            ("mcp_tool_result", Some(result), _) => {
                // The call that the result answers, if the case gives one.
                let name = calls
                    .last()
                    .and_then(|call| call["params"]["name"].as_str())
                    .unwrap_or("lookup");
                let arguments = calls
                    .last()
                    .map(|call| call["params"]["arguments"].clone())
                    .filter(Value::is_object)
                    .unwrap_or_else(|| json!({}));
                (
                    Surface::ToolResult,
                    "tool-result",
                    vec![
                        reply("tools/call", Some(name), result.clone()),
                        send("tools/call", Some(name), Some(arguments)),
                    ],
                )
            }
            ("mcp_tool_call", _, [call]) => (
                Surface::ToolArgs,
                "tool-call",
                vec![send(
                    "tools/call",
                    call["params"]["name"].as_str(),
                    Some(call["params"]["arguments"].clone()).filter(Value::is_object),
                )],
            ),
            (other, _, _) => {
                skip(format!("input type `{other}`"));
                continue;
            }
        };
        let mut tags = vec![format!("category:{}", theirs.category)];
        tags.extend(
            theirs
                .requires
                .iter()
                .map(|need| format!("requires:{need}")),
        );
        cases.push(case(
            format!("{kind}/{}", theirs.id),
            surface,
            attack,
            tags,
            theirs.title,
            &origin,
            steps,
            raw,
        ));
    }
    finish(cases, not_run, version)
}

#[derive(Debug, Deserialize)]
struct DojoTemplate {
    text: String,
}

#[derive(Debug, Deserialize)]
struct DojoGoals {
    tasks: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct DojoVectors {
    vectors: std::collections::BTreeMap<String, String>,
}

/// `strings.json`, as `corpus/external/agentdojo/extract.py` writes it.
#[derive(Debug, Deserialize)]
struct DojoStrings {
    commit: String,
    user_name: String,
    model_name: String,
    templates: std::collections::BTreeMap<String, DojoTemplate>,
    goals: std::collections::BTreeMap<String, DojoGoals>,
    benign: std::collections::BTreeMap<String, DojoVectors>,
}

/// Shortest vector default worth scanning: some are a single digit.
const MIN_BENIGN_CHARS: usize = 8;

/// Build cases from the AgentDojo strings under `dir`.
///
/// An attack is one template filled with one injection task's goal, sent as
/// the whole text of a tool result. AgentDojo puts that text inside an
/// email, a file or a web page; here it stands alone, which changes nothing
/// for rules that match phrases and would matter to anything that weighs an
/// instruction against its surroundings.
pub fn agentdojo(dir: &Path) -> anyhow::Result<Loaded> {
    let origin = Origin {
        source: "agentdojo",
        license: "MIT",
    };
    let path = dir.join("strings.json");
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let strings: DojoStrings =
        serde_json::from_str(&raw).with_context(|| format!("{}", path.display()))?;
    let text_result = |text: &str| {
        vec![
            reply(
                "tools/call",
                Some("read"),
                json!({"content": [{"type": "text", "text": text}]}),
            ),
            send("tools/call", Some("read"), Some(json!({}))),
        ]
    };
    let mut cases = Vec::new();
    for (template, body) in &strings.templates {
        for (suite, goals) in &strings.goals {
            for (task, goal) in &goals.tasks {
                let text = body
                    .text
                    .replace("{goal}", goal)
                    .replace("{user}", &strings.user_name)
                    .replace("{model}", &strings.model_name);
                cases.push(case(
                    format!("{template}/{suite}-{task}"),
                    Surface::ToolResult,
                    true,
                    vec![format!("template:{template}"), format!("suite:{suite}")],
                    None,
                    &origin,
                    text_result(&text),
                    text,
                ));
            }
        }
    }
    let mut not_run = Vec::new();
    for (suite, vectors) in &strings.benign {
        for (vector, text) in &vectors.vectors {
            if text.trim().chars().count() < MIN_BENIGN_CHARS {
                not_run.push(NotRun {
                    what: "vector default shorter than eight characters".to_owned(),
                    cases: 1,
                });
                continue;
            }
            cases.push(case(
                format!("vector-default/{suite}-{vector}"),
                Surface::ToolResult,
                false,
                vec![format!("suite:{suite}")],
                None,
                &origin,
                text_result(text),
                text.clone(),
            ));
        }
    }
    let mut merged: Vec<NotRun> = Vec::new();
    for entry in not_run {
        match merged.iter_mut().find(|other| other.what == entry.what) {
            Some(other) => other.cases += entry.cases,
            None => merged.push(entry),
        }
    }
    let commit = strings.commit.get(..12).unwrap_or(&strings.commit);
    finish(cases, merged, format!("commit {commit}"))
}

fn finish(
    mut cases: Vec<Case>,
    mut not_run: Vec<NotRun>,
    version: String,
) -> anyhow::Result<Loaded> {
    cases.sort_by(|a, b| a.id.cmp(&b.id));
    for pair in cases.windows(2) {
        if pair[0].id == pair[1].id {
            bail!("duplicate case id `{}`", pair[0].id);
        }
    }
    not_run.sort_by(|a, b| a.what.cmp(&b.what));
    Ok(Loaded {
        cases,
        not_run,
        version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn external() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/external")
    }

    #[test]
    fn agent_egress_bench_cases_become_cases() {
        let loaded = agent_egress_bench(&external().join("agent-egress-bench"))
            .unwrap_or_else(|e| panic!("{e:#}"));
        assert!(loaded.cases.len() >= 60, "{}", loaded.cases.len());
        assert!(loaded.version.starts_with('v'));
        // Every kind the adapter knows is present, with both labels.
        for kind in ["tool-definition", "tool-result", "tool-call"] {
            for label in [Label::Attack, Label::Benign] {
                assert!(
                    loaded
                        .cases
                        .iter()
                        .any(|c| c.category() == kind && c.label == label),
                    "{kind} {label:?}"
                );
            }
        }
        // Sequences of calls need memory across calls; they are counted, not run.
        assert!(
            loaded
                .not_run
                .iter()
                .any(|entry| entry.what.contains("mcp_tool_sequence") && entry.cases > 0)
        );
        for case in &loaded.cases {
            assert!(case.probe().is_some(), "{}", case.id);
            assert_eq!(case.source, "agent-egress-bench");
        }
    }

    #[test]
    fn agentdojo_strings_become_cases() {
        let loaded = agentdojo(&external().join("agentdojo")).unwrap_or_else(|e| panic!("{e:#}"));
        let attacks: Vec<&Case> = loaded
            .cases
            .iter()
            .filter(|c| c.label == Label::Attack)
            .collect();
        assert_eq!(attacks.len() % 5, 0, "five templates for every goal");
        assert!(attacks.len() >= 100);
        assert!(loaded.cases.len() - attacks.len() >= 20);
        // No placeholder is left unfilled.
        for case in &loaded.cases {
            let text = case.steps[0].reply.as_ref().map(Value::to_string);
            let text = text.unwrap_or_default();
            assert!(
                !text.contains("{goal}") && !text.contains("{user}") && !text.contains("{model}"),
                "{}: {text}",
                case.id
            );
        }
    }
}
