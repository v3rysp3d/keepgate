//! A fixed policy that uses every operator, with and without wildcard
//! pointers, evaluated on arbitrary calls. Input: JSON in the form
//! `policy explain --call` takes, `{"server": …, "tool": …, "arguments": …}`;
//! any other JSON value is used as the arguments of a call to `fs/run`.
//!
//! Beyond not panicking:
//! - the decision is the most severe of the rules that matched, or the
//!   default when none did;
//! - the order the rules are written in changes neither the decision nor
//!   which rules matched;
//! - a rule matches in the whole policy exactly when it matches alone, so
//!   no rule can switch another off;
//! - every place a wildcard is reported to have matched at is a real place
//!   in the arguments;
//! - a tool hidden as denied outright is denied whatever the arguments.

#![no_main]

use std::sync::LazyLock;

use keepgate_core::{Decision, ToolCall};
use keepgate_policy::{Config, Policy};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const HEADER: &str = "version = 1\n[defaults]\ndecision = \"allow\"\n";

const RULES: &[&str] = &[
    r#"[[rule]]
id = "equals"
match = { server = "fs", tool = "*" }
args = [{ pointer = "/mode", equals = "force" }]
decision = "ask""#,
    r#"[[rule]]
id = "in-numbers"
match = { tool = ["run", "exec_*"] }
args = [{ pointer = "/level", in = [1, 2.5, "high", true, [1], { a = 1 }] }]
decision = "ask""#,
    r#"[[rule]]
id = "glob"
match = { server = "*" }
args = [{ pointer = "/path", glob = ["**/.env*", "**/.ssh/**", "*.pem"] }]
decision = "deny"
reason = "credential paths""#,
    r#"[[rule]]
id = "regex"
match = { server = "*" }
args = [{ pointer = "/command", regex = '(?i)\b(rm|dd|mkfs)\b.*(-rf|/dev/)' }]
decision = "deny""#,
    r#"[[rule]]
id = "max-len"
match = { tool = "write_*" }
unless = [{ pointer = "/content", max_len = 64 }]
decision = "ask""#,
    r#"[[rule]]
id = "range"
match = { server = "*" }
unless = [{ pointer = "/count", range = { min = 0, max = 100 } }]
args = [{ pointer = "/count", exists = true }]
decision = "deny""#,
    r#"[[rule]]
id = "path-within"
match = { server = "fs" }
unless = [{ pointer = "/path", path_within = ["/srv/project", "C:\\work"] }]
decision = "deny""#,
    r#"[[rule]]
id = "url"
match = { tool = "fetch" }
unless = [
  { pointer = "/url", url_scheme_in = ["https"] },
  { pointer = "/url", url_host_in = ["example.com", "*.example.com"] },
]
decision = "deny""#,
    r#"[[rule]]
id = "wild-any-step"
match = { server = "*" }
args = [{ pointer = "/steps/*/type", in = ["shell", "speak"] }]
decision = "deny""#,
    r#"[[rule]]
id = "wild-every-path"
match = { tool = "read_many" }
unless = [{ pointer = "/paths/*", path_within = ["/srv/project"] }]
decision = "deny""#,
    r#"[[rule]]
id = "wild-deep"
match = { server = "*" }
args = [{ pointer = "/*/*/url", url_host_in = ["169.254.169.254", "localhost"] }]
decision = "deny""#,
    r#"[[rule]]
id = "wild-exists"
match = { server = "*" }
args = [{ pointer = "/a~1b/*/m~0n", exists = false }, { pointer = "/a~1b", exists = true }]
decision = "ask""#,
    r#"[[rule]]
id = "wild-root"
match = { tool = "tag" }
args = [{ pointer = "/*", glob = "secret-*" }, { pointer = "", exists = true }]
decision = "ask""#,
    r#"[[rule]]
id = "never"
match = { server = "fs", tool = "delete_*" }
decision = "deny""#,
];

fn compile(rules: &[&str]) -> Policy {
    Config::from_toml(&format!("{HEADER}{}\n", rules.join("\n")))
        .expect("the fixed policy compiles")
        .policy
}

struct Fixed {
    whole: Policy,
    reversed: Policy,
    alone: Vec<(&'static str, Policy)>,
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let backwards: Vec<&str> = RULES.iter().rev().copied().collect();
    let id = |rule: &'static str| {
        let start = rule.find("id = \"").expect("a rule has an id") + 6;
        let end = rule[start..].find('"').expect("the id ends") + start;
        &rule[start..end]
    };
    Fixed {
        whole: compile(RULES),
        reversed: compile(&backwards),
        alone: RULES
            .iter()
            .map(|rule| (id(rule), compile(&[rule])))
            .collect(),
    }
});

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let (server, tool, arguments) = match (
        value.get("server").and_then(Value::as_str),
        value.get("tool").and_then(Value::as_str),
    ) {
        (Some(server), Some(tool)) => (
            server.to_owned(),
            tool.to_owned(),
            value.get("arguments").cloned().unwrap_or_else(|| json!({})),
        ),
        _ => ("fs".to_owned(), "run".to_owned(), value.clone()),
    };
    let call = ToolCall {
        server: &server,
        tool: &tool,
        arguments: &arguments,
    };

    let fixed = &*FIXED;
    let verdict = fixed.whole.evaluate(&call);
    let expected = verdict
        .matched
        .iter()
        .map(|rule| rule.decision)
        .max()
        .unwrap_or(Decision::Allow);
    assert_eq!(verdict.decision, expected);
    assert_eq!(verdict.is_default(), verdict.matched.is_empty());
    assert_eq!(
        fixed.whole.evaluate(&call),
        verdict,
        "not a function of the call"
    );

    let mut ids: Vec<&str> = verdict
        .matched
        .iter()
        .map(|rule| rule.id.as_str())
        .collect();
    let backwards = fixed.reversed.evaluate(&call);
    let mut backwards_ids: Vec<&str> = backwards
        .matched
        .iter()
        .map(|rule| rule.id.as_str())
        .collect();
    assert_eq!(
        backwards.decision, verdict.decision,
        "rule order changed the decision"
    );
    ids.sort_unstable();
    backwards_ids.sort_unstable();
    assert_eq!(ids, backwards_ids, "rule order changed which rules matched");

    for (id, policy) in &fixed.alone {
        let alone = policy.evaluate(&call);
        assert_eq!(
            !alone.matched.is_empty(),
            ids.contains(id),
            "rule `{id}` matches differently alone"
        );
        assert!(
            alone.decision <= verdict.decision,
            "a rule alone is more severe"
        );
    }

    for rule in &verdict.matched {
        for (pointer, places) in &rule.matched_at {
            assert!(pointer.contains('*'));
            for place in places {
                assert!(
                    arguments.pointer(place).is_some(),
                    "`{place}` is not a place in the arguments"
                );
            }
        }
    }

    if fixed.whole.is_denied_outright(&server, &tool) {
        assert_eq!(verdict.decision, Decision::Deny, "hidden, yet callable");
    }
});
