//! Policy test files: `[[case]]` tables that pin down what a policy decides.
//!
//! ```toml
//! [[case]]
//! name = "ssh key read is denied even though reads are allowed"
//! call = { server = "fs", tool = "read_file", arguments = { path = "/home/me/.ssh/id_ed25519" } }
//! expect = { decision = "deny", rule = "fs-never-dotfiles" }
//! ```
//!
//! A case can name calls made earlier, for `[[flow]]` rules:
//!
//! ```toml
//! [[case]]
//! name = "a public issue right after a private read asks"
//! before = [{ server = "github", tool = "get_file_contents" }]
//! call = { server = "github", tool = "create_issue" }
//! expect = { decision = "ask", rule = "flow:private-then-public" }
//! ```
//!
//! Each `before` call counts as made and answered just now, unless the
//! policy denies it (a denied call is not forwarded and leaves nothing
//! behind). A call that asks is taken as approved. The time a rule's
//! `within` allows is not modelled: a case cannot wait.
//!
//! `expect.rule` names a rule that must be among those that decided (the
//! rules that contributed the winning decision). `expect.hidden` states
//! whether the tool is hidden from `tools/list`.

use std::collections::HashSet;

use keepgate_core::{Decision, ToolCall};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{Label, Policy, PolicyError};

/// A parsed test file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestFile {
    #[serde(default, rename = "case")]
    cases: Vec<Case>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    before: Vec<CaseCall>,
    call: CaseCall,
    expect: Expect,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseCall {
    server: String,
    tool: String,
    #[serde(default)]
    arguments: Map<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    decision: Decision,
    rule: Option<String>,
    hidden: Option<bool>,
}

/// How one case came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseResult {
    /// The case's `name`.
    pub name: String,
    /// Empty when the case passed; otherwise what differed.
    pub failures: Vec<String>,
}

impl CaseResult {
    /// Whether the case passed.
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

impl TestFile {
    /// Parse test file text. Unknown keys are errors, as in policy files.
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let file: TestFile = toml::from_str(text)?;
        Ok(file)
    }

    /// Number of cases.
    pub fn len(&self) -> usize {
        self.cases.len()
    }

    /// Whether the file has no cases.
    pub fn is_empty(&self) -> bool {
        self.cases.is_empty()
    }

    /// Run every case against `policy`.
    pub fn run(&self, policy: &Policy) -> Vec<CaseResult> {
        self.cases
            .iter()
            .map(|case| {
                let arguments = Value::Object(case.call.arguments.clone());
                let verdict = policy.evaluate(&ToolCall {
                    server: &case.call.server,
                    tool: &case.call.tool,
                    arguments: &arguments,
                });
                let (decision, deciding) = with_flow(policy, case, &verdict);
                let mut failures = Vec::new();
                if decision != case.expect.decision {
                    failures.push(format!(
                        "expected decision {}, got {decision}",
                        case.expect.decision
                    ));
                }
                if let Some(rule) = &case.expect.rule {
                    if !deciding.contains(rule) {
                        failures.push(format!(
                            "expected rule `{rule}` among the deciding rules, got [{}]",
                            deciding.join(", ")
                        ));
                    }
                }
                if let Some(hidden) = case.expect.hidden {
                    let actual = policy.is_denied_outright(&case.call.server, &case.call.tool);
                    if actual != hidden {
                        failures.push(format!("expected hidden = {hidden}, got {actual}"));
                    }
                }
                CaseResult {
                    name: case.name.clone(),
                    failures,
                }
            })
            .collect()
    }
}

/// The decision and the deciding rules once the case's `before` calls and
/// the policy's `[[flow]]` rules are counted.
fn with_flow(policy: &Policy, case: &Case, verdict: &crate::Verdict) -> (Decision, Vec<String>) {
    let mut decision = verdict.decision;
    let mut deciding = verdict.deciding_rule_ids();
    if decision == Decision::Deny {
        return (decision, deciding);
    }
    let mut tainted: HashSet<Label> = HashSet::new();
    for before in &case.before {
        let arguments = Value::Object(before.arguments.clone());
        let earlier = policy.evaluate(&ToolCall {
            server: &before.server,
            tool: &before.tool,
            arguments: &arguments,
        });
        if earlier.decision != Decision::Deny {
            tainted.extend(
                policy
                    .flow_sources(&before.server, &before.tool)
                    .into_iter()
                    .cloned(),
            );
        }
    }
    let hits: Vec<_> = policy
        .flow_sinks(&case.call.server, &case.call.tool)
        .filter(|rule| tainted.contains(&rule.after))
        .collect();
    let flow = hits.iter().map(|rule| rule.decision).max();
    if let Some(flow) = flow
        && flow > decision
    {
        decision = flow;
        deciding.clear();
    }
    if flow == Some(decision) {
        deciding.extend(
            hits.iter()
                .filter(|rule| rule.decision == decision)
                .map(|rule| rule.rule_name()),
        );
    }
    (decision, deciding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    const POLICY: &str = r#"
        version = 1
        [[rule]]
        id = "reads"
        match = { tool = "read_*" }
        decision = "allow"
        [[rule]]
        id = "no-ssh"
        match = { tool = "*" }
        args = [{ pointer = "/path", glob = "**/.ssh/**" }]
        decision = "deny"
        [[rule]]
        id = "no-shell"
        match = { tool = "run_shell" }
        decision = "deny"
    "#;

    fn run(tests: &str) -> Vec<CaseResult> {
        let policy = Config::from_toml(POLICY).unwrap().policy;
        TestFile::from_toml(tests).unwrap().run(&policy)
    }

    #[test]
    fn passing_and_failing_cases() {
        let results = run(r#"
            [[case]]
            name = "ssh denied"
            call = { server = "fs", tool = "read_file", arguments = { path = "/h/.ssh/id" } }
            expect = { decision = "deny", rule = "no-ssh" }

            [[case]]
            name = "wrong decision"
            call = { server = "fs", tool = "read_file", arguments = { path = "/h/a" } }
            expect = { decision = "deny" }

            [[case]]
            name = "wrong rule"
            call = { server = "fs", tool = "read_file", arguments = { path = "/h/a" } }
            expect = { decision = "allow", rule = "other" }

            [[case]]
            name = "hidden"
            call = { server = "fs", tool = "run_shell" }
            expect = { decision = "deny", hidden = true }

            [[case]]
            name = "not hidden"
            call = { server = "fs", tool = "read_file" }
            expect = { decision = "allow", hidden = true }
        "#);
        let passed: Vec<_> = results.iter().map(CaseResult::passed).collect();
        assert_eq!(passed, [true, false, false, true, false]);
        assert!(results[1].failures[0].contains("expected decision deny, got allow"));
        assert!(results[2].failures[0].contains("`other`"));
    }

    const FLOW_POLICY: &str = r#"
        version = 1
        [defaults]
        decision = "allow"
        [[label]]
        match = { tool = "read_private" }
        labels = { source = "private" }
        [[label]]
        match = { tool = ["post_public", "post_denied"] }
        labels = { sink = "public" }
        [[rule]]
        id = "no-denied"
        match = { tool = "post_denied" }
        decision = "deny"
        [[rule]]
        id = "no-secret-read"
        match = { tool = "read_private" }
        args = [{ pointer = "/path", glob = "**/.env" }]
        decision = "deny"
        [[flow]]
        id = "pp"
        after = { label = "source=private", within = "10m" }
        then = { label = "sink=public" }
        decision = "ask"
    "#;

    #[test]
    fn earlier_calls_make_flow_rules_testable() {
        let policy = Config::from_toml(FLOW_POLICY).unwrap().policy;
        let results = TestFile::from_toml(
            r#"
            [[case]]
            name = "sink after source asks"
            before = [{ server = "s", tool = "read_private" }]
            call = { server = "s", tool = "post_public" }
            expect = { decision = "ask", rule = "flow:pp" }

            [[case]]
            name = "sink alone passes"
            call = { server = "s", tool = "post_public" }
            expect = { decision = "allow" }

            [[case]]
            name = "a denied read leaves nothing behind"
            before = [{ server = "s", tool = "read_private", arguments = { path = "/a/.env" } }]
            call = { server = "s", tool = "post_public" }
            expect = { decision = "allow" }

            [[case]]
            name = "a policy deny stays deny"
            before = [{ server = "s", tool = "read_private" }]
            call = { server = "s", tool = "post_denied" }
            expect = { decision = "deny", rule = "no-denied" }

            [[case]]
            name = "wrong expectation fails"
            before = [{ server = "s", tool = "read_private" }]
            call = { server = "s", tool = "post_public" }
            expect = { decision = "allow" }
        "#,
        )
        .unwrap()
        .run(&policy);
        let passed: Vec<_> = results.iter().map(CaseResult::passed).collect();
        assert_eq!(passed, [true, true, true, true, false]);
        assert!(results[4].failures[0].contains("got ask"));
    }

    #[test]
    fn typos_in_a_test_file_are_errors() {
        for text in [
            "[[case]]\nname = \"x\"\ncall = { server = \"s\", tool = \"t\" }\nexpect = { decison = \"deny\" }",
            "[[case]]\nname = \"x\"\nexpect = { decision = \"deny\" }",
            "[[cases]]\nname = \"x\"",
        ] {
            assert!(TestFile::from_toml(text).is_err(), "{text}");
        }
    }
}
