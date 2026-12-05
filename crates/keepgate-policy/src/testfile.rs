//! Policy test files: `[[case]]` tables that pin down what a policy decides.
//!
//! ```toml
//! [[case]]
//! name = "ssh key read is denied even though reads are allowed"
//! call = { server = "fs", tool = "read_file", arguments = { path = "/home/me/.ssh/id_ed25519" } }
//! expect = { decision = "deny", rule = "fs-never-dotfiles" }
//! ```
//!
//! `expect.rule` names a rule that must be among those that decided (the
//! rules that contributed the winning decision). `expect.hidden` states
//! whether the tool is hidden from `tools/list`.

use keepgate_core::{Decision, ToolCall};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{Policy, PolicyError};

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
                let mut failures = Vec::new();
                if verdict.decision != case.expect.decision {
                    failures.push(format!(
                        "expected decision {}, got {}",
                        case.expect.decision, verdict.decision
                    ));
                }
                if let Some(rule) = &case.expect.rule {
                    let deciding = verdict.deciding_rule_ids();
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
