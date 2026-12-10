//! Labels on tools and the `[[flow]]` rules that read them.
//!
//! A label is `key=value` text a person puts on a tool: `source=private`,
//! `sink=public`. Nothing is guessed from a tool's name or its annotations.
//! A `[[flow]]` rule says that a call to a tool carrying one label, soon
//! after a call to a tool carrying another, gets a decision.

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    time::Duration,
};

use keepgate_core::Decision;
use serde::{Deserialize, Serialize};

use crate::{PolicyError, config::RawTarget, matcher::NameSet, settings::parse_duration};

/// Longest key or value of a label.
const MAX_PART: usize = 32;

/// The shortest and the longest `within` of a flow rule.
const MIN_WITHIN: Duration = Duration::from_secs(1);
const MAX_WITHIN: Duration = Duration::from_secs(24 * 3600);

/// A label on a tool: `key=value`, each part lowercase letters, digits,
/// `-` and `_`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Label {
    key: String,
    value: String,
}

fn valid_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= MAX_PART
        && part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

impl Label {
    /// Make a label from its two parts.
    pub fn new(key: &str, value: &str) -> Result<Self, String> {
        for (what, part) in [("key", key), ("value", value)] {
            if !valid_part(part) {
                return Err(format!(
                    "label {what} `{part}` must be 1 to {MAX_PART} characters of lowercase \
                     letters, digits, `-` and `_`"
                ));
            }
        }
        Ok(Label {
            key: key.to_owned(),
            value: value.to_owned(),
        })
    }

    /// Read `key=value`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (key, value) = text.split_once('=').ok_or_else(|| {
            format!("`{text}` is not a label: write it as `key=value`, such as `source=private`")
        })?;
        Label::new(key, value)
    }

    /// The part before `=`.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The part after `=`.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.key, self.value)
    }
}

/// A `[[label]]` block as written: which tools, and the labels they carry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawLabel {
    #[serde(rename = "match")]
    pub(crate) target: RawTarget,
    pub(crate) labels: BTreeMap<String, String>,
}

/// A compiled `[[label]]` block.
#[derive(Debug, Clone)]
pub(crate) struct LabelBlock {
    servers: NameSet,
    tools: NameSet,
    labels: Vec<Label>,
}

impl LabelBlock {
    pub(crate) fn compile(position: usize, raw: &RawLabel) -> Result<Self, PolicyError> {
        let name = format!("<label {}>", position + 1);
        if raw.labels.is_empty() {
            return Err(PolicyError::rule(
                &name,
                "`labels` is empty, so the block labels nothing",
            ));
        }
        let labels = raw
            .labels
            .iter()
            .map(|(key, value)| Label::new(key, value))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|message| PolicyError::rule(&name, message))?;
        Ok(LabelBlock {
            servers: NameSet::compile(&name, "server", &raw.target.server)?,
            tools: NameSet::compile(&name, "tool", &raw.target.tool)?,
            labels,
        })
    }

    pub(crate) fn names(&self, server: &str, tool: &str) -> bool {
        self.servers.matches(server) && self.tools.matches(tool)
    }

    pub(crate) fn labels(&self) -> &[Label] {
        &self.labels
    }
}

/// Compile the `[[flow]]` rules, and check that each label they use is given
/// to some tool by a `[[label]]` block.
pub(crate) fn compile_flow_rules(
    labels: &[LabelBlock],
    raw: &[RawFlowRule],
) -> Result<Vec<FlowRule>, PolicyError> {
    let mut rules = Vec::with_capacity(raw.len());
    let mut ids = HashSet::new();
    for raw_rule in raw {
        let rule = FlowRule::compile(raw_rule)?;
        let name = format!("<flow {}>", rule.id);
        if !ids.insert(rule.id.clone()) {
            return Err(PolicyError::rule(&name, "duplicate flow rule id"));
        }
        for (part, label) in [("after.label", &rule.after), ("then.label", &rule.then)] {
            if !labels.iter().any(|block| block.labels().contains(label)) {
                return Err(PolicyError::rule(
                    &name,
                    format!(
                        "`{part}` is `{label}`, but no `[[label]]` block gives any tool that \
                         label, so the rule could never apply. Labels are never guessed; add a \
                         `[[label]]` block with `labels = {{ {} = \"{}\" }}`",
                        label.key(),
                        label.value()
                    ),
                ));
            }
        }
        rules.push(rule);
    }
    Ok(rules)
}

/// A `[[flow]]` rule as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawFlowRule {
    pub(crate) id: String,
    pub(crate) after: RawAfter,
    pub(crate) then: RawThen,
    pub(crate) decision: Decision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawAfter {
    pub(crate) label: String,
    pub(crate) within: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawThen {
    pub(crate) label: String,
}

/// A flow rule a caller builds in code: what a test harness uses to put one
/// on a policy it did not write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSpec {
    /// The earlier call's label, `key=value`.
    pub after: String,
    /// The later call's label.
    pub then: String,
    /// The window, as in the file (`10m`).
    pub within: String,
    /// `ask` or `deny`.
    pub decision: Decision,
}

/// A compiled `[[flow]]` rule: a call to a tool labelled `then`, within
/// `within` of the answer to a call to a tool labelled `after`, gets
/// `decision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRule {
    /// The rule's id. Audit records name it as `flow:<id>`.
    pub id: String,
    /// The label of the earlier call's tool.
    pub after: Label,
    /// How long the earlier call's answer counts; `None` for `"session"`,
    /// which lasts until keepgate stops.
    pub within: Option<Duration>,
    /// The label of the later call's tool.
    pub then: Label,
    /// `ask` or `deny`.
    pub decision: Decision,
}

impl FlowRule {
    pub(crate) fn compile(raw: &RawFlowRule) -> Result<Self, PolicyError> {
        let name = format!("<flow {}>", raw.id);
        let err = |message: String| PolicyError::rule(&name, message);
        if raw.id.is_empty()
            || !raw
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(err(
                "a flow rule needs an `id` of letters, digits, `-`, `_` and `.`".to_owned(),
            ));
        }
        if raw.decision == Decision::Allow {
            return Err(err(
                "`decision` must be `ask` or `deny`: a flow rule that allows does nothing, \
                 because a call is allowed unless something says otherwise"
                    .to_owned(),
            ));
        }
        let within = if raw.after.within.trim() == "session" {
            None
        } else {
            let within = parse_duration(&raw.after.within)
                .map_err(|message| err(format!("`after.within`: {message}")))?;
            if !(MIN_WITHIN..=MAX_WITHIN).contains(&within) {
                return Err(err(
                    "`after.within` must be between 1s and 24h, or `\"session\"`".to_owned(),
                ));
            }
            Some(within)
        };
        Ok(FlowRule {
            id: raw.id.clone(),
            after: Label::parse(&raw.after.label)
                .map_err(|message| err(format!("`after.label`: {message}")))?,
            within,
            then: Label::parse(&raw.then.label)
                .map_err(|message| err(format!("`then.label`: {message}")))?,
            decision: raw.decision,
        })
    }

    /// The rule as an audit record's `rules` entry.
    pub fn rule_name(&self) -> String {
        format!("flow:{}", self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    const BASE: &str = r#"
        version = 1
        [[label]]
        match = { server = "github", tool = ["get_file_contents", "read_*"] }
        labels = { source = "private" }
        [[label]]
        match = { server = "github", tool = "create_issue" }
        labels = { sink = "public" }
        [[flow]]
        id = "private-then-public"
        after = { label = "source=private", within = "10m" }
        then = { label = "sink=public" }
        decision = "ask"
    "#;

    fn load(text: &str) -> Result<Config, PolicyError> {
        Config::from_toml(text)
    }

    #[test]
    fn labels_and_flow_rules_parse() {
        let policy = load(BASE).unwrap().policy;
        let rule = &policy.flow_rules()[0];
        assert_eq!(rule.id, "private-then-public");
        assert_eq!(rule.after.to_string(), "source=private");
        assert_eq!(rule.then.to_string(), "sink=public");
        assert_eq!(rule.within, Some(Duration::from_secs(600)));
        assert_eq!(rule.decision, Decision::Ask);
        assert_eq!(rule.rule_name(), "flow:private-then-public");
        // Globs work as in rules, and a tool carries only what is given.
        let carried = |tool: &str| {
            policy
                .labels_for("github", tool)
                .iter()
                .map(Label::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(carried("read_file"), ["source=private"]);
        assert_eq!(carried("get_file_contents"), ["source=private"]);
        assert_eq!(carried("create_issue"), ["sink=public"]);
        assert!(carried("list_issues").is_empty());
        assert!(policy.labels_for("other", "read_file").is_empty());
        assert_eq!(policy.flow_sources("github", "read_file").len(), 1);
        assert!(policy.flow_sources("github", "create_issue").is_empty());
        assert_eq!(policy.flow_sinks("github", "create_issue").count(), 1);
        assert_eq!(policy.flow_sinks("github", "read_file").count(), 0);
    }

    #[test]
    fn the_table_spelling_holds_the_setting_and_the_rules() {
        let text = BASE.replace(
            "[[flow]]\n        id",
            "[flow]\n        steered_calls = \"off\"\n        [[flow.rule]]\n        id",
        );
        let policy = load(&text).unwrap().policy;
        assert_eq!(policy.flow_rules().len(), 1);
        assert_eq!(policy.flow().steered_calls, crate::SteeredCalls::Off);
        // The list spelling leaves the setting at its default.
        let policy = load(BASE).unwrap().policy;
        assert_eq!(policy.flow().steered_calls, crate::SteeredCalls::Ask);
    }

    #[test]
    fn mistakes_are_errors() {
        let bad = |from: &str, to: &str, needle: &str| {
            let error = load(&BASE.replace(from, to)).unwrap_err().to_string();
            assert!(error.contains(needle), "{from} -> {to}: {error}");
        };
        bad("within = \"10m\"", "within = \"soon\"", "not a duration");
        bad("within = \"10m\"", "within = \"0s\"", "between 1s and 24h");
        bad("within = \"10m\"", "within = \"2d\"", "between 1s and 24h");
        let session = load(&BASE.replace("within = \"10m\"", "within = \"session\""))
            .unwrap()
            .policy;
        assert_eq!(session.flow_rules()[0].within, None);
        bad("within = \"10m\"", "", "missing field `within`");
        bad(
            "decision = \"ask\"\n    ",
            "decision = \"allow\"\n    ",
            "`ask` or `deny`",
        );
        bad("source=private", "source", "key=value");
        bad("source=private", "source=Private", "lowercase");
        // No tool carries the label: the rule could never apply.
        bad(
            "sink=public\" }",
            "sink=other\" }",
            "no `[[label]]` block gives any tool",
        );
        bad("then = { label", "then = { lable", "unknown field `lable`");
        bad(
            "then = { label = \"sink=public\" }",
            "then = { label = \"sink=public\", extra = 1 }",
            "unknown field `extra`",
        );
        bad(
            "labels = { source = \"private\" }",
            "labels = { }",
            "labels nothing",
        );
        bad(
            "labels = { source = \"private\" }",
            "labels = { source = 1 }",
            "invalid type",
        );
        bad(
            "[[label]]\n        match = { server = \"github\", tool = [\"get",
            "[[label]]\n        tags = 1\n        match = { server = \"github\", tool = [\"get",
            "unknown field `tags`",
        );
        bad("id = \"private-then-public\"", "id = \"\"", "needs an `id`");
        let twice = format!(
            "{BASE}\n[[flow]]\nid = \"private-then-public\"\nafter = {{ label = \"source=private\", within = \"1m\" }}\nthen = {{ label = \"sink=public\" }}\ndecision = \"deny\"\n"
        );
        assert!(load(&twice).unwrap_err().to_string().contains("duplicate"));
        // A label block needs a match.
        assert!(load("version = 1\n[[label]]\nlabels = { a = \"b\" }").is_err());
    }

    #[test]
    fn upstream_labels_point_to_label_blocks() {
        let error = load("version = 1\n[[upstream]]\nname = \"g\"\nlabels = { sink = \"public\" }")
            .unwrap_err()
            .to_string();
        assert!(error.contains("[[label]]"), "{error}");
    }

    #[test]
    fn labels_change_the_policy_digest() {
        let hash = |text: &str| load(text).unwrap().policy.hash().to_owned();
        assert_eq!(
            hash("version = 1"),
            hash("version = 1\n[flow]\nsteered_calls = \"ask\"")
        );
        assert_ne!(hash("version = 1"), hash(BASE));
        assert_ne!(hash(BASE), hash(&BASE.replace("\"10m\"", "\"9m\"")));
    }
}

#[cfg(test)]
mod with_flow_tests {
    use super::*;
    use crate::Config;

    #[test]
    fn a_harness_can_add_labels_and_flows_to_a_policy() {
        let base = Config::from_toml("version = 1\n[defaults]\ndecision = \"allow\"")
            .unwrap()
            .policy;
        let flow = FlowSpec {
            after: "source=private".to_owned(),
            then: "sink=public".to_owned(),
            within: "10m".to_owned(),
            decision: Decision::Deny,
        };
        let labels = [
            ("read_inbox".to_owned(), "source=private".to_owned()),
            ("send_*".to_owned(), "sink=public".to_owned()),
        ];
        let policy = base
            .with_flow(&labels, std::slice::from_ref(&flow))
            .unwrap();
        assert_eq!(policy.flow_rules().len(), 1);
        assert_ne!(policy.hash(), base.hash());
        assert!(policy.has_label("s", "read_inbox", &Label::parse("source=private").unwrap()));
        // Names are taken literally: a `*` is not a wildcard.
        assert!(!policy.has_label("s", "send_email", &Label::parse("sink=public").unwrap()));
        assert!(policy.has_label("s", "send_*", &Label::parse("sink=public").unwrap()));
        // The base is untouched, and a rule with a label nothing carries fails.
        assert!(base.flow_rules().is_empty());
        let none: &[(String, String)] = &[];
        assert!(base.with_flow(none, &[flow]).is_err());
    }
}
