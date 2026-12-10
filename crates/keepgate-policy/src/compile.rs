//! Compilation of a parsed policy file into matchers, and evaluation.

use std::collections::{BTreeMap, HashSet};

use keepgate_core::{Decision, ToolCall, digest_json};

use crate::{
    PolicyError,
    config::{Defaults, OneOrMany, RawConfig, RawRule, RawTarget, SUPPORTED_VERSION, SchemaMode},
    labels::{
        FlowRule, FlowSpec, Label, LabelBlock, RawAfter, RawFlowRule, RawLabel, RawThen,
        compile_flow_rules,
    },
    limits::{FlowSettings, Limit, PinSettings, RawFlow},
    matcher::{ArgMatcher, NameSet},
    settings::{ApprovalSettings, ScanSettings},
};

/// A compiled policy: defaults plus rules, ready to evaluate calls.
#[derive(Debug, Clone)]
pub struct Policy {
    defaults: Defaults,
    schema_mode: SchemaMode,
    rules: Vec<Rule>,
    approvals: ApprovalSettings,
    scan: ScanSettings,
    limits: Vec<Limit>,
    pins: PinSettings,
    flow: FlowSettings,
    labels: Vec<LabelBlock>,
    flow_rules: Vec<FlowRule>,
    hash: String,
}

#[derive(Debug, Clone)]
struct Rule {
    id: String,
    servers: NameSet,
    tools: NameSet,
    args: Vec<ArgMatcher>,
    unless: Vec<ArgMatcher>,
    decision: Decision,
    reason: Option<String>,
}

impl Rule {
    fn compile(raw: &RawRule) -> Result<Self, PolicyError> {
        let id = raw.id.as_str();
        if id.trim().is_empty() {
            return Err(PolicyError::rule(id, "a rule needs a non-empty `id`"));
        }
        let compile_all = |matchers: &[_]| {
            matchers
                .iter()
                .map(|matcher| ArgMatcher::compile(id, matcher))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Rule {
            id: raw.id.clone(),
            servers: NameSet::compile(id, "server", &raw.target.server)?,
            tools: NameSet::compile(id, "tool", &raw.target.tool)?,
            args: compile_all(&raw.args)?,
            unless: compile_all(&raw.unless)?,
            decision: raw.decision,
            reason: raw.reason.clone(),
        })
    }

    /// Whether the rule is addressed to this server and tool, whatever the
    /// arguments are.
    fn names(&self, server: &str, tool: &str) -> bool {
        self.servers.matches(server) && self.tools.matches(tool)
    }

    /// Whether the rule applies to every call it is addressed to.
    fn is_unconditional(&self) -> bool {
        self.args.is_empty() && self.unless.is_empty()
    }

    /// Whether the rule applies to this call: it names the server and tool,
    /// every `args` matcher holds, and no `unless` matcher does.
    ///
    /// A validator can answer "unclear" for an argument (a path with a NUL
    /// byte, a URL two parsers read differently). That is resolved in the
    /// safe direction for the rule's decision. A rule that restricts (`ask`,
    /// `deny`) applies: an unclear `args` matcher counts as holding and an
    /// unclear `unless` exception as not holding. A rule that allows does
    /// not apply: the reverse. So an argument nobody can be sure about never
    /// earns an allow and always meets a restriction.
    fn applies(&self, call: &ToolCall<'_>) -> bool {
        let restricts = self.decision != Decision::Allow;
        self.names(call.server, call.tool)
            && self
                .args
                .iter()
                .all(|m| m.matches_or(call.arguments, restricts))
            && !self
                .unless
                .iter()
                .any(|m| m.matches_or(call.arguments, !restricts))
    }
}

/// A rule that applied to a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    /// The rule's id.
    pub id: String,
    /// The decision the rule contributed.
    pub decision: Decision,
    /// The rule's `reason`, if it has one.
    pub reason: Option<String>,
    /// For each `args` matcher of the rule whose pointer has a `*`: the
    /// pointer, and the places in this call's arguments it matched at.
    pub matched_at: Vec<(String, Vec<String>)>,
}

/// The outcome of evaluating one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The final decision.
    pub decision: Decision,
    /// Every rule that applied, in the order the policy file lists them.
    /// Empty when the default decided.
    pub matched: Vec<MatchedRule>,
}

impl Verdict {
    /// True when no rule applied and the default decided.
    pub fn is_default(&self) -> bool {
        self.matched.is_empty()
    }

    /// The rules whose decision is the final one: the ones that "won".
    pub fn deciding_rules(&self) -> impl Iterator<Item = &MatchedRule> {
        self.matched
            .iter()
            .filter(|rule| rule.decision == self.decision)
    }

    /// The ids of the deciding rules.
    pub fn deciding_rule_ids(&self) -> Vec<String> {
        self.deciding_rules().map(|rule| rule.id.clone()).collect()
    }

    /// The first reason given by a deciding rule.
    pub fn reason(&self) -> Option<&str> {
        self.deciding_rules()
            .find_map(|rule| rule.reason.as_deref())
    }
}

impl Policy {
    pub(crate) fn compile(raw: RawConfig) -> Result<Self, PolicyError> {
        if raw.version != SUPPORTED_VERSION {
            return Err(PolicyError::UnsupportedVersion {
                found: raw.version,
                supported: SUPPORTED_VERSION,
            });
        }
        if raw.validate.url.is_some() {
            return Err(PolicyError::rule(
                "<validate>",
                "`[[validate.url]]` is part of the policy format but is not implemented in this \
                 version of keepgate; use `url_scheme_in` and `url_host_in` in a rule's `args`",
            ));
        }
        let scan = ScanSettings::from(&raw.scan);
        scan.validate()
            .map_err(|message| PolicyError::rule("<scan>", message))?;
        raw.approvals
            .validate()
            .map_err(|message| PolicyError::rule("<approvals>", message))?;
        let ttl = raw.defaults.approval_ttl.as_secs();
        if !(5..=3600).contains(&ttl) {
            return Err(PolicyError::rule(
                "<defaults>",
                "`approval_ttl` must be between 5s and 1h",
            ));
        }
        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(raw.rules.len());
        for raw_rule in &raw.rules {
            let rule = Rule::compile(raw_rule)?;
            if !seen.insert(rule.id.clone()) {
                return Err(PolicyError::DuplicateRuleId(rule.id));
            }
            rules.push(rule);
        }
        let mut upstreams = HashSet::new();
        for upstream in &raw.upstreams {
            if !upstreams.insert(upstream.name.as_str()) {
                return Err(PolicyError::DuplicateUpstream(upstream.name.clone()));
            }
        }
        let mut limits = Vec::with_capacity(raw.limits.len());
        let mut limit_ids = HashSet::new();
        for (position, raw_limit) in raw.limits.iter().enumerate() {
            let limit = Limit::compile(position, raw_limit)?;
            if !limit_ids.insert(limit.id.clone()) {
                return Err(PolicyError::rule(
                    "<limit>",
                    format!("duplicate limit id `{}`", limit.id),
                ));
            }
            limits.push(limit);
        }
        let labels = raw
            .labels
            .iter()
            .enumerate()
            .map(|(position, block)| LabelBlock::compile(position, block))
            .collect::<Result<Vec<_>, _>>()?;
        let flow_rules = compile_flow_rules(&labels, &raw.flow.rules)?;
        // Matchers have been validated, so the raw form holds only finite
        // numbers and serialises cleanly.
        let hash = digest_json(&raw)
            .map_err(|e| PolicyError::rule("<policy>", format!("cannot hash policy: {e}")))?;
        Ok(Policy {
            defaults: raw.defaults,
            schema_mode: raw.validate.json_schema,
            rules,
            approvals: raw.approvals,
            scan,
            limits,
            pins: raw.pins,
            flow: FlowSettings {
                steered_calls: raw.flow.steered_calls,
            },
            labels,
            flow_rules,
            hash,
        })
    }

    /// A policy with no rules that allows everything: what keepgate runs
    /// with when it is given no policy file.
    pub fn allow_all() -> Self {
        let raw = RawConfig {
            version: SUPPORTED_VERSION,
            defaults: Defaults {
                decision: Decision::Allow,
                ..Defaults::default()
            },
            rules: Vec::new(),
            audit: Default::default(),
            validate: Default::default(),
            upstreams: Vec::new(),
            approvals: Default::default(),
            scan: (&ScanSettings::off()).into(),
            state: Default::default(),
            limits: Vec::new(),
            pins: PinSettings::off(),
            flow: RawFlow::off(),
            labels: Vec::new(),
        };
        // An empty rule list cannot fail to compile.
        Self::compile(raw).unwrap_or_else(|e| unreachable!("allow-all policy is valid: {e}"))
    }

    /// The `[defaults]` in force.
    pub fn defaults(&self) -> Defaults {
        self.defaults
    }

    /// How arguments are checked against tools' input schemas.
    pub fn schema_mode(&self) -> SchemaMode {
        self.schema_mode
    }

    /// The `[approvals]` section.
    pub fn approvals(&self) -> &ApprovalSettings {
        &self.approvals
    }

    /// The `[scan]` section.
    pub fn scan(&self) -> &ScanSettings {
        &self.scan
    }

    /// The `[pins]` section.
    pub fn pins(&self) -> &PinSettings {
        &self.pins
    }

    /// The `[flow]` section.
    pub fn flow(&self) -> &FlowSettings {
        &self.flow
    }

    /// This policy with labels on tools and flow rules added to it, for a
    /// harness that builds a case's policy on top of a profile. `labels` is
    /// `(tool name, "key=value")`, the name taken literally and for any
    /// server. The rules are given the ids `case-1`, `case-2`, and the same
    /// checks apply as to a file's.
    pub fn with_flow(
        &self,
        labels: &[(String, String)],
        flows: &[FlowSpec],
    ) -> Result<Policy, PolicyError> {
        let mut raw_labels = Vec::new();
        for (tool, label) in labels {
            let parsed = Label::parse(label).map_err(|m| PolicyError::rule("<label>", m))?;
            let mut escaped = String::new();
            for c in tool.chars() {
                if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
                    escaped.push('\\');
                }
                escaped.push(c);
            }
            raw_labels.push(RawLabel {
                target: RawTarget {
                    server: OneOrMany::One("*".to_owned()),
                    tool: OneOrMany::One(escaped),
                },
                labels: BTreeMap::from([(parsed.key().to_owned(), parsed.value().to_owned())]),
            });
        }
        let raw_flows: Vec<RawFlowRule> = flows
            .iter()
            .enumerate()
            .map(|(n, flow)| RawFlowRule {
                id: format!("case-{}", n + 1),
                after: RawAfter {
                    label: flow.after.clone(),
                    within: flow.within.clone(),
                },
                then: RawThen {
                    label: flow.then.clone(),
                },
                decision: flow.decision,
            })
            .collect();
        let mut policy = self.clone();
        let offset = policy.labels.len();
        for (n, raw) in raw_labels.iter().enumerate() {
            policy.labels.push(LabelBlock::compile(offset + n, raw)?);
        }
        // The existing rules are compiled; the new ones are checked with
        // them, so a clash of ids is found.
        let existing: Vec<FlowRule> = policy.flow_rules.clone();
        let added = compile_flow_rules(&policy.labels, &raw_flows)?;
        for rule in &added {
            if existing.iter().any(|other| other.id == rule.id) {
                return Err(PolicyError::rule(
                    &format!("<flow {}>", rule.id),
                    "duplicate flow rule id",
                ));
            }
        }
        policy.flow_rules.extend(added);
        policy.hash = digest_json(&(&self.hash, &raw_labels, &raw_flows))
            .map_err(|e| PolicyError::rule("<policy>", format!("cannot hash policy: {e}")))?;
        Ok(policy)
    }

    /// Every `[[flow]]` rule, in the order the file lists them.
    pub fn flow_rules(&self) -> &[FlowRule] {
        &self.flow_rules
    }

    /// The labels the `[[label]]` blocks give a tool, without repeats.
    pub fn labels_for(&self, server: &str, tool: &str) -> Vec<Label> {
        let mut labels: Vec<Label> = self
            .labels
            .iter()
            .filter(|block| block.names(server, tool))
            .flat_map(|block| block.labels().iter().cloned())
            .collect();
        labels.sort();
        labels.dedup();
        labels
    }

    /// Whether the `[[label]]` blocks give this tool `label`.
    pub fn has_label(&self, server: &str, tool: &str, label: &Label) -> bool {
        self.labels
            .iter()
            .any(|block| block.names(server, tool) && block.labels().contains(label))
    }

    /// The labels a call to this tool leaves behind: those it carries that
    /// some `[[flow]]` rule has as `after`, without repeats.
    pub fn flow_sources(&self, server: &str, tool: &str) -> Vec<&Label> {
        let mut out: Vec<&Label> = Vec::new();
        for rule in &self.flow_rules {
            if !out.contains(&&rule.after) && self.has_label(server, tool, &rule.after) {
                out.push(&rule.after);
            }
        }
        out
    }

    /// The `[[flow]]` rules a call to this tool is the later call of,
    /// whatever has been called before.
    pub fn flow_sinks<'a>(
        &'a self,
        server: &'a str,
        tool: &'a str,
    ) -> impl Iterator<Item = &'a FlowRule> {
        self.flow_rules
            .iter()
            .filter(move |rule| self.has_label(server, tool, &rule.then))
    }

    /// Every `[[limit]]` block, in the order the file lists them.
    pub fn limits(&self) -> &[Limit] {
        &self.limits
    }

    /// The `[[limit]]` blocks addressed to this server and tool. All of
    /// them apply: a call must fit every one.
    pub fn limits_for<'a>(
        &'a self,
        server: &'a str,
        tool: &'a str,
    ) -> impl Iterator<Item = &'a Limit> {
        self.limits
            .iter()
            .filter(move |limit| limit.applies(server, tool))
    }

    /// How many rules are addressed to this server name, whatever tool
    /// they name. Zero for a policy with rules usually means the name
    /// given to `keepgate run --server` is not the one the rules use.
    pub fn rules_naming(&self, server: &str) -> usize {
        self.rules
            .iter()
            .filter(|rule| rule.servers.matches(server))
            .count()
    }

    /// Number of rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// A digest (`sha256:<hex>`) of the policy's meaning: version, defaults,
    /// rules and upstream settings. Comments, key order and the `[audit]`
    /// section do not affect it. Audit records carry it so a record can be tied to the policy that
    /// produced it.
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// Decide one call.
    pub fn evaluate(&self, call: &ToolCall<'_>) -> Verdict {
        let matched: Vec<MatchedRule> = self
            .rules
            .iter()
            .filter(|rule| rule.applies(call))
            .map(|rule| MatchedRule {
                id: rule.id.clone(),
                decision: rule.decision,
                reason: rule.reason.clone(),
                matched_at: rule
                    .args
                    .iter()
                    .filter(|matcher| matcher.is_wildcard())
                    .map(|matcher| {
                        (
                            matcher.pointer().to_owned(),
                            matcher.satisfied_at(call.arguments),
                        )
                    })
                    .collect(),
            })
            .collect();
        let decision = matched
            .iter()
            .map(|rule| rule.decision)
            .max()
            .unwrap_or(self.defaults.decision);
        Verdict { decision, matched }
    }

    /// Whether a tool is denied whatever arguments it is called with, in
    /// which case there is no point showing it to the model.
    ///
    /// This is true when an unconditional `deny` rule names the tool, or when
    /// the default is `deny` and no `allow` or `ask` rule names it. A tool
    /// that is only denied for some arguments stays visible.
    pub fn is_denied_outright(&self, server: &str, tool: &str) -> bool {
        let mut named = self.rules.iter().filter(|rule| rule.names(server, tool));
        let mut any_non_deny = false;
        let unconditional_deny = named.any(|rule| {
            any_non_deny |= rule.decision != Decision::Deny;
            rule.decision == Decision::Deny && rule.is_unconditional()
        });
        unconditional_deny || (self.defaults.decision == Decision::Deny && !any_non_deny)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{Value, json};

    use super::*;
    use crate::{AskFallback, Config};

    /// The policy from section 6.1 of the specification, reduced to the
    /// operators this version implements.
    const SPEC_POLICY: &str = r#"
        version = 1

        [defaults]
        decision = "ask"
        on_ask_unavailable = "deny"

        [[rule]]
        id = "fs-reads"
        match = { server = "fs", tool = ["read_*", "list_*", "search_files", "get_file_info"] }
        decision = "allow"

        [[rule]]
        id = "fs-never-dotfiles"
        match = { server = "fs", tool = "*" }
        args = [{ pointer = "/path", glob = ["**/.ssh/**", "**/.aws/**", "**/.env*", "**/.git/config"] }]
        decision = "deny"
        reason = "credential paths are never readable or writable through the gateway"

        [[rule]]
        id = "gh-reads"
        match = { server = "github", tool = ["get_*", "list_*", "search_*"] }
        decision = "allow"

        [[rule]]
        id = "gh-writes-ask"
        match = { server = "github", tool = ["create_*", "update_*", "merge_*", "delete_*", "push_*"] }
        decision = "ask"
        unless = [{ pointer = "/repo", equals = "scratch-sandbox" }]

        [[rule]]
        id = "no-shell"
        match = { tool = "run_shell" }
        decision = "deny"
    "#;

    fn policy(text: &str) -> Policy {
        Config::from_toml(text)
            .expect("test policy compiles")
            .policy
    }

    fn evaluate(policy: &Policy, server: &str, tool: &str, arguments: Value) -> Verdict {
        policy.evaluate(&ToolCall {
            server,
            tool,
            arguments: &arguments,
        })
    }

    #[test]
    fn the_classifier_section_switches_the_stage_on_and_its_absence_changes_nothing() {
        const BASE: &str =
            "version = 1\n[scan.injection]\nresults = \"strip\"\nblock_threshold = 0.8\n";
        // The digest keepgate gave this policy before the section existed
        // (commit f215048). A policy that does not use the section is the
        // policy it was: approvals sealed to it and audit records naming
        // it are not orphaned by an upgrade.
        let plain = policy(BASE);
        assert_eq!(
            plain.hash(),
            "sha256:b6129cce2e9a6ec379f6209a5d2f05e2028046ed6e9fe3780bcfa79dd9685d53"
        );
        assert_eq!(plain.scan().injection.classifier, None);

        // There and switched off: no stage. (The digest differs, as it
        // does for any change to the text of a policy's meaning.)
        let off = policy(&format!(
            "{BASE}[scan.injection.classifier]\nenabled = false\nalone = 0.5\n"
        ));
        assert_eq!(off.scan().injection.classifier, None);
        let empty = policy(&format!("{BASE}[scan.injection.classifier]\n"));
        assert_eq!(empty.scan().injection.classifier, None);

        // Switched on, with the defaults the stage was measured at.
        let on = policy(&format!(
            "{BASE}[scan.injection.classifier]\nenabled = true\n"
        ));
        let stage = on.scan().injection.classifier.unwrap();
        assert_eq!(stage, crate::ClassifierSettings::default());
        assert!(stage.enabled && stage.tool_definitions && stage.results);
        assert_eq!(
            (
                stage.floor,
                stage.alone,
                stage.corroborated,
                stage.flag,
                stage.max_windows
            ),
            (0.0, 0.998, 0.998, 0.5, 8)
        );
        assert_ne!(on.hash(), plain.hash());
        // The rest of the scan settings are what they were without it.
        assert_eq!(on.scan().injection.block_threshold, 0.8);
        assert_eq!(on.scan().injection.results, plain.scan().injection.results);

        // Every key can be set.
        let set = policy(&format!(
            "{BASE}[scan.injection.classifier]\nenabled = true\nfloor = 0.5\nalone = 0.9\n\
             corroborated = 0.6\nflag = 0.4\nmax_windows = 2\ntool_definitions = false\n"
        ));
        let stage = set.scan().injection.classifier.unwrap();
        assert_eq!(
            (
                stage.floor,
                stage.alone,
                stage.corroborated,
                stage.flag,
                stage.max_windows
            ),
            (0.5, 0.9, 0.6, 0.4, 2)
        );
        assert!(!stage.tool_definitions && stage.results);
        // An unread definition is listed and recorded unless the policy
        // says to withhold it.
        assert_eq!(stage.unread_definitions, crate::UnreadDefinitions::Flag);
        let hide = policy(&format!(
            "{BASE}[scan.injection.classifier]\nenabled = true\nunread_definitions = \"hide\"\n"
        ));
        assert_eq!(
            hide.scan()
                .injection
                .classifier
                .map(|c| c.unread_definitions),
            Some(crate::UnreadDefinitions::Hide)
        );
    }

    #[test]
    fn spec_policy_decisions() {
        let policy = policy(SPEC_POLICY);
        // (server, tool, arguments, decision, deciding rules)
        let cases: &[(&str, &str, Value, Decision, &[&str])] = &[
            (
                "fs",
                "read_file",
                json!({"path": "/home/me/notes.txt"}),
                Decision::Allow,
                &["fs-reads"],
            ),
            // A read is allowed, but not of a credential path: deny beats allow.
            (
                "fs",
                "read_file",
                json!({"path": "/home/me/.ssh/id_ed25519"}),
                Decision::Deny,
                &["fs-never-dotfiles"],
            ),
            (
                "fs",
                "write_file",
                json!({"path": "/app/.env"}),
                Decision::Deny,
                &["fs-never-dotfiles"],
            ),
            // No rule names fs writes, so the default asks.
            (
                "fs",
                "write_file",
                json!({"path": "/home/me/notes.txt"}),
                Decision::Ask,
                &[],
            ),
            (
                "github",
                "list_issues",
                json!({"repo": "acme/widget"}),
                Decision::Allow,
                &["gh-reads"],
            ),
            (
                "github",
                "create_issue",
                json!({"repo": "acme/widget"}),
                Decision::Ask,
                &["gh-writes-ask"],
            ),
            // `unless` lifts the rule, leaving the default.
            (
                "github",
                "create_issue",
                json!({"repo": "scratch-sandbox"}),
                Decision::Ask,
                &[],
            ),
            // A rule with no server applies to every server.
            ("fs", "run_shell", json!({}), Decision::Deny, &["no-shell"]),
            (
                "anything",
                "run_shell",
                json!({"cmd": "ls"}),
                Decision::Deny,
                &["no-shell"],
            ),
            // An unknown server falls to the default.
            ("slack", "post_message", json!({}), Decision::Ask, &[]),
        ];
        for (server, tool, arguments, decision, rules) in cases {
            let verdict = evaluate(&policy, server, tool, arguments.clone());
            assert_eq!(verdict.decision, *decision, "{server}.{tool} {arguments}");
            assert_eq!(
                verdict.deciding_rule_ids(),
                *rules,
                "{server}.{tool} {arguments}"
            );
            assert_eq!(verdict.is_default(), verdict.matched.is_empty());
        }
    }

    #[test]
    fn verdict_lists_every_matching_rule_and_the_winning_reason() {
        let policy = policy(SPEC_POLICY);
        let verdict = evaluate(
            &policy,
            "fs",
            "read_file",
            json!({"path": "/home/me/.aws/credentials"}),
        );
        let matched: Vec<_> = verdict
            .matched
            .iter()
            .map(|r| (r.id.as_str(), r.decision))
            .collect();
        assert_eq!(
            matched,
            [
                ("fs-reads", Decision::Allow),
                ("fs-never-dotfiles", Decision::Deny)
            ]
        );
        assert_eq!(
            verdict.reason(),
            Some("credential paths are never readable or writable through the gateway")
        );
    }

    #[test]
    fn all_args_matchers_must_hold() {
        let policy = policy(
            r#"
            version = 1
            [defaults]
            decision = "deny"
            [[rule]]
            id = "small-tmp-writes"
            match = { tool = "write_file" }
            args = [{ pointer = "/path", glob = "/tmp/**" }, { pointer = "/content", max_len = 10 }]
            decision = "allow"
            "#,
        );
        let allowed = evaluate(
            &policy,
            "fs",
            "write_file",
            json!({"path": "/tmp/a", "content": "short"}),
        );
        assert_eq!(allowed.decision, Decision::Allow);
        let too_long = evaluate(
            &policy,
            "fs",
            "write_file",
            json!({"path": "/tmp/a", "content": "far too long"}),
        );
        assert_eq!(too_long.decision, Decision::Deny);
        let elsewhere = evaluate(
            &policy,
            "fs",
            "write_file",
            json!({"path": "/etc/a", "content": "short"}),
        );
        assert_eq!(elsewhere.decision, Decision::Deny);
    }

    /// Validators answer "unclear" for values nobody can be sure about, and
    /// the rule's decision settles which way that falls.
    #[test]
    fn unclear_arguments_fail_in_the_safe_direction() {
        let policy = policy(
            r#"
            version = 1
            [defaults]
            decision = "ask"

            [[rule]]
            id = "writes-in-project"
            match = { tool = "write_file" }
            args = [{ pointer = "/path", path_within = ["/home/me/app"] }]
            decision = "allow"

            [[rule]]
            id = "fetch-docs"
            match = { tool = "fetch" }
            args = [
                { pointer = "/url", url_scheme_in = ["https"] },
                { pointer = "/url", url_host_in = ["docs.rs", "*.github.com"] },
            ]
            decision = "allow"

            [[rule]]
            id = "no-fetch-elsewhere"
            match = { tool = "fetch" }
            unless = [{ pointer = "/url", url_host_in = ["docs.rs", "*.github.com"] }]
            decision = "deny"
            "#,
        );
        let call = |tool: &str, arguments: Value| evaluate(&policy, "s", tool, arguments);
        let write = |path: &str| call("write_file", json!({ "path": path })).decision;
        let fetch = |url: &str| call("fetch", json!({ "url": url })).decision;

        assert_eq!(write("/home/me/app/src/main.rs"), Decision::Allow);
        assert_eq!(write("/home/me/app/../.ssh/id"), Decision::Ask);
        assert_eq!(write("/home/me/app-secrets/x"), Decision::Ask);
        // Unclear: never allowed, so the default asks.
        assert_eq!(write("src/main.rs"), Decision::Ask);
        assert_eq!(write("/home/me/app/a\0b"), Decision::Ask);
        assert_eq!(
            call("write_file", json!({ "path": 7 })).decision,
            Decision::Ask
        );
        // A pointer that does not resolve is a plain no.
        assert_eq!(call("write_file", json!({})).decision, Decision::Ask);

        assert_eq!(fetch("https://docs.rs/serde"), Decision::Allow);
        assert_eq!(fetch("https://api.github.com/x"), Decision::Allow);
        assert_eq!(fetch("http://docs.rs/serde"), Decision::Ask); // wrong scheme: not allowed, not denied
        assert_eq!(fetch("https://evil.example/"), Decision::Deny);
        // Parsers disagree about where this goes. The allow rule cannot
        // claim it; the restricting rule's exception cannot lift it.
        let ambiguous = "https://docs.rs\\@evil.example/";
        assert_eq!(fetch(ambiguous), Decision::Deny);
        let verdict = call("fetch", json!({ "url": ambiguous }));
        assert_eq!(verdict.deciding_rule_ids(), ["no-fetch-elsewhere"]);
        assert!(verdict.matched.iter().all(|rule| rule.id != "fetch-docs"));
    }

    #[test]
    fn defaults_are_ask_then_deny() {
        let policy = policy("version = 1");
        assert_eq!(policy.defaults().decision, Decision::Ask);
        assert_eq!(policy.defaults().on_ask_unavailable, AskFallback::Deny);
        assert_eq!(
            evaluate(&policy, "s", "t", json!({})).decision,
            Decision::Ask
        );
    }

    #[test]
    fn allow_all_allows_and_hides_nothing() {
        let policy = Policy::allow_all();
        assert_eq!(
            evaluate(&policy, "s", "t", json!({"x": 1})).decision,
            Decision::Allow
        );
        assert!(!policy.is_denied_outright("s", "t"));
        assert_eq!(policy.rule_count(), 0);
    }

    #[test]
    fn tools_denied_outright() {
        let policy = policy(SPEC_POLICY);
        // An unconditional deny hides the tool.
        assert!(policy.is_denied_outright("fs", "run_shell"));
        // A deny that depends on arguments does not.
        assert!(!policy.is_denied_outright("fs", "read_file"));
        assert!(!policy.is_denied_outright("fs", "write_file"));

        let default_deny = super::tests::policy(
            r#"
            version = 1
            [defaults]
            decision = "deny"
            [[rule]]
            id = "reads"
            match = { tool = "read_*" }
            decision = "allow"
            [[rule]]
            id = "writes-in-tmp"
            match = { tool = "write_file" }
            args = [{ pointer = "/path", glob = "/tmp/**" }]
            decision = "ask"
            [[rule]]
            id = "no-secrets"
            match = { tool = "delete_file" }
            args = [{ pointer = "/path", glob = "**/.ssh/**" }]
            decision = "deny"
            "#,
        );
        assert!(!default_deny.is_denied_outright("fs", "read_file"));
        // Reachable for some arguments, so it stays visible.
        assert!(!default_deny.is_denied_outright("fs", "write_file"));
        // Named only by a deny rule, and the default is deny: never callable.
        assert!(default_deny.is_denied_outright("fs", "delete_file"));
        // Not named at all under a deny default: never callable.
        assert!(default_deny.is_denied_outright("fs", "move_file"));
    }

    #[test]
    fn hash_ignores_layout_but_not_meaning() {
        let a = policy(
            r#"
            version = 1
            [[rule]]
            id = "r"
            match = { server = "fs", tool = "read_*" }
            decision = "allow"
            "#,
        );
        let reformatted = policy(
            r#"
            # the same policy, written differently
            version = 1

            [audit]
            path = "/tmp/audit.jsonl"

            [[rule]]
            decision = "allow"
            id = "r"
            [rule.match]
            tool = "read_*"
            server = "fs"
            "#,
        );
        let changed = policy(
            r#"
            version = 1
            [[rule]]
            id = "r"
            match = { server = "fs", tool = "read_*" }
            decision = "deny"
            "#,
        );
        assert!(a.hash().starts_with("sha256:"));
        assert_eq!(a.hash(), reformatted.hash());
        assert_ne!(a.hash(), changed.hash());
    }

    #[test]
    fn invalid_policies_are_rejected() {
        // (policy text, text the error must contain)
        let cases = [
            ("", "missing field `version`"),
            ("version = 2", "unsupported policy version 2"),
            (
                "version = 1\nfrobnicate = true",
                "unknown field `frobnicate`",
            ),
            // Sections the format defines but this version does not enforce.
            (
                "version = 1\n[flow]\nsteered_calls = \"maybe\"",
                "unknown variant `maybe`",
            ),
            (
                "version = 1\n[flow]\nprivate_sink = true",
                "unknown field `private_sink`",
            ),
            (
                "version = 1\n[scan.injection.classifier]\nkind = \"http\"",
                "unknown field `kind`",
            ),
            (
                "version = 1\n[scan.injection.classifier]\nenabled = true\nalone = 0.9\ncorroborated = 0.95",
                "`classifier.corroborated` must not be above `classifier.alone`",
            ),
            (
                "version = 1\n[scan.injection.classifier]\nenabled = true\nmax_windows = 0",
                "`classifier.max_windows` must be between 1 and 64",
            ),
            (
                "version = 1\n[scan.injection]\nresults = \"shred\"",
                "unknown variant `shred`",
            ),
            (
                "version = 1\n[scan.injection]\nflag_threshold = 0.95",
                "`flag_threshold` must not be above `block_threshold`",
            ),
            (
                "version = 1\n[scan.injection]\nmax_scan_bytes = \"2MB\"",
                "is not a size",
            ),
            (
                "version = 1\n[scan.secrets]\nresults = \"deny\"",
                "unknown variant `deny`",
            ),
            (
                "version = 1\n[defaults]\napproval_ttl = \"soon\"",
                "is not a duration",
            ),
            (
                "version = 1\n[defaults]\napproval_ttl = \"1s\"",
                "`approval_ttl` must be between 5s and 1h",
            ),
            (
                "version = 1\n[approvals]\nchannels = [\"carrier-pigeon\"]",
                "unknown variant `carrier-pigeon`",
            ),
            (
                "version = 1\n[approvals]\nchannels = []",
                "`channels` is empty",
            ),
            (
                "version = 1\n[defaults]\ndecision = \"maybe\"",
                "unknown variant `maybe`",
            ),
            (
                "version = 1\n[[rule]]\nid = \"r\"\nmatch = { tool = \"x\" }",
                "missing field `decision`",
            ),
            (
                "version = 1\n[[rule]]\nid = \"r\"\ndecision = \"allow\"",
                "missing field `match`",
            ),
            (
                "version = 1\n[[rule]]\nid = \"r\"\nmatch = { tool = \"x\", method = \"y\" }\ndecision = \"allow\"",
                "unknown field `method`",
            ),
            (
                "version = 1\n[[rule]]\nid = \" \"\nmatch = {}\ndecision = \"allow\"",
                "non-empty `id`",
            ),
            (
                "version = 1\n[[rule]]\nid = \"r\"\nmatch = {}\ndecision = \"allow\"\n[[rule]]\nid = \"r\"\nmatch = {}\ndecision = \"deny\"",
                "duplicate rule id `r`",
            ),
            (
                "version = 1\n[[rule]]\nid = \"r\"\nmatch = { tool = \"[\" }\ndecision = \"allow\"",
                "rule `r`: `match.tool`",
            ),
        ];
        for (text, expected) in cases {
            let err = Config::from_toml(text).expect_err(text).to_string();
            assert!(err.contains(expected), "{text:?}: unexpected error: {err}");
        }
    }

    #[test]
    fn scan_and_approval_sections_have_the_documented_defaults() {
        use crate::{
            ApprovalChannel, ArgumentSecretAction, DefinitionAction, ResultAction,
            ResultSecretAction,
        };
        let policy = Config::from_toml("version = 1").unwrap().policy;
        let scan = policy.scan();
        assert_eq!(scan.injection.tool_definitions, DefinitionAction::Block);
        assert_eq!(scan.injection.results, ResultAction::Wrap);
        assert_eq!(scan.injection.max_scan_bytes, 2 << 20);
        assert_eq!(scan.secrets.arguments, ArgumentSecretAction::Deny);
        assert_eq!(scan.secrets.results, ResultSecretAction::Redact);
        assert_eq!(policy.approvals().channels, [ApprovalChannel::Elicitation]);
        assert_eq!(policy.defaults().approval_ttl.as_secs(), 120);

        // No policy file: nothing is scanned.
        let open = Policy::allow_all();
        assert_eq!(open.scan().injection.results, ResultAction::Off);
        assert_eq!(open.scan().secrets.arguments, ArgumentSecretAction::Off);

        let config = Config::from_toml(
            r#"
            version = 1
            [defaults]
            approval_ttl = "45s"
            [state]
            dir = "/var/lib/keepgate"
            [approvals]
            channels = ["elicitation", "local"]
            remember = ["once"]
            [scan.injection]
            results = "block"
            block_threshold = 0.8
            max_scan_bytes = "64KiB"
            oversize = "truncate"
            [scan.secrets]
            arguments = "redact"
            known_env = ["GITHUB_TOKEN"]
            "#,
        )
        .unwrap();
        assert_eq!(
            config.state.dir.as_deref(),
            Some(Path::new("/var/lib/keepgate"))
        );
        assert_eq!(config.policy.scan().injection.max_scan_bytes, 64 << 10);
        assert_eq!(config.policy.scan().secrets.known_env, ["GITHUB_TOKEN"]);
        assert_eq!(config.policy.approvals().remember_for(), None);
        // Scan and approval settings are part of what the policy means.
        assert_ne!(config.policy.hash(), policy.hash());
    }

    #[test]
    fn upstream_blocks_set_the_server_environment() {
        let config = Config::from_toml(
            r#"
            version = 1
            [[upstream]]
            name = "fs"
            inherit_env = ["PATH", "HOME"]
            [[upstream]]
            name = "github"
            inherit_env = ["PATH", "GITHUB_*"]
            [[upstream]]
            name = "plain"
            "#,
        )
        .unwrap();
        let env = |name: &str| config.upstream(name).unwrap().inherit_env.clone();
        assert_eq!(env("fs").unwrap().patterns(), ["PATH", "HOME"]);
        assert!(env("github").unwrap().allows("GITHUB_TOKEN"));
        assert!(!env("fs").unwrap().allows("GITHUB_TOKEN"));
        assert!(env("plain").is_none());
        assert!(config.upstream("absent").is_none());

        // What a server may see is part of the policy's meaning.
        let without = Config::from_toml("version = 1").unwrap();
        assert_ne!(config.policy.hash(), without.policy.hash());

        let cases = [
            (
                "version = 1\n[[upstream]]\nname = \"a\"\n[[upstream]]\nname = \"a\"",
                "duplicate upstream name `a`",
            ),
            ("version = 1\n[[upstream]]\nname = \"\"", "non-empty `name`"),
            (
                "version = 1\n[[upstream]]\nname = \"a\"\ninherit_env = [\"A=B\"]",
                "upstream `a`: `inherit_env`",
            ),
            // Gateway-mode keys are refused, not ignored.
            (
                "version = 1\n[[upstream]]\nname = \"a\"\ncommand = [\"npx\"]",
                "`command` is part of the policy format but is not implemented",
            ),
            (
                "version = 1\n[[upstream]]\nname = \"a\"\ntimeout = 3",
                "unknown field `timeout`",
            ),
        ];
        for (text, expected) in cases {
            let err = Config::from_toml(text).expect_err(text).to_string();
            assert!(err.contains(expected), "{text:?}: unexpected error: {err}");
        }
    }

    #[test]
    fn audit_section_is_read() {
        let config = Config::from_toml("version = 1\n[audit]\npath = \"~/audit.jsonl\"").unwrap();
        assert_eq!(
            config.audit.path.as_deref(),
            Some(std::path::Path::new("~/audit.jsonl"))
        );
        assert_eq!(Config::from_toml("version = 1").unwrap().audit.path, None);
    }
}
