//! Property tests for the two promises of the evaluation model.

use keepgate_core::{Decision, ToolCall};
use proptest::prelude::*;
use serde_json::{Value, json};

use crate::{
    Policy,
    config::{Defaults, OneOrMany, RawArgMatcher, RawConfig, RawRange, RawRule, RawTarget},
};

const SERVERS: &[&str] = &["fs", "github"];
const TOOLS: &[&str] = &["read_file", "write_file", "list_dir", "create_issue"];

fn arb_decision() -> impl Strategy<Value = Decision> {
    prop_oneof![
        Just(Decision::Allow),
        Just(Decision::Ask),
        Just(Decision::Deny)
    ]
}

fn arb_names(
    exact: &'static [&'static str],
    globs: &'static [&'static str],
) -> impl Strategy<Value = OneOrMany> {
    let one = prop_oneof![prop::sample::select(exact), prop::sample::select(globs)]
        .prop_map(str::to_owned);
    prop_oneof![
        one.clone().prop_map(OneOrMany::One),
        prop::collection::vec(one, 1..3).prop_map(OneOrMany::Many),
    ]
}

fn arb_arg_matcher() -> impl Strategy<Value = RawArgMatcher> {
    let blank = |pointer: &str| RawArgMatcher {
        pointer: pointer.to_owned(),
        equals: None,
        one_of: None,
        glob: None,
        regex: None,
        max_len: None,
        range: None,
        path_within: None,
        url_host_in: None,
        url_scheme_in: None,
        contains_secret: None,
        matches: None,
    };
    prop_oneof![
        prop::sample::select(&["/tmp/a", "/home/me/.ssh/id", "notes"][..]).prop_map(move |v| {
            RawArgMatcher {
                equals: Some(json!(v)),
                ..blank("/path")
            }
        }),
        Just(RawArgMatcher {
            one_of: Some(vec![json!("/tmp/a"), json!("notes")]),
            ..blank("/path")
        }),
        prop::sample::select(&["**/.ssh/**", "/tmp/*", "*"][..]).prop_map(move |g| {
            RawArgMatcher {
                glob: Some(OneOrMany::One(g.to_owned())),
                ..blank("/path")
            }
        }),
        Just(RawArgMatcher {
            regex: Some("^/tmp".to_owned()),
            ..blank("/path")
        }),
        (0u64..8).prop_map(move |n| RawArgMatcher {
            max_len: Some(n),
            ..blank("/path")
        }),
        (0i8..4).prop_map(move |n| RawArgMatcher {
            range: Some(RawRange {
                min: Some(f64::from(n)),
                max: None
            }),
            ..blank("/n")
        }),
        Just(RawArgMatcher {
            equals: Some(json!({})),
            ..blank("")
        }),
        Just(RawArgMatcher {
            path_within: Some(OneOrMany::One("/tmp".to_owned())),
            ..blank("/path")
        }),
        Just(RawArgMatcher {
            url_host_in: Some(OneOrMany::Many(vec![
                "docs.rs".to_owned(),
                "*.github.com".to_owned()
            ])),
            ..blank("/url")
        }),
        Just(RawArgMatcher {
            url_scheme_in: Some(OneOrMany::One("https".to_owned())),
            ..blank("/url")
        }),
    ]
}

fn arb_rule() -> impl Strategy<Value = RawRule> {
    (
        arb_names(SERVERS, &["*", "f*"]),
        arb_names(TOOLS, &["*", "read_*", "*_file"]),
        prop::collection::vec(arb_arg_matcher(), 0..3),
        prop::collection::vec(arb_arg_matcher(), 0..2),
        arb_decision(),
    )
        .prop_map(|(server, tool, args, unless, decision)| RawRule {
            id: String::new(),
            target: RawTarget { server, tool },
            args,
            unless,
            decision,
            reason: None,
        })
}

fn arb_rules(max: usize) -> impl Strategy<Value = Vec<RawRule>> {
    prop::collection::vec(arb_rule(), 0..max).prop_map(|mut rules| {
        for (index, rule) in rules.iter_mut().enumerate() {
            rule.id = format!("r{index}");
        }
        rules
    })
}

fn arb_arguments() -> impl Strategy<Value = Value> {
    (
        prop::option::of(prop::sample::select(
            &[
                "/tmp/a",
                "/tmp/a/b",
                "/tmp/../etc/passwd",
                "/tmp/a\0b",
                "/home/me/.ssh/id",
                "notes",
                "",
            ][..],
        )),
        prop::option::of(0i8..5),
        prop::option::of(prop::sample::select(
            &[
                "https://docs.rs/x",
                "http://docs.rs/x",
                "https://api.github.com/",
                "https://docs.rs\\@evil.example/",
                "https://u@docs.rs/",
                "https://evil.example/",
                "not a url",
            ][..],
        )),
    )
        .prop_map(|(path, n, url)| {
            let mut arguments = serde_json::Map::new();
            if let Some(path) = path {
                arguments.insert("path".to_owned(), json!(path));
            }
            if let Some(n) = n {
                arguments.insert("n".to_owned(), json!(n));
            }
            if let Some(url) = url {
                arguments.insert("url".to_owned(), json!(url));
            }
            Value::Object(arguments)
        })
}

fn compile(default: Decision, rules: Vec<RawRule>) -> Policy {
    Policy::compile(RawConfig {
        version: 1,
        defaults: Defaults {
            decision: default,
            ..Defaults::default()
        },
        rules,
        audit: Default::default(),
        validate: Default::default(),
        upstreams: Vec::new(),
        approvals: Default::default(),
        scan: Default::default(),
        state: Default::default(),
        limits: Vec::new(),
        pins: Default::default(),
    })
    .expect("generated policies are valid")
}

proptest! {
    /// Once any rule has matched a call, adding rules never makes the
    /// decision less severe. A denial made by a rule can never be weakened.
    #[test]
    fn adding_a_rule_never_weakens_a_rule_made_decision(
        default in arb_decision(),
        rules in arb_rules(6),
        mut extra in arb_rule(),
        server in prop::sample::select(SERVERS),
        tool in prop::sample::select(TOOLS),
        arguments in arb_arguments(),
    ) {
        let call = ToolCall { server, tool, arguments: &arguments };
        let before = compile(default, rules.clone()).evaluate(&call);

        extra.id = "extra".to_owned();
        let mut more = rules;
        more.push(extra);
        let after = compile(default, more).evaluate(&call);

        if !before.is_default() {
            prop_assert!(after.decision >= before.decision);
        }
        // Whatever the default, a deny is final.
        if before.decision == Decision::Deny && !before.is_default() {
            prop_assert_eq!(after.decision, Decision::Deny);
        }
        // Rules that matched before still match.
        for rule in &before.matched {
            prop_assert!(after.matched.contains(rule));
        }
    }

    /// The decision, and the set of rules that matched, do not depend on the
    /// order rules are written in.
    #[test]
    fn evaluation_is_independent_of_rule_order(
        default in arb_decision(),
        (rules, shuffled) in arb_rules(6).prop_flat_map(|rules| {
            let shuffled = Just(rules.clone()).prop_shuffle();
            (Just(rules), shuffled)
        }),
        server in prop::sample::select(SERVERS),
        tool in prop::sample::select(TOOLS),
        arguments in arb_arguments(),
    ) {
        let call = ToolCall { server, tool, arguments: &arguments };
        let a = compile(default, rules).evaluate(&call);
        let b = compile(default, shuffled).evaluate(&call);
        prop_assert_eq!(a.decision, b.decision);
        let ids = |verdict: &crate::Verdict| {
            let mut ids: Vec<_> = verdict.matched.iter().map(|r| r.id.clone()).collect();
            ids.sort();
            ids
        };
        prop_assert_eq!(ids(&a), ids(&b));
    }

    /// A tool reported as denied outright really is denied for every call,
    /// so hiding it from `tools/list` never hides something callable.
    #[test]
    fn a_tool_denied_outright_is_denied_for_all_arguments(
        default in arb_decision(),
        rules in arb_rules(6),
        server in prop::sample::select(SERVERS),
        tool in prop::sample::select(TOOLS),
        arguments in arb_arguments(),
    ) {
        let policy = compile(default, rules);
        if policy.is_denied_outright(server, tool) {
            let call = ToolCall { server, tool, arguments: &arguments };
            prop_assert_eq!(policy.evaluate(&call).decision, Decision::Deny);
        }
    }

    /// A value the validators cannot judge never earns an allow: if the only
    /// thing that could allow a call is a validator rule, an unclear value
    /// falls through to the default.
    #[test]
    fn an_unclear_value_never_earns_an_allow(
        path in prop::sample::select(&["src/a", "~/x", "/tmp/a\0b", "/tmp/../../x", "C:file"][..]),
    ) {
        let allow = RawRule {
            id: "allow".to_owned(),
            target: RawTarget { server: OneOrMany::One("*".to_owned()), tool: OneOrMany::One("*".to_owned()) },
            args: vec![RawArgMatcher {
                path_within: Some(OneOrMany::One("/tmp".to_owned())),
                pointer: "/path".to_owned(),
                equals: None, one_of: None, glob: None, regex: None, max_len: None, range: None,
                url_host_in: None, url_scheme_in: None, contains_secret: None, matches: None,
            }],
            unless: Vec::new(),
            decision: Decision::Allow,
            reason: None,
        };
        let policy = compile(Decision::Deny, vec![allow]);
        let arguments = json!({ "path": path });
        let verdict = policy.evaluate(&ToolCall { server: "s", tool: "t", arguments: &arguments });
        prop_assert_eq!(verdict.decision, Decision::Deny);
        prop_assert!(verdict.is_default());
    }
}
