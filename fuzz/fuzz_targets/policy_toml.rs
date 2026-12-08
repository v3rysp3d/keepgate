//! Policy files and `policy test` files as arbitrary text.
//!
//! A policy file is the operator's and is trusted, but it is also what
//! `keepgate init` writes from a server's own tool list and what a person
//! pastes from elsewhere, and a gateway that panics on one does not start.
//!
//! Beyond not panicking:
//! - parsing is a function of the text: the same text gives the same
//!   policy digest, twice;
//! - a policy that loads can evaluate calls, and a tool it reports as
//!   denied outright is denied;
//! - every limit that loads describes itself and has a usable rate.

#![no_main]

use keepgate_core::{Decision, ToolCall};
use keepgate_policy::{Config, EnvAllowlist, TestFile};
use libfuzzer_sys::fuzz_target;
use serde_json::json;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(tests) = TestFile::from_toml(text) {
        assert_eq!(tests.is_empty(), tests.len() == 0);
        let policy = keepgate_policy::Policy::allow_all();
        assert_eq!(tests.run(&policy).len(), tests.len());
    }
    let _ = EnvAllowlist::new(text.lines().map(str::to_owned));

    let Ok(config) = Config::from_toml(text) else {
        return;
    };
    let again = Config::from_toml(text).expect("it parsed a moment ago");
    assert_eq!(config.policy.hash(), again.policy.hash());
    assert!(config.policy.hash().starts_with("sha256:"));
    let _ = config.audit.checkpoint_schedule();

    let policy = &config.policy;
    let calls = [
        ("fs", "read_file", json!({"path": "/srv/project/a.txt"})),
        (
            "fs",
            "delete_all",
            json!({"paths": ["/etc/passwd", 3, null], "steps": [{"type": "shell"}]}),
        ),
        (
            "web",
            "fetch",
            json!({"url": "https://user@example.com\\@evil.test/", "count": 1e300}),
        ),
        ("", "", json!({})),
    ];
    for (server, tool, arguments) in &calls {
        let verdict = policy.evaluate(&ToolCall {
            server,
            tool,
            arguments,
        });
        let _ = verdict.reason();
        let _ = verdict.deciding_rule_ids();
        if policy.is_denied_outright(server, tool) {
            assert_eq!(verdict.decision, Decision::Deny, "hidden, yet callable");
        }
        for limit in policy.limits_for(server, tool) {
            assert!(limit.applies(server, tool));
        }
        let _ = policy.rules_naming(server);
    }
    assert!(policy.rule_count() >= policy.rules_naming("fs"));
    for limit in policy.limits() {
        assert!(!limit.describe().is_empty());
        if let Some(rate) = limit.rate {
            assert!(rate.count > 0 && !rate.per.is_zero());
            assert!(rate.burst > 0, "a bucket that can never hold a token");
            let _ = rate.interval();
        }
    }
});
