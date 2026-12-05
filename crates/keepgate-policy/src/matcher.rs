//! Compiled matchers: name patterns and argument operators.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use keepgate_core::Judgement;
use keepgate_detect::{path::PathRoots, url::HostSet, url::SchemeSet};
use regex::Regex;
use serde_json::Value;

use crate::{
    PolicyError,
    config::{OneOrMany, RawArgMatcher},
};

/// A set of glob patterns over server or tool names. `*` matches any run of
/// characters.
#[derive(Debug, Clone)]
pub(crate) struct NameSet(GlobSet);

impl NameSet {
    pub(crate) fn compile(
        rule: &str,
        field: &str,
        patterns: &OneOrMany,
    ) -> Result<Self, PolicyError> {
        let patterns = patterns.as_slice();
        if patterns.is_empty() {
            return Err(PolicyError::rule(
                rule,
                format!("`match.{field}` is an empty list, so the rule could never match"),
            ));
        }
        build_globset(patterns, false)
            .map(NameSet)
            .map_err(|e| PolicyError::rule(rule, format!("`match.{field}`: {e}")))
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        self.0.is_match(name)
    }
}

/// Build a glob set. With `path_semantics`, `*` stops at `/` and `**` crosses
/// it, as in a shell; without, `*` matches anything.
fn build_globset(patterns: &[String], path_semantics: bool) -> Result<GlobSet, globset::Error> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(
            GlobBuilder::new(pattern)
                .literal_separator(path_semantics)
                .backslash_escape(true)
                .build()?,
        );
    }
    builder.build()
}

/// One compiled entry of a rule's `args` or `unless` list.
#[derive(Debug, Clone)]
pub(crate) struct ArgMatcher {
    pointer: String,
    op: Op,
}

#[derive(Debug, Clone)]
enum Op {
    Equals(Value),
    In(Vec<Value>),
    Glob(GlobSet),
    Regex(Regex),
    MaxLen(u64),
    Range { min: f64, max: f64 },
    PathWithin(PathRoots),
    UrlHostIn(HostSet),
    UrlSchemeIn(SchemeSet),
}

impl ArgMatcher {
    pub(crate) fn compile(rule: &str, raw: &RawArgMatcher) -> Result<Self, PolicyError> {
        let err = |message: String| PolicyError::rule(rule, message);
        let pointer = &raw.pointer;
        if !(pointer.is_empty() || pointer.starts_with('/')) {
            return Err(err(format!(
                "pointer `{pointer}` is not a JSON Pointer: it must be empty or start with `/`"
            )));
        }

        for (name, present) in [
            ("contains_secret", raw.contains_secret.is_some()),
            ("matches", raw.matches.is_some()),
        ] {
            if present {
                return Err(err(format!(
                    "operator `{name}` is part of the policy format but is not implemented in \
                     this version of keepgate; refusing to load a rule it cannot enforce"
                )));
            }
        }

        let mut ops = Vec::new();
        if let Some(value) = &raw.equals {
            ops.push(Op::Equals(value.clone()));
        }
        if let Some(values) = &raw.one_of {
            ops.push(Op::In(values.clone()));
        }
        if let Some(patterns) = &raw.glob {
            let set = build_globset(patterns.as_slice(), true)
                .map_err(|e| err(format!("glob at `{pointer}`: {e}")))?;
            ops.push(Op::Glob(set));
        }
        if let Some(pattern) = &raw.regex {
            let regex =
                Regex::new(pattern).map_err(|e| err(format!("regex at `{pointer}`: {e}")))?;
            ops.push(Op::Regex(regex));
        }
        if let Some(max_len) = raw.max_len {
            ops.push(Op::MaxLen(max_len));
        }
        if let Some(range) = raw.range {
            let min = range.min.unwrap_or(f64::NEG_INFINITY);
            let max = range.max.unwrap_or(f64::INFINITY);
            if min.is_nan() || max.is_nan() || (range.min.is_none() && range.max.is_none()) {
                return Err(err(format!(
                    "range at `{pointer}` needs a numeric `min`, `max` or both"
                )));
            }
            ops.push(Op::Range { min, max });
        }

        if let Some(roots) = &raw.path_within {
            let roots = PathRoots::new(roots.as_slice())
                .map_err(|e| err(format!("path_within at `{pointer}`: {e}")))?;
            ops.push(Op::PathWithin(roots));
        }
        if let Some(hosts) = &raw.url_host_in {
            let hosts = HostSet::new(hosts.as_slice())
                .map_err(|e| err(format!("url_host_in at `{pointer}`: {e}")))?;
            ops.push(Op::UrlHostIn(hosts));
        }
        if let Some(schemes) = &raw.url_scheme_in {
            let schemes = SchemeSet::new(schemes.as_slice())
                .map_err(|e| err(format!("url_scheme_in at `{pointer}`: {e}")))?;
            ops.push(Op::UrlSchemeIn(schemes));
        }

        let op = match (ops.pop(), ops.is_empty()) {
            (Some(op), true) => op,
            (Some(_), false) => {
                return Err(err(format!(
                    "matcher at `{pointer}` has more than one operator; write one matcher per \
                     operator (all matchers in `args` must hold)"
                )));
            }
            (None, _) => {
                return Err(err(format!(
                    "matcher at `{pointer}` has no operator; expected one of `equals`, `in`, \
                     `glob`, `regex`, `max_len`, `range`, `path_within`, `url_host_in`, `url_scheme_in`"
                )));
            }
        };
        Ok(ArgMatcher {
            pointer: pointer.clone(),
            op,
        })
    }

    /// Whether the value at this matcher's pointer satisfies its operator.
    ///
    /// A pointer that does not resolve is `No`. The validator operators
    /// (`path_within`, `url_*`) can also answer `Unclear`, including for a
    /// value that is not a string; the caller resolves that against the
    /// rule's decision (see `Rule::applies`).
    pub(crate) fn judge(&self, arguments: &Value) -> Judgement {
        let Some(value) = arguments.pointer(&self.pointer) else {
            return Judgement::No;
        };
        let text = |check: &dyn Fn(&str) -> Judgement| match value.as_str() {
            Some(s) => check(s),
            None => Judgement::unclear("is not a string"),
        };
        match &self.op {
            Op::Equals(expected) => Judgement::of(json_eq(value, expected)),
            Op::In(allowed) => Judgement::of(allowed.iter().any(|c| json_eq(value, c))),
            Op::Glob(set) => Judgement::of(value.as_str().is_some_and(|s| set.is_match(s))),
            Op::Regex(regex) => Judgement::of(value.as_str().is_some_and(|s| regex.is_match(s))),
            Op::MaxLen(max) => Judgement::of(
                value
                    .as_str()
                    .is_some_and(|s| u64::try_from(s.chars().count()).is_ok_and(|len| len <= *max)),
            ),
            Op::Range { min, max } => {
                Judgement::of(value.as_f64().is_some_and(|n| n >= *min && n <= *max))
            }
            Op::PathWithin(roots) => text(&|s| roots.contains(s)),
            Op::UrlHostIn(hosts) => text(&|s| hosts.contains_host_of(s)),
            Op::UrlSchemeIn(schemes) => text(&|s| schemes.contains_scheme_of(s)),
        }
    }

    /// Whether the matcher holds, counting an unclear answer as `unclear`.
    pub(crate) fn matches_or(&self, arguments: &Value, unclear: bool) -> bool {
        match self.judge(arguments) {
            Judgement::Yes => true,
            Judgement::No => false,
            Judgement::Unclear(_) => unclear,
        }
    }
}

/// JSON equality in which numbers compare by value, so that `1` in a policy
/// file equals `1.0` in a call. Everything else is structural.
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(x), Some(y)) = (x.as_i64(), y.as_i64()) {
                x == y
            } else if let (Some(x), Some(y)) = (x.as_u64(), y.as_u64()) {
                x == y
            } else {
                x.as_f64() == y.as_f64()
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| json_eq(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, x)| y.get(key).is_some_and(|y| json_eq(x, y)))
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn matcher(toml_text: &str) -> Result<ArgMatcher, PolicyError> {
        let raw: RawArgMatcher = toml::from_str(toml_text).expect("test matcher parses");
        ArgMatcher::compile("test", &raw)
    }

    fn names(patterns: &[&str]) -> NameSet {
        let patterns = OneOrMany::Many(patterns.iter().map(|p| (*p).to_owned()).collect());
        NameSet::compile("test", "tool", &patterns).unwrap()
    }

    #[test]
    fn name_patterns() {
        // (patterns, name, expected)
        let cases: &[(&[&str], &str, bool)] = &[
            (&["*"], "anything", true),
            (&["*"], "", true),
            (&["read_file"], "read_file", true),
            (&["read_file"], "read_files", false),
            (&["read_file"], "READ_FILE", false),
            (&["read_*"], "read_file", true),
            (&["read_*"], "read_", true),
            (&["read_*"], "bread_file", false),
            (&["*_file"], "write_file", true),
            (&["get_*", "list_*"], "list_issues", true),
            (&["get_*", "list_*"], "create_issue", false),
            // `*` is not stopped by a slash in a name.
            (&["ns*"], "ns/tool", true),
        ];
        for (patterns, name, expected) in cases {
            assert_eq!(
                names(patterns).matches(name),
                *expected,
                "patterns {patterns:?} against {name:?}"
            );
        }
    }

    #[test]
    fn an_empty_name_list_is_rejected() {
        let err = NameSet::compile("r", "tool", &OneOrMany::Many(vec![])).unwrap_err();
        assert!(err.to_string().contains("could never match"), "{err}");
    }

    #[test]
    fn argument_operators() {
        // (matcher, arguments, expected)
        let cases = [
            (
                r#"pointer = "/repo"
                equals = "scratch""#,
                json!({"repo": "scratch"}),
                true,
            ),
            (
                r#"pointer = "/repo"
                equals = "scratch""#,
                json!({"repo": "prod"}),
                false,
            ),
            (
                r#"pointer = "/repo"
                equals = "scratch""#,
                json!({}),
                false,
            ),
            (
                r#"pointer = "/n"
                equals = 1"#,
                json!({"n": 1.0}),
                true,
            ),
            (
                r#"pointer = "/n"
                equals = 1"#,
                json!({"n": "1"}),
                false,
            ),
            (
                r#"pointer = "/flag"
                equals = true"#,
                json!({"flag": true}),
                true,
            ),
            (
                r#"pointer = "/opts"
                equals = { depth = 2 }"#,
                json!({"opts": {"depth": 2}}),
                true,
            ),
            (
                r#"pointer = "/mode"
                in = ["r", "rb"]"#,
                json!({"mode": "rb"}),
                true,
            ),
            (
                r#"pointer = "/mode"
                in = ["r", "rb"]"#,
                json!({"mode": "w"}),
                false,
            ),
            (
                r#"pointer = "/path"
                glob = "**/.ssh/**""#,
                json!({"path": "/home/me/.ssh/id_ed25519"}),
                true,
            ),
            (
                r#"pointer = "/path"
                glob = "**/.ssh/**""#,
                json!({"path": ".ssh/config"}),
                true,
            ),
            (
                r#"pointer = "/path"
                glob = "**/.ssh/**""#,
                json!({"path": "/home/me/ssh/notes"}),
                false,
            ),
            (
                r#"pointer = "/path"
                glob = ["**/.env*", "**/.git/config"]"#,
                json!({"path": "/app/.env.local"}),
                true,
            ),
            // In argument globs `*` stops at a slash and `**` does not.
            (
                r#"pointer = "/path"
                glob = "/tmp/*""#,
                json!({"path": "/tmp/a"}),
                true,
            ),
            (
                r#"pointer = "/path"
                glob = "/tmp/*""#,
                json!({"path": "/tmp/a/b"}),
                false,
            ),
            (
                r#"pointer = "/path"
                glob = "/tmp/**""#,
                json!({"path": "/tmp/a/b"}),
                true,
            ),
            (
                r#"pointer = "/path"
                glob = "/tmp/*""#,
                json!({"path": 7}),
                false,
            ),
            (
                r#"pointer = "/url"
                regex = '^https://'"#,
                json!({"url": "https://example.com"}),
                true,
            ),
            (
                r#"pointer = "/url"
                regex = '^https://'"#,
                json!({"url": "http://example.com"}),
                false,
            ),
            // Regexes search; anchor them to match the whole value.
            (
                r#"pointer = "/q"
                regex = 'drop'"#,
                json!({"q": "please drop table"}),
                true,
            ),
            (
                r#"pointer = "/q"
                max_len = 5"#,
                json!({"q": "12345"}),
                true,
            ),
            (
                r#"pointer = "/q"
                max_len = 5"#,
                json!({"q": "123456"}),
                false,
            ),
            // Length is counted in characters, not bytes.
            (
                r#"pointer = "/q"
                max_len = 2"#,
                json!({"q": "\u{4e2d}\u{6587}"}),
                true,
            ),
            (
                r#"pointer = "/limit"
                range = { min = 1, max = 100 }"#,
                json!({"limit": 100}),
                true,
            ),
            (
                r#"pointer = "/limit"
                range = { min = 1, max = 100 }"#,
                json!({"limit": 101}),
                false,
            ),
            (
                r#"pointer = "/limit"
                range = { max = 10 }"#,
                json!({"limit": -3.5}),
                true,
            ),
            (
                r#"pointer = "/limit"
                range = { min = 1 }"#,
                json!({"limit": "5"}),
                false,
            ),
            // Nested pointers, array indices and RFC 6901 escapes.
            (
                r#"pointer = "/a/b/0"
                equals = "x""#,
                json!({"a": {"b": ["x"]}}),
                true,
            ),
            (
                r#"pointer = "/a~1b"
                equals = 1"#,
                json!({"a/b": 1}),
                true,
            ),
            // The empty pointer is the whole arguments object.
            (
                r#"pointer = ""
                equals = {}"#,
                json!({}),
                true,
            ),
        ];
        for (text, arguments, expected) in cases {
            let matcher = matcher(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(
                matcher.matches_or(&arguments, false),
                expected,
                "{text} against {arguments}"
            );
        }
    }

    #[test]
    fn malformed_matchers_are_rejected() {
        // (matcher, text the error must contain)
        let cases = [
            (
                r#"pointer = "path"
                equals = 1"#,
                "not a JSON Pointer",
            ),
            (r#"pointer = "/path""#, "no operator"),
            (
                r#"pointer = "/path"
                equals = 1
                max_len = 3"#,
                "more than one operator",
            ),
            (
                r#"pointer = "/path"
                regex = "(""#,
                "regex at `/path`",
            ),
            (
                r#"pointer = "/path"
                glob = "[""#,
                "glob at `/path`",
            ),
            (
                r#"pointer = "/n"
                range = {}"#,
                "needs a numeric",
            ),
            (
                r#"pointer = "/n"
                range = { min = nan }"#,
                "needs a numeric",
            ),
            (
                r#"pointer = "/path"
                path_within = ["relative/dir"]"#,
                "path_within at `/path`",
            ),
            (
                r#"pointer = "/url"
                url_host_in = ["Not A Host"]"#,
                "url_host_in at `/url`",
            ),
            (
                r#"pointer = "/url"
                url_scheme_in = []"#,
                "url_scheme_in at `/url`",
            ),
            (
                r#"pointer = ""
                contains_secret = true"#,
                "not implemented in this version",
            ),
        ];
        for (text, expected) in cases {
            let err = matcher(text).expect_err(text).to_string();
            assert!(err.contains(expected), "{text}: unexpected error {err}");
        }
    }

    #[test]
    fn unknown_operators_do_not_parse() {
        let err = toml::from_str::<RawArgMatcher>(
            r#"pointer = "/path"
               startswith = "/tmp""#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }
}
