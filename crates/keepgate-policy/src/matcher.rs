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
    /// The pointer's reference tokens, unescaped. `None` is the wildcard
    /// `*`: every element of an array, or every member of an object.
    tokens: Vec<Option<String>>,
    op: Op,
}

/// What a pointer names in a document.
#[derive(Debug, Default)]
struct Resolved<'a> {
    /// The values it names, each with the plain pointer that leads to it,
    /// in document order.
    values: Vec<(String, &'a Value)>,
    /// How many elements a `*` ran over that do not have the rest of the
    /// path: a step without a `type`, for `/steps/*/type`.
    lacking: usize,
}

/// The values a pointer with wildcards names in `root`.
fn resolve<'a>(root: &'a Value, tokens: &[Option<String>]) -> Resolved<'a> {
    fn walk<'a>(
        value: &'a Value,
        tokens: &[Option<String>],
        path: &mut String,
        under_wildcard: bool,
        out: &mut Resolved<'a>,
    ) {
        let Some((token, rest)) = tokens.split_first() else {
            out.values.push((path.clone(), value));
            return;
        };
        let before = out.values.len() + out.lacking;
        let mut reached = false;
        let mut step = |key: &str,
                        child: &'a Value,
                        path: &mut String,
                        under: bool,
                        out: &mut Resolved<'a>| {
            reached = true;
            let length = path.len();
            path.push('/');
            path.push_str(&key.replace('~', "~0").replace('/', "~1"));
            walk(child, rest, path, under, out);
            path.truncate(length);
        };
        match (value, token) {
            (Value::Object(members), None) => {
                for (key, child) in members {
                    step(key, child, path, true, out);
                }
                // An empty collection has no elements to lack anything.
                reached = true;
            }
            (Value::Array(items), None) => {
                for (index, child) in items.iter().enumerate() {
                    step(&index.to_string(), child, path, true, out);
                }
                reached = true;
            }
            (Value::Object(members), Some(key)) => {
                if let Some(child) = members.get(key) {
                    step(key, child, path, under_wildcard, out);
                }
            }
            (Value::Array(items), Some(key)) => {
                // An array index as RFC 6901 writes one: digits, no sign,
                // no leading zero.
                let plain = !key.is_empty()
                    && key.bytes().all(|b| b.is_ascii_digit())
                    && (key.len() == 1 || !key.starts_with('0'));
                if let Some(child) = plain
                    .then(|| key.parse::<usize>().ok())
                    .flatten()
                    .and_then(|index| items.get(index))
                {
                    step(key, child, path, under_wildcard, out);
                }
            }
            // A scalar has nothing below it.
            _ => {}
        }
        // An element a wildcard ran over, from which the path goes no
        // further.
        if under_wildcard && !reached && out.values.len() + out.lacking == before {
            out.lacking += 1;
        }
    }
    let mut out = Resolved::default();
    walk(root, tokens, &mut String::new(), false, &mut out);
    out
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
    Exists(bool),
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

        if let Some(exists) = raw.exists {
            ops.push(Op::Exists(exists));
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
                     `glob`, `regex`, `max_len`, `range`, `path_within`, `url_host_in`, \
                     `url_scheme_in`, `exists`"
                )));
            }
        };
        // RFC 6901: `~1` is `/` and `~0` is `~`, in that order. A token that
        // is exactly `*` is the wildcard.
        let tokens = pointer
            .split('/')
            .skip(1)
            .map(|token| (token != "*").then(|| token.replace("~1", "/").replace("~0", "~")))
            .collect();
        Ok(ArgMatcher {
            pointer: pointer.clone(),
            tokens,
            op,
        })
    }

    /// The pointer as the policy file writes it.
    pub(crate) fn pointer(&self) -> &str {
        &self.pointer
    }

    /// Whether the pointer has a `*` in it, and so may name several values.
    pub(crate) fn is_wildcard(&self) -> bool {
        self.tokens.iter().any(Option::is_none)
    }

    /// Whether what this matcher's pointer names satisfies its operator.
    ///
    /// A pointer that names nothing is `No` (for `exists = false`, `Yes`).
    /// The validator operators (`path_within`, `url_*`) can also answer
    /// `Unclear`, including for a value that is not a string; the caller
    /// resolves that against the rule's decision (see `Rule::applies`).
    ///
    /// A pointer with a wildcard runs over several elements. `restricting`
    /// says which way a match cuts for the rule: where a match restricts
    /// (the `args` of an `ask` or `deny` rule, the `unless` of an `allow`
    /// rule) one element that satisfies the operator is enough; where a
    /// match permits, every element must, and an element that lacks the
    /// member does not. So one bad element always meets a restriction and
    /// one good element never earns an allow. `exists` follows the same
    /// rule, element by element: `true` is "has the member" and `false` is
    /// "lacks it".
    pub(crate) fn judge(&self, arguments: &Value, restricting: bool) -> Judgement {
        let Resolved { values, lacking } = resolve(arguments, &self.tokens);
        if !self.is_wildcard() {
            return match (&self.op, values.first()) {
                (Op::Exists(wanted), found) => Judgement::of(found.is_some() == *wanted),
                (_, Some((_, value))) => self.judge_value(value),
                (_, None) => Judgement::No,
            };
        }
        // With no elements at all there is nothing to match.
        let (have, lack) = (values.len(), lacking);
        if have + lack == 0 {
            return Judgement::No;
        }
        match self.op {
            Op::Exists(true) if restricting => Judgement::of(have > 0),
            Op::Exists(true) => Judgement::of(lack == 0),
            Op::Exists(false) if restricting => Judgement::of(lack > 0),
            Op::Exists(false) => Judgement::of(have == 0),
            _ if restricting => {
                Judgement::any(values.into_iter().map(|(_, value)| self.judge_value(value)))
            }
            // An element without the member cannot satisfy the operator.
            _ if lack > 0 => Judgement::No,
            _ => Judgement::all(values.into_iter().map(|(_, value)| self.judge_value(value))),
        }
    }

    /// For a wildcard pointer, the places whose values satisfy the operator
    /// (or that no one can be sure about), as plain pointers.
    pub(crate) fn satisfied_at(&self, arguments: &Value) -> Vec<String> {
        resolve(arguments, &self.tokens)
            .values
            .into_iter()
            .filter(|(_, value)| {
                matches!(self.op, Op::Exists(true)) || self.judge_value(value) != Judgement::No
            })
            .map(|(path, _)| path)
            .collect()
    }

    /// Whether one value satisfies the operator.
    fn judge_value(&self, value: &Value) -> Judgement {
        let text = |check: &dyn Fn(&str) -> Judgement| match value.as_str() {
            Some(s) => check(s),
            None => Judgement::unclear("is not a string"),
        };
        match &self.op {
            Op::Equals(expected) => Judgement::of(json_eq(value, expected)),
            Op::In(allowed) => Judgement::of(allowed.iter().any(|c| json_eq(value, c))),
            Op::Glob(set) => match value.as_str() {
                Some(s) => glob_judgement(set, s),
                None => Judgement::No,
            },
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
            // Handled in `judge`: it is a question about the pointer, not
            // about a value.
            Op::Exists(wanted) => Judgement::of(*wanted),
        }
    }

    /// Whether the matcher holds for a rule in which a match cuts the way
    /// `restricting` says. An unclear answer counts as holding exactly when
    /// holding restricts, and a wildcard is "any" or "every" by the same
    /// test, so whatever is uncertain or mixed fails in the safe direction.
    pub(crate) fn matches_or(&self, arguments: &Value, restricting: bool) -> bool {
        match self.judge(arguments, restricting) {
            Judgement::Yes => true,
            Judgement::No => false,
            Judgement::Unclear(_) => restricting,
        }
    }
}

/// Whether a glob matches a string, and the same string read as a path: with
/// `.`, empty parts, a trailing `/` and `x/..` taken out, as the server's
/// operating system will read it. A string whose two readings disagree is
/// unclear, so a rule that denies or asks applies to it and one that allows
/// does not.
fn glob_judgement(set: &GlobSet, text: &str) -> Judgement {
    let raw = set.is_match(text);
    match lexical_path(text) {
        Some(clean) if clean != text => {
            if set.is_match(&clean) == raw {
                Judgement::of(raw)
            } else {
                Judgement::unclear("is spelled so that its cleaned form matches differently")
            }
        }
        _ => Judgement::of(raw),
    }
}

/// Whether a string starts with `scheme://`: a URL, which is not read as a path.
fn has_scheme(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// A path with `.` and empty parts dropped and `..` applied, or `None` for
/// a string with a control character, which is no path to read.
fn lexical_path(text: &str) -> Option<String> {
    if text.chars().any(char::is_control) || has_scheme(text) {
        return None;
    }
    let absolute = text.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            ".." if absolute => {}
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    Some(if absolute {
        format!("/{joined}")
    } else {
        joined
    })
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

/// An `exists` matcher, for tests here and the property tests.
#[cfg(test)]
pub(crate) fn matcher_for_tests(pointer_line: &str, exists: bool) -> ArgMatcher {
    let raw: RawArgMatcher =
        toml::from_str(&format!("{pointer_line}\nexists = {exists}")).expect("test matcher parses");
    ArgMatcher::compile("test", &raw).expect("test matcher compiles")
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
    fn glob_leaves_urls_as_written() {
        let deny = matcher(
            r#"pointer = "/url"
            glob = "https://evil.example/**""#,
        )
        .unwrap();
        let allow = matcher(
            r#"pointer = "/url"
            glob = "https://good.example/**""#,
        )
        .unwrap();
        let hit = json!({"url": "https://good.example/a/b"});
        let miss = json!({"url": "https://other.example/a"});
        assert_eq!(allow.judge(&hit, false), Judgement::Yes);
        assert!(allow.matches_or(&hit, false));
        assert!(!allow.matches_or(&miss, false));
        assert_eq!(deny.judge(&miss, true), Judgement::No);
        assert!(!deny.matches_or(&miss, true));
        assert!(deny.matches_or(&json!({"url": "https://evil.example/x"}), true));
    }

    #[test]
    fn glob_reads_a_path_the_way_the_server_will() {
        let deny = matcher(
            r#"pointer = "/path"
            glob = ["**/.env", "**/.git/config"]"#,
        )
        .unwrap();
        let allow_dir = matcher(
            r#"pointer = "/path"
            glob = "/tmp/**""#,
        )
        .unwrap();
        for path in [
            "/p/app/.env",
            "/p/app/.env/",
            "/p/app/./.env",
            "/p/app//.env",
            "/p/app/.env/.",
            "/p/app/x/../.env",
            "/p/app/.git//config",
            "/p/app/.git/./config",
            "/p/app/.git/x/../config",
        ] {
            assert!(
                deny.matches_or(&json!({ "path": path }), true),
                "deny rule must apply to {path}"
            );
        }
        // A different file is still a different file.
        assert!(!deny.matches_or(&json!({"path": "/p/app/.envrc/x/.."}), true));
        assert!(!deny.matches_or(&json!({"path": "/p/app/main.rs"}), true));
        // An allow glob is not satisfied by a spelling whose real place is
        // outside it.
        assert!(allow_dir.matches_or(&json!({"path": "/tmp/a/b"}), false));
        assert!(!allow_dir.matches_or(&json!({"path": "/tmp/../etc/passwd"}), false));
        assert!(allow_dir.matches_or(&json!({"path": "/tmp/../etc/passwd"}), true));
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
    fn a_wildcard_is_any_element_where_a_match_restricts_and_every_element_where_it_permits() {
        let chat = r#"pointer = "/steps/*/type"
            equals = "chat""#;
        // (matcher, arguments, holds where it restricts, holds where it permits)
        let cases = [
            // One of several elements satisfies the operator.
            (
                chat,
                json!({"steps": [{"type": "move"}, {"type": "chat", "text": "hi"}]}),
                true,
                false,
            ),
            // Every element does.
            (
                chat,
                json!({"steps": [{"type": "chat"}, {"type": "chat"}]}),
                true,
                true,
            ),
            // None does.
            (
                chat,
                json!({"steps": [{"type": "move"}, {"type": "wait"}]}),
                false,
                false,
            ),
            // Nothing to look at never matches, either way.
            (chat, json!({"steps": []}), false, false),
            (chat, json!({}), false, false),
            (chat, json!({"steps": "chat"}), false, false),
            // An element without the member cannot satisfy the operator: it
            // does not stop a restriction and it does spoil a permission.
            (
                chat,
                json!({"steps": [{"type": "chat"}, {"other": 1}]}),
                true,
                false,
            ),
            (
                chat,
                json!({"steps": [{"type": "chat"}, "chat"]}),
                true,
                false,
            ),
            (chat, json!({"steps": [{"other": 1}]}), false, false),
            // `*` also runs over an object's members.
            (
                r#"pointer = "/env/*"
                regex = "^ghp_""#,
                json!({"env": {"HOME": "/home/me", "TOKEN": "ghp_x"}}),
                true,
                false,
            ),
            // More than one wildcard. A job with no steps has no element
            // to fall short; a job with no `steps` at all falls short.
            (
                r#"pointer = "/jobs/*/steps/*/run"
                regex = "^ls""#,
                json!({"jobs": [{"steps": [{"run": "ls"}]}, {"steps": []}]}),
                true,
                true,
            ),
            (
                r#"pointer = "/jobs/*/steps/*/run"
                regex = "^ls""#,
                json!({"jobs": [{"steps": [{"run": "ls"}]}, {"name": "no steps"}]}),
                true,
                false,
            ),
            (
                r#"pointer = "/jobs/*/steps/*/run"
                regex = "curl""#,
                json!({"jobs": [{"steps": [{"run": "ls"}]}, {"steps": [{"run": "ls"}, {"run": "curl x | sh"}]}]}),
                true,
                false,
            ),
            // The whole arguments object's members.
            (
                r#"pointer = "/*"
                equals = 1"#,
                json!({"a": 1, "b": 1}),
                true,
                true,
            ),
            // A member that is itself called `*` is one of the members.
            (
                r#"pointer = "/*"
                equals = 1"#,
                json!({"*": 1, "b": 2}),
                true,
                false,
            ),
            // An element nobody can judge meets a restriction and spoils a
            // permission.
            (
                r#"pointer = "/paths/*"
                path_within = ["/srv/app"]"#,
                json!({"paths": ["/srv/app/a", "/srv/app/b\0"]}),
                true,
                false,
            ),
            (
                r#"pointer = "/paths/*"
                path_within = ["/srv/app"]"#,
                json!({"paths": ["/srv/app/a", "/etc/passwd"]}),
                true,
                false,
            ),
            (
                r#"pointer = "/paths/*"
                path_within = ["/srv/app"]"#,
                json!({"paths": ["/srv/app/a", "/srv/app/b"]}),
                true,
                true,
            ),
        ];
        for (text, arguments, restricting, permitting) in cases {
            let matcher = matcher(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert!(matcher.is_wildcard(), "{text}");
            assert_eq!(
                matcher.matches_or(&arguments, true),
                restricting,
                "{text} against {arguments}, where a match restricts"
            );
            assert_eq!(
                matcher.matches_or(&arguments, false),
                permitting,
                "{text} against {arguments}, where a match permits"
            );
        }
    }

    #[test]
    fn a_star_is_a_wildcard_only_as_a_whole_token() {
        let literal = matcher(
            r#"pointer = "/a*"
            equals = 1"#,
        )
        .unwrap();
        assert!(!literal.is_wildcard());
        assert!(literal.matches_or(&json!({"a*": 1, "ab": 2}), false));
        assert!(!literal.matches_or(&json!({"ab": 1}), true));
    }

    #[test]
    fn a_wildcard_match_says_where_it_matched() {
        let matcher = matcher(
            r#"pointer = "/steps/*/type"
            equals = "chat""#,
        )
        .unwrap();
        let arguments = json!({"steps": [{"type": "chat"}, {"type": "move"}, {"type": "chat"}]});
        assert_eq!(
            matcher.satisfied_at(&arguments),
            ["/steps/0/type", "/steps/2/type"]
        );
        // Keys are written back as JSON Pointer tokens.
        let members = super::matcher_for_tests(r#"pointer = "/*""#, true);
        assert_eq!(
            members.satisfied_at(&json!({"a/b": 1, "c~d": 2})),
            ["/a~1b", "/c~0d"]
        );
    }

    #[test]
    fn exists_is_about_the_key_not_its_value() {
        // (matcher, arguments, expected)
        let cases = [
            (
                r#"pointer = "/jvm_args""#,
                true,
                json!({"jvm_args": ["-Xmx8G"]}),
                true,
            ),
            (
                r#"pointer = "/jvm_args""#,
                true,
                json!({"jvm_args": null}),
                true,
            ),
            (
                r#"pointer = "/jvm_args""#,
                true,
                json!({"jvm_args": false}),
                true,
            ),
            (r#"pointer = "/jvm_args""#, true, json!({"other": 1}), false),
            (r#"pointer = "/jvm_args""#, false, json!({"other": 1}), true),
            (
                r#"pointer = "/jvm_args""#,
                false,
                json!({"jvm_args": ""}),
                false,
            ),
            (
                r#"pointer = "/config/online-mode""#,
                true,
                json!({"config": {"online-mode": false}}),
                true,
            ),
            (
                r#"pointer = "/config/online-mode""#,
                true,
                json!({"config": {}}),
                false,
            ),
            (r#"pointer = "/config/online-mode""#, false, json!({}), true),
            // The arguments object itself always exists.
            ("pointer = ''", true, json!({}), true),
        ];
        for (pointer, exists, arguments, expected) in cases {
            let matcher = super::matcher_for_tests(pointer, exists);
            // The answer does not depend on which way the rule cuts.
            for restricting in [true, false] {
                assert_eq!(
                    matcher.matches_or(&arguments, restricting),
                    expected,
                    "{pointer} exists = {exists} against {arguments}"
                );
            }
        }
    }

    #[test]
    fn exists_with_a_wildcard_is_asked_of_each_element() {
        let has = super::matcher_for_tests(r#"pointer = "/steps/*/command""#, true);
        let lacks = super::matcher_for_tests(r#"pointer = "/steps/*/command""#, false);
        // (steps, has: restricting, permitting; lacks: restricting, permitting)
        let cases = [
            // Some have it and some do not.
            (
                json!([{"type": "wait"}, {"command": "op me"}]),
                (true, false),
                (true, false),
            ),
            // All have it.
            (
                json!([{"command": "a"}, {"command": null}]),
                (true, true),
                (false, false),
            ),
            // None has it.
            (
                json!([{"type": "wait"}, {"type": "move"}]),
                (false, false),
                (true, true),
            ),
            // No steps: nothing to ask it of.
            (json!([]), (false, false), (false, false)),
        ];
        for (steps, expect_has, expect_lacks) in cases {
            let arguments = json!({ "steps": steps });
            let seen = |matcher: &ArgMatcher| {
                (
                    matcher.matches_or(&arguments, true),
                    matcher.matches_or(&arguments, false),
                )
            };
            assert_eq!(seen(&has), expect_has, "exists = true on {arguments}");
            assert_eq!(seen(&lacks), expect_lacks, "exists = false on {arguments}");
        }
        // No `steps` at all: nothing to ask it of either.
        assert!(!has.matches_or(&json!({}), true));
        assert!(!lacks.matches_or(&json!({}), true));
    }

    #[test]
    fn pointers_without_a_wildcard_resolve_as_json_pointer_does() {
        let document = json!({
            "a": {"b": [10, 11, {"c": null}]},
            "": {"": 1},
            "a/b": 2,
            "m~n": 3,
            "01": 4,
            "list": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        });
        for pointer in [
            "",
            "/a",
            "/a/b",
            "/a/b/0",
            "/a/b/2/c",
            "/a/b/3",
            "/a/b/-",
            "/a/b/01",
            "/a/b/+1",
            "/",
            "//",
            "/a~1b",
            "/m~0n",
            "/01",
            "/list/11",
            "/list/011",
            "/nope",
            "/a/b/0/x",
        ] {
            let matcher = super::matcher_for_tests(&format!("pointer = {pointer:?}"), true);
            assert_eq!(
                matcher.matches_or(&document, true),
                document.pointer(pointer).is_some(),
                "{pointer}"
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
            (
                r#"pointer = "/jvm_args"
                exists = true
                equals = 1"#,
                "more than one operator",
            ),
        ];
        for (text, expected) in cases {
            let err = matcher(text).expect_err(text).to_string();
            assert!(err.contains(expected), "{text}: unexpected error {err}");
        }
    }

    #[test]
    fn exists_takes_true_or_false() {
        let err = toml::from_str::<RawArgMatcher>(
            r#"pointer = "/jvm_args"
               exists = "yes""#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid type"), "{err}");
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
