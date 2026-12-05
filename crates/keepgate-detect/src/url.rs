//! Does a URL point at an allowed host, or use an allowed scheme?
//!
//! The danger with URL checks is not the comparison, it is the parsing. The
//! gateway reads the URL one way, the server's HTTP library reads it
//! another, and the difference is the attack: `http://allowed.example\@evil.example/`
//! is a request to `allowed.example` under the WHATWG rules browsers use and
//! a request to `evil.example` under RFC 3986.
//!
//! So this module answers yes or no only for URLs that every parser reads
//! the same way, and [`Judgement::Unclear`] for the rest:
//!
//! * anything with whitespace, a control character or a backslash in it;
//! * credentials before the host (`https://user@host/`), or any `@` in the
//!   authority;
//! * `http:`, `https:`, `ws:`, `wss:` and `ftp:` URLs not written as
//!   `scheme://host`;
//! * a host that is not already in the form a parser would normalise it to:
//!   upper-case is accepted, but not an IP address in hexadecimal, octal or
//!   as a single number (`0x7f.1`, `0177.0.0.1`, `2130706433`), not
//!   percent-encoding, and not non-ASCII characters (write
//!   internationalised names in their `xn--` form).
//!
//! # What this does not catch
//!
//! keepgate does not make the request. It cannot see what a hostname
//! resolves to, so an allowed name that points at an internal address
//! (DNS rebinding, or simply a public record for `127.0.0.1`) passes, and so
//! does a redirect from an allowed host to anywhere else. This is a filter
//! for the obvious cases. Controlling where a server can connect is the job
//! of a network policy or an egress proxy.

use keepgate_core::Judgement;

/// A URL split into the parts the checks need.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parts {
    scheme: String,
    /// Lower-case, without a trailing dot. `None` for URLs that have no
    /// host, such as `file:///etc/passwd` or `mailto:a@b`.
    host: Option<String>,
}

const SPECIAL_SCHEMES: [&str; 5] = ["http", "https", "ws", "wss", "ftp"];

/// Split a URL, or say why it is unclear.
fn parts(candidate: &str) -> Result<Parts, String> {
    if candidate.is_empty() {
        return Err("is empty".to_owned());
    }
    if candidate
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("contains whitespace or a control character".to_owned());
    }
    if candidate.contains('\\') {
        return Err("contains a backslash, which URL parsers read in different ways".to_owned());
    }
    let parsed = url::Url::parse(candidate).map_err(|_| "is not an absolute URL".to_owned())?;
    let scheme = parsed.scheme().to_owned();

    // The same split by RFC 3986's generic syntax, on the text as written.
    let after_scheme = candidate
        .get(scheme.len()..)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(|| "does not start with its scheme".to_owned())?;
    let Some(after_slashes) = after_scheme.strip_prefix("//") else {
        if SPECIAL_SCHEMES.contains(&scheme.as_str()) || parsed.has_host() {
            return Err(format!("is not written as `{scheme}://host`"));
        }
        return Ok(Parts { scheme, host: None });
    };
    let authority = after_slashes
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.contains('@') || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("carries credentials before the host".to_owned());
    }
    let written_host = match authority.strip_prefix('[') {
        // An IPv6 address in brackets, perhaps with a port after it.
        Some(_) => match authority.find(']') {
            Some(end) => &authority[..=end],
            None => return Err("has an unclosed `[` in its host".to_owned()),
        },
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, port)| {
                if port.chars().all(|c| c.is_ascii_digit()) {
                    host
                } else {
                    authority
                }
            }),
    };

    let host = match parsed.host_str() {
        None | Some("") => {
            if !written_host.is_empty() || SPECIAL_SCHEMES.contains(&scheme.as_str()) {
                return Err("has a host that parsers read in different ways".to_owned());
            }
            None
        }
        Some(host) => {
            if written_host.to_ascii_lowercase() != host {
                return Err(
                    "has a host written in a form that parsers read in different ways".to_owned(),
                );
            }
            Some(host.strip_suffix('.').unwrap_or(host).to_owned())
        }
    };
    Ok(Parts { scheme, host })
}

/// A set of host patterns: `docs.rs`, `*.github.com`, `127.0.0.1`, `[::1]`,
/// or `*` for any host.
///
/// `*.github.com` matches `api.github.com` and `a.b.github.com`, and does
/// not match `github.com` itself; list both if both are meant.
#[derive(Debug, Clone)]
pub struct HostSet {
    patterns: Vec<HostPattern>,
}

#[derive(Debug, Clone)]
enum HostPattern {
    Any,
    Exact(String),
    /// Hosts ending with this, which starts with a dot.
    Subdomains(String),
}

/// A host or scheme pattern that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError {
    /// The pattern as written.
    pub pattern: String,
    /// What is wrong with it.
    pub reason: String,
}

impl std::fmt::Display for PatternError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "`{}`: {}", self.pattern.escape_debug(), self.reason)
    }
}

impl std::error::Error for PatternError {}

impl HostSet {
    /// Compile a list of host patterns.
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Result<Self, PatternError> {
        if patterns.is_empty() {
            return Err(PatternError {
                pattern: String::new(),
                reason: "the list of hosts is empty, so no URL could match it".to_owned(),
            });
        }
        let patterns = patterns
            .iter()
            .map(|pattern| {
                let pattern = pattern.as_ref();
                HostPattern::parse(pattern).map_err(|reason| PatternError {
                    pattern: pattern.to_owned(),
                    reason,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(HostSet { patterns })
    }

    /// Whether `candidate` is a URL whose host is in the set. A URL with no
    /// host at all (`file:///etc/passwd`) is not.
    pub fn contains_host_of(&self, candidate: &str) -> Judgement {
        match parts(candidate) {
            Err(reason) => Judgement::Unclear(reason),
            Ok(Parts { host: None, .. }) => Judgement::No,
            Ok(Parts {
                host: Some(host), ..
            }) => Judgement::of(self.patterns.iter().any(|pattern| pattern.matches(&host))),
        }
    }
}

impl HostPattern {
    fn parse(pattern: &str) -> Result<Self, String> {
        if pattern == "*" {
            return Ok(HostPattern::Any);
        }
        let (wildcard, name) = match pattern.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        if name.contains('*') {
            return Err(
                "a `*` may only stand for whole leading labels, as in `*.example.com`".to_owned(),
            );
        }
        // The pattern must be a host exactly as a URL parser would write it,
        // or it could never equal one.
        let normalised = url::Url::parse(&format!("https://{name}/"))
            .ok()
            .filter(|url| url.path() == "/" && url.port().is_none() && url.username().is_empty())
            .and_then(|url| url.host_str().map(str::to_owned));
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        match normalised {
            Some(host) if host.strip_suffix('.').unwrap_or(&host) == name => {}
            _ => {
                return Err(
                    "is not a host name or address in its normal form (lower-case \
                            ASCII, `xn--` for internationalised names, no scheme, port or path)"
                        .to_owned(),
                );
            }
        }
        Ok(if wildcard {
            HostPattern::Subdomains(format!(".{name}"))
        } else {
            HostPattern::Exact(name)
        })
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            HostPattern::Any => true,
            HostPattern::Exact(name) => host == name,
            HostPattern::Subdomains(suffix) => {
                host.len() > suffix.len() && host.ends_with(suffix.as_str())
            }
        }
    }
}

/// A set of URL schemes: `https`, `http`, `file`.
#[derive(Debug, Clone)]
pub struct SchemeSet {
    schemes: Vec<String>,
}

impl SchemeSet {
    /// Compile a list of schemes, written without the colon.
    pub fn new<S: AsRef<str>>(schemes: &[S]) -> Result<Self, PatternError> {
        if schemes.is_empty() {
            return Err(PatternError {
                pattern: String::new(),
                reason: "the list of schemes is empty, so no URL could match it".to_owned(),
            });
        }
        let schemes = schemes
            .iter()
            .map(|scheme| {
                let scheme = scheme.as_ref();
                let valid = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
                if valid {
                    Ok(scheme.to_ascii_lowercase())
                } else {
                    Err(PatternError {
                        pattern: scheme.to_owned(),
                        reason: "is not a URL scheme (write `https`, not `https://`)".to_owned(),
                    })
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SchemeSet { schemes })
    }

    /// Whether `candidate` is a URL with one of the schemes.
    pub fn contains_scheme_of(&self, candidate: &str) -> Judgement {
        match parts(candidate) {
            Err(reason) => Judgement::Unclear(reason),
            Ok(parts) => Judgement::of(self.schemes.contains(&parts.scheme)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(list: &[&str]) -> HostSet {
        HostSet::new(list).unwrap()
    }

    #[track_caller]
    fn assert_unclear(judgement: Judgement, url: &str, reason_contains: &str) {
        match judgement {
            Judgement::Unclear(reason) => {
                assert!(reason.contains(reason_contains), "{url:?}: {reason}");
            }
            other => panic!("{url:?}: expected unclear, got {other:?}"),
        }
    }

    #[test]
    fn hosts_on_and_off_the_list() {
        let set = hosts(&["*.github.com", "docs.rs", "crates.io"]);
        for allowed in [
            "https://docs.rs/",
            "https://docs.rs",
            "https://DOCS.RS/serde",
            "https://docs.rs:443/x?y=1#z",
            "http://docs.rs:8080/",
            "https://docs.rs./",
            "https://api.github.com/repos",
            "https://a.b.github.com/",
            "wss://api.github.com/socket",
            "custom-scheme://docs.rs/x",
        ] {
            assert_eq!(set.contains_host_of(allowed), Judgement::Yes, "{allowed}");
        }
        for refused in [
            "https://github.com/",
            "https://evilgithub.com/",
            "https://github.com.evil.example/",
            "https://docs.rs.evil.example/",
            "https://xdocs.rs/",
            "https://evil.example/docs.rs",
            "https://evil.example/?u=https://docs.rs/",
            "https://evil.example/#@docs.rs",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            // No host at all.
            "file:///etc/passwd",
            "mailto:someone@docs.rs",
            "data:text/plain,docs.rs",
        ] {
            assert_eq!(set.contains_host_of(refused), Judgement::No, "{refused}");
        }
    }

    #[test]
    fn addresses_and_the_any_pattern() {
        let set = hosts(&["127.0.0.1", "[::1]", "localhost"]);
        assert_eq!(
            set.contains_host_of("http://127.0.0.1:8717/mcp"),
            Judgement::Yes
        );
        assert_eq!(
            set.contains_host_of("http://[::1]:8717/mcp"),
            Judgement::Yes
        );
        assert_eq!(set.contains_host_of("http://localhost/"), Judgement::Yes);
        assert_eq!(set.contains_host_of("http://127.0.0.2/"), Judgement::No);

        let any = hosts(&["*"]);
        assert_eq!(
            any.contains_host_of("https://anything.example/"),
            Judgement::Yes
        );
        // "Any host" still needs a host, and a URL that is clear.
        assert_eq!(any.contains_host_of("file:///etc/passwd"), Judgement::No);
        assert!(matches!(
            any.contains_host_of("https://a@b.example/"),
            Judgement::Unclear(_)
        ));
    }

    /// URLs that two parsers read as two different hosts, and the usual
    /// spellings of an internal address that slip past a name check.
    #[test]
    fn urls_that_parsers_disagree_about_are_unclear() {
        let set = hosts(&["docs.rs", "127.0.0.1"]);
        for (url, reason) in [
            ("", "empty"),
            ("docs.rs/serde", "not an absolute URL"),
            ("//docs.rs/serde", "not an absolute URL"),
            ("https://docs.rs/a b", "whitespace"),
            (" https://docs.rs/", "whitespace"),
            ("https://docs.rs/\t", "whitespace"),
            ("https://docs.rs/\n", "whitespace"),
            ("ht\ttps://docs.rs/", "whitespace"),
            ("https://docs.rs/\u{0}", "control character"),
            ("https://docs.rs\\@evil.example/", "backslash"),
            ("https://evil.example\\@docs.rs/", "backslash"),
            ("https:\\\\docs.rs/", "backslash"),
            ("https://docs.rs@evil.example/", "credentials"),
            ("https://evil.example@docs.rs/", "credentials"),
            ("https://user:pass@docs.rs/", "credentials"),
            ("https://@docs.rs/", "credentials"),
            ("https:docs.rs", "not written as"),
            ("https:/docs.rs/", "not written as"),
            ("https:///docs.rs/", "parsers read in different ways"),
            ("http://0x7f.0.0.1/", "parsers read in different ways"),
            ("http://0x7f.1/", "parsers read in different ways"),
            ("http://0177.0.0.1/", "parsers read in different ways"),
            ("http://2130706433/", "parsers read in different ways"),
            ("http://127.1/", "parsers read in different ways"),
            ("http://127.0.0.1./", "parsers read in different ways"),
            (
                "http://[0:0:0:0:0:0:0:1]/",
                "parsers read in different ways",
            ),
            (
                "http://[::ffff:127.0.0.1]/",
                "parsers read in different ways",
            ),
            ("https://d%6fcs.rs/", "parsers read in different ways"),
            ("https://docs\u{3002}rs/", "parsers read in different ways"),
            ("https://d\u{43e}cs.rs/", "parsers read in different ways"),
            ("https://\u{ff44}ocs.rs/", "parsers read in different ways"),
            ("http://[::1/", "not an absolute URL"),
        ] {
            assert_unclear(set.contains_host_of(url), url, reason);
        }
    }

    #[test]
    fn schemes() {
        let set = SchemeSet::new(&["https", "WSS"]).unwrap();
        assert_eq!(set.contains_scheme_of("https://docs.rs/"), Judgement::Yes);
        assert_eq!(set.contains_scheme_of("HTTPS://docs.rs/"), Judgement::Yes);
        assert_eq!(set.contains_scheme_of("wss://docs.rs/"), Judgement::Yes);
        assert_eq!(set.contains_scheme_of("http://docs.rs/"), Judgement::No);
        assert_eq!(set.contains_scheme_of("file:///etc/passwd"), Judgement::No);
        assert_eq!(set.contains_scheme_of("javascript:alert(1)"), Judgement::No);
        assert_unclear(
            set.contains_scheme_of("docs.rs"),
            "docs.rs",
            "not an absolute URL",
        );
        assert_unclear(
            set.contains_scheme_of("https://docs.rs\\@x/"),
            "backslash",
            "backslash",
        );

        let files = SchemeSet::new(&["file"]).unwrap();
        assert_eq!(
            files.contains_scheme_of("file:///etc/passwd"),
            Judgement::Yes
        );
    }

    #[test]
    fn malformed_patterns_are_rejected() {
        for bad in [
            "",
            "https://docs.rs",
            "docs.rs/path",
            "docs.rs:443",
            "git*.com",
            "*.*.com",
            "*github.com",
            "Docs.RS/",
            "user@docs.rs",
            "caf\u{e9}.example",
            "0x7f.0.0.1",
            "a b",
        ] {
            assert!(HostSet::new(&[bad]).is_err(), "{bad:?} was accepted");
        }
        // Upper-case in a pattern is accepted and compared in lower-case.
        assert_eq!(
            hosts(&["Docs.RS"]).contains_host_of("https://docs.rs/"),
            Judgement::Yes
        );
        assert_eq!(
            hosts(&["xn--caf-dma.example"]).contains_host_of("https://xn--caf-dma.example/"),
            Judgement::Yes
        );
        let none: [&str; 0] = [];
        assert!(HostSet::new(&none).is_err());
        assert!(SchemeSet::new(&none).is_err());
        for bad in ["https://", "", "1http", "ht tp"] {
            assert!(SchemeSet::new(&[bad]).is_err(), "{bad:?} was accepted");
        }
    }
}
