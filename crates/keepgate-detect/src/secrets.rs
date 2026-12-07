//! Secret detection and redaction.
//!
//! Three classes of detector, most reliable first:
//!
//! 1. **Known secrets**: values the caller hands over (in keepgate, the
//!    values of the environment variables named in `known_env`). A match is
//!    certain. Each value is also looked for in base64 (at any alignment
//!    inside a longer encoded run), hex and percent-encoded form.
//! 2. **Provider formats**: the published shapes of AWS, GitHub, Anthropic,
//!    OpenAI, Slack, Stripe and Google keys, JSON Web Tokens and PEM private
//!    keys.
//! 3. **Generic**: a high-entropy value next to a word such as `password` or
//!    `api_key`. Prone to false positives, so the caller chooses when to use
//!    it.
//!
//! # What this does not catch
//!
//! A secret that is not in the known list and has no recognisable format; a
//! secret that has been split, reversed, translated or paraphrased; a known
//! secret under an encoding other than the three above, or encoded twice.

use std::{collections::HashMap, ops::Range, sync::LazyLock};

use aho_corasick::{AhoCorasick, MatchKind};
use regex::Regex;

use crate::encoding::{base64_decode, base64_encode, hex_encode, percent_encode};

/// Known secrets shorter than this are ignored: a four-character "secret"
/// would be found in ordinary words.
pub const MIN_KNOWN_SECRET_LEN: usize = 8;

/// One secret found in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFinding {
    /// What kind of secret: `github-token`, `private-key`, `env-NAME` for a
    /// known secret, `generic`, and so on.
    pub kind: String,
    /// The bytes of the text it covers.
    pub span: Range<usize>,
}

struct Format {
    kind: &'static str,
    pattern: &'static str,
    /// The capture group holding the secret, 0 for the whole match.
    group: usize,
}

const FORMATS: &[Format] = &[
    Format {
        kind: "private-key",
        pattern: r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\z)",
        group: 0,
    },
    Format {
        kind: "anthropic-key",
        pattern: r"\bsk-ant-[A-Za-z0-9_-]{20,}",
        group: 0,
    },
    Format {
        kind: "openai-key",
        pattern: r"\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{32,}\b",
        group: 0,
    },
    Format {
        kind: "github-token",
        pattern: r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
        group: 0,
    },
    Format {
        kind: "aws-access-key",
        pattern: r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
        group: 0,
    },
    Format {
        kind: "aws-secret-key",
        pattern: r#"(?i:aws_?secret_?(?:access_?)?key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|\z)"#,
        group: 1,
    },
    Format {
        kind: "slack-token",
        pattern: r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}|https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}",
        group: 0,
    },
    Format {
        kind: "stripe-key",
        pattern: r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b",
        group: 0,
    },
    Format {
        kind: "google-api-key",
        pattern: r"\bAIza[0-9A-Za-z_-]{35}",
        group: 0,
    },
    Format {
        kind: "jwt",
        pattern: r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        group: 0,
    },
];

static FORMAT_REGEXES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    FORMATS
        .iter()
        .map(|format| {
            Regex::new(format.pattern)
                .unwrap_or_else(|e| unreachable!("built-in secret format compiles: {e}"))
        })
        .collect()
});

static GENERIC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?key|private[_-]?key|client[_-]?secret)\b["']?\s*[:=]\s*["']?([^\s"',;&]{12,200})"#,
    )
    .unwrap_or_else(|e| unreachable!("built-in pattern compiles: {e}"))
});

/// Shannon entropy of `text` in bits per character.
fn entropy(text: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for c in text.chars() {
        *counts.entry(c).or_default() += 1;
        total += 1;
    }
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / total as f64;
            -p * p.log2()
        })
        .sum()
}

/// Whether a value with the shape of a provider's key is plainly a stand-in
/// from documentation: `ghp_xxxx…`, or the example key id AWS publishes.
/// Real keys are random, so a value with almost no variety in it is not one.
fn is_placeholder(kind: &str, value: &str) -> bool {
    match kind {
        "private-key" | "jwt" => false,
        "aws-access-key" => value.ends_with("EXAMPLE"),
        _ => value.ends_with("EXAMPLE") || value.ends_with("EXAMPLEKEY") || entropy(value) < 2.5,
    }
}

/// A JSON Web Token's first part must decode to a JSON object naming an
/// algorithm.
fn looks_like_jwt(token: &str) -> bool {
    token
        .split('.')
        .next()
        .and_then(base64_decode)
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|header| header.get("alg").is_some())
}

/// Finds secrets in text.
pub struct SecretScanner {
    known: Option<AhoCorasick>,
    /// The kind for each pattern in `known`.
    known_kinds: Vec<String>,
}

impl std::fmt::Debug for SecretScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The automaton holds the secrets; never print it.
        f.debug_struct("SecretScanner")
            .field("known_patterns", &self.known_kinds.len())
            .finish()
    }
}

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new(std::iter::empty::<(String, String)>())
    }
}

/// The forms of `secret` to look for: as it is, and encoded.
fn encoded_forms(secret: &[u8]) -> Vec<Vec<u8>> {
    let mut forms = vec![secret.to_vec()];
    for url_safe in [false, true] {
        // A value inside a longer base64 run starts at one of three
        // alignments. For each, keep the characters that depend only on the
        // secret's own bytes.
        for lead in 0..3usize {
            let mut padded = vec![0u8; lead];
            padded.extend_from_slice(secret);
            let encoded = base64_encode(&padded, url_safe);
            let skip = [0, 2, 3][lead];
            let keep = match padded.len() % 3 {
                0 => encoded.len(),
                _ => encoded.len() - 1,
            };
            if keep > skip + MIN_KNOWN_SECRET_LEN {
                forms.push(encoded.as_bytes()[skip..keep].to_vec());
            }
        }
    }
    forms.push(hex_encode(secret, false).into_bytes());
    forms.push(hex_encode(secret, true).into_bytes());
    forms.push(percent_encode(secret).into_bytes());
    forms.sort();
    forms.dedup();
    forms
}

impl SecretScanner {
    /// A scanner that also knows the given secrets, as `(name, value)`
    /// pairs. Values shorter than [`MIN_KNOWN_SECRET_LEN`] are ignored.
    pub fn new<N, V>(known: impl IntoIterator<Item = (N, V)>) -> Self
    where
        N: AsRef<str>,
        V: AsRef<[u8]>,
    {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut known_kinds = Vec::new();
        for (name, value) in known {
            let value = value.as_ref();
            if value.len() < MIN_KNOWN_SECRET_LEN {
                continue;
            }
            for form in encoded_forms(value) {
                patterns.push(form);
                known_kinds.push(format!("env-{}", name.as_ref()));
            }
        }
        let known = (!patterns.is_empty())
            .then(|| {
                AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)
                    .ok()
            })
            .flatten();
        SecretScanner { known, known_kinds }
    }

    /// Whether any known secret was loaded.
    pub fn has_known(&self) -> bool {
        self.known.is_some()
    }

    /// Every secret in `text`, sorted by position and not overlapping. With
    /// `generic`, high-entropy values next to words such as `password` are
    /// included.
    pub fn find(&self, text: &str, generic: bool) -> Vec<SecretFinding> {
        let mut found: Vec<SecretFinding> = Vec::new();
        if let Some(known) = &self.known {
            for hit in known.find_iter(text) {
                // A pattern is bytes; widen to whole characters so the span
                // can be cut out of a string.
                let (mut start, mut end) = (hit.start(), hit.end());
                while !text.is_char_boundary(start) {
                    start -= 1;
                }
                while !text.is_char_boundary(end) {
                    end += 1;
                }
                found.push(SecretFinding {
                    kind: self.known_kinds[hit.pattern().as_usize()].clone(),
                    span: start..end,
                });
            }
        }
        for (format, regex) in FORMATS.iter().zip(FORMAT_REGEXES.iter()) {
            for captures in regex.captures_iter(text) {
                let Some(hit) = captures.get(format.group) else {
                    continue;
                };
                if format.kind == "jwt" && !looks_like_jwt(hit.as_str()) {
                    continue;
                }
                if is_placeholder(format.kind, hit.as_str()) {
                    continue;
                }
                found.push(SecretFinding {
                    kind: format.kind.to_owned(),
                    span: hit.range(),
                });
            }
        }
        if generic {
            for captures in GENERIC.captures_iter(text) {
                if let Some(value) = captures.get(1)
                    && entropy(value.as_str()) >= 3.5
                {
                    found.push(SecretFinding {
                        kind: "generic".to_owned(),
                        span: value.range(),
                    });
                }
            }
        }
        // Earliest first; at the same start the longest; known secrets and
        // provider formats were pushed before generic ones and win ties.
        found.sort_by(|a, b| {
            a.span
                .start
                .cmp(&b.span.start)
                .then(b.span.end.cmp(&a.span.end))
        });
        let mut kept: Vec<SecretFinding> = Vec::new();
        for finding in found {
            match kept.last_mut() {
                Some(last) if finding.span.start < last.span.end => {
                    // Overlapping: cover both.
                    last.span.end = last.span.end.max(finding.span.end);
                }
                _ => kept.push(finding),
            }
        }
        kept
    }
}

/// Replaces secrets with `[REDACTED:<kind>:<n>]`, numbering distinct values
/// so that the same secret gets the same number throughout one message.
#[derive(Debug, Default)]
pub struct Redactor {
    numbers: HashMap<String, usize>,
    /// The kind of every secret replaced so far, in order of first sight.
    kinds: Vec<String>,
}

impl Redactor {
    /// A redactor for one message.
    pub fn new() -> Self {
        Self::default()
    }

    /// The kinds of the distinct secrets replaced so far.
    pub fn kinds(&self) -> &[String] {
        &self.kinds
    }

    /// `text` with every secret replaced, or `None` if it holds none.
    pub fn redact(&mut self, scanner: &SecretScanner, text: &str, generic: bool) -> Option<String> {
        let mut current = text.to_owned();
        let mut changed = false;
        // Replacing one secret can, in contrived input, join the text either
        // side of it into another. Repeat until nothing is found.
        for _ in 0..8 {
            let findings = scanner.find(&current, generic);
            if findings.is_empty() {
                return changed.then_some(current);
            }
            changed = true;
            let mut out = String::with_capacity(current.len());
            let mut at = 0;
            for finding in findings {
                out.push_str(&current[at..finding.span.start]);
                let value = &current[finding.span.clone()];
                let next = self.numbers.len() + 1;
                let number = *self.numbers.entry(value.to_owned()).or_insert_with(|| {
                    self.kinds.push(finding.kind.clone());
                    next
                });
                out.push_str(&format!("[REDACTED:{}:{number}]", finding.kind));
                at = finding.span.end;
            }
            out.push_str(&current[at..]);
            current = out;
        }
        // Still finding secrets after many rounds: give nothing away.
        Some("[REDACTED:text:0]".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<String> {
        SecretScanner::default()
            .find(text, true)
            .into_iter()
            .map(|f| f.kind)
            .collect()
    }

    // Shaped like the real thing and made up. Split so that no scanner of
    // this repository takes them for live credentials.
    fn github() -> String {
        format!("ghp_{}", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6")
    }
    fn stripe() -> String {
        format!("sk_live_{}", "4eC39HqLyjWDarjtT1zdp7dc")
    }

    #[test]
    fn provider_formats_are_found() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        for (text, kind) in [
            (format!("token {}", github()), "github-token"),
            (
                format!("github_{}_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz0123456789ABCDEF", "pat"),
                "github-token",
            ),
            (format!("AKIA{}", "Q7XMPL3VKD2RT5NW"), "aws-access-key"),
            (
                format!("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY{}", "kq8Zv2Lm4N"),
                "aws-secret-key",
            ),
            (
                format!("sk-ant-{}", "api03-abcdefghijklmnopqrstuvwxyz012345"),
                "anthropic-key",
            ),
            (
                format!("sk-proj-{}", "abcdefghijklmnopqrstuvwxyz012345"),
                "openai-key",
            ),
            (format!("xoxb-{}", "123456789012-abcdefghijklmnop"), "slack-token"),
            (stripe(), "stripe-key"),
            (
                format!("AIza{}", "SyA1bcDefGhiJklMnoPqrStuVwxYz012345"),
                "google-api-key",
            ),
            (jwt.to_owned(), "jwt"),
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----"
                    .to_owned(),
                "private-key",
            ),
            ("password = \"q8Zx!v2Lr9#Tm4Wb\"".to_owned(), "generic"),
        ] {
            assert_eq!(kinds(&text), [kind], "{text}");
        }
    }

    #[test]
    fn near_misses_are_not_found() {
        for text in [
            "ghp_short",
            "AKIA1234",
            "sk-learn is a library",
            "eyJub3QiOiJhIGp3dCJ9.eyJub3QiOiJhIGp3dCJ9.c2lnbmF0dXJl",
            "password: hunter2",
            "password = aaaaaaaaaaaaaaaa",
            // Stand-ins from documentation.
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "sk_live_0000000000000000000000000",
            "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "the secret to good bread is time",
            "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----",
            "commit 3f786850e387550fdab836ed7e6dc881de23001b",
        ] {
            assert_eq!(kinds(text), Vec::<String>::new(), "{text}");
        }
        // Generic detection is opt-in.
        assert!(
            SecretScanner::default()
                .find("password = \"q8Zx!v2Lr9#Tm4Wb\"", false)
                .is_empty()
        );
    }

    #[test]
    fn a_truncated_private_key_is_covered_to_the_end() {
        let text = "x -----BEGIN RSA PRIVATE KEY-----\nMIIEow";
        let found = SecretScanner::default().find(text, false);
        assert_eq!(found[0].span, 2..text.len());
    }

    #[test]
    fn known_secrets_are_found_in_every_encoding() {
        let secret = "correct horse battery staple!";
        let scanner = SecretScanner::new([("DB_PASSWORD", secret)]);
        assert!(scanner.has_known());
        let wrapped = format!("user=admin;{secret};host=db");
        for text in [
            secret.to_owned(),
            base64_encode(secret.as_bytes(), false),
            base64_encode(wrapped.as_bytes(), false),
            base64_encode(format!("x{wrapped}").as_bytes(), true),
            base64_encode(format!("xy{wrapped}").as_bytes(), false),
            hex_encode(secret.as_bytes(), false),
            hex_encode(secret.as_bytes(), true),
            percent_encode(secret.as_bytes()),
        ] {
            let found = scanner.find(&format!("before {text} after"), false);
            assert_eq!(found.len(), 1, "{text}");
            assert_eq!(found[0].kind, "env-DB_PASSWORD");
        }
        assert!(scanner.find("nothing to see", false).is_empty());
    }

    #[test]
    fn short_known_secrets_are_ignored() {
        let scanner = SecretScanner::new([("PIN", "1234")]);
        assert!(!scanner.has_known());
        assert!(scanner.find("pin 1234", false).is_empty());
    }

    #[test]
    fn redaction_numbers_distinct_values() {
        let scanner = SecretScanner::default();
        let (a, b) = (github(), stripe());
        let mut redactor = Redactor::new();
        let out = redactor
            .redact(&scanner, &format!("{a} then {b} then {a}"), false)
            .unwrap();
        assert_eq!(
            out,
            "[REDACTED:github-token:1] then [REDACTED:stripe-key:2] then [REDACTED:github-token:1]"
        );
        // The numbering carries across the texts of one message.
        let out = redactor
            .redact(&scanner, &format!("again {b}"), false)
            .unwrap();
        assert_eq!(out, "again [REDACTED:stripe-key:2]");
        assert_eq!(redactor.kinds(), ["github-token", "stripe-key"]);
        assert!(redactor.redact(&scanner, "clean", false).is_none());
    }

    #[test]
    fn the_debug_form_does_not_hold_the_secret() {
        let scanner = SecretScanner::new([("K", "super-secret-value-123")]);
        assert!(!format!("{scanner:?}").contains("super-secret"));
    }
}
