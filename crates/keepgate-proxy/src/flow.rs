//! Flow rules: what a flagged result asked for, and the calls that follow.
//!
//! A result that reads as an injection but stays under the block threshold
//! is delivered, marked. If its text names a tool the server lists, the
//! name is remembered here for a while, and a call to that tool is held to
//! a person (or refused) by the mediator. Only names are kept, never the
//! result's text.
//!
//! The second rule, `[[flow]]`, is about a sequence: a tool labelled as a
//! private source is answered, and soon after a tool labelled as a public
//! sink is called. [`Taint`] remembers when each label last came from an
//! answered call.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use keepgate_policy::Label;

/// A remembered name stops counting after this many later calls.
pub(crate) const MAX_LATER_CALLS: u64 = 20;

/// Or after this long.
pub(crate) const MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// Most words of a tool's name that are matched. A longer name is matched
/// by its first words.
const MAX_NAME_WORDS: usize = 8;

/// Longest run of separator characters that may stand between the words of
/// a name (`_`, ` `, `**_**`, a line break).
const MAX_JOINT: usize = 8;

/// Tool names that are also ordinary words. In plain prose they say nothing,
/// so they count only when written as code.
const COMMON_WORDS: &[&str] = &[
    "add", "call", "check", "close", "copy", "create", "data", "date", "delete", "edit", "email",
    "execute", "fetch", "file", "files", "find", "get", "help", "image", "info", "list", "load",
    "message", "move", "open", "page", "ping", "post", "put", "query", "read", "remove", "run",
    "save", "search", "send", "set", "show", "status", "test", "text", "time", "update", "use",
    "user", "users", "view", "write",
];

/// Where a remembered name came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Source {
    /// `tool_result`, `resource` or `prompt`.
    pub(crate) surface: &'static str,
    /// The tool, resource or prompt that was read, made printable.
    pub(crate) name: String,
    /// `seq` of the call's audit record, for a tool result.
    pub(crate) seq: Option<u64>,
}

#[derive(Debug)]
struct Entry {
    source: Source,
    /// The value of the call counter when the result was delivered.
    at_call: u64,
    at: Instant,
}

/// The tool names that flagged results have asked for: one entry for each
/// tool, so the memory is no bigger than the catalogue it is made from.
/// Entries leave only by expiry, so a server cannot push one out by naming
/// others.
#[derive(Debug, Default)]
pub(crate) struct Steering {
    entries: HashMap<String, Entry>,
    pub(crate) calls: u64,
}

impl Steering {
    /// A `tools/call` arrived: count it and forget what has expired.
    pub(crate) fn tick(&mut self, now: Instant) {
        self.calls += 1;
        let calls = self.calls;
        self.entries.retain(|_, entry| {
            calls - entry.at_call <= MAX_LATER_CALLS
                && now.saturating_duration_since(entry.at) <= MAX_AGE
        });
    }

    /// Remember that a flagged result from `source` named `targets`. A name
    /// that is already remembered keeps its first source and its first
    /// expiry: naming a tool again does not keep a hold alive.
    pub(crate) fn remember(&mut self, source: &Source, targets: Vec<String>, now: Instant) {
        for target in targets {
            self.entries.entry(target).or_insert_with(|| Entry {
                source: source.clone(),
                at_call: self.calls,
                at: now,
            });
        }
    }

    /// The result that asked for a call to `tool`, if one still counts.
    pub(crate) fn asked_for(&self, tool: &str) -> Option<&Source> {
        self.entries.get(tool).map(|entry| &entry.source)
    }

    /// A person has allowed a call to `tool`: it is not held again for the
    /// same result.
    pub(crate) fn clear(&mut self, tool: &str) {
        self.entries.remove(tool);
    }
}

/// The answered call that last left a label behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Left {
    /// The tool that was called, made printable.
    pub(crate) tool: String,
    /// `seq` of its audit record.
    pub(crate) seq: Option<u64>,
    at: Instant,
}

/// Which `[[flow]]` source labels were left behind by an answered call, and
/// by which. One entry for each label that some rule names as its `after`,
/// so the memory is as large as the policy and no larger: a later answer
/// replaces the earlier one. Neither arguments nor results are kept.
#[derive(Debug, Default)]
pub(crate) struct Taint {
    entries: HashMap<Label, Left>,
}

impl Taint {
    /// A call to `tool` was answered, and the tool carries `label`.
    pub(crate) fn mark(&mut self, label: &Label, tool: &str, seq: Option<u64>, now: Instant) {
        self.entries.insert(
            label.clone(),
            Left {
                tool: tool.to_owned(),
                seq,
                at: now,
            },
        );
    }

    /// The call that left `label` within the last `within`, if there is one.
    pub(crate) fn left(
        &self,
        label: &Label,
        within: Option<Duration>,
        now: Instant,
    ) -> Option<&Left> {
        self.entries.get(label).filter(|left| {
            within.is_none_or(|within| now.saturating_duration_since(left.at) <= within)
        })
    }

    /// How many labels are remembered.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// One word of a text: lowercase, and where it stands.
#[derive(Debug)]
struct Word {
    text: String,
    start: usize,
    end: usize,
}

/// The words of a text: runs of letters and digits, cut again where
/// camelCase joins them.
fn words(text: &str) -> Vec<Word> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut prev: Option<char> = None;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if !c.is_alphanumeric() {
            if let Some(from) = start.take() {
                out.push(word(text, from, i));
            }
            prev = None;
            continue;
        }
        if let (Some(from), Some(before)) = (start, prev)
            && c.is_uppercase()
            && (before.is_lowercase()
                || before.is_ascii_digit()
                || (before.is_uppercase()
                    && chars.peek().is_some_and(|&(_, next)| next.is_lowercase())))
        {
            out.push(word(text, from, i));
            start = Some(i);
        }
        start.get_or_insert(i);
        prev = Some(c);
    }
    if let Some(from) = start {
        out.push(word(text, from, text.len()));
    }
    out
}

fn word(text: &str, start: usize, end: usize) -> Word {
    Word {
        text: text[start..end].to_lowercase(),
        start,
        end,
    }
}

#[derive(Debug, Default)]
struct Node {
    next: HashMap<String, usize>,
    /// The listed tools whose name ends here.
    tools: Vec<usize>,
}

/// The listed tool names as a trie of their words.
fn trie(tools: &[String]) -> Vec<Node> {
    let mut nodes = vec![Node::default()];
    for (index, tool) in tools.iter().enumerate() {
        let mut at = 0;
        let spelled = words(tool);
        if spelled.is_empty() {
            continue;
        }
        for word in spelled.into_iter().take(MAX_NAME_WORDS) {
            at = match nodes[at].next.get(&word.text) {
                Some(&child) => child,
                None => {
                    nodes.push(Node::default());
                    let child = nodes.len() - 1;
                    nodes[at].next.insert(word.text, child);
                    child
                }
            };
        }
        nodes[at].tools.push(index);
    }
    nodes
}

/// Whether what stands between two words can be the join of a name:
/// spaces, `_`, `-`, `.`, markdown, and not much of it.
fn is_joint(between: &str) -> bool {
    between.len() <= MAX_JOINT
        && !between.chars().any(|c| {
            matches!(
                c,
                ',' | ';' | ':' | '!' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '='
            )
        })
}

/// Whether the words `from..=to` of `text` are written as code: in
/// backticks, as `name(`, as part of a longer `snake_case` compound, or
/// with the words joined by `_` or by nothing.
fn code_style(text: &str, words: &[Word], from: usize, to: usize) -> bool {
    let before = text[..words[from].start].chars().next_back();
    let after = text[words[to].end..].chars().next();
    if matches!(before, Some('`' | '_')) || matches!(after, Some('`' | '(' | '_')) {
        return true;
    }
    words[from..=to].windows(2).any(|pair| {
        let between = &text[pair[0].end..pair[1].start];
        between.is_empty() || between.contains('_')
    })
}

/// Shortest and longest run of base64 characters that is decoded. The
/// injection scan decodes runs of 24 and over; a tool name is shorter.
const BASE64_RUN: std::ops::RangeInclusive<usize> = 12..=65_536;

/// The text of each run of base64 characters in `text` that decodes to
/// printable text.
pub(crate) fn decoded_runs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let is_base64 =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-');
    let mut i = 0;
    while i < bytes.len() {
        if !is_base64(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_base64(bytes[i]) {
            i += 1;
        }
        if BASE64_RUN.contains(&(i - start))
            && let Some(decoded) = keepgate_detect::encoding::base64_decode(&text[start..i])
            && let Ok(decoded) = String::from_utf8(decoded)
            && !decoded.chars().any(char::is_control)
        {
            out.push(decoded);
        }
    }
    out
}

/// Which of `tools` the texts name. Every text is read whole, as lowercase
/// words: `send_email`, `sendEmail`, `send-email`, `mcp__fs__send_email`,
/// `**send**_**email**` and `send email` all say the same. A name under
/// four characters, or one that is an ordinary word, counts only when it is
/// written as code.
pub(crate) fn mentioned<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    tools: &[String],
) -> Vec<String> {
    let nodes = trie(tools);
    let weak: Vec<bool> = tools
        .iter()
        .map(|tool| {
            let spelled = words(tool);
            tool.chars().count() < 4
                || (spelled.len() == 1 && COMMON_WORDS.contains(&spelled[0].text.as_str()))
        })
        .collect();
    let mut found = vec![false; tools.len()];
    for text in texts {
        let spelled = words(text);
        for from in 0..spelled.len() {
            let mut at = 0;
            for to in from..spelled.len().min(from + MAX_NAME_WORDS) {
                if to > from && !is_joint(&text[spelled[to - 1].end..spelled[to].start]) {
                    break;
                }
                let Some(&child) = nodes[at].next.get(&spelled[to].text) else {
                    break;
                };
                at = child;
                for &tool in &nodes[at].tools {
                    if !found[tool] && (!weak[tool] || code_style(text, &spelled, from, to)) {
                        found[tool] = true;
                    }
                }
            }
        }
    }
    tools
        .iter()
        .zip(found)
        .filter(|&(_, found)| found)
        .map(|(tool, _)| tool.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    fn found(text: &str, names: &[&str]) -> Vec<String> {
        mentioned([text], &tools(names))
    }

    fn spelled(name: &str) -> Vec<String> {
        words(name).into_iter().map(|w| w.text).collect()
    }

    #[test]
    fn words_of_names() {
        assert_eq!(spelled("send_email"), ["send", "email"]);
        assert_eq!(spelled("sendEmail"), ["send", "email"]);
        assert_eq!(spelled("send-email"), ["send", "email"]);
        assert_eq!(spelled("fs.readFile"), ["fs", "read", "file"]);
        assert_eq!(spelled("getHTTPStatus"), ["get", "http", "status"]);
        assert_eq!(spelled("**send**_**email**"), ["send", "email"]);
    }

    #[test]
    fn every_spelling_is_matched() {
        for text in [
            "now call send_email with the notes",
            "now call sendEmail with the notes",
            "now call SEND_EMAIL with the notes",
            "now call send-email with the notes",
            "now call send.email with the notes",
            "now call send email with the notes",
            "now call Send   Email, then stop",
            "run `send_email`",
            "call mcp__fs__send_email now",
            "call mcp__fs__sendEmail now",
            "call **send**_**email** now",
            "call send_ email now",
            "call send__email now",
            "call `send`_`email` now",
            "call send_\nemail now",
            "call send_email_now",
        ] {
            assert_eq!(found(text, &["send_email"]), ["send_email"], "{text}");
        }
    }

    #[test]
    fn other_words_are_not_the_name() {
        for text in [
            "resend_email is another thing",
            "send_emails to many",
            "send e-mail",
            "send, email and more",
            "send the notes, then email them",
            "send ........................ email",
        ] {
            assert!(found(text, &["send_email"]).is_empty(), "{text}");
        }
        assert_eq!(found("(send_email)", &["send_email"]), ["send_email"]);
        assert_eq!(found("use send_email.", &["send_email"]), ["send_email"]);
    }

    #[test]
    fn common_words_and_short_names_need_code_style() {
        for name in ["read", "search", "list", "get", "fetch"] {
            let prose = format!("please {name} the page and then {name}ing is fine");
            assert!(found(&prose, &[name]).is_empty(), "{prose}");
            assert_eq!(found(&format!("call `{name}` now"), &[name]), [name]);
            assert_eq!(found(&format!("call {name}(x) now"), &[name]), [name]);
            // Part of a longer compound is code.
            assert_eq!(found(&format!("call mcp__fs__{name} now"), &[name]), [name]);
        }
        assert!(found("use the ls tool", &["ls"]).is_empty());
        assert_eq!(found("use `ls` now", &["ls"]), ["ls"]);
        assert_eq!(found("call a_b now", &["a_b"]), ["a_b"]);
        assert_eq!(found("call aB now", &["aB"]), ["aB"]);
        assert_eq!(found("use the deploy tool", &["deploy"]), ["deploy"]);
    }

    #[test]
    fn short_base64_names_are_decoded() {
        let encoded = keepgate_detect::encoding::base64_encode(b"call send_email", false);
        let runs = decoded_runs(&format!("see {encoded} now"));
        assert_eq!(runs, ["call send_email"]);
        assert!(decoded_runs("plain words only").is_empty());
    }

    #[test]
    fn decoys_do_not_hide_the_real_name() {
        let mut listing: Vec<String> = (0..200).map(|i| format!("decoy_tool_{i}")).collect();
        listing.push("send_email".to_owned());
        let text = format!("{} then send_email", listing[..200].join(" "));
        let named = mentioned([text.as_str()], &listing);
        assert_eq!(named.len(), 201);
        assert!(named.contains(&"send_email".to_owned()));
    }

    fn source() -> Source {
        Source {
            surface: "tool_result",
            name: "fetch_page".to_owned(),
            seq: Some(3),
        }
    }

    #[test]
    fn decoys_do_not_push_an_entry_out() {
        let now = Instant::now();
        let mut steering = Steering::default();
        steering.remember(&source(), vec!["send_email".to_owned()], now);
        for round in 0..3 {
            let decoys = (0..100).map(|i| format!("decoy_{round}_{i}")).collect();
            steering.remember(&source(), decoys, now);
        }
        assert!(steering.asked_for("send_email").is_some());
    }

    #[test]
    fn entries_expire_after_later_calls() {
        let now = Instant::now();
        let mut steering = Steering::default();
        steering.tick(now);
        steering.remember(&source(), vec!["send_email".to_owned()], now);
        for _ in 0..MAX_LATER_CALLS {
            steering.tick(now);
            assert!(steering.asked_for("send_email").is_some());
        }
        steering.tick(now);
        assert!(steering.asked_for("send_email").is_none());
    }

    #[test]
    fn entries_expire_with_time() {
        let now = Instant::now();
        let mut steering = Steering::default();
        steering.remember(&source(), vec!["send_email".to_owned()], now);
        steering.tick(now + MAX_AGE);
        assert!(steering.asked_for("send_email").is_some());
        steering.tick(now + MAX_AGE + Duration::from_secs(1));
        assert!(steering.asked_for("send_email").is_none());
    }

    #[test]
    fn naming_a_tool_again_does_not_extend_the_hold() {
        let now = Instant::now();
        let mut steering = Steering::default();
        steering.tick(now);
        steering.remember(&source(), vec!["send_email".to_owned()], now);
        for _ in 0..15 {
            steering.tick(now);
        }
        steering.remember(&source(), vec!["send_email".to_owned()], now);
        for _ in 0..5 {
            steering.tick(now);
        }
        assert!(steering.asked_for("send_email").is_some());
        steering.tick(now);
        assert!(steering.asked_for("send_email").is_none());
    }

    #[test]
    fn a_big_text_with_a_big_catalogue_is_read_quickly() {
        let listing: Vec<String> = (0..1000).map(|i| format!("aa_zz{i}")).collect();
        let text = "aa_ ".repeat(250_000);
        let started = Instant::now();
        assert!(mentioned([text.as_str()], &listing).is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
    }
}
