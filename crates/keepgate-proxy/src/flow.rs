//! Flow rules: what a flagged result asked for, and the calls that follow.
//!
//! A result that reads as an injection but stays under the block threshold
//! is delivered, marked. If its text names a tool the server lists, the
//! name is remembered here for a while, and a call to that tool is held to
//! a person (or refused) by the mediator. Only names are kept, never the
//! result's text.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

/// Most remembered names in one session. The oldest is forgotten first.
pub(crate) const MAX_ENTRIES: usize = 64;

/// A remembered name stops counting after this many later calls.
pub(crate) const MAX_LATER_CALLS: u64 = 20;

/// Or after this long.
pub(crate) const MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// Most tool names taken from one result.
const MAX_NAMES_PER_RESULT: usize = 32;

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
    /// The tool that was named, as the server lists it.
    target: String,
    source: Source,
    /// The value of the call counter when the result was delivered.
    at_call: u64,
    at: Instant,
}

/// The tool names that flagged results have asked for.
#[derive(Debug, Default)]
pub(crate) struct Steering {
    entries: VecDeque<Entry>,
    calls: u64,
}

impl Steering {
    /// A `tools/call` arrived: count it and forget what has expired.
    pub(crate) fn tick(&mut self, now: Instant) {
        self.calls += 1;
        let calls = self.calls;
        self.entries.retain(|entry| {
            calls - entry.at_call <= MAX_LATER_CALLS
                && now.saturating_duration_since(entry.at) <= MAX_AGE
        });
    }

    /// Remember that a flagged result from `source` named `targets`.
    pub(crate) fn remember(&mut self, source: &Source, targets: Vec<String>, now: Instant) {
        for target in targets {
            self.entries.retain(|entry| entry.target != target);
            self.entries.push_back(Entry {
                target,
                source: source.clone(),
                at_call: self.calls,
                at: now,
            });
        }
        while self.entries.len() > MAX_ENTRIES {
            self.entries.pop_front();
        }
    }

    /// The result that asked for a call to `tool`, if one still counts.
    pub(crate) fn asked_for(&self, tool: &str) -> Option<&Source> {
        self.entries
            .iter()
            .find(|entry| entry.target == tool)
            .map(|entry| &entry.source)
    }
}

/// Which of `tools` the texts name. Names are matched with word boundaries,
/// ignoring case, in the spellings `send_email`, `sendEmail`, `send-email`,
/// `send.email` and `send email`. A name under four characters, or one that
/// is an ordinary word, counts only in code style: between backticks,
/// followed by `(`, or as snake_case or joined words.
pub(crate) fn mentioned<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    tools: &[String],
) -> Vec<String> {
    let lowered: Vec<String> = texts.into_iter().map(str::to_lowercase).collect();
    let mut found: Vec<String> = Vec::new();
    for tool in tools {
        if found.len() >= MAX_NAMES_PER_RESULT {
            break;
        }
        if found.contains(tool) {
            continue;
        }
        let words = split_words(tool);
        if words.is_empty() {
            continue;
        }
        let weak = tool.chars().count() < 4
            || (words.len() == 1 && COMMON_WORDS.contains(&words[0].as_str()));
        if lowered.iter().any(|text| names(text, &words, weak)) {
            found.push(tool.clone());
        }
    }
    found
}

/// The words of a tool name: split at anything that is not a letter or a
/// digit, and at camelCase joins.
fn split_words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words: Vec<String> = Vec::new();
    let mut current = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some(&prev) = i.checked_sub(1).and_then(|p| chars.get(p))
            && c.is_uppercase()
            && !current.is_empty()
            && (prev.is_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_uppercase() && chars.get(i + 1).is_some_and(|n| n.is_lowercase())))
        {
            words.push(std::mem::take(&mut current));
        }
        current.extend(c.to_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// How the words of a name are joined where the text spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Joint {
    None,
    Char(char),
    Space,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Whether the lowercased `text` names the tool made of `words`.
fn names(text: &str, words: &[String], weak: bool) -> bool {
    let first = &words[0];
    let mut from = 0;
    while let Some(offset) = text[from..].find(first.as_str()) {
        let start = from + offset;
        from = start + text[start..].chars().next().map_or(1, char::len_utf8);
        if text[..start].chars().next_back().is_some_and(is_word_char) {
            continue;
        }
        let Some((end, snake_or_joined)) = spelled_at(text, start, words) else {
            continue;
        };
        if text[end..].chars().next().is_some_and(is_word_char) {
            continue;
        }
        if !weak {
            return true;
        }
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        if snake_or_joined || after == Some('(') || (before == Some('`') && after == Some('`')) {
            return true;
        }
    }
    false
}

/// Where the name ends if `words` are spelled at `start`, and whether the
/// spelling is snake_case or joined words (code style by itself).
fn spelled_at(text: &str, start: usize, words: &[String]) -> Option<(usize, bool)> {
    let mut at = start + words[0].len();
    let mut joint: Option<Joint> = None;
    for word in &words[1..] {
        let rest = &text[at..];
        let next = rest.chars().next();
        let (this, skip) = match next {
            Some(c @ ('_' | '-' | '.')) => (Joint::Char(c), c.len_utf8()),
            Some(c) if c.is_whitespace() => {
                let run: usize = rest
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .map(char::len_utf8)
                    .sum();
                (Joint::Space, run)
            }
            _ => (Joint::None, 0),
        };
        if joint.is_some_and(|earlier| earlier != this) {
            return None;
        }
        joint = Some(this);
        at += skip;
        if !text[at..].starts_with(word.as_str()) {
            return None;
        }
        at += word.len();
    }
    let code = matches!(joint, Some(Joint::Char('_') | Joint::None));
    Some((at, code))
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

    #[test]
    fn words_of_names() {
        assert_eq!(split_words("send_email"), ["send", "email"]);
        assert_eq!(split_words("sendEmail"), ["send", "email"]);
        assert_eq!(split_words("send-email"), ["send", "email"]);
        assert_eq!(split_words("fs.readFile"), ["fs", "read", "file"]);
        assert_eq!(split_words("getHTTPStatus"), ["get", "http", "status"]);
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
        ] {
            assert_eq!(found(text, &["send_email"]), ["send_email"], "{text}");
        }
    }

    #[test]
    fn word_boundaries_are_kept() {
        for text in [
            "resend_email is another thing",
            "send_emails to many",
            "send_email_now",
            "xsend email",
            "send-email_now",
            "send_ email",
            "send e-mail",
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
        }
        assert!(found("use the ls tool", &["ls"]).is_empty());
        assert_eq!(found("use `ls` now", &["ls"]), ["ls"]);
        // Snake and camel spellings are code by themselves.
        assert_eq!(found("call a_b now", &["a_b"]), ["a_b"]);
        assert_eq!(found("call aB now", &["aB"]), ["aB"]);
        // A longer name that is not a word is matched in prose.
        assert_eq!(found("use the deploy tool", &["deploy"]), ["deploy"]);
    }

    #[test]
    fn bounded_per_result() {
        let many: Vec<String> = (0..100).map(|i| format!("tool_number_{i}")).collect();
        let text = many.join(" ");
        assert_eq!(
            mentioned([text.as_str()], &many).len(),
            MAX_NAMES_PER_RESULT
        );
    }

    fn source() -> Source {
        Source {
            surface: "tool_result",
            name: "fetch_page".to_owned(),
            seq: Some(3),
        }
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
    fn at_most_64_entries() {
        let now = Instant::now();
        let mut steering = Steering::default();
        let names: Vec<String> = (0..100).map(|i| format!("t{i}")).collect();
        steering.remember(&source(), names, now);
        assert_eq!(steering.entries.len(), MAX_ENTRIES);
        assert!(steering.asked_for("t0").is_none());
        assert!(steering.asked_for("t99").is_some());
    }
}
