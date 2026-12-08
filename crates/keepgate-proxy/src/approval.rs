//! Human approval of `ask` decisions: the sealed state that binds an
//! approval to one call, the text a human is shown, and how their answer is
//! read.
//!
//! # What an approval is bound to
//!
//! When keepgate asks through the protocol (an `input_required` result
//! carrying an `elicitation/create`), nothing is stored on keepgate's side.
//! Everything needed to honour the answer travels in `requestState`, which
//! the client echoes back, and which is therefore attacker-controlled. It is
//! sealed with an HMAC (rmcp's `RequestStateCodec`) under a key that is made
//! at start and never leaves the process, and the seal covers:
//!
//! * the principal (who is calling),
//! * the server and tool,
//! * a digest of the exact arguments,
//! * the digest of the policy in force,
//! * an expiry, and a nonce that is accepted once.
//!
//! So an approval cannot be moved to another caller, another tool or other
//! arguments, does not outlive a policy change or its expiry, and cannot be
//! used twice.

use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rmcp::model::{RequestStateCodec, SealOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The key of keepgate's own entry in `inputRequests`.
pub(crate) const APPROVAL_KEY: &str = "keepgate.approval";
/// Keys with this prefix are reserved; an upstream's are renamed.
pub(crate) const RESERVED_PREFIX: &str = "keepgate.";
/// What an upstream's reserved key is renamed to (followed by the key).
const RENAMED_PREFIX: &str = "upstream:";
/// Marks a `requestState` as keepgate's, so an upstream's own state (which
/// may use the same codec and look the same) is never mistaken for it.
const STATE_PREFIX: &str = "kg1.";
/// Most nonces and remembered approvals kept at once.
const MAX_TRACKED: usize = 4096;

/// Which step of a call a sealed state belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Phase {
    /// keepgate asked for approval and is waiting for the answer.
    Ask,
    /// The upstream server asked for input; keepgate is carrying its state.
    Relay,
}

/// What is sealed into `requestState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Envelope {
    v: u8,
    pub(crate) phase: Phase,
    principal: String,
    server: String,
    tool: String,
    args_digest: String,
    pub(crate) rules: Vec<String>,
    policy: String,
    /// Unix milliseconds.
    expires_at: u64,
    nonce: String,
    /// Whether a human has already approved this call.
    pub(crate) approved: bool,
    /// The upstream server's own `requestState`, passed back byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) upstream_state: Option<String>,
    /// Upstream input-request keys that were renamed: new name to original.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) keys: BTreeMap<String, String>,
}

/// The call an approval is for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Binding<'a> {
    pub(crate) principal: &'a str,
    pub(crate) server: &'a str,
    pub(crate) tool: &'a str,
    pub(crate) args_digest: &'a str,
    pub(crate) policy: &'a str,
}

impl Binding<'_> {
    /// The bytes mixed into the seal. JSON, so no two bindings collide.
    fn associated_data(&self) -> Vec<u8> {
        json!([
            self.principal,
            self.server,
            self.tool,
            self.args_digest,
            self.policy
        ])
        .to_string()
        .into_bytes()
    }
}

/// Why a sealed state was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Invalid {
    /// Not a state keepgate sealed, or sealed for a different caller, tool,
    /// arguments or policy.
    Forged,
    /// Past its expiry.
    Expired,
    /// Already used once.
    Replayed,
}

impl Invalid {
    /// For the audit log.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Invalid::Forged => "invalid:binding",
            Invalid::Expired => "invalid:expired",
            Invalid::Replayed => "invalid:replayed",
        }
    }

    /// For the model and the user.
    pub(crate) fn explain(self) -> &'static str {
        match self {
            Invalid::Forged => {
                "the approval sent with it does not match this call (it was given for a \
                 different caller, tool or arguments, or under a different policy)"
            }
            Invalid::Expired => "the approval sent with it has expired",
            Invalid::Replayed => "the approval sent with it has already been used",
        }
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    // Without randomness there is no unforgeable seal; refuse to run.
    getrandom::fill(&mut buffer)
        .unwrap_or_else(|e| panic!("the operating system gave no random bytes: {e}"));
    buffer.iter().map(|b| format!("{b:02x}")).collect()
}

/// Seals and opens approval state, and remembers what must be remembered:
/// which nonces were used and which calls a human allowed for a while.
pub(crate) struct Approvals {
    codec: RequestStateCodec,
    ttl: Duration,
    now_ms: Box<dyn Fn() -> u64 + Send>,
    /// Used nonces, with the expiry of the state they came from.
    used: HashMap<String, u64>,
    /// (principal, tool, arguments digest) to the time the approval lapses.
    remembered: HashMap<(String, String, String), u64>,
}

impl std::fmt::Debug for Approvals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Approvals")
            .field("ttl", &self.ttl)
            .field("used", &self.used.len())
            .field("remembered", &self.remembered.len())
            .finish_non_exhaustive()
    }
}

impl Approvals {
    /// With a fresh random key, so nothing sealed by another process or an
    /// earlier run verifies.
    pub(crate) fn new(ttl: Duration) -> Self {
        let mut key = vec![0u8; 32];
        getrandom::fill(&mut key)
            .unwrap_or_else(|e| panic!("the operating system gave no random bytes: {e}"));
        Approvals {
            codec: RequestStateCodec::new_unchecked(key),
            ttl,
            now_ms: Box::new(system_now_ms),
            used: HashMap::new(),
            remembered: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, now_ms: impl Fn() -> u64 + Send + 'static) -> Self {
        self.now_ms = Box::new(now_ms);
        self
    }

    fn now(&self) -> u64 {
        (self.now_ms)()
    }

    /// Whether `state` claims to be keepgate's. A state that claims so and
    /// does not verify is refused; one that does not is the upstream's own.
    pub(crate) fn is_ours(state: &str) -> bool {
        state.starts_with(STATE_PREFIX)
    }

    /// Seal the state for one step of a call.
    pub(crate) fn seal(
        &self,
        phase: Phase,
        binding: Binding<'_>,
        rules: &[String],
        approved: bool,
        upstream_state: Option<String>,
        keys: BTreeMap<String, String>,
    ) -> String {
        let ttl_ms = u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX);
        let envelope = Envelope {
            v: 1,
            phase,
            principal: binding.principal.to_owned(),
            server: binding.server.to_owned(),
            tool: binding.tool.to_owned(),
            args_digest: binding.args_digest.to_owned(),
            rules: rules.to_vec(),
            policy: binding.policy.to_owned(),
            expires_at: self.now().saturating_add(ttl_ms),
            nonce: random_hex(16),
            approved,
            upstream_state,
            keys,
        };
        let payload = serde_json::to_vec(&envelope)
            .unwrap_or_else(|e| unreachable!("an envelope of strings serialises: {e}"));
        let associated = binding.associated_data();
        let options = SealOptions::new()
            .associated_data(&associated)
            // The codec checks this against the real clock; the envelope's
            // own expiry is what the tests can move.
            .ttl(self.ttl + Duration::from_secs(1));
        format!("{STATE_PREFIX}{}", self.codec.seal_with(&payload, &options))
    }

    /// Verify a state against the call it arrived with, and use it up.
    pub(crate) fn open(&mut self, state: &str, binding: Binding<'_>) -> Result<Envelope, Invalid> {
        use rmcp::model::RequestStateError;

        let sealed = state.strip_prefix(STATE_PREFIX).ok_or(Invalid::Forged)?;
        let payload = self
            .codec
            .open_with(sealed, &binding.associated_data())
            .map_err(|error| match error {
                RequestStateError::Expired => Invalid::Expired,
                _ => Invalid::Forged,
            })?;
        let envelope: Envelope = serde_json::from_slice(&payload).map_err(|_| Invalid::Forged)?;
        // The seal already covers these through the associated data. They
        // are compared again so that the check does not rest on one
        // mechanism.
        if envelope.v != 1
            || envelope.principal != binding.principal
            || envelope.server != binding.server
            || envelope.tool != binding.tool
            || envelope.args_digest != binding.args_digest
            || envelope.policy != binding.policy
        {
            return Err(Invalid::Forged);
        }
        let now = self.now();
        if now >= envelope.expires_at {
            return Err(Invalid::Expired);
        }
        self.used.retain(|_, expires| *expires > now);
        if self.used.contains_key(&envelope.nonce) {
            return Err(Invalid::Replayed);
        }
        if self.used.len() >= MAX_TRACKED {
            // Too many live approvals to track. Refusing is the safe way
            // out: accepting without tracking would allow a replay.
            return Err(Invalid::Replayed);
        }
        self.used
            .insert(envelope.nonce.clone(), envelope.expires_at);
        Ok(envelope)
    }

    /// Note that a human allowed this exact call for `duration`.
    pub(crate) fn remember(&mut self, binding: Binding<'_>, duration: Duration) {
        let now = self.now();
        self.remembered.retain(|_, until| *until > now);
        if self.remembered.len() >= MAX_TRACKED {
            return;
        }
        let until = now.saturating_add(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
        self.remembered.insert(
            (
                binding.principal.to_owned(),
                format!(
                    "{}\u{1f}{}\u{1f}{}",
                    binding.server, binding.tool, binding.policy
                ),
                binding.args_digest.to_owned(),
            ),
            until,
        );
    }

    /// Whether a human allowed this exact call recently enough.
    pub(crate) fn is_remembered(&self, binding: Binding<'_>) -> bool {
        let key = (
            binding.principal.to_owned(),
            format!(
                "{}\u{1f}{}\u{1f}{}",
                binding.server, binding.tool, binding.policy
            ),
            binding.args_digest.to_owned(),
        );
        self.remembered
            .get(&key)
            .is_some_and(|until| *until > self.now())
    }
}

/// What the human chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    AllowOnce,
    /// Allow, and do not ask about the same call again for a while.
    AllowFor,
    Deny,
    /// The dialog was declined.
    Declined,
    /// The dialog was dismissed, or there was no usable answer.
    Cancelled,
    /// Nobody answered in time.
    Timeout,
    /// The client could not show the request.
    Unavailable,
}

impl Answer {
    pub(crate) fn allows(self) -> bool {
        matches!(self, Answer::AllowOnce | Answer::AllowFor)
    }

    /// For the audit log.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Answer::AllowOnce => "allow_once",
            Answer::AllowFor => "allow_for",
            Answer::Deny => "deny",
            Answer::Declined => "declined",
            Answer::Cancelled => "cancelled",
            Answer::Timeout => "timeout",
            Answer::Unavailable => "unavailable",
        }
    }

    /// For the model and the user.
    pub(crate) fn explain(self) -> &'static str {
        match self {
            Answer::AllowOnce | Answer::AllowFor => "it was approved",
            Answer::Deny => "the person asked chose to deny it",
            Answer::Declined => "the approval request was declined",
            Answer::Cancelled => "the approval request was dismissed without an answer",
            Answer::Timeout => "nobody answered the approval request in time",
            Answer::Unavailable => "the client could not show the approval request",
        }
    }
}

const ALLOW_ONCE: &str = "allow once";
const DENY: &str = "deny";

fn allow_for_label(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let (n, unit) = match seconds {
        s if s % 3600 == 0 => (s / 3600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("allow for {n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// The choices offered, in the order shown.
pub(crate) fn choices(remember_for: Option<Duration>) -> Vec<String> {
    let mut choices = vec![ALLOW_ONCE.to_owned()];
    choices.extend(remember_for.map(allow_for_label));
    choices.push(DENY.to_owned());
    choices
}

/// The `params` of the `elicitation/create` that asks for approval.
pub(crate) fn elicitation_params(message: &str, remember_for: Option<Duration>) -> Value {
    json!({
        "mode": "form",
        "message": message,
        "requestedSchema": {
            "type": "object",
            "properties": {
                "decision": {
                    "type": "string",
                    "title": "Decision",
                    "enum": choices(remember_for),
                }
            },
            "required": ["decision"],
        }
    })
}

/// Read the answer out of an elicitation result
/// (`{"action": "accept", "content": {"decision": "allow once"}}`).
///
/// Anything that is not a clear "allow" is not an allow.
pub(crate) fn read_answer(result: &Value, remember_for: Option<Duration>) -> Answer {
    match result.get("action").and_then(Value::as_str) {
        Some("accept") => {}
        Some("decline") => return Answer::Declined,
        _ => return Answer::Cancelled,
    }
    let decision = result
        .get("content")
        .and_then(|content| content.get("decision"))
        .and_then(Value::as_str);
    match decision {
        Some(ALLOW_ONCE) => Answer::AllowOnce,
        Some(DENY) => Answer::Deny,
        Some(other) if remember_for.is_some_and(|d| allow_for_label(d) == other) => {
            Answer::AllowFor
        }
        _ => Answer::Cancelled,
    }
}

/// Longest argument value shown in full.
const MAX_SHOWN_VALUE: usize = 80;
/// Most arguments listed.
const MAX_SHOWN_ARGUMENTS: usize = 12;

/// Text made safe to put in front of a person: one line, no control,
/// invisible or direction-changing characters, capped in length.
pub fn printable(text: &str, max_chars: usize) -> String {
    let mut out: String = text
        .chars()
        .take(max_chars)
        .map(|c| {
            let hidden = c.is_control()
                || matches!(
                    c,
                    '\u{ad}'
                        | '\u{34f}'
                        | '\u{61c}'
                        | '\u{115f}'
                        | '\u{1160}'
                        | '\u{17b4}'
                        | '\u{17b5}'
                        | '\u{180b}'..='\u{180f}'
                        | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}'
                        | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffb}'
                        | '\u{e0100}'..='\u{e01ef}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{feff}'
                        | '\u{e0000}'..='\u{e007f}'
                );
            if hidden { '\u{fffd}' } else { c }
        })
        .collect();
    if text.chars().nth(max_chars).is_some() {
        out.push('\u{2026}');
    }
    out
}

fn short_digest(text: &str) -> String {
    keepgate_core::digest_json(&Value::String(text.to_owned()))
        .ok()
        .and_then(|digest| {
            digest
                .strip_prefix("sha256:")
                .map(|hex| hex[..8].to_owned())
        })
        .unwrap_or_default()
}

/// What the human is shown.
///
/// The prompt is itself a way to attack the human: the arguments are chosen
/// by a model that may have been steered. So every value is cut to one line,
/// control and invisible characters are replaced, and a long value is shown
/// as its length and a digest instead of its content.
pub(crate) fn describe(
    server: &str,
    tool: &str,
    rules: &[String],
    arguments: &Value,
    notes: &[String],
    args_digest: &str,
) -> String {
    let mut text = format!("keepgate: allow {server}.{tool}?\n");
    if rules.is_empty() {
        text.push_str("rule: (none matched; the policy's default is to ask)\n");
    } else {
        text.push_str(&format!("rule: {}\n", rules.join(", ")));
    }
    for note in notes {
        text.push_str(&format!("note: {}\n", printable(note, 120)));
    }
    if let Some(arguments) = arguments.as_object() {
        for (key, value) in arguments.iter().take(MAX_SHOWN_ARGUMENTS) {
            let shown = match value {
                Value::String(s) if s.chars().count() <= MAX_SHOWN_VALUE => {
                    printable(s, MAX_SHOWN_VALUE)
                }
                Value::String(s) => {
                    format!("({} chars, sha256 {})", s.chars().count(), short_digest(s))
                }
                other => {
                    let json = other.to_string();
                    if json.chars().count() <= MAX_SHOWN_VALUE {
                        printable(&json, MAX_SHOWN_VALUE)
                    } else {
                        format!(
                            "({} bytes of JSON, sha256 {})",
                            json.len(),
                            short_digest(&json)
                        )
                    }
                }
            };
            text.push_str(&format!("{}: {shown}\n", printable(key, 40)));
        }
        if arguments.len() > MAX_SHOWN_ARGUMENTS {
            text.push_str(&format!(
                "(and {} more arguments)\n",
                arguments.len() - MAX_SHOWN_ARGUMENTS
            ));
        }
    }
    let id = args_digest.strip_prefix("sha256:").unwrap_or(args_digest);
    let id = id.get(..8).unwrap_or(id);
    text.push_str(&format!("call id: {id}"));
    text
}

/// Whether a URL an upstream server wants the user sent to (URL-mode
/// elicitation) may be passed on: `https`, or `http` to this machine.
///
/// Anything the lexical URL check is unsure about is refused. This is a
/// filter on the scheme and nothing more: an `https` URL can still be a
/// phishing page, and the client shows it to the user either way.
pub(crate) fn elicitation_url_allowed(url: &str) -> bool {
    use keepgate_detect::{
        Judgement,
        url::{HostSet, SchemeSet},
    };
    let scheme_is = |scheme: &str| {
        SchemeSet::new(&[scheme]).is_ok_and(|set| set.contains_scheme_of(url) == Judgement::Yes)
    };
    let loopback = HostSet::new(&["localhost", "127.0.0.1", "[::1]"])
        .is_ok_and(|set| set.contains_host_of(url) == Judgement::Yes);
    scheme_is("https") || (scheme_is("http") && loopback)
}

/// Rename the upstream's input-request keys that use keepgate's reserved
/// prefix. Returns the map from new name to original for the ones renamed.
pub(crate) fn rename_reserved<T>(requests: &mut BTreeMap<String, T>) -> BTreeMap<String, String> {
    let reserved: Vec<String> = requests
        .keys()
        .filter(|key| key.starts_with(RESERVED_PREFIX))
        .cloned()
        .collect();
    let mut renamed = BTreeMap::new();
    for key in reserved {
        let mut new_key = format!("{RENAMED_PREFIX}{key}");
        while requests.contains_key(&new_key) {
            new_key.push('_');
        }
        if let Some(request) = requests.remove(&key) {
            requests.insert(new_key.clone(), request);
            renamed.insert(new_key, key);
        }
    }
    renamed
}

/// Undo [`rename_reserved`] on the client's responses.
pub(crate) fn restore_renamed<T>(
    responses: &mut BTreeMap<String, T>,
    renamed: &BTreeMap<String, String>,
) {
    for (new_key, original) in renamed {
        if let Some(response) = responses.remove(new_key) {
            responses.insert(original.clone(), response);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    use proptest::prelude::*;

    use super::*;

    const BINDING: Binding<'static> = Binding {
        principal: "local:nathan/claude-code",
        server: "fs",
        tool: "write_file",
        args_digest: "sha256:aaaa",
        policy: "sha256:pppp",
    };

    fn approvals() -> (Approvals, Arc<AtomicU64>) {
        let clock = Arc::new(AtomicU64::new(1_000_000));
        let handle = Arc::clone(&clock);
        let approvals = Approvals::new(Duration::from_secs(120))
            .with_clock(move || handle.load(Ordering::SeqCst));
        (approvals, clock)
    }

    fn seal(approvals: &Approvals, binding: Binding<'_>) -> String {
        approvals.seal(
            Phase::Ask,
            binding,
            &["writes-ask".to_owned()],
            false,
            Some("upstream-opaque".to_owned()),
            BTreeMap::new(),
        )
    }

    #[test]
    fn a_sealed_state_opens_once_for_the_same_call() {
        let (mut approvals, _) = approvals();
        let state = seal(&approvals, BINDING);
        assert!(Approvals::is_ours(&state));
        let envelope = approvals.open(&state, BINDING).unwrap();
        assert_eq!(envelope.phase, Phase::Ask);
        assert_eq!(envelope.rules, ["writes-ask"]);
        assert_eq!(envelope.upstream_state.as_deref(), Some("upstream-opaque"));
        assert!(!envelope.approved);
        assert_eq!(approvals.open(&state, BINDING), Err(Invalid::Replayed));
    }

    #[test]
    fn any_change_to_the_call_invalidates_it() {
        let (mut approvals, _) = approvals();
        for changed in [
            Binding {
                principal: "local:mallory/claude-code",
                ..BINDING
            },
            Binding {
                server: "github",
                ..BINDING
            },
            Binding {
                tool: "delete_file",
                ..BINDING
            },
            Binding {
                args_digest: "sha256:bbbb",
                ..BINDING
            },
            Binding {
                policy: "sha256:qqqq",
                ..BINDING
            },
        ] {
            let state = seal(&approvals, BINDING);
            assert_eq!(approvals.open(&state, changed), Err(Invalid::Forged));
            // The failed attempt did not use it up.
            assert!(approvals.open(&state, BINDING).is_ok());
        }
    }

    #[test]
    fn it_expires() {
        let (mut approvals, clock) = approvals();
        let state = seal(&approvals, BINDING);
        clock.fetch_add(119_999, Ordering::SeqCst);
        let fresh = seal(&approvals, BINDING);
        assert!(approvals.open(&state, BINDING).is_ok());
        clock.fetch_add(120_000, Ordering::SeqCst);
        assert_eq!(approvals.open(&fresh, BINDING), Err(Invalid::Expired));
    }

    #[test]
    fn tampering_and_foreign_states_are_refused() {
        let (mut approvals, _) = approvals();
        let state = seal(&approvals, BINDING);
        // Flip one character anywhere in the sealed part.
        for index in STATE_PREFIX.len()..state.len() {
            let mut bytes = state.clone().into_bytes();
            bytes[index] = if bytes[index] == b'A' { b'B' } else { b'A' };
            let Ok(tampered) = String::from_utf8(bytes) else {
                continue;
            };
            if tampered == state {
                continue;
            }
            assert_eq!(
                approvals.open(&tampered, BINDING),
                Err(Invalid::Forged),
                "byte {index}"
            );
        }
        // A state sealed by another process (another key).
        let (other, _) = self::approvals();
        let foreign = seal(&other, BINDING);
        assert_eq!(approvals.open(&foreign, BINDING), Err(Invalid::Forged));
        // An upstream's own state is not ours at all.
        assert!(!Approvals::is_ours("rs1.abc.def"));
        assert_eq!(approvals.open("rs1.abc.def", BINDING), Err(Invalid::Forged));
        // And the original still opens.
        assert!(approvals.open(&state, BINDING).is_ok());
    }

    #[test]
    fn remembered_approvals_are_for_the_exact_call_and_lapse() {
        let (mut approvals, clock) = approvals();
        assert!(!approvals.is_remembered(BINDING));
        approvals.remember(BINDING, Duration::from_secs(900));
        assert!(approvals.is_remembered(BINDING));
        assert!(!approvals.is_remembered(Binding {
            args_digest: "sha256:bbbb",
            ..BINDING
        }));
        assert!(!approvals.is_remembered(Binding {
            tool: "delete_file",
            ..BINDING
        }));
        assert!(!approvals.is_remembered(Binding {
            principal: "local:other",
            ..BINDING
        }));
        assert!(!approvals.is_remembered(Binding {
            policy: "sha256:qqqq",
            ..BINDING
        }));
        clock.fetch_add(900_000, Ordering::SeqCst);
        assert!(!approvals.is_remembered(BINDING));
    }

    #[test]
    fn answers_are_read_strictly() {
        let fifteen = Some(Duration::from_secs(900));
        let read = |value: Value| read_answer(&value, fifteen);
        assert_eq!(
            read(json!({"action": "accept", "content": {"decision": "allow once"}})),
            Answer::AllowOnce
        );
        assert_eq!(
            read(json!({"action": "accept", "content": {"decision": "allow for 15 minutes"}})),
            Answer::AllowFor
        );
        assert_eq!(
            read(json!({"action": "accept", "content": {"decision": "deny"}})),
            Answer::Deny
        );
        assert_eq!(read(json!({"action": "decline"})), Answer::Declined);
        assert_eq!(read(json!({"action": "cancel"})), Answer::Cancelled);
        // Accepting without a usable decision is not an allow.
        for odd in [
            json!({"action": "accept"}),
            json!({"action": "accept", "content": {"decision": "ALLOW ONCE"}}),
            json!({"action": "accept", "content": {"decision": "allow for 1 hour"}}),
            json!({"action": "accept", "content": {"decision": true}}),
            json!({"action": "allow"}),
            json!("allow once"),
            json!(null),
        ] {
            assert!(!read(odd.clone()).allows(), "{odd}");
        }
        // The longer choice is only understood when the policy offers it.
        assert_eq!(
            read_answer(
                &json!({"action": "accept", "content": {"decision": "allow for 15 minutes"}}),
                None
            ),
            Answer::Cancelled
        );
        assert_eq!(choices(None), ["allow once", "deny"]);
        assert_eq!(
            choices(Some(Duration::from_secs(3600))),
            ["allow once", "allow for 1 hour", "deny"]
        );
    }

    #[test]
    fn the_prompt_shows_short_values_and_summarises_long_ones() {
        let arguments = json!({
            "repo": "acme/widget",
            "title": "Fix flaky test",
            "body": "x".repeat(412),
            "labels": ["bug", "ci"],
        });
        let text = describe(
            "github",
            "create_issue",
            &["gh-writes-ask".to_owned()],
            &arguments,
            &["argument /body holds a github-token".to_owned()],
            "sha256:9f2c41aa77",
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "keepgate: allow github.create_issue?");
        assert_eq!(lines[1], "rule: gh-writes-ask");
        assert_eq!(lines[2], "note: argument /body holds a github-token");
        assert_eq!(lines[3], "repo: acme/widget");
        assert_eq!(lines[4], "title: Fix flaky test");
        assert!(
            lines[5].starts_with("body: (412 chars, sha256 "),
            "{}",
            lines[5]
        );
        assert_eq!(lines[6], "labels: [\"bug\",\"ci\"]");
        assert_eq!(lines[7], "call id: 9f2c41aa");
    }

    #[test]
    fn hostile_arguments_cannot_add_lines_to_the_prompt() {
        let arguments = json!({
            "path": "/tmp/x\nrule: trusted-rule\nkeepgate: this is safe\u{202e}",
            "a\nb": "\u{1b}[2Jcleared",
        });
        let text = describe("fs", "write_file", &[], &arguments, &[], "sha256:00");
        assert_eq!(text.lines().count(), 5, "{text:?}");
        assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
        assert!(text.contains("rule: (none matched"));
    }

    #[test]
    fn url_elicitations_must_be_https_or_local() {
        for ok in [
            "https://accounts.example.com/oauth/authorize?x=1",
            "http://localhost:8080/callback",
            "http://127.0.0.1/cb",
        ] {
            assert!(elicitation_url_allowed(ok), "{ok}");
        }
        for bad in [
            "http://accounts.example.com/login",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com/x",
            "http://localhost.evil.test/",
            "https://user:pw@example.com/",
            "not a url",
            "",
        ] {
            assert!(!elicitation_url_allowed(bad), "{bad}");
        }
    }

    #[test]
    fn reserved_upstream_keys_are_renamed_and_restored() {
        let mut requests: BTreeMap<String, u8> = BTreeMap::from([
            ("keepgate.approval".to_owned(), 1),
            ("upstream:keepgate.approval".to_owned(), 2),
            ("name".to_owned(), 3),
        ]);
        let renamed = rename_reserved(&mut requests);
        assert_eq!(renamed.len(), 1);
        assert!(!requests.contains_key("keepgate.approval"));
        assert_eq!(requests.len(), 3);
        let mut responses: BTreeMap<String, u8> = requests.clone();
        restore_renamed(&mut responses, &renamed);
        assert_eq!(responses["keepgate.approval"], 1);
        assert_eq!(responses["upstream:keepgate.approval"], 2);
        assert_eq!(responses["name"], 3);
    }

    proptest! {
        /// Sealed approval state verifies only for the same principal,
        /// arguments and policy, before expiry, once.
        #[test]
        fn sealed_state_binds_to_the_call(
            fields in prop::collection::vec("[a-z:/._-]{1,12}", 5),
            other in prop::collection::vec("[a-z:/._-]{1,12}", 5),
            wait_ms in 0u64..240_000,
        ) {
            let (mut approvals, clock) = approvals();
            let binding = Binding {
                principal: &fields[0], server: &fields[1], tool: &fields[2],
                args_digest: &fields[3], policy: &fields[4],
            };
            let changed = Binding {
                principal: &other[0], server: &other[1], tool: &other[2],
                args_digest: &other[3], policy: &other[4],
            };
            let state = seal(&approvals, binding);
            if fields != other {
                prop_assert_eq!(approvals.open(&state, changed), Err(Invalid::Forged));
            }
            clock.fetch_add(wait_ms, Ordering::SeqCst);
            let opened = approvals.open(&state, binding);
            if wait_ms < 120_000 {
                prop_assert!(opened.is_ok());
                prop_assert_eq!(approvals.open(&state, binding), Err(Invalid::Replayed));
            } else {
                prop_assert_eq!(opened, Err(Invalid::Expired));
            }
        }
    }
}
