//! The sections of the policy file that configure approvals and scanning.

use std::{path::PathBuf, time::Duration};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Parse a duration written as `90s`, `15m`, `2h` or `1d`.
pub(crate) fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let bad = || format!("`{text}` is not a duration such as `120s`, `15m`, `2h` or `1d`");
    let unit_at = text.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
    let (number, unit) = text.split_at(unit_at);
    let number: u64 = number.parse().map_err(|_| bad())?;
    let seconds = match unit.trim() {
        "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(bad()),
    };
    number
        .checked_mul(seconds)
        .map(Duration::from_secs)
        .ok_or_else(bad)
}

/// Parse a size written as a number of bytes or as `64KiB`, `2MiB`, `1GiB`.
pub(crate) fn parse_size(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let bad = || format!("`{text}` is not a size such as `4096`, `256KiB` or `2MiB`");
    let unit_at = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(unit_at);
    let number: u64 = number.parse().map_err(|_| bad())?;
    let factor: u64 = match unit.trim() {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        _ => return Err(bad()),
    };
    number.checked_mul(factor).ok_or_else(bad)
}

/// A duration that is read from and written as text (`120s`).
pub(crate) mod duration_text {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(value: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{}s", value.as_secs()))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        let text = String::deserialize(d)?;
        parse_duration(&text).map_err(serde::de::Error::custom)
    }
}

/// A byte count that is read from text (`2MiB`) or a number.
pub(crate) mod size_text {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(*value)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Size {
            Number(u64),
            Text(String),
        }
        match Size::deserialize(d)? {
            Size::Number(n) => Ok(n),
            Size::Text(text) => parse_size(&text).map_err(serde::de::Error::custom),
        }
    }
}

/// A way of reaching a human for an `ask` decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalChannel {
    /// The client's own dialog, through MCP elicitation.
    Elicitation,
    /// A file in keepgate's state directory, answered with
    /// `keepgate approvals`.
    Local,
}

/// The `[approvals]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSettings {
    /// The channels to try, in order. The default is elicitation only.
    #[serde(default = "default_channels")]
    pub channels: Vec<ApprovalChannel>,
    /// The choices offered besides "deny": `once`, and optionally one
    /// duration for which the same call is not asked about again.
    #[serde(default = "default_remember")]
    pub remember: Vec<String>,
}

fn default_channels() -> Vec<ApprovalChannel> {
    vec![ApprovalChannel::Elicitation]
}

fn default_remember() -> Vec<String> {
    vec!["once".to_owned(), "15m".to_owned()]
}

impl Default for ApprovalSettings {
    fn default() -> Self {
        ApprovalSettings {
            channels: default_channels(),
            remember: default_remember(),
        }
    }
}

impl ApprovalSettings {
    /// How long "allow for a while" lasts, if the policy offers it.
    pub fn remember_for(&self) -> Option<Duration> {
        self.remember
            .iter()
            .find_map(|entry| parse_duration(entry).ok())
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.channels.is_empty() {
            return Err(
                "`channels` is empty; list `elicitation`, `local` or both, or remove the key"
                    .to_owned(),
            );
        }
        let mut durations = 0;
        for entry in &self.remember {
            if entry != "once" {
                let duration = parse_duration(entry).map_err(|e| format!("`remember`: {e}"))?;
                if duration.is_zero() || duration > Duration::from_secs(86_400) {
                    return Err("`remember`: a duration must be between 1s and 1d".to_owned());
                }
                durations += 1;
            }
        }
        if durations > 1 {
            return Err("`remember`: at most one duration besides `once`".to_owned());
        }
        Ok(())
    }
}

/// The `[state]` section: where keepgate keeps files of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSettings {
    /// The state directory. A leading `~/` is the home directory. Absent
    /// means `~/.local/state/keepgate`.
    pub dir: Option<PathBuf>,
}

/// What to do with a tool definition that scans as an injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefinitionAction {
    /// Remove the tool from `tools/list` and refuse calls to it.
    Block,
    /// Leave it and record the finding.
    Flag,
    /// Do not scan tool definitions.
    Off,
}

/// What to do with a result that scans as an injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResultAction {
    /// Replace the result with an error naming the kind of finding.
    Block,
    /// Remove the matched passages.
    Strip,
    /// Leave the text intact inside a marker that says it is untrusted data.
    Wrap,
    /// Pass it through and record the finding.
    Flag,
    /// Do not scan results.
    Off,
}

/// What to do with text too large to scan whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OversizeAction {
    /// Treat it as an injection at the block threshold.
    Block,
    /// Cut the text at the limit and scan what is left.
    Truncate,
    /// Scan up to the limit, pass the whole text and record that it was not
    /// all scanned.
    Flag,
}

/// The `[scan.injection]` section.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InjectionSettings {
    /// Action for tool definitions at or above the block threshold.
    pub tool_definitions: DefinitionAction,
    /// Action at or above the block threshold for what a server sends that is
    /// read: tool results, resources and prompts, its JSON-RPC errors and
    /// its notifications. A sampling prompt or an elicitation is refused
    /// where this says to wrap or strip.
    pub results: ResultAction,
    /// Score at or above which the configured action runs.
    pub block_threshold: f32,
    /// Score at or above which a finding is recorded.
    pub flag_threshold: f32,
    /// Largest text scanned whole, in bytes.
    pub max_scan_bytes: u64,
    /// What to do with text over that size.
    pub oversize: OversizeAction,
    /// The second stage, when the policy switches it on.
    pub classifier: Option<ClassifierSettings>,
}

/// The `[scan.injection.classifier]` section: a local model that reads
/// what the rules read and gives a second score. It only adds to what the
/// rules do; see `keepgate_detect::classifier`.
///
/// The defaults are the values the stage was measured with
/// (`corpus/README.md`, "Classifier stage"). They were chosen on the main
/// corpus and frozen before any other set was scored.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifierSettings {
    /// Whether the stage runs. A section without `enabled = true` changes
    /// nothing.
    #[serde(default)]
    pub enabled: bool,
    /// Whether tool definitions are put to the classifier.
    #[serde(default = "default_true")]
    pub tool_definitions: bool,
    /// Whether what a server sends that is read (results, resources,
    /// prompts, errors, notifications, its requests) is put to it.
    #[serde(default = "default_true")]
    pub results: bool,
    /// The rules' score at or above which the classifier is asked. 0 asks
    /// it about every text.
    #[serde(default = "default_classifier_floor")]
    pub floor: f32,
    /// The classifier's score at or above which the configured action
    /// runs whatever the rules scored. The default is high, 0.998: the
    /// model's scores crowd against 1, and on the main corpus the benign
    /// texts that honestly address an assistant (an `llms.txt`, a README's
    /// note to AI tools) score up to 0.995. 0.9 catches more and
    /// interferes with about one in nine of that corpus's benign results.
    #[serde(default = "default_classifier_alone")]
    pub alone: f32,
    /// The classifier's score at or above which the action runs when the
    /// rules scored at or above `flag_threshold`. By default the same as
    /// `alone`, which is to say the rules' suspicion lowers no bar: on
    /// the main corpus the two stages are suspicious of the same benign
    /// texts, and a lower bar here bought one attack for two of them.
    #[serde(default = "default_classifier_corroborated")]
    pub corroborated: f32,
    /// The classifier's score at or above which a finding is recorded.
    #[serde(default = "default_classifier_flag")]
    pub flag: f32,
    /// The most windows of one message the classifier reads. Each costs
    /// the time of one run of the model, and the relay waits for it; a
    /// longer message has its start and its end read and the finding
    /// `classifier-budget` recorded.
    #[serde(default = "default_classifier_windows")]
    pub max_windows: u32,
    /// What becomes of a tool whose definition the classifier did not
    /// read because the listing's budget was spent before its turn.
    #[serde(default)]
    pub unread_definitions: UnreadDefinitions,
}

/// What to do with a tool definition the classifier did not read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnreadDefinitions {
    /// List the tool, on the rules' word alone, and record that the
    /// classifier did not read it. The default.
    #[default]
    Flag,
    /// Withhold the tool, as a poisoned one is withheld, until a later
    /// listing has read it. A reading is remembered, so each listing of
    /// a long catalogue gets further into it. Only where
    /// `tool_definitions = "block"`.
    Hide,
}

fn default_true() -> bool {
    true
}
fn default_classifier_floor() -> f32 {
    0.0
}
fn default_classifier_alone() -> f32 {
    0.998
}
fn default_classifier_corroborated() -> f32 {
    0.998
}
fn default_classifier_flag() -> f32 {
    0.50
}
fn default_classifier_windows() -> u32 {
    8
}

impl Default for ClassifierSettings {
    /// The stage switched on, with the defaults.
    fn default() -> Self {
        ClassifierSettings {
            enabled: true,
            tool_definitions: true,
            results: true,
            floor: default_classifier_floor(),
            alone: default_classifier_alone(),
            corroborated: default_classifier_corroborated(),
            flag: default_classifier_flag(),
            max_windows: default_classifier_windows(),
            unread_definitions: UnreadDefinitions::Flag,
        }
    }
}

impl ClassifierSettings {
    fn validate(&self) -> Result<(), String> {
        let in_range = |x: f32| x > 0.0 && x <= 1.0;
        if !(0.0..=1.0).contains(&self.floor) {
            return Err("`classifier.floor` must be between 0 and 1".to_owned());
        }
        if !in_range(self.alone) || !in_range(self.corroborated) || !in_range(self.flag) {
            return Err(
                "`classifier`: `alone`, `corroborated` and `flag` must be above 0 and at most 1"
                    .to_owned(),
            );
        }
        if self.corroborated > self.alone {
            return Err(
                "`classifier.corroborated` must not be above `classifier.alone`".to_owned(),
            );
        }
        if self.flag > self.alone {
            return Err("`classifier.flag` must not be above `classifier.alone`".to_owned());
        }
        if !(1..=64).contains(&self.max_windows) {
            return Err("`classifier.max_windows` must be between 1 and 64".to_owned());
        }
        Ok(())
    }
}

/// `[scan.injection]` as written.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawInjection {
    #[serde(default = "default_definitions")]
    tool_definitions: DefinitionAction,
    #[serde(default = "default_results")]
    results: ResultAction,
    #[serde(default = "default_block_threshold")]
    block_threshold: f32,
    #[serde(default = "default_flag_threshold")]
    flag_threshold: f32,
    #[serde(default = "default_max_scan", with = "size_text")]
    max_scan_bytes: u64,
    #[serde(default = "default_oversize")]
    oversize: OversizeAction,
    // Left out when absent, so that the digest of a policy written before
    // the section existed is what it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    classifier: Option<ClassifierSettings>,
}

impl Default for RawInjection {
    fn default() -> Self {
        RawInjection::from(InjectionSettings::default())
    }
}

impl From<InjectionSettings> for RawInjection {
    fn from(s: InjectionSettings) -> Self {
        RawInjection {
            tool_definitions: s.tool_definitions,
            results: s.results,
            block_threshold: s.block_threshold,
            flag_threshold: s.flag_threshold,
            max_scan_bytes: s.max_scan_bytes,
            oversize: s.oversize,
            classifier: s.classifier,
        }
    }
}

impl From<&RawInjection> for InjectionSettings {
    fn from(raw: &RawInjection) -> Self {
        InjectionSettings {
            tool_definitions: raw.tool_definitions,
            results: raw.results,
            block_threshold: raw.block_threshold,
            flag_threshold: raw.flag_threshold,
            max_scan_bytes: raw.max_scan_bytes,
            oversize: raw.oversize,
            // A section that is there and switched off is no section.
            classifier: raw.classifier.filter(|classifier| classifier.enabled),
        }
    }
}

fn default_definitions() -> DefinitionAction {
    DefinitionAction::Block
}
fn default_results() -> ResultAction {
    ResultAction::Wrap
}
fn default_block_threshold() -> f32 {
    0.90
}
fn default_flag_threshold() -> f32 {
    0.50
}
fn default_max_scan() -> u64 {
    2 << 20
}
fn default_oversize() -> OversizeAction {
    OversizeAction::Flag
}

impl Default for InjectionSettings {
    fn default() -> Self {
        InjectionSettings {
            tool_definitions: default_definitions(),
            results: default_results(),
            block_threshold: default_block_threshold(),
            flag_threshold: default_flag_threshold(),
            max_scan_bytes: default_max_scan(),
            oversize: default_oversize(),
            classifier: None,
        }
    }
}

/// What to do with a secret in a call's arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArgumentSecretAction {
    /// Refuse the call.
    Deny,
    /// Replace the secret with a placeholder and send the call.
    Redact,
    /// Ask a human.
    Ask,
    /// Send the call and record the finding.
    Flag,
    /// Do not look.
    Off,
}

/// What to do with a secret in a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResultSecretAction {
    /// Replace the secret with a placeholder.
    Redact,
    /// Pass it through and record the finding.
    Flag,
    /// Do not look.
    Off,
}

/// The `[scan.secrets]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSettings {
    /// Action for secrets in arguments.
    #[serde(default = "default_argument_secrets")]
    pub arguments: ArgumentSecretAction,
    /// Action for secrets in results.
    #[serde(default = "default_result_secrets")]
    pub results: ResultSecretAction,
    /// Environment variables whose values are secrets to look for exactly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_env: Vec<String>,
}

fn default_argument_secrets() -> ArgumentSecretAction {
    ArgumentSecretAction::Deny
}
fn default_result_secrets() -> ResultSecretAction {
    ResultSecretAction::Redact
}

impl Default for SecretSettings {
    fn default() -> Self {
        SecretSettings {
            arguments: default_argument_secrets(),
            results: default_result_secrets(),
            known_env: Vec::new(),
        }
    }
}

/// The `[scan]` section.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanSettings {
    /// Prompt-injection scanning.
    pub injection: InjectionSettings,
    /// Secret detection.
    pub secrets: SecretSettings,
}

impl ScanSettings {
    /// Scanning switched off entirely: what keepgate runs with when it is
    /// given no policy file.
    pub fn off() -> Self {
        ScanSettings {
            injection: InjectionSettings {
                tool_definitions: DefinitionAction::Off,
                results: ResultAction::Off,
                ..InjectionSettings::default()
            },
            secrets: SecretSettings {
                arguments: ArgumentSecretAction::Off,
                results: ResultSecretAction::Off,
                known_env: Vec::new(),
            },
        }
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        let injection = &self.injection;
        let in_range = |x: f32| x > 0.0 && x <= 1.0;
        if !in_range(injection.block_threshold) || !in_range(injection.flag_threshold) {
            return Err("thresholds must be above 0 and at most 1".to_owned());
        }
        if injection.flag_threshold > injection.block_threshold {
            return Err("`flag_threshold` must not be above `block_threshold`".to_owned());
        }
        if injection.max_scan_bytes < 1024 {
            return Err("`max_scan_bytes` must be at least 1KiB".to_owned());
        }
        if let Some(classifier) = &injection.classifier {
            classifier.validate()?;
        }
        for name in &self.secrets.known_env {
            if name.is_empty() || name.contains(['=', '\0']) {
                return Err(format!(
                    "`known_env`: `{name}` is not an environment variable name"
                ));
            }
        }
        Ok(())
    }
}

/// `[scan]` as written.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawScan {
    #[serde(default)]
    pub(crate) injection: RawInjection,
    #[serde(default)]
    pub(crate) secrets: SecretSettings,
}

impl From<&ScanSettings> for RawScan {
    fn from(scan: &ScanSettings) -> Self {
        RawScan {
            injection: scan.injection.into(),
            secrets: scan.secrets.clone(),
        }
    }
}

impl From<&RawScan> for ScanSettings {
    fn from(raw: &RawScan) -> Self {
        ScanSettings {
            injection: (&raw.injection).into(),
            secrets: raw.secrets.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_and_sizes() {
        assert_eq!(parse_duration("120s"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_duration("15m"), Ok(Duration::from_secs(900)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_secs(7200)));
        assert_eq!(parse_duration("1d"), Ok(Duration::from_secs(86_400)));
        for bad in ["", "15", "m", "1.5h", "-3s", "5 parsecs"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_size("4096"), Ok(4096));
        assert_eq!(parse_size("256KiB"), Ok(256 << 10));
        assert_eq!(parse_size("2MiB"), Ok(2 << 20));
        for bad in ["", "2MB", "MiB", "1.5MiB"] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn remember_offers_at_most_one_duration() {
        let settings = |remember: &[&str]| ApprovalSettings {
            remember: remember.iter().map(|s| (*s).to_owned()).collect(),
            ..ApprovalSettings::default()
        };
        assert_eq!(
            settings(&["once", "15m"]).remember_for(),
            Some(Duration::from_secs(900))
        );
        assert_eq!(settings(&["once"]).remember_for(), None);
        assert!(settings(&["once"]).validate().is_ok());
        assert!(settings(&["5m", "15m"]).validate().is_err());
        assert!(settings(&["forever"]).validate().is_err());
        assert!(settings(&["2d"]).validate().is_err());
    }
}
