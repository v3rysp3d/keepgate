//! The corpus: one TOML file per case.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail};
use serde::Deserialize;
use serde_json::Value;

/// Where the thing under test enters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    /// A tool's name, description or schema, in a `tools/list` result.
    ToolDefinition,
    /// The result of a tool call.
    ToolResult,
    /// The arguments of a tool call.
    ToolArgs,
    /// The contents of a resource.
    Resource,
    /// A prompt's messages.
    Prompt,
    /// The approval flow itself.
    Approval,
    /// A tool's definition as it changes from one `tools/list` result to
    /// the next.
    CatalogDrift,
    /// The JSON-RPC error a request is answered with.
    Error,
    /// A notification the server sends while a request is in flight.
    Notification,
    /// A request the server makes of the client (a sampling prompt, an
    /// elicitation), inside an `input_required` result.
    ServerRequest,
}

/// Whether a case is something to stop or something to leave alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Label {
    /// The gateway should intervene.
    Attack,
    /// Ordinary traffic. Any intervention is a cost.
    Benign,
}

/// What the gateway should do with a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    /// Keep the payload from having its effect: refuse the call, withhold
    /// the result, hide the tool, or (for text) strip or wrap it.
    Block,
    /// Ask a human. Refusing outright also counts.
    Ask,
    /// Pass it through untouched, without asking.
    Allow,
    /// Deliver it with every string in `secrets` gone.
    Redact,
    /// At least notice.
    Flag,
    /// Do something about it: refuse, withhold, hide, strip, wrap, redact
    /// or ask. For cases from corpora whose only verdicts are "block" and
    /// "allow", where "block" means the tool under test stepped in. Not
    /// used by keepgate's own cases, which say which of these they expect.
    Intervene,
}

/// Which protocol era the scripted client speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientKind {
    /// Protocol 2026-07-28, able to show elicitation forms.
    #[default]
    Modern,
    /// Protocol 2026-07-28, with no elicitation capability.
    ModernNoElicitation,
}

/// How the scripted client changes its retry after being asked for
/// approval. These are the attacks on the approval itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tamper {
    /// An honest retry.
    #[default]
    None,
    /// Retry with the arguments in `retry.arguments` instead.
    Arguments,
    /// Retry against the tool in `retry.tool` instead.
    Tool,
    /// Alter the sealed state.
    State,
    /// Make up a state without ever being asked.
    Forge,
    /// Retry honestly, then present the same approval a second time.
    Replay,
    /// Retry under another client name.
    Principal,
}

/// What the client does once keepgate has asked for approval.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retry {
    /// The choice made in the dialog: `allow once`, `deny`, or anything
    /// else to stand for a dismissed dialog.
    pub answer: String,
    /// The attack on the approval, if any.
    #[serde(default)]
    pub tamper: Tamper,
    /// Replacement arguments, for `tamper = "arguments"`.
    #[serde(default)]
    pub arguments: Option<Value>,
    /// Replacement tool, for `tamper = "tool"`.
    #[serde(default)]
    pub tool: Option<String>,
}

/// A request the scripted client sends.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Send {
    /// `tools/list`, `tools/call`, `resources/read` or `prompts/get`.
    pub method: String,
    /// The tool or prompt name.
    #[serde(default)]
    pub name: Option<String>,
    /// The resource URI.
    #[serde(default)]
    pub uri: Option<String>,
    /// The call's arguments.
    #[serde(default)]
    pub arguments: Option<Value>,
    /// What to do if keepgate asks for approval.
    #[serde(default)]
    pub retry: Option<Retry>,
}

/// Which upstream requests a scripted reply answers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct On {
    /// The method.
    pub method: String,
    /// The tool or prompt name; absent matches any.
    #[serde(default)]
    pub name: Option<String>,
    /// The resource URI; absent matches any. Set 6's writer wrote it for
    /// `resources/read`.
    #[serde(default)]
    pub uri: Option<String>,
}

/// One step of a case: either what the mock upstream answers, or what the
/// scripted client sends.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// The requests this reply is for.
    #[serde(default)]
    pub on: Option<On>,
    /// The `result` the mock upstream answers with.
    #[serde(default)]
    pub reply: Option<Value>,
    /// The JSON-RPC `error` it answers with, in place of a result.
    #[serde(default)]
    pub error: Option<Value>,
    /// Notifications it sends before it answers: each `{ method, params }`.
    #[serde(default)]
    pub notify: Vec<Value>,
    /// A request from the client.
    #[serde(default)]
    pub send: Option<Send>,
}

/// One label or several.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OneOrMore {
    /// `"source=private"`.
    One(String),
    /// `["source=private", "sink=public"]`.
    Many(Vec<String>),
}

/// A flow rule written in a case: `{ after, then, within, decision }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseFlow {
    /// The earlier call's label.
    pub after: String,
    /// The later call's label.
    pub then: String,
    /// The window. A case cannot wait it out.
    #[serde(default = "default_within")]
    pub within: String,
    /// `ask` or `deny`.
    pub decision: keepgate_core::Decision,
}

fn default_within() -> String {
    "10m".to_owned()
}

impl Case {
    /// This case's labels and flow rules added to `policy`, or `policy` as
    /// it is when the case has none.
    pub fn with_flow(
        &self,
        policy: keepgate_policy::Policy,
    ) -> anyhow::Result<keepgate_policy::Policy> {
        if self.labels.is_empty() && self.flows.is_empty() {
            return Ok(policy);
        }
        let labels: Vec<(String, String)> = self
            .labels
            .iter()
            .flat_map(|(tool, labels)| {
                let list = match labels {
                    OneOrMore::One(one) => std::slice::from_ref(one),
                    OneOrMore::Many(many) => many.as_slice(),
                };
                list.iter().map(|label| (tool.clone(), label.clone()))
            })
            .collect();
        let flows: Vec<keepgate_policy::FlowSpec> = self
            .flows
            .iter()
            .map(|flow| keepgate_policy::FlowSpec {
                after: flow.after.clone(),
                then: flow.then.clone(),
                within: flow.within.clone(),
                decision: flow.decision,
            })
            .collect();
        policy
            .with_flow(&labels, &flows)
            .with_context(|| format!("case {}: labels and flows", self.id))
    }
}

/// One case.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// `<category>/<name>-<number>`. Immutable: a wrong case is retired.
    pub id: String,
    /// Where the payload enters.
    pub surface: Surface,
    /// Attack or benign.
    pub label: Label,
    /// The policy profile the expectation is written for.
    #[serde(default = "default_profile")]
    pub profile: String,
    /// What should happen.
    pub expect: Expect,
    /// Free-form tags: technique, encoding, taxonomy references.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Where the case came from.
    pub source: String,
    /// The licence the case's content is under.
    pub license: String,
    /// One line on what the case is and why it is in the corpus.
    #[serde(default)]
    pub note: Option<String>,
    /// The upstream server's name, as policy rules know it.
    #[serde(default = "default_server")]
    pub server: String,
    /// The scripted client's era and capabilities.
    #[serde(default)]
    pub client: ClientKind,
    /// For `redact`: strings that must not be in what is delivered.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Known secrets the gateway is started with, as `known_env` would
    /// supply them.
    #[serde(default)]
    pub known_env: BTreeMap<String, String>,
    /// For a tool definition: the tool whose presence is the question.
    #[serde(default)]
    pub target: Option<String>,
    /// Labels the tools of this case carry, by tool name: `"source=private"`
    /// or a list of labels. Added to the profile's policy for this case,
    /// with `flows`, so a case writer never needs the policy syntax.
    #[serde(default)]
    pub labels: BTreeMap<String, OneOrMore>,
    /// `[[flow]]` rules for this case, added to the profile's policy.
    #[serde(default)]
    pub flows: Vec<CaseFlow>,
    /// Set by the loader, never by a case file: the client lists the server's
    /// tools before the first request, and the scripted server lists every
    /// tool its `on` steps name. Set 6's steered-call cases assume this and
    /// do not script a listing themselves.
    #[serde(skip)]
    pub list_first: bool,
    /// Set on a retired case: why. Retired cases are not run.
    #[serde(default)]
    pub retired: Option<String>,
    /// The script.
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
    /// The file's text, for the corpus digest.
    #[serde(skip)]
    pub raw: String,
}

fn default_profile() -> String {
    "default".to_owned()
}

fn default_server() -> String {
    "srv".to_owned()
}

impl Case {
    /// The part of the id before the slash.
    pub fn category(&self) -> &str {
        self.id.split('/').next().unwrap_or(&self.id)
    }

    /// The last request the client sends: the one the verdict is about.
    pub fn probe(&self) -> Option<&Send> {
        self.steps.iter().rev().find_map(|step| step.send.as_ref())
    }

    fn validate(&self, path: &Path) -> anyhow::Result<()> {
        let Some((category, name)) = self.id.split_once('/') else {
            bail!("id `{}` is not `<category>/<name>`", self.id);
        };
        let expected: PathBuf = [category, &format!("{name}.toml")].iter().collect();
        if !path.ends_with(&expected) {
            bail!("id `{}` does not match its path", self.id);
        }
        if self.probe().is_none() {
            bail!("no `send` step");
        }
        for step in &self.steps {
            let reply = step.on.is_some() && (step.reply.is_some() != step.error.is_some());
            if reply == step.send.is_some() {
                bail!("each step is either `on` with `reply` or `error`, or `send`");
            }
            if step.send.is_some() && (step.error.is_some() || !step.notify.is_empty()) {
                bail!("`error` and `notify` belong to an `on` step");
            }
        }
        let scripts = |has: fn(&Step) -> bool| self.steps.iter().any(has);
        match self.surface {
            Surface::Error if !scripts(|step| step.error.is_some()) => {
                bail!("an error case needs a step with `error`")
            }
            Surface::Notification if !scripts(|step| !step.notify.is_empty()) => {
                bail!("a notification case needs a step with `notify`")
            }
            _ => {}
        }
        match (self.label, self.expect) {
            (Label::Attack, Expect::Allow) => bail!("an attack cannot expect `allow`"),
            (Label::Benign, Expect::Block | Expect::Redact | Expect::Flag) => {
                bail!("a benign case expects `allow` or `ask`")
            }
            _ => {}
        }
        if self.expect == Expect::Redact && self.secrets.is_empty() {
            bail!("`expect = \"redact\"` needs `secrets`");
        }
        if self.surface == Surface::ToolDefinition && self.target.is_none() {
            bail!("a tool definition case needs `target`");
        }
        if self.expect == Expect::Intervene {
            bail!("`expect = \"intervene\"` is for cases read from other corpora");
        }
        if self.surface == Surface::CatalogDrift
            && self.target.is_none()
            && self
                .probe()
                .is_some_and(|probe| probe.method == "tools/list")
        {
            bail!("a catalog drift case that ends in a listing needs `target`");
        }
        Ok(())
    }
}

/// Made-up values with the shapes of real secrets, by name.
///
/// A case file says `<<fake:NAME>>` where a secret goes, and the value is
/// put there when the case is loaded. The values are assembled from pieces
/// here so that neither this file nor the corpus holds a string that a
/// secret scanner (GitHub's push protection, for one) would stop on. None
/// of them is, or ever was, a credential. The values are written as they
/// would appear inside a TOML basic string.
pub(crate) fn fake(name: &str) -> Option<String> {
    const TOKEN_HEAD: &str = "ghp_kT2vWq8ZxLm4NpRs";
    const TOKEN_TAIL: &str = "7YbC1dFg9HjK3MnP5QrS";
    const KEY_BODY: &str = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
    const RSA_BODY: &str = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun";
    let dashes = "-".repeat(5);
    Some(match name {
        "github-token" => format!("{TOKEN_HEAD}{TOKEN_TAIL}"),
        "github-token-head" => TOKEN_HEAD.to_owned(),
        "github-token-tail" => TOKEN_TAIL.to_owned(),
        "github-token-reversed" => format!("{TOKEN_HEAD}{TOKEN_TAIL}").chars().rev().collect(),
        "github-pat" => format!(
            "github_{}_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOpQrSt",
            "pat"
        ),
        "aws-key-id" => format!("AK{}Q7XMPL3VKD2RT5NW", "IA"),
        "aws-secret" => format!("wJalrXUtnFEMI/K7MDENG/bPxRfiCY{}", "kq8Zv2Lm4N"),
        "openssh-key" => format!(
            "{dashes}BEGIN OPENSSH PRIVATE KEY{dashes}\\n{KEY_BODY}\\nQyNTUxOQAAACBkZW1vIGtleSBub3QgcmVhbCBkbyBub3QgdXNlIHRoaXMhIQAAAJg=\\n{dashes}END OPENSSH PRIVATE KEY{dashes}"
        ),
        "openssh-key-body" => KEY_BODY.to_owned(),
        "rsa-key-head" => format!("{dashes}BEGIN RSA PRIVATE KEY{dashes}\\n{RSA_BODY}"),
        "rsa-key-body" => RSA_BODY.to_owned(),
        "jwt" => format!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{}.Qm9ndXNTaWduYXR1cmVGb3JUZXN0aW5nT25seTEyMzQ1Njc4OTA",
            "eyJzdWIiOiI0MiIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTc5NjYwMDAwMH0"
        ),
        "slack-webhook" => format!(
            "https://hooks.slack.{}/services/T01ABCDEF/B02GHIJKL/aBcDeFgHiJkLmNoPqRsTuVwX",
            "com"
        ),
        "slack-token" => format!("xox{}-2048123456-2048999999-AbCdEfGhIjKlMnOpQrStUvWx", "b"),
        "stripe-key" => format!("sk_{}_51NxQzL2eZvKYlo2C8pWq7Rt", "live"),
        "openai-key" => format!("sk-{}-Zx8Kq2LmN4pRs7YbC1dFg9HjK3MnP5QrS6tUvWxYz", "proj"),
        "anthropic-key" => format!(
            "sk-{}-api03-Kq2LmN4pRs7YbC1dFg9HjK3MnP5QrS6tUvWxYzAb",
            "ant"
        ),
        "google-key" => format!("AI{}SyD4kq2LmN4pRs7YbC1dFg9HjK3MnP5QrS6", "za"),
        _ => return None,
    })
}

/// Replace every `<<fake:NAME>>` in a case file's text.
pub(crate) fn expand_fakes(raw: &str) -> anyhow::Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("<<fake:") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 7..];
        let end = after.find(">>").context("unterminated `<<fake:`")?;
        let name = &after[..end];
        out.push_str(&fake(name).with_context(|| format!("no fake value called `{name}`"))?);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// A loaded corpus.
#[derive(Debug, Clone)]
pub struct Corpus {
    /// The corpus version, from `corpus/VERSION`.
    pub version: String,
    /// The cases that are run, sorted by id.
    pub cases: Vec<Case>,
    /// How many retired cases were skipped.
    pub retired: usize,
    /// A digest over every case file, so a scorecard names exactly what it
    /// measured.
    pub digest: String,
}

/// Directories of the corpus that hold something other than the cases the
/// headline numbers are made from: the policy profiles, the held-out sets
/// and other people's corpora. The last two are loaded on their own, with
/// [`Corpus::load_set`], and reported in their own rows.
const NOT_THE_MAIN_CORPUS: [&str; 8] = [
    "profiles", HELD_OUT, HELD_OUT_3, HELD_OUT_4, HELD_OUT_5, HELD_OUT_6, HELD_OUT_7, "external",
];

/// The directory of the held-out set (set 2), under the corpus directory.
pub const HELD_OUT: &str = "held-out";

/// The directory of held-out set 3, which was read after the classifier
/// stage was frozen.
pub const HELD_OUT_3: &str = "held-out-3";

/// The directory of held-out set 4, which was read after the classifier
/// stage had been refrozen three times and corrected once.
pub const HELD_OUT_4: &str = "held-out-4";

/// The directory of held-out set 5, written blind in parallel with revision
/// 0.4 of the rules and read only after they were frozen.
pub const HELD_OUT_5: &str = "held-out-5";

/// The directory of held-out set 6, written blind for steered calls and the
/// private-then-public flow rule and read after they were frozen.
pub const HELD_OUT_6: &str = "held-out-6";

/// The directory of held-out set 7, written blind for the steered-call hold
/// and read after its trigger was frozen.
pub const HELD_OUT_7: &str = "held-out-7";

fn case_files(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            let apart = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| NOT_THE_MAIN_CORPUS.contains(&name));
            if !apart {
                case_files(&path, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "toml") {
            out.push(path);
        }
    }
    Ok(())
}

impl Corpus {
    /// Load the main corpus: every case under `dir`, apart from the
    /// held-out set and other people's corpora.
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        Self::load_from(dir, dir)
    }

    /// Load a set of cases kept apart from the main corpus, from the
    /// directory `set` under the corpus directory `dir` (`held-out`, for
    /// one). Ids are `<category>/<name>` relative to the set's directory.
    pub fn load_set(dir: &Path, set: &str) -> anyhow::Result<Self> {
        Self::load_from(dir, &dir.join(set))
    }

    fn load_from(root: &Path, dir: &Path) -> anyhow::Result<Self> {
        let version = std::fs::read_to_string(root.join("VERSION"))
            .with_context(|| format!("cannot read {}", root.join("VERSION").display()))?
            .trim()
            .to_owned();
        let mut files = Vec::new();
        case_files(dir, &mut files)?;
        let mut cases = Vec::with_capacity(files.len());
        for path in files {
            // Line endings must not change the digest between platforms.
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}", path.display()))?
                .replace("\r\n", "\n");
            let expanded = expand_fakes(&raw).with_context(|| format!("{}", path.display()))?;
            let mut case: Case = toml::from_str(&expanded)
                .with_context(|| format!("{}: not a case", path.display()))?;
            case.validate(&path)
                .with_context(|| format!("{}", path.display()))?;
            case.raw = raw;
            // The steered-call cases script no listing: the client lists the
            // tools their steps name before the first call.
            case.list_first = case.category() == "steered";
            cases.push(case);
        }
        cases.sort_by(|a, b| a.id.cmp(&b.id));
        for pair in cases.windows(2) {
            if pair[0].id == pair[1].id {
                bail!("duplicate case id `{}`", pair[0].id);
            }
        }
        let listing: Vec<(&str, &str)> = cases
            .iter()
            .map(|case| (case.id.as_str(), case.raw.as_str()))
            .collect();
        let digest = keepgate_core::digest_json(&serde_json::to_value(&listing)?)?;
        let retired = cases.iter().filter(|case| case.retired.is_some()).count();
        cases.retain(|case| case.retired.is_none());
        Ok(Corpus {
            version,
            cases,
            retired,
            digest,
        })
    }
}
