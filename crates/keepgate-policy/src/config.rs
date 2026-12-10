//! The on-disk shape of `keepgate.toml`.
//!
//! These types mirror the file one to one and are deliberately strict:
//! `deny_unknown_fields` everywhere. Compilation into matchers happens in
//! [`crate::compile`].

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use keepgate_core::Decision;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    EnvAllowlist, Policy, PolicyError,
    labels::RawLabel,
    limits::{PinSettings, RawFlow, RawLimit},
    settings::{ApprovalSettings, RawScan, StateSettings, duration_text},
};

/// The policy file version this build reads.
pub(crate) const SUPPORTED_VERSION: u32 = 1;

/// A parsed and compiled `keepgate.toml`.
#[derive(Debug, Clone)]
pub struct Config {
    /// The compiled rules and defaults.
    pub policy: Policy,
    /// The `[audit]` section.
    pub audit: AuditSettings,
    /// The `[[upstream]]` blocks: settings for the servers behind the
    /// gateway.
    pub upstreams: Vec<Upstream>,
    /// The `[state]` section.
    pub state: StateSettings,
}

/// One `[[upstream]]` block: the settings of a server behind the gateway.
#[derive(Debug, Clone)]
pub struct Upstream {
    /// The name rules know the server by, and `keepgate run --server` selects.
    pub name: String,
    /// The environment variables the server process receives. `None` when
    /// the block does not say, in which case the default list applies.
    pub inherit_env: Option<EnvAllowlist>,
}

impl Config {
    /// Read and compile a policy file.
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let text = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Parse and compile policy text.
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let raw: RawConfig = toml::from_str(text)?;
        let audit = raw.audit.clone();
        let state = raw.state.clone();
        audit.checkpoint_schedule().map_err(|message| {
            PolicyError::rule("<audit>", format!("`checkpoint_every`: {message}"))
        })?;
        if audit.path.is_none()
            && (audit.sign || audit.key.is_some() || audit.checkpoint_every.is_some())
        {
            return Err(PolicyError::rule(
                "<audit>",
                "`sign`, `key` and `checkpoint_every` need `path`: there is no log to checkpoint",
            ));
        }
        let upstreams = raw
            .upstreams
            .iter()
            .map(RawUpstream::compile)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Config {
            policy: Policy::compile(raw)?,
            audit,
            upstreams,
            state,
        })
    }

    /// The `[[upstream]]` block called `name`, if there is one.
    pub fn upstream(&self, name: &str) -> Option<&Upstream> {
        self.upstreams.iter().find(|upstream| upstream.name == name)
    }
}

/// The `[audit]` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSettings {
    /// Where the audit log is written. A leading `~/` is the home directory.
    /// No log is written when this is absent.
    pub path: Option<PathBuf>,
    /// When to write checkpoint records: `"1000 records or 60s"`, `"500
    /// records"` or `"30s"`. Absent means the first of those. A checkpoint is
    /// also written when the log is closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_every: Option<String>,
    /// Sign checkpoints with an Ed25519 key (created on first use).
    #[serde(default)]
    pub sign: bool,
    /// Where the signing key is kept, mode 0600. Absent means `audit.key`
    /// next to the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
}

impl AuditSettings {
    /// The checkpoint schedule as `(every N records, every N seconds)`; zero
    /// switches that trigger off.
    pub fn checkpoint_schedule(&self) -> Result<(u64, u64), String> {
        let Some(text) = &self.checkpoint_every else {
            return Ok((1000, 60));
        };
        let (mut records, mut seconds) = (0, 0);
        for part in text.split(" or ") {
            let part = part.trim();
            let bad = || format!("`{part}` is not `<n> records` or `<n>s`");
            if let Some(n) = part.strip_suffix(" records") {
                records = n.trim().parse().map_err(|_| bad())?;
            } else if let Some(n) = part.strip_suffix('s') {
                seconds = n.trim().parse().map_err(|_| bad())?;
            } else {
                return Err(bad());
            }
        }
        if records == 0 && seconds == 0 {
            return Err("`checkpoint_every` must be above zero".to_owned());
        }
        Ok((records, seconds))
    }
}

/// The `[defaults]` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// The decision when no rule matches a call.
    #[serde(default = "default_decision")]
    pub decision: Decision,
    /// What to do with an `ask` decision when no human can be reached.
    #[serde(default)]
    pub on_ask_unavailable: AskFallback,
    /// How long a human has to answer an approval request, and how long an
    /// approval stays valid before the call it was given for must arrive.
    #[serde(default = "default_approval_ttl", with = "duration_text")]
    pub approval_ttl: Duration,
}

fn default_approval_ttl() -> Duration {
    Duration::from_secs(120)
}

fn default_decision() -> Decision {
    Decision::Ask
}

impl Default for Defaults {
    fn default() -> Self {
        Defaults {
            decision: default_decision(),
            on_ask_unavailable: AskFallback::default(),
            approval_ttl: default_approval_ttl(),
        }
    }
}

/// How strictly arguments are checked against a tool's `inputSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaMode {
    /// A call whose arguments do not fit the schema is blocked. The default.
    Enforce,
    /// A mismatch is logged on stderr and the call goes on.
    Warn,
    /// Arguments are not checked.
    Off,
}

/// The `[validate]` section as written.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawValidate {
    #[serde(default = "default_schema_mode")]
    pub(crate) json_schema: SchemaMode,
    // `[[validate.url]]` is defined by the format but not enforced yet.
    #[serde(default, skip_serializing)]
    pub(crate) url: Option<Value>,
}

fn default_schema_mode() -> SchemaMode {
    SchemaMode::Enforce
}

impl Default for RawValidate {
    fn default() -> Self {
        RawValidate {
            json_schema: default_schema_mode(),
            url: None,
        }
    }
}

/// What an `ask` decision becomes when there is nobody to ask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AskFallback {
    /// Refuse the call. The default.
    #[default]
    Deny,
    /// Forward the call. Only sensible while building a policy.
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawConfig {
    pub(crate) version: u32,
    #[serde(default)]
    pub(crate) defaults: Defaults,
    #[serde(default, rename = "rule")]
    pub(crate) rules: Vec<RawRule>,
    #[serde(default, skip_serializing)]
    pub(crate) audit: AuditSettings,
    #[serde(default)]
    pub(crate) validate: RawValidate,
    #[serde(default, rename = "upstream", skip_serializing_if = "Vec::is_empty")]
    pub(crate) upstreams: Vec<RawUpstream>,
    #[serde(default)]
    pub(crate) approvals: ApprovalSettings,
    #[serde(default)]
    pub(crate) scan: RawScan,
    #[serde(default, skip_serializing)]
    pub(crate) state: StateSettings,
    #[serde(default, rename = "limit", skip_serializing_if = "Vec::is_empty")]
    pub(crate) limits: Vec<RawLimit>,
    // Written out only when it differs from the default, so that a policy
    // has the same digest whether or not it spells the defaults out.
    #[serde(default, skip_serializing_if = "PinSettings::is_default")]
    pub(crate) pins: PinSettings,
    #[serde(default, skip_serializing_if = "RawFlow::is_default")]
    pub(crate) flow: RawFlow,
    #[serde(default, rename = "label", skip_serializing_if = "Vec::is_empty")]
    pub(crate) labels: Vec<RawLabel>,
}

/// An `[[upstream]]` block as written.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawUpstream {
    pub(crate) name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) inherit_env: Option<Vec<String>>,

    // Keys the format defines for gateway mode, which this version does not
    // have. They are parsed so the error can say so.
    #[serde(default, skip_serializing)]
    pub(crate) transport: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) command: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) url: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) auth: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) trust: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) labels: Option<Value>,
}

impl RawUpstream {
    fn compile(&self) -> Result<Upstream, PolicyError> {
        let err = |message: String| PolicyError::Upstream {
            name: self.name.clone(),
            message,
        };
        if self.name.trim().is_empty() {
            return Err(err("an upstream needs a non-empty `name`".to_owned()));
        }
        for (key, present) in [
            ("transport", self.transport.is_some()),
            ("command", self.command.is_some()),
            ("url", self.url.is_some()),
            ("auth", self.auth.is_some()),
            ("trust", self.trust.is_some()),
            ("labels", self.labels.is_some()),
        ] {
            if present {
                return Err(err(format!(
                    "`{key}` is part of the policy format but is not implemented in this version \
                     of keepgate. In wrap mode the server command is given to `keepgate run` \
                     after `--`, and an upstream block may set `inherit_env` only. Labels go on \
                     tools in `[[label]]` blocks, whose `match` can name the whole server"
                )));
            }
        }
        let inherit_env = self
            .inherit_env
            .as_ref()
            .map(|names| EnvAllowlist::new(names.iter().cloned()))
            .transpose()
            .map_err(|message| err(format!("`inherit_env`: {message}")))?;
        Ok(Upstream {
            name: self.name.clone(),
            inherit_env,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawRule {
    pub(crate) id: String,
    #[serde(rename = "match")]
    pub(crate) target: RawTarget,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) args: Vec<RawArgMatcher>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) unless: Vec<RawArgMatcher>,
    pub(crate) decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

/// The `match` table of a rule: which servers and tools it applies to.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTarget {
    #[serde(default = "OneOrMany::any")]
    pub(crate) server: OneOrMany,
    #[serde(default = "OneOrMany::any")]
    pub(crate) tool: OneOrMany,
}

/// A string or a list of strings, as TOML lets either be written.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl RawTarget {
    /// Every server and every tool: what a block without `match` names.
    pub(crate) fn any() -> Self {
        RawTarget {
            server: OneOrMany::any(),
            tool: OneOrMany::any(),
        }
    }
}

impl OneOrMany {
    fn any() -> Self {
        OneOrMany::One("*".to_owned())
    }

    pub(crate) fn as_slice(&self) -> &[String] {
        match self {
            OneOrMany::One(one) => std::slice::from_ref(one),
            OneOrMany::Many(many) => many,
        }
    }
}

/// One entry of a rule's `args` or `unless` list: a JSON Pointer into the
/// arguments plus exactly one operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawArgMatcher {
    pub(crate) pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) equals: Option<Value>,
    #[serde(default, rename = "in", skip_serializing_if = "Option::is_none")]
    pub(crate) one_of: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) glob: Option<OneOrMany>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_len: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) range: Option<RawRange>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) path_within: Option<OneOrMany>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) url_host_in: Option<OneOrMany>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) url_scheme_in: Option<OneOrMany>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) exists: Option<bool>,

    // Operators the policy format defines but this version cannot evaluate.
    // They are parsed so the error can say so, instead of "unknown field".
    #[serde(default, skip_serializing)]
    pub(crate) contains_secret: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) matches: Option<Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawRange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max: Option<f64>,
}
