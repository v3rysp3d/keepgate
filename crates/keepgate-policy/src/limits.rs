//! The `[pins]` section and the `[[limit]]` blocks.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    PolicyError,
    config::RawTarget,
    labels::RawFlowRule,
    matcher::NameSet,
    settings::{parse_duration, parse_size},
};

/// Whether tool definitions are compared with the ones approved earlier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PinMode {
    /// A tool whose definition is not the approved one is acted on as
    /// `on_change` says. The default.
    #[default]
    Enforce,
    /// A change is recorded and nothing is withheld.
    Warn,
    /// Definitions are not recorded or compared.
    Off,
}

/// What happens to the tools of a server keepgate has no pins for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirstSeen {
    /// Pin what the server lists the first time it is seen. The default.
    #[default]
    Trust,
    /// Treat every tool as unapproved until `keepgate pins approve`.
    Ask,
}

/// What `enforce` does with a tool whose definition is not the approved one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PinChange {
    /// Hide the tool and refuse calls to it. The default.
    #[default]
    Block,
    /// Leave the tool listed and put every call to it to a human.
    Ask,
}

/// The `[pins]` section.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinSettings {
    /// Whether pins are kept and what a mismatch does.
    #[serde(default)]
    pub mode: PinMode,
    /// What happens the first time a server is seen.
    #[serde(default)]
    pub on_first_seen: FirstSeen,
    /// What `enforce` does with a changed or new tool.
    #[serde(default)]
    pub on_change: PinChange,
}

impl PinSettings {
    /// Pinning switched off: what keepgate runs with when it is given no
    /// policy file.
    pub fn off() -> Self {
        PinSettings {
            mode: PinMode::Off,
            ..PinSettings::default()
        }
    }

    pub(crate) fn is_default(&self) -> bool {
        *self == PinSettings::default()
    }
}

/// What to do with a call to a tool that a flagged result asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SteeredCalls {
    /// Put the call to a person, whatever the policy says. The default.
    #[default]
    Ask,
    /// Refuse the call.
    Deny,
    /// Do not remember which tools results name.
    Off,
}

/// The `[flow]` section: rules that look at a result and the call that
/// follows it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FlowSettings {
    /// What a call to a tool named by a flagged result is held to.
    pub steered_calls: SteeredCalls,
}

impl FlowSettings {
    /// Nothing remembered: what keepgate runs with when it is given no
    /// policy file.
    pub fn off() -> Self {
        FlowSettings {
            steered_calls: SteeredCalls::Off,
        }
    }
}

/// The flow part of the file as written. TOML cannot have `[flow]` and
/// `[[flow]]` together, so there are two spellings: a list of rules
/// (`[[flow]]`), or a table that holds the setting and the rules
/// (`[flow]` with `steered_calls` and `[[flow.rule]]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct RawFlow {
    pub(crate) steered_calls: SteeredCalls,
    #[serde(rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub(crate) rules: Vec<RawFlowRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowTable {
    #[serde(default)]
    steered_calls: SteeredCalls,
    #[serde(default, rename = "rule")]
    rules: Vec<RawFlowRule>,
}

impl<'de> Deserialize<'de> for RawFlow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RawFlow;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a `[flow]` table or a list of `[[flow]]` rules")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                let table =
                    FlowTable::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(RawFlow {
                    steered_calls: table.steered_calls,
                    rules: table.rules,
                })
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> Result<Self::Value, A::Error> {
                let rules = Vec::<RawFlowRule>::deserialize(
                    serde::de::value::SeqAccessDeserializer::new(seq),
                )?;
                Ok(RawFlow {
                    steered_calls: SteeredCalls::default(),
                    rules,
                })
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

impl RawFlow {
    /// What keepgate runs with when it is given no policy file.
    pub(crate) fn off() -> Self {
        RawFlow {
            steered_calls: SteeredCalls::Off,
            rules: Vec::new(),
        }
    }

    pub(crate) fn is_default(&self) -> bool {
        *self == RawFlow::default()
    }
}

/// Whether a rate limit counts each tool on its own or all the tools it
/// names together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitScope {
    /// One bucket for each tool the block matches. The default.
    #[default]
    Tool,
    /// One bucket shared by every tool the block matches.
    Server,
}

/// What to do with a result over `max_result`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OversizeResult {
    /// Cut the result to the limit and say so in it. The default.
    #[default]
    Truncate,
    /// Replace the result with an error.
    Deny,
}

/// A size written as a number of bytes or as text (`256KiB`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawSize {
    Number(u64),
    Text(String),
}

/// A `[[limit]]` block as written.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawLimit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
    #[serde(rename = "match", default = "RawTarget::any")]
    pub(crate) target: RawTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) burst: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) per: Option<LimitScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_result: Option<RawSize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) on_oversize: Option<OversizeResult>,

    // Keys the format defines that this version does not enforce. They are
    // parsed so the error can say so.
    #[serde(default, skip_serializing)]
    pub(crate) max_concurrent: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) cost_per_call: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) budget: Option<Value>,
    #[serde(default, skip_serializing)]
    pub(crate) repeat: Option<Value>,
}

/// A call rate: `count` calls every `per`, with up to `burst` at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Calls allowed in each period, on average.
    pub count: u32,
    /// The period.
    pub per: Duration,
    /// The most calls that can be made at once: the bucket's size.
    pub burst: u32,
}

impl Rate {
    /// Time for one call's worth of the bucket to refill.
    pub fn interval(&self) -> Duration {
        self.per / self.count.max(1)
    }
}

/// Parse `60/min` and the like into a count and a period.
fn parse_rate(text: &str) -> Result<(u32, Duration), String> {
    let bad = || format!("`{text}` is not a rate such as `60/min`, `5/s` or `1000/h`");
    let (count, unit) = text.split_once('/').ok_or_else(bad)?;
    let count: u32 = count.trim().parse().map_err(|_| bad())?;
    let per = match unit.trim() {
        "s" | "sec" | "second" => Duration::from_secs(1),
        "m" | "min" | "minute" => Duration::from_secs(60),
        "h" | "hour" => Duration::from_secs(3600),
        "d" | "day" => Duration::from_secs(86_400),
        // `10/30s`: a count over a stated duration.
        other => parse_duration(other).map_err(|_| bad())?,
    };
    if count == 0 || per.is_zero() {
        return Err(format!("`{text}`: a rate must be above zero"));
    }
    Ok((count, per))
}

/// One compiled `[[limit]]` block.
#[derive(Debug, Clone)]
pub struct Limit {
    /// The block's `id`, or its position in the file (`1`, `2`, …).
    pub id: String,
    servers: NameSet,
    tools: NameSet,
    /// The call rate, if the block sets one.
    pub rate: Option<Rate>,
    /// What a rate bucket is shared by.
    pub scope: LimitScope,
    /// The largest result passed on, in bytes, if the block sets one.
    pub max_result: Option<u64>,
    /// What happens to a larger one.
    pub on_oversize: OversizeResult,
}

/// The smallest `max_result`: room for the notice a cut result carries.
const MIN_MAX_RESULT: u64 = 1024;

impl Limit {
    pub(crate) fn compile(position: usize, raw: &RawLimit) -> Result<Self, PolicyError> {
        let id = raw.id.clone().unwrap_or_else(|| (position + 1).to_string());
        let name = format!("<limit {id}>");
        let err = |message: String| PolicyError::rule(&name, message);
        if id.trim().is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(err(
                "`id` must be made of letters, digits, `-`, `_` and `.`".to_owned(),
            ));
        }
        for (key, present) in [
            ("max_concurrent", raw.max_concurrent.is_some()),
            ("cost_per_call", raw.cost_per_call.is_some()),
            ("budget", raw.budget.is_some()),
            ("repeat", raw.repeat.is_some()),
        ] {
            if present {
                return Err(err(format!(
                    "`{key}` is part of the policy format but is not implemented in this \
                     version of keepgate; a limit block may set `rate`, `burst`, `per`, \
                     `max_result` and `on_oversize`"
                )));
            }
        }
        let rate = raw
            .rate
            .as_deref()
            .map(parse_rate)
            .transpose()
            .map_err(|message| err(format!("`rate`: {message}")))?
            .map(|(count, per)| Rate {
                count,
                per,
                burst: raw.burst.unwrap_or(count),
            });
        if rate.is_none() && (raw.burst.is_some() || raw.per.is_some()) {
            return Err(err("`burst` and `per` need `rate`".to_owned()));
        }
        if raw.burst == Some(0) {
            return Err(err("`burst` must be at least 1".to_owned()));
        }
        let max_result = match &raw.max_result {
            None => None,
            Some(RawSize::Number(n)) => Some(*n),
            Some(RawSize::Text(text)) => {
                Some(parse_size(text).map_err(|message| err(format!("`max_result`: {message}")))?)
            }
        };
        if max_result.is_some_and(|max| max < MIN_MAX_RESULT) {
            return Err(err("`max_result` must be at least 1KiB".to_owned()));
        }
        if max_result.is_none() && raw.on_oversize.is_some() {
            return Err(err("`on_oversize` needs `max_result`".to_owned()));
        }
        if rate.is_none() && max_result.is_none() {
            return Err(err(
                "a limit needs `rate`, `max_result` or both; without either it limits nothing"
                    .to_owned(),
            ));
        }
        Ok(Limit {
            servers: NameSet::compile(&name, "server", &raw.target.server)?,
            tools: NameSet::compile(&name, "tool", &raw.target.tool)?,
            id,
            rate,
            scope: raw.per.unwrap_or_default(),
            max_result,
            on_oversize: raw.on_oversize.unwrap_or_default(),
        })
    }

    /// Whether the block is addressed to this server and tool.
    pub fn applies(&self, server: &str, tool: &str) -> bool {
        self.servers.matches(server) && self.tools.matches(tool)
    }

    /// One line saying what the block limits, for `policy check` and
    /// `policy explain`.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(rate) = &self.rate {
            let per = match rate.per.as_secs() {
                1 => "s".to_owned(),
                60 => "min".to_owned(),
                3600 => "h".to_owned(),
                86_400 => "d".to_owned(),
                secs => format!("{secs}s"),
            };
            parts.push(format!(
                "{}/{per} (burst {}) per {}",
                rate.count,
                rate.burst,
                match self.scope {
                    LimitScope::Tool => "tool",
                    LimitScope::Server => "server",
                }
            ));
        }
        if let Some(max) = self.max_result {
            parts.push(format!(
                "results over {max} bytes are {}",
                match self.on_oversize {
                    OversizeResult::Truncate => "cut",
                    OversizeResult::Deny => "refused",
                }
            ));
        }
        parts.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    fn limits(text: &str) -> Result<Vec<Limit>, PolicyError> {
        Config::from_toml(&format!("version = 1\n{text}")).map(|c| c.policy.limits().to_vec())
    }

    #[test]
    fn rates_are_read() {
        assert_eq!(parse_rate("60/min"), Ok((60, Duration::from_secs(60))));
        assert_eq!(parse_rate("5/s"), Ok((5, Duration::from_secs(1))));
        assert_eq!(parse_rate("1000/h"), Ok((1000, Duration::from_secs(3600))));
        assert_eq!(parse_rate("10/30s"), Ok((10, Duration::from_secs(30))));
        for bad in [
            "",
            "60",
            "/min",
            "0/min",
            "x/min",
            "5/fortnight",
            "-1/s",
            "5/0s",
        ] {
            assert!(parse_rate(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_limit_block_compiles() {
        let limits = limits(
            r#"
            [[limit]]
            match = { server = "fs", tool = "read_*" }
            rate = "60/min"
            burst = 20
            max_result = "256KiB"

            [[limit]]
            id = "search"
            rate = "2/s"
            per = "server"
            on_oversize = "deny"
            max_result = 4096
            "#,
        )
        .unwrap();
        assert_eq!(limits.len(), 2);
        assert_eq!(limits[0].id, "1");
        assert_eq!(
            limits[0].rate,
            Some(Rate {
                count: 60,
                per: Duration::from_secs(60),
                burst: 20
            })
        );
        assert_eq!(limits[0].rate.unwrap().interval(), Duration::from_secs(1));
        assert_eq!(limits[0].max_result, Some(256 << 10));
        assert_eq!(limits[0].on_oversize, OversizeResult::Truncate);
        assert!(limits[0].applies("fs", "read_file"));
        assert!(!limits[0].applies("fs", "write_file"));
        assert!(!limits[0].applies("web", "read_file"));
        assert_eq!(limits[1].id, "search");
        // Without `burst` the bucket holds one period's worth.
        assert_eq!(limits[1].rate.unwrap().burst, 2);
        assert_eq!(limits[1].scope, LimitScope::Server);
        assert!(limits[1].applies("anything", "at_all"));
        assert_eq!(
            limits[0].describe(),
            "60/min (burst 20) per tool; results over 262144 bytes are cut"
        );
    }

    #[test]
    fn limits_that_cannot_be_enforced_are_rejected() {
        let cases = [
            ("[[limit]]\nmatch = { tool = \"*\" }", "limits nothing"),
            ("[[limit]]\nrate = \"fast\"", "is not a rate"),
            ("[[limit]]\nburst = 3\nmax_result = 4096", "need `rate`"),
            ("[[limit]]\nrate = \"1/s\"\nburst = 0", "at least 1"),
            ("[[limit]]\nmax_result = 10", "at least 1KiB"),
            ("[[limit]]\nmax_result = \"2MB\"", "is not a size"),
            (
                "[[limit]]\nrate = \"1/s\"\non_oversize = \"deny\"",
                "needs `max_result`",
            ),
            (
                "[[limit]]\nrate = \"1/s\"\nmax_concurrent = 4",
                "not implemented",
            ),
            (
                "[[limit]]\nrate = \"1/s\"\ncost_per_call = 0.01",
                "not implemented",
            ),
            (
                "[[limit]]\nrate = \"1/s\"\nrepeat = { same_args = 3 }",
                "not implemented",
            ),
            ("[[limit]]\nid = \"a b\"\nrate = \"1/s\"", "`id` must be"),
            (
                "[[limit]]\nid = \"a\"\nrate = \"1/s\"\n[[limit]]\nid = \"a\"\nrate = \"1/s\"",
                "duplicate limit id `a`",
            ),
            ("[[limit]]\nrate = \"1/s\"\nfrobnicate = 1", "unknown field"),
            ("[pins]\nmode = \"sometimes\"", "unknown variant"),
            ("[pins]\non_change = \"allow\"", "unknown variant"),
        ];
        for (text, expected) in cases {
            let error = limits(text).expect_err(text).to_string();
            assert!(error.contains(expected), "{text}: {error}");
        }
    }

    #[test]
    fn pins_default_to_enforce_trust_block() {
        let config = Config::from_toml("version = 1").unwrap();
        assert_eq!(*config.policy.pins(), PinSettings::default());
        assert_eq!(config.policy.pins().mode, PinMode::Enforce);
        assert_eq!(config.policy.pins().on_first_seen, FirstSeen::Trust);
        assert_eq!(config.policy.pins().on_change, PinChange::Block);
        let config = Config::from_toml(
            "version = 1\n[pins]\nmode = \"warn\"\non_first_seen = \"ask\"\non_change = \"ask\"",
        )
        .unwrap();
        assert_eq!(
            *config.policy.pins(),
            PinSettings {
                mode: PinMode::Warn,
                on_first_seen: FirstSeen::Ask,
                on_change: PinChange::Ask
            }
        );
        // With no policy file nothing is pinned.
        assert_eq!(crate::Policy::allow_all().pins().mode, PinMode::Off);
    }

    #[test]
    fn limits_and_pins_are_part_of_the_policy_hash() {
        let hash = |text: &str| {
            Config::from_toml(&format!("version = 1\n{text}"))
                .unwrap()
                .policy
                .hash()
                .to_owned()
        };
        assert_ne!(hash(""), hash("[[limit]]\nrate = \"1/s\""));
        assert_ne!(
            hash("[[limit]]\nrate = \"1/s\""),
            hash("[[limit]]\nrate = \"2/s\"")
        );
        assert_ne!(hash(""), hash("[pins]\nmode = \"warn\""));
        // Spelling out the defaults changes nothing.
        assert_eq!(hash(""), hash("[pins]\nmode = \"enforce\""));
    }

    #[test]
    fn steered_calls_default_to_ask() {
        use crate::{FlowSettings, SteeredCalls};
        let config = Config::from_toml("version = 1").unwrap();
        assert_eq!(config.policy.flow().steered_calls, SteeredCalls::Ask);
        for (text, want) in [
            ("ask", SteeredCalls::Ask),
            ("deny", SteeredCalls::Deny),
            ("off", SteeredCalls::Off),
        ] {
            let config =
                Config::from_toml(&format!("version = 1\n[flow]\nsteered_calls = \"{text}\""))
                    .unwrap();
            assert_eq!(
                *config.policy.flow(),
                FlowSettings {
                    steered_calls: want
                }
            );
        }
        assert_eq!(
            crate::Policy::allow_all().flow().steered_calls,
            SteeredCalls::Off
        );
        let hash = |text: &str| {
            Config::from_toml(&format!("version = 1\n{text}"))
                .unwrap()
                .policy
                .hash()
                .to_owned()
        };
        assert_eq!(hash(""), hash("[flow]\nsteered_calls = \"ask\""));
        assert_ne!(hash(""), hash("[flow]\nsteered_calls = \"off\""));
    }
}
