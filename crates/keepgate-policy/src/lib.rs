//! The keepgate policy engine.
//!
//! A policy is a set of rules plus a default. Each rule names the servers and
//! tools it applies to, optionally constrains the call's arguments, and
//! carries a decision: `allow`, `ask` or `deny`.
//!
//! # Evaluation
//!
//! Every rule that fits the call contributes its decision and the most severe
//! one wins (`deny` beats `ask` beats `allow`). If no rule fits, the default
//! applies. There is no rule ordering to reason about, which gives two
//! properties this crate tests with `proptest`:
//!
//! * evaluation is independent of the order rules are written in, and
//! * once a rule has matched a call, adding more rules can only keep the
//!   decision or make it more severe. In particular no rule can weaken a
//!   denial made by another rule.
//!
//! The default is deliberately outside the second property: it is what happens
//! when nothing matched, so the first rule to match replaces it.
//!
//! # Failing closed
//!
//! Parsing is strict. An unknown key, an unknown operator, or a section this
//! version does not enforce is an error, not a warning: a gateway that
//! silently ignored `[scan.secrets]` would claim protection it does not give.
//!
//! This crate is pure. It reads no files except through [`Config::load`] and
//! never touches the network.

mod compile;
mod config;
mod env;
mod error;
mod labels;
mod limits;
mod matcher;
mod settings;
mod testfile;

pub use compile::{MatchedRule, Policy, Verdict};
pub use config::{AskFallback, AuditSettings, Config, Defaults, SchemaMode, Upstream};
pub use env::{DEFAULT_INHERITED, EnvAllowlist, SelectedEnv};
pub use error::PolicyError;
pub use labels::{FlowRule, FlowSpec, Label};
pub use limits::{
    FirstSeen, FlowSettings, Limit, LimitScope, OversizeResult, PinChange, PinMode, PinSettings,
    Rate, SteeredCalls,
};
pub use settings::{
    ApprovalChannel, ApprovalSettings, ArgumentSecretAction, ClassifierSettings, DefinitionAction,
    InjectionSettings, OversizeAction, ResultAction, ResultSecretAction, ScanSettings,
    SecretSettings, StateSettings, UnreadDefinitions,
};
pub use testfile::{CaseResult, TestFile};

#[cfg(test)]
mod proptests;
