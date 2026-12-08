//! Checks on the values that pass through keepgate: path and URL
//! validators, JSON Schema validation of arguments, a text normaliser,
//! prompt-injection rules and secret detectors.
//!
//! Everything here is a pure function of its input: no file is opened, no
//! name is resolved, no clock is read. That keeps the checks fast, testable
//! and fuzzable, and it sets their limit: a path check that does not touch
//! the filesystem cannot see a symbolic link, and a URL check that does not
//! resolve names cannot see where a hostname points. Each module says what
//! it does not catch.
//!
//! # Three answers, not two
//!
//! A validator is asked a question such as "is this path inside that
//! directory?". Sometimes the honest answer is neither yes nor no: the value
//! has a NUL byte in it, or is a relative path whose base keepgate does not
//! know, or is a URL that two parsers would read differently. Those answers
//! are [`Judgement::Unclear`], and the policy engine resolves them against
//! whoever is asking: an unclear value never satisfies a rule that allows,
//! and always satisfies a rule that restricts.

pub mod classifier;
mod confusables;
pub mod encoding;
pub mod injection;
pub mod normalize;
pub mod path;
pub mod schema;
pub mod secrets;
pub mod url;

pub use keepgate_core::Judgement;

#[cfg(test)]
mod proptests;
