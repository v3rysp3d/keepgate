use std::path::PathBuf;

/// Why a policy file was rejected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// The file could not be read.
    #[error("cannot read policy file {path}: {source}")]
    Io {
        /// The file that was being read.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML, or has keys this version does not accept.
    #[error("invalid policy file: {0}")]
    Parse(#[from] toml::de::Error),
    /// `version` is not one this build understands.
    #[error("unsupported policy version {found}; this build of keepgate reads version {supported}")]
    UnsupportedVersion {
        /// The version in the file.
        found: u32,
        /// The version this build reads.
        supported: u32,
    },
    /// A rule is well-formed TOML but does not make sense.
    #[error("rule `{rule}`: {message}")]
    Rule {
        /// The offending rule's id.
        rule: String,
        /// What is wrong with it.
        message: String,
    },
    /// An `[[upstream]]` block does not make sense.
    #[error("upstream `{name}`: {message}")]
    Upstream {
        /// The offending block's name.
        name: String,
        /// What is wrong with it.
        message: String,
    },
    /// Two `[[upstream]]` blocks share a name.
    #[error("duplicate upstream name `{0}`")]
    DuplicateUpstream(String),
    /// Two rules share an id.
    #[error("duplicate rule id `{0}`")]
    DuplicateRuleId(String),
}

impl PolicyError {
    pub(crate) fn rule(rule: &str, message: impl Into<String>) -> Self {
        PolicyError::Rule {
            rule: rule.to_owned(),
            message: message.into(),
        }
    }
}
