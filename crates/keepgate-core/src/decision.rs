use std::fmt;

use serde::{Deserialize, Serialize};

/// What the gateway does with a call.
///
/// The variants are ordered by severity, so the most severe of several
/// decisions is simply their maximum: `Deny > Ask > Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Forward the call.
    Allow,
    /// Stop and ask a human before forwarding.
    Ask,
    /// Refuse the call.
    Deny,
}

impl Decision {
    /// The lowercase name used in policy files and audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Ask => "ask",
            Decision::Deny => "deny",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::Decision;

    #[test]
    fn severity_order_is_allow_ask_deny() {
        assert!(Decision::Allow < Decision::Ask);
        assert!(Decision::Ask < Decision::Deny);
        let most_severe = [Decision::Ask, Decision::Deny, Decision::Allow]
            .into_iter()
            .max();
        assert_eq!(most_severe, Some(Decision::Deny));
    }

    #[test]
    fn serialises_as_lowercase() {
        assert_eq!(serde_json::to_string(&Decision::Ask).unwrap(), "\"ask\"");
        let parsed: Decision = serde_json::from_str("\"deny\"").unwrap();
        assert_eq!(parsed, Decision::Deny);
    }
}
