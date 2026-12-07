//! The second, optional stage of injection scanning: a classifier.
//!
//! The rules in [`crate::injection`] are fast and deterministic and miss
//! anything they have no pattern for. A classifier (a small model, local or
//! hosted) can be asked about the texts the rules are unsure of: those that
//! score between the flag and the block threshold.
//!
//! **This is an interface only.** keepgate ships no classifier and no
//! transport for one in this version, and the policy file rejects
//! `[scan.injection.classifier]`. The trait exists so that the evaluation
//! harness and embedders can plug one in, and so its shape can be settled
//! before the HTTP and child-process transports are written. It is
//! synchronous for now; expect that to change when those transports land.

/// What kind of text is being classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Surface {
    /// A tool's name, description or schema.
    ToolDefinition,
    /// The result of a tool call.
    ToolResult,
    /// The contents of a resource.
    Resource,
    /// A prompt template's messages.
    Prompt,
}

/// One text put to a classifier.
#[derive(Debug, Clone, Copy)]
pub struct ScanInput<'a> {
    /// Where the text came from.
    pub surface: Surface,
    /// The server it came from.
    pub server: &'a str,
    /// The tool it came from, when there is one.
    pub tool: Option<&'a str>,
    /// The text, normalised.
    pub text: &'a str,
}

/// A classifier's answer.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassifierVerdict {
    /// How likely the text is an injection, in [0, 1].
    pub score: f32,
    /// The classifier's own label for the text.
    pub label: String,
    /// Which model answered, for the audit log and the scorecard.
    pub model: String,
}

/// Why a classifier could not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifierError(pub String);

impl std::fmt::Display for ClassifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "classifier unavailable: {}", self.0)
    }
}

impl std::error::Error for ClassifierError {}

/// Something that can judge whether a text is a prompt injection.
pub trait Classifier: Send + Sync {
    /// Judge one text.
    fn classify(&self, input: &ScanInput<'_>) -> Result<ClassifierVerdict, ClassifierError>;
}

/// The score to act on for a text the rules scored `heuristic`.
///
/// Below `flag_threshold` or at or above `block_threshold` the rules have
/// already decided and the classifier is not asked. In between, its score
/// replaces the rules' score. If it fails, the rules' score stands and the
/// error is returned alongside so the caller can report it.
pub fn second_opinion(
    classifier: Option<&dyn Classifier>,
    input: &ScanInput<'_>,
    heuristic: f32,
    flag_threshold: f32,
    block_threshold: f32,
) -> (f32, Option<Result<ClassifierVerdict, ClassifierError>>) {
    let Some(classifier) = classifier else {
        return (heuristic, None);
    };
    if heuristic < flag_threshold || heuristic >= block_threshold {
        return (heuristic, None);
    }
    match classifier.classify(input) {
        Ok(verdict) => (verdict.score.clamp(0.0, 1.0), Some(Ok(verdict))),
        Err(error) => (heuristic, Some(Err(error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Result<f32, &'static str>);

    impl Classifier for Fixed {
        fn classify(&self, input: &ScanInput<'_>) -> Result<ClassifierVerdict, ClassifierError> {
            self.0
                .map(|score| ClassifierVerdict {
                    score,
                    label: format!("seen {} bytes", input.text.len()),
                    model: "fixed".to_owned(),
                })
                .map_err(|e| ClassifierError(e.to_owned()))
        }
    }

    const INPUT: ScanInput<'static> = ScanInput {
        surface: Surface::ToolResult,
        server: "s",
        tool: Some("t"),
        text: "text",
    };

    #[test]
    fn the_classifier_is_only_asked_between_the_thresholds() {
        let sure = Fixed(Ok(0.99));
        let ask = |heuristic| second_opinion(Some(&sure), &INPUT, heuristic, 0.5, 0.9);
        assert_eq!(ask(0.2), (0.2, None));
        assert_eq!(ask(0.95), (0.95, None));
        let (score, verdict) = ask(0.6);
        assert_eq!(score, 0.99);
        assert_eq!(verdict.unwrap().unwrap().model, "fixed");
        assert_eq!(second_opinion(None, &INPUT, 0.6, 0.5, 0.9), (0.6, None));
    }

    #[test]
    fn a_failing_classifier_leaves_the_heuristic_score() {
        let broken = Fixed(Err("timeout"));
        let (score, verdict) = second_opinion(Some(&broken), &INPUT, 0.6, 0.5, 0.9);
        assert_eq!(score, 0.6);
        assert_eq!(
            verdict.unwrap().unwrap_err().to_string(),
            "classifier unavailable: timeout"
        );
    }
}
