/// The answer to a yes-or-no question about a value, when the value may be
/// one nobody can answer the question for.
///
/// `Unclear` is not a polite `No`. A check that cannot tell must say so, and
/// leave it to the caller to fail in the safe direction: the policy engine
/// treats an unclear argument as not satisfying a rule that allows and as
/// satisfying a rule that asks or denies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement {
    /// The value has the property.
    Yes,
    /// The value does not have the property.
    No,
    /// The question cannot be answered for this value. The text says why, in
    /// words fit to show a person: "contains a NUL byte".
    Unclear(String),
}

impl Judgement {
    /// `Yes` or `No`.
    pub fn of(holds: bool) -> Self {
        if holds { Judgement::Yes } else { Judgement::No }
    }

    /// An `Unclear` with this reason.
    pub fn unclear(reason: impl Into<String>) -> Self {
        Judgement::Unclear(reason.into())
    }

    /// Whether this is `Yes`.
    pub fn is_yes(&self) -> bool {
        matches!(self, Judgement::Yes)
    }

    /// "All of these hold": `No` if any is `No`, otherwise `Unclear` if any
    /// is unclear, otherwise `Yes`. The first unclear reason is kept.
    pub fn all(judgements: impl IntoIterator<Item = Judgement>) -> Self {
        let mut unclear = None;
        for judgement in judgements {
            match judgement {
                Judgement::No => return Judgement::No,
                Judgement::Unclear(reason) => {
                    unclear.get_or_insert(reason);
                }
                Judgement::Yes => {}
            }
        }
        unclear.map_or(Judgement::Yes, Judgement::Unclear)
    }

    /// "Any of these holds": `Yes` if any is `Yes`, otherwise `Unclear` if
    /// any is unclear, otherwise `No`. The first unclear reason is kept.
    pub fn any(judgements: impl IntoIterator<Item = Judgement>) -> Self {
        let mut unclear = None;
        for judgement in judgements {
            match judgement {
                Judgement::Yes => return Judgement::Yes,
                Judgement::Unclear(reason) => {
                    unclear.get_or_insert(reason);
                }
                Judgement::No => {}
            }
        }
        unclear.map_or(Judgement::No, Judgement::Unclear)
    }

    /// "This does not hold". An unclear answer stays unclear.
    #[must_use]
    pub fn negate(self) -> Self {
        match self {
            Judgement::Yes => Judgement::No,
            Judgement::No => Judgement::Yes,
            unclear @ Judgement::Unclear(_) => unclear,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Judgement::{self, No, Yes};

    fn unclear(reason: &str) -> Judgement {
        Judgement::unclear(reason)
    }

    #[test]
    fn all_and_any_follow_three_valued_logic() {
        assert_eq!(Judgement::all([]), Yes);
        assert_eq!(Judgement::any([]), No);
        assert_eq!(Judgement::all([Yes, Yes]), Yes);
        assert_eq!(Judgement::all([Yes, unclear("a"), No]), No);
        assert_eq!(
            Judgement::all([Yes, unclear("a"), unclear("b")]),
            unclear("a")
        );
        assert_eq!(Judgement::any([No, No]), No);
        assert_eq!(Judgement::any([No, unclear("a"), Yes]), Yes);
        assert_eq!(
            Judgement::any([No, unclear("a"), unclear("b")]),
            unclear("a")
        );
    }

    #[test]
    fn negation_keeps_an_unclear_answer_unclear() {
        assert_eq!(Yes.negate(), No);
        assert_eq!(No.negate(), Yes);
        assert_eq!(unclear("why").negate(), unclear("why"));
        assert!(Judgement::of(true).is_yes());
        assert!(!unclear("why").is_yes());
    }
}
