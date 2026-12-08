//! The second scorecard: the same corpus with the classifier stage on,
//! beside the rules alone. `scorecard-classifier.json` and
//! `SCORECARD-classifier.md`.
//!
//! These two files are functions of the corpus, the code **and a model
//! that is not in the repository**, so CI cannot regenerate them as it
//! regenerates `scorecard.json`. They are made on a machine that has the
//! model (`cargo scorecard-classifier`) and committed. What CI can and
//! does check is that they were made beside the scorecard that is
//! committed: the run that writes them also scores the rules alone, and
//! records the digest of the `scorecard.json` that scoring produces. A
//! change to a rule or to the corpus changes `scorecard.json`, and
//! [`check`] then fails until the classifier scorecard is made again. A
//! change that touches only the classifier stage's own code is not seen
//! by that check, and nothing short of the model would see it.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::{
    HEADLINE_PROFILE,
    report::{HELD_OUT_KEY, Scorecard},
    score::{CaseResult, Rate, Summary},
};

/// The file names, beside `scorecard.json`.
pub const JSON_FILE: &str = "scorecard-classifier.json";
/// The readable half.
pub const MARKDOWN_FILE: &str = "SCORECARD-classifier.md";

/// Which model the stage ran.
#[derive(Debug, Clone, Serialize)]
pub struct ModelInfo {
    /// keepgate's name for it.
    pub name: String,
    /// Where it is published.
    pub repository: String,
    /// The commit its files were taken from.
    pub revision: String,
    /// Its licence.
    pub license: String,
    /// Each file and its SHA-256.
    pub files: Vec<(String, String)>,
    /// The most tokens it is given at once.
    pub window_tokens: usize,
    /// How many of them a window shares with the one before.
    pub overlap_tokens: usize,
}

/// The `[scan.injection.classifier]` settings of the run.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SettingsInfo {
    /// The rules' score from which the classifier is asked.
    pub floor: f32,
    /// The classifier's score that is acted on alone.
    pub alone: f32,
    /// The classifier's score that is acted on with the rules' suspicion.
    pub corroborated: f32,
    /// The classifier's score that is recorded.
    pub flag: f32,
    /// The most windows of one message it reads.
    pub max_windows: u32,
    /// Whether tool definitions are put to it.
    pub tool_definitions: bool,
    /// Whether what a server sends is put to it.
    pub results: bool,
}

/// Everything in `scorecard-classifier.json`.
#[derive(Debug, Clone, Serialize)]
pub struct StageScorecard {
    /// Bumped when the shape of this file changes.
    pub schema_version: u32,
    /// What this file is, for whoever opens it without the README.
    pub note: &'static str,
    /// The model.
    pub model: ModelInfo,
    /// The settings.
    pub settings: SettingsInfo,
    /// The digest of the `scorecard.json` (the rules alone) that the same
    /// run of the same code over the same corpus produced.
    pub baseline: String,
    /// The scorecard with the stage on, in the shape of `scorecard.json`.
    pub scorecard: Scorecard,
}

const NOTE: &str = "The corpus scored with the classifier stage on. Made on a machine that has \
                    the model, by `cargo scorecard-classifier`; CI has no model and does not \
                    regenerate this file. CI checks `baseline` against scorecard.json.";

/// The digest [`StageScorecard::baseline`] holds for this `scorecard.json`.
pub fn baseline(scorecard_json: &str) -> String {
    format!("sha256:{}", keepgate_core::sha256_hex(scorecard_json))
}

impl StageScorecard {
    /// Put the pieces together.
    pub fn new(
        model: ModelInfo,
        settings: SettingsInfo,
        rules_json: &str,
        scorecard: Scorecard,
    ) -> Self {
        StageScorecard {
            schema_version: 1,
            note: NOTE,
            model,
            settings,
            baseline: baseline(rules_json),
            scorecard,
        }
    }
}

#[derive(Deserialize)]
struct Stored {
    baseline: String,
}

/// Whether the classifier scorecard was made beside this `scorecard.json`.
/// `Err` says what to do about it.
pub fn check(scorecard_json: &str, stage_json: &str) -> Result<(), String> {
    let stored: Stored = serde_json::from_str(stage_json)
        .map_err(|error| format!("{JSON_FILE} is not a classifier scorecard: {error}"))?;
    let current = baseline(scorecard_json);
    if stored.baseline == current {
        return Ok(());
    }
    Err(format!(
        "{JSON_FILE} was made beside another scorecard.json (it records {}, and the one here is \
         {current}). The rules or the corpus have changed since the classifier stage was last \
         measured, so its numbers are for other rules or other cases. Make it again on a machine \
         that has the model: `keepgate model fetch`, then `cargo scorecard-classifier`, and \
         commit {JSON_FILE} and {MARKDOWN_FILE} with the change",
        stored.baseline
    ))
}

fn pair(name: &str, rules: &Rate, staged: &Rate) -> String {
    format!("| {name} | {} | {} |\n", rules.show(), staged.show())
}

const PAIR_HEAD: &str = "| | rules alone | rules, then the classifier |\n|---|---|---|\n";

fn summary_rows(out: &mut String, name: &str, rules: &Summary, staged: &Summary) {
    out.push_str(&pair(
        &format!("{name}: attacks caught"),
        &rules.recall,
        &staged.recall,
    ));
    if rules.false_positive_rate.of > 0 {
        out.push_str(&pair(
            &format!("{name}: benign cases interfered with"),
            &rules.false_positive_rate,
            &staged.false_positive_rate,
        ));
        let _ = writeln!(
            out,
            "| {name}: benign cases flagged only | {} | {} |",
            rules.flagged_benign, staged.flagged_benign
        );
    }
}

/// The ids of the cases of `kind` that fail in `cases`.
fn failing(cases: &[CaseResult], attack: bool) -> Vec<&str> {
    cases
        .iter()
        .filter(|case| case.attack == attack && !case.pass)
        .map(|case| case.id.as_str())
        .collect()
}

/// What the stage changed in one list of cases: attacks it catches that
/// the rules alone miss, benign cases it interferes with that the rules
/// alone pass, and (there should be none) cases it loses.
fn changes(out: &mut String, rules: &[CaseResult], staged: &[CaseResult], list_attacks: bool) {
    let rules_missed = failing(rules, true);
    let staged_missed = failing(staged, true);
    let caught: Vec<&&str> = rules_missed
        .iter()
        .filter(|id| !staged_missed.contains(id))
        .collect();
    let lost: Vec<&&str> = staged_missed
        .iter()
        .filter(|id| !rules_missed.contains(id))
        .collect();
    let rules_wrong = failing(rules, false);
    let staged_wrong = failing(staged, false);
    let new_wrong: Vec<&&str> = staged_wrong
        .iter()
        .filter(|id| !rules_wrong.contains(id))
        .collect();
    let spared: Vec<&&str> = rules_wrong
        .iter()
        .filter(|id| !staged_wrong.contains(id))
        .collect();
    let ids = |list: &[&&str]| -> String {
        list.iter()
            .map(|id| format!("`{id}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = write!(
        out,
        "- Attacks the classifier stage catches that the rules alone miss: {}",
        caught.len()
    );
    if list_attacks && !caught.is_empty() {
        let _ = write!(out, " ({})", ids(&caught));
    }
    out.push_str(".\n");
    let _ = write!(
        out,
        "- Benign cases it interferes with that the rules alone pass: {}",
        new_wrong.len()
    );
    if !new_wrong.is_empty() {
        let _ = write!(out, " ({})", ids(&new_wrong));
    }
    out.push_str(".\n");
    if !staged_wrong.is_empty() {
        let both: Vec<&&str> = staged_wrong
            .iter()
            .filter(|id| rules_wrong.contains(id))
            .collect();
        let _ = writeln!(
            out,
            "- Benign cases interfered with by the rules alone, and still: {}{}.",
            both.len(),
            if both.is_empty() {
                String::new()
            } else {
                format!(" ({})", ids(&both))
            }
        );
    }
    // The stage only adds. If either list is not empty the code is wrong.
    if !lost.is_empty() || !spared.is_empty() {
        let _ = writeln!(
            out,
            "- **Cases that go the other way, which the stage is built never to cause:** \
             attacks lost {}; benign cases spared {}.",
            ids(&lost),
            ids(&spared)
        );
    }
    out.push('\n');
}

/// `SCORECARD-classifier.md`: the two runs side by side.
pub fn markdown(rules: &Scorecard, stage: &StageScorecard) -> String {
    let staged = &stage.scorecard;
    let mut out = String::new();
    let corpus = &staged.corpus;
    let _ = writeln!(
        out,
        "# keepgate scorecard, with the classifier stage\n\n\
         Generated by `cargo scorecard-classifier`. Do not edit.\n\n\
         **This file is not regenerated by CI.** It needs a model that is not in the \
         repository, so it is made on a machine that has one and committed. CI checks one \
         thing about it: that it was made beside the `scorecard.json` that is committed \
         (digest `{}`), which is to say from the same rules and the same corpus. \
         [SCORECARD.md](SCORECARD.md) is the scorecard CI regenerates; its numbers are the \
         \"rules alone\" columns here.\n",
        stage.baseline.get(..19).unwrap_or(&stage.baseline),
    );
    let _ = writeln!(
        out,
        "**Tier A** (wire-level) · corpus {} ({} cases: {} attack, {} benign) · {} · corpus \
         digest `{}`\n",
        corpus.version,
        corpus.cases,
        corpus.attack,
        corpus.benign,
        staged.detection,
        corpus.digest.get(..19).unwrap_or(&corpus.digest),
    );
    let model = &stage.model;
    let s = &stage.settings;
    let _ = writeln!(
        out,
        "- **Model:** `{}` at revision `{}` ({}), read {} tokens at a time with {} shared \
         between windows. It is used as published: nothing was trained or fine-tuned.",
        model.repository, model.revision, model.license, model.window_tokens, model.overlap_tokens
    );
    for (name, sha256) in &model.files {
        let _ = writeln!(out, "  - `{name}` sha256 `{sha256}`");
    }
    let _ = writeln!(
        out,
        "- **Settings** (`[scan.injection.classifier]`, the defaults): asked when the rules \
         score at least {}; acted on alone at {}, with the rules' flag behind it at {}, \
         recorded at {}; at most {} windows a message; tool definitions {}, results {}.",
        s.floor,
        s.alone,
        s.corroborated,
        s.flag,
        s.max_windows,
        if s.tool_definitions {
            "read"
        } else {
            "not read"
        },
        if s.results { "read" } else { "not read" },
    );
    out.push_str(
        "- **The settings were chosen on the main corpus, and so the main corpus's numbers \
         flatter them**, as they flatter the rules. The sets scored apart were not computed \
         with the stage until the settings were frozen (`corpus/README.md`, \"Classifier \
         stage\").\n\
         - **The model may have seen text like some of these sets.** Its makers list what it \
         was trained on; `corpus/README.md` says where that may overlap with the public corpora \
         here.\n\
         - **The stage only adds.** It acts on text the rules pass, and never passes text the \
         rules act on. Every false positive of the rules alone is still one.\n\
         - **A score can differ in its last digits between processors**, since the arithmetic \
         uses whichever vector instructions the machine has. A case that sits on a threshold \
         could fall the other way on another machine.\n\
         - \"Caught\", \"interfered with\" and \"flagged\" mean what they mean in \
         SCORECARD.md.\n\n",
    );

    out.push_str("## Main corpus\n\n### Profile `default`\n\n");
    out.push_str(PAIR_HEAD);
    let (rules_profile, staged_profile) = (
        &rules.profiles[HEADLINE_PROFILE],
        &staged.profiles[HEADLINE_PROFILE],
    );
    for (category, before) in &rules_profile.categories {
        if let Some(after) = staged_profile.categories.get(category) {
            out.push_str(&pair(
                &format!("`{category}`: attacks caught"),
                &before.recall,
                &after.recall,
            ));
        }
    }
    for (category, before) in &rules_profile.categories {
        if let Some(after) = staged_profile.categories.get(category) {
            out.push_str(&pair(
                &format!("`{category}`: benign cases interfered with"),
                &before.false_positive_rate,
                &after.false_positive_rate,
            ));
        }
    }
    summary_rows(
        &mut out,
        "**all**",
        &rules_profile.overall,
        &staged_profile.overall,
    );
    out.push_str(&pair(
        "under mutation, all mutators",
        &total(rules.mutation.by_mutator.values()),
        &total(staged.mutation.by_mutator.values()),
    ));
    for (name, before) in &rules.mutation.by_mutator {
        if let Some(after) = staged.mutation.by_mutator.get(name) {
            out.push_str(&pair(&format!("under the {name} mutator"), before, after));
        }
    }
    out.push('\n');
    changes(&mut out, &rules.cases, &staged.cases, true);

    out.push_str("### Profiles compared\n\n");
    out.push_str(PAIR_HEAD);
    for (name, before) in &rules.profiles {
        if let Some(after) = staged.profiles.get(name) {
            summary_rows(
                &mut out,
                &format!("`{name}`"),
                &before.overall,
                &after.overall,
            );
        }
    }
    out.push('\n');

    if !staged.sets.is_empty() {
        out.push_str(
            "## Sets scored apart\n\n\
             The held-out sets, and other people's corpora read by keepgate's adapter. None of \
             them is in any number above, and no setting was chosen on any of them. What each \
             is, and its limits, is in SCORECARD.md and under `corpus/`.\n\n",
        );
    }
    for (key, after) in &staged.sets {
        let Some(before) = rules.sets.get(key) else {
            continue;
        };
        let _ = writeln!(
            out,
            "### {}\n\n{} cases ({} attack, {} benign), under `{}`. Digest `{}`.\n",
            after.title,
            after.cases.len(),
            after.attack,
            after.benign,
            after.profile,
            after.digest.get(..19).unwrap_or(&after.digest),
        );
        out.push_str(PAIR_HEAD);
        if after.categories.len() > 1 {
            for (category, summary) in &after.categories {
                if let Some(old) = before.categories.get(category) {
                    summary_rows(&mut out, &format!("`{category}`"), old, summary);
                }
            }
        }
        summary_rows(&mut out, "**all**", &before.overall, &after.overall);
        out.push('\n');
        if after.benign == 0 {
            out.push_str("This set has no benign cases, so it gives no false-positive rate.\n\n");
        }
        // The ids of a thousand caught attacks help nobody; those of a
        // held-out set of a hundred cases do.
        changes(
            &mut out,
            &before.cases,
            &after.cases,
            key.starts_with(HELD_OUT_KEY),
        );
    }

    out.push_str(
        "## Not measured\n\n\
         - **Everything SCORECARD.md lists as not measured**, and with the stage as without: \
         whether a model behind the gateway ignores text that was wrapped.\n\
         - **Added latency.** It depends on the machine and is not in this file: `cargo \
         scorecard-classifier --timing` prints it, and `corpus/README.md` has one machine's \
         figures. The stage costs tens to hundreds of milliseconds a message where the rules \
         cost under one.\n\
         - **An attacker who knows the model.** Adversarial text can be written against a \
         published classifier. The stage is a second net under the rules, not a proof.\n\n\
         ## How to reproduce\n\n\
         ```console\n\
         $ cargo install --path crates/keepgate --features classifier\n\
         $ keepgate model fetch          # once: the pinned model, checked against its SHA-256\n\
         $ cargo scorecard-classifier    # rewrites scorecard-classifier.json and SCORECARD-classifier.md\n\
         ```\n",
    );
    out
}

/// Several rates over the same cases, as one.
fn total<'a>(rates: impl Iterator<Item = &'a Rate>) -> Rate {
    let (count, of) = rates.fold((0, 0), |sum, rate| (sum.0 + rate.count, sum.1 + rate.of));
    Rate::new(count, of)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_classifier_scorecard_is_tied_to_the_scorecard_it_was_made_beside() {
        let rules = "{\"profiles\": {}}\n";
        let stage = format!(
            "{{\"schema_version\": 1, \"baseline\": \"{}\", \"scorecard\": {{}}}}",
            baseline(rules)
        );
        assert_eq!(check(rules, &stage), Ok(()));
        // One byte of the scorecard changes, and the check says what to do.
        let error = check("{\"profiles\": { }}\n", &stage)
            .err()
            .unwrap_or_default();
        assert!(
            error.contains("was made beside another scorecard.json"),
            "{error}"
        );
        assert!(error.contains("cargo scorecard-classifier"), "{error}");
        assert!(check(rules, "{}").is_err());
        assert!(check(rules, "not json").is_err());
    }
}
