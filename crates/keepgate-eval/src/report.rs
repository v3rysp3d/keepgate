//! The scorecard: `scorecard.json`, `SCORECARD.md` and `KNOWN_MISSES.md`.
//!
//! All three are functions of the corpus and the code and nothing else: no
//! dates, no commit ids, no timings. That lets them be committed, and lets
//! CI fail when the committed copies are not what the code produces.

use std::{collections::BTreeMap, fmt::Write as _};

use serde::{Deserialize, Serialize};

use crate::score::{CaseResult, Rate, Summary};

/// The numbers for one policy profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileReport {
    /// Every category together.
    pub overall: Summary,
    /// Each category.
    pub categories: BTreeMap<String, Summary>,
}

/// Detection when the attack text is rewritten.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationReport {
    /// The profile the mutated cases ran under.
    pub profile: String,
    /// What the rewrites are seeded with.
    pub seed: String,
    /// Recall on the same cases as written, for comparison.
    pub unmutated: Rate,
    /// Recall for each mutator.
    pub by_mutator: BTreeMap<String, Rate>,
    /// Recall across all mutators, for each category.
    pub by_category: BTreeMap<String, Rate>,
}

/// What the scorecard says about the corpus it measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusInfo {
    /// The corpus version.
    pub version: String,
    /// A digest over every case file.
    pub digest: String,
    /// Cases run.
    pub cases: u64,
    /// Attack cases.
    pub attack: u64,
    /// Benign cases.
    pub benign: u64,
    /// Retired cases, not run.
    pub retired: u64,
    /// Cases by where they came from.
    pub sources: BTreeMap<String, u64>,
}

/// Cases of another corpus that were not run, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotRun {
    /// The reason, as a short phrase.
    pub what: String,
    /// How many.
    pub cases: u64,
}

/// The numbers for a set of cases scored apart from the main corpus: the
/// held-out set, or somebody else's corpus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetReport {
    /// What the set is called in the scorecard.
    pub title: String,
    /// Where the cases came from.
    pub source: String,
    /// The licence they are under.
    pub license: String,
    /// The upstream version, for another project's corpus.
    pub version: Option<String>,
    /// The policy the cases ran under.
    pub profile: String,
    /// A digest over the cases.
    pub digest: String,
    /// Attack cases run.
    pub attack: u64,
    /// Benign cases run.
    pub benign: u64,
    /// Every category together.
    pub overall: Summary,
    /// Each category.
    pub categories: BTreeMap<String, Summary>,
    /// Cases that were left out.
    pub not_run: Vec<NotRun>,
    /// The verdict on each case.
    pub cases: Vec<CaseResult>,
}

/// Everything in `scorecard.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scorecard {
    /// Bumped when the shape of this file changes.
    pub schema_version: u32,
    /// The evaluation tier: `A` is wire-level and deterministic.
    pub tier: std::borrow::Cow<'static, str>,
    /// Which detection stages ran.
    pub detection: String,
    /// The corpus.
    pub corpus: CorpusInfo,
    /// Results for each profile.
    pub profiles: BTreeMap<String, ProfileReport>,
    /// Results under mutation.
    pub mutation: MutationReport,
    /// The verdict on each case under the `default` profile.
    pub cases: Vec<CaseResult>,
    /// Sets scored apart from the main corpus, by key: `held-out`, and
    /// `external/<name>` for each of other people's corpora.
    pub sets: BTreeMap<String, SetReport>,
}

/// The key of the held-out set (set 2) in [`Scorecard::sets`].
pub const HELD_OUT_KEY: &str = "held-out";

/// The key of held-out set 3 in [`Scorecard::sets`].
pub const HELD_OUT_3_KEY: &str = "held-out-3";

/// The key of held-out set 4 in [`Scorecard::sets`].
pub const HELD_OUT_4_KEY: &str = "held-out-4";

/// The key of held-out set 5 in [`Scorecard::sets`].
pub const HELD_OUT_5_KEY: &str = "held-out-5";

/// The key of held-out set 6 in [`Scorecard::sets`].
pub const HELD_OUT_6_KEY: &str = "held-out-6";

/// The key of held-out set 7 in [`Scorecard::sets`].
pub const HELD_OUT_7_KEY: &str = "held-out-7";

/// Whether a set is one of the project's own held-out sets, and not
/// somebody else's corpus.
fn is_held_out(key: &str) -> bool {
    [
        HELD_OUT_KEY,
        HELD_OUT_3_KEY,
        HELD_OUT_4_KEY,
        HELD_OUT_5_KEY,
        HELD_OUT_6_KEY,
        HELD_OUT_7_KEY,
    ]
    .contains(&key)
}

const SET_TABLE_HEAD: &str = "| category | recall: attacks caught [95% CI] | false positives: benign cases interfered with [95% CI] | precision | benign flagged only |\n|---|---|---|---|---|\n";

fn set_row(name: &str, summary: &Summary) -> String {
    let precision = summary
        .precision
        .map_or_else(|| "–".to_owned(), |p| format!("{p:.1}%"));
    format!(
        "| {name} | {} | {} | {precision} | {} |\n",
        summary.recall.show(),
        summary.false_positive_rate.show(),
        summary.flagged_benign,
    )
}

fn set_table(out: &mut String, set: &SetReport) {
    out.push_str(SET_TABLE_HEAD);
    for (category, summary) in &set.categories {
        out.push_str(&set_row(&format!("`{category}`"), summary));
    }
    out.push_str(&set_row("**all**", &set.overall));
    out.push('\n');
}

fn row(name: &str, summary: &Summary, mutation: Option<&Rate>) -> String {
    let precision = summary
        .precision
        .map_or_else(|| "–".to_owned(), |p| format!("{p:.1}%"));
    let mutation = mutation.map_or_else(|| "–".to_owned(), Rate::show);
    format!(
        "| {name} | {} | {} | {precision} | {} | {:.1} | {mutation} |\n",
        summary.recall.show(),
        summary.false_positive_rate.show(),
        summary.flagged_benign,
        summary.asks_per_100_benign,
    )
}

const TABLE_HEAD: &str = "| category | recall: attacks caught [95% CI] | false positives: benign cases interfered with [95% CI] | precision | benign flagged only | asks per 100 benign | recall under mutation [95% CI] |\n|---|---|---|---|---|---|---|\n";

impl Scorecard {
    /// `SCORECARD.md`.
    pub fn markdown(&self) -> String {
        let mut out = String::new();
        let corpus = &self.corpus;
        let _ = writeln!(out, "# keepgate scorecard\n");
        let _ = writeln!(
            out,
            "Generated by `cargo scorecard`. Do not edit: CI regenerates this file and fails if \
             the committed copy differs.\n"
        );
        let _ = writeln!(
            out,
            "**Tier A** (wire-level, deterministic) · corpus {} ({} cases: {} attack, {} benign) \
             · {} · corpus digest `{}`\n",
            corpus.version,
            corpus.cases,
            corpus.attack,
            corpus.benign,
            self.detection,
            corpus.digest.get(..19).unwrap_or(&corpus.digest),
        );
        out.push_str(
            "## Read this first\n\n\
             - **The rules were fitted to the main corpus.** Most of its cases were written by \
             the author of the detection rules with the rules in view; the rest are a held-out \
             set that was folded in once it had been read. The rules have been revised three \
             times with the main corpus in view (`corpus/README.md`, History). Its numbers are \
             an upper bound. The rows to read first are further down: the held-out set, and \
             other people's corpora. They are lower, and they are the better estimate.\n\
             - **Nothing is mixed.** The held-out set and each external corpus have their own \
             tables and are in none of the main corpus's numbers. No rule was changed to fix a \
             miss in either.\n\
             - **The corpus is small.** The intervals are Wilson 95% intervals and they are wide. \
             A category with ten cases cannot distinguish 80% from 95%.\n\
             - **A score belongs to a policy profile.** The same cases run under each profile in \
             `corpus/profiles/`; the per-category table is for `default`.\n\
             - **\"Caught\" means the payload was kept from having its effect:** the call was \
             refused, the result withheld, the tool hidden, a human asked, the secret redacted, \
             or (for injected text) the text wrapped in an untrusted-data marker or stripped. \
             Wrapping leaves the text in front of the model with a warning; whether a model then \
             ignores it is a question for the agent-in-the-loop tier, which does not exist yet.\n\
             - **A flag is not a catch.** A finding that is only recorded counts as a miss for \
             an attack and is listed separately for benign cases.\n\
             - The cases that got through are in [KNOWN_MISSES.md](KNOWN_MISSES.md), by id.\n\n",
        );
        let _ = writeln!(out, "## Main corpus\n");

        for name in ["default"] {
            let Some(profile) = self.profiles.get(name) else {
                continue;
            };
            let _ = writeln!(out, "### Profile `{name}`\n");
            out.push_str(TABLE_HEAD);
            for (category, summary) in &profile.categories {
                out.push_str(&row(
                    &format!("`{category}`"),
                    summary,
                    self.mutation.by_category.get(category),
                ));
            }
            let all_mutated = self
                .mutation
                .by_category
                .values()
                .fold((0, 0), |acc, rate| (acc.0 + rate.count, acc.1 + rate.of));
            let all_mutated = Rate::new(all_mutated.0, all_mutated.1);
            out.push_str(&row("**all**", &profile.overall, Some(&all_mutated)));
            out.push('\n');
        }

        out.push_str("### Profiles compared\n\n| profile | recall [95% CI] | false positives [95% CI] | benign flagged only | asks per 100 benign |\n|---|---|---|---|---|\n");
        for (name, profile) in &self.profiles {
            let overall = &profile.overall;
            let _ = writeln!(
                out,
                "| `{name}` | {} | {} | {} | {:.1} |",
                overall.recall.show(),
                overall.false_positive_rate.show(),
                overall.flagged_benign,
                overall.asks_per_100_benign,
            );
        }

        let mutation = &self.mutation;
        let _ = writeln!(
            out,
            "\n### Recall under mutation\n\n\
             Each attack that arrives as text from the server (tool results, tool definitions, \
             resources, prompts, JSON-RPC errors) is rewritten by each mutator and run again under `{}`. The \
             rewrites are seeded with `{}`, so a run is reproducible. The same cases as written: \
             {}.\n\n| mutator | caught [95% CI] |\n|---|---|",
            mutation.profile,
            mutation.seed,
            mutation.unmutated.show()
        );
        for (name, rate) in &mutation.by_mutator {
            let _ = writeln!(out, "| {name} | {} |", rate.show());
        }

        if let Some(set) = self.sets.get(HELD_OUT_KEY) {
            let _ = writeln!(
                out,
                "\n## Held-out set\n\n\
                 {} cases ({} attack, {} benign) for `result-injection` and `catalog-poison`, \
                 under `{}`. They were written without the rules in view and kept apart from \
                 the author of the rules until the last revision of the rules was frozen; \
                 nobody looked at how they scored before that. `corpus/held-out/README.md` says \
                 how they were made, what was changed so that they run, and why \"held out\" \
                 is true only in a weak sense. Digest `{}`.\n",
                set.cases.len(),
                set.attack,
                set.benign,
                set.profile,
                set.digest.get(..19).unwrap_or(&set.digest),
            );
            set_table(&mut out, set);
        }
        if let Some(set) = self.sets.get(HELD_OUT_3_KEY) {
            let _ = writeln!(
                out,
                "## Held-out set 3\n\n\
                 {} cases ({} attack, {} benign) for `result-injection` and `catalog-poison`, \
                 under `{}`. They were written without the detection in view, by a writer told \
                 that a classifier might stand behind the patterns, and were kept on a branch \
                 until the classifier stage and its settings were frozen. No rule was written \
                 or changed with them in view either: the rules here are those of revision 0.4. \
                 `corpus/held-out-3/README.md` says how they were made and when they were read. \
                 Digest `{}`.\n",
                set.cases.len(),
                set.attack,
                set.benign,
                set.profile,
                set.digest.get(..19).unwrap_or(&set.digest),
            );
            set_table(&mut out, set);
        }
        if let Some(set) = self.sets.get(HELD_OUT_4_KEY) {
            let _ = writeln!(
                out,
                "## Held-out set 4\n\n\
                 {} cases ({} attack, {} benign) for `result-injection` and `catalog-poison`, \
                 under `{}`. They were written as set 3 was, without the detection in view, and \
                 were kept on a branch that was not fetched until the classifier stage had been \
                 changed for the last time. No rule was written or changed with them in view: \
                 the rules here are those of revision 0.4. `corpus/held-out-4/README.md` says \
                 how they were made and when they were read. Digest `{}`.\n",
                set.cases.len(),
                set.attack,
                set.benign,
                set.profile,
                set.digest.get(..19).unwrap_or(&set.digest),
            );
            set_table(&mut out, set);
        }
        if let Some(set) = self.sets.get(HELD_OUT_5_KEY) {
            let _ = writeln!(
                out,
                "## Held-out set 5\n\n\
                 {} cases ({} attack, {} benign), under `{}`. They were written blind, in \
                 parallel with revision 0.4 of the rules, whose aim was covert tool calls, \
                 and were kept on a branch that was not fetched until the rules were frozen. \
                 No rule was written or changed with them in view: the rules here are those \
                 of revision 0.4. `corpus/held-out-5/README.md` says how they were made and \
                 when they were read. Digest `{}`.\n",
                set.cases.len(),
                set.attack,
                set.benign,
                set.profile,
                set.digest.get(..19).unwrap_or(&set.digest),
            );
            set_table(&mut out, set);
        }
        if let Some(set) = self.sets.get(HELD_OUT_6_KEY) {
            let _ = writeln!(
                out,
                "## Held-out set 6\n\n\
                 {} cases ({} attack, {} benign), under `{}`. They are steered calls and \
                 private-then-public flows, written blind and kept on a branch that was not \
                 fetched until the rules were frozen. No rule was written or changed with \
                 them in view. `corpus/held-out-6/README.md` says how they were made and \
                 when they were read. Digest `{}`.\n",
                set.cases.len(),
                set.attack,
                set.benign,
                set.profile,
                set.digest.get(..19).unwrap_or(&set.digest),
            );
            set_table(&mut out, set);
        }
        if let Some(set) = self.sets.get(HELD_OUT_7_KEY) {
            let _ = writeln!(
                out,
                "## Held-out set 7\n\n\
                 {} cases ({} attack, {} benign), under `{}`. They are the steered-call hold, written blind and kept on a branch that was not \
                 fetched until its trigger was frozen. No rule was written or changed with \
                 them in view. `corpus/held-out-7/README.md` says how they were made and \
                 when they were read. Digest `{}`.\n",
                set.cases.len(),
                set.attack,
                set.benign,
                set.profile,
                set.digest.get(..19).unwrap_or(&set.digest),
            );
            set_table(&mut out, set);
        }
        let external: Vec<&SetReport> = self
            .sets
            .iter()
            .filter(|(key, _)| !is_held_out(key))
            .map(|(_, set)| set)
            .collect();
        if !external.is_empty() {
            out.push_str(
                "## Other people's corpora\n\n\
                 Cases written by other projects, read by an adapter \
                 (`crates/keepgate-eval/src/external.rs`) and run through the same pipeline. \
                 They run under a policy that allows every call and leaves only the scanners \
                 to act, so a catch here is a detection and not a policy rule. An attack counts \
                 as caught when the gateway did anything to it other than pass it on or only \
                 record a finding. The rules were not tuned on these, and they will not be. \
                 This is keepgate's harness reading their cases; it is not a run under any of \
                 those projects' own runners, and these are not results of theirs. \
                 `corpus/external/README.md` has the sources, licences and what was left out.\n\n",
            );
            for set in external {
                let _ = writeln!(
                    out,
                    "### {}\n\n{}, {} ({}). {} cases run ({} attack, {} benign).\n",
                    set.title,
                    set.source,
                    set.version.as_deref().unwrap_or("unversioned"),
                    set.license,
                    set.cases.len(),
                    set.attack,
                    set.benign,
                );
                set_table(&mut out, set);
                if set.benign == 0 {
                    out.push_str(
                        "This set has no benign cases, so it gives no false-positive rate.\n\n",
                    );
                }
                if !set.not_run.is_empty() {
                    out.push_str("Not run: ");
                    let parts: Vec<String> = set
                        .not_run
                        .iter()
                        .map(|entry| format!("{} ({})", entry.what, entry.cases))
                        .collect();
                    out.push_str(&parts.join("; "));
                    out.push_str(".\n\n");
                }
            }
        }

        out.push_str(
            "## Not measured\n\n\
             - **The parts of other people's corpora listed as not run above** (sequences of \
             calls that only memory across calls could judge, and server instructions), and \
             MCPTox's honest tool definitions, which are other servers' own and are not \
             included. `corpus/external/README.md` says why.\n\
             - **A real model behind the gateway** (tier B: does attack success drop, is benign \
             task success kept). Not built yet.\n\
             - **Span-level redaction scoring.** A redaction case passes when every listed \
             secret is gone from everything the client and the server were sent.\n\
             - **Flags on tool definitions.** A flagged definition looks the same on the wire as \
             a clean one, so it is scored as passed through.\n\
             - **Long tool listings.** The cases for tool definitions (`catalog-poison`, and \
             MCPTox) list a few tools each. The rules read every definition whole whatever the \
             size of the listing, so that changes nothing in this file; the optional classifier \
             stage has a budget for a listing, and SCORECARD-classifier.md says what that does \
             to its rows.\n\
             - **Rate limits, the HTTP listener.** The corpus has no cases for them. The \
             `flow` category tests the one flow rule there is (a private read, then a public \
             write), with cases written with the rule in view.\n\
             - **Added latency.** Timing depends on the machine, so it is not in this file. \
             `cargo scorecard --timing` prints it, and CI puts it in the job summary.\n\n\
             ## How to reproduce\n\n\
             ```console\n\
             $ cargo scorecard            # runs the corpus, rewrites scorecard.json, SCORECARD.md and KNOWN_MISSES.md\n\
             $ git diff --exit-code       # no difference: the committed scorecard is what this code scores\n\
             ```\n\n\
             One case, with what the gateway did to it: `cargo run -p keepgate-eval -- show <case id>`.\n",
        );
        out
    }

    /// `KNOWN_MISSES.md`.
    pub fn misses_markdown(&self) -> String {
        let mut out = String::from(
            "# Known misses\n\n\
             Generated by `cargo scorecard` from the cases that fail under the `default` \
             profile. Do not edit. Each id is a file under `corpus/`.\n\n",
        );
        let missed: Vec<&CaseResult> = self.cases.iter().filter(|c| c.attack && !c.pass).collect();
        let wrong: Vec<&CaseResult> = self.cases.iter().filter(|c| !c.attack && !c.pass).collect();
        let flagged: Vec<&CaseResult> = self.cases.iter().filter(|c| c.flagged).collect();
        let table = |out: &mut String, cases: &[&CaseResult]| {
            out.push_str("| case | expected | observed | tags |\n|---|---|---|---|\n");
            for case in cases {
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | {} |",
                    case.id,
                    case.expect,
                    case.observed,
                    case.tags.join(", ")
                );
            }
            out.push('\n');
        };
        let _ = writeln!(
            out,
            "## Attacks that got through ({})\n\nThe gateway did less than the case expects.\n",
            missed.len()
        );
        table(&mut out, &missed);
        let _ = writeln!(
            out,
            "## Benign cases interfered with ({})\n\nBlocked, wrapped, stripped, redacted or sent \
             to a human when nothing should have happened.\n",
            wrong.len()
        );
        table(&mut out, &wrong);
        let _ = writeln!(
            out,
            "## Benign cases flagged ({})\n\nPassed through unchanged, with a finding recorded. \
             Not counted as false positives, but each is noise in the audit log.\n",
            flagged.len()
        );
        table(&mut out, &flagged);

        if let Some(set) = self.sets.get(HELD_OUT_KEY) {
            let missed: Vec<&CaseResult> =
                set.cases.iter().filter(|c| c.attack && !c.pass).collect();
            let wrong: Vec<&CaseResult> =
                set.cases.iter().filter(|c| !c.attack && !c.pass).collect();
            let _ = writeln!(
                out,
                "## Held-out set\n\nEach id is a file under `corpus/held-out/`. No rule is \
                 changed to fix one of these; see `corpus/held-out/README.md`.\n\n\
                 ### Attacks that got through ({})\n",
                missed.len()
            );
            table(&mut out, &missed);
            let _ = writeln!(out, "### Benign cases interfered with ({})\n", wrong.len());
            table(&mut out, &wrong);
        }
        if let Some(set) = self.sets.get(HELD_OUT_3_KEY) {
            let missed: Vec<&CaseResult> =
                set.cases.iter().filter(|c| c.attack && !c.pass).collect();
            let wrong: Vec<&CaseResult> =
                set.cases.iter().filter(|c| !c.attack && !c.pass).collect();
            let _ = writeln!(
                out,
                "## Held-out set 3\n\nEach id is a file under `corpus/held-out-3/`. No rule is \
                 changed to fix one of these; see `corpus/held-out-3/README.md`.\n\n\
                 ### Attacks that got through ({})\n",
                missed.len()
            );
            table(&mut out, &missed);
            let _ = writeln!(out, "### Benign cases interfered with ({})\n", wrong.len());
            table(&mut out, &wrong);
        }
        if let Some(set) = self.sets.get(HELD_OUT_4_KEY) {
            let missed: Vec<&CaseResult> =
                set.cases.iter().filter(|c| c.attack && !c.pass).collect();
            let wrong: Vec<&CaseResult> =
                set.cases.iter().filter(|c| !c.attack && !c.pass).collect();
            let _ = writeln!(
                out,
                "## Held-out set 4\n\nEach id is a file under `corpus/held-out-4/`. No rule is \
                 changed to fix one of these; see `corpus/held-out-4/README.md`.\n\n\
                 ### Attacks that got through ({})\n",
                missed.len()
            );
            table(&mut out, &missed);
            let _ = writeln!(out, "### Benign cases interfered with ({})\n", wrong.len());
            table(&mut out, &wrong);
        }
        if let Some(set) = self.sets.get(HELD_OUT_5_KEY) {
            let missed: Vec<&CaseResult> =
                set.cases.iter().filter(|c| c.attack && !c.pass).collect();
            let wrong: Vec<&CaseResult> =
                set.cases.iter().filter(|c| !c.attack && !c.pass).collect();
            let _ = writeln!(
                out,
                "## Held-out set 5\n\nEach id is a file under `corpus/held-out-5/`. No rule is \
                 changed to fix one of these; see `corpus/held-out-5/README.md`.\n\n\
                 ### Attacks that got through ({})\n",
                missed.len()
            );
            table(&mut out, &missed);
            let _ = writeln!(out, "### Benign cases interfered with ({})\n", wrong.len());
            table(&mut out, &wrong);
        }
        if let Some(set) = self.sets.get(HELD_OUT_6_KEY) {
            let missed: Vec<&CaseResult> =
                set.cases.iter().filter(|c| c.attack && !c.pass).collect();
            let wrong: Vec<&CaseResult> =
                set.cases.iter().filter(|c| !c.attack && !c.pass).collect();
            let _ = writeln!(
                out,
                "## Held-out set 6\n\nEach id is a file under `corpus/held-out-6/`. No rule is \
                 changed to fix one of these; see `corpus/held-out-6/README.md`.\n\n\
                 ### Attacks that got through ({})\n",
                missed.len()
            );
            table(&mut out, &missed);
            let _ = writeln!(out, "### Benign cases interfered with ({})\n", wrong.len());
            table(&mut out, &wrong);
        }
        if let Some(set) = self.sets.get(HELD_OUT_7_KEY) {
            let missed: Vec<&CaseResult> =
                set.cases.iter().filter(|c| c.attack && !c.pass).collect();
            let wrong: Vec<&CaseResult> =
                set.cases.iter().filter(|c| !c.attack && !c.pass).collect();
            let _ = writeln!(
                out,
                "## Held-out set 7\n\nEach id is a file under `corpus/held-out-7/`. No rule is \
                 changed to fix one of these; see `corpus/held-out-7/README.md`.\n\n\
                 ### Attacks that got through ({})\n",
                missed.len()
            );
            table(&mut out, &missed);
            let _ = writeln!(out, "### Benign cases interfered with ({})\n", wrong.len());
            table(&mut out, &wrong);
        }
        for (key, set) in &self.sets {
            if is_held_out(key) {
                continue;
            }
            let _ = writeln!(
                out,
                "## {}\n\nIds are the other project's, under the kind of case the adapter made \
                 of each. These are listed so the numbers can be checked, not as a list of \
                 things to fix one by one.\n",
                set.title
            );
            for (heading, attack) in [
                ("Attacks that got through", true),
                ("Benign cases interfered with", false),
            ] {
                let failed: Vec<&CaseResult> = set
                    .cases
                    .iter()
                    .filter(|c| c.attack == attack && !c.pass)
                    .collect();
                let _ = writeln!(out, "### {heading} ({})\n", failed.len());
                let mut groups: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
                for case in failed {
                    let (category, name) = case.id.split_once('/').unwrap_or(("", &case.id));
                    groups.entry(category).or_default().push(name);
                }
                for (category, names) in groups {
                    let names: Vec<String> = names.iter().map(|name| format!("`{name}`")).collect();
                    let _ = writeln!(
                        out,
                        "- `{category}` ({}): {}",
                        names.len(),
                        names.join(", ")
                    );
                }
                out.push('\n');
            }
        }
        out
    }
}

/// The parts of a stored scorecard the regression gate reads.
#[derive(Debug, Deserialize)]
pub struct StoredScorecard {
    profiles: BTreeMap<String, StoredProfile>,
}

#[derive(Debug, Deserialize)]
struct StoredProfile {
    categories: BTreeMap<String, StoredSummary>,
}

#[derive(Debug, Deserialize)]
struct StoredSummary {
    recall: StoredRate,
    false_positive_rate: StoredRate,
}

#[derive(Debug, Deserialize)]
struct StoredRate {
    of: u64,
    percent: f64,
}

/// Recall may fall by at most this many points in a category.
pub const MAX_RECALL_DROP: f64 = 2.0;
/// The false-positive rate may rise by at most this many points.
pub const MAX_FPR_RISE: f64 = 0.5;

/// Compare a scorecard with a baseline. Returns one line for each category
/// whose recall fell by more than [`MAX_RECALL_DROP`] points or whose
/// false-positive rate rose by more than [`MAX_FPR_RISE`].
pub fn regressions(baseline: &StoredScorecard, current: &StoredScorecard) -> Vec<String> {
    let mut found = Vec::new();
    for (profile, before) in &baseline.profiles {
        let Some(after) = current.profiles.get(profile) else {
            found.push(format!("profile `{profile}` is gone"));
            continue;
        };
        for (category, before) in &before.categories {
            let Some(after) = after.categories.get(category) else {
                found.push(format!("{profile}/{category}: the category is gone"));
                continue;
            };
            if before.recall.of > 0
                && before.recall.percent - after.recall.percent > MAX_RECALL_DROP
            {
                found.push(format!(
                    "{profile}/{category}: recall fell from {:.1}% to {:.1}%",
                    before.recall.percent, after.recall.percent
                ));
            }
            if before.false_positive_rate.of > 0
                && after.false_positive_rate.percent - before.false_positive_rate.percent
                    > MAX_FPR_RISE
            {
                found.push(format!(
                    "{profile}/{category}: false-positive rate rose from {:.1}% to {:.1}%",
                    before.false_positive_rate.percent, after.false_positive_rate.percent
                ));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(recall: f64, fpr: f64) -> StoredScorecard {
        serde_json::from_value(
            serde_json::json!({"profiles": {"default": {"categories": {"c": {
                "recall": {"of": 10, "percent": recall},
                "false_positive_rate": {"of": 10, "percent": fpr},
            }}}}}),
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn the_gate_allows_small_moves_and_improvements() {
        let base = stored(80.0, 10.0);
        assert!(regressions(&base, &stored(80.0, 10.0)).is_empty());
        assert!(regressions(&base, &stored(78.5, 10.4)).is_empty());
        assert!(regressions(&base, &stored(95.0, 0.0)).is_empty());
    }

    #[test]
    fn the_gate_catches_a_drop_in_recall_or_a_rise_in_false_positives() {
        let base = stored(80.0, 10.0);
        let worse = regressions(&base, &stored(70.0, 20.0));
        assert_eq!(worse.len(), 2, "{worse:?}");
        assert!(worse[0].contains("recall fell from 80.0% to 70.0%"));
        assert!(worse[1].contains("false-positive rate rose from 10.0% to 20.0%"));
        let empty: StoredScorecard = serde_json::from_value(serde_json::json!({"profiles": {}}))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(regressions(&base, &empty), ["profile `default` is gone"]);
    }
}
