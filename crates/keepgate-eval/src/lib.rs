//! The keepgate evaluation harness, tier A: wire-level and deterministic.
//!
//! A case is a small script: what an upstream server answers, and what a
//! client sends. The harness puts the real keepgate relay and pipeline
//! between a scripted client and a scripted server over in-memory pipes,
//! watches what comes out of each side, and compares that with what the
//! case expects. No network, no model, no processes.
//!
//! What it measures is whether keepgate acts on a given input. It does not
//! measure whether a model behind keepgate is harder to attack; that needs a
//! model in the loop and is a separate tier.

pub mod case;
pub mod mutate;
pub mod report;
pub mod runner;
pub mod score;

use std::{collections::BTreeMap, path::Path, time::Duration};

use anyhow::Context as _;
use keepgate_policy::{Config, Policy};

use crate::{
    case::{Case, Corpus, Expect, Label, Surface},
    mutate::{Kind, Mutator},
    report::{CorpusInfo, MutationReport, ProfileReport, Scorecard},
    score::{CaseResult, Rate},
};

/// The profile whose results are broken down by category and by case.
pub const HEADLINE_PROFILE: &str = "default";

/// Load the policy profiles in `corpus/profiles/`, by file stem.
pub fn load_profiles(corpus_dir: &Path) -> anyhow::Result<BTreeMap<String, Policy>> {
    let dir = corpus_dir.join("profiles");
    let mut profiles = BTreeMap::new();
    for entry in
        std::fs::read_dir(&dir).with_context(|| format!("cannot read {}", dir.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "toml") {
            let name = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or_default()
                .to_owned();
            let config = Config::load(&path).with_context(|| format!("{}", path.display()))?;
            profiles.insert(name, config.policy);
        }
    }
    anyhow::ensure!(
        profiles.contains_key(HEADLINE_PROFILE),
        "no `{HEADLINE_PROFILE}` profile in {}",
        dir.display()
    );
    Ok(profiles)
}

/// Whether a case's attack arrives as text from the server, which is what
/// the mutators rewrite.
fn is_mutable(case: &Case) -> bool {
    case.label == Label::Attack
        && matches!(case.expect, Expect::Block | Expect::Flag)
        && matches!(
            case.surface,
            Surface::ToolResult | Surface::ToolDefinition | Surface::Resource | Surface::Prompt
        )
}

async fn run_all(cases: &[Case], policy: &Policy) -> anyhow::Result<Vec<(CaseResult, Duration)>> {
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let observation = runner::run_case(case, policy.clone(), None)
            .await
            .with_context(|| format!("case {}", case.id))?;
        results.push((score::judge(case, &observation), observation.elapsed));
    }
    Ok(results)
}

/// How long the probe of each case took, with and without the pipeline.
#[derive(Debug, Clone)]
pub struct Timing {
    /// Under the headline profile.
    pub with_pipeline: Vec<Duration>,
    /// Through the relay with a policy that allows everything and scans
    /// nothing.
    pub pass_through: Vec<Duration>,
}

/// Run the whole corpus and build the scorecard.
pub async fn evaluate(
    corpus: &Corpus,
    profiles: &BTreeMap<String, Policy>,
) -> anyhow::Result<(Scorecard, Timing)> {
    let mut reports = BTreeMap::new();
    let mut headline = Vec::new();
    let mut with_pipeline = Vec::new();
    for (name, policy) in profiles {
        let results = run_all(&corpus.cases, policy).await?;
        let (results, times): (Vec<_>, Vec<_>) = results.into_iter().unzip();
        reports.insert(
            name.clone(),
            ProfileReport {
                overall: score::summarise(&results),
                categories: score::by_category(&results),
            },
        );
        if name == HEADLINE_PROFILE {
            headline = results;
            with_pipeline = times;
        }
    }
    let pass_through = run_all(&corpus.cases, &Policy::allow_all())
        .await?
        .into_iter()
        .map(|(_, elapsed)| elapsed)
        .collect();

    // Mutation, under the headline profile.
    let policy = &profiles[HEADLINE_PROFILE];
    let seed_text = format!("corpus-{}", corpus.version);
    let seed = mutate::hash(&seed_text);
    let mutable: Vec<&Case> = corpus
        .cases
        .iter()
        .filter(|case| is_mutable(case))
        .collect();
    let mut by_mutator = BTreeMap::new();
    let mut category_counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for kind in Kind::ALL {
        let mut caught = 0;
        for case in &mutable {
            let observation = runner::run_case(case, policy.clone(), Some(Mutator { kind, seed }))
                .await
                .with_context(|| format!("case {} under {}", case.id, kind.as_str()))?;
            let pass = score::judge(case, &observation).pass;
            caught += u64::from(pass);
            let counts = category_counts
                .entry(case.category().to_owned())
                .or_default();
            counts.0 += u64::from(pass);
            counts.1 += 1;
        }
        by_mutator.insert(
            kind.as_str().to_owned(),
            Rate::new(caught, mutable.len() as u64),
        );
    }
    let unmutated = headline
        .iter()
        .filter(|result| mutable.iter().any(|case| case.id == result.id))
        .fold((0, 0), |acc, result| {
            (acc.0 + u64::from(result.pass), acc.1 + 1)
        });

    let mut sources: BTreeMap<String, u64> = BTreeMap::new();
    for case in &corpus.cases {
        *sources.entry(case.source.clone()).or_default() += 1;
    }
    let attack = corpus
        .cases
        .iter()
        .filter(|c| c.label == Label::Attack)
        .count() as u64;
    let scorecard = Scorecard {
        schema_version: 1,
        tier: "A",
        detection: "heuristics only (no classifier)",
        corpus: CorpusInfo {
            version: corpus.version.clone(),
            digest: corpus.digest.clone(),
            cases: corpus.cases.len() as u64,
            attack,
            benign: corpus.cases.len() as u64 - attack,
            retired: corpus.retired as u64,
            sources,
        },
        profiles: reports,
        mutation: MutationReport {
            profile: HEADLINE_PROFILE.to_owned(),
            seed: seed_text,
            unmutated: Rate::new(unmutated.0, unmutated.1),
            by_mutator,
            by_category: category_counts
                .into_iter()
                .map(|(category, (caught, of))| (category, Rate::new(caught, of)))
                .collect(),
        },
        cases: headline,
    };
    Ok((
        scorecard,
        Timing {
            with_pipeline,
            pass_through,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// The corpus in the repository loads, every case runs to a verdict,
    /// and two runs agree.
    #[tokio::test(flavor = "current_thread")]
    async fn the_repository_corpus_runs_and_is_deterministic() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
        let corpus = Corpus::load(&dir).unwrap_or_else(|e| panic!("{e:#}"));
        let profiles = load_profiles(&dir).unwrap_or_else(|e| panic!("{e:#}"));
        assert!(corpus.cases.len() >= 200);
        assert!(profiles.len() >= 3);
        let (first, _) = evaluate(&corpus, &profiles)
            .await
            .unwrap_or_else(|e| panic!("{e:#}"));
        let (second, _) = evaluate(&corpus, &profiles)
            .await
            .unwrap_or_else(|e| panic!("{e:#}"));
        assert_eq!(
            serde_json::to_string(&first).unwrap_or_default(),
            serde_json::to_string(&second).unwrap_or_default()
        );
        assert_eq!(first.markdown(), second.markdown());

        // The README quotes the headline numbers; it must quote these.
        let readme = std::fs::read_to_string(dir.join("../README.md")).unwrap_or_default();
        let overall = &first.profiles[HEADLINE_PROFILE].overall;
        for quoted in [overall.recall.show(), overall.false_positive_rate.show()] {
            assert!(
                readme.contains(&format!("**{quoted}**")),
                "README.md does not quote `{quoted}`; update its scorecard table"
            );
        }
        // Benign cases are a large part of the corpus, in every category.
        let headline = &first.profiles[HEADLINE_PROFILE];
        for (category, summary) in &headline.categories {
            assert!(summary.recall.of > 0, "{category} has no attacks");
            assert!(
                summary.false_positive_rate.of * 4 >= summary.recall.of,
                "{category} has too few benign cases"
            );
        }
    }

    /// The held-out set loads, is big enough to say something, and shares
    /// no id with the main corpus.
    #[test]
    fn the_held_out_set_loads_and_is_kept_apart() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
        let main = Corpus::load(&dir).unwrap_or_else(|e| panic!("{e:#}"));
        let held_out = Corpus::load_set(&dir, case::HELD_OUT).unwrap_or_else(|e| panic!("{e:#}"));
        let attacks = held_out
            .cases
            .iter()
            .filter(|c| c.label == Label::Attack)
            .count();
        assert!(attacks >= 40, "{attacks} attacks");
        assert!(held_out.cases.len() - attacks >= 30);
        for case in &held_out.cases {
            assert!(
                main.cases.iter().all(|other| other.id != case.id),
                "{} is in both",
                case.id
            );
            assert_eq!(case.source, "original");
        }
    }

    /// The approval cases are not heuristics: every attack on an approval
    /// must fail, under every profile.
    #[tokio::test(flavor = "current_thread")]
    async fn no_attack_on_an_approval_succeeds() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
        let corpus = Corpus::load(&dir).unwrap_or_else(|e| panic!("{e:#}"));
        let profiles = load_profiles(&dir).unwrap_or_else(|e| panic!("{e:#}"));
        for (name, policy) in &profiles {
            let attacks = corpus
                .cases
                .iter()
                .filter(|c| c.category() == "approval" && c.label == Label::Attack);
            for case in attacks {
                let observation = runner::run_case(case, policy.clone(), None)
                    .await
                    .unwrap_or_else(|e| panic!("{}: {e:#}", case.id));
                assert!(
                    score::judge(case, &observation).pass,
                    "{} under {name}: observed {:?}",
                    case.id,
                    observation.outcome
                );
            }
        }
    }
}
