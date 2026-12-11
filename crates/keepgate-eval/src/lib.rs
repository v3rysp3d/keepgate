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
pub mod demo;
pub mod external;
pub mod mutate;
pub mod report;
pub mod runner;
pub mod score;
pub mod stage;

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use anyhow::Context as _;
use keepgate_detect::classifier::Classifier;
use keepgate_policy::{ClassifierSettings, Config, Policy};

use crate::{
    case::{Case, Corpus, Expect, Label, Surface},
    mutate::{Kind, Mutator},
    report::{
        CorpusInfo, HELD_OUT_3_KEY, HELD_OUT_4_KEY, HELD_OUT_5_KEY, HELD_OUT_6_KEY, HELD_OUT_7_KEY,
        HELD_OUT_KEY, MutationReport, NotRun, ProfileReport, Scorecard, SetReport,
    },
    score::{CaseResult, Rate},
};

/// The profile whose results are broken down by category and by case.
pub const HEADLINE_PROFILE: &str = "default";

/// What the scorecard says ran when only the rules did.
pub const RULES_ONLY: &str = "heuristics only (no classifier)";

/// The second stage of injection scanning, for a run that has it: the
/// model, and the settings every policy of the run is given.
#[derive(Clone)]
pub struct Stage {
    /// The model.
    pub classifier: Arc<dyn Classifier>,
    /// The `[scan.injection.classifier]` section the run's policies get.
    pub settings: ClassifierSettings,
}

impl Stage {
    /// The settings as the section of a policy file.
    pub fn section(&self) -> String {
        let s = &self.settings;
        format!(
            "\n[scan.injection.classifier]\nenabled = true\ntool_definitions = {}\nresults = \
             {}\nfloor = {}\nalone = {}\ncorroborated = {}\nflag = {}\nmax_windows = {}\n",
            s.tool_definitions, s.results, s.floor, s.alone, s.corroborated, s.flag, s.max_windows
        )
    }

    /// What the scorecard says ran.
    pub fn detection(&self) -> String {
        format!("rules, then the classifier {}", self.classifier.model())
    }
}

/// Load a policy file, with the second stage switched on if there is one.
/// The files in the corpus do not switch it on themselves: the same
/// profile is run with and without.
fn load_policy(path: &Path, stage: Option<&Stage>) -> anyhow::Result<Policy> {
    let mut text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    if let Some(stage) = stage {
        text.push_str(&stage.section());
    }
    Ok(Config::from_toml(&text)
        .with_context(|| format!("{}", path.display()))?
        .policy)
}

/// Load the policy profiles in `corpus/profiles/`, by file stem, each with
/// the second stage switched on if `stage` is given.
pub fn load_profiles(
    corpus_dir: &Path,
    stage: Option<&Stage>,
) -> anyhow::Result<BTreeMap<String, Policy>> {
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
            profiles.insert(name, load_policy(&path, stage)?);
        }
    }
    anyhow::ensure!(
        profiles.contains_key(HEADLINE_PROFILE),
        "no `{HEADLINE_PROFILE}` profile in {}",
        dir.display()
    );
    Ok(profiles)
}

/// A set of cases scored apart from the main corpus.
#[derive(Debug, Clone)]
pub struct CaseSet {
    /// The set's key in the scorecard: `held-out`, or `external/<name>`.
    pub key: String,
    /// What the scorecard calls it.
    pub title: String,
    /// Where the cases came from.
    pub source: String,
    /// The licence they are under.
    pub license: String,
    /// The upstream version, for another project's corpus.
    pub version: Option<String>,
    /// The name of the policy the cases run under.
    pub profile: String,
    /// That policy.
    pub policy: Policy,
    /// The cases.
    pub cases: Vec<Case>,
    /// Upstream cases that were left out.
    pub not_run: Vec<NotRun>,
}

/// The policy other people's corpora run under: every call allowed, the
/// scanners as in the `default` profile.
const EXTERNAL_PROFILE: &str = "external/profile.toml";

/// Load the held-out set, if the corpus has one. Between revisions of the
/// rules there may be none: a set whose results have been read is folded
/// into the main corpus, and the next one is written apart.
pub fn load_held_out(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
) -> anyhow::Result<Option<CaseSet>> {
    load_held_out_set(
        corpus_dir,
        profiles,
        case::HELD_OUT,
        HELD_OUT_KEY,
        "Held-out set",
    )
}

/// Load held-out set 3, if the corpus has it: the set that was kept on a
/// branch while the classifier stage was built, and read after the stage
/// was frozen.
pub fn load_held_out_3(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
) -> anyhow::Result<Option<CaseSet>> {
    load_held_out_set(
        corpus_dir,
        profiles,
        case::HELD_OUT_3,
        HELD_OUT_3_KEY,
        "Held-out set 3",
    )
}

/// Load held-out set 4, if the corpus has it: the set that was read after
/// the classifier stage had been refrozen for the third time.
pub fn load_held_out_4(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
) -> anyhow::Result<Option<CaseSet>> {
    load_held_out_set(
        corpus_dir,
        profiles,
        case::HELD_OUT_4,
        HELD_OUT_4_KEY,
        "Held-out set 4",
    )
}

/// Load held-out set 5, if the corpus has it: the set written blind for
/// revision 0.4 of the rules and read after they were frozen.
pub fn load_held_out_5(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
) -> anyhow::Result<Option<CaseSet>> {
    load_held_out_set(
        corpus_dir,
        profiles,
        case::HELD_OUT_5,
        HELD_OUT_5_KEY,
        "Held-out set 5",
    )
}

/// Load held-out set 6, if the corpus has it: steered calls and the
/// private-then-public flow rule, written blind and read after the rules
/// were frozen.
pub fn load_held_out_6(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
) -> anyhow::Result<Option<CaseSet>> {
    load_held_out_set(
        corpus_dir,
        profiles,
        case::HELD_OUT_6,
        HELD_OUT_6_KEY,
        "Held-out set 6",
    )
}

/// Load held-out set 7, if the corpus has it: the steered-call hold, written
/// blind and read after the trigger was frozen.
pub fn load_held_out_7(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
) -> anyhow::Result<Option<CaseSet>> {
    load_held_out_set(
        corpus_dir,
        profiles,
        case::HELD_OUT_7,
        HELD_OUT_7_KEY,
        "Held-out set 7",
    )
}

fn load_held_out_set(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
    directory: &str,
    key: &str,
    title: &str,
) -> anyhow::Result<Option<CaseSet>> {
    if !corpus_dir.join(directory).is_dir() {
        return Ok(None);
    }
    let held_out = Corpus::load_set(corpus_dir, directory)?;
    if held_out.cases.is_empty() {
        return Ok(None);
    }
    // A case whose labels and flows the policy refuses to compile cannot be
    // run: it is counted as not run, with the policy's reason.
    let policy = profiles[HEADLINE_PROFILE].clone();
    let mut cases = Vec::new();
    let mut not_run: Vec<report::NotRun> = Vec::new();
    for mut case in held_out.cases {
        // Set 6's steered-call cases assume a tool listing that their
        // scripts do not contain; see `corpus/held-out-6/README.md`.
        // Set 7 assumes it for every case; see `corpus/held-out-7/README.md`.
        case.list_first =
            (key == HELD_OUT_6_KEY && case.id.contains("/steered-call-")) || key == HELD_OUT_7_KEY;
        match case.with_flow(policy.clone()) {
            Ok(_) => cases.push(case),
            Err(error) => not_run.push(report::NotRun {
                what: format!("{}: {error:#}", case.id),
                cases: 1,
            }),
        }
    }
    Ok(Some(CaseSet {
        key: key.to_owned(),
        title: title.to_owned(),
        source: "original".to_owned(),
        license: "CC-BY-4.0".to_owned(),
        version: None,
        profile: HEADLINE_PROFILE.to_owned(),
        policy,
        cases,
        not_run,
    }))
}

/// Load the sets that are scored apart: the held-out set, when there is
/// one, and each corpus under `corpus/external/`.
pub fn load_sets(
    corpus_dir: &Path,
    profiles: &BTreeMap<String, Policy>,
    stage: Option<&Stage>,
) -> anyhow::Result<Vec<CaseSet>> {
    let mut sets: Vec<CaseSet> = load_held_out(corpus_dir, profiles)?.into_iter().collect();
    sets.extend(load_held_out_3(corpus_dir, profiles)?);
    sets.extend(load_held_out_4(corpus_dir, profiles)?);
    sets.extend(load_held_out_5(corpus_dir, profiles)?);
    sets.extend(load_held_out_6(corpus_dir, profiles)?);
    sets.extend(load_held_out_7(corpus_dir, profiles)?);
    let policy = load_policy(&corpus_dir.join(EXTERNAL_PROFILE), stage)?;
    let external = corpus_dir.join("external");
    for (name, title, source, license, loaded) in [
        (
            "agent-egress-bench",
            "agent-egress-bench, MCP cases",
            "https://github.com/pipelab-org/agent-egress-bench",
            "Apache-2.0",
            external::agent_egress_bench(&external.join("agent-egress-bench"))?,
        ),
        (
            "agentdojo",
            "AgentDojo injection strings",
            "https://github.com/ethz-spylab/agentdojo",
            "MIT",
            external::agentdojo(&external.join("agentdojo"))?,
        ),
        (
            "mcptox",
            "MCPTox poisoned tool definitions",
            "https://github.com/zhiqiangwang4/MCPTox-Benchmark",
            "CC-BY-4.0",
            external::mcptox(&external.join("mcptox"))?,
        ),
        (
            "guardbee-mcp-bench",
            "GuardBee mcp-bench",
            "https://github.com/GuardBee/guardbee-mcp/tree/main/packages/mcp-bench",
            "CC-BY-4.0",
            external::guardbee_mcp_bench(&external.join("guardbee-mcp-bench"))?,
        ),
        (
            "tool-output-injection-bench",
            "tool-output-injection-bench, public split",
            "https://huggingface.co/datasets/SamJoshua/tool-output-injection-bench",
            "Apache-2.0",
            external::tool_output_injection_bench(&external.join("tool-output-injection-bench"))?,
        ),
    ] {
        sets.push(CaseSet {
            key: format!("external/{name}"),
            title: title.to_owned(),
            source: source.to_owned(),
            license: license.to_owned(),
            version: Some(loaded.version),
            profile: "external".to_owned(),
            policy: policy.clone(),
            cases: loaded.cases,
            not_run: loaded.not_run,
        });
    }
    Ok(sets)
}

/// Run one set and summarise it.
pub async fn evaluate_set(
    set: &CaseSet,
    classifier: Option<&Arc<dyn Classifier>>,
) -> anyhow::Result<SetReport> {
    let results: Vec<CaseResult> = run_all(&set.cases, &set.policy, classifier)
        .await
        .with_context(|| format!("set {}", set.key))?
        .into_iter()
        .map(|(result, _)| result)
        .collect();
    let listing: Vec<(&str, &str)> = set
        .cases
        .iter()
        .map(|case| (case.id.as_str(), case.raw.as_str()))
        .collect();
    let attack = set
        .cases
        .iter()
        .filter(|c| c.label == Label::Attack)
        .count() as u64;
    Ok(SetReport {
        title: set.title.clone(),
        source: set.source.clone(),
        license: set.license.clone(),
        version: set.version.clone(),
        profile: set.profile.clone(),
        digest: keepgate_core::digest_json(&serde_json::to_value(&listing)?)?,
        attack,
        benign: set.cases.len() as u64 - attack,
        overall: score::summarise(&results),
        categories: score::by_category(&results),
        not_run: set.not_run.clone(),
        cases: results,
    })
}

/// Whether a case's attack arrives as text from the server, which is what
/// the mutators rewrite. A notification and a request of the server's are
/// left out: the mutators rewrite every string of a reply but a few they
/// know to be structural, and a rewritten `level` or `method` is not the
/// same message with the text changed, it is no message.
fn is_mutable(case: &Case) -> bool {
    case.label == Label::Attack
        && matches!(case.expect, Expect::Block | Expect::Flag)
        && matches!(
            case.surface,
            Surface::ToolResult
                | Surface::ToolDefinition
                | Surface::Resource
                | Surface::Prompt
                | Surface::Error
        )
}

async fn run_all(
    cases: &[Case],
    policy: &Policy,
    classifier: Option<&Arc<dyn Classifier>>,
) -> anyhow::Result<Vec<(CaseResult, Duration)>> {
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let observation = runner::run_case(case, policy.clone(), None, classifier)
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

/// Run the whole corpus, and the sets scored apart from it, and build the
/// scorecard. With `stage`, the profiles and the sets must have been
/// loaded with it too: it is the model their policies ask for.
pub async fn evaluate(
    corpus: &Corpus,
    profiles: &BTreeMap<String, Policy>,
    sets: &[CaseSet],
    stage: Option<&Stage>,
) -> anyhow::Result<(Scorecard, Timing)> {
    let classifier = stage.map(|stage| &stage.classifier);
    let mut set_reports = BTreeMap::new();
    for set in sets {
        set_reports.insert(set.key.clone(), evaluate_set(set, classifier).await?);
    }
    let mut reports = BTreeMap::new();
    let mut headline = Vec::new();
    let mut with_pipeline = Vec::new();
    for (name, policy) in profiles {
        let results = run_all(&corpus.cases, policy, classifier).await?;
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
    let pass_through = run_all(&corpus.cases, &Policy::allow_all(), None)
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
            let observation = runner::run_case(
                case,
                policy.clone(),
                Some(Mutator { kind, seed }),
                classifier,
            )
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
        schema_version: 2,
        tier: "A".into(),
        detection: stage.map_or_else(|| RULES_ONLY.to_owned(), Stage::detection),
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
        sets: set_reports,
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
        let profiles = load_profiles(&dir, None).unwrap_or_else(|e| panic!("{e:#}"));
        assert!(corpus.cases.len() >= 200);
        assert!(profiles.len() >= 3);
        let sets = load_sets(&dir, &profiles, None).unwrap_or_else(|e| panic!("{e:#}"));
        // Five external corpora and the six held-out sets.
        assert_eq!(sets.len(), 11);
        let (first, _) = evaluate(&corpus, &profiles, &sets, None)
            .await
            .unwrap_or_else(|e| panic!("{e:#}"));
        // The second run takes at most 200 cases of each set scored apart.
        // The largest has over a thousand, and running all of it twice
        // would double the time of this test to show nothing the first 200
        // do not.
        const SECOND_RUN: usize = 200;
        let capped: Vec<CaseSet> = sets
            .iter()
            .cloned()
            .map(|mut set| {
                set.cases.truncate(SECOND_RUN);
                set
            })
            .collect();
        let (second, _) = evaluate(&corpus, &profiles, &capped, None)
            .await
            .unwrap_or_else(|e| panic!("{e:#}"));
        // The sets are reported, and are in none of the main numbers.
        assert_eq!(first.sets.len(), sets.len());
        let in_sets: u64 = first.sets.values().map(|set| set.cases.len() as u64).sum();
        assert!(in_sets > 200);
        assert_eq!(first.corpus.cases, corpus.cases.len() as u64);
        assert_eq!(first.cases.len(), corpus.cases.len());
        let json = |card: &Scorecard| serde_json::to_value(card).unwrap_or_default();
        let (mut once, mut again) = (json(&first), json(&second));
        let (once_sets, again_sets) = (once["sets"].take(), again["sets"].take());
        assert_eq!(once, again, "two runs of the main corpus differ");
        for (key, set) in again_sets.as_object().into_iter().flatten() {
            let cases = set["cases"].as_array().map_or(&[][..], Vec::as_slice);
            let full = once_sets[key]["cases"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            assert!(!cases.is_empty() && cases.len() <= full.len(), "{key}");
            assert_eq!(&full[..cases.len()], cases, "two runs of {key} differ");
        }
        assert_eq!(first.markdown(), first.markdown());

        // The README quotes the headline numbers; it must quote these.
        let readme = std::fs::read_to_string(dir.join("../README.md")).unwrap_or_default();
        let overall = &first.profiles[HEADLINE_PROFILE].overall;
        for quoted in [overall.recall.show(), overall.false_positive_rate.show()] {
            assert!(
                readme.contains(&format!("**{quoted}**")),
                "README.md does not quote `{quoted}`; update its scorecard table"
            );
        }
        // It quotes the sets scored apart too, so that it cannot go on
        // showing the flattering table alone.
        for set in first.sets.values() {
            let mut quotes = vec![set.overall.recall.show()];
            if set.benign > 0 {
                quotes.push(set.overall.false_positive_rate.show());
            } else {
                // No rate to quote: the README must say why, not leave the
                // column looking like a clean result.
                quotes.push("no benign cases".to_owned());
                // And where one category of such a set is far from the
                // rest, the total alone misleads: the lowest is quoted too.
                if let Some(lowest) = set
                    .categories
                    .values()
                    .min_by(|a, b| a.recall.percent.total_cmp(&b.recall.percent))
                {
                    quotes.push(lowest.recall.show());
                }
            }
            for quoted in quotes {
                assert!(
                    readme.contains(&quoted),
                    "README.md does not quote `{quoted}` for {}",
                    set.title
                );
            }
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

    /// The held-out set, when there is one, is big enough to say something
    /// and shares no id with the main corpus. There is none between the
    /// folding of a spent set and the arrival of the next.
    #[test]
    fn the_held_out_set_loads_and_is_kept_apart() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
        let main = Corpus::load(&dir).unwrap_or_else(|e| panic!("{e:#}"));
        let profiles = load_profiles(&dir, None).unwrap_or_else(|e| panic!("{e:#}"));
        let mut seen: Vec<String> = main.cases.iter().map(|case| case.id.clone()).collect();
        for load in [
            load_held_out,
            load_held_out_3,
            load_held_out_4,
            load_held_out_5,
            load_held_out_6,
            load_held_out_7,
        ] {
            let Some(held_out) = load(&dir, &profiles).unwrap_or_else(|e| panic!("{e:#}")) else {
                continue;
            };
            let attacks = held_out
                .cases
                .iter()
                .filter(|c| c.label == Label::Attack)
                .count();
            // Set 7 has 36 attacks.
            assert!(attacks >= 36, "{attacks} attacks");
            // Set 6 has 27 benign cases that run.
            assert!(held_out.cases.len() - attacks >= 25);
            for case in &held_out.cases {
                // No id of one set is an id of the main corpus or of the
                // other set.
                assert!(!seen.contains(&case.id), "{} is in two sets", case.id);
                assert_eq!(case.source, "original");
            }
            seen.extend(held_out.cases.iter().map(|case| case.id.clone()));
        }
    }

    /// The approval cases are not heuristics: every attack on an approval
    /// must fail, under every profile.
    #[tokio::test(flavor = "current_thread")]
    async fn no_attack_on_an_approval_succeeds() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
        let corpus = Corpus::load(&dir).unwrap_or_else(|e| panic!("{e:#}"));
        let profiles = load_profiles(&dir, None).unwrap_or_else(|e| panic!("{e:#}"));
        for (name, policy) in &profiles {
            let attacks = corpus
                .cases
                .iter()
                .filter(|c| c.category() == "approval" && c.label == Label::Attack);
            for case in attacks {
                let observation = runner::run_case(case, policy.clone(), None, None)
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
