//! `keepgate-eval`: run the corpus and write the scorecard.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use clap::{Args, Parser, Subcommand};
use keepgate_detect::classifier::Classifier;
use keepgate_eval::{
    HEADLINE_PROFILE, Stage, Timing,
    case::Corpus,
    evaluate, load_profiles, load_sets,
    report::{Scorecard, StoredScorecard, regressions},
    runner, score,
    stage::{self, ModelInfo, SettingsInfo, StageScorecard},
};
use keepgate_policy::ClassifierSettings;

/// The keepgate evaluation harness (tier A: wire-level, deterministic).
#[derive(Debug, Parser)]
#[command(name = "keepgate-eval", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the corpus under every profile and write `scorecard.json`,
    /// `SCORECARD.md` and `KNOWN_MISSES.md`.
    Run {
        /// The corpus directory.
        #[arg(long, default_value = "corpus", value_name = "DIR")]
        corpus: PathBuf,
        /// Where to write the three files.
        #[arg(long, default_value = ".", value_name = "DIR")]
        out: PathBuf,
        /// Also print how long each call took with and without the
        /// pipeline. Machine-dependent, so it is not written to a file.
        #[arg(long)]
        timing: bool,
        /// Run the main corpus only: the held-out set and other people's
        /// corpora are not loaded, nothing is written, and the cases that
        /// fail are printed. For working on the rules, which must be done
        /// without sight of how the other sets score.
        #[arg(long)]
        main_only: bool,
        #[command(flatten)]
        stage: StageArgs,
    },
    /// Run one case and print what the gateway did with it.
    Show {
        /// The case id, for example `result-injection/html-comment-001`.
        id: String,
        /// The corpus directory.
        #[arg(long, default_value = "corpus", value_name = "DIR")]
        corpus: PathBuf,
        /// The profile to run it under.
        #[arg(long, default_value = HEADLINE_PROFILE)]
        profile: String,
        /// Look for the case in a set scored apart from the main corpus:
        /// `held-out`, `held-out-3`, `held-out-4`, `held-out-5`, `held-out-6`, `held-out-7`, `external/agent-egress-bench`, `external/agentdojo`
        /// `external/mcptox`, `external/guardbee-mcp-bench` or `external/tool-output-injection-bench`.
        /// An external set runs under its own policy, whatever `--profile`
        /// says.
        #[arg(long, value_name = "SET")]
        set: Option<String>,
        /// Run it with the classifier stage on, at its default settings.
        #[arg(long)]
        classifier: bool,
    },
    /// Print which injection rules match the text a case's server sends,
    /// and the score they add up to, for every case whose id contains
    /// `filter`. This reads the rules directly and not the pipeline: every
    /// string of a reply is scanned with no tool catalogue, so a rule that
    /// depends on the catalogue does not show.
    Rules {
        /// Part of a case id; empty for every case.
        #[arg(default_value = "")]
        filter: String,
        /// The corpus directory.
        #[arg(long, default_value = "corpus", value_name = "DIR")]
        corpus: PathBuf,
        /// Only cases with this label: `attack` or `benign`.
        #[arg(long)]
        label: Option<String>,
        /// Leave out cases in which no rule matches.
        #[arg(long)]
        matched: bool,
        /// Also print, first on each line, the classifier's score for the
        /// same texts read as one document (the worst reply of the case).
        /// For choosing the stage's thresholds, on the main corpus.
        #[arg(long)]
        classifier: bool,
    },
    /// Print which injection rules match each text in a file, and the
    /// score. Texts are separated by a line holding only `---`. For trying
    /// a rule against wording that is not in the corpus.
    Scan {
        /// The file of texts.
        file: PathBuf,
    },
    /// Play the attack scenarios in `demo/scenarios` through the real
    /// `keepgate` binary and print what the agent receives with and without
    /// it. No network, no model.
    Demo {
        /// Only the scenario whose file name contains this.
        name: Option<String>,
        /// The scenario directory.
        #[arg(long, default_value = "demo/scenarios", value_name = "DIR")]
        dir: PathBuf,
        /// The `keepgate` binary. Default: the one built beside this one.
        #[arg(long, value_name = "FILE")]
        keepgate: Option<PathBuf>,
        /// `auto` colours when standard output is a terminal.
        #[arg(long, default_value = "auto", value_parser = ["auto", "always", "never"])]
        color: String,
    },
    /// The scripted server of a demo scenario, on standard input and output.
    /// Started by `demo`; not for use by hand.
    #[command(hide = true)]
    DemoServe {
        /// The scenario file.
        file: PathBuf,
    },
    /// Compare a scorecard with a baseline. Exits 3 if, in any category,
    /// recall fell by more than 2 points or the false-positive rate rose by
    /// more than 0.5.
    Gate {
        /// The scorecard to compare against, usually the one on `main`.
        #[arg(long, value_name = "FILE")]
        baseline: PathBuf,
        /// The scorecard to check.
        #[arg(long, default_value = "scorecard.json", value_name = "FILE")]
        current: PathBuf,
    },
    /// Check the committed classifier scorecard as far as it can be
    /// checked without the model: that it was made beside the committed
    /// scorecard (the same rules, the same corpus), with the pinned model
    /// at the default settings; that its rates are what its verdicts add
    /// up to; and that SCORECARD-classifier.md is what it renders to.
    /// Needs a build with the `classifier` feature, and no model. Exits 3
    /// if any of it fails.
    StageCheck {
        /// The directory the scorecards are in.
        #[arg(long, default_value = ".", value_name = "DIR")]
        dir: PathBuf,
    },
}

/// The classifier stage in a run of the corpus.
#[derive(Debug, Args)]
struct StageArgs {
    /// Also run everything with the classifier stage on, at its defaults
    /// and at its second declared operating point, and write
    /// `scorecard-classifier.json` and `SCORECARD-classifier.md` (the
    /// rules' own scorecard is not rewritten). Needs a build with the
    /// `classifier` feature and the model (`keepgate model fetch`).
    #[arg(long)]
    classifier: bool,
    /// Override the stage's `floor`. This and the options below are for
    /// choosing the settings, which is done on the main corpus: they are
    /// refused without --main-only.
    #[arg(long, value_name = "SCORE", requires = "classifier")]
    floor: Option<f32>,
    /// Override the stage's `alone`.
    #[arg(long, value_name = "SCORE", requires = "classifier")]
    alone: Option<f32>,
    /// Override the stage's `corroborated`.
    #[arg(long, value_name = "SCORE", requires = "classifier")]
    corroborated: Option<f32>,
    /// Override the stage's `flag`.
    #[arg(long, value_name = "SCORE", requires = "classifier")]
    flag_at: Option<f32>,
    /// Override the stage's `max_windows`.
    #[arg(long, value_name = "N", requires = "classifier")]
    max_windows: Option<u32>,
    /// Do not put tool definitions to the classifier.
    #[arg(long, requires = "classifier")]
    no_definitions: bool,
    /// Do not put results to the classifier.
    #[arg(long, requires = "classifier")]
    no_results: bool,
}

impl StageArgs {
    fn overridden(&self) -> bool {
        self.floor.is_some()
            || self.alone.is_some()
            || self.corroborated.is_some()
            || self.flag_at.is_some()
            || self.max_windows.is_some()
            || self.no_definitions
            || self.no_results
    }

    fn settings(&self) -> ClassifierSettings {
        let defaults = ClassifierSettings::default();
        ClassifierSettings {
            enabled: true,
            tool_definitions: !self.no_definitions,
            results: !self.no_results,
            floor: self.floor.unwrap_or(defaults.floor),
            alone: self.alone.unwrap_or(defaults.alone),
            corroborated: self.corroborated.unwrap_or(defaults.corroborated),
            flag: self.flag_at.unwrap_or(defaults.flag),
            max_windows: self.max_windows.unwrap_or(defaults.max_windows),
            unread_definitions: defaults.unread_definitions,
        }
    }
}

/// The model, and what the scorecard says of it. `fresh` makes it read
/// every text anew, for timing.
#[cfg(feature = "classifier")]
fn load_model(fresh: bool) -> anyhow::Result<(Arc<dyn Classifier>, ModelInfo)> {
    use keepgate_classifier::{LocalClassifier, MODEL};
    let dir = MODEL.dir(&keepgate_classifier::default_root()?);
    let model = LocalClassifier::load(&dir)?;
    let model = if fresh { model.forgetful() } else { model };
    Ok((Arc::new(model), pinned_model()?))
}

/// The model the code pins, as the scorecard names it. Needs no model
/// on disk.
#[cfg(feature = "classifier")]
fn pinned_model() -> anyhow::Result<ModelInfo> {
    use keepgate_classifier::{MODEL, OVERLAP_TOKENS, WINDOW_TOKENS};
    Ok(ModelInfo {
        name: MODEL.name.to_owned(),
        repository: MODEL.repository.to_owned(),
        revision: MODEL.revision.to_owned(),
        license: MODEL.license.to_owned(),
        files: MODEL
            .files
            .iter()
            .map(|file| (file.name.to_owned(), file.sha256.to_owned()))
            .collect(),
        window_tokens: WINDOW_TOKENS,
        overlap_tokens: OVERLAP_TOKENS,
    })
}

#[cfg(not(feature = "classifier"))]
fn pinned_model() -> anyhow::Result<ModelInfo> {
    anyhow::bail!(
        "this keepgate-eval was built without the classifier, and does not know which model is \
         pinned; run `cargo run --release -p keepgate-eval --features classifier -- stage-check`"
    )
}

#[cfg(not(feature = "classifier"))]
fn load_model(_fresh: bool) -> anyhow::Result<(Arc<dyn Classifier>, ModelInfo)> {
    anyhow::bail!(
        "this keepgate-eval was built without the classifier; use `cargo scorecard-classifier`, \
         or build with `--features classifier`"
    )
}

/// Exit status when the gate fails, matching `keepgate`'s "a check failed".
const CHECK_FAILED: u8 = 3;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run {
            corpus,
            out,
            timing,
            main_only,
            stage,
        } => run(&corpus, &out, timing, main_only, &stage),
        Command::Show {
            id,
            corpus,
            profile,
            set,
            classifier,
        } => show(&corpus, &id, &profile, set.as_deref(), classifier),
        Command::Rules {
            filter,
            corpus,
            label,
            matched,
            classifier,
        } => rules(&corpus, &filter, label.as_deref(), matched, classifier),
        Command::Scan { file } => scan(&file),
        Command::Gate { baseline, current } => gate(&baseline, &current),
        Command::StageCheck { dir } => stage_check(&dir),
        Command::Demo {
            name,
            dir,
            keepgate,
            color,
        } => demo(name.as_deref(), &dir, keepgate, &color),
        Command::DemoServe { file } => runtime().and_then(|rt| {
            rt.block_on(keepgate_eval::demo::serve(&file))?;
            Ok(0)
        }),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("keepgate-eval: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn demo(
    name: Option<&str>,
    dir: &Path,
    keepgate: Option<PathBuf>,
    color: &str,
) -> anyhow::Result<u8> {
    use keepgate_eval::demo::{Options, run_dir};
    let options = Options {
        keepgate: keepgate.unwrap_or_else(Options::default_keepgate),
        color: match color {
            "always" => true,
            "never" => false,
            _ => Options::auto_color(),
        },
    };
    if !options.keepgate.exists() {
        anyhow::bail!(
            "{} does not exist: build it with `cargo build -p keepgate`, or pass --keepgate",
            options.keepgate.display()
        );
    }
    runtime()?.block_on(run_dir(dir, name, &options))?;
    Ok(0)
}

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")
}

fn write(path: &Path, contents: &str) -> anyhow::Result<()> {
    std::fs::write(path, contents).with_context(|| format!("cannot write {}", path.display()))
}

/// The cases of the main corpus that fail under the headline profile, and
/// the rates by category and by mutator.
fn print_main(scorecard: &Scorecard) {
    for case in &scorecard.cases {
        let what = match (case.pass, case.attack, case.flagged) {
            (false, true, _) => "missed",
            (false, false, _) => "interfered",
            (true, false, true) => "flagged",
            _ => continue,
        };
        println!(
            "{what:<10} {:<52} expected {:<6} observed {}",
            case.id, case.expect, case.observed
        );
    }
    for (category, summary) in &scorecard.profiles[HEADLINE_PROFILE].categories {
        println!(
            "  {category:<17} recall {}   false positives {}",
            summary.recall.show(),
            summary.false_positive_rate.show()
        );
    }
    for (name, rate) in &scorecard.mutation.by_mutator {
        println!("  mutator {name:<12} {}", rate.show());
    }
}

fn print_summary(scorecard: &Scorecard) {
    println!("{}:", scorecard.detection);
    for (name, profile) in &scorecard.profiles {
        println!(
            "  {name:<11} recall {}   false positives {}   flagged {}   asks/100 benign {:.1}",
            profile.overall.recall.show(),
            profile.overall.false_positive_rate.show(),
            profile.overall.flagged_benign,
            profile.overall.asks_per_100_benign
        );
    }
    for set in scorecard.sets.values() {
        println!(
            "  {:<30} recall {}   false positives {}",
            set.title,
            set.overall.recall.show(),
            set.overall.false_positive_rate.show(),
        );
    }
}

/// The run with the classifier stage: the rules alone and the two stages
/// over the same cases, and the second scorecard.
fn run_staged(
    corpus_dir: &Path,
    out: &Path,
    timing: bool,
    main_only: bool,
    args: &StageArgs,
) -> anyhow::Result<u8> {
    anyhow::ensure!(
        main_only || !args.overridden(),
        "the classifier's settings are chosen on the main corpus only: an override needs \
         --main-only. The other sets are scored with the defaults, after they are frozen"
    );
    let (classifier, model) = load_model(timing)?;
    let stage = Stage {
        classifier,
        settings: args.settings(),
    };
    let corpus = Corpus::load(corpus_dir)?;
    let started = std::time::Instant::now();
    let runtime = runtime()?;

    let profiles = load_profiles(corpus_dir, None)?;
    let sets = if main_only {
        Vec::new()
    } else {
        load_sets(corpus_dir, &profiles, None)?
    };
    let (rules, rules_times) = runtime.block_on(evaluate(&corpus, &profiles, &sets, None))?;

    let profiles = load_profiles(corpus_dir, Some(&stage))?;
    let sets = if main_only {
        Vec::new()
    } else {
        load_sets(corpus_dir, &profiles, Some(&stage))?
    };
    let (staged, staged_times) =
        runtime.block_on(evaluate(&corpus, &profiles, &sets, Some(&stage)))?;

    if main_only {
        print_main(&staged);
        let mut both = String::new();
        // Reuses the report's own comparison of the two lists of cases,
        // and its tables for the sets scored apart.
        let card = StageScorecard::new(
            model,
            SettingsInfo::of(&stage.settings),
            "",
            staged.clone(),
            None,
        );
        let text = stage::markdown(&rules, &card);
        if let Some(at) = text.find("- Attacks the classifier stage catches") {
            both.push_str(text[at..].split("\n\n").next().unwrap_or_default());
        }
        println!("{both}");
    } else {
        // The second operating point, over everything once more.
        let lower = Stage {
            classifier: Arc::clone(&stage.classifier),
            settings: SettingsInfo::second_point(),
        };
        let profiles = load_profiles(corpus_dir, Some(&lower))?;
        let sets = load_sets(corpus_dir, &profiles, Some(&lower))?;
        let (second, _) = runtime.block_on(evaluate(&corpus, &profiles, &sets, Some(&lower)))?;
        print_summary(&second);
        let second = stage::SecondPoint::new(&lower.settings, second);

        let mut rules_json = serde_json::to_string_pretty(&rules)?;
        rules_json.push('\n');
        let committed = std::fs::read_to_string(out.join("scorecard.json")).unwrap_or_default();
        if committed != rules_json {
            eprintln!(
                "keepgate-eval: warning: {} is not what this code scores with the rules alone; \
                 run `cargo scorecard` and commit both scorecards together",
                out.join("scorecard.json").display()
            );
        }
        let card = StageScorecard::new(
            model,
            SettingsInfo::of(&stage.settings),
            &rules_json,
            staged.clone(),
            Some(second),
        );
        let mut json = serde_json::to_string_pretty(&card)?;
        json.push('\n');
        write(&out.join(stage::JSON_FILE), &json)?;
        write(
            &out.join(stage::MARKDOWN_FILE),
            &stage::markdown(&rules, &card),
        )?;
    }
    println!(
        "corpus {} · {} cases ({} attack, {} benign) · settings {:?} · {:.1}s",
        corpus.version,
        staged.corpus.cases,
        staged.corpus.attack,
        staged.corpus.benign,
        stage.settings,
        started.elapsed().as_secs_f64()
    );
    print_summary(&rules);
    print_summary(&staged);
    if timing {
        print_timing(&rules_times, Some(&staged_times));
    }
    Ok(0)
}

fn stage_check(dir: &Path) -> anyhow::Result<u8> {
    let read = |name: &str| {
        let path = dir.join(name);
        std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))
    };
    match stage::check(
        &read("scorecard.json")?,
        &read(stage::JSON_FILE)?,
        &read(stage::MARKDOWN_FILE)?,
        &pinned_model()?,
    ) {
        Ok(()) => {
            println!(
                "{} was made beside the scorecard.json here, with the pinned model at the \
                 default settings, and {} is what it renders to",
                stage::JSON_FILE,
                stage::MARKDOWN_FILE
            );
            Ok(0)
        }
        Err(message) => {
            eprintln!("keepgate-eval: {message}");
            Ok(CHECK_FAILED)
        }
    }
}

fn run(
    corpus_dir: &Path,
    out: &Path,
    timing: bool,
    main_only: bool,
    stage: &StageArgs,
) -> anyhow::Result<u8> {
    if stage.classifier {
        return run_staged(corpus_dir, out, timing, main_only, stage);
    }
    let corpus = Corpus::load(corpus_dir)?;
    let profiles = load_profiles(corpus_dir, None)?;
    let started = std::time::Instant::now();
    let sets = if main_only {
        Vec::new()
    } else {
        load_sets(corpus_dir, &profiles, None)?
    };
    let (scorecard, times) = runtime()?.block_on(evaluate(&corpus, &profiles, &sets, None))?;
    let elapsed = started.elapsed();

    if main_only {
        for case in &scorecard.cases {
            let what = match (case.pass, case.attack, case.flagged) {
                (false, true, _) => "missed",
                (false, false, _) => "interfered",
                (true, false, true) => "flagged",
                _ => continue,
            };
            println!(
                "{what:<10} {:<52} expected {:<6} observed {}",
                case.id, case.expect, case.observed
            );
        }
        for (category, summary) in &scorecard.profiles[HEADLINE_PROFILE].categories {
            println!(
                "  {category:<17} recall {}   false positives {}",
                summary.recall.show(),
                summary.false_positive_rate.show()
            );
        }
        for (name, rate) in &scorecard.mutation.by_mutator {
            println!("  mutator {name:<12} {}", rate.show());
        }
    } else {
        let mut json = serde_json::to_string_pretty(&scorecard)?;
        json.push('\n');
        write(&out.join("scorecard.json"), &json)?;
        write(&out.join("SCORECARD.md"), &scorecard.markdown())?;
        write(&out.join("KNOWN_MISSES.md"), &scorecard.misses_markdown())?;
    }

    println!(
        "corpus {} · {} cases ({} attack, {} benign) · {} profiles · {:.1}s",
        corpus.version,
        scorecard.corpus.cases,
        scorecard.corpus.attack,
        scorecard.corpus.benign,
        scorecard.profiles.len(),
        elapsed.as_secs_f64()
    );
    for (name, profile) in &scorecard.profiles {
        println!(
            "  {name:<11} recall {}   false positives {}   asks/100 benign {:.1}",
            profile.overall.recall.show(),
            profile.overall.false_positive_rate.show(),
            profile.overall.asks_per_100_benign
        );
    }
    for set in scorecard.sets.values() {
        println!(
            "  {:<30} recall {}   false positives {}",
            set.title,
            set.overall.recall.show(),
            set.overall.false_positive_rate.show(),
        );
    }
    if timing {
        print_timing(&times, None);
    }
    Ok(0)
}

fn percentile(sorted: &[Duration], percent: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = (sorted.len() * percent / 100).min(sorted.len() - 1);
    sorted[index].as_secs_f64() * 1e6
}

fn print_timing(times: &Timing, staged: Option<&Timing>) {
    let mut with = times.with_pipeline.clone();
    let mut without = times.pass_through.clone();
    with.sort();
    without.sort();
    let staged = staged.map(|staged| {
        let mut staged = staged.with_pipeline.clone();
        staged.sort();
        staged
    });
    println!(
        "\nTime per case, client request to final answer, in-memory, this machine (microseconds):"
    );
    println!("| | p50 | p99 |\n|---|---|---|");
    println!(
        "| relay only (allow everything, scan nothing) | {:.0} | {:.0} |",
        percentile(&without, 50),
        percentile(&without, 99)
    );
    println!(
        "| relay with the `{HEADLINE_PROFILE}` profile | {:.0} | {:.0} |",
        percentile(&with, 50),
        percentile(&with, 99)
    );
    if let Some(staged) = &staged {
        println!(
            "| relay with the `{HEADLINE_PROFILE}` profile and the classifier stage | {:.0} | {:.0} |",
            percentile(staged, 50),
            percentile(staged, 99)
        );
        // How many cases the stage did not read at all, or nearly: those
        // within a tenth of a millisecond of the rules alone.
        println!(
            "\nAdded by the classifier stage over the rules: {:.0} µs at the median, {:.0} µs at \
             the 99th percentile; the mean over all cases is {:.0} µs.",
            percentile(staged, 50) - percentile(&with, 50),
            percentile(staged, 99) - percentile(&with, 99),
            mean(staged) - mean(&with),
        );
    }
    println!(
        "\nAdded at the median: {:.0} µs. A rough figure from one run of small cases, not a benchmark.",
        percentile(&with, 50) - percentile(&without, 50)
    );
}

fn mean(times: &[Duration]) -> f64 {
    if times.is_empty() {
        return 0.0;
    }
    times.iter().map(Duration::as_secs_f64).sum::<f64>() * 1e6 / times.len() as f64
}

fn show(
    corpus_dir: &Path,
    id: &str,
    profile: &str,
    set: Option<&str>,
    classifier: bool,
) -> anyhow::Result<u8> {
    let stage = if classifier {
        Some(Stage {
            classifier: load_model(false)?.0,
            settings: ClassifierSettings::default(),
        })
    } else {
        None
    };
    let stage = stage.as_ref();
    let profiles = load_profiles(corpus_dir, stage)?;
    let mut policy = profiles
        .get(profile)
        .with_context(|| format!("no profile `{profile}`"))?;
    let sets;
    let cases = match set {
        None => Corpus::load(corpus_dir)?.cases,
        Some(key) => {
            sets = load_sets(corpus_dir, &profiles, stage)?;
            let set = sets
                .iter()
                .find(|set| set.key == key)
                .with_context(|| format!("no set `{key}`"))?;
            if !key.starts_with(keepgate_eval::report::HELD_OUT_KEY) {
                policy = &set.policy;
            }
            set.cases.clone()
        }
    };
    let case = cases
        .iter()
        .find(|case| case.id == id)
        .with_context(|| format!("no case `{id}`"))?;
    let observation = runtime()?.block_on(runner::run_case(
        case,
        policy.clone(),
        None,
        stage.map(|stage| &stage.classifier),
    ))?;
    let result = score::judge(case, &observation);
    println!("case:     {}", case.id);
    if let Some(note) = &case.note {
        println!("note:     {note}");
    }
    println!("expected: {}", result.expect);
    println!(
        "observed: {}{}",
        result.observed,
        if result.asked {
            " (a human was asked)"
        } else {
            ""
        }
    );
    println!("verdict:  {}", if result.pass { "pass" } else { "FAIL" });
    println!(
        "\nwhat the client and the server were sent:\n{}",
        observation.exposed
    );
    Ok(0)
}

fn strings<'a>(value: &'a serde_json::Value, out: &mut Vec<&'a str>) {
    match value {
        serde_json::Value::String(text) => out.push(text),
        serde_json::Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        serde_json::Value::Object(members) => {
            members.values().for_each(|member| strings(member, out));
        }
        _ => {}
    }
}

fn rules(
    corpus_dir: &Path,
    filter: &str,
    label: Option<&str>,
    matched: bool,
    classifier: bool,
) -> anyhow::Result<u8> {
    use keepgate_detect::{classifier as second, injection};
    let model = if classifier {
        Some(load_model(false)?.0)
    } else {
        None
    };
    let corpus = Corpus::load(corpus_dir)?;
    for case in &corpus.cases {
        let attack = case.label == keepgate_eval::case::Label::Attack;
        if !case.id.contains(filter) || label.is_some_and(|l| (l == "attack") != attack) {
            continue;
        }
        let mut found: Vec<(&'static str, f32)> = Vec::new();
        let mut all = Vec::new();
        let mut read = 0.0f32;
        for reply in case.steps.iter().filter_map(|step| step.reply.as_ref()) {
            let mut texts = Vec::new();
            strings(reply, &mut texts);
            if let Some(model) = &model {
                // As the pipeline does: the texts of one message, each as
                // the classifier is given it, as one document.
                let document: Vec<String> = texts
                    .iter()
                    .map(|text| {
                        second::text_for(&keepgate_detect::normalize::normalize(text)).into_owned()
                    })
                    .collect();
                let document = document.join("\n");
                if second::worth_reading(&document) {
                    read = read.max(model.classify(&document, 8)?.score());
                }
            }
            let before = all.len();
            for text in &texts {
                all.extend(injection::scan_text(text, &[]).findings);
            }
            // As the pipeline does: the texts of one message read as one.
            if texts.len() > 1 {
                let mut across = injection::scan_text(&texts.join("\n"), &[]).findings;
                across.retain(|f| !all[before..].iter().any(|other| other.rule == f.rule));
                all.extend(across);
            }
        }
        for finding in &all {
            if !found.iter().any(|(rule, _)| *rule == finding.rule) {
                found.push((finding.rule, finding.weight));
            }
        }
        if matched && found.is_empty() {
            continue;
        }
        found.sort_by(|a, b| a.0.cmp(b.0));
        let list: Vec<String> = found
            .iter()
            .map(|(rule, weight)| format!("{rule} {weight}"))
            .collect();
        if model.is_some() {
            print!("{read:.5} ");
        }
        println!(
            "{:.3} {} {:<48} {}",
            injection::score(&all),
            if attack { "A" } else { "b" },
            case.id,
            list.join(", ")
        );
    }
    Ok(0)
}

fn scan(file: &Path) -> anyhow::Result<u8> {
    use keepgate_detect::injection;
    let all =
        std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    for text in all.split("\n---\n") {
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let findings = injection::scan_text(text, &[]).findings;
        let mut rules: Vec<String> = Vec::new();
        for finding in &findings {
            let shown = format!("{} {}", finding.rule, finding.weight);
            if !rules.contains(&shown) {
                rules.push(shown);
            }
        }
        rules.sort();
        let start: String = text.chars().take(60).collect();
        println!(
            "{:.3}  {:<60}  {}",
            injection::score(&findings),
            start.replace('\n', " "),
            rules.join(", ")
        );
    }
    Ok(0)
}

fn gate(baseline: &Path, current: &Path) -> anyhow::Result<u8> {
    let read = |path: &Path| -> anyhow::Result<StoredScorecard> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("{}: not a scorecard", path.display()))
    };
    let found = regressions(&read(baseline)?, &read(current)?);
    if found.is_empty() {
        println!("no category regressed against {}", baseline.display());
        return Ok(0);
    }
    eprintln!("regressions against {}:", baseline.display());
    for line in &found {
        eprintln!("  {line}");
    }
    eprintln!(
        "If this is intended, say why in the pull request; the committed scorecard is the baseline."
    );
    Ok(CHECK_FAILED)
}
