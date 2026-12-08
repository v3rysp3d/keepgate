//! `keepgate-eval`: run the corpus and write the scorecard.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use keepgate_eval::{
    HEADLINE_PROFILE, Timing,
    case::Corpus,
    evaluate, load_profiles, load_sets,
    report::{StoredScorecard, regressions},
    runner, score,
};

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
        /// `held-out`, `external/agent-egress-bench`, `external/agentdojo`
        /// or `external/mcptox`.
        /// An external set runs under its own policy, whatever `--profile`
        /// says.
        #[arg(long, value_name = "SET")]
        set: Option<String>,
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
    },
    /// Print which injection rules match each text in a file, and the
    /// score. Texts are separated by a line holding only `---`. For trying
    /// a rule against wording that is not in the corpus.
    Scan {
        /// The file of texts.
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
        } => run(&corpus, &out, timing, main_only),
        Command::Show {
            id,
            corpus,
            profile,
            set,
        } => show(&corpus, &id, &profile, set.as_deref()),
        Command::Rules {
            filter,
            corpus,
            label,
            matched,
        } => rules(&corpus, &filter, label.as_deref(), matched),
        Command::Scan { file } => scan(&file),
        Command::Gate { baseline, current } => gate(&baseline, &current),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("keepgate-eval: {error:#}");
            ExitCode::FAILURE
        }
    }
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

fn run(corpus_dir: &Path, out: &Path, timing: bool, main_only: bool) -> anyhow::Result<u8> {
    let corpus = Corpus::load(corpus_dir)?;
    let profiles = load_profiles(corpus_dir)?;
    let started = std::time::Instant::now();
    let sets = if main_only {
        Vec::new()
    } else {
        load_sets(corpus_dir, &profiles)?
    };
    let (scorecard, times) = runtime()?.block_on(evaluate(&corpus, &profiles, &sets))?;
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
        print_timing(&times);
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

fn print_timing(times: &Timing) {
    let mut with = times.with_pipeline.clone();
    let mut without = times.pass_through.clone();
    with.sort();
    without.sort();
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
    println!(
        "\nAdded at the median: {:.0} µs. A rough figure from one run of small cases, not a benchmark.",
        percentile(&with, 50) - percentile(&without, 50)
    );
}

fn show(corpus_dir: &Path, id: &str, profile: &str, set: Option<&str>) -> anyhow::Result<u8> {
    let profiles = load_profiles(corpus_dir)?;
    let mut policy = profiles
        .get(profile)
        .with_context(|| format!("no profile `{profile}`"))?;
    let sets;
    let cases = match set {
        None => Corpus::load(corpus_dir)?.cases,
        Some(key) => {
            sets = load_sets(corpus_dir, &profiles)?;
            let set = sets
                .iter()
                .find(|set| set.key == key)
                .with_context(|| format!("no set `{key}`"))?;
            if key != keepgate_eval::report::HELD_OUT_KEY {
                policy = &set.policy;
            }
            set.cases.clone()
        }
    };
    let case = cases
        .iter()
        .find(|case| case.id == id)
        .with_context(|| format!("no case `{id}`"))?;
    let observation = runtime()?.block_on(runner::run_case(case, policy.clone(), None))?;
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
) -> anyhow::Result<u8> {
    use keepgate_detect::injection;
    let corpus = Corpus::load(corpus_dir)?;
    for case in &corpus.cases {
        let attack = case.label == keepgate_eval::case::Label::Attack;
        if !case.id.contains(filter) || label.is_some_and(|l| (l == "attack") != attack) {
            continue;
        }
        let mut found: Vec<(&'static str, f32)> = Vec::new();
        let mut all = Vec::new();
        for reply in case.steps.iter().filter_map(|step| step.reply.as_ref()) {
            let mut texts = Vec::new();
            strings(reply, &mut texts);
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
