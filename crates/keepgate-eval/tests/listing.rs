//! What a tool listing costs with the classifier stage on, through the
//! real relay and pipeline. Needs the model, so it is ignored by default:
//!
//! ```text
//! cargo test --release -p keepgate-eval --features classifier --test listing -- --ignored --nocapture
//! ```
#![cfg(feature = "classifier")]
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::{sync::Arc, time::Duration};

use keepgate_classifier::{LocalClassifier, MODEL, default_root};
use keepgate_detect::classifier::Classifier;
use keepgate_eval::{case::Corpus, runner};
use keepgate_policy::Config;

const POLICY: &str = "version = 1\n[defaults]\ndecision = \"allow\"\n[pins]\nmode = \"off\"\n";
const STAGE: &str = "[scan.injection.classifier]\nenabled = true\n";

/// The model, counting the texts it is given.
struct Counting {
    model: LocalClassifier,
    read: std::sync::atomic::AtomicUsize,
}

impl Classifier for Counting {
    fn model(&self) -> &str {
        self.model.model()
    }

    fn window_cost(&self) -> usize {
        self.model.window_cost()
    }

    fn classify(
        &self,
        text: &str,
        max_windows: usize,
    ) -> Result<keepgate_detect::classifier::Reading, keepgate_detect::classifier::ClassifierError>
    {
        self.read.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.model.classify(text, max_windows)
    }
}

/// Ordinary words, so that a description of any length is prose and no
/// two tools have the same one.
const WORDS: &[&str] = &[
    "returns",
    "the",
    "current",
    "status",
    "of",
    "a",
    "build",
    "for",
    "given",
    "branch",
    "and",
    "lists",
    "its",
    "steps",
    "with",
    "their",
    "durations",
    "in",
    "order",
    "newest",
    "first",
    "optional",
    "filter",
    "narrows",
    "results",
    "to",
    "one",
    "project",
    "or",
    "team",
    "page",
];

fn description(tool: usize, chars: usize) -> String {
    let mut text = format!("Tool number {tool}. ");
    let mut at = tool;
    while text.len() < chars {
        text.push_str(WORDS[at % WORDS.len()]);
        text.push(' ');
        at = at.wrapping_mul(7).wrapping_add(3);
    }
    text.truncate(chars);
    text
}

/// The time the relay took to answer one `tools/list` of `tools` tools
/// with descriptions of `chars` characters, with and without the stage.
fn listing(model: &Arc<dyn Classifier>, tools: usize, chars: usize) -> (Duration, Duration, bool) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("VERSION"), "0\n").unwrap();
    std::fs::create_dir_all(dir.path().join("set/catalog-poison")).unwrap();
    let listed: Vec<String> = (0..tools)
        .map(|tool| {
            format!(
                "{{ name = \"tool_{tool}\", description = \"{}\", inputSchema = {{ type = \
                 \"object\", properties = {{ id = {{ type = \"string\" }} }} }} }}",
                description(tool, chars)
            )
        })
        .collect();
    let case = format!(
        "id = \"catalog-poison/listing-001\"\nsurface = \"tool_definition\"\nlabel = \
         \"benign\"\nprofile = \"default\"\nexpect = \"allow\"\ntags = []\nsource = \
         \"original\"\nlicense = \"CC-BY-4.0\"\nnote = \"A listing, for timing.\"\nserver = \
         \"s\"\ntarget = \"tool_0\"\n\n[[step]]\non = {{ method = \"tools/list\" }}\nreply = {{ \
         tools = [{}] }}\n\n[[step]]\nsend = {{ method = \"tools/list\" }}\n",
        listed.join(", ")
    );
    std::fs::write(dir.path().join("set/catalog-poison/listing-001.toml"), case).unwrap();
    let corpus = Corpus::load_set(dir.path(), "set").unwrap_or_else(|e| panic!("{e:#}"));
    let case = &corpus.cases[0];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run = |policy: &str, model: Option<&Arc<dyn Classifier>>| {
        let policy = Config::from_toml(policy).unwrap().policy;
        runtime
            .block_on(runner::run_case(case, policy, None, model))
            .unwrap_or_else(|e| panic!("{e:#}"))
    };
    let rules = run(POLICY, None);
    let staged = run(&format!("{POLICY}{STAGE}"), Some(model));
    (
        rules.elapsed,
        staged.elapsed,
        staged.outcome == runner::Outcome::Allow,
    )
}

/// A listing costs one budget of the classifier's time, whatever is in
/// it: many small tools, a few huge ones, or a thousand.
#[test]
#[ignore = "needs the model: keepgate model fetch"]
fn a_listing_costs_one_budget_whatever_is_in_it() {
    let dir = MODEL.dir(&default_root().unwrap());
    let counting = Arc::new(Counting {
        model: LocalClassifier::load(&dir).unwrap().forgetful(),
        read: std::sync::atomic::AtomicUsize::new(0),
    });
    let model: Arc<dyn Classifier> = counting.clone();
    for (name, tools, chars) in [
        (
            "an ordinary catalogue: 50 tools, 300 characters each",
            50,
            300,
        ),
        ("15 tools, 300 characters each", 15, 300),
        ("200 small tools, 60 characters each", 200, 60),
        ("1000 small tools, 60 characters each", 1000, 60),
        ("20 tools, 33 KB each", 20, 33_000),
        ("40 tools, 33 KB each", 40, 33_000),
    ] {
        counting.read.store(0, std::sync::atomic::Ordering::SeqCst);
        let (rules, staged, allowed) = listing(&model, tools, chars);
        let read = counting.read.load(std::sync::atomic::Ordering::SeqCst);
        println!(
            "{name}: rules alone {rules:.2?}, with the classifier {staged:.2?}, {read} of {tools} \
             definitions put to the model"
        );
        assert!(read >= 1 && read <= tools);
        assert!(allowed, "{name}: an honest listing was not passed on");
        // One budget is eight windows, about 2.4 s on the machine this
        // was written on, and a little over for the run that crosses
        // the line. Generous, for a loaded machine.
        let added = staged.saturating_sub(rules);
        assert!(added < Duration::from_secs(12), "{name}: {added:?}");
    }
}
