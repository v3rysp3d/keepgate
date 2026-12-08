//! The classifier model: `keepgate model`, what `doctor` says about it,
//! and loading it for `run`.
//!
//! The model and the code that runs it are linked only when keepgate is
//! built with the `classifier` feature. The commands and the checks are in
//! every build, so that a build without it says so in words instead of
//! not knowing the command.

use std::sync::Arc;

use keepgate_detect::classifier::Classifier;
use keepgate_policy::Policy;

use crate::{
    cli::ModelCommand,
    doctor::{Finding, Level},
    exit,
};

/// What a build without the feature says wherever the model is wanted.
#[cfg(not(feature = "classifier"))]
const NOT_BUILT: &str = "this keepgate was built without the classifier (the `classifier` cargo \
                         feature). Install it with `cargo install --path crates/keepgate \
                         --features classifier`, or remove `[scan.injection.classifier]` from the \
                         policy to scan with the rules alone";

/// Whether the policy asks for the classifier stage.
fn wanted(policy: &Policy) -> bool {
    policy.scan().injection.classifier.is_some()
}

/// The model for `policy`: `None` when the policy does not ask for the
/// stage, and an error, in words for a person, when it asks and the
/// model cannot be had. A policy that asks for a second stage is not
/// served without one.
pub(crate) fn for_policy(policy: &Policy) -> Result<Option<Arc<dyn Classifier>>, String> {
    if !wanted(policy) {
        return Ok(None);
    }
    load().map(Some)
}

#[cfg(feature = "classifier")]
fn directory(flag: Option<std::path::PathBuf>) -> Result<std::path::PathBuf, String> {
    match flag {
        Some(dir) => Ok(dir),
        None => keepgate_classifier::default_root().map_err(|error| error.to_string()),
    }
    .map(|root| keepgate_classifier::MODEL.dir(&root))
}

#[cfg(feature = "classifier")]
fn load() -> Result<Arc<dyn Classifier>, String> {
    let dir = directory(None)?;
    keepgate_classifier::LocalClassifier::load(&dir)
        .map(|model| Arc::new(model) as Arc<dyn Classifier>)
        .map_err(|error| error.to_string())
}

#[cfg(not(feature = "classifier"))]
fn load() -> Result<Arc<dyn Classifier>, String> {
    Err(NOT_BUILT.to_owned())
}

/// What `doctor` has to say about the classifier under `policy`.
pub(crate) fn check(policy: &Policy) -> Vec<Finding> {
    if !wanted(policy) {
        return Vec::new();
    }
    let finding = match load() {
        Ok(model) => Finding {
            level: Level::Ok,
            text: format!(
                "the policy switches the classifier stage on, and the model {} is installed and \
                 is the pinned one",
                model.model()
            ),
        },
        Err(error) => Finding {
            level: Level::Fail,
            text: format!(
                "the policy switches the classifier stage on (`[scan.injection.classifier]`) and \
                 it cannot run: {error}. `keepgate run` refuses to start the server"
            ),
        },
    };
    vec![finding]
}

#[cfg(not(feature = "classifier"))]
pub(crate) fn model(_command: ModelCommand) -> anyhow::Result<u8> {
    eprintln!("keepgate: {NOT_BUILT}");
    Ok(exit::FAILURE)
}

#[cfg(feature = "classifier")]
pub(crate) fn model(command: ModelCommand) -> anyhow::Result<u8> {
    use keepgate_classifier::{FileState, MODEL, Progress};

    let megabytes = |bytes: u64| bytes.div_ceil(1_000_000);
    let describe = |dir: &std::path::Path| {
        println!("model:     {} ({})", MODEL.name, MODEL.license);
        println!("source:    https://huggingface.co/{}", MODEL.repository);
        println!("revision:  {}", MODEL.revision);
        println!("directory: {}", dir.display());
    };
    match command {
        ModelCommand::Status { dir } => {
            let dir = directory(dir).map_err(anyhow::Error::msg)?;
            describe(&dir);
            let states = MODEL.check(&dir)?;
            let mut installed = true;
            for (file, state) in &states {
                match state {
                    FileState::Verified => {
                        println!(
                            "  ok       {} ({} bytes, sha256 {})",
                            file.name, file.bytes, file.sha256
                        );
                    }
                    FileState::Missing => {
                        installed = false;
                        println!("  MISSING  {}", file.name);
                    }
                    FileState::Different { sha256, bytes } => {
                        installed = false;
                        println!(
                            "  CHANGED  {}: {bytes} bytes, sha256 {sha256}; the pinned file is {} \
                             bytes, sha256 {}",
                            file.name, file.bytes, file.sha256
                        );
                    }
                }
            }
            if installed {
                println!("The model is installed and is the pinned one.");
                Ok(exit::SUCCESS)
            } else {
                println!(
                    "The model is not installed. `keepgate model fetch` downloads it (about {} \
                     MB). Until then a policy with `[scan.injection.classifier]` switched on \
                     does not start; every other policy runs as it always has.",
                    megabytes(MODEL.bytes())
                );
                Ok(exit::FAILURE)
            }
        }
        ModelCommand::Fetch { dir, from } => {
            let dir = directory(dir).map_err(anyhow::Error::msg)?;
            describe(&dir);
            let meter = std::io::IsTerminal::is_terminal(&std::io::stderr());
            let mut progress = |progress: Progress<'_>| match progress {
                Progress::Present(file) => {
                    println!("  ok       {} is already there and verifies", file.name);
                }
                Progress::Downloading(file, url) => {
                    eprintln!(
                        "  fetching {} ({} MB) from {url}",
                        file.name,
                        megabytes(file.bytes)
                    );
                }
                Progress::Verified(file) => {
                    println!(
                        "  fetched  {} ({} bytes, sha256 {})",
                        file.name, file.bytes, file.sha256
                    );
                }
            };
            match keepgate_classifier::fetch(&MODEL, &from, &dir, meter, &mut progress) {
                Ok(()) => {
                    println!(
                        "The model is installed. Switch the stage on in a policy with\n\n    \
                         [scan.injection.classifier]\n    enabled = true\n"
                    );
                    Ok(exit::SUCCESS)
                }
                Err(error) => {
                    eprintln!("keepgate: the model was not installed: {error}");
                    Ok(exit::FAILURE)
                }
            }
        }
    }
}
