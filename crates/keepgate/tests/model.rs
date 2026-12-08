//! The classifier stage as the `keepgate` binary shows it, in both builds:
//! without the `classifier` feature, and with it and no model installed.
//! No test here needs the model or the network.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const KEEPGATE: &str = env!("CARGO_BIN_EXE_keepgate");

/// Whether this keepgate was built with the stage.
const BUILT: bool = cfg!(feature = "classifier");

fn demo_server() -> PathBuf {
    let name = format!("demo-server{}", std::env::consts::EXE_SUFFIX);
    let path = Path::new(KEEPGATE)
        .parent()
        .unwrap()
        .join("examples")
        .join(name);
    assert!(
        path.exists(),
        "{} is missing; run `cargo test`",
        path.display()
    );
    path
}

fn out(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A directory with a policy in it, and nowhere a model could be.
struct Setup {
    dir: tempfile::TempDir,
}

impl Setup {
    fn new(scan: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("keepgate.toml"),
            format!("version = 1\n[defaults]\ndecision = \"allow\"\n{scan}"),
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("models")).unwrap();
        Setup { dir }
    }

    fn keepgate(&self, args: &[&str], after: &[&Path]) -> Output {
        let mut command = Command::new(KEEPGATE);
        command
            .args(args)
            .env("KEEPGATE_MODEL_DIR", self.dir.path().join("models"))
            .env("KEEPGATE_STATE_DIR", self.dir.path().join("state"))
            .env_remove("KEEPGATE_CONFIG")
            .stdin(Stdio::null());
        for path in after {
            command.arg(path);
        }
        command.output().unwrap()
    }

    fn policy(&self) -> PathBuf {
        self.dir.path().join("keepgate.toml")
    }
}

const STAGE_ON: &str = "[scan.injection.classifier]\nenabled = true\n";

/// What is said when the stage is asked for and cannot run: which of the
/// two reasons applies to this build.
fn reason() -> &'static str {
    if BUILT {
        "is missing. Run `keepgate model fetch`"
    } else {
        "built without the classifier"
    }
}

#[test]
fn a_policy_that_asks_for_the_stage_does_not_start_without_it() {
    let setup = Setup::new(STAGE_ON);
    let policy = setup.policy();
    let server = demo_server();
    let output = setup.keepgate(
        &["run", "--config", policy.to_str().unwrap(), "--"],
        &[&server],
    );
    let text = out(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("keepgate: not starting the server:"),
        "{text}"
    );
    assert!(text.contains(reason()), "{text}");
    // The server was not started: it would have said so.
    assert!(!text.contains("demo-server"), "{text}");

    let output = setup.keepgate(
        &["doctor", "--config", policy.to_str().unwrap(), "--"],
        &[&server],
    );
    let text = out(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("classifier\n  FAIL the policy switches the classifier stage on"),
        "{text}"
    );
    assert!(text.contains(reason()), "{text}");
    assert!(
        text.contains("`keepgate run` refuses to start the server"),
        "{text}"
    );

    // The policy itself is a valid one in either build.
    let output = setup.keepgate(
        &["policy", "check", "--config", policy.to_str().unwrap()],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{}", out(&output));
}

#[test]
fn without_the_section_nothing_about_a_model_is_looked_for() {
    for scan in [
        "",
        "[scan.injection]\nresults = \"wrap\"\n",
        "[scan.injection.classifier]\nenabled = false\n",
    ] {
        let setup = Setup::new(scan);
        let policy = setup.policy();
        let server = demo_server();
        // Standard input is closed, so the session starts, runs and ends.
        let output = setup.keepgate(
            &["run", "--config", policy.to_str().unwrap(), "--"],
            &[&server, Path::new("--print-env")],
        );
        let text = out(&output);
        assert_eq!(output.status.code(), Some(0), "{scan}: {text}");
        assert!(text.contains("demo-server env:"), "{scan}: {text}");
        assert!(!text.contains("classifier"), "{scan}: {text}");

        let output = setup.keepgate(
            &["doctor", "--config", policy.to_str().unwrap(), "--"],
            &[&server],
        );
        let text = out(&output);
        assert_eq!(output.status.code(), Some(0), "{scan}: {text}");
        assert!(!text.contains("classifier"), "{scan}: {text}");
    }
}

#[test]
fn model_status_and_fetch_say_plainly_what_is_wrong() {
    let setup = Setup::new("");
    let models = setup.dir.path().join("models");

    let output = setup.keepgate(&["model", "status"], &[]);
    let text = out(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    if BUILT {
        assert!(
            text.contains("model:     horizon-labs-prompt-injection-guard-small (Apache-2.0)"),
            "{text}"
        );
        assert!(
            text.contains("revision:  b8913c48ad49cc55f5bd021410ea9af57583d937"),
            "{text}"
        );
        assert!(
            text.contains(&format!("directory: {}", models.display())),
            "{text}"
        );
        for file in ["config.json", "tokenizer.json", "model.safetensors"] {
            assert!(text.contains(&format!("  MISSING  {file}")), "{text}");
        }
        assert!(
            text.contains("The model is not installed. `keepgate model fetch`"),
            "{text}"
        );
    } else {
        assert!(text.contains(reason()), "{text}");
    }

    // Nothing listens on port 1: the download fails at the first file,
    // says which, and leaves nothing behind.
    let output = setup.keepgate(&["model", "fetch", "--from", "http://127.0.0.1:1"], &[]);
    let text = out(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    if BUILT {
        assert!(
            text.contains(
                "keepgate: the model was not installed: cannot download \
                 http://127.0.0.1:1/Horizon-Labs/prompt-injection-guard-small/resolve/\
                 b8913c48ad49cc55f5bd021410ea9af57583d937/config.json"
            ),
            "{text}"
        );
        let left: Vec<_> = walk(&models);
        assert!(left.is_empty(), "{left:?}");

        // A file that is there and is not the pinned one is named as
        // changed, with both digests.
        let dir = models
            .join("horizon-labs-prompt-injection-guard-small")
            .join("b8913c48ad49cc55f5bd021410ea9af57583d937");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), "{}").unwrap();
        let output = setup.keepgate(&["model", "status"], &[]);
        let text = out(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(
            text.contains(
                "  CHANGED  config.json: 2 bytes, sha256 \
                 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a; the pinned \
                 file is 2031 bytes, sha256 \
                 d6264037c9aa4b3d821c1c9a0329572033adbdb622788ecca91c3636066d9622"
            ),
            "{text}"
        );
        // And a policy that asks for the stage is refused on its account.
        let asking = Setup::new(STAGE_ON);
        let output = Command::new(KEEPGATE)
            .args(["run", "--config"])
            .arg(asking.policy())
            .arg("--")
            .arg(demo_server())
            .env("KEEPGATE_MODEL_DIR", &models)
            .env("KEEPGATE_STATE_DIR", asking.dir.path().join("state"))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = out(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(text.contains("is not the file keepgate pins"), "{text}");
        assert!(text.contains("Nothing from it was used"), "{text}");
    } else {
        assert!(text.contains(reason()), "{text}");
    }
}

/// Every file under `dir`.
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files
}
