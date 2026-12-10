//! Every policy in `examples/use-cases` loads and passes its own tests, so
//! that the guides in `docs/use-cases.md` cannot rot.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::{path::Path, process::Command};

const KEEPGATE: &str = env!("CARGO_BIN_EXE_keepgate");

#[test]
fn every_use_case_policy_passes_its_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/use-cases");
    let mut checked = 0;
    for entry in std::fs::read_dir(&root).unwrap() {
        let dir = entry.unwrap().path();
        let policy = dir.join("keepgate.toml");
        if !policy.exists() {
            continue;
        }
        let tests = std::fs::read_dir(dir.join("tests"))
            .unwrap_or_else(|_| panic!("{} has no tests/", dir.display()))
            .count();
        assert!(tests > 0, "{} has no test files", dir.display());
        let output = Command::new(KEEPGATE)
            .args(["policy", "test", "--config"])
            .arg(&policy)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}:\n{}{}",
            policy.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        checked += 1;
    }
    assert!(checked >= 5, "only {checked} use cases found");
}
