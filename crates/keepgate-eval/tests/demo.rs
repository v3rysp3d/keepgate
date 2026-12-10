//! The demo scenarios, through the real `keepgate` binary, give the
//! transcript that is committed in `demo/transcript.txt`.
//!
//! Needs the `keepgate` binary beside this one, which `cargo test
//! --workspace` builds; with `-p keepgate-eval` alone it is skipped.
#![cfg(unix)]
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::path::Path;

#[test]
fn the_demo_prints_the_committed_transcript() {
    let eval = Path::new(env!("CARGO_BIN_EXE_keepgate-eval"));
    let keepgate = eval.with_file_name("keepgate");
    if !keepgate.exists() {
        eprintln!("skipped: {} is not built", keepgate.display());
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = std::process::Command::new(eval)
        .current_dir(&root)
        .args(["demo", "--color", "never"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let want = std::fs::read_to_string(root.join("demo/transcript.txt")).unwrap();
    let got = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        got, want,
        "demo/transcript.txt is out of date: run demo/check.sh --update"
    );
}
