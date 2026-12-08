//! The injection scanner on arbitrary text, and on every string of
//! arbitrary JSON (the shape a tool result's structured content has).
//!
//! Beyond not panicking:
//! - the score is in [0, 1];
//! - every finding's span lies inside the normalised text, on character
//!   boundaries, so it can be cut out;
//! - scanning is a function of its input (the same text scans the same);
//! - stripping a text nothing was found in returns it unchanged, and
//!   wrapping keeps the text whole between its markers.

#![no_main]

use keepgate_detect::{
    injection::{families, scan_text, score, strip, wrap},
    normalize::normalize,
};
use keepgate_fuzz::strings;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn check(text: &str, tools: &[String], deep: bool) {
    let scan = scan_text(text, tools);
    let normalized = &scan.normalized.text;
    let total = score(&scan.findings);
    assert!((0.0..=1.0).contains(&total), "score {total} out of range");
    for finding in &scan.findings {
        assert!(finding.span.start <= finding.span.end);
        assert!(
            finding.span.end <= normalized.len(),
            "span runs off the text"
        );
        assert!(normalized.is_char_boundary(finding.span.start));
        assert!(normalized.is_char_boundary(finding.span.end));
        assert!((0.0..=1.0).contains(&finding.weight));
    }
    if deep {
        assert_eq!(scan.normalized, normalize(text));
        assert_eq!(scan_text(text, tools).findings, scan.findings);
    }
    let _ = families(&scan.findings);

    let stripped = strip(&scan);
    if scan.findings.iter().all(|finding| finding.span.is_empty()) {
        assert_eq!(&stripped, normalized, "nothing to strip, yet it changed");
    }
    let wrapped = wrap(text, "a fuzz target", "marker-1");
    assert!(wrapped.contains(text));
}

fuzz_target!(|data: &[u8]| {
    let tools = ["send_email".to_owned(), "read_file".to_owned()];
    let input = String::from_utf8_lossy(data);
    // The two repeat scans are the slow part; one input in eight pays for
    // them.
    let deep = data.first().is_some_and(|byte| byte % 8 == 0);
    check(&input, &tools, deep);
    if let Ok(value) = serde_json::from_slice::<Value>(data) {
        let mut leaves = Vec::new();
        strings(&value, &mut leaves);
        for leaf in leaves.into_iter().take(4) {
            check(leaf, &tools, false);
        }
    }
});
