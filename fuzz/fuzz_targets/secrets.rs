//! The secret detectors and the redactor on arbitrary text, with a few
//! known secrets, and on every string of arbitrary JSON.
//!
//! Beyond not panicking:
//! - findings are in order, do not overlap, and each covers whole
//!   characters inside the text;
//! - redaction returns something exactly when there is a finding;
//! - a redacted text holds no known secret, as written or in any of the
//!   encodings the scanner claims (base64 in both alphabets, hex in both
//!   cases, percent-encoding), and a second scan of it finds nothing;
//! - the three codecs decode what they encode.

#![no_main]

use std::sync::LazyLock;

use keepgate_detect::{
    encoding::{
        base64_decode, base64_encode, hex_decode, hex_encode, percent_decode, percent_encode,
    },
    secrets::{Redactor, SecretScanner},
};
use keepgate_fuzz::{KNOWN_SECRET, split_selector, strings};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// Known secrets: plain ASCII, one with letters of several scripts, one
/// that percent-encoding rewrites almost entirely, and one too short to be
/// looked for at all.
const KNOWN: [(&str, &str); 4] = [
    ("PLAIN", KNOWN_SECRET),
    ("WIDE", "pässwörd-ключ-№5-geheim"),
    ("SIGNS", "p@ss w/rd+&=%zz!~?#"),
    ("SHORT", "abc"),
];

fn forms(secret: &str) -> Vec<String> {
    let bytes = secret.as_bytes();
    vec![
        secret.to_owned(),
        base64_encode(bytes, false),
        base64_encode(bytes, true),
        hex_encode(bytes, false),
        hex_encode(bytes, true),
        percent_encode(bytes),
    ]
}

fn check(scanner: &SecretScanner, text: &str, generic: bool) {
    let findings = scanner.find(text, generic);
    let mut at = 0;
    for finding in &findings {
        assert!(finding.span.start < finding.span.end, "an empty finding");
        assert!(
            finding.span.start >= at,
            "findings overlap or are out of order"
        );
        assert!(finding.span.end <= text.len());
        assert!(text.is_char_boundary(finding.span.start));
        assert!(text.is_char_boundary(finding.span.end));
        at = finding.span.end;
    }

    let mut redactor = Redactor::new();
    let redacted = redactor.redact(scanner, text, generic);
    assert_eq!(
        redacted.is_some(),
        !findings.is_empty(),
        "redaction and detection disagree"
    );
    let out = redacted.as_deref().unwrap_or(text);
    for (name, secret) in &KNOWN[..3] {
        for form in forms(secret) {
            assert!(
                !out.contains(&form),
                "the known secret {name} is still there as {form:?}"
            );
        }
    }
    assert!(
        scanner.find(out, generic).is_empty(),
        "a second scan of redacted text found something"
    );
    if redacted.is_some() {
        assert!(!redactor.kinds().is_empty());
    }
}

fuzz_target!(|data: &[u8]| {
    let (selector, rest) = split_selector(data);
    let generic = selector & 1 == 1;
    static SCANNER: LazyLock<SecretScanner> = LazyLock::new(|| SecretScanner::new(KNOWN));
    let scanner = &*SCANNER;
    let input = String::from_utf8_lossy(rest);
    check(scanner, &input, generic);
    if let Ok(value) = serde_json::from_slice::<Value>(rest) {
        let mut leaves = Vec::new();
        strings(&value, &mut leaves);
        for leaf in leaves.into_iter().take(4) {
            check(scanner, leaf, generic);
        }
    }

    // The codecs the scanner and the normaliser rely on.
    for url_safe in [false, true] {
        let encoded = base64_encode(rest, url_safe);
        assert_eq!(base64_decode(&encoded).as_deref(), Some(rest));
    }
    for upper in [false, true] {
        let encoded = hex_encode(rest, upper);
        assert_eq!(hex_decode(&encoded).as_deref(), Some(rest));
    }
    assert_eq!(percent_decode(&percent_encode(rest)).0, rest);
    let _ = base64_decode(&input);
    let _ = hex_decode(&input);
    let _ = percent_decode(&input);
});
