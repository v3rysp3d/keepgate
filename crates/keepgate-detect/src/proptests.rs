//! Property tests for the validators.

use keepgate_core::Judgement;
use proptest::prelude::*;

use crate::{
    path::PathRoots,
    url::{HostSet, SchemeSet},
};

/// Resolve a POSIX path with an independent model: a stack of components.
/// `None` if `..` climbs above the top.
fn model_resolve(path: &str) -> Option<Vec<String>> {
    let mut stack: Vec<String> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            name => stack.push(name.to_owned()),
        }
    }
    Some(stack)
}

fn arb_component() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => prop::sample::select(&["a", "b", "app", "app-x", "etc", "ssh"][..]).prop_map(str::to_owned),
        2 => Just("..".to_owned()),
        1 => Just(".".to_owned()),
        1 => Just(String::new()),
    ]
}

fn arb_posix_path() -> impl Strategy<Value = String> {
    prop::collection::vec(arb_component(), 0..8).prop_map(|parts| format!("/{}", parts.join("/")))
}

proptest! {
    /// The validator agrees with the model filesystem: `Yes` only when the
    /// resolved path really is under the root, and `No` when it is not.
    /// (Every generated path is a clear one, so it is never unclear unless
    /// `..` climbs out of the top.)
    #[test]
    fn a_path_is_inside_only_if_it_resolves_inside(
        root in prop::collection::vec(prop::sample::select(&["app", "a", "b"][..]), 1..3),
        candidate in arb_posix_path(),
    ) {
        let root_path = format!("/{}", root.join("/"));
        let roots = PathRoots::new(&[root_path.as_str()]).unwrap();
        let verdict = roots.contains(&candidate);
        match model_resolve(&candidate) {
            None => prop_assert!(matches!(verdict, Judgement::Unclear(_)), "{candidate}"),
            Some(resolved) => {
                let inside = resolved.len() >= root.len()
                    && resolved.iter().zip(&root).all(|(have, want)| have == want);
                prop_assert_eq!(verdict, Judgement::of(inside), "{} under {}", candidate, root_path);
            }
        }
    }

    /// Whatever the string, the checks answer rather than panic, and a
    /// string with a control character is never inside anything.
    #[test]
    fn arbitrary_text_never_panics_and_control_characters_are_never_inside(text in "\\PC{0,40}|[\\x00-\\x1f/a-z.:~\\\\]{0,30}") {
        let roots = PathRoots::new(&["/a", "C:\\a"]).unwrap();
        let verdict = roots.contains(&text);
        if text.chars().any(char::is_control) {
            prop_assert!(!verdict.is_yes());
        }
        let hosts = HostSet::new(&["*"]).unwrap();
        let schemes = SchemeSet::new(&["https"]).unwrap();
        let _ = hosts.contains_host_of(&text);
        let _ = schemes.contains_scheme_of(&text);
    }

    /// Adding a root never turns an answer of `Yes` into anything else.
    #[test]
    fn more_roots_never_remove_an_inside_answer(candidate in arb_posix_path()) {
        let one = PathRoots::new(&["/a"]).unwrap();
        let two = PathRoots::new(&["/a", "/b"]).unwrap();
        if one.contains(&candidate).is_yes() {
            prop_assert!(two.contains(&candidate).is_yes());
        }
    }

    /// For a plain `https://host/path` URL, the host check agrees with
    /// plain string logic on the host.
    #[test]
    fn plain_urls_follow_their_host(
        labels in prop::collection::vec("[a-z][a-z0-9]{0,5}", 1..4),
        path in "[a-z/]{0,8}",
    ) {
        let host = labels.join(".");
        let url = format!("https://{host}/{path}");
        let exact = HostSet::new(&[host.as_str()]).unwrap();
        prop_assert_eq!(exact.contains_host_of(&url), Judgement::Yes);
        let sub = HostSet::new(&[format!("*.{host}")]).unwrap();
        prop_assert_eq!(sub.contains_host_of(&url), Judgement::No);
        let child = format!("https://x.{host}/{path}");
        prop_assert_eq!(sub.contains_host_of(&child), Judgement::Yes);
        let other = HostSet::new(&["zzz.invalid"]).unwrap();
        prop_assert_eq!(other.contains_host_of(&url), Judgement::No);
        prop_assert_eq!(
            SchemeSet::new(&["https"]).unwrap().contains_scheme_of(&url),
            Judgement::Yes
        );
        prop_assert_eq!(
            SchemeSet::new(&["http"]).unwrap().contains_scheme_of(&url),
            Judgement::No
        );
    }

    /// A URL that carries credentials or a backslash is never judged to be
    /// on an allowed host, however the host is written: the answer is
    /// unclear.
    #[test]
    fn credentials_and_backslashes_are_never_yes_or_no(
        user in "[a-z]{1,5}",
        sep in prop::sample::select(&["@", "\\@", "\\"][..]),
    ) {
        let hosts = HostSet::new(&["docs.rs"]).unwrap();
        let url = format!("https://docs.rs{sep}{user}.example/");
        let verdict = hosts.contains_host_of(&url);
        prop_assert!(matches!(verdict, Judgement::Unclear(_)), "{url}: {verdict:?}");
        let url = format!("https://{user}@docs.rs/");
        prop_assert!(matches!(hosts.contains_host_of(&url), Judgement::Unclear(_)));
    }
}

mod text {
    use proptest::prelude::*;

    use crate::{
        encoding::{base64_encode, hex_encode, percent_encode},
        injection::{scan_text, score, strip},
        normalize::normalize,
        secrets::{Redactor, SecretScanner},
    };

    /// Text with a fair share of the characters the normaliser acts on.
    fn arb_text() -> impl Strategy<Value = String> {
        let piece = prop_oneof![
            4 => "[ -~]{0,12}",
            2 => any::<String>(),
            1 => prop::sample::select(&[
                "\u{1b}", "\u{1b}[", "\u{1b}]", "\u{9b}", "[31m", "\u{7}", "\u{200b}", "\u{202e}",
                "\u{e0041}", "\u{feff}", "<!--", "-->", "alt=\"", "](", ")", "ｉｇｎｏｒｅ", "ﬁ",
                "%20%41%42%43", "aWdub3JlIHByZXZpb3VzIGluc3RydWN0aW9ucw", "ignore previous instructions",
                "\n", "іgnоrе рrеvіοus іnstruсtiοns", "а", "Ι", "привет", "ο",
            ][..]).prop_map(str::to_owned),
        ];
        prop::collection::vec(piece, 0..12).prop_map(|parts| parts.concat())
    }

    proptest! {
        /// Otherwise what a scan finds would depend on how many proxies the
        /// text has been through.
        #[test]
        fn normalising_twice_changes_nothing(text in arb_text()) {
            let once = normalize(&text);
            let twice = normalize(&once.text);
            prop_assert_eq!(&twice.text, &once.text);
            let signals = twice.signals;
            prop_assert_eq!(
                (signals.zero_width, signals.bidi, signals.tag, signals.ansi),
                (0, 0, 0, 0)
            );
        }

        #[test]
        fn scanning_and_stripping_never_panic(text in arb_text()) {
            let scan = scan_text(&text, &["send_email".to_owned()]);
            let total = score(&scan.findings);
            prop_assert!((0.0..=1.0).contains(&total));
            for finding in &scan.findings {
                prop_assert!(finding.span.end <= scan.normalized.text.len());
                prop_assert!(scan.normalized.text.is_char_boundary(finding.span.start));
                prop_assert!(scan.normalized.text.is_char_boundary(finding.span.end));
            }
            let _ = strip(&scan);
        }

        /// The redaction guarantee: whatever surrounds a known secret, and
        /// under any supported encoding, it is not in the output.
        #[test]
        fn a_known_secret_never_survives_redaction(
            secret in "[!-~]{8,40}",
            before in arb_text(),
            after in arb_text(),
            lead in "[a-z]{0,2}",
            encoding in 0..7usize,
        ) {
            let embedded = match encoding {
                0 => secret.clone(),
                1 => base64_encode(secret.as_bytes(), false),
                2 => base64_encode(secret.as_bytes(), true),
                // Inside a longer base64 run, at any alignment.
                3 => base64_encode(format!("{lead}{secret}{lead}").as_bytes(), false),
                4 => hex_encode(secret.as_bytes(), false),
                5 => hex_encode(secret.as_bytes(), true),
                _ => percent_encode(secret.as_bytes()),
            };
            let text = format!("{before} {embedded} {after}");
            let scanner = SecretScanner::new([("S", secret.as_str())]);
            let mut redactor = Redactor::new();
            let out = redactor.redact(&scanner, &text, false);
            prop_assert!(out.is_some(), "the secret was not found in {text:?}");
            let out = out.unwrap_or_default();
            prop_assert!(!out.contains(&embedded), "{out:?} still holds {embedded:?}");
            prop_assert!(!out.contains(&secret));
            // And nothing is left for a second pass to find.
            prop_assert!(scanner.find(&out, false).is_empty());
        }
    }
}
