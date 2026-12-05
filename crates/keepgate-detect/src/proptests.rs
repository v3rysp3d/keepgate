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
