//! The text normaliser on arbitrary text.
//!
//! Beyond not panicking:
//! - normalising twice changes nothing, and the second pass removes nothing;
//! - every hidden piece's span lies inside the normalised text, on character
//!   boundaries, and there are never more pieces than the documented bound;
//! - a span of the confusable-folded text maps back to character boundaries
//!   of the text it was made from, in order;
//! - the leetspeak fold keeps the length of the text, byte for byte.

#![no_main]

use keepgate_detect::normalize::{fold_confusables, fold_leet, normalize};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let once = normalize(&input);
    let text = &once.text;

    let twice = normalize(text);
    assert_eq!(&twice.text, text, "normalising twice changed the text");
    let signals = twice.signals;
    assert_eq!(
        (signals.zero_width, signals.bidi, signals.tag, signals.ansi),
        (0, 0, 0, 0),
        "the second pass still found something to remove"
    );
    // The first pass is a function of its input alone.
    assert_eq!(normalize(&input), once);

    assert!(once.pieces.len() <= 64, "more pieces than the bound");
    for piece in &once.pieces {
        assert!(piece.span.start <= piece.span.end);
        assert!(
            piece.span.end <= text.len(),
            "a piece's span runs off the text"
        );
        assert!(text.is_char_boundary(piece.span.start));
        assert!(text.is_char_boundary(piece.span.end));
    }

    if let Some(folded) = fold_confusables(text) {
        assert_eq!(folded.text.chars().count(), text.chars().count());
        let mut last = 0;
        for (at, _) in folded.text.char_indices().chain([(folded.text.len(), ' ')]) {
            let back = folded.original(at..at);
            assert!(text.is_char_boundary(back.start), "not a boundary");
            assert!(back.start >= last, "the way back is not in order");
            last = back.start;
        }
        assert_eq!(folded.original(0..folded.text.len()), 0..text.len());
        // Folding is for matching only; what it yields has no more to fold.
        assert!(
            fold_confusables(&folded.text).is_none(),
            "folding left a letter it would fold again"
        );
    }
    if let Some(leet) = fold_leet(text) {
        assert_eq!(
            leet.len(),
            text.len(),
            "the leetspeak fold changed the length"
        );
        for (index, _) in text.char_indices() {
            assert!(leet.is_char_boundary(index));
        }
    }
});
