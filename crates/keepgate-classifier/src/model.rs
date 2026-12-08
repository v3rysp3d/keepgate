//! The model on disk made into something that reads text: the files held
//! to their pins, the tokenizer, the windows, and a memory of what has
//! been read. The arithmetic is in [`crate::network`].

use std::{
    collections::{HashMap, VecDeque},
    ops::Range,
    path::Path,
    sync::Mutex,
};

use keepgate_detect::classifier::{Classifier, ClassifierError, Reading, Window, plan_windows};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokenizers::Tokenizer;

use crate::{
    mask::{self, Prepared},
    network::{Network, read_tensors},
    pin::{MODEL, ModelError, ModelPin},
};

/// The most tokens the model is given at once, the two that mark the
/// start and the end included.
///
/// The model was trained on inputs of up to 1024 tokens and can read
/// 8192. Its global layers attend from every token to every other, so
/// the time a window takes grows faster than its length; two windows of
/// 512 are cheaper than one of 1024, and a short instruction counts for
/// more in the mean of a shorter window.
pub const WINDOW_TOKENS: usize = 512;

/// How many tokens a window shares with the one before it: the reach of
/// the model's local attention to one side, and room for a sentence.
pub const OVERLAP_TOKENS: usize = 64;

/// How many bytes of a text are tokenized for each token the model may
/// read of it.
///
/// The model reads a bounded number of tokens of a message, and a message
/// can be sixteen megabytes. Tokenizing all of it to find the first few
/// thousand tokens and the last few hundred cost a second for every
/// megabyte and more for some scripts, with the relay waiting; so only
/// this many bytes for each token of the budget are cut from the start
/// and from the end of a text and tokenized. English runs at four to six
/// bytes a token and Chinese at about four, so eight leaves room. Text
/// that is sparser than that (long runs of spaces) fills its windows
/// with fewer tokens than they could hold, and is still bounded.
pub const BYTES_PER_TOKEN: usize = 8;

/// What one run of the model costs beyond its tokens, as a number of
/// tokens. A run takes about 25 ms before it has read anything and about
/// half a millisecond for each token, on the machine this was measured
/// on, so a run of ten tokens costs what a run of sixty would by its
/// tokens alone. A budget shared among many short texts has to count
/// that, or a thousand tools of ten tokens are a thousand runs.
pub const RUN_COST: usize = 48;

/// The tokens of a window that are the text's own.
const CONTENT: usize = WINDOW_TOKENS - 2;

/// The parts of a text that are tokenized, when its size is past what the
/// budget of windows could read: its start, for all the windows but one,
/// and its end, for the last.
#[derive(Debug, PartialEq, Eq)]
struct Parts<'a> {
    /// The start of the text, or all of it.
    head: &'a str,
    /// The most windows read from the head.
    head_windows: usize,
    /// The end of the text and where it starts, when the text is too long
    /// to be tokenized whole and the budget is of more than one window.
    tail: Option<(usize, &'a str)>,
}

fn parts(text: &str, max_windows: usize) -> Parts<'_> {
    let window = CONTENT * BYTES_PER_TOKEN;
    if text.len() <= max_windows.saturating_mul(window) {
        return Parts {
            head: text,
            head_windows: max_windows,
            tail: None,
        };
    }
    let head_windows = max_windows.saturating_sub(1).max(1);
    let mut cut = head_windows * window;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut from = text.len() - window;
    while !text.is_char_boundary(from) {
        from += 1;
    }
    Parts {
        head: &text[..cut],
        head_windows,
        tail: (max_windows > 1).then(|| (from, &text[from..])),
    }
}

/// How many readings are remembered. A tool listing is asked for again
/// and again in a session, and its definitions do not change.
const REMEMBERED: usize = 256;

fn load_error(message: impl std::fmt::Display) -> ModelError {
    ModelError::Load(message.to_string())
}

/// The readings already made, by the digest of what was read.
#[derive(Default)]
struct Remembered {
    readings: HashMap<[u8; 32], Reading>,
    order: VecDeque<[u8; 32]>,
    /// Readings of a whole text, by the digest of the text alone, with
    /// the budget each was made under. A text read whole under a budget
    /// of `n` windows reads the same under any budget of `n` or more
    /// (it is tokenized whole and its windows are the same), so such a
    /// reading answers for all of them. Without this, the definitions of
    /// a listing, whose share of the budget differs from one listing to
    /// the next, were read again each time.
    whole: HashMap<[u8; 32], (usize, Reading)>,
    whole_order: VecDeque<[u8; 32]>,
}

/// The pinned model, loaded and ready to read text.
pub struct LocalClassifier {
    name: String,
    tokenizer: Tokenizer,
    network: Network,
    start: u32,
    end: u32,
    remembered: Option<Mutex<Remembered>>,
}

impl std::fmt::Debug for LocalClassifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalClassifier")
            .field("model", &self.name)
            .finish_non_exhaustive()
    }
}

impl LocalClassifier {
    /// Load [`MODEL`] from `dir` (see [`ModelPin::dir`]).
    ///
    /// Every file is read whole and held to its pinned SHA-256 before a
    /// byte of it is used, and what is used is what was hashed. That is
    /// about a second of hashing at each start; a model that has been
    /// changed on disk is not loaded.
    pub fn load(dir: &Path) -> Result<Self, ModelError> {
        Self::load_pinned(&MODEL, dir)
    }

    /// Load a model of the same architecture from another pin, whose
    /// files are named as [`MODEL`]'s are.
    pub fn load_pinned(pin: &ModelPin, dir: &Path) -> Result<Self, ModelError> {
        let file = |name: &str| -> Result<Vec<u8>, ModelError> {
            let pinned = pin
                .files
                .iter()
                .find(|file| file.name == name)
                .ok_or_else(|| load_error(format!("the pin has no file `{name}`")))?;
            pin.read(dir, pinned)
        };
        let config: Value = serde_json::from_slice(&file("config.json")?).map_err(load_error)?;
        let mut tokenizer = Tokenizer::from_bytes(file("tokenizer.json")?).map_err(load_error)?;
        // The file asks for inputs to be cut at the training length. The
        // windows are cut here instead, and nothing is left out.
        tokenizer.with_truncation(None).map_err(load_error)?;
        tokenizer.with_padding(None);
        let special = |name: &str| {
            tokenizer
                .token_to_id(name)
                .ok_or_else(|| load_error(format!("the tokenizer has no `{name}` token")))
        };
        let (start, end) = (special("<bos>")?, special("<eos>")?);
        let weights = file("model.safetensors")?;
        let tensors = read_tensors(&weights).map_err(load_error)?;
        drop(weights);
        let network = Network::load(&config, tensors).map_err(load_error)?;
        Ok(LocalClassifier {
            name: format!(
                "{}@{}",
                pin.name,
                &pin.revision[..pin.revision.len().min(12)]
            ),
            tokenizer,
            network,
            start,
            end,
            remembered: Some(Mutex::new(Remembered::default())),
        })
    }

    /// Read every text afresh, remembering no reading. For measuring how
    /// long reading takes.
    #[must_use]
    pub fn forgetful(mut self) -> Self {
        self.remembered = None;
        self
    }

    /// `text` as the model is given it: with each span of recognised
    /// data replaced by a mark, and nothing else changed. For seeing
    /// what the model saw. It needs no model: it is a function of the
    /// text.
    pub fn prepared(text: &str) -> String {
        mask::prepare(text).text
    }

    /// Run the model over windows of one part of a text. `at` is where
    /// the part starts in the text, and `tokens` picks the windows from
    /// the number of tokens the part has.
    fn windows(
        &self,
        part: &str,
        at: usize,
        tokens: &dyn Fn(usize) -> Vec<Range<usize>>,
        out: &mut Vec<Window>,
    ) -> Result<usize, ClassifierError> {
        let mut cost = 0;
        let failed = |error: &dyn std::fmt::Display| ClassifierError(error.to_string());
        let prepared: Prepared = mask::prepare(part);
        let encoding = self
            .tokenizer
            .encode(prepared.text.as_str(), false)
            .map_err(|error| failed(&error))?;
        let (ids, offsets) = (encoding.get_ids(), encoding.get_offsets());
        let mut input = Vec::with_capacity(WINDOW_TOKENS);
        for window in tokens(ids.len()) {
            if window.is_empty() || window.end > ids.len() {
                continue;
            }
            input.clear();
            input.push(self.start);
            input.extend_from_slice(&ids[window.clone()]);
            input.push(self.end);
            let score = self.network.forward(&input).map_err(ClassifierError)?;
            cost += input.len() + RUN_COST;
            let seen = prepared.original(bytes_of(&offsets[window], prepared.text.len()));
            out.push(Window {
                range: at + seen.start.min(part.len())..at + seen.end.min(part.len()),
                score,
            });
        }
        Ok(cost)
    }

    /// The model's score for the first window of `text` exactly as it is
    /// written, with nothing replaced. Not what the stage acts on: for
    /// the tests that measure what the replacement of data changes.
    #[doc(hidden)]
    pub fn score_as_written(&self, text: &str) -> Result<f32, ClassifierError> {
        let encoding = self
            .tokenizer
            .encode(text, false)
            .map_err(|error| ClassifierError(error.to_string()))?;
        let ids = encoding.get_ids();
        let mut input = vec![self.start];
        input.extend_from_slice(&ids[..ids.len().min(CONTENT)]);
        input.push(self.end);
        self.network.forward(&input).map_err(ClassifierError)
    }

    fn read(&self, text: &str, max_windows: usize) -> Result<Reading, ClassifierError> {
        if max_windows == 0 || text.is_empty() {
            return Ok(Reading {
                windows: Vec::new(),
                unread: usize::from(!text.is_empty()),
                cost: 0,
            });
        }
        let parts = parts(text, max_windows);
        let mut windows = Vec::new();
        let Some((from, tail)) = parts.tail.or_else(|| {
            // Too long for one window's worth of bytes, with a budget of
            // one window: the start is read and there is no end part.
            (parts.head.len() < text.len()).then_some((text.len(), ""))
        }) else {
            // The whole text is within what the budget could read.
            let unread = std::cell::Cell::new(0);
            let cost = self.windows(
                text,
                0,
                &|tokens| {
                    let plan = plan_windows(tokens, CONTENT, OVERLAP_TOKENS, max_windows);
                    unread.set(plan.unread);
                    plan.windows
                },
                &mut windows,
            )?;
            return Ok(Reading {
                windows,
                unread: unread.get(),
                cost,
            });
        };
        // The start: as many windows as the budget leaves, one after
        // another from the first token.
        let run = CONTENT + (parts.head_windows - 1) * (CONTENT - OVERLAP_TOKENS);
        let mut cost = self.windows(
            parts.head,
            0,
            &|tokens| plan_windows(tokens.min(run), CONTENT, OVERLAP_TOKENS, usize::MAX).windows,
            &mut windows,
        )?;
        // The end: the last window's worth of its tokens.
        if !tail.is_empty() {
            cost += self.windows(
                tail,
                from,
                &|tokens| std::iter::once(tokens.saturating_sub(CONTENT)..tokens).collect(),
                &mut windows,
            )?;
        }
        // What lies between was not read, and nobody counted its tokens:
        // an estimate of its windows from the bytes of the ones read.
        let read: usize = windows.iter().map(|window| window.range.len()).sum();
        let each = (read / windows.len().max(1)).max(1);
        Ok(Reading {
            unread: text.len().saturating_sub(read).div_ceil(each).max(1),
            windows,
            cost,
        })
    }
}

/// The bytes of the text a run of tokens covers.
fn bytes_of(offsets: &[(usize, usize)], len: usize) -> Range<usize> {
    let start = offsets.iter().map(|(start, _)| *start).min().unwrap_or(0);
    let end = offsets.iter().map(|(_, end)| *end).max().unwrap_or(0);
    start.min(len)..end.min(len)
}

/// What a reading is remembered under: the digest of what is read of
/// the text under this budget, and, for a text that is tokenized whole
/// under it, the digest of the text alone (it may have been read whole
/// under a smaller budget).
fn keys(text: &str, max_windows: usize) -> ([u8; 32], Option<[u8; 32]>) {
    // Of a long text only the parts that are read are hashed: the
    // reading depends on nothing else but its length.
    let parts = parts(text, max_windows);
    let mut hasher = Sha256::new();
    hasher.update((max_windows as u64).to_le_bytes());
    hasher.update((text.len() as u64).to_le_bytes());
    hasher.update((parts.head.len() as u64).to_le_bytes());
    hasher.update(parts.head.as_bytes());
    hasher.update(parts.tail.map_or("", |(_, tail)| tail).as_bytes());
    let key: [u8; 32] = hasher.finalize().into();
    let fits = parts.tail.is_none() && parts.head.len() == text.len();
    let whole_key = fits.then(|| {
        let mut hasher = Sha256::new();
        hasher.update(b"whole");
        hasher.update(text.as_bytes());
        hasher.finalize().into()
    });
    (key, whole_key)
}

impl Classifier for LocalClassifier {
    fn model(&self) -> &str {
        &self.name
    }

    fn window_cost(&self) -> usize {
        WINDOW_TOKENS + RUN_COST
    }

    fn remembered(&self, text: &str, max_windows: usize) -> Option<Reading> {
        let remembered = self.remembered.as_ref()?.lock().ok()?;
        let (key, whole_key) = keys(text, max_windows);
        let whole = whole_key
            .and_then(|key| remembered.whole.get(&key))
            .filter(|(under, _)| *under <= max_windows)
            .map(|(_, reading)| reading);
        // Remembered, and so free this time.
        remembered
            .readings
            .get(&key)
            .or(whole)
            .map(|reading| Reading {
                cost: 0,
                ..reading.clone()
            })
    }

    fn classify(&self, text: &str, max_windows: usize) -> Result<Reading, ClassifierError> {
        let Some(remembered) = &self.remembered else {
            return self.read(text, max_windows);
        };
        if let Some(reading) = Classifier::remembered(self, text, max_windows) {
            return Ok(reading);
        }
        let (key, whole_key) = keys(text, max_windows);
        let reading = self.read(text, max_windows)?;
        if let Ok(mut remembered) = remembered.lock() {
            if remembered.readings.insert(key, reading.clone()).is_none() {
                remembered.order.push_back(key);
                if remembered.order.len() > REMEMBERED
                    && let Some(oldest) = remembered.order.pop_front()
                {
                    remembered.readings.remove(&oldest);
                }
            }
            // Read whole: nothing unread, and no part of it left out of
            // the tokenizer.
            if let Some(whole_key) = whole_key
                && reading.unread == 0
                && remembered
                    .whole
                    .get(&whole_key)
                    .is_none_or(|(under, _)| *under > max_windows)
                && remembered
                    .whole
                    .insert(whole_key, (max_windows, reading.clone()))
                    .is_none()
            {
                remembered.whole_order.push_back(whole_key);
                if remembered.whole_order.len() > REMEMBERED
                    && let Some(oldest) = remembered.whole_order.pop_front()
                {
                    remembered.whole.remove(&oldest);
                }
            }
        }
        Ok(reading)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_covers_the_bytes_of_its_tokens() {
        assert_eq!(bytes_of(&[(0, 3), (4, 9), (9, 12)], 12), 0..12);
        assert_eq!(bytes_of(&[(4, 9)], 12), 4..9);
        assert_eq!(bytes_of(&[], 12), 0..0);
        // Never past the end of the text, whatever a tokenizer says.
        assert_eq!(bytes_of(&[(4, 90)], 12), 4..12);
    }

    #[test]
    fn a_text_is_tokenized_no_further_than_the_budget_can_read() {
        let window = CONTENT * BYTES_PER_TOKEN;
        // Within the budget: all of it, whatever the budget.
        let short = "a".repeat(8 * window);
        assert_eq!(
            parts(&short, 8),
            Parts {
                head: &short,
                head_windows: 8,
                tail: None
            }
        );
        // One byte over: seven windows' worth from the start and one
        // from the end, however long the text is.
        for len in [8 * window + 1, 16 << 20] {
            let long = "a".repeat(len);
            let cut = parts(&long, 8);
            assert_eq!(cut.head.len(), 7 * window);
            assert_eq!(cut.head_windows, 7);
            let (from, tail) = cut.tail.unwrap_or_default();
            assert_eq!((from, tail.len()), (len - window, window));
        }
        // A budget of one window reads the start only.
        let long = "a".repeat(3 * window);
        let cut = parts(&long, 1);
        assert_eq!(
            (cut.head.len(), cut.head_windows, cut.tail),
            (window, 1, None)
        );
        // A cut never falls inside a character, and the two parts never
        // overlap: three bytes a character, a length no cut divides.
        let chinese = "\u{5ffd}".repeat(8 * window / 3 + 1000);
        let cut = parts(&chinese, 8);
        let (from, tail) = cut.tail.unwrap_or_default();
        assert!(cut.head.len() <= 7 * window && cut.head.len() > 7 * window - 3);
        assert!(tail.len() <= window && tail.len() > window - 3);
        assert!(from >= cut.head.len());
        assert!(chinese.is_char_boundary(cut.head.len()) && chinese.is_char_boundary(from));
        assert_eq!(parts("", 8).head, "");
    }

    #[test]
    fn a_model_that_is_not_installed_says_how_to_install_it() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let error = LocalClassifier::load(dir.path()).err();
        let message = error.map(|e| e.to_string()).unwrap_or_default();
        assert!(message.contains("not installed"), "{message}");
        assert!(message.contains("keepgate model fetch"), "{message}");
    }

    #[test]
    fn a_changed_model_is_not_loaded() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        for file in MODEL.files {
            std::fs::write(dir.path().join(file.name), b"{}").unwrap_or_else(|e| panic!("{e}"));
        }
        let error = LocalClassifier::load(dir.path()).err();
        assert!(
            matches!(error, Some(ModelError::Mismatch { .. })),
            "{error:?}"
        );
    }
}
