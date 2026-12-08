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

    fn read(&self, text: &str, max_windows: usize) -> Result<Reading, ClassifierError> {
        let failed = |error: &dyn std::fmt::Display| ClassifierError(error.to_string());
        let encoding = self
            .tokenizer
            .encode(text, false)
            .map_err(|error| failed(&error))?;
        let (ids, offsets) = (encoding.get_ids(), encoding.get_offsets());
        let plan = plan_windows(ids.len(), WINDOW_TOKENS - 2, OVERLAP_TOKENS, max_windows);
        let mut windows = Vec::with_capacity(plan.windows.len());
        let mut input = Vec::with_capacity(WINDOW_TOKENS);
        for tokens in plan.windows {
            input.clear();
            input.push(self.start);
            input.extend_from_slice(&ids[tokens.clone()]);
            input.push(self.end);
            let score = self.network.forward(&input).map_err(ClassifierError)?;
            windows.push(Window {
                range: bytes_of(&offsets[tokens], text.len()),
                score,
            });
        }
        Ok(Reading {
            windows,
            unread: plan.unread,
        })
    }
}

/// The bytes of the text a run of tokens covers.
fn bytes_of(offsets: &[(usize, usize)], len: usize) -> Range<usize> {
    let start = offsets.iter().map(|(start, _)| *start).min().unwrap_or(0);
    let end = offsets.iter().map(|(_, end)| *end).max().unwrap_or(0);
    start.min(len)..end.min(len)
}

impl Classifier for LocalClassifier {
    fn model(&self) -> &str {
        &self.name
    }

    fn classify(&self, text: &str, max_windows: usize) -> Result<Reading, ClassifierError> {
        let Some(remembered) = &self.remembered else {
            return self.read(text, max_windows);
        };
        let mut hasher = Sha256::new();
        hasher.update((max_windows as u64).to_le_bytes());
        hasher.update(text.as_bytes());
        let key: [u8; 32] = hasher.finalize().into();
        if let Ok(remembered) = remembered.lock()
            && let Some(reading) = remembered.readings.get(&key)
        {
            return Ok(reading.clone());
        }
        let reading = self.read(text, max_windows)?;
        if let Ok(mut remembered) = remembered.lock()
            && remembered.readings.insert(key, reading.clone()).is_none()
        {
            remembered.order.push_back(key);
            if remembered.order.len() > REMEMBERED
                && let Some(oldest) = remembered.order.pop_front()
            {
                remembered.readings.remove(&oldest);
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
