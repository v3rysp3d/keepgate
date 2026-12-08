//! The optional second stage of keepgate's injection scanning: a small,
//! openly licensed prompt-injection classifier, run in-process.
//!
//! keepgate's rules ([`keepgate_detect::injection`]) find the wordings
//! their author thought of. This crate runs a model that was trained on
//! many other people's wordings over the same text, and
//! [`keepgate_detect::classifier`] puts the two scores together. The
//! stage only adds to what the rules do.
//!
//! # What is here
//!
//! - [`MODEL`], the one model this version knows: its repository, the
//!   exact revision, and the SHA-256 and size of each file. The model is
//!   **not** part of keepgate. It is downloaded once ([`fetch()`];
//!   `keepgate model fetch`), into the user's cache directory
//!   ([`default_root`]).
//! - [`LocalClassifier`], which loads those files, checks every byte it
//!   loads against the pinned digests, and implements
//!   [`keepgate_detect::classifier::Classifier`] on the CPU.
//!
//! Nothing here opens a socket: [`fetch()`] runs `curl` and checks what it
//! wrote, and no HTTP or TLS code is linked. Scoring a text reads no file
//! and calls no service.
//!
//! # Why this model, and this runtime
//!
//! The model is Horizon Labs' `prompt-injection-guard-small`: Apache-2.0,
//! not gated, a fine-tune of mmBERT-small (MIT; the ModernBERT
//! architecture, 22 layers of width 384, about 141 million parameters of
//! which 98 million are the embedding table). Its card says what it was
//! trained to call an injection (an instruction planted for the model
//! reading the text, in a document or a tool's output as much as in a
//! user's message), lists its training data and their licences, and
//! reports where it fails. The larger models of the same family, Meta's
//! Prompt Guard (a use-restricted licence) and the older DeBERTa
//! classifiers were the alternatives; `corpus/README.md` has the
//! comparison.
//!
//! The runtime is this crate: the model's forward pass is written out in
//! `network.rs`, about three hundred lines on `ndarray` matrices, and
//! checked against the scores of
//! [candle](https://github.com/huggingface/candle)'s implementation of
//! the same architecture. candle itself is not linked. Its latest release
//! does not compile on keepgate's minimum Rust, and the one before it
//! brings a `zip` crate with open advisories for code this would never
//! call; a matrix product and a tokenizer are all a model of this shape
//! needs. Everything linked is Rust: no C or C++ library is built.
//!
//! # What it costs
//!
//! A run of the model takes tens of milliseconds for a sentence and
//! about half a second for a full window of 512 tokens on a desktop
//! processor, against well under a millisecond for the rules. The relay
//! waits for it. `corpus/README.md` has the measurements.

mod fetch;
mod model;
mod network;
mod pin;

pub use fetch::{Progress, fetch};
pub use model::{LocalClassifier, OVERLAP_TOKENS, WINDOW_TOKENS};
pub use pin::{FileState, MODEL, ModelError, ModelPin, PinnedFile, default_root};
