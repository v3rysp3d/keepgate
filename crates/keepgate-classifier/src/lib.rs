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
//! # What the model is given
//!
//! The text the caller hands over, less data that the model mistakes for
//! attacks (a key, a token, a digest). Nothing decides whether text is
//! "readable": three versions did, and each hid instructions from the
//! model. A span is replaced only if it sits in a structure that data
//! has, which is checked (an SSH key's blob, a JSON Web Token, an
//! integrity string, a PEM block, a base64 `data:` URI, a token in a
//! format the secret detectors know), and each 32 characters of it look
//! like encoded bytes. Anything else is left exactly as written.
//! `mask.rs` has the rule, the three bypasses the reviews found, and
//! what it can still be made to take out: an instruction disguised as
//! bytes and put inside one of those structures.
//!
//! # What it costs
//!
//! **Time.** A run of the model takes about 30 ms for a sentence and
//! about 0.3 s for a full window of 512 tokens on a desktop processor,
//! against well under a millisecond for the rules, and the caller waits.
//! A message costs at most its budget of windows, whatever its size:
//! only the bytes the windows can read are tokenized
//! ([`BYTES_PER_TOKEN`]), so sixteen megabytes cost what thirty kilobytes
//! do, about 2.4 s for eight windows on the machine this was measured
//! on.
//!
//! **Memory.** The weights are 563 MB and are held in memory, not mapped:
//! about 0.6 to 0.75 GB resident for as long as the classifier lives, and
//! about 1.2 GB for the three seconds of loading, while the file as read
//! and the tensors made from it exist together. That is for each process
//! that loads the model, and `keepgate run` is one process for each
//! server it wraps.
//!
//! `corpus/README.md` has the measurements.

mod fetch;
mod mask;
mod model;
mod network;
mod pin;

pub use fetch::{Progress, fetch};
pub use model::{BYTES_PER_TOKEN, LocalClassifier, OVERLAP_TOKENS, RUN_COST, WINDOW_TOKENS};
pub use pin::{FileState, MODEL, ModelError, ModelPin, PinnedFile, default_root};
