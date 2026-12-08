//! Which model, exactly: the revision and the digest of every file.

use std::{
    io::Read as _,
    path::{Path, PathBuf},
};

use sha2::{Digest as _, Sha256};

/// One file of a pinned model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedFile {
    /// Its name in the repository and on disk.
    pub name: &'static str,
    /// The SHA-256 of its contents, in lowercase hex.
    pub sha256: &'static str,
    /// Its size in bytes.
    pub bytes: u64,
}

/// A model, pinned to one revision of its repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPin {
    /// The name keepgate uses for it: in the audit log, in the scorecard
    /// and as its directory.
    pub name: &'static str,
    /// Where it is published, as `owner/name` on the Hugging Face Hub.
    pub repository: &'static str,
    /// The commit of that repository the files are taken from.
    pub revision: &'static str,
    /// The licence the model is under.
    pub license: &'static str,
    /// The files that are downloaded and loaded.
    pub files: &'static [PinnedFile],
}

/// The model this version of keepgate uses.
///
/// Horizon Labs' `prompt-injection-guard-small`, version 2.7.1 (the
/// weights of 2.7 with the tokenizer fix of 2026-11-29), Apache-2.0. The
/// digests are those of the files at this revision as the Hub serves
/// them. (The repository's own `SHA256SUMS` file was not updated for
/// version 2.7 and lists the digests of an earlier model and tokenizer;
/// it is not what is checked here.)
pub const MODEL: ModelPin = ModelPin {
    name: "horizon-labs-prompt-injection-guard-small",
    repository: "Horizon-Labs/prompt-injection-guard-small",
    revision: "b8913c48ad49cc55f5bd021410ea9af57583d937",
    license: "Apache-2.0",
    files: &[
        PinnedFile {
            name: "config.json",
            sha256: "d6264037c9aa4b3d821c1c9a0329572033adbdb622788ecca91c3636066d9622",
            bytes: 2031,
        },
        PinnedFile {
            name: "tokenizer.json",
            sha256: "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1",
            bytes: 34_388_095,
        },
        PinnedFile {
            name: "model.safetensors",
            sha256: "f60c7f0cb7af48f610ae0f20e799f5f3e4c18765b5a02d82f832672c905ecfe0",
            bytes: 562_583_392,
        },
    ],
};

/// Why a model could not be found, fetched or loaded.
#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    /// A file of the model is not there.
    #[error(
        "the classifier model is not installed: {path} is missing. Run `keepgate model fetch` \
         to download it (about {megabytes} MB, once)"
    )]
    Missing {
        /// The file that was looked for.
        path: PathBuf,
        /// The size of the whole model, for the message.
        megabytes: u64,
    },
    /// A file is there and is not the pinned one.
    #[error(
        "{path} is not the file keepgate pins: expected SHA-256 {expected} ({expected_bytes} \
         bytes), found {found} ({found_bytes} bytes). Nothing from it was used. Run `keepgate \
         model fetch` to replace it"
    )]
    Mismatch {
        /// The file.
        path: PathBuf,
        /// The pinned digest.
        expected: &'static str,
        /// The pinned size.
        expected_bytes: u64,
        /// The digest of what is there.
        found: String,
        /// The size of what is there.
        found_bytes: u64,
    },
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// What went wrong.
        source: std::io::Error,
    },
    /// The download failed.
    #[error("cannot download {url}: {message}")]
    Download {
        /// What was asked for.
        url: String,
        /// What went wrong.
        message: String,
    },
    /// The files are the pinned ones and still could not be made into a
    /// model: a bug here, or a pin that names files of another shape.
    #[error("cannot load the classifier model: {0}")]
    Load(String),
    /// No directory to keep models in could be worked out.
    #[error(
        "cannot tell where to keep the model: neither KEEPGATE_MODEL_DIR, XDG_CACHE_HOME nor a \
         home directory is set"
    )]
    NoRoot,
}

/// The state of one pinned file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// There, with the pinned contents.
    Verified,
    /// Not there.
    Missing,
    /// There, with other contents: this digest and size.
    Different {
        /// The digest found.
        sha256: String,
        /// The size found.
        bytes: u64,
    },
}

/// The directory models are kept under: `KEEPGATE_MODEL_DIR` if it is
/// set, or `keepgate/models` in the user's cache directory
/// (`XDG_CACHE_HOME`, or `~/.cache`; `%LOCALAPPDATA%` on Windows).
pub fn default_root() -> Result<PathBuf, ModelError> {
    let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if let Some(dir) = var("KEEPGATE_MODEL_DIR") {
        return Ok(PathBuf::from(dir));
    }
    let cache = var("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| var("LOCALAPPDATA").map(PathBuf::from))
        .or_else(|| {
            var("HOME")
                .or_else(|| var("USERPROFILE"))
                .map(|home| PathBuf::from(home).join(".cache"))
        })
        .ok_or(ModelError::NoRoot)?;
    Ok(cache.join("keepgate").join("models"))
}

/// The SHA-256 of a reader's contents in lowercase hex, and their length.
pub(crate) fn digest(mut reader: impl std::io::Read) -> std::io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    Ok((hex(&hasher.finalize()), total))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl ModelPin {
    /// Where this model's files are under `root`: a directory named for
    /// the model and, under it, one named for the revision, so that a new
    /// pin never reads an old pin's files.
    pub fn dir(&self, root: &Path) -> PathBuf {
        root.join(self.name).join(self.revision)
    }

    /// The size of all the files, in bytes.
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|file| file.bytes).sum()
    }

    /// The address one file is downloaded from.
    pub fn url(&self, base: &str, file: &PinnedFile) -> String {
        format!(
            "{}/{}/resolve/{}/{}",
            base.trim_end_matches('/'),
            self.repository,
            self.revision,
            file.name
        )
    }

    pub(crate) fn megabytes(&self) -> u64 {
        self.bytes().div_ceil(1_000_000)
    }

    /// Read every file under `dir` and compare it with its pin. This
    /// reads the whole model, which takes a second or two.
    pub fn check(&self, dir: &Path) -> Result<Vec<(PinnedFile, FileState)>, ModelError> {
        let mut states = Vec::with_capacity(self.files.len());
        for file in self.files {
            let path = dir.join(file.name);
            let state = match std::fs::File::open(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => FileState::Missing,
                Err(source) => return Err(ModelError::Io { path, source }),
                Ok(opened) => {
                    let (sha256, bytes) =
                        digest(opened).map_err(|source| ModelError::Io { path, source })?;
                    if sha256 == file.sha256 && bytes == file.bytes {
                        FileState::Verified
                    } else {
                        FileState::Different { sha256, bytes }
                    }
                }
            };
            states.push((*file, state));
        }
        Ok(states)
    }

    /// Read one file whole and hold it to its pin. What is returned is
    /// what was checked: nothing is read a second time.
    pub(crate) fn read(&self, dir: &Path, file: &PinnedFile) -> Result<Vec<u8>, ModelError> {
        let path = dir.join(file.name);
        let mut opened = match std::fs::File::open(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ModelError::Missing {
                    path,
                    megabytes: self.megabytes(),
                });
            }
            Err(source) => return Err(ModelError::Io { path, source }),
            Ok(opened) => opened,
        };
        let mut bytes = Vec::with_capacity(usize::try_from(file.bytes).unwrap_or(0));
        // One more byte than the pin allows is enough to know the file is
        // not the pinned one, without reading a file of any size whole.
        if let Err(source) = opened
            .by_ref()
            .take(file.bytes.saturating_add(1))
            .read_to_end(&mut bytes)
        {
            return Err(ModelError::Io { path, source });
        }
        let found = hex(&Sha256::digest(&bytes));
        if found != file.sha256 || bytes.len() as u64 != file.bytes {
            let found_bytes = std::fs::metadata(&path).map_or(bytes.len() as u64, |m| m.len());
            return Err(ModelError::Mismatch {
                path,
                expected: file.sha256,
                expected_bytes: file.bytes,
                found,
                found_bytes,
            });
        }
        Ok(bytes)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A pin of two small files, for the tests of this crate.
    pub(crate) const TOY: ModelPin = ModelPin {
        name: "toy",
        repository: "nobody/toy",
        revision: "0000000000000000000000000000000000000001",
        license: "Apache-2.0",
        files: &[
            PinnedFile {
                name: "config.json",
                // sha256 of `{}`
                sha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
                bytes: 2,
            },
            PinnedFile {
                name: "weights.bin",
                // sha256 of `abc`
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                bytes: 3,
            },
        ],
    };

    #[test]
    fn the_pin_names_a_commit_and_whole_digests() {
        assert_eq!(MODEL.revision.len(), 40);
        assert!(MODEL.revision.bytes().all(|b| b.is_ascii_hexdigit()));
        for file in MODEL.files {
            assert_eq!(file.sha256.len(), 64, "{}", file.name);
            assert!(
                file.sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert!(file.bytes > 0);
        }
        assert_eq!(
            MODEL.url("https://huggingface.co/", &MODEL.files[0]),
            "https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/\
             b8913c48ad49cc55f5bd021410ea9af57583d937/config.json"
        );
        assert_eq!(MODEL.megabytes(), 597);
    }

    #[test]
    fn a_missing_file_is_said_to_be_missing_with_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let error = TOY.read(dir.path(), &TOY.files[0]).unwrap_err();
        let message = error.to_string();
        assert!(matches!(error, ModelError::Missing { .. }));
        assert!(message.contains("is missing") && message.contains("keepgate model fetch"));
        let states = TOY.check(dir.path()).unwrap();
        assert!(states.iter().all(|(_, state)| *state == FileState::Missing));
    }

    #[test]
    fn a_file_with_other_contents_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.json"), "{}").unwrap();
        std::fs::write(dir.path().join("weights.bin"), "abd").unwrap();
        assert_eq!(TOY.read(dir.path(), &TOY.files[0]).unwrap(), b"{}");
        let error = TOY.read(dir.path(), &TOY.files[1]).unwrap_err();
        assert!(matches!(error, ModelError::Mismatch { .. }), "{error}");
        assert!(error.to_string().contains("Nothing from it was used"));
        // Longer than the pin, however long: refused without being read
        // whole, and its real size is in the message.
        std::fs::write(dir.path().join("weights.bin"), "abc".repeat(1000)).unwrap();
        match TOY.read(dir.path(), &TOY.files[1]).unwrap_err() {
            ModelError::Mismatch { found_bytes, .. } => assert_eq!(found_bytes, 3000),
            other => panic!("{other}"),
        }
        let states = TOY.check(dir.path()).unwrap();
        assert_eq!(states[0].1, FileState::Verified);
        assert!(matches!(
            states[1].1,
            FileState::Different { bytes: 3000, .. }
        ));
    }

    #[test]
    fn each_revision_has_its_own_directory() {
        let dir = TOY.dir(Path::new("/cache/keepgate/models"));
        assert_eq!(
            dir,
            Path::new("/cache/keepgate/models/toy/0000000000000000000000000000000000000001")
        );
    }
}
