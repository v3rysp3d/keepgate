//! Ed25519 signing of checkpoints.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

/// Why a key could not be loaded or created.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The key file could not be read or written.
    #[error("signing key {path}: {source}")]
    Io {
        /// The key file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The key file does not hold a key.
    #[error("signing key {path} is not 64 hexadecimal characters")]
    Malformed {
        /// The key file.
        path: PathBuf,
    },
    /// The system's random number generator failed.
    #[error("cannot generate a signing key: {0}")]
    Random(String),
    /// The text is not a public key.
    #[error("not a public key: expected 64 hexadecimal characters")]
    PublicKey,
}

/// The message a checkpoint signature covers.
pub(crate) fn checkpoint_message(records: u64, head: &str) -> Vec<u8> {
    format!("keepgate-audit-checkpoint-v1\n{records}\n{head}").into_bytes()
}

/// A signing key for checkpoints.
pub struct Signer {
    key: SigningKey,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer({})", self.public_key())
    }
}

impl Signer {
    /// A fresh random key.
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| KeyError::Random(e.to_string()))?;
        Ok(Signer {
            key: SigningKey::from_bytes(&seed),
        })
    }

    /// Read the key at `path`, or create one there (mode `0600` on Unix) if
    /// the file does not exist. The file holds the 32-byte seed in hex.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyError> {
        let io = |source| KeyError::Io {
            path: path.to_owned(),
            source,
        };
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let seed = decode32(text.trim()).ok_or_else(|| KeyError::Malformed {
                    path: path.to_owned(),
                })?;
                Ok(Signer {
                    key: SigningKey::from_bytes(&seed),
                })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let signer = Self::generate()?;
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent).map_err(io)?;
                }
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options.open(path).map_err(io)?;
                std::io::Write::write_all(
                    &mut file,
                    format!("{}\n", encode(&signer.key.to_bytes())).as_bytes(),
                )
                .map_err(io)?;
                Ok(signer)
            }
            Err(error) => Err(io(error)),
        }
    }

    /// The public half, in hex: what to give `keepgate audit verify`.
    pub fn public_key(&self) -> String {
        encode(self.key.verifying_key().as_bytes())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> String {
        encode(&self.key.sign(message).to_bytes())
    }
}

/// A public key that checkpoint signatures are checked against.
#[derive(Debug, Clone)]
pub struct TrustedKey {
    key: VerifyingKey,
}

impl TrustedKey {
    /// Parse a public key written in hex.
    pub fn from_hex(text: &str) -> Result<Self, KeyError> {
        let bytes = decode32(text.trim()).ok_or(KeyError::PublicKey)?;
        VerifyingKey::from_bytes(&bytes)
            .map(|key| TrustedKey { key })
            .map_err(|_| KeyError::PublicKey)
    }

    /// The public half of the key stored at `path`.
    pub fn from_key_file(path: &Path) -> Result<Self, KeyError> {
        let text = std::fs::read_to_string(path).map_err(|source| KeyError::Io {
            path: path.to_owned(),
            source,
        })?;
        let seed = decode32(text.trim()).ok_or_else(|| KeyError::Malformed {
            path: path.to_owned(),
        })?;
        Ok(TrustedKey {
            key: SigningKey::from_bytes(&seed).verifying_key(),
        })
    }

    pub(crate) fn verify(&self, message: &[u8], signature_hex: &str) -> bool {
        let Some(bytes) = decode(signature_hex).and_then(|b| <[u8; 64]>::try_from(b).ok()) else {
            return false;
        };
        self.key
            .verify(message, &Signature::from_bytes(&bytes))
            .is_ok()
    }

    /// The key in hex.
    pub fn to_hex(&self) -> String {
        encode(self.key.as_bytes())
    }
}

fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn decode32(text: &str) -> Option<[u8; 32]> {
    decode(text)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let signer = Signer::generate().unwrap();
        let trusted = TrustedKey::from_hex(&signer.public_key()).unwrap();
        let signature = signer.sign(b"message");
        assert!(trusted.verify(b"message", &signature));
        assert!(!trusted.verify(b"other", &signature));
        let other = TrustedKey::from_hex(&Signer::generate().unwrap().public_key()).unwrap();
        assert!(!other.verify(b"message", &signature));
        assert!(!trusted.verify(b"message", "zz"));
        assert!(!trusted.verify(b"message", ""));
    }

    #[test]
    fn a_key_file_is_created_once_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/audit.key");
        let first = Signer::load_or_create(&path).unwrap();
        let second = Signer::load_or_create(&path).unwrap();
        assert_eq!(first.public_key(), second.public_key());
        assert_eq!(
            TrustedKey::from_key_file(&path).unwrap().to_hex(),
            first.public_key()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "not a key").unwrap();
        assert!(matches!(
            Signer::load_or_create(&path),
            Err(KeyError::Malformed { .. })
        ));
    }

    #[test]
    fn bad_public_keys_are_rejected() {
        for bad in ["", "00", &"zz".repeat(32), &"00".repeat(33)] {
            assert!(TrustedKey::from_hex(bad).is_err(), "{bad}");
        }
    }
}
