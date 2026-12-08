//! Downloading the pinned model, when a person asks for it (`keepgate
//! model fetch`).
//!
//! keepgate does not link an HTTP client or a TLS library for this. The
//! download is one `curl` command for each file, run as the person who
//! asked, and what decides whether a file is kept is not where it came
//! from or how: it is the SHA-256 of what arrived, compared with the
//! digest in this crate's source. A machine without `curl`, or without a
//! route to the Hub, can be given the files by any other means; the error
//! says which files and where they go, and `keepgate model status` checks
//! them the same way.

use std::{
    path::Path,
    process::{Command, Stdio},
};

use crate::pin::{FileState, ModelError, ModelPin, PinnedFile, digest};

/// The program that downloads.
const CURL: &str = "curl";

/// What a download is doing, for whoever is watching it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress<'a> {
    /// The file is already there with the pinned contents.
    Present(&'a PinnedFile),
    /// The file is about to be downloaded, from this address.
    Downloading(&'a PinnedFile, &'a str),
    /// The file was downloaded and its digest is the pinned one.
    Verified(&'a PinnedFile),
}

/// Download the files of `pin` that are not already in `dir` with the
/// pinned contents, from `base` (`https://huggingface.co`).
///
/// Each file is written beside its place under a temporary name and moved
/// into place only if its size and SHA-256 are the pinned ones. A
/// download that fails, is cut short or is not the pinned file leaves
/// nothing behind under the file's name, and what was there before stays.
///
/// With `meter`, `curl` draws its progress bar on standard error.
pub fn fetch(
    pin: &ModelPin,
    base: &str,
    dir: &Path,
    meter: bool,
    progress: &mut dyn FnMut(Progress<'_>),
) -> Result<(), ModelError> {
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| ModelError::Io { path, source }
    };
    std::fs::create_dir_all(dir).map_err(io(dir))?;
    let states = pin.check(dir)?;
    for (file, state) in &states {
        if *state == FileState::Verified {
            progress(Progress::Present(file));
            continue;
        }
        let url = pin.url(base, file);
        let path = dir.join(file.name);
        let failed = |message: String| ModelError::Download {
            url: url.clone(),
            message: format!(
                "{message}. Nothing was kept. The file can also be put at {} by hand; `keepgate \
                 model status` then checks it",
                path.display()
            ),
        };
        progress(Progress::Downloading(file, &url));
        let part = dir.join(format!("{}.part", file.name));
        let mut curl = Command::new(CURL);
        curl.args(["--fail", "--location", "--connect-timeout", "30"]);
        if meter {
            curl.arg("--progress-bar");
        } else {
            curl.args(["--silent", "--show-error"]);
        }
        // From an https address, nothing but https is spoken, whatever a
        // redirect says. (The digest is what is relied on; this only
        // keeps the request itself off the clear.)
        if url.starts_with("https://") {
            curl.args(["--proto", "=https", "--proto-redir", "=https"]);
        }
        // More than the pinned size is not the pinned file: stop there.
        curl.arg("--max-filesize").arg(file.bytes.to_string());
        curl.arg("--output").arg(&part).arg("--").arg(&url);
        curl.stdin(Stdio::null()).stdout(Stdio::null());
        let status = match curl.status() {
            Ok(status) => status,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(failed(format!(
                    "the `{CURL}` program, which does the download, was not found"
                )));
            }
            Err(error) => return Err(failed(format!("`{CURL}` could not be run: {error}"))),
        };
        let outcome = if status.success() {
            std::fs::File::open(&part)
                .and_then(digest)
                .map_err(io(&part))
                .and_then(|(found, bytes)| {
                    if found == file.sha256 && bytes == file.bytes {
                        std::fs::rename(&part, &path).map_err(io(&path))
                    } else {
                        Err(failed(format!(
                            "what was sent is not the pinned file: expected SHA-256 {} ({} \
                             bytes), got {found} ({bytes} bytes)",
                            file.sha256, file.bytes
                        )))
                    }
                })
        } else {
            Err(failed(match status.code() {
                Some(63) => format!(
                    "what was offered is larger than the pinned file ({} bytes)",
                    file.bytes
                ),
                Some(code) => format!("`{CURL}` failed with exit status {code}"),
                None => format!("`{CURL}` was stopped by a signal"),
            }))
        };
        if let Err(error) = outcome {
            let _ = std::fs::remove_file(&part);
            return Err(error);
        }
        progress(Progress::Verified(file));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead as _, BufReader, Write as _},
        net::TcpListener,
    };

    use super::*;
    use crate::pin::tests::TOY;

    /// Whether there is a `curl` to run. Where there is none, the tests
    /// that download have nothing to test and say so.
    fn have_curl() -> bool {
        let found = Command::new(CURL)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !found {
            eprintln!("no `{CURL}` on this machine: the download is not tested");
        }
        found
    }

    /// Serve `files` (path suffix, body) over HTTP on a local port, to as
    /// many requests as come. Returns the base address.
    fn serve(files: &'static [(&'static str, &'static str)]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let path = request.split(' ').nth(1).unwrap_or_default();
                let answer = match files.iter().find(|(suffix, _)| path.ends_with(suffix)) {
                    Some((_, body)) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                };
                let _ = stream.write_all(answer.as_bytes());
            }
        });
        base
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn quiet(base: &str, dir: &Path) -> Result<Vec<String>, ModelError> {
        let mut seen = Vec::new();
        fetch(&TOY, base, dir, false, &mut |p| {
            seen.push(format!("{p:?}"));
        })?;
        Ok(seen)
    }

    #[test]
    fn the_pinned_files_are_fetched_from_the_pinned_revision_and_kept() {
        if !have_curl() {
            return;
        }
        let base = serve(&[
            (
                "/nobody/toy/resolve/0000000000000000000000000000000000000001/config.json",
                "{}",
            ),
            (
                "/nobody/toy/resolve/0000000000000000000000000000000000000001/weights.bin",
                "abc",
            ),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a/b");
        let seen = quiet(&base, &target).unwrap();
        assert_eq!(names(&target), ["config.json", "weights.bin"]);
        assert_eq!(seen.iter().filter(|l| l.starts_with("Verified")).count(), 2);
        assert!(
            TOY.check(&target)
                .unwrap()
                .iter()
                .all(|(_, s)| *s == FileState::Verified)
        );

        // A second fetch downloads nothing: the server could be gone.
        let seen = quiet("http://127.0.0.1:1", &target).unwrap();
        assert!(seen.iter().all(|l| l.starts_with("Present")), "{seen:?}");
    }

    #[test]
    fn a_file_that_is_not_the_pinned_one_is_not_kept() {
        if !have_curl() {
            return;
        }
        // The right length and the wrong contents; then too long.
        let wrong: [(&'static [(&str, &str)], &str); 2] = [
            (
                &[("config.json", "{}"), ("weights.bin", "abd")],
                "what was sent is not the pinned file",
            ),
            (
                &[("config.json", "{}"), ("weights.bin", "abcabcabc")],
                "larger than the pinned file (3 bytes)",
            ),
        ];
        for (files, said) in wrong {
            let base = serve(files);
            let dir = tempfile::tempdir().unwrap();
            let error = quiet(&base, dir.path()).unwrap_err();
            let message = error.to_string();
            assert!(matches!(error, ModelError::Download { .. }), "{message}");
            assert!(message.contains(said), "{message}");
            assert!(message.contains("Nothing was kept"), "{message}");
            // The good file is kept; nothing is left of the bad one.
            assert_eq!(names(dir.path()), ["config.json"]);
        }
    }

    #[test]
    fn a_changed_file_on_disk_is_replaced_and_a_failed_download_leaves_it() {
        if !have_curl() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.json"), "{}").unwrap();
        std::fs::write(dir.path().join("weights.bin"), "tampered").unwrap();
        // Nothing to download from: the error says so, and what was there
        // is still there.
        let error = quiet("http://127.0.0.1:1", dir.path()).unwrap_err();
        let message = error.to_string();
        assert!(
            message.starts_with("cannot download http://127.0.0.1:1/nobody/toy/"),
            "{message}"
        );
        assert!(message.contains("by hand"), "{message}");
        assert_eq!(
            std::fs::read(dir.path().join("weights.bin")).unwrap(),
            b"tampered"
        );
        // A server that has no such file.
        let base = serve(&[]);
        let error = quiet(&base, dir.path()).unwrap_err();
        assert!(error.to_string().contains("exit status 22"), "{error}");
        // The real thing replaces it.
        let base = serve(&[("weights.bin", "abc")]);
        quiet(&base, dir.path()).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("weights.bin")).unwrap(),
            b"abc"
        );
        assert_eq!(names(dir.path()), ["config.json", "weights.bin"]);
    }
}
