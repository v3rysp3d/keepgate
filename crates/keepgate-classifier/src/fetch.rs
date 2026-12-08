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
    time::Duration,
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

/// Whether `base` is an address a model may be fetched from: `https`, or
/// `http` on this machine (a mirror on the loopback interface, and the
/// tests). Never a `file:` address or any other scheme `curl` knows.
///
/// The host is read out of the address and not looked for at its start:
/// `http://127.0.0.1:80@evil.example/` begins with a loopback address and
/// is a request to `evil.example`. An address with a user or a password
/// in it is refused whatever its host, and so is one with a backslash or
/// white space, which two readers of an address need not read alike.
fn allowed(base: &str) -> bool {
    if base
        .chars()
        .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some((scheme, rest)) = base.split_once("://") else {
        return false;
    };
    // The authority: up to the path, the query or the fragment.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inside, after)) = bracketed.split_once(']') else {
            return false;
        };
        (inside, after)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, &authority[authority.len() - port.len() - 1..]),
            None => (authority, ""),
        }
    };
    let port_is_one = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    if host.is_empty() || !port_is_one {
        return false;
    }
    match scheme {
        "https" => true,
        "http" => matches!(host, "127.0.0.1" | "localhost" | "::1"),
        _ => false,
    }
}

/// Temporary files left by a fetch that was killed before it could clear
/// up after itself: this crate's own names for them and nothing else,
/// and the name itself, never what a link of that name points at.
///
/// Another fetch may be running into the same directory, and its
/// temporary file is not stale. So a file is cleared only if the process
/// its name carries is gone (where that can be told: a `/proc` with no
/// such process in it), or if it is over an hour old, which no download
/// of these files is.
fn clear_stale(dir: &Path, pin: &ModelPin) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let processes = Path::new("/proc");
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        // `.<file>.<pid>-<time>.part`
        let Some(process) = pin.files.iter().find_map(|file| {
            name.strip_prefix('.')?
                .strip_prefix(file.name)?
                .strip_prefix('.')?
                .strip_suffix(".part")?
                .split_once('-')
                .map(|(process, _)| process)
        }) else {
            continue;
        };
        let gone = process.parse::<u32>().is_ok_and(|process| {
            process != std::process::id()
                && processes.join("self").exists()
                && !processes.join(process.to_string()).exists()
        });
        let old = std::fs::symlink_metadata(entry.path())
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(3600));
        if gone || old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A file of our own making in `dir`, which nobody else can have put
/// there: created, not opened, under a name not in use.
fn temporary(dir: &Path, name: &str) -> std::io::Result<(std::path::PathBuf, std::fs::File)> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let mut last = None;
    for attempt in 0..16u128 {
        let path = dir.join(format!(
            ".{name}.{}-{:x}.part",
            std::process::id(),
            started.wrapping_add(attempt)
        ));
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => last = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no temporary name was free")))
}

/// Download the files of `pin` that are not already in `dir` with the
/// pinned contents, from `base` (`https://huggingface.co`).
///
/// The directory is made for its owner alone, and neither it nor a file
/// in it may be a symbolic link: nothing is written through one. Each
/// file is written by `curl` to a temporary file that this function has
/// just created under a name of its own (`curl` is handed the open file,
/// not a path), read back through the same handle, and moved into place
/// only if its size and SHA-256 are the pinned ones. A download that
/// fails, stalls, is cut short or is not the pinned file leaves nothing
/// behind, and what was there before stays.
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
    let refused = |what: &Path, why: &str| ModelError::Download {
        url: base.to_owned(),
        message: format!("{} {why}", what.display()),
    };
    if !allowed(base) {
        return Err(ModelError::Download {
            url: base.to_owned(),
            message: "a model is fetched from an https address, or from http on this machine, \
                      and from nothing else"
                .to_owned(),
        });
    }
    std::fs::create_dir_all(dir).map_err(io(dir))?;
    let is_link = |path: &Path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
    };
    if is_link(dir) {
        return Err(refused(
            dir,
            "is a symbolic link, and keepgate does not write a model through one. Give the \
             directory itself",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io(dir))?;
    }
    for file in pin.files {
        let path = dir.join(file.name);
        if is_link(&path) {
            return Err(refused(
                &path,
                "is a symbolic link, and keepgate neither reads a model through one here nor \
                 replaces it. Remove it and fetch again",
            ));
        }
    }
    clear_stale(dir, pin);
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
                "{message}. This file was not kept (files fetched before it were). It can also \
                 be put at {} by hand; `keepgate model status` then checks it",
                path.display()
            ),
        };
        progress(Progress::Downloading(file, &url));
        let (part, mut written) = temporary(dir, file.name).map_err(io(dir))?;
        let mut curl = Command::new(CURL);
        // First, so that no `.curlrc` has a say in this.
        curl.arg("-q");
        curl.args(["--fail", "--location", "--connect-timeout", "30"]);
        // A transfer that crawls is given up: under 1 KB a second for a
        // minute.
        curl.args(["--speed-limit", "1024", "--speed-time", "60"]);
        if meter {
            curl.arg("--progress-bar");
        } else {
            curl.args(["--silent", "--show-error"]);
        }
        // What curl may speak is what `allowed` let through and no
        // more: https for an https address, http for one on this
        // machine; and a redirect, from either, only to https. `file:`
        // and the rest of what curl can fetch are out of it. (The digest
        // is what is relied on; this keeps the request where it was
        // meant to go.)
        let protocol = if url.starts_with("https://") {
            "=https"
        } else {
            "=http"
        };
        curl.args(["--proto", protocol, "--proto-redir", "=https"]);
        // More than the pinned size is not the pinned file: stop there.
        curl.arg("--max-filesize").arg(file.bytes.to_string());
        curl.arg("--").arg(&url);
        // curl writes to the file that was just created, through the
        // handle: no path is opened a second time by anybody.
        let status = written.try_clone().map_err(io(&part)).and_then(|out| {
            curl.stdin(Stdio::null()).stdout(Stdio::from(out));
            curl.status().map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    failed(format!(
                        "the `{CURL}` program, which does the download, was not found"
                    ))
                } else {
                    failed(format!("`{CURL}` could not be run: {error}"))
                }
            })
        });
        let outcome = status.and_then(|status| {
            if !status.success() {
                return Err(failed(match status.code() {
                    Some(63) => format!(
                        "what was offered is larger than the pinned file ({} bytes)",
                        file.bytes
                    ),
                    Some(28) => format!("`{CURL}` gave up on a transfer that had stalled"),
                    Some(code) => format!("`{CURL}` failed with exit status {code}"),
                    None => format!("`{CURL}` was stopped by a signal"),
                }));
            }
            use std::io::{Seek as _, SeekFrom};
            written.seek(SeekFrom::Start(0)).map_err(io(&part))?;
            let (found, bytes) = digest(&mut written).map_err(io(&part))?;
            if found != file.sha256 || bytes != file.bytes {
                return Err(failed(format!(
                    "what was sent is not the pinned file: expected SHA-256 {} ({} bytes), got \
                     {found} ({bytes} bytes)",
                    file.sha256, file.bytes
                )));
            }
            written.sync_all().map_err(io(&part))?;
            std::fs::rename(&part, &path).map_err(io(&path))
        });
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
            assert!(message.contains("This file was not kept"), "{message}");
            // The good file is kept; nothing is left of the bad one.
            assert_eq!(names(dir.path()), ["config.json"]);
        }
    }

    #[test]
    fn only_https_or_this_machine_is_fetched_from() {
        for base in [
            "https://huggingface.co",
            "https://mirror.example/models/",
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://[::1]:9000/x",
        ] {
            assert!(allowed(base), "{base}");
        }
        for base in [
            "http://127.0.0.1:80@evil.example/",
            "http://localhost@evil.example",
            "https://user:pw@huggingface.co",
            "https://huggingface.co@evil.example/x",
            "http://127.0.0.1\\@evil.example/",
            "http://127.0.0.1:80:90",
            "http://127.0.0.1:x",
            "http://[::1",
            "http://[::1]evil.example",
            "https:// huggingface.co",
            "https://",
            "http://huggingface.co",
            "http://127.0.0.1.evil.example",
            "http://localhost.evil.example/",
            "file:///etc",
            "ftp://127.0.0.1",
            "//huggingface.co",
            "huggingface.co",
            "",
        ] {
            assert!(!allowed(base), "{base}");
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("models");
            let error = quiet(base, &target).unwrap_err();
            assert!(
                error.to_string().contains("and from nothing else"),
                "{error}"
            );
            // Refused before anything is made or run.
            assert!(!target.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_is_the_owners_alone_and_nothing_is_written_through_a_link() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        if !have_curl() {
            return;
        }
        let base = serve(&[("config.json", "{}"), ("weights.bin", "abc")]);
        let dir = tempfile::tempdir().unwrap();

        // A file's place, and the name a temporary file used to have,
        // each planted as a link to somewhere else.
        let target = dir.path().join("models");
        std::fs::create_dir(&target).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "untouched").unwrap();
        symlink(&elsewhere, target.join("config.json.part")).unwrap();
        symlink(&elsewhere, target.join("weights.bin")).unwrap();
        let error = quiet(&base, &target).unwrap_err();
        assert!(
            error.to_string().contains("weights.bin is a symbolic link"),
            "{error}"
        );
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
        // With the planted file out of the way, the old temporary name
        // is of no interest: it is not written to and not moved.
        std::fs::remove_file(target.join("weights.bin")).unwrap();
        quiet(&base, &target).unwrap();
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
        assert!(
            std::fs::symlink_metadata(target.join("config.json"))
                .unwrap()
                .is_file()
        );
        assert_eq!(
            names(&target),
            ["config.json", "config.json.part", "weights.bin"]
        );
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let mode = std::fs::metadata(target.join("weights.bin"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);

        // The directory itself as a link.
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        let error = quiet(&base, &link).unwrap_err();
        assert!(error.to_string().contains("is a symbolic link"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn what_a_killed_fetch_left_behind_is_cleared_by_name() {
        use std::os::unix::fs::symlink;
        if !have_curl() {
            return;
        }
        let base = serve(&[("config.json", "{}"), ("weights.bin", "abc")]);
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "untouched").unwrap();
        let target = dir.path().join("models");
        std::fs::create_dir(&target).unwrap();
        // A half-written file of this version's naming, a link of such a
        // name to somewhere else, and a file that only looks similar.
        // (No process has a number this high.)
        std::fs::write(target.join(".weights.bin.4999999-1f.part"), "half").unwrap();
        symlink(&elsewhere, target.join(".config.json.4999999-20.part")).unwrap();
        std::fs::write(target.join(".weights.bin.notes"), "mine").unwrap();
        // And the file of a fetch that is still running: this process's.
        let live = format!(".weights.bin.{}-77.part", std::process::id());
        std::fs::write(target.join(&live), "still arriving").unwrap();
        quiet(&base, &target).unwrap();
        let left = names(&target);
        assert!(left.contains(&live), "{left:?}");
        if Path::new("/proc/self").exists() {
            assert_eq!(left.len(), 4, "{left:?}");
            assert!(left.contains(&".weights.bin.notes".to_owned()));
        }
        // The link went, and what it pointed at did not.
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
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
