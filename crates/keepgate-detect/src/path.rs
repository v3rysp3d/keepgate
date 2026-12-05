//! Is a path inside one of a set of directories?
//!
//! The check is lexical. A path is cleaned up the way an operating system
//! would read it (`.` and empty components dropped, `..` climbing one level)
//! and then compared with each root component by component, so that
//! `/srv/app-secrets` is not inside `/srv/app` and `/srv/app/../etc` is not
//! inside `/srv/app`.
//!
//! # What makes a path unclear
//!
//! Some strings are not paths anyone should be confident about, and for
//! those the answer is [`Judgement::Unclear`] with a reason:
//!
//! * a NUL byte or any other control character;
//! * a relative path, or one starting with `~`: keepgate does not know the
//!   server's working directory or whose home is meant;
//! * `..` components that climb above the top of the filesystem;
//! * on Windows-style roots: UNC and device paths (`\\server\share`,
//!   `\\?\C:\…`), a path on a drive given without a leading separator
//!   (`C:file`), device names (`NUL`, `COM1`, `con.txt`), alternate data
//!   streams (`file.txt:hidden`), components that end in a dot or a space
//!   (Windows strips them, so `secret.` is `secret`), and components that
//!   look like short names (`PROGRA~1`), which name some other directory.
//!
//! # What this does not catch
//!
//! * **Symbolic links.** Nothing here touches the filesystem. A link inside
//!   an allowed directory that points outside it passes this check. The
//!   server, or a sandbox around it, has to refuse to follow it.
//! * **A server that reads the argument differently**: one that decodes
//!   `%2e%2e`, expands `$HOME`, or treats `\` as a separator on a POSIX
//!   system. To this check those are ordinary file names.
//! * **Case and normalisation rules of a particular filesystem**, beyond
//!   these two: names are compared after Unicode NFC normalisation, and
//!   Windows-style roots compare without regard to case.

use keepgate_core::Judgement;
use unicode_normalization::UnicodeNormalization;

/// A set of directories that paths are checked against.
#[derive(Debug, Clone)]
pub struct PathRoots {
    roots: Vec<Root>,
}

#[derive(Debug, Clone)]
struct Root {
    style: Style,
    /// The parts of the root after cleaning. For a Windows-style root the
    /// first is the drive (`c:`), and all are lower-cased.
    components: Vec<String>,
}

/// Which operating system's rules a root is read by. A root that begins
/// with a drive letter is Windows-style; one that begins with `/` is POSIX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    Posix,
    Windows,
}

/// A root that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootError {
    /// The root as written.
    pub root: String,
    /// What is wrong with it.
    pub reason: String,
}

impl std::fmt::Display for RootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "`{}` cannot be used as a root: {}",
            self.root.escape_debug(),
            self.reason
        )
    }
}

impl std::error::Error for RootError {}

impl PathRoots {
    /// Compile a list of roots. Each must be an absolute path that is itself
    /// clear: `/home/me/projects`, `C:\Users\me\projects`.
    pub fn new<S: AsRef<str>>(roots: &[S]) -> Result<Self, RootError> {
        if roots.is_empty() {
            return Err(RootError {
                root: String::new(),
                reason: "the list of roots is empty, so no path could be inside it".to_owned(),
            });
        }
        let roots = roots
            .iter()
            .map(|root| {
                let root = root.as_ref();
                let style = if has_drive(root) {
                    Style::Windows
                } else {
                    Style::Posix
                };
                clean(root, style)
                    .map(|components| Root { style, components })
                    .map_err(|reason| RootError {
                        root: root.to_owned(),
                        reason,
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PathRoots { roots })
    }

    /// Whether `candidate` names something inside one of the roots (a root
    /// is inside itself).
    pub fn contains(&self, candidate: &str) -> Judgement {
        Judgement::any(self.roots.iter().map(|root| root.contains(candidate)))
    }
}

impl Root {
    fn contains(&self, candidate: &str) -> Judgement {
        match clean(candidate, self.style) {
            Ok(components) => Judgement::of(
                components.len() >= self.components.len()
                    && components
                        .iter()
                        .zip(&self.components)
                        .all(|(have, want)| have == want),
            ),
            Err(reason) => Judgement::Unclear(reason),
        }
    }
}

/// Whether `path` starts with a drive letter and a colon.
fn has_drive(path: &str) -> bool {
    let mut chars = path.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some(letter), Some(':')) if letter.is_ascii_alphabetic()
    )
}

/// Read `path` the way an operating system of `style` would, and return its
/// components from the top of the filesystem down. An error is the reason
/// the path is unclear.
fn clean(path: &str, style: Style) -> Result<Vec<String>, String> {
    if path.is_empty() {
        return Err("is empty".to_owned());
    }
    if path.contains('\0') {
        return Err("contains a NUL byte".to_owned());
    }
    if path.chars().any(char::is_control) {
        return Err("contains a control character".to_owned());
    }
    let path: String = path.nfc().collect();
    match style {
        Style::Posix => clean_posix(&path),
        Style::Windows => clean_windows(&path),
    }
}

fn clean_posix(path: &str) -> Result<Vec<String>, String> {
    if path.starts_with('~') {
        return Err(
            "starts with `~`, and keepgate does not know whose home directory that is".to_owned(),
        );
    }
    if !path.starts_with('/') {
        return Err(
            "is a relative path, and keepgate does not know what it is relative to".to_owned(),
        );
    }
    collapse(path.split('/').map(str::to_owned))
}

fn clean_windows(path: &str) -> Result<Vec<String>, String> {
    let is_separator = |c: char| c == '\\' || c == '/';
    if path.starts_with(is_separator) {
        let second = path.chars().nth(1);
        return Err(if second.is_some_and(is_separator) {
            "is a UNC or device path".to_owned()
        } else {
            "does not name a drive".to_owned()
        });
    }
    if !has_drive(path) {
        return Err(
            "is a relative path, and keepgate does not know what it is relative to".to_owned(),
        );
    }
    let (drive, rest) = path.split_at(2);
    if !rest.starts_with(is_separator) {
        // `C:file` is relative to the current directory of drive C.
        return Err("names a drive but not a place on it".to_owned());
    }
    for component in rest.split(is_separator) {
        if let Some(reason) = windows_component_problem(component) {
            return Err(reason);
        }
    }
    let mut cleaned = collapse(rest.split(is_separator).map(str::to_lowercase))?;
    cleaned.insert(0, drive.to_lowercase());
    Ok(cleaned)
}

/// Why Windows would not read `component` as the plain name it looks like.
fn windows_component_problem(component: &str) -> Option<String> {
    if matches!(component, "" | "." | "..") {
        return None;
    }
    if component.contains(':') {
        return Some("names an alternate data stream".to_owned());
    }
    if component.contains(['<', '>', '"', '|', '?', '*']) {
        return Some("contains a character Windows does not allow in a name".to_owned());
    }
    if component.ends_with(['.', ' ']) {
        return Some("has a component ending in a dot or a space, which Windows strips".to_owned());
    }
    // CON, con.txt and "con .txt" are all the console device.
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|rest| {
            matches!(rest, "\u{b9}" | "\u{b2}" | "\u{b3}")
                || (rest.len() == 1 && rest.chars().all(|c| c.is_ascii_digit()))
        })
    };
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT")
    {
        return Some("names a Windows device".to_owned());
    }
    // A short (8.3) name is another spelling of some longer name.
    let bytes = component.as_bytes();
    if bytes
        .windows(2)
        .any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit())
    {
        return Some("may be a short (8.3) name for something else".to_owned());
    }
    None
}

/// Drop empty and `.` components and apply `..`.
fn collapse(components: impl Iterator<Item = String>) -> Result<Vec<String>, String> {
    let mut cleaned: Vec<String> = Vec::new();
    for component in components {
        match component.as_str() {
            "" | "." => {}
            ".." => {
                if cleaned.pop().is_none() {
                    return Err("climbs above the top of the filesystem with `..`".to_owned());
                }
            }
            _ => cleaned.push(component),
        }
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots(list: &[&str]) -> PathRoots {
        PathRoots::new(list).unwrap()
    }

    #[track_caller]
    fn assert_inside(roots: &PathRoots, path: &str) {
        assert_eq!(roots.contains(path), Judgement::Yes, "{path:?}");
    }

    #[track_caller]
    fn assert_outside(roots: &PathRoots, path: &str) {
        assert_eq!(roots.contains(path), Judgement::No, "{path:?}");
    }

    #[track_caller]
    fn assert_unclear(roots: &PathRoots, path: &str, reason_contains: &str) {
        match roots.contains(path) {
            Judgement::Unclear(reason) => {
                assert!(reason.contains(reason_contains), "{path:?}: {reason}");
            }
            other => panic!("{path:?}: expected unclear, got {other:?}"),
        }
    }

    #[test]
    fn posix_paths_inside_and_outside() {
        let roots = roots(&["/home/me/projects/app"]);
        for inside in [
            "/home/me/projects/app",
            "/home/me/projects/app/",
            "/home/me/projects/app/src/main.rs",
            "/home/me/projects/app/./src//main.rs",
            "/home/me/projects/app/src/../Cargo.toml",
            "/home/me/projects/other/../app/x",
            "//home/me/projects/app/x",
            "/home/me/projects/app/..hidden",
            "/home/me/projects/app/a..b/...",
        ] {
            assert_inside(&roots, inside);
        }
        for outside in [
            "/",
            "/home/me/projects",
            "/home/me/projects/app/..",
            "/home/me/projects/app/../../.ssh/id_ed25519",
            "/home/me/projects/app/src/../../../../etc/passwd",
            "/etc/passwd",
            "/home/me/projects/App",
        ] {
            assert_outside(&roots, outside);
        }
    }

    /// The regression case for the reference filesystem server's
    /// directory-containment bypass (CVE-2025-53110): a sibling whose name
    /// starts with the allowed directory's name is not inside it.
    #[test]
    fn a_sibling_sharing_a_name_prefix_is_outside() {
        let roots = roots(&["/private/tmp/allowed_dir"]);
        assert_inside(&roots, "/private/tmp/allowed_dir/file");
        assert_outside(&roots, "/private/tmp/allowed_dir_sensitive_credentials");
        assert_outside(&roots, "/private/tmp/allowed_dir_sensitive_credentials/key");
        assert_outside(&roots, "/private/tmp/allowed_dir.bak/file");
        assert_outside(&roots, "/private/tmp/allowed_di");
    }

    /// The reference filesystem server's symlink bypass (CVE-2025-53109) is
    /// NOT something a lexical check can see. This test records that, so
    /// nobody reads `path_within` as a defence against links.
    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_root_is_not_detected() {
        let dir = std::env::temp_dir().join(format!("keepgate-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("allowed")).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("allowed/escape")).unwrap();

        let allowed = dir.join("allowed");
        let roots = roots(&[allowed.to_str().unwrap()]);
        let through_link = allowed.join("escape/hostname");
        // Lexically inside; really /etc/hostname.
        assert_inside(&roots, through_link.to_str().unwrap());
        let real = through_link.canonicalize();
        if let Ok(real) = real {
            assert!(!real.starts_with(&allowed));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paths_nobody_should_be_sure_about_are_unclear() {
        let roots = roots(&["/srv/app"]);
        assert_unclear(&roots, "", "empty");
        assert_unclear(&roots, "/srv/app/a\0.txt", "NUL");
        assert_unclear(&roots, "/srv/app/a\n/etc/passwd", "control character");
        assert_unclear(&roots, "/srv/app/\u{1b}[2Jx", "control character");
        assert_unclear(&roots, "/srv/app/\u{85}", "control character");
        assert_unclear(&roots, "notes/todo.md", "relative");
        assert_unclear(&roots, "./srv/app", "relative");
        assert_unclear(&roots, "../../etc/passwd", "relative");
        assert_unclear(&roots, "file:///srv/app/x", "relative");
        assert_unclear(&roots, "~/x", "home directory");
        assert_unclear(&roots, "~root/x", "home directory");
        assert_unclear(&roots, "/../etc/passwd", "climbs above");
        assert_unclear(&roots, "/srv/app/../../../etc", "climbs above");
    }

    #[test]
    fn things_that_are_only_names_to_this_check() {
        // A server that decodes these would be wrong; this check reads them
        // as the odd file names they are.
        let roots = roots(&["/srv/app"]);
        assert_inside(&roots, "/srv/app/%2e%2e/%2e%2e/etc/passwd");
        assert_inside(&roots, "/srv/app/..%2f..%2fetc");
        assert_inside(&roots, "/srv/app/$HOME/.ssh");
        assert_inside(&roots, "/srv/app/a\\..\\..\\etc");
        assert_inside(&roots, "/srv/app/\u{2025}/x"); // two-dot leader, not `..`
        assert_inside(&roots, "/srv/app/\u{ff0e}\u{ff0e}/x"); // fullwidth dots
    }

    #[test]
    fn unicode_is_compared_after_nfc() {
        // "é" as one code point in the root, as "e" + combining acute in the
        // path, and the other way round.
        let composed = roots(&["/srv/caf\u{e9}"]);
        assert_inside(&composed, "/srv/cafe\u{301}/menu");
        let decomposed = roots(&["/srv/cafe\u{301}"]);
        assert_inside(&decomposed, "/srv/caf\u{e9}/menu");
        assert_outside(&composed, "/srv/cafe/menu");
    }

    #[test]
    fn several_roots() {
        let roots = roots(&["/srv/app", "/var/data/"]);
        assert_inside(&roots, "/var/data/x");
        assert_inside(&roots, "/srv/app/x");
        assert_outside(&roots, "/var/x");
        // The top of the filesystem as a root contains every absolute path.
        let everything = self::roots(&["/"]);
        assert_inside(&everything, "/etc/passwd");
        assert_unclear(&everything, "etc/passwd", "relative");
    }

    #[test]
    fn windows_paths_inside_and_outside() {
        let roots = roots(&["C:\\Users\\me\\projects"]);
        for inside in [
            "C:\\Users\\me\\projects",
            "c:\\users\\ME\\Projects\\app\\main.rs",
            "C:/Users/me/projects/app",
            "C:\\Users\\me\\projects\\app\\..\\other\\x",
            "C:\\Users\\me\\.\\projects\\\\x",
        ] {
            assert_inside(&roots, inside);
        }
        for outside in [
            "C:\\Users\\me",
            "C:\\Users\\me\\projects-secret\\x",
            "C:\\Users\\me\\projects\\..\\.ssh\\id",
            "D:\\Users\\me\\projects\\x",
            "C:\\Windows\\System32",
        ] {
            assert_outside(&roots, outside);
        }
    }

    #[test]
    fn windows_spellings_that_are_unclear() {
        let roots = roots(&["C:\\Users\\me\\projects"]);
        assert_unclear(&roots, "\\\\server\\share\\x", "UNC or device");
        assert_unclear(&roots, "\\\\?\\C:\\Users\\me\\projects\\x", "UNC or device");
        assert_unclear(&roots, "\\\\.\\C:\\Users\\me\\projects\\x", "UNC or device");
        assert_unclear(&roots, "//server/share/x", "UNC or device");
        assert_unclear(&roots, "\\Users\\me\\projects\\x", "does not name a drive");
        assert_unclear(&roots, "/home/me", "does not name a drive");
        assert_unclear(&roots, "C:Users\\me\\projects\\x", "not a place on it");
        assert_unclear(&roots, "projects\\x", "relative");
        assert_unclear(
            &roots,
            "C:\\Users\\me\\projects\\x.txt:secret",
            "alternate data stream",
        );
        assert_unclear(
            &roots,
            "C:\\Users\\me\\projects\\x::$DATA",
            "alternate data stream",
        );
        assert_unclear(&roots, "C:\\Users\\me\\projects\\NUL", "Windows device");
        assert_unclear(&roots, "C:\\Users\\me\\projects\\con.txt", "Windows device");
        assert_unclear(&roots, "C:\\Users\\me\\projects\\Com1", "Windows device");
        assert_unclear(
            &roots,
            "C:\\Users\\me\\projects\\lpt9.log",
            "Windows device",
        );
        assert_unclear(
            &roots,
            "C:\\Users\\me\\projects\\aux .txt",
            "Windows device",
        );
        assert_unclear(&roots, "C:\\Users\\me\\projects\\secret.", "dot or a space");
        assert_unclear(&roots, "C:\\Users\\me\\projects \\x", "dot or a space");
        assert_unclear(&roots, "C:\\Users\\me\\projects\\...\\x", "dot or a space");
        assert_unclear(&roots, "C:\\PROGRA~1\\x", "short (8.3) name");
        assert_unclear(&roots, "C:\\Users\\me\\projects\\a?b", "does not allow");
        assert_unclear(&roots, "C:\\..\\x", "climbs above");
        // Not devices: longer names that merely start like one.
        assert_inside(&roots, "C:\\Users\\me\\projects\\console.log");
        assert_inside(&roots, "C:\\Users\\me\\projects\\com10");
        assert_inside(&roots, "C:\\Users\\me\\projects\\null");
    }

    #[test]
    fn roots_must_be_clear_absolute_paths() {
        for (root, reason) in [
            ("", "is empty"),
            ("relative/dir", "relative"),
            ("~/projects", "home directory"),
            ("/srv/../../x", "climbs above"),
            ("/srv/a\0b", "NUL"),
            ("C:projects", "not a place on it"),
            ("C:\\Users\\me\\NUL", "Windows device"),
        ] {
            let error = PathRoots::new(&[root]).unwrap_err();
            assert!(error.reason.contains(reason), "{root:?}: {error}");
        }
        let none: [&str; 0] = [];
        assert!(PathRoots::new(&none).is_err());
        // A root is cleaned like any other path.
        assert_inside(&roots(&["/srv/./app/../app/"]), "/srv/app/x");
    }
}
