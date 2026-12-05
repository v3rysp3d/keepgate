//! Which environment variables the wrapped server process receives.
//!
//! A server started by keepgate does not inherit keepgate's environment. It
//! gets the variables an allowlist names and nothing else, so a token that
//! happens to be in the client's environment is not handed to every server.

use std::ffi::OsString;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

/// The variables a server gets when nothing is configured: what a process
/// needs to find programs and its home directory, and no more. On Unix this
/// is the list the MCP SDKs' own stdio clients pass to servers.
#[cfg(not(windows))]
pub const DEFAULT_INHERITED: &[&str] = &["HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER"];

/// The variables a server gets when nothing is configured.
#[cfg(windows)]
pub const DEFAULT_INHERITED: &[&str] = &[
    "APPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "PATH",
    "PROCESSOR_ARCHITECTURE",
    "PROGRAMFILES",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERPROFILE",
];

/// Variables always passed on Windows, whatever the allowlist says: without
/// them most programs cannot start at all, and none of them is a secret.
#[cfg(windows)]
const ALWAYS_INHERITED: &[&str] = &["COMSPEC", "PATHEXT", "SYSTEMDRIVE", "SYSTEMROOT", "WINDIR"];

#[cfg(not(windows))]
const ALWAYS_INHERITED: &[&str] = &[];

/// An allowlist of environment variable names. Each entry is a name or a
/// pattern in which `*` matches any run of characters (`AWS_*`).
#[derive(Debug, Clone)]
pub struct EnvAllowlist {
    patterns: Vec<String>,
    set: GlobSet,
}

/// The outcome of applying an allowlist to an environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectedEnv {
    /// The variables the server process is started with.
    pub passed: Vec<(OsString, OsString)>,
    /// Names of the variables that were held back, sorted. Names only: the
    /// values are never looked at.
    pub withheld: Vec<String>,
}

impl Default for EnvAllowlist {
    /// [`DEFAULT_INHERITED`].
    fn default() -> Self {
        Self::new(DEFAULT_INHERITED.iter().map(|name| (*name).to_owned()))
            .unwrap_or_else(|e| unreachable!("the default allowlist is valid: {e}"))
    }
}

impl EnvAllowlist {
    /// An allowlist of exactly these names and patterns.
    pub fn new(patterns: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let patterns: Vec<String> = patterns.into_iter().collect();
        let mut builder = GlobSetBuilder::new();
        for pattern in patterns
            .iter()
            .map(String::as_str)
            .chain(ALWAYS_INHERITED.iter().copied())
        {
            if pattern.is_empty() || pattern.contains(['=', '\0']) {
                return Err(format!(
                    "`{}` is not an environment variable name or pattern",
                    pattern.escape_debug()
                ));
            }
            let glob = GlobBuilder::new(pattern)
                // Variable names are case-insensitive on Windows only.
                .case_insensitive(cfg!(windows))
                .backslash_escape(false)
                .build()
                .map_err(|e| format!("`{pattern}`: {e}"))?;
            builder.add(glob);
        }
        let set = builder.build().map_err(|e| e.to_string())?;
        Ok(EnvAllowlist { patterns, set })
    }

    /// This allowlist with more names or patterns added.
    pub fn with(mut self, more: impl IntoIterator<Item = String>) -> Result<Self, String> {
        self.patterns.extend(more);
        Self::new(self.patterns)
    }

    /// The names and patterns, as written.
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    /// Whether a variable of this name is passed to the server.
    pub fn allows(&self, name: &str) -> bool {
        self.set.is_match(name)
    }

    /// Split an environment into what the server gets and what it does not.
    /// A variable whose name is not valid Unicode cannot be on the list and
    /// is withheld.
    pub fn select(&self, vars: impl IntoIterator<Item = (OsString, OsString)>) -> SelectedEnv {
        let mut selected = SelectedEnv::default();
        for (name, value) in vars {
            match name.to_str() {
                Some(text) if self.allows(text) => selected.passed.push((name, value)),
                _ => selected.withheld.push(name.to_string_lossy().into_owned()),
            }
        }
        selected.withheld.sort();
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect()
    }

    fn names(selected: &SelectedEnv) -> Vec<String> {
        let mut names: Vec<String> = selected
            .passed
            .iter()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_default_passes_what_a_process_needs_and_withholds_the_rest() {
        let allowlist = EnvAllowlist::default();
        let selected = allowlist.select(vars(&[
            ("PATH", "/usr/bin"),
            ("GITHUB_TOKEN", "ghp_x"),
            ("AWS_SECRET_ACCESS_KEY", "x"),
            ("KEEPGATE_CONFIG", "/etc/keepgate.toml"),
        ]));
        assert_eq!(names(&selected), ["PATH"]);
        assert_eq!(
            selected.withheld,
            ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "KEEPGATE_CONFIG"]
        );
        // Values travel with the names that pass.
        assert_eq!(selected.passed[0].1, OsString::from("/usr/bin"));
    }

    #[test]
    fn an_explicit_list_is_the_whole_list() {
        let allowlist = EnvAllowlist::new(["GITHUB_TOKEN".to_owned()]).unwrap();
        let selected = allowlist.select(vars(&[("PATH", "/usr/bin"), ("GITHUB_TOKEN", "t")]));
        assert_eq!(names(&selected), ["GITHUB_TOKEN"]);
        #[cfg(not(windows))]
        assert_eq!(selected.withheld, ["PATH"]);
    }

    #[test]
    fn patterns_and_additions() {
        let allowlist = EnvAllowlist::new(["AWS_*".to_owned()])
            .unwrap()
            .with(["HOME".to_owned()])
            .unwrap();
        assert!(allowlist.allows("AWS_REGION"));
        assert!(allowlist.allows("AWS_"));
        assert!(allowlist.allows("HOME"));
        assert!(!allowlist.allows("XAWS_REGION"));
        assert!(!allowlist.allows("HOMEDIR"));
        assert_eq!(allowlist.patterns(), ["AWS_*", "HOME"]);
        // `*` passes everything, for someone who really wants that.
        assert!(
            EnvAllowlist::new(["*".to_owned()])
                .unwrap()
                .allows("ANYTHING")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn names_are_case_sensitive_off_windows() {
        let allowlist = EnvAllowlist::new(["Path".to_owned()]).unwrap();
        assert!(!allowlist.allows("PATH"));
    }

    #[cfg(windows)]
    #[test]
    fn names_are_case_insensitive_on_windows_and_the_essentials_always_pass() {
        let allowlist = EnvAllowlist::new(["Path".to_owned()]).unwrap();
        assert!(allowlist.allows("PATH"));
        assert!(allowlist.allows("SystemRoot"));
    }

    #[test]
    fn malformed_entries_are_rejected() {
        for bad in ["", "A=B", "A\0B", "[A"] {
            assert!(EnvAllowlist::new([bad.to_owned()]).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_unicode_is_withheld() {
        use std::os::unix::ffi::OsStringExt;
        let odd = OsString::from_vec(vec![b'A', 0xff]);
        let allowlist = EnvAllowlist::new(["*".to_owned()]).unwrap();
        let selected = allowlist.select([(odd, OsString::from("v"))]);
        assert!(selected.passed.is_empty());
        assert_eq!(selected.withheld.len(), 1);
    }
}
