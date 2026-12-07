//! The `local` approval channel: a pending approval is a file in keepgate's
//! state directory, and a human answers it from another terminal with
//! `keepgate approvals`.
//!
//! This is the fallback for clients that cannot show an elicitation dialog.
//!
//! # What it trusts
//!
//! Anything that can write a file into the approvals directory as the user
//! can answer a request. The directory is created with mode 0700 and request
//! ids are 128 random bits that are never sent to the client, so a model
//! cannot name a pending request; but a tool that can list and write that
//! directory (a filesystem server whose allowed roots include it, or the
//! agent's own shell) can approve its own calls. Keep the state directory
//! outside every root an agent can write to.

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

/// A request waiting for an answer, as stored on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// The request's id: 32 hex characters.
    pub id: String,
    /// When it was asked, in Unix seconds.
    pub created: u64,
    /// When it lapses, in Unix seconds.
    pub expires: u64,
    /// The upstream server.
    pub server: String,
    /// The tool.
    pub tool: String,
    /// What the human is shown: the tool, the rule and the arguments, made
    /// safe to print.
    pub summary: String,
    /// The process that is holding the call.
    pub pid: u32,
    /// Whether "allow for a while" is offered, and for how many seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_secs: Option<u64>,
}

/// A human's answer to a pending approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LocalAnswer {
    /// Let this one call through.
    AllowOnce,
    /// Let it through and do not ask about the same call again for the time
    /// the policy offers.
    AllowFor,
    /// Refuse it.
    Deny,
}

#[derive(Serialize, Deserialize)]
struct AnswerFile {
    id: String,
    answer: LocalAnswer,
}

/// Why a local approval operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LocalError {
    /// A file or directory could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The path concerned.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// No pending request has an id starting with this.
    #[error("no pending approval matches `{0}`")]
    NotFound(String),
    /// More than one pending request has an id starting with this.
    #[error("`{0}` matches more than one pending approval; give more of the id")]
    Ambiguous(String),
    /// "Allow for a while" was chosen for a request that does not offer it.
    #[error("this approval can only be allowed once or denied")]
    RememberNotOffered,
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> LocalError + '_ {
    move |source| LocalError::Io {
        path: path.to_owned(),
        source,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The approvals directory under a state directory.
#[derive(Debug, Clone)]
pub struct LocalApprovals {
    dir: PathBuf,
}

impl LocalApprovals {
    /// The approvals kept under `state_dir`. Nothing is created until a
    /// request is posted.
    pub fn new(state_dir: &Path) -> Self {
        LocalApprovals {
            dir: state_dir.join("approvals"),
        }
    }

    /// The directory the requests and answers are in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn pending_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.pending.json"))
    }

    fn answer_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.answer.json"))
    }

    fn ensure_dir(&self) -> Result<(), LocalError> {
        fs::create_dir_all(&self.dir).map_err(io_error(&self.dir))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
                .map_err(io_error(&self.dir))?;
        }
        Ok(())
    }

    /// Write `contents` to `path` so that a reader sees all of it or none.
    fn write_atomically(&self, path: &Path, contents: &[u8]) -> Result<(), LocalError> {
        let temporary = path.with_extension("tmp");
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(io_error(&temporary))?;
        file.write_all(contents).map_err(io_error(&temporary))?;
        file.sync_all().map_err(io_error(&temporary))?;
        fs::rename(&temporary, path).map_err(io_error(path))
    }

    /// Post a request for a human to answer. Returns its id.
    pub fn post(
        &self,
        server: &str,
        tool: &str,
        summary: &str,
        ttl_secs: u64,
        remember_secs: Option<u64>,
    ) -> Result<String, LocalError> {
        self.ensure_dir()?;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| LocalError::Io {
            path: self.dir.clone(),
            source: std::io::Error::other(e.to_string()),
        })?;
        let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let now = unix_now();
        let pending = PendingApproval {
            id: id.clone(),
            created: now,
            expires: now.saturating_add(ttl_secs),
            server: server.to_owned(),
            tool: tool.to_owned(),
            summary: summary.to_owned(),
            pid: std::process::id(),
            remember_secs,
        };
        let json = serde_json::to_vec_pretty(&pending)
            .unwrap_or_else(|e| unreachable!("a pending approval serialises: {e}"));
        self.write_atomically(&self.pending_path(&id), &json)?;
        Ok(id)
    }

    /// The answer to request `id`, if a human has given one. The answer is
    /// consumed: the request and its answer are removed.
    pub fn take_answer(&self, id: &str) -> Option<LocalAnswer> {
        if !is_id(id) {
            return None;
        }
        let path = self.answer_path(id);
        let text = fs::read_to_string(&path).ok()?;
        // An answer that cannot be read, or that names another request, is
        // not an answer. It is removed so it is not read again.
        let answer = serde_json::from_str::<AnswerFile>(&text)
            .ok()
            .filter(|file| file.id == id)
            .map(|file| file.answer);
        let _ = fs::remove_file(&path);
        if answer.is_some() {
            self.withdraw(id);
        }
        answer
    }

    /// Remove request `id`: it was answered, cancelled or timed out.
    pub fn withdraw(&self, id: &str) {
        if is_id(id) {
            let _ = fs::remove_file(self.pending_path(id));
            let _ = fs::remove_file(self.answer_path(id));
        }
    }

    /// Every request still waiting and not yet lapsed, oldest first.
    pub fn pending(&self) -> Result<Vec<PendingApproval>, LocalError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&self.dir)(error)),
        };
        let now = unix_now();
        let mut pending: Vec<PendingApproval> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let id = name.strip_suffix(".pending.json")?;
                let text = fs::read_to_string(entry.path()).ok()?;
                let pending: PendingApproval = serde_json::from_str(&text).ok()?;
                (is_id(id) && pending.id == id && pending.expires > now).then_some(pending)
            })
            .collect();
        pending.sort_by(|a, b| a.created.cmp(&b.created).then(a.id.cmp(&b.id)));
        Ok(pending)
    }

    /// Answer the pending request whose id starts with `id_prefix`.
    pub fn answer(
        &self,
        id_prefix: &str,
        answer: LocalAnswer,
    ) -> Result<PendingApproval, LocalError> {
        let mut matching: Vec<PendingApproval> = self
            .pending()?
            .into_iter()
            .filter(|pending| !id_prefix.is_empty() && pending.id.starts_with(id_prefix))
            .collect();
        let pending = match matching.len() {
            0 => return Err(LocalError::NotFound(id_prefix.to_owned())),
            1 => matching.remove(0),
            _ => return Err(LocalError::Ambiguous(id_prefix.to_owned())),
        };
        if answer == LocalAnswer::AllowFor && pending.remember_secs.is_none() {
            return Err(LocalError::RememberNotOffered);
        }
        let file = AnswerFile {
            id: pending.id.clone(),
            answer,
        };
        let json =
            serde_json::to_vec(&file).unwrap_or_else(|e| unreachable!("an answer serialises: {e}"));
        self.write_atomically(&self.answer_path(&pending.id), &json)?;
        Ok(pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, LocalApprovals) {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalApprovals::new(dir.path());
        (dir, store)
    }

    #[test]
    fn a_request_is_posted_listed_answered_and_consumed() {
        let (_dir, store) = store();
        assert!(store.pending().unwrap().is_empty());
        let id = store
            .post(
                "fs",
                "write_file",
                "keepgate: allow fs.write_file?",
                120,
                Some(900),
            )
            .unwrap();
        assert!(is_id(&id));
        let pending = store.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].tool, "write_file");
        assert_eq!(store.take_answer(&id), None);

        // A prefix of the id is enough.
        let answered = store.answer(&id[..6], LocalAnswer::AllowOnce).unwrap();
        assert_eq!(answered.id, id);
        assert_eq!(store.take_answer(&id), Some(LocalAnswer::AllowOnce));
        // Consumed: gone from the list, and not answerable twice.
        assert_eq!(store.take_answer(&id), None);
        assert!(store.pending().unwrap().is_empty());
        assert!(matches!(
            store.answer(&id, LocalAnswer::Deny),
            Err(LocalError::NotFound(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_dir, store) = store();
        let id = store.post("fs", "t", "s", 120, None).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.dir()), 0o700);
        assert_eq!(mode(&store.pending_path(&id)), 0o600);
    }

    #[test]
    fn bad_prefixes_and_choices_are_refused() {
        let (_dir, store) = store();
        let a = store.post("fs", "a", "s", 120, None).unwrap();
        let _b = store.post("fs", "b", "s", 120, None).unwrap();
        assert!(matches!(
            store.answer("", LocalAnswer::Deny),
            Err(LocalError::NotFound(_))
        ));
        assert!(matches!(
            store.answer("zz", LocalAnswer::Deny),
            Err(LocalError::NotFound(_))
        ));
        assert!(matches!(
            store.answer(&a, LocalAnswer::AllowFor),
            Err(LocalError::RememberNotOffered)
        ));
    }

    #[test]
    fn a_forged_or_misplaced_answer_is_not_an_answer() {
        let (_dir, store) = store();
        let id = store.post("fs", "t", "s", 120, None).unwrap();
        let other = store.post("fs", "t", "s", 120, None).unwrap();
        // An answer file that names a different request.
        fs::write(
            store.answer_path(&id),
            format!(r#"{{"id":"{other}","answer":"allow_once"}}"#),
        )
        .unwrap();
        assert_eq!(store.take_answer(&id), None);
        // Garbage.
        fs::write(store.answer_path(&id), "yes").unwrap();
        assert_eq!(store.take_answer(&id), None);
        // The request is still pending and can still be answered properly.
        store.answer(&id, LocalAnswer::Deny).unwrap();
        assert_eq!(store.take_answer(&id), Some(LocalAnswer::Deny));
        // Ids are checked before they are used as file names.
        assert_eq!(store.take_answer("../../etc/passwd"), None);
    }

    #[test]
    fn lapsed_and_withdrawn_requests_are_not_listed() {
        let (_dir, store) = store();
        let lapsed = store.post("fs", "t", "s", 0, None).unwrap();
        let withdrawn = store.post("fs", "t", "s", 120, None).unwrap();
        store.withdraw(&withdrawn);
        assert!(store.pending().unwrap().is_empty());
        assert!(matches!(
            store.answer(&lapsed, LocalAnswer::AllowOnce),
            Err(LocalError::NotFound(_))
        ));
    }
}
