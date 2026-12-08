use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use crate::{Chain, Event, Receipt, Signer, sign::checkpoint_message, verify::check_line};

/// An audit log file open for appending.
///
/// Several keepgate processes may share one file: one client often runs
/// several wrapped servers from the same configuration. Each append takes an
/// exclusive advisory lock on the file and, if another process has written
/// since this one last did, picks the chain up from the new last record.
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    file: File,
    chain: Chain,
    /// File length after this process's last look at it.
    known_len: u64,
    checkpoints: Option<Checkpoints>,
    signer: Option<Signer>,
    /// Records this process has written since its last checkpoint.
    since_checkpoint: u64,
    last_checkpoint: Instant,
    /// Mark every record (but checkpoints) as written while observing.
    observe: bool,
}

/// When checkpoints are written.
///
/// A checkpoint is written after an append once this many records, or this
/// much time, has passed since the last one, and when the log is closed.
/// Time is only looked at when something is appended: a quiet log gets its
/// checkpoint at the next record or at shutdown, not from a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoints {
    /// Write one after this many records. Zero means never by count.
    pub every_records: u64,
    /// Write one when this long has passed. Zero means never by time.
    pub every: Duration,
}

impl Default for Checkpoints {
    /// 1000 records or 60 seconds, as in the specification.
    fn default() -> Self {
        Checkpoints {
            every_records: 1000,
            every: Duration::from_secs(60),
        }
    }
}

/// Why the audit log could not be opened or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuditError {
    /// An I/O error on the log file.
    #[error("audit log {path}: {source}")]
    Io {
        /// The log file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The last record of an existing log is damaged, so the chain cannot be
    /// continued. Run `keepgate audit verify` and move the file aside.
    #[error("audit log {path} cannot be continued: its last record is damaged ({problem})")]
    Damaged {
        /// The log file.
        path: PathBuf,
        /// What is wrong with the last record.
        problem: String,
    },
    /// A record could not be serialised.
    #[error("cannot serialise audit record: {0}")]
    Serialise(#[from] serde_json::Error),
}

impl AuditLog {
    /// Open the log at `path` for appending, creating it (and its parent
    /// directory) if needed. On Unix a new file is created with mode `0600`.
    ///
    /// An existing log is continued from its last record. Only that record is
    /// checked here; [`crate::verify`] checks the whole chain.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        let path = path.into();
        let io = |source| AuditError::Io {
            path: path.clone(),
            source,
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(io)?;
        let mut log = AuditLog {
            path,
            file,
            chain: Chain::new(),
            known_len: 0,
            checkpoints: None,
            signer: None,
            since_checkpoint: 0,
            last_checkpoint: Instant::now(),
            observe: false,
        };
        log.with_lock(|log| log.sync_with_file())?;
        Ok(log)
    }

    /// Write checkpoints on this schedule, signed with `signer` if given.
    /// Without this, a log has no checkpoints.
    #[must_use]
    pub fn with_checkpoints(mut self, checkpoints: Checkpoints, signer: Option<Signer>) -> Self {
        self.checkpoints = Some(checkpoints);
        self.signer = signer;
        self
    }

    /// Mark every record this handle writes with `"observe": true`: the
    /// gateway is deciding and recording, and enforcing nothing, so a
    /// record's `action` is what it would have done. Checkpoints are not
    /// marked.
    #[must_use]
    pub fn observing(mut self) -> Self {
        self.observe = true;
        self
    }

    /// Write a checkpoint now.
    pub fn checkpoint(&mut self) -> Result<Receipt, AuditError> {
        self.with_lock(|log| log.write_checkpoint(SystemTime::now()))
    }

    /// The file this log writes to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one record, stamped with the current time.
    pub fn append(&mut self, event: &Event) -> Result<Receipt, AuditError> {
        self.append_at(event, SystemTime::now())
    }

    /// Append one record with an explicit timestamp.
    pub fn append_at(&mut self, event: &Event, at: SystemTime) -> Result<Receipt, AuditError> {
        self.with_lock(|log| {
            let receipt = log.write(event, at)?;
            if log.checkpoint_due() {
                log.write_checkpoint(at)?;
            }
            Ok(receipt)
        })
    }

    /// Write one record. Call with the lock held.
    fn write(&mut self, event: &Event, at: SystemTime) -> Result<Receipt, AuditError> {
        self.sync_with_file()?;
        if self.chain.is_full() {
            return Err(AuditError::Damaged {
                path: self.path.clone(),
                problem: "it claims the highest sequence number there is, so nothing can \
                          follow it"
                    .to_owned(),
            });
        }
        // Seal on a copy so that a failed write leaves the chain where the
        // file is.
        let mut chain = self.chain.clone();
        let observe = self.observe && !matches!(event, Event::Checkpoint { .. });
        let (mut line, receipt) = chain.seal_marked(event, at, observe)?;
        line.push('\n');
        // One write call per record: the file is in append mode, so the
        // record lands whole at the end.
        self.file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.flush())
            .map_err(|e| self.io(e))?;
        self.chain = chain;
        self.known_len += line.len() as u64;
        self.since_checkpoint += 1;
        Ok(receipt)
    }

    fn checkpoint_due(&self) -> bool {
        let Some(schedule) = self.checkpoints else {
            return false;
        };
        (schedule.every_records > 0 && self.since_checkpoint >= schedule.every_records)
            || (!schedule.every.is_zero()
                && self.since_checkpoint > 0
                && self.last_checkpoint.elapsed() >= schedule.every)
    }

    /// Write a checkpoint record. Call with the lock held.
    fn write_checkpoint(&mut self, at: SystemTime) -> Result<Receipt, AuditError> {
        self.sync_with_file()?;
        let records = self.chain.next_seq();
        let head = self.chain.head().to_owned();
        let (key, signature) = match &self.signer {
            Some(signer) => (
                Some(signer.public_key()),
                Some(signer.sign(&checkpoint_message(records, &head))),
            ),
            None => (None, None),
        };
        let receipt = self.write(
            &Event::Checkpoint {
                records,
                head,
                key,
                signature,
            },
            at,
        )?;
        self.since_checkpoint = 0;
        self.last_checkpoint = Instant::now();
        Ok(receipt)
    }

    fn io(&self, source: std::io::Error) -> AuditError {
        AuditError::Io {
            path: self.path.clone(),
            source,
        }
    }

    /// Run `f` holding the exclusive file lock.
    fn with_lock<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, AuditError>,
    ) -> Result<T, AuditError> {
        self.file.lock().map_err(|e| self.io(e))?;
        let result = f(self);
        let unlocked = self.file.unlock().map_err(|e| self.io(e));
        let value = result?;
        unlocked?;
        Ok(value)
    }

    /// If the file changed since this process last looked, re-read its last
    /// record and continue the chain from there. Call with the lock held.
    fn sync_with_file(&mut self) -> Result<(), AuditError> {
        let len = self.file.metadata().map_err(|e| self.io(e))?.len();
        if len == self.known_len {
            return Ok(());
        }
        self.chain = match self.read_last_line(len)? {
            None => Chain::new(),
            Some(line) => {
                let record = check_line(&line).map_err(|problem| AuditError::Damaged {
                    path: self.path.clone(),
                    problem,
                })?;
                Chain::resume(record.seq, record.hash)
            }
        };
        self.known_len = len;
        Ok(())
    }

    /// Read the last line of a file of length `len`, without its newline.
    /// `None` for an empty file.
    fn read_last_line(&mut self, len: u64) -> Result<Option<Vec<u8>>, AuditError> {
        const CHUNK: u64 = 8 * 1024;
        if len == 0 {
            return Ok(None);
        }
        let damaged = |log: &Self, problem: &str| AuditError::Damaged {
            path: log.path.clone(),
            problem: problem.to_owned(),
        };

        // Scan backwards in chunks for the newline that ends the record
        // before the last one.
        let mut tail: Vec<u8> = Vec::new();
        let mut start = len;
        loop {
            let chunk_start = start.saturating_sub(CHUNK);
            let mut chunk = vec![0u8; usize::try_from(start - chunk_start).unwrap_or(usize::MAX)];
            self.file
                .seek(SeekFrom::Start(chunk_start))
                .and_then(|_| self.file.read_exact(&mut chunk))
                .map_err(|e| self.io(e))?;
            chunk.extend_from_slice(&tail);
            tail = chunk;
            start = chunk_start;

            let Some(body) = tail.strip_suffix(b"\n") else {
                return Err(damaged(self, "the file ends in a partial record"));
            };
            if let Some(newline) = body.iter().rposition(|byte| *byte == b'\n') {
                return Ok(Some(body[newline + 1..].to_vec()));
            }
            if start == 0 {
                return Ok(Some(body.to_vec()));
            }
        }
    }
}

impl Drop for AuditLog {
    /// Checkpoint what this process wrote, if checkpoints are on. Best
    /// effort: a failure here has nobody to be reported to.
    fn drop(&mut self) {
        if self.checkpoints.is_some() && self.since_checkpoint > 0 {
            let _ = self.checkpoint();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use super::*;
    use crate::{GENESIS, Outcome, verify, verify_file};

    fn result(call_seq: u64) -> Event {
        Event::ToolResult {
            server: "fs".to_owned(),
            tool: "read_file".to_owned(),
            call_seq,
            outcome: Outcome::Result,
            bytes: 10,
            upstream_ms: 1,
        }
    }

    /// Found by the `audit_verify` fuzz target. A log whose last record
    /// claims the highest sequence number used to overflow when opened
    /// (a panic with overflow checks, sequence number 0 again without).
    #[test]
    fn a_log_that_ends_at_the_last_sequence_number_opens_and_refuses_appends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        for last in [u64::MAX, u64::MAX - 1] {
            // A record that is intact on its own: only its place is absurd.
            let mut record = serde_json::Map::new();
            record.insert("kind".to_owned(), "tools_list".into());
            record.insert("v".to_owned(), crate::RECORD_VERSION.into());
            record.insert("seq".to_owned(), last.into());
            record.insert("prev".to_owned(), GENESIS.into());
            let hash = crate::chain::record_hash(GENESIS, &record).unwrap();
            record.insert("hash".to_owned(), hash.into());
            let line = keepgate_core::canonical_json(&record).unwrap();
            std::fs::write(&path, format!("{line}\n")).unwrap();

            let mut log = AuditLog::open(&path).unwrap();
            let error = log.append(&result(0)).unwrap_err();
            assert!(matches!(error, AuditError::Damaged { .. }), "{error}");
            drop(log);
            // Nothing was added to the file.
            assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{line}\n"));
        }
    }

    #[test]
    fn records_written_while_observing_say_so_and_the_chain_still_holds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&result(0)).unwrap();
        let mut log = log.observing();
        log.append(&result(1)).unwrap();
        log.checkpoint().unwrap();
        drop(log);

        let records: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records[0].get("observe"), None);
        assert_eq!(records[1]["observe"], true);
        assert_eq!(records[2]["kind"], "checkpoint");
        assert_eq!(
            records[2].get("observe"),
            None,
            "a checkpoint is not marked"
        );
        // The mark is under the hash: removing it breaks the chain.
        assert_eq!(verify_file(&path).unwrap().records, 3);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("\"observe\":true,", "")).unwrap();
        assert!(verify_file(&path).is_err());
    }

    #[test]
    fn a_new_log_starts_at_genesis_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state/nested/audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        assert_eq!(verify_file(&path).unwrap().head, GENESIS);

        let first = log.append(&result(0)).unwrap();
        let second = log.append(&result(1)).unwrap();
        assert_eq!((first.seq, second.seq), (0, 1));

        let verified = verify_file(&path).unwrap();
        assert_eq!(verified.records, 2);
        assert_eq!(verified.head, second.hash);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_log_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        AuditLog::open(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn reopening_continues_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        for seq in 0..3 {
            log.append(&result(seq)).unwrap();
        }
        drop(log);

        let mut reopened = AuditLog::open(&path).unwrap();
        assert_eq!(reopened.append(&result(3)).unwrap().seq, 3);
        assert_eq!(verify_file(&path).unwrap().records, 4);
    }

    #[test]
    fn reopening_finds_the_last_record_of_a_long_log() {
        // Long enough that the backwards scan needs more than one chunk for
        // a single record, and many records.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        let wide = Event::ToolsList {
            principal: "p".to_owned(),
            server: "s".to_owned(),
            offered: 2000,
            hidden: (0..2000).map(|i| format!("hidden_tool_{i}")).collect(),
            policy: "sha256:00".to_owned(),
        };
        for _ in 0..3 {
            log.append(&wide).unwrap();
        }
        drop(log);
        let mut reopened = AuditLog::open(&path).unwrap();
        assert_eq!(reopened.append(&wide).unwrap().seq, 3);
        assert_eq!(verify_file(&path).unwrap().records, 4);
    }

    #[test]
    fn two_writers_sharing_a_file_keep_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut a = AuditLog::open(&path).unwrap();
        let mut b = AuditLog::open(&path).unwrap();
        let seqs: Vec<u64> = (0..6)
            .map(|i| {
                let log = if i % 2 == 0 { &mut a } else { &mut b };
                log.append(&result(i)).unwrap().seq
            })
            .collect();
        assert_eq!(seqs, [0, 1, 2, 3, 4, 5]);
        assert_eq!(verify_file(&path).unwrap().records, 6);
    }

    #[test]
    fn concurrent_writers_keep_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let mut log = AuditLog::open(&path).unwrap();
                    for i in 0..50 {
                        log.append(&result(i)).unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(verify_file(&path).unwrap().records, 200);
    }

    #[test]
    fn a_log_with_a_damaged_tail_is_not_continued() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&result(0)).unwrap();
        drop(log);

        // A torn write: the last record has no newline.
        let intact = std::fs::read(&path).unwrap();
        std::fs::write(&path, &intact[..intact.len() - 1]).unwrap();
        let err = AuditLog::open(&path).unwrap_err();
        assert!(matches!(err, AuditError::Damaged { .. }), "{err}");

        // An edited last record.
        let edited = String::from_utf8(intact)
            .unwrap()
            .replace("\"bytes\":10", "\"bytes\":11");
        std::fs::write(&path, edited).unwrap();
        let err = AuditLog::open(&path).unwrap_err();
        assert!(err.to_string().contains("hash does not match"), "{err}");
    }

    #[test]
    fn verify_reports_the_line_and_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        for seq in 0..4 {
            log.append(&result(seq)).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let rejoin = |lines: &[&str]| lines.iter().map(|l| format!("{l}\n")).collect::<String>();
        let check = |log: String| {
            verify(BufReader::new(log.as_bytes()))
                .unwrap_err()
                .to_string()
        };

        // An edited field.
        let edited = text.replacen("\"call_seq\":2", "\"call_seq\":9", 1);
        assert_eq!(
            check(edited),
            "audit log line 3: hash does not match the record's content"
        );
        // A record deleted from the middle.
        let err = check(rejoin(&[lines[0], lines[2], lines[3]]));
        assert!(
            err.starts_with("audit log line 2: sequence number is 2 where 1 was expected"),
            "{err}"
        );
        // The first record deleted.
        let err = check(rejoin(&lines[1..]));
        assert!(
            err.starts_with("audit log line 1: sequence number is 1 where 0"),
            "{err}"
        );
        // Two records swapped.
        let err = check(rejoin(&[lines[0], lines[2], lines[1], lines[3]]));
        assert!(err.starts_with("audit log line 2:"), "{err}");
        // Added whitespace that leaves the JSON value unchanged.
        let spaced = text.replacen("{\"", "{ \"", 1);
        assert_eq!(
            check(spaced),
            "audit log line 1: record is not in canonical form"
        );
        // A torn final record.
        let torn = text[..text.len() - 1].to_owned();
        assert!(check(torn).contains("partial record"));
        // Not JSON at all.
        assert!(check("garbage\n".to_owned()).contains("not valid JSON"));
    }

    /// The documented limit of a bare hash chain: a truncated tail still
    /// verifies, and only an externally stored head hash reveals it.
    #[test]
    fn tail_truncation_is_only_detectable_with_an_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        for seq in 0..3 {
            log.append(&result(seq)).unwrap();
        }
        let anchor = verify_file(&path).unwrap().head;

        let text = std::fs::read_to_string(&path).unwrap();
        let truncated: String = text.lines().take(2).map(|l| format!("{l}\n")).collect();
        let verified = verify(BufReader::new(truncated.as_bytes())).unwrap();
        assert_eq!(verified.records, 2);
        assert_ne!(verified.head, anchor);
    }

    #[test]
    fn checkpoints_are_written_on_schedule_and_at_close() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let signer = Signer::load_or_create(&dir.path().join("key")).unwrap();
        let trusted = crate::TrustedKey::from_hex(&signer.public_key()).unwrap();
        let schedule = Checkpoints {
            every_records: 3,
            every: Duration::ZERO,
        };
        let mut log = AuditLog::open(&path)
            .unwrap()
            .with_checkpoints(schedule, Some(signer));
        for seq in 0..7 {
            log.append(&result(seq)).unwrap();
        }
        // 3 records, checkpoint, 3 records, checkpoint, 1 record.
        let verified = crate::verify_file_with_key(&path, Some(&trusted)).unwrap();
        assert_eq!(
            (
                verified.records,
                verified.checkpoints,
                verified.after_last_checkpoint
            ),
            (9, 2, 1)
        );
        assert_eq!(verified.signatures_checked, 2);
        drop(log);
        // Closing the log checkpoints the record that was left over.
        let verified = crate::verify_file_with_key(&path, Some(&trusted)).unwrap();
        assert_eq!(
            (
                verified.records,
                verified.checkpoints,
                verified.after_last_checkpoint
            ),
            (10, 3, 0)
        );
        assert_eq!(verified.keys_seen, [trusted.to_hex()]);

        // Without the key the checkpoints are consistent but unchecked.
        let verified = verify_file(&path).unwrap();
        assert_eq!((verified.checkpoints, verified.signatures_checked), (3, 0));

        // A different key rejects them.
        let other = crate::TrustedKey::from_hex(&Signer::generate().unwrap().public_key()).unwrap();
        assert!(crate::verify_file_with_key(&path, Some(&other)).is_err());
    }

    #[test]
    fn an_unsigned_checkpoint_fails_when_a_key_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path)
            .unwrap()
            .with_checkpoints(Checkpoints::default(), None);
        log.append(&result(0)).unwrap();
        log.checkpoint().unwrap();
        let trusted =
            crate::TrustedKey::from_hex(&Signer::generate().unwrap().public_key()).unwrap();
        assert!(verify_file(&path).is_ok());
        assert!(crate::verify_file_with_key(&path, Some(&trusted)).is_err());
    }

    #[test]
    fn a_checkpoint_that_lies_about_the_log_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        log.append(&result(0)).unwrap();
        // Properly chained, but claims a head the log never had.
        log.append(&Event::Checkpoint {
            records: 1,
            head: "ab".repeat(32),
            key: None,
            signature: None,
        })
        .unwrap();
        let error = verify_file(&path).unwrap_err().to_string();
        assert!(error.contains("checkpoint does not describe"), "{error}");
    }
}
