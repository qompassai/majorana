//! The invocation journal: an append-only JSONL file living in
//! its own btrfs subvolume. Every entry names the catalog
//! generation the invoking script was generated from, so any
//! historical invocation can be re-inspected against the exact
//! catalog snapshot that authorized it — the audit property the
//! FUSE design cannot offer (its catalog evaporates at unmount).
//! Snapshots of the journal subvolume (taken by the `majorana`
//! binary) make the history tamper-evident.

use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Seconds since the Unix epoch (fractional).
    pub ts: f64,
    /// Catalog generation the script came from (0 = unknown).
    pub generation: u64,
    pub catalog_sha256: String,
    pub caller_uid: u32,
    pub caller_pid: u32,
    #[serde(default)]
    pub seat: Option<String>,
    /// Credential-bound actor identity (harvest step 1): the
    /// identity of the credential that authenticated this call,
    /// written from the credential record — never from a
    /// caller-supplied string. Absent on unauthenticated paths
    /// (a gate running without a credential store).
    #[serde(default)]
    pub actor_identity: Option<String>,
    /// The credential id behind `actor_identity`.
    #[serde(default)]
    pub actor_credential: Option<String>,
    pub server: String,
    pub tool: String,
    /// SHA-256 of the canonical JSON of the arguments — the
    /// journal records WHAT WAS ASKED by hash, not by value, so
    /// the audit trail does not become a secret store.
    pub args_sha256: String,
    /// "allow" or "deny: <reason>".
    pub decision: String,
    /// "ok", "error: <message>", or "not-run" (for denies).
    pub result: String,
    pub duration_ms: u64,
}

pub fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub struct Journal {
    path: PathBuf,
    entries_written: u64,
}

impl Journal {
    pub fn open(dir: &Path) -> Result<Journal, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("journal dir: {e}"))?;
        let path = dir.join("invocations.jsonl");
        let existing = std::fs::read_to_string(&path)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count() as u64)
            .unwrap_or(0);
        Ok(Journal {
            path,
            entries_written: existing,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries_written(&self) -> u64 {
        self.entries_written
    }

    /// Append one entry and flush it to the storage layer
    /// (`sync_data`) before returning: a journal entry that did
    /// not reach disk is not an audit trail.
    pub fn append(&mut self, entry: &JournalEntry) -> Result<(), String> {
        let line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("journal open: {e}"))?;
        f.write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.sync_data())
            .map_err(|e| format!("journal write: {e}"))?;
        self.entries_written += 1;
        Ok(())
    }
}

/// Read back all entries (used by tests and by `majorana bench`
/// verification; the file is plain JSONL by design).
pub fn read_entries(path: &Path) -> Result<Vec<JournalEntry>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("journal read: {e}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(line).map_err(|e| format!("journal decode: {e}"))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_read_back() {
        let dir =
            std::env::temp_dir().join(format!("majorana-journal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut j = Journal::open(&dir).expect("open");
        let e = JournalEntry {
            ts: now_ts(),
            generation: 7,
            catalog_sha256: "abc".into(),
            caller_uid: 1000,
            caller_pid: 42,
            seat: Some("demo".into()),
            actor_identity: Some("alice".into()),
            actor_credential: Some("alice-1".into()),
            server: "alpha".into(),
            tool: "echo_read".into(),
            args_sha256: "def".into(),
            decision: "allow".into(),
            result: "ok".into(),
            duration_ms: 3,
        };
        j.append(&e).expect("append");
        j.append(&e).expect("append2");
        assert_eq!(j.entries_written(), 2);
        let back = read_entries(j.path()).expect("read");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].generation, 7);
        assert_eq!(back[0].seat.as_deref(), Some("demo"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
