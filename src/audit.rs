//! Append-only JSONL audit log with a hash chain.
//!
//! Every record carries `prev`: the SHA-256 of the previous line's exact
//! bytes. Editing or deleting a line in the middle breaks the chain, which
//! `agent-door verify` reports. (Truncating the tail is not detectable from the
//! file alone; phase 2 plans external anchoring.)

use anyhow::{Context, Result};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct AuditLog {
    pub path: PathBuf,
    inner: Mutex<State>,
}

struct State {
    file: File,
}

/// Exclusive advisory lock on the log file for the duration of one append,
/// so several agent-door processes (a `serve`, private `run` proxies, `mcp`
/// wrappers) can share one chain without forking it.
struct FileLock<'a>(&'a File);

impl<'a> FileLock<'a> {
    fn new(f: &'a File) -> std::io::Result<FileLock<'a>> {
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(FileLock(f))
    }
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// `prev` hash and `seq` for the next record, from the file's last line.
fn tail_state(path: &Path) -> Result<(String, u64)> {
    Ok(match last_line(path)? {
        Some(l) => {
            let seq = serde_json::from_str::<Value>(&l)
                .ok()
                .and_then(|v| v.get("seq")?.as_u64())
                .unwrap_or(0);
            (line_hash(&l), seq)
        }
        None => (GENESIS.to_string(), 0),
    })
}

pub fn line_hash(line: &str) -> String {
    hex::encode(Sha256::digest(line.as_bytes()))
}

fn last_line(path: &Path) -> Result<Option<String>> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    // Read the tail in growing chunks until a full line is found.
    let mut chunk = 64 * 1024u64;
    loop {
        let start = len.saturating_sub(chunk);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf);
        let trimmed = text.trim_end_matches('\n');
        if let Some(i) = trimmed.rfind('\n') {
            return Ok(Some(trimmed[i + 1..].to_string()));
        }
        if start == 0 {
            return Ok(Some(trimmed.to_string()));
        }
        chunk *= 4;
    }
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<AuditLog> {
        if let Some(dir) = path.parent() {
            crate::ca::ensure_dir(dir)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        Ok(AuditLog {
            path: path.to_path_buf(),
            inner: Mutex::new(State { file }),
        })
    }

    /// Append one record. `fields` must be a JSON object; `v`, `seq`, `ts`
    /// and `prev` are added here.
    pub fn append(&self, event: &str, fields: Value) -> Result<Value> {
        let st = self.inner.lock().unwrap();
        let _lock = FileLock::new(&st.file)?;
        // Another process may have appended since our last write.
        let (prev, seq) = tail_state(&self.path)?;
        let mut obj = Map::new();
        obj.insert("v".into(), 1.into());
        obj.insert("seq".into(), (seq + 1).into());
        obj.insert(
            "ts".into(),
            chrono::Utc::now()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                .into(),
        );
        obj.insert("event".into(), event.into());
        if let Value::Object(m) = fields {
            for (k, v) in m {
                obj.insert(k, v);
            }
        }
        obj.insert("prev".into(), prev.into());
        let rec = Value::Object(obj);
        let line = serde_json::to_string(&rec)?;
        let mut f = &st.file;
        f.write_all(format!("{line}\n").as_bytes())?;
        f.flush()?;
        Ok(rec)
    }
}

pub struct VerifyResult {
    pub records: usize,
    pub broken_at: Option<(usize, String)>,
}

/// Check the hash chain of a log file.
pub fn verify(path: &Path) -> Result<VerifyResult> {
    let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut prev = GENESIS.to_string();
    let mut n = 0;
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                return Ok(VerifyResult {
                    records: n,
                    broken_at: Some((i + 1, format!("not JSON: {e}"))),
                });
            }
        };
        let got = v.get("prev").and_then(|p| p.as_str()).unwrap_or("");
        if got != prev {
            return Ok(VerifyResult {
                records: n,
                broken_at: Some((
                    i + 1,
                    "prev hash does not match the previous line (edited, removed or inserted)"
                        .into(),
                )),
            });
        }
        prev = line_hash(&line);
        n += 1;
    }
    Ok(VerifyResult {
        records: n,
        broken_at: None,
    })
}

pub fn read_all(path: &Path) -> Result<Vec<Value>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    Ok(text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chain_survives_reopen_and_detects_edits() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        {
            let log = AuditLog::open(&p).unwrap();
            log.append("a", json!({"x": 1})).unwrap();
            log.append("b", json!({"x": 2})).unwrap();
        }
        {
            let log = AuditLog::open(&p).unwrap();
            let r = log.append("c", json!({"x": 3})).unwrap();
            assert_eq!(r["seq"], 3);
        }
        let ok = verify(&p).unwrap();
        assert_eq!(ok.records, 3);
        assert!(ok.broken_at.is_none());

        let text = fs::read_to_string(&p)
            .unwrap()
            .replace("\"x\":2", "\"x\":9");
        fs::write(&p, text).unwrap();
        let bad = verify(&p).unwrap();
        assert_eq!(bad.broken_at.unwrap().0, 3);
    }
}
