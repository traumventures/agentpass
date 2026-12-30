//! What agents did with secrets: one JSON line per read, fill, mandate or
//! change, in `~/.config/agentpass/audit.jsonl` (mode 0600). Metadata only
//! (vault, item, field, site host, mandate id), never a value.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The log moves to `audit.jsonl.1` beyond this size (one older file kept).
const MAX_LEN: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// RFC 3339, seconds.
    pub at: String,
    /// `get`, `fill`, `reveal`, `mandate`, `mandate_used`, `revoke`,
    /// `narrow`, `open`, `move`, `create`, `declined`.
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Host of the page, for fills and mandates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Event {
    pub fn new(event: &str) -> Self {
        Event {
            at: humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string(),
            event: event.to_owned(),
            ..Event::default()
        }
    }
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join("audit.jsonl")
}

/// Appends `event`; a failure is logged, never fatal (the read it records
/// already happened or was refused).
pub fn record(dir: &Path, event: &Event) {
    if let Err(e) = append(dir, event) {
        eprintln!("agentpass: writing the audit log failed: {e:#}");
    }
}

fn append(dir: &Path, event: &Event) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let file = path(dir);
    if std::fs::metadata(&file).is_ok_and(|m| m.len() > MAX_LEN) {
        std::fs::rename(&file, dir.join("audit.jsonl.1"))?;
    }
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&file)
        .with_context(|| format!("opening {}", file.display()))?
        .write_all(&line)?;
    Ok(())
}

/// The last `n` events, oldest first.
pub fn tail(dir: &Path, n: usize) -> Result<Vec<Event>> {
    let file = path(dir);
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    let events: Vec<Event> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let skip = events.len().saturating_sub(n);
    Ok(events.into_iter().skip(skip).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_tails() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..3 {
            let mut e = Event::new("get");
            e.key = Some(format!("k{i}"));
            record(dir.path(), &e);
        }
        let last = tail(dir.path(), 2).unwrap();
        assert_eq!(last.len(), 2);
        assert_eq!(last[1].key.as_deref(), Some("k2"));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path(dir.path()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
    }
}
