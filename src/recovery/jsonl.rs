//! Single-writer JSONL output for verified nonce findings.
//!
//! The file is opened in append mode and flushed after every line, so a crash
//! cannot leave partially written findings behind. The JSON object fields are
//! declared in the exact order from the specification.

use crate::extract::txid_display;
use anyhow::{Context, Result};
use chrono::Utc;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

const CHECK_TYPES: &[&str] = &[
    "k=H(m)",
    "k=d_suspect",
    "small_k",
    "k=Q_x",
    "k=Q_y",
    "cycle_reuse",
];

fn known_check_type(value: &str) -> Option<&'static str> {
    CHECK_TYPES.iter().find(|known| **known == value).copied()
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub pubkey: [u8; 32],
    pub privkey: Option<[u8; 32]>,
    pub source: &'static str,
    pub check_type: &'static str,
    pub height: u32,
    pub txid: [u8; 32],
    pub input_index: u32,
    pub sig: [u8; 64],
    pub sighash_e: [u8; 32],
    pub sighash_type: u8,
    pub cycle_length: Option<usize>,
    pub shard: u16,
}

#[derive(Serialize)]
struct JsonFinding {
    pubkey: String,
    privkey: Option<String>,
    source: &'static str,
    check_type: &'static str,
    height: u32,
    txid: String,
    input_index: u32,
    sig: String,
    sighash_e: String,
    sighash_type: u8,
    cycle_length: Option<usize>,
    verified: bool,
    shard: u16,
    found_at_utc: String,
    tool_version: String,
}

pub struct JsonlWriter {
    out: BufWriter<std::fs::File>,
    seen: HashSet<([u8; 32], &'static str)>,
    counts: BTreeMap<&'static str, u64>,
    lines: u64,
}

impl JsonlWriter {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating output directory {}", parent.display()))?;
            }
        }

        // Populate the dedupe set from an existing output, so re-running the
        // same analysis does not append the same verified finding again.
        let mut seen = HashSet::new();
        let mut needs_newline = false;
        if path.is_file() {
            let metadata = fs::metadata(path)
                .with_context(|| format!("stat existing JSONL output {}", path.display()))?;
            if metadata.len() > 0 {
                let mut probe = fs::File::open(path)
                    .with_context(|| format!("reading existing JSONL output {}", path.display()))?;
                probe
                    .seek(SeekFrom::End(-1))
                    .with_context(|| format!("seeking in JSONL output {}", path.display()))?;
                let mut last = [0u8; 1];
                probe
                    .read_exact(&mut last)
                    .with_context(|| format!("reading tail of JSONL output {}", path.display()))?;
                needs_newline = last[0] != b'\n';
            }
            let existing = fs::File::open(path)
                .with_context(|| format!("reading existing JSONL output {}", path.display()))?;
            for line in BufReader::new(existing).lines() {
                let Ok(line) = line else { continue };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                    continue;
                };
                if value.get("verified").and_then(|v| v.as_bool()) != Some(true) {
                    continue;
                }
                let Some(pubkey_hex) = value.get("pubkey").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(check_type) = value
                    .get("check_type")
                    .and_then(|v| v.as_str())
                    .and_then(known_check_type)
                else {
                    continue;
                };
                let Ok(bytes) = hex::decode(pubkey_hex) else {
                    continue;
                };
                let Ok(pubkey) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                    continue;
                };
                seen.insert((pubkey, check_type));
            }
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening JSONL output {}", path.display()))?;
        if needs_newline {
            file.write_all(b"\n")
                .with_context(|| format!("terminating last line of {}", path.display()))?;
            file.flush()
                .with_context(|| format!("flushing JSONL output {}", path.display()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            out: BufWriter::with_capacity(1 << 20, file),
            seen,
            counts: BTreeMap::new(),
            lines: 0,
        })
    }

    /// Write one finding unless `(pubkey, check_type)` was already emitted.
    ///
    /// Returns `true` when a line was written.
    pub fn emit(&mut self, finding: Finding) -> Result<bool> {
        if !self.seen.insert((finding.pubkey, finding.check_type)) {
            return Ok(false);
        }
        let record = JsonFinding {
            pubkey: hex::encode(finding.pubkey),
            privkey: finding.privkey.map(hex::encode),
            source: finding.source,
            check_type: finding.check_type,
            height: finding.height,
            txid: txid_display(&finding.txid),
            input_index: finding.input_index,
            sig: hex::encode(finding.sig),
            sighash_e: hex::encode(finding.sighash_e),
            sighash_type: finding.sighash_type,
            cycle_length: finding.cycle_length,
            verified: true,
            shard: finding.shard,
            found_at_utc: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let line = serde_json::to_string(&record).context("serializing finding")?;
        self.out
            .write_all(line.as_bytes())
            .context("writing JSONL finding")?;
        self.out.write_all(b"\n").context("writing JSONL newline")?;
        self.out.flush().context("flushing JSONL finding")?;
        self.lines += 1;
        *self.counts.entry(finding.check_type).or_insert(0) += 1;
        Ok(true)
    }

    pub fn lines(&self) -> u64 {
        self.lines
    }

    pub fn counts_by_type(&self) -> BTreeMap<&'static str, u64> {
        self.counts.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    fn finding() -> Finding {
        Finding {
            pubkey: [1; 32],
            privkey: Some([2; 32]),
            source: "single_check",
            check_type: "k=H(m)",
            height: 42,
            txid: [3; 32],
            input_index: 7,
            sig: [4; 64],
            sighash_e: [5; 32],
            sighash_type: 0,
            cycle_length: None,
            shard: 9,
        }
    }

    #[test]
    fn appends_flushes_and_deduplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("found.jsonl");
        fs::write(&path, "{\"old\":true}\n").unwrap();
        let mut writer = JsonlWriter::open(&path).unwrap();
        assert!(writer.emit(finding()).unwrap());
        assert!(!writer.emit(finding()).unwrap());
        drop(writer);
        let lines: Vec<String> = BufReader::new(fs::File::open(&path).unwrap())
            .lines()
            .map(Result::unwrap)
            .collect();
        assert_eq!(lines.len(), 2);
        let value: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(value["verified"], true);
        assert_eq!(value["privkey"].as_str().unwrap().len(), 64);
        assert_eq!(value["txid"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn terminates_a_preexisting_partial_line() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("found.jsonl");
        fs::write(&path, "{\"old\":true}").unwrap();
        {
            let mut writer = JsonlWriter::open(&path).unwrap();
            assert!(writer.emit(finding()).unwrap());
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "{\"old\":true}");
        assert!(serde_json::from_str::<serde_json::Value>(lines[1]).is_ok());
    }

    #[test]
    fn deduplicates_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("found.jsonl");
        {
            let mut writer = JsonlWriter::open(&path).unwrap();
            assert!(writer.emit(finding()).unwrap());
        }
        {
            let mut writer = JsonlWriter::open(&path).unwrap();
            assert!(!writer.emit(finding()).unwrap());
        }
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
    }
}
