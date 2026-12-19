//! Append-only JSONL output for verified lattice findings.
//!
//! The output contains private keys. It is opened for local append only, a
//! truncated final line is removed on resume (a complete object that lost only
//! its newline is kept), and every complete line is flushed immediately. Field
//! order is part of the output contract.

use crate::extract::txid_display;
use anyhow::{Context, Result};
use chrono::Utc;
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const BIAS_TYPE_ZERO: &str = "zero_suffix";
pub const BIAS_TYPE_COMMON: &str = "common_suffix";

#[derive(Debug, Clone)]
pub struct LatticeFinding {
    pub pubkey: [u8; 32],
    pub privkey: [u8; 32],
    pub bias_bits: u32,
    pub bias_type: &'static str,
    pub bias_suffix: String,
    pub m: usize,
    pub history_signatures: usize,
    pub biased_signatures: usize,
    pub stepping_window_index: u64,
    pub height_start: u32,
    pub height_end: u32,
    pub txid_start: [u8; 32],
    pub txid_end: [u8; 32],
    pub sighash_type: u8,
    pub shard: u16,
}

#[derive(Serialize)]
struct JsonFinding {
    pubkey: String,
    privkey: String,
    bias_bits: u32,
    bias_type: &'static str,
    bias_suffix: String,
    m: usize,
    history_signatures: usize,
    biased_signatures: usize,
    stepping_window_index: u64,
    height_start: u32,
    height_end: u32,
    txid_start: String,
    txid_end: String,
    sighash_type: u8,
    verified: bool,
    shard: u16,
    found_at_utc: String,
    tool_version: String,
}

pub struct LatticeJsonlWriter {
    out: BufWriter<std::fs::File>,
    seen: HashSet<[u8; 32]>,
}

impl LatticeJsonlWriter {
    /// Open the output. With `resume == false` an existing file is truncated.
    /// With `resume == true` a trailing incomplete line is discarded while all
    /// earlier complete lines are preserved.
    pub fn open(path: &Path, resume: bool) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating output directory {}", parent.display()))?;
            }
        }

        if resume {
            repair_partial_tail(path)?;
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .with_context(|| format!("truncating JSONL output {}", path.display()))?;
        }

        let mut seen = HashSet::new();
        if resume && path.is_file() {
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
                let Ok(bytes) = hex::decode(pubkey_hex) else {
                    continue;
                };
                let Ok(pubkey) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                    continue;
                };
                seen.insert(pubkey);
            }
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening JSONL output {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            out: BufWriter::with_capacity(1 << 20, file),
            seen,
        })
    }

    /// Write one verified finding unless the same public key was already
    /// present. Returns `true` when a line was written.
    pub fn emit(&mut self, finding: LatticeFinding) -> Result<bool> {
        if !self.seen.insert(finding.pubkey) {
            return Ok(false);
        }
        let record = JsonFinding {
            pubkey: hex::encode(finding.pubkey),
            privkey: hex::encode(finding.privkey),
            bias_bits: finding.bias_bits,
            bias_type: finding.bias_type,
            bias_suffix: finding.bias_suffix,
            m: finding.m,
            history_signatures: finding.history_signatures,
            biased_signatures: finding.biased_signatures,
            stepping_window_index: finding.stepping_window_index,
            height_start: finding.height_start,
            height_end: finding.height_end,
            txid_start: txid_display(&finding.txid_start),
            txid_end: txid_display(&finding.txid_end),
            sighash_type: finding.sighash_type,
            verified: true,
            shard: finding.shard,
            found_at_utc: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let line = serde_json::to_string(&record).context("serializing lattice finding")?;
        self.out
            .write_all(line.as_bytes())
            .context("writing lattice JSONL finding")?;
        self.out
            .write_all(b"\n")
            .context("writing lattice JSONL newline")?;
        self.out.flush().context("flushing lattice JSONL finding")?;
        Ok(true)
    }
}

/// If the file exists and its final byte is not a newline, either terminate a
/// complete final JSON object with a newline or truncate an incomplete tail
/// back to the last newline. Earlier complete lines are always preserved.
fn repair_partial_tail(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("opening JSONL output {} for repair", path.display()))?;
    let len = file
        .metadata()
        .with_context(|| format!("stat JSONL output {}", path.display()))?
        .len();
    if len == 0 {
        return Ok(());
    }
    file.seek(SeekFrom::End(-1))
        .with_context(|| format!("seeking in JSONL output {}", path.display()))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)
        .with_context(|| format!("reading tail of JSONL output {}", path.display()))?;
    if last[0] == b'\n' {
        return Ok(());
    }

    // Scan backwards for the last newline. Buffering is unnecessary for the
    // tail sizes involved here, but keep the reads bounded.
    let mut pos = len;
    let mut found = 0u64;
    let mut buf = [0u8; 8192];
    'outer: while pos > 0 {
        let take = pos.min(buf.len() as u64) as usize;
        pos -= take as u64;
        file.seek(SeekFrom::Start(pos))
            .with_context(|| format!("seeking in JSONL output {}", path.display()))?;
        file.read_exact(&mut buf[..take])
            .with_context(|| format!("reading JSONL output {}", path.display()))?;
        for i in (0..take).rev() {
            if buf[i] == b'\n' {
                found = pos + i as u64 + 1;
                break 'outer;
            }
        }
    }
    let tail_len = (len - found) as usize;
    let mut tail = vec![0u8; tail_len];
    file.seek(SeekFrom::Start(found))
        .with_context(|| format!("seeking in JSONL output {}", path.display()))?;
    file.read_exact(&mut tail)
        .with_context(|| format!("reading JSONL tail of {}", path.display()))?;
    if serde_json::from_slice::<serde_json::Value>(&tail).is_ok() {
        // The final object is complete; only its newline was lost.
        file.seek(SeekFrom::End(0))
            .with_context(|| format!("seeking in JSONL output {}", path.display()))?;
        file.write_all(b"\n")
            .with_context(|| format!("terminating JSONL output {}", path.display()))?;
        file.flush()
            .with_context(|| format!("flushing repaired JSONL output {}", path.display()))?;
        return Ok(());
    }
    file.set_len(found)
        .with_context(|| format!("truncating partial JSONL line in {}", path.display()))?;
    file.flush()
        .with_context(|| format!("flushing repaired JSONL output {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> LatticeFinding {
        LatticeFinding {
            pubkey: [1; 32],
            privkey: [2; 32],
            bias_bits: 6,
            bias_type: BIAS_TYPE_ZERO,
            bias_suffix: "000000".to_string(),
            m: 52,
            history_signatures: 52,
            biased_signatures: 52,
            stepping_window_index: 0,
            height_start: 100,
            height_end: 200,
            txid_start: [3; 32],
            txid_end: [4; 32],
            sighash_type: 0,
            shard: 9,
        }
    }

    #[test]
    fn appends_flushes_and_deduplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("found_lattice.jsonl");
        {
            let mut writer = LatticeJsonlWriter::open(&path, false).unwrap();
            assert!(writer.emit(finding()).unwrap());
            assert!(!writer.emit(finding()).unwrap());
        }
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        let line = text.lines().next().unwrap();
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        let order = [
            "pubkey",
            "privkey",
            "bias_bits",
            "bias_type",
            "bias_suffix",
            "m",
            "history_signatures",
            "biased_signatures",
            "stepping_window_index",
            "height_start",
            "height_end",
            "txid_start",
            "txid_end",
            "sighash_type",
            "verified",
            "shard",
            "found_at_utc",
            "tool_version",
        ];
        let mut last = 0usize;
        for key in order {
            let needle = format!("\"{key}\"");
            let pos = line.find(&needle).expect("field present");
            assert!(pos > last, "field {key} is out of order");
            last = pos;
        }
        assert_eq!(value["bias_type"], "zero_suffix");
        assert_eq!(value["bias_suffix"], "000000");
        assert_eq!(value["verified"], true);
        assert_eq!(value["tool_version"], "0.1.0");
    }

    #[test]
    fn resume_repairs_a_truncated_final_line() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("found_lattice.jsonl");
        fs::write(
            &path,
            "{\"pubkey\":\"00\",\"verified\":false}\n{\"pubkey\":\"01\",\"verified\":false}\n{\"pub",
        )
        .unwrap();
        {
            let mut writer = LatticeJsonlWriter::open(&path, true).unwrap();
            assert!(writer.emit(finding()).unwrap());
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "{\"pubkey\":\"00\",\"verified\":false}");
        assert_eq!(lines[1], "{\"pubkey\":\"01\",\"verified\":false}");
        assert!(serde_json::from_str::<serde_json::Value>(lines[2]).is_ok());
    }

    #[test]
    fn resume_keeps_a_complete_final_line_without_a_newline() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("found_lattice.jsonl");
        fs::write(
            &path,
            "{\"pubkey\":\"00\",\"verified\":true}\n{\"pubkey\":\"01\",\"verified\":true}",
        )
        .unwrap();
        {
            let mut writer = LatticeJsonlWriter::open(&path, true).unwrap();
            assert!(writer.emit(finding()).unwrap());
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "{\"pubkey\":\"00\",\"verified\":true}");
        assert_eq!(lines[1], "{\"pubkey\":\"01\",\"verified\":true}");
        assert!(serde_json::from_str::<serde_json::Value>(lines[2]).is_ok());
    }

    #[test]
    fn non_resume_overwrites_existing_output() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("found_lattice.jsonl");
        fs::write(&path, "old\npartial").unwrap();
        {
            let mut writer = LatticeJsonlWriter::open(&path, false).unwrap();
            assert!(writer.emit(finding()).unwrap());
        }
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.starts_with("{\"pubkey\""));
    }
}
