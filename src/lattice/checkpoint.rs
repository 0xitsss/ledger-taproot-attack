//! Small atomic checkpoint for long lattice scans.
//!
//! The checkpoint stores only the last fully processed public key, its shard,
//! and aggregate counters. It never contains a recovered private key.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const CHECKPOINT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub shard: u16,
    pub last_pubkey: Option<String>,
    pub keys_processed: u64,
    pub keys_attacked: u64,
    pub findings: u64,
    pub false_positives: u64,
    pub attacks: u64,
    pub failed_keys: u64,
    pub skipped_short: u64,
    pub skipped_resume: u64,
    pub updated_at_utc: String,
}

impl Default for Checkpoint {
    fn default() -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            shard: 0,
            last_pubkey: None,
            keys_processed: 0,
            keys_attacked: 0,
            findings: 0,
            false_positives: 0,
            attacks: 0,
            failed_keys: 0,
            skipped_short: 0,
            skipped_resume: 0,
            updated_at_utc: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        }
    }
}

impl Checkpoint {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading checkpoint {}", path.display()))?;
        let checkpoint: Self = serde_json::from_str(&text)
            .with_context(|| format!("parsing checkpoint {}", path.display()))?;
        if checkpoint.version != CHECKPOINT_VERSION {
            bail!(
                "unsupported checkpoint version {} in {} (expected {})",
                checkpoint.version,
                path.display(),
                CHECKPOINT_VERSION
            );
        }
        // Validate the public key eagerly so a corrupt checkpoint fails before
        // the scan modifies the output.
        checkpoint.last_pubkey_bytes()?;
        Ok(checkpoint)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("creating checkpoint directory {}", parent.display())
                })?;
            }
        }
        let mut copy = self.clone();
        copy.version = CHECKPOINT_VERSION;
        copy.updated_at_utc = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let bytes = serde_json::to_vec_pretty(&copy).context("serializing checkpoint")?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes)
            .with_context(|| format!("writing temporary checkpoint {}", tmp.display()))?;
        // Windows does not replace an existing destination on rename.
        if path.exists() {
            fs::remove_file(path)
                .with_context(|| format!("replacing checkpoint {}", path.display()))?;
        }
        fs::rename(&tmp, path).with_context(|| {
            format!(
                "renaming checkpoint {} to {}",
                tmp.display(),
                path.display()
            )
        })?;
        Ok(())
    }

    pub fn last_pubkey_bytes(&self) -> Result<Option<[u8; 32]>> {
        let Some(hex_key) = &self.last_pubkey else {
            return Ok(None);
        };
        let bytes = hex::decode(hex_key)
            .with_context(|| format!("invalid checkpoint last_pubkey {hex_key}"))?;
        let key = <[u8; 32]>::try_from(bytes.as_slice())
            .context("checkpoint last_pubkey is not 32 bytes")?;
        Ok(Some(key))
    }

    /// True when `(shard, pubkey)` is at or before the checkpoint position.
    pub fn is_before_or_at(&self, shard: u16, pubkey: &[u8; 32]) -> Result<bool> {
        let Some(last) = self.last_pubkey_bytes()? else {
            return Ok(false);
        };
        Ok(shard < self.shard || (shard == self.shard && pubkey <= &last))
    }

    pub fn mark_processed(&mut self, shard: u16, pubkey: &[u8; 32]) {
        self.shard = shard;
        self.last_pubkey = Some(hex::encode(pubkey));
        self.keys_processed += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_skip_order() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("progress.json");
        let mut checkpoint = Checkpoint::default();
        checkpoint.mark_processed(3, &[0x11; 32]);
        checkpoint.findings = 2;
        checkpoint.save(&path).unwrap();
        let loaded = Checkpoint::load(&path).unwrap();
        assert_eq!(loaded.keys_processed, 1);
        assert_eq!(loaded.findings, 2);
        assert!(loaded.is_before_or_at(3, &[0x10; 32]).unwrap());
        assert!(loaded.is_before_or_at(3, &[0x11; 32]).unwrap());
        assert!(!loaded.is_before_or_at(3, &[0x12; 32]).unwrap());
        assert!(!loaded.is_before_or_at(4, &[0x00; 32]).unwrap());
        assert!(loaded.is_before_or_at(2, &[0xff; 32]).unwrap());
    }

    #[test]
    fn rejects_a_corrupt_last_pubkey() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("progress.json");
        let checkpoint = Checkpoint {
            last_pubkey: Some("zz".to_string()),
            ..Default::default()
        };
        checkpoint.save(&path).unwrap();
        assert!(Checkpoint::load(&path).is_err());
    }
}
