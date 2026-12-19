//! Input discovery and streaming decode of the exact shard schema.

use crate::model::Record;
use crate::verify::{batch_records, validate_schema};
use anyhow::{bail, Context, Result};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::fs::File;
use std::path::{Path, PathBuf};

const READ_BATCH_SIZE: usize = 65_536;

#[derive(Debug, Clone, Default)]
pub struct ReaderStats {
    /// All Parquet rows consumed (including non-keypath rows).
    pub rows_read: u64,
    /// Keypath records delivered to the callback (after `--limit`).
    pub keypath_records: u64,
}

/// Yield keypath records in Arrow-sized batches. A directory input is read in
/// sorted `shard_*.parquet` order; a file input is read directly. `limit`
/// applies to the total number of keypath records delivered.
pub fn for_each_keypath_batch<F>(
    input: &Path,
    limit: Option<usize>,
    mut callback: F,
) -> Result<ReaderStats>
where
    F: FnMut(Vec<Record>) -> Result<()>,
{
    if limit == Some(0) {
        bail!("--limit must be at least 1");
    }
    let files = discover_input_files(input)?;
    let mut stats = ReaderStats::default();
    let mut delivered: usize = 0;

    for path in files {
        let file = File::open(&path)
            .with_context(|| format!("opening Parquet input {}", path.display()))?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .with_context(|| format!("reading Parquet metadata from {}", path.display()))?;
        let schema = builder.schema().clone();
        validate_schema(&schema)
            .with_context(|| format!("unexpected schema in {}", path.display()))?;
        let reader = builder
            .with_batch_size(READ_BATCH_SIZE)
            .build()
            .with_context(|| format!("building Parquet reader for {}", path.display()))?;

        for batch in reader {
            let batch = batch.with_context(|| format!("reading batch from {}", path.display()))?;
            let records = batch_records(&batch)
                .with_context(|| format!("decoding batch from {}", path.display()))?;
            stats.rows_read += records.len() as u64;

            let mut keypath: Vec<Record> = records.into_iter().filter(|r| r.is_keypath).collect();
            if let Some(limit) = limit {
                let remaining = limit.saturating_sub(delivered);
                if keypath.len() > remaining {
                    keypath.truncate(remaining);
                }
            }
            if keypath.is_empty() {
                if limit.is_some_and(|limit| delivered >= limit) {
                    stats.keypath_records = delivered as u64;
                    return Ok(stats);
                }
                continue;
            }

            delivered += keypath.len();
            stats.keypath_records = delivered as u64;
            callback(keypath)?;

            if limit.is_some_and(|limit| delivered >= limit) {
                return Ok(stats);
            }
        }
    }

    Ok(stats)
}

/// Resolve `--in`: a single Parquet file or a directory of `shard_*.parquet`.
pub fn discover_input_files(input: &Path) -> Result<Vec<PathBuf>> {
    if input.is_file() {
        return Ok(vec![input.to_path_buf()]);
    }
    if !input.is_dir() {
        bail!(
            "input {} does not exist or is neither a file nor a directory",
            input.display()
        );
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(input)
        .with_context(|| format!("listing input directory {}", input.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("shard_") && name.ends_with(".parquet") {
            files.push(entry.path());
        }
    }
    files.sort();
    if files.is_empty() {
        bail!(
            "no shard_*.parquet files found in {}; run taproot-scan first",
            input.display()
        );
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_input_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("nope");
        assert!(discover_input_files(&missing).is_err());
    }
}
