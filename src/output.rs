//! Sorted run files, k-way external merge, Parquet shard output and metadata.
//!
//! Each chunk of blocks is sorted by `(shard, pubkey, height, txid,
//! input_index)` and appended to one run file per shard under `<out-dir>/.runs`.
//! After the scan, every shard's run files are merged into
//! `shard_XX.parquet` and `shard_XX.meta.json`. Run generation batches one chunk
//! at a time, and merging streams fixed 180-byte records with one read buffer
//! per open run.

use crate::model::{Record, RECORD_BYTES};
use anyhow::{bail, Context, Result};
use arrow::array::{
    ArrayRef, BooleanArray, FixedSizeBinaryBuilder, Int64Array, UInt16Array, UInt32Array,
    UInt8Array,
};
use arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Directory (inside the output directory) holding temporary sorted run files.
pub const RUN_DIR_NAME: &str = ".runs";
/// Number of records per Arrow batch while merging.
pub const MERGE_BATCH_SIZE: usize = 65_536;

/// Arrow schema of every shard file. `Binary[32]` / `Binary[64]` in the
/// specification are fixed-length binary columns.
pub fn arrow_schema() -> SchemaRef {
    Arc::new(Schema::new(vec![
        Field::new("pubkey", DataType::FixedSizeBinary(32), false),
        Field::new("sig", DataType::FixedSizeBinary(64), false),
        Field::new("sighash_e", DataType::FixedSizeBinary(32), false),
        Field::new("sighash_type", DataType::UInt8, false),
        Field::new("txid", DataType::FixedSizeBinary(32), false),
        Field::new("input_index", DataType::UInt32, false),
        Field::new("height", DataType::UInt32, false),
        Field::new("block_time", DataType::Int64, false),
        Field::new("is_keypath", DataType::Boolean, false),
        Field::new("shard", DataType::UInt16, false),
    ]))
}

pub fn shard_file_name(shard: u16) -> String {
    format!("shard_{shard:02}.parquet")
}

pub fn meta_file_name(shard: u16) -> String {
    format!("shard_{shard:02}.meta.json")
}

/// Per-shard metadata written next to the Parquet file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardMeta {
    /// Shard index this metadata describes.
    pub shard: u16,
    /// Total number of verified signature records in the shard.
    pub record_count: u64,
    /// Number of distinct x-only public keys.
    pub unique_pubkey_count: u64,
    /// Minimum block height (None for an empty shard).
    pub height_min: Option<u32>,
    /// Maximum block height (None for an empty shard).
    pub height_max: Option<u32>,
    /// `signatures_per_key_histogram[n]` = number of public keys that have
    /// exactly `n` verified signatures in this shard.
    pub signatures_per_key_histogram: BTreeMap<u64, u64>,
}

/// Remove previous scan outputs from `out_dir` so reruns are idempotent.
///
/// Only files that this tool creates are touched: `shard_*.parquet`,
/// `shard_*.meta.json`, `shard_*.tmp`, and the `.runs` directory.
pub fn prepare_out_dir(out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating output directory {}", out_dir.display()))?;
    for entry in fs::read_dir(out_dir)
        .with_context(|| format!("listing output directory {}", out_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let path = entry.path();
        if path.is_dir() {
            if name == RUN_DIR_NAME {
                fs::remove_dir_all(&path)
                    .with_context(|| format!("removing stale run directory {}", path.display()))?;
            }
            continue;
        }
        let is_ours = (name.starts_with("shard_")
            && (name.ends_with(".parquet")
                || name.ends_with(".meta.json")
                || name.ends_with(".parquet.tmp")
                || name.ends_with(".meta.json.tmp")))
            || name.ends_with(".run");
        if is_ours {
            fs::remove_file(&path)
                .with_context(|| format!("removing stale output {}", path.display()))?;
        }
    }
    Ok(())
}

/// Removes the temporary run directory.
pub fn cleanup_runs(run_dir: &Path) -> Result<()> {
    if run_dir.exists() {
        fs::remove_dir_all(run_dir)
            .with_context(|| format!("removing run directory {}", run_dir.display()))?;
    }
    Ok(())
}

/// Appends sorted per-shard runs to `<run_dir>`.
pub struct RunWriter {
    run_dir: PathBuf,
}

impl RunWriter {
    pub fn new(run_dir: &Path) -> Result<Self> {
        fs::create_dir_all(run_dir)
            .with_context(|| format!("creating run directory {}", run_dir.display()))?;
        Ok(Self {
            run_dir: run_dir.to_path_buf(),
        })
    }

    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Sort one chunk's records by `(shard, pubkey, height, txid,
    /// input_index)` and write one run file per represented shard. `records`
    /// is cleared afterwards.
    pub fn write_chunk(&self, chunk_id: u64, records: &mut Vec<Record>) -> Result<()> {
        records.sort_unstable_by(|a, b| a.shard.cmp(&b.shard).then_with(|| a.cmp_by_spec(b)));
        let mut start = 0usize;
        while start < records.len() {
            let shard = records[start].shard;
            let mut end = start + 1;
            while end < records.len() && records[end].shard == shard {
                end += 1;
            }
            let path = self.run_dir.join(format!("s{shard:02}_{chunk_id:06}.run"));
            let file = File::create(&path)
                .with_context(|| format!("creating run file {}", path.display()))?;
            let mut writer = BufWriter::with_capacity(1 << 20, file);
            for record in &records[start..end] {
                writer
                    .write_all(&record.to_bytes())
                    .with_context(|| format!("writing run file {}", path.display()))?;
            }
            writer
                .flush()
                .with_context(|| format!("flushing run file {}", path.display()))?;
            start = end;
        }
        records.clear();
        Ok(())
    }

    /// Run files belonging to `shard`, in deterministic chunk order.
    pub fn run_files_for(&self, shard: u16) -> Result<Vec<PathBuf>> {
        run_files_for(&self.run_dir, shard)
    }
}

/// List run files for `shard` inside `run_dir`.
pub fn run_files_for(run_dir: &Path, shard: u16) -> Result<Vec<PathBuf>> {
    if !run_dir.exists() {
        return Ok(Vec::new());
    }
    let prefix = format!("s{shard:02}_");
    let mut files = Vec::new();
    for entry in fs::read_dir(run_dir)
        .with_context(|| format!("listing run directory {}", run_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(&prefix) && name.ends_with(".run") {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

struct RunReader {
    reader: BufReader<File>,
    path: PathBuf,
}

impl RunReader {
    fn open(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("opening run file {}", path.display()))?;
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, file),
            path: path.to_path_buf(),
        })
    }

    fn next_record(&mut self) -> Result<Option<Record>> {
        let mut buf = [0u8; RECORD_BYTES];
        let mut filled = 0usize;
        while filled < RECORD_BYTES {
            let n = self
                .reader
                .read(&mut buf[filled..])
                .with_context(|| format!("reading run file {}", self.path.display()))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            return Ok(None);
        }
        if filled != RECORD_BYTES {
            bail!(
                "run file {} is truncated ({} trailing bytes, expected a multiple of {})",
                self.path.display(),
                filled,
                RECORD_BYTES
            );
        }
        Ok(Some(Record::from_bytes(&buf)))
    }
}

struct HeapItem {
    record: Record,
    run_idx: usize,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for HeapItem {}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reversed so BinaryHeap (a max-heap) yields the smallest record first.
        other
            .record
            .cmp_by_spec(&self.record)
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct BatchBuilder {
    schema: SchemaRef,
    pubkey: FixedSizeBinaryBuilder,
    sig: FixedSizeBinaryBuilder,
    sighash_e: FixedSizeBinaryBuilder,
    sighash_type: Vec<u8>,
    txid: FixedSizeBinaryBuilder,
    input_index: Vec<u32>,
    height: Vec<u32>,
    block_time: Vec<i64>,
    is_keypath: Vec<bool>,
    shard: Vec<u16>,
    len: usize,
}

impl BatchBuilder {
    fn new(schema: SchemaRef) -> Self {
        Self {
            schema,
            pubkey: FixedSizeBinaryBuilder::new(32),
            sig: FixedSizeBinaryBuilder::new(64),
            sighash_e: FixedSizeBinaryBuilder::new(32),
            sighash_type: Vec::with_capacity(MERGE_BATCH_SIZE),
            txid: FixedSizeBinaryBuilder::new(32),
            input_index: Vec::with_capacity(MERGE_BATCH_SIZE),
            height: Vec::with_capacity(MERGE_BATCH_SIZE),
            block_time: Vec::with_capacity(MERGE_BATCH_SIZE),
            is_keypath: Vec::with_capacity(MERGE_BATCH_SIZE),
            shard: Vec::with_capacity(MERGE_BATCH_SIZE),
            len: 0,
        }
    }

    fn push(&mut self, r: &Record) -> Result<()> {
        self.pubkey.append_value(r.pubkey)?;
        self.sig.append_value(r.sig)?;
        self.sighash_e.append_value(r.sighash_e)?;
        self.sighash_type.push(r.sighash_type);
        self.txid.append_value(r.txid)?;
        self.input_index.push(r.input_index);
        self.height.push(r.height);
        self.block_time.push(r.block_time);
        self.is_keypath.push(r.is_keypath);
        self.shard.push(r.shard);
        self.len += 1;
        Ok(())
    }

    fn take_batch(&mut self) -> Result<RecordBatch> {
        let columns: Vec<ArrayRef> = vec![
            Arc::new(self.pubkey.finish()),
            Arc::new(self.sig.finish()),
            Arc::new(self.sighash_e.finish()),
            Arc::new(UInt8Array::from(std::mem::take(&mut self.sighash_type))),
            Arc::new(self.txid.finish()),
            Arc::new(UInt32Array::from(std::mem::take(&mut self.input_index))),
            Arc::new(UInt32Array::from(std::mem::take(&mut self.height))),
            Arc::new(Int64Array::from(std::mem::take(&mut self.block_time))),
            Arc::new(BooleanArray::from(std::mem::take(&mut self.is_keypath))),
            Arc::new(UInt16Array::from(std::mem::take(&mut self.shard))),
        ];
        self.len = 0;
        RecordBatch::try_new(self.schema.clone(), columns)
            .context("building Arrow record batch for shard")
    }
}

struct ShardStats {
    record_count: u64,
    unique_pubkey_count: u64,
    height_min: Option<u32>,
    height_max: Option<u32>,
    histogram: BTreeMap<u64, u64>,
    current_pubkey: Option<[u8; 32]>,
    current_key_count: u64,
}

impl ShardStats {
    fn new() -> Self {
        Self {
            record_count: 0,
            unique_pubkey_count: 0,
            height_min: None,
            height_max: None,
            histogram: BTreeMap::new(),
            current_pubkey: None,
            current_key_count: 0,
        }
    }

    fn push(&mut self, r: &Record) {
        self.record_count += 1;
        self.height_min = Some(match self.height_min {
            Some(h) => h.min(r.height),
            None => r.height,
        });
        self.height_max = Some(match self.height_max {
            Some(h) => h.max(r.height),
            None => r.height,
        });
        match self.current_pubkey {
            Some(pk) if pk == r.pubkey => self.current_key_count += 1,
            Some(_) => {
                *self.histogram.entry(self.current_key_count).or_insert(0) += 1;
                self.unique_pubkey_count += 1;
                self.current_pubkey = Some(r.pubkey);
                self.current_key_count = 1;
            }
            None => {
                self.current_pubkey = Some(r.pubkey);
                self.current_key_count = 1;
                self.unique_pubkey_count += 1;
            }
        }
    }

    fn finish(mut self, shard: u16) -> ShardMeta {
        if self.current_pubkey.is_some() {
            *self.histogram.entry(self.current_key_count).or_insert(0) += 1;
        }
        ShardMeta {
            shard,
            record_count: self.record_count,
            unique_pubkey_count: self.unique_pubkey_count,
            height_min: self.height_min,
            height_max: self.height_max,
            signatures_per_key_histogram: self.histogram,
        }
    }
}

fn replace_file(tmp: &Path, final_path: &Path) -> Result<()> {
    if final_path.exists() {
        fs::remove_file(final_path)
            .with_context(|| format!("removing existing {}", final_path.display()))?;
    }
    fs::rename(tmp, final_path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), final_path.display()))
}

/// Write `shard_XX.meta.json` atomically.
pub fn write_meta(out_dir: &Path, meta: &ShardMeta) -> Result<PathBuf> {
    let final_path = out_dir.join(meta_file_name(meta.shard));
    let tmp_path = out_dir.join(format!("{}.tmp", meta_file_name(meta.shard)));
    let mut bytes = serde_json::to_vec_pretty(meta).context("serializing shard metadata")?;
    bytes.push(b'\n');
    fs::write(&tmp_path, &bytes).with_context(|| format!("writing {}", tmp_path.display()))?;
    replace_file(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// K-way merge one shard's run files into `shard_XX.parquet` and
/// `shard_XX.meta.json`. An empty shard still yields a valid empty Parquet
/// file and metadata.
pub fn merge_shard(run_dir: &Path, out_dir: &Path, shard: u16) -> Result<ShardMeta> {
    let run_files = run_files_for(run_dir, shard)?;
    let mut readers = Vec::with_capacity(run_files.len());
    for path in &run_files {
        readers.push(RunReader::open(path)?);
    }
    let mut heap: BinaryHeap<HeapItem> = BinaryHeap::with_capacity(readers.len());
    for (run_idx, reader) in readers.iter_mut().enumerate() {
        if let Some(record) = reader.next_record()? {
            heap.push(HeapItem { record, run_idx });
        }
    }

    let schema = arrow_schema();
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let final_path = out_dir.join(shard_file_name(shard));
    let tmp_path = out_dir.join(format!("{}.tmp", shard_file_name(shard)));
    let file =
        File::create(&tmp_path).with_context(|| format!("creating {}", tmp_path.display()))?;
    let mut writer = ArrowWriter::try_new(BufWriter::new(file), schema.clone(), Some(props))
        .with_context(|| format!("initializing Parquet writer for shard {shard}"))?;
    let mut batch = BatchBuilder::new(schema);
    let mut stats = ShardStats::new();
    let mut prev_key: Option<([u8; 32], u32, [u8; 32], u32)> = None;

    while let Some(item) = heap.pop() {
        let record = item.record;
        // Each input run is sorted; the k-way merge must preserve that order.
        let key = record.sort_key();
        if let Some(prev) = prev_key {
            if key < prev {
                bail!(
                    "internal error: shard {shard} merge order violated ({prev:?} followed by {key:?})"
                );
            }
        }
        prev_key = Some(key);
        stats.push(&record);
        batch.push(&record)?;
        if batch.len >= MERGE_BATCH_SIZE {
            let rb = batch.take_batch()?;
            writer
                .write(&rb)
                .with_context(|| format!("writing batch to shard {shard}"))?;
        }
        if let Some(next) = readers[item.run_idx].next_record()? {
            heap.push(HeapItem {
                record: next,
                run_idx: item.run_idx,
            });
        }
    }
    if batch.len > 0 {
        let rb = batch.take_batch()?;
        writer
            .write(&rb)
            .with_context(|| format!("writing final batch to shard {shard}"))?;
    }
    writer
        .close()
        .with_context(|| format!("finalizing Parquet file for shard {shard}"))?;
    replace_file(&tmp_path, &final_path)?;

    let meta = stats.finish(shard);
    write_meta(out_dir, &meta)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::shard_for_pubkey;
    use arrow::array::{Array, BooleanArray, FixedSizeBinaryArray};
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    fn rec(pubkey: [u8; 32], height: u32, txid: [u8; 32], idx: u32, shards: u16) -> Record {
        Record {
            pubkey,
            sig: [height as u8; 64],
            sighash_e: [0xee; 32],
            sighash_type: if height.is_multiple_of(2) { 0x00 } else { 0x01 },
            txid,
            input_index: idx,
            height,
            block_time: 1_700_000_000 + height as i64,
            is_keypath: true,
            shard: shard_for_pubkey(&pubkey, shards),
        }
    }

    fn read_all(path: &Path) -> (SchemaRef, Vec<Record>) {
        let file = File::open(path).unwrap();
        let builder = ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
        let schema = builder.schema().clone();
        let reader = builder.with_batch_size(7).build().unwrap();
        let mut out = Vec::new();
        for batch in reader {
            let batch = batch.unwrap();
            let pubkey = batch
                .column(0)
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .unwrap();
            let sig = batch
                .column(1)
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .unwrap();
            let sighash_e = batch
                .column(2)
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .unwrap();
            let sighash_type = batch
                .column(3)
                .as_any()
                .downcast_ref::<UInt8Array>()
                .unwrap();
            let txid = batch
                .column(4)
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .unwrap();
            let input_index = batch
                .column(5)
                .as_any()
                .downcast_ref::<UInt32Array>()
                .unwrap();
            let height = batch
                .column(6)
                .as_any()
                .downcast_ref::<UInt32Array>()
                .unwrap();
            let block_time = batch
                .column(7)
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let is_keypath = batch
                .column(8)
                .as_any()
                .downcast_ref::<BooleanArray>()
                .unwrap();
            let shard = batch
                .column(9)
                .as_any()
                .downcast_ref::<UInt16Array>()
                .unwrap();
            for i in 0..batch.num_rows() {
                out.push(Record {
                    pubkey: pubkey.value(i).try_into().unwrap(),
                    sig: sig.value(i).try_into().unwrap(),
                    sighash_e: sighash_e.value(i).try_into().unwrap(),
                    sighash_type: sighash_type.value(i),
                    txid: txid.value(i).try_into().unwrap(),
                    input_index: input_index.value(i),
                    height: height.value(i),
                    block_time: block_time.value(i),
                    is_keypath: is_keypath.value(i),
                    shard: shard.value(i),
                });
            }
        }
        (schema, out)
    }

    #[test]
    fn merge_sorts_dedups_stats_and_round_trips_parquet() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        prepare_out_dir(&out_dir).unwrap();
        let run_dir = out_dir.join(RUN_DIR_NAME);
        let writer = RunWriter::new(&run_dir).unwrap();
        let shards = 4u16;

        // Two chunks with keys landing in several shards, inserted out of order.
        let mut chunk1 = Vec::new();
        let mut chunk2 = Vec::new();
        let mut all = Vec::new();
        for key_i in 0..30u8 {
            let mut pk = [0u8; 32];
            pk[0] = key_i;
            // Give some keys several signatures at different heights.
            let count = 1 + (key_i as usize % 4);
            for j in 0..count {
                let mut txid = [0u8; 32];
                txid[0] = key_i;
                txid[1] = j as u8;
                let r = rec(pk, 100 + j as u32 * 10, txid, 0, shards);
                all.push(r);
                if j % 2 == 0 {
                    chunk1.push(r);
                } else {
                    chunk2.push(r);
                }
            }
        }
        // Add a second input at the same height and pubkey.
        let pk0 = [0u8; 32];
        all.push(rec(pk0, 100, [0u8; 32], 1, shards));
        chunk2.push(rec(pk0, 100, [0u8; 32], 1, shards));
        all.push(rec(pk0, 100, [0u8; 32], 2, shards));
        chunk1.push(rec(pk0, 100, [0u8; 32], 2, shards));

        // Shuffle chunks to prove sorting happens per shard.
        chunk1.reverse();
        chunk2.reverse();
        writer.write_chunk(0, &mut chunk1).unwrap();
        writer.write_chunk(1, &mut chunk2).unwrap();
        assert!(chunk1.is_empty() && chunk2.is_empty());

        let mut total = 0u64;
        let mut all_written = Vec::new();
        for shard in 0..shards {
            let meta = merge_shard(&run_dir, &out_dir, shard).unwrap();
            let (schema, records) = read_all(&out_dir.join(shard_file_name(shard)));
            assert_eq!(schema.fields().len(), 10);
            assert_eq!(schema.field(0).data_type(), &DataType::FixedSizeBinary(32));
            assert_eq!(schema.field(1).data_type(), &DataType::FixedSizeBinary(64));
            assert_eq!(schema.field(2).data_type(), &DataType::FixedSizeBinary(32));
            assert_eq!(schema.field(3).data_type(), &DataType::UInt8);
            assert_eq!(schema.field(4).data_type(), &DataType::FixedSizeBinary(32));
            assert_eq!(schema.field(5).data_type(), &DataType::UInt32);
            assert_eq!(schema.field(6).data_type(), &DataType::UInt32);
            assert_eq!(schema.field(7).data_type(), &DataType::Int64);
            assert_eq!(schema.field(8).data_type(), &DataType::Boolean);
            assert_eq!(schema.field(9).data_type(), &DataType::UInt16);
            for f in schema.fields() {
                assert!(!f.is_nullable());
            }

            let mut expected: Vec<Record> =
                all.iter().copied().filter(|r| r.shard == shard).collect();
            expected.sort_by(|a, b| a.cmp_by_spec(b));
            assert_eq!(records, expected, "shard {shard} contents/order mismatch");
            for r in &records {
                assert_eq!(r.shard, shard);
            }
            // Sorted by (pubkey, height, txid, input_index).
            for w in records.windows(2) {
                assert!(w[0].sort_key() <= w[1].sort_key());
            }

            // Metadata checks.
            assert_eq!(meta.record_count, records.len() as u64);
            let mut per_key: BTreeMap<[u8; 32], u64> = BTreeMap::new();
            for r in &records {
                *per_key.entry(r.pubkey).or_insert(0) += 1;
            }
            assert_eq!(meta.unique_pubkey_count, per_key.len() as u64);
            let mut hist: BTreeMap<u64, u64> = BTreeMap::new();
            for n in per_key.values() {
                *hist.entry(*n).or_insert(0) += 1;
            }
            assert_eq!(meta.signatures_per_key_histogram, hist);
            assert_eq!(meta.height_min, records.iter().map(|r| r.height).min());
            assert_eq!(meta.height_max, records.iter().map(|r| r.height).max());

            // Meta JSON round-trip.
            let meta_json: ShardMeta =
                serde_json::from_slice(&fs::read(out_dir.join(meta_file_name(shard))).unwrap())
                    .unwrap();
            assert_eq!(meta_json, meta);
            total += records.len() as u64;
            all_written.extend(records);
        }
        assert_eq!(total, all.len() as u64);
        assert_eq!(all_written.len(), all.len());
    }

    #[test]
    fn empty_shard_yields_valid_empty_parquet_and_meta() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("out");
        prepare_out_dir(&out_dir).unwrap();
        let run_dir = out_dir.join(RUN_DIR_NAME);
        let _writer = RunWriter::new(&run_dir).unwrap();
        let meta = merge_shard(&run_dir, &out_dir, 3).unwrap();
        assert_eq!(meta.record_count, 0);
        assert_eq!(meta.unique_pubkey_count, 0);
        assert_eq!(meta.height_min, None);
        assert_eq!(meta.height_max, None);
        assert!(meta.signatures_per_key_histogram.is_empty());
        let (schema, records) = read_all(&out_dir.join(shard_file_name(3)));
        assert_eq!(schema.fields().len(), 10);
        assert!(records.is_empty());
        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(out_dir.join(meta_file_name(3))).unwrap()).unwrap();
        assert_eq!(json["record_count"], 0);
        assert!(json["height_min"].is_null());
        assert_eq!(json["signatures_per_key_histogram"], serde_json::json!({}));
    }

    #[test]
    fn prepare_out_dir_removes_stale_outputs_but_keeps_foreign_files() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path();
        fs::write(out_dir.join("shard_00.parquet"), b"old").unwrap();
        fs::write(out_dir.join("shard_07.meta.json"), b"old").unwrap();
        fs::write(out_dir.join("shard_03.parquet.tmp"), b"old").unwrap();
        fs::create_dir_all(out_dir.join(RUN_DIR_NAME)).unwrap();
        fs::write(out_dir.join(RUN_DIR_NAME).join("s00_000000.run"), b"old").unwrap();
        fs::write(out_dir.join("notes.txt"), b"keep").unwrap();
        fs::write(out_dir.join("shard_00.parquet.bak"), b"keep").unwrap();

        prepare_out_dir(out_dir).unwrap();
        assert!(!out_dir.join("shard_00.parquet").exists());
        assert!(!out_dir.join("shard_07.meta.json").exists());
        assert!(!out_dir.join("shard_03.parquet.tmp").exists());
        assert!(!out_dir.join(RUN_DIR_NAME).exists());
        assert!(out_dir.join("notes.txt").exists());
        assert!(out_dir.join("shard_00.parquet.bak").exists());
    }
}
