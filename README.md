# taproot-audit

Read-only extraction and verification of Taproot (P2TR) **key-path Schnorr
signatures** from Bitcoin blocks, written to public-key-grouped Parquet shards
for later statistical nonce analysis. The optional `taproot-fastcheck`
recovery mode reproduces the single-signature and nonce-reuse checks from
arXiv:2612.18307v1 and appends verified key recoveries to a local JSONL file.
`taproot-lattice` is an independent Rust implementation of zero-suffix and
fixed common-suffix HNP methods from arXiv:2612.18307v1, Section III-C, for
Taproot key-path signatures. Its evaluation in this workspace uses synthetic
data. See
[Verification status](#verification-status) for the scope of the results and
[`docs/paper-comparison.md`](docs/paper-comparison.md) for the row-by-row
comparison with the paper and the remaining limitations.

The crate builds four binaries:

- `taproot-scan` — scans a block range through a local `bitcoind` JSON-RPC
  endpoint **or** offline from Bitcoin Core `blk*.dat` files, verifies every
  extracted signature with BIP340, and writes the shards.
- `taproot-fastcheck` — re-streams written shards and independently re-verifies
  every stored signature plus ordering, shard assignment, and metadata. With
  `--out-jsonl`, it additionally runs offline weak-nonce checks and writes
  verified private-key findings to append-only JSONL.
- `taproot-lattice` — analyzes key-path-only records for zero-suffix and fixed
  common-suffix nonces, reduces the HNP lattice with a portable fixed-point BKZ
  implementation, and writes only curve-verified recoveries to local JSONL.
- `taproot-filter` — reads every Parquet shard, asks the local node which
  x-only keys currently have unspent P2TR outputs, and writes new shards
  containing only records for those funded keys. The original shards are never
  modified.

The scanner and filter are strictly read-only: they never create or broadcast
transactions and never sign. RPC modes make network connections only to the
`--bitcoind-url` you supply; `--blk-dir`, fastcheck, and lattice modes are fully
offline. Recovery modes write recovered private keys to a local file and never
publish them.

## Build

Requires a Rust toolchain with Cargo (edition 2021). Dependencies are pinned in
`Cargo.lock`: `bitcoin` 0.32, `bitcoincore-rpc` 0.19, `arrow`/`parquet` 57,
`redb` 5, `rayon`, `clap`, `serde`/`serde_json`, `sha2`, `hex`, `anyhow`,
`log`/`env_logger`, `chrono`, `tempfile`, `k256` 0.13, `secp256k1` 0.29,
`num-bigint`, `num-integer`, and `num-traits`.

```sh
cargo build --release
# binaries:
#   target/release/taproot-scan
#   target/release/taproot-fastcheck
#   target/release/taproot-lattice
#   target/release/taproot-filter
```

## Usage

### RPC mode (local bitcoind)

```sh
taproot-scan \
  --bitcoind-url http://127.0.0.1:8332 \
  --rpc-user <user> --rpc-pass <pass> \
  --start-height 0 --end-height 962840 \
  --out-dir ./out/parquet --shards 20
```

- `--bitcoind-url` defaults to `http://127.0.0.1:8332` when omitted.
- `--rpc-user` / `--rpc-pass` can also be supplied via `TAPROOT_RPC_USER` /
  `TAPROOT_RPC_PASS`.
- `--start-height` defaults to `0`; `--end-height` defaults to `962840` (both
  inclusive).
- `--out-dir` defaults to `./out/parquet`; `--shards` defaults to `20`.
- `--threads N` sets RPC worker threads (default: all available cores).
- `--chunk-blocks N` sets how many blocks are fetched/extracted per chunk
  (default `1000`). Memory use is bounded by one chunk of records.
- `--rpc-timeout-secs` (default `600`) and `--rpc-retries` (default `6`) control
  the per-request socket timeout and retry attempts with exponential backoff.
- `--allow-partial` scans up to the node tip instead of failing when the tip is
  below `--end-height`.

At startup `taproot-scan` calls `getblockchaininfo`:

- If the node tip is below `--end-height` it fails unless `--allow-partial` is
  given. `--start-height` above the effective tip is always an error.
- If the node is pruned and `--start-height` is below `pruneheight`, it fails
  (use an archival node or `--blk-dir`).
- A non-`main` chain or `initialblockdownload=true` produces warnings only.

### Offline `blk-dir` mode

```sh
taproot-scan \
  --blk-dir /path/to/bitcoin/blocks \
  --start-height 0 --end-height 962840 \
  --out-dir ./out/parquet --shards 20
```

- `--blk-dir` must point to a directory containing `blk*.dat` files with
  complete block records (see [Offline `--blk-dir` mode](#offline---blk-dir-mode)).
- `--utxo-db PATH` overrides the temporary UTXO index path (default
  `<out-dir>/.utxo-index.redb`).
- `--keep-utxo-db` keeps the index database after a successful scan. Otherwise
  it is deleted on success. Any existing database at the path is always removed
  and rebuilt at startup (including when `--keep-utxo-db` was used previously).
  On error the database is left in place for debugging; the next run recreates
  it.
- `--rpc-user` / `--rpc-pass` are ignored (with a warning) in this mode.
- `--threads` and `--rpc-timeout-secs` / `--rpc-retries` only affect RPC mode;
  blk-dir extraction is sequential.
- `--allow-partial` scans up to the highest available block when
  `--end-height` exceeds it. If `--start-height` is above the available tip the
  run still fails. A missing genesis block or incomplete chain history is always
  an error, regardless of `--allow-partial`.

### Output, logs, and summary

- Logs go to **stderr** via `env_logger` (default filter `info`; override with
  `RUST_LOG`, e.g. `RUST_LOG=debug`). Progress is logged every 1000 blocks (in
  blk-dir mode every 1000 heights from genesis, with phase `utxo-replay` before
  `--start-height` and `scan` at/after it).
- The final summary goes to **stdout**, including the extracted record count.
  The format is:

  ```text
  === taproot-scan summary ===
  heights:              <start>..=<end> (<blocks> blocks scanned)
  shards:               <shards> -> <out-dir>
  extracted records:    <N> (verified BIP340 key-path signatures)
  unique pubkeys:       <U>
  record height range:  <lo>..=<hi>
  non-coinbase txs:     <txs> (<inputs> inputs)
  P2TR inputs:          <p2tr> (<records> key-path records, <script_path> script-path skipped, <invalid> invalid signatures, <malformed> malformed)
  max signatures/key:   <max>
  elapsed:              <seconds>s
  ```

  `<N>` is whatever the scan actually extracted; see
  [Verification status](#verification-status) — no full mainnet scan has been
  run in this workspace.
- Reruns into the same `--out-dir` are idempotent: before scanning, only files
  this tool owns are removed (`shard_*.parquet`, `shard_*.meta.json`,
  `shard_*.parquet.tmp`, `shard_*.meta.json.tmp`, `*.run`, and the `.runs`
  directory). Other files in the directory are left alone. All `--shards` shard
  files are written, including empty ones, so changing `--shards` between runs
  does not leave stale shards behind.

## Funded-key filtering (`taproot-filter`)

`taproot-filter` keeps only records whose x-only public key currently has at
least one **confirmed unspent P2TR output** in the node's UTXO set. It reads
all input shards, queries the RPC node, and writes filtered `shard_XX.parquet`
plus matching `shard_XX.meta.json` files to a separate directory. Original
input files are never overwritten; `--out-dir` must differ from `--in`.

Windows `cmd.exe` example (single logical command; `^` continues the line):

```bat
D:\taproot-audit-build\release\taproot-filter.exe ^
  --in D:\taproot-audit-build\out\parquet ^
  --out-dir D:\taproot-audit-build\out\parquet-funded ^
  --bitcoind-url http://127.0.0.1:8332 ^
  --rpc-user bitcoin --rpc-pass bitcoin ^
  --threads 12
```

How the UTXO check works:

- `--method auto` (default) uses `scantxoutset "start"` with one
  `rawtr(<x-only key>)` descriptor per distinct candidate key when the input
  has at most `--auto-rpc-max-keys` keys (default `100000`). If that call
  fails, it logs a warning and falls back to block replay.
- For larger corpora (the full scan has about 31 million distinct keys), auto
  mode uses **raw-block RPC replay** from Taproot activation height `709632`
  (on mainnet) through the current node tip. It fetches `getblock <hash> 0`
  and tracks only P2TR outpoints whose output key is in the candidate set:
  outputs are added with their satoshi value, all non-coinbase inputs are
  removed, and the final map is the current unspent target set with per-key
  balances. This needs full block data from activation (not a pruned node past
  `709632`) and takes roughly a scan-sized RPC pass over the Taproot range.
- `--method rpc` forces `scantxoutset`; `--method replay` forces block replay.
  `--start-height N` overrides the replay start height (only for custom chains
  or snapshots; on mainnet lowering/changing it can miss earlier outputs).
- `--chunk-blocks N` (default `200`) bounds replay memory per parallel fetch
  batch. `--threads N` sets worker threads; omit it for all available cores
  (on a Ryzen 5 5600X use `--threads 12`, never `0`).
- The initial key pass reads only the Parquet `pubkey` column, builds a sorted
  unique key vector, then the final pass streams Arrow batches through
  `filter_record_batch`, preserving row order, all columns, and schema.
- Confirmed UTXO set only: mempool/unconfirmed outputs are not counted.
  Multiple unspent outputs for one key keep all records for that key. A funded
  key with zero records in the input cannot appear in the input-derived
  filtered shards.

The filter prints aggregate counts (input records, unique keys, funded keys,
funded UTXOs, kept records, non-empty shards), the total funded balance in
BTC, and a per-shard breakdown listing how many distinct funded keys remain in
that input shard and their combined balance in BTC (eight decimal places).
Balances are always displayed in BTC, never satoshis or bits. The report never
prints public keys, addresses, or transaction IDs. Existing non-empty
`--out-dir` is rejected unless `--overwrite` is given; `--overwrite` cleans
only the tool's own shard/meta/tmp files.

## Prevout strategy

BIP341 sighashes commit to every spent prevout (amounts and scriptPubKeys), so
each scanned input needs its prevout. Three approaches were considered:

| Option | Mechanism | Trade-offs |
| --- | --- | --- |
| (a) `getblock <hash> 3` | Verbosity-3 block JSON includes `vin[].prevout` (value + `scriptPubKey`) for every input. | No `txindex`, no extra RPC calls, no local UTXO index. Requires a node that supports verbosity 3 and has the block data (not pruned past the range). |
| (b) `txindex=1` + `getrawtransaction <txid> 2` | Resolve each prevout transaction by txid. | Needs `txindex=1` and one or more extra RPCs per input; slower and couples the scan to node indexing. |
| (c) `blk*.dat` + own UTXO index | Replay the chain from genesis, building a UTXO set locally. | No node needed and no extra indices, but requires the complete chain from genesis and a local on-disk database. |

**Chosen for RPC mode: option (a), `getblock <hash> 3`.** Verbosity 3 carries
every prevout inline with the block, so each height needs only `getblockhash`
and `getblock`; there is no dependency on `txindex` or a separate UTXO index,
and there is no per-input RPC fan-out. The raw transaction is reconstructed
from `tx[].hex` with the `bitcoin` crate and checked against the JSON metadata
(txid, input count, each input's prevout txid/vout), and prevout amounts are
parsed exactly from the JSON decimal text (no floating point).

**Option (c) is implemented for `--blk-dir` mode** (see below), because raw
block files do not contain prevout data. Option (b) is not implemented.

## Extraction semantics

For every non-coinbase transaction in the requested height range, each input
whose spent prevout has a P2TR scriptPubKey (exactly 34 bytes: `OP_1 PUSH32
<x-only key>`) is classified and processed:

1. **Witness classification (BIP341 annex rules).** If the witness has at least
   two elements and the last starts with `0x50`, that element is the annex and
   is removed. Of the remaining elements: one element is a key-path spend; two
   or more is a script-path spend; zero is empty.
2. **Signature parsing.** A 64-byte signature has `sighash_type = 0x00`
   (`SIGHASH_DEFAULT`). A 65-byte signature's last byte is the sighash type and
   must be a valid consensus `TapSighashType` (`0x00`, `0x01`, `0x02`, `0x03`,
   `0x81`, `0x82`, `0x83`). Any other length or invalid type is malformed.
   `sig` is the first 64 bytes.
3. **BIP341 sighash.** `sighash_e` is computed with the `bitcoin` crate
   (`SighashCache::taproot_signature_hash`, `Prevouts::All`, `TapSighashTag`,
   annex included when present) for the input's sighash type.
4. **BIP340 verification.** Each signature is verified against the x-only
   output key from the prevout scriptPubKey and the sighash digest using
   libsecp256k1's `verify_schnorr` (`sG = R + eQ` with `R.x = sig[0..32]`,
   even `R.y`, `e` the BIP340 challenge derived from `R.x`, `Q.x`, and the
   sighash message). Only signatures that pass are emitted.

Outcomes that are not emitted as records:

- **Script-path spends** are skipped and counted (`script_path`), logged at
  `debug` with target `taproot_audit::invalid`.
- **Invalid signatures** (failed BIP340 verification or sighash computation
  error) and **malformed inputs** (empty witness, bad signature length, invalid
  sighash byte) are counted and logged at `warn` with target
  `taproot_audit::invalid` (including txid, input index, and height). They never
  reach the shards. Coinbase transactions are skipped without counting.

### Deviations and clarifications

- **`is_keypath` / script-path rows.** The task wording says `is_keypath` is
  true when the witness has one element and false when it has more than one.
  In this implementation script-path spends are **not written to shards at
  all** (they are counted in `script_path`), because the prevout output key is
  not the script-path signing key and such rows have no valid key-path
  signature. Annex-bearing key-path spends (`[sig, annex]`, two witness
  elements) are still BIP341 key-path spends and are emitted with
  `is_keypath = true`. Consequently every row in the shards has
  `is_keypath = true`.
- **`sighash_e` naming.** The stored 32-byte `sighash_e` is the BIP341
  `TapSighash` message digest for the spend (the value the task calls
  `sighash_e`), not the reduced BIP340 challenge scalar `e`; the challenge is
  derived internally during verification from `R.x`, `Q.x`, and this digest.
- **`txid` byte order.** Stored as raw 32-byte internal order
  (`Txid::to_byte_array()`), which is the reverse of the conventional
  block-explorer hex display. `pubkey` is stored as raw x-only bytes.
- **Binary column types.** `Binary[32]` / `Binary[64]` are Arrow/Parquet
  `FixedSizeBinary(32)` / `FixedSizeBinary(64)` columns; all fields are
  non-nullable.
- **RPC node requirement.** `getblock ... 3` verbosity requires Bitcoin Core
  25.0 or newer (and the node must not have pruned blocks in the requested
  range).

## Output format

### Sharding

The shard for a record is deterministic and stable across processes and
platforms:

```text
shard = u64::from_be_bytes(SHA-256(pubkey)[0..8]) % shards
```

Files are named `shard_{shard:02}.parquet` and `shard_{shard:02}.meta.json`
(minimum two digits; shard indices `0..shards`). All shards are written even if
empty.

### Parquet schema

Each shard is sorted by `(pubkey, height, txid, input_index)` using raw byte
order for `pubkey` and `txid`, and compressed with Zstandard.

| Column | Arrow/Parquet type | Meaning |
| --- | --- | --- |
| `pubkey` | `FixedSizeBinary(32)` | x-only Taproot output key from the spent prevout's scriptPubKey. |
| `sig` | `FixedSizeBinary(64)` | BIP340 signature bytes (`R.x \|\| s`); first 64 bytes of the witness signature. |
| `sighash_e` | `FixedSizeBinary(32)` | BIP341 key-path sighash digest (the signed message). |
| `sighash_type` | `UInt8` | `0x00` for a 64-byte signature, otherwise the 65th witness byte. |
| `txid` | `FixedSizeBinary(32)` | Transaction id in internal byte order. |
| `input_index` | `UInt32` | Index of the input in the transaction. |
| `height` | `UInt32` | Block height containing the transaction. |
| `block_time` | `Int64` | Block header timestamp (Unix seconds). |
| `is_keypath` | `Boolean` | `true` for emitted key-path records (see deviations). |
| `shard` | `UInt16` | Shard index computed from `pubkey`. |

### Shard metadata

`shard_XX.meta.json` contains:

```json
{
  "shard": 0,
  "record_count": 0,
  "unique_pubkey_count": 0,
  "height_min": null,
  "height_max": null,
  "signatures_per_key_histogram": {}
}
```

- `record_count` — verified records in the shard.
- `unique_pubkey_count` — distinct public keys in the shard.
- `height_min` / `height_max` — block-height range (both `null` for an empty
  shard).
- `signatures_per_key_histogram` — maps `n` (as a JSON object key) to the
  number of public keys that have exactly `n` verified signatures in this
  shard.

Parquet files and metadata are written to temporary files and renamed into
place.

### Chunked runs and external merge

For both scan modes, each chunk's records are sorted by
`(shard, pubkey, height, txid, input_index)` and appended as one fixed
180-byte-record run file per shard under `<out-dir>/.runs`. This keeps memory
bounded to one chunk regardless of chain length. After the scan, each shard's
run files are k-way merged into its final Parquet file (65,536-row Arrow
batches) and metadata, and `.runs` is removed. An internal consistency check
fails the run if the merged record count differs from the extraction count.

## Offline `--blk-dir` mode

The offline scanner works in two passes over `blk*.dat` files.

**Pass 1 — header index and active chain.**

- Files matching `blk*.dat` in `--blk-dir` are processed in sorted name order.
  Keep `xor.dat` alongside them when copying a Bitcoin Core blocks directory
  that uses XOR obfuscation. Both passes read it automatically.
  Each record is framed by a 4-byte network magic and a 4-byte little-endian
  size. Only the 80-byte header is read; block bodies are skipped by seeking.
- The network (mainnet, testnet, testnet4, signet, or regtest) is detected from
  the magic; mixed networks or unrecognized magic are errors. Zero-filled
  trailing space in preallocated files is tolerated. Truncated records,
  truncated headers/sizes, and sizes smaller than a header are errors.
- Every header's proof of work is checked against its own claimed target
  (`header.target().is_met_by(hash)`); headers that fail are warned about and
  ignored, and duplicate block hashes are skipped.
- The active chain is the valid header chain rooted at the known genesis block
  for the detected network with the greatest cumulative work
  (`header.work()` summed from genesis). The genesis block must be present and
  its header must equal the known network genesis. Headers not connected to
  genesis (or in a cycle) are ignored; ties in cumulative work keep the first
  header seen.

**Pass 2 — chain replay and UTXO index.**

- The active chain is replayed from height `0` through the effective end height
  (so `--start-height` only controls when records start being extracted, not
  how much history is replayed).
- Every block is decoded and checked against the indexed block hash, header
  time, and its transaction merkle root; the first transaction must be a
  coinbase and no other transaction may be a coinbase.
- A `redb` table holds the UTXO set while replaying: keys are 36 bytes
  (`txid` internal bytes `|| vout` little-endian `u32`), values are
  `value` (little-endian `u64` satoshis) `|| scriptPubKey` bytes. Outputs that
  are `OP_RETURN` or whose script exceeds 10,000 bytes are not indexed (they
  are treated as unspendable). Inputs are removed and outputs inserted per
  transaction, so intra-block spends and spends of earlier transactions in the
  same block work. A spend of an outpoint missing from the index is a fatal
  error.
- For non-coinbase inputs at heights `>= --start-height`, prevouts are read
  from the index and processed with the same extraction/verification code as
  RPC mode.
- The redb cache is capped at 256 MiB. One write transaction is committed
  durably per `--chunk-blocks` height chunk; run files are written per chunk
  as well. The index database is removed after a successful scan unless
  `--keep-utxo-db` is passed.

**Requirements and trust assumptions for `--blk-dir`:**

- A complete, non-pruned chain from the network genesis must be present in the
  `blk*.dat` files, with full block bodies in the files. An incomplete chain
  fails (missing genesis, missing headers, or missing prevouts).
- The scanner verifies header proof of work, header-chain linkage, the genesis
  header, block hashes, merkle roots, coinbase placement, prevout availability,
  and BIP340 signatures. It does **not** implement full consensus validation
  (difficulty retarget rules, timestamp rules, witness commitments, script
  consensus rules, etc.); it trusts the local Core block files as a data
  source. Use block files from a node you trust or that you have validated
  yourself.
- `--blk-dir` mode does not read `chainstate/`; forks are resolved solely by
  the cumulative-work rule above.
- A full mainnet replay must walk all blocks from genesis and maintain a large
  on-disk UTXO database, so expect substantial time and disk I/O.

## Re-verifying output: `taproot-fastcheck`

```sh
taproot-fastcheck --in-dir ./out/parquet
taproot-fastcheck --in-dir ./out/parquet --shards 20 --threads 8
taproot-fastcheck --in-dir ./out/parquet --no-meta
```

- `--in-dir` (alias `--dir`) defaults to `./out/parquet`.
- `--shards` expects shards `0..N`; when omitted the shard count is
  auto-detected from `shard_*.parquet` (discovery requires contiguous indices
  starting at 0). An explicit count rejects extra shards.
- `--threads` sets verifier threads (default: all cores). Workers share
  signature verification across shards and within large batches.
- `--no-meta` skips comparison against `shard_XX.meta.json`.

For every shard, fastcheck validates the exact schema (field names, types,
non-nullability), stored binary lengths, recomputes every BIP340 verification
from the stored `pubkey`, `sig`, and `sighash_e`, checks that rows are sorted by
`(pubkey, height, txid, input_index)`, checks that each row's `shard` column and
the file it lives in match the SHA-256 shard rule, and (unless `--no-meta`)
recomputes and compares record count, unique key count, height range, and
per-key histogram against `shard_XX.meta.json`. Rows with `is_keypath = false`
are tallied in `ShardReport::non_keypath` but do not by themselves fail
verification.

Exit codes: `0` all checks passed, `1` verification failures (invalid
signature, sort violation, shard mismatch, metadata issue, missing/invalid
shard), `2` fatal error (e.g. unreadable directory).

### Weak-nonce analysis (`--out-jsonl`)

Passing `--out-jsonl` switches `taproot-fastcheck` from pure verification to
offline weak-nonce analysis. The input is still the existing shard output; the
analysis never contacts a node or creates a transaction.

```sh
# Full analysis (default 32-bit small-nonce search).
taproot-fastcheck --in ./out/parquet --out-jsonl ./out/findings.jsonl

# One file, bounded input and worker count.
taproot-fastcheck \
  --in ./out/parquet/shard_00.parquet \
  --out-jsonl ./out/findings.jsonl \
  --threads 8 --limit 1000000

# Fast pass without the expensive small-k enumeration.
taproot-fastcheck --in ./out/parquet \
  --out-jsonl ./out/findings.jsonl --small-k-mode off
```

Options:

- `--in PATH` — one Parquet file or a directory containing
  `shard_*.parquet`. When omitted, the verification `--in-dir` value is used.
- `--out-jsonl PATH` — append-only output. Parent directories are created;
  on Unix the file is set to mode `0600`. **It contains recovered private
  keys: keep it local and never publish it.**
- `--limit N` — analyze at most `N` key-path records (across the whole input).
- `--threads N` — worker threads; omit for all available cores.
- `--small-k-bits BITS` — search raw nonces `k < 2^BITS` (default `32`).
- `--small-k-mode auto|off|bsgs|bloom` — `auto` (default) estimates the work
  of both strategies and picks the cheaper one; `bsgs` is intended for
  small/debug inputs and is capped at 2,000,000 signatures; `off` disables the
  search.
- `--no-verify-signatures` — skip the independent BIP340 pre-check. Not
  recommended; every emitted finding is still checked against its recovered
  private key.
- `--no-pubkey-nonce` — skip the low-priority `k=Q_x` / `k=Q_y` checks.
- `--edge-sort-chunk N` — edge records per external-sort run (default
  `1,000,000`).

Only rows with `is_keypath == true` are read. The shard field named
`sighash_e` is the BIP341 message digest `m`; recovery computes

```text
e = int(tagged_hash("BIP0340/challenge", R_x || Q_x || m)) mod n
s = k + e*d mod n
```

and uses the BIP340 even-Y representative throughout.

#### Checks

- **`k=H(m)`** — tests four message hypotheses: `k=m`, `k=SHA256(m)`,
  `k=e`, and `k=SHA256(e)`. A match recovers `d = (s-k)/e`.
- **`k=d_suspect`** — detects `R = Q` (`k=d`) and emits the recovered
  `d = s/(1+e)` after checking `dG == Q`.
- **`small_k`** — searches raw `k < 2^bits` against `R_x`. A published `R_x`
  is symmetric under `k -> n-k`, so both parities are valid raw candidates;
  the hit is normalized to the even-Y effective nonce before recovering `d`.
- **`k=Q_x` / `k=Q_y`** — tests the canonical (even-Y) public-key coordinates
  as nonces. These are low-priority checks and can be disabled.
- **`cycle_reuse`** — builds the bipartite nonce-reuse graph whose edges are
  `Q -- R_x` signatures. A 2-cycle is two parallel edges (the same key reused
  one nonce); two keys sharing two nonces form a 4-cycle. One nonce shared by
  two keys without any other edge is underdetermined and produces no finding.
  Once a component contains a solvable cycle, the square linear system over
  `Z_n` is solved and the known `d`/`k` values are propagated along attached
  paths. Every recovered point and equation is verified before output.

`cycle_length` is the number of edges in the cycle that made the component
solvable (for example `2` for same-key nonce reuse and `4` for two keys with
two shared nonces); keys recovered by path propagation carry the same value.

#### JSONL schema

Each line is one verified finding, with fields in this exact order:

| Field | JSON type | Meaning |
| --- | --- | --- |
| `pubkey` | string | 64 lowercase hex characters, x-only output key. |
| `privkey` | string or null | 64 hex characters, recovered even-Y private scalar. |
| `source` | string | `single_check`, `k=d_suspect`, or `cycle_reuse`. |
| `check_type` | string | `k=H(m)`, `k=d_suspect`, `small_k`, `k=Q_x`, `k=Q_y`, or `cycle_reuse`. |
| `height` | number | Block height of the signature used for the finding. |
| `txid` | string | 64 hex characters in display (big-endian) order. |
| `input_index` | number | Input index in the transaction. |
| `sig` | string | 128 hex characters (`R_x || s`). |
| `sighash_e` | string | 64 hex characters; the BIP341 digest `m` (not the BIP340 challenge `e`). |
| `sighash_type` | number | `0x00` or the 65th witness byte. |
| `cycle_length` | number or null | Cycle edge count for `cycle_reuse`; `null` for single-signature checks. |
| `verified` | boolean | Always `true`; rows that fail any recovery check are dropped. |
| `shard` | number | Shard index from the input row. |
| `found_at_utc` | string | UTC timestamp, e.g. `2026-12-15T17:06:14Z`. |
| `tool_version` | string | `0.1.0`. |

The writer uses one thread, appends each line, and flushes it immediately. It
deduplicates by `(pubkey, check_type)` both within a run and against findings
already present in the output file, so rerunning the same analysis does not
append the same finding twice. Existing lines are never truncated.

A full 32-bit Bloom pass enumerates all `2^32` nonce points and can take a long
time; use `--small-k-mode off` or `--limit` for a quick pass. The Bloom filter
is over the signatures' `R_x` values (`~16` bits per signature), not the
paper's ~5 GiB all-nonce filter; hits are confirmed by the nonce math, so this
inversion has the same result.

Recovery exit codes: `0` analysis completed (even with zero findings), `2`
fatal error such as missing input, bad schema, or unwritable output. Pure
verification keeps the `0`/`1`/`2` codes documented above.

## Fixed-suffix lattice analysis: `taproot-lattice`

`taproot-lattice` reads the same Parquet shards, considers only
`is_keypath == true` records, and tests fixed low-bit nonce suffix hypotheses

```text
k = 2^b * k' + c,   0 <= k' < B = 2^(256-b)
s = k + e*d (mod n)
e = int(tagged_hash("BIP0340/challenge", R_x || Q_x || sighash_e)) mod n
```

`c = 0` is a zero suffix. A nonzero `c < 2^b` is a common suffix: the low `b`
bits of the effective signing nonce `k = s - e*d mod n` are fixed to the
binary pattern `c`. By default the binary scans zero suffix widths 6, 7, and 8
(`--bias-bits 6,7,8`) plus the 6-bit common suffix `000001`
(`--bias-suffix 000001`). The common-suffix shift is applied before the lattice
reduction:

```text
(s - c) * 2^(-b) = k' + (e * 2^(-b)) * d (mod n)
```

Every key-path row is verified as a BIP340 signature before it can enter an
analysis; invalid rows are counted in `invalid key-path rows` and never
analyzed. Records for a public key are sorted by `(height, txid, input_index)`
within that key's group. The paper does not prescribe this within-block order;
it is this implementation's deterministic choice.

When several shard files contain records for the same public key, a first pass
identifies those keys and the main pass pools all of their records across the
files. Keys that are already one contiguous run stay streaming, so memory is
bounded by the pooled keys rather than the whole corpus. A single input file is
assumed to keep each key's key-path records contiguous; with multiple files,
non-contiguous runs within any file are also detected. Produce sorted shards or
split the history across files if that assumption does not hold. The sample threshold is

```text
m = ceil(log2(n) / (b - x_calib))
```

where `n` is the curve order. The default calibration follows the paper's
`x = b_min - log2(n) / m_min` with `b_min = 6` and `m_min = 52`
(`x ≈ 1.076923`), so the defaults `--bias-bits 6,7,8` give
`m = 52, 44, 37`. The calibration is curve- and bias-class-specific and should
not be reused unchanged for another curve or bias shape. Zero-suffix widths
that need the same `m` are collapsed to the smallest width, because a zero
suffix of `b` bits also covers every nonce with more than `b` zero bits.
Keys with fewer than the smallest requested `m` across all selected patterns
are skipped.

`--bias-suffix` accepts comma-separated binary strings; the string length is
the suffix width and the digits are its value (for example `000001` means
`b = 6, c = 1`). Passing `--bias-suffix 000000` disables the extra nonzero
common-suffix scan (the all-zero pattern is already handled by `--bias-bits`).
Every nonzero common suffix adds an independent canonical lattice attack per
window and increases runtime proportionally.

```sh
# Analyze a directory of shards.
taproot-lattice \
  --in ./out/parquet \
  --out-jsonl ./out/found_lattice.jsonl \
  --bias-bits 6,7,8 \
  --bias-suffix 000001 \
  --bkz-block-size 20 \
  --stepping true \
  --threads 8 \
  --checkpoint ./progress.json

# Resume an interrupted run, appending to the existing JSONL.
taproot-lattice --in ./out/parquet --out-jsonl ./out/found_lattice.jsonl \
  --checkpoint ./progress.json --resume

# Attack only signatures 0..m and disable additional windows.
taproot-lattice --in ./out/parquet/shard_07.parquet \
  --out-jsonl ./out/found_lattice_07.jsonl --stepping false --bias-bits 8

# Show every window, BKZ tour, and vector insertion (no environment variables).
taproot-lattice --in ./out/parquet/shard_07.parquet \
  --out-jsonl ./out/found_lattice_07.jsonl \
  --checkpoint ./lattice-progress-07.json --threads 12 --log-level debug
```

### Logging and live progress

`taproot-lattice` writes logs to stderr and keeps recovered private keys out of
the log (key lines show only the first 8 bytes of the public key in hex). Use
`--log-level error|warn|info|debug|trace` to select verbosity; the default is
`info`. This works directly in Windows `cmd.exe` without environment variables.

- `info`: startup plan (input paths, shard count, zero/common suffix schedules,
  thresholds, BKZ parameters, thread count), each key's attack start/done and
  `FOUND` line, each lattice model attempt (pattern, `m`, window count, lattice
  dimension `m+1`, `x_bits`, BKZ parameters), 10-second per-model progress, and
  5-second aggregate progress.
- `debug`: adds shard names, batch start/done, per-key result summaries, every
  window attack/result and candidate rejection count, LLL statistics, each BKZ
  tour (changed/insertions/enumerations/nodes/GSO bit span), vector insertions
  with timings, and backend candidate counts.
- `trace`: adds each individual BKZ block enumeration with node count and hit
  marker.

The final aggregate summary is still printed to stdout after the scan.

Section III-E partitions each key's history into the disjoint windows
`[0,m), [m,2m), ...`. With `--stepping true` (the default), this
implementation uses exactly those windows and does not attack a trailing
partial window. With `--stepping false`, it processes `[0,m)` only. A key's
windows are processed sequentially, and Rayon parallelism is across public
keys. The hidden `--max-windows` option is retained only for command-line
compatibility and is ignored; the paper does not cap the partition.

For external sharding, run one process per shard with a single shard as `--in`,
and give every machine its own `--out-jsonl` (for example
`found_lattice_07.jsonl`) and `--checkpoint`. Those files must never be shared
between concurrent processes.

The reduction backend is pure Rust (`num-bigint`): a fixed-point Gram–Schmidt
with 768 fractional bits, incremental LLL/BKZ with block size 20, and exact
candidate rows. It does not need GMP, fplll, or an external process, so it builds on
Windows/MSVC and Linux. The basis follows the paper's appendix: `a_0` is
eliminated, the first sample is removed (dimension `m + 1`), and the canonical
model centers every sample, including the reference, by shifting each `a_i` by
`-B/2` before elimination. The reference marker is therefore the centered
`k_0`, not the uncentered hidden value. The embedding uses
`tau = ceil(B/(2*sqrt(3)))`. A unit test reconstructs the exact target vector
from the public samples and checks that all error components and the marker
are present in the generated basis. The paper's rational `B/n` marker is cleared by
multiplying all columns by `scale = floor(n/B)`, which makes the marker the
integer 1 at the paper's solution scale. Every extracted scalar is checked with
`dG == Q`; candidates that fail are counted as false positives and are never
written. Recovered keys are normalized to the even-Y BIP340 representative.

The canonical zero-suffix model uses `k = 2^b * k'` with `0 <= k' < B`.
BIP340 normalizes the nonce point to even Y, so a raw zero-suffix nonce can
appear as `-2^b * k'` in the signing equation. A second signed model covers
`-B < k' < B` with no centering and `tau = ceil(B/sqrt(3))`. It matches the
paper's symmetric `|k| < B` zero-type construction for normalized signatures;
the paper disables centering for normalized sources because `0 < k < B` is not
guaranteed. The signed interval is already centered, so no shift is applied.
Its variance is four times that of the centered width-`B` interval, costing one
bit of information; it therefore uses the threshold for `b - 1` bits (for
example `m = 66` instead of 52 for `b = 6`). The canonical model is tried first
as a faster path when the positive orientation holds, and the signed model runs
when the pooled history reaches its larger sample threshold.

A nonzero common suffix `c` uses the same canonical `[0, B)` model after
subtracting `c` from each `s_i` before multiplying by `2^(-b)`. Because the
secp256k1 order satisfies `n mod 2^6 = 1`, negating a raw 6-bit zero-suffix
nonce maps it to the effective suffix `000001`; the default common-suffix scan
therefore also directly targets that orientation at the canonical `m = 52`
threshold, while the zero-suffix signed model continues to cover both
orientations together when enough signatures are available. For a nonzero
suffix, a normalized negative raw nonce maps to effective residue
`(n - c) mod 2^b`; for `000001` at six bits this is `000000`, already covered
by `--bias-bits 6`. Other requested common patterns apply to the effective
signing nonce exactly and can be combined explicitly in `--bias-suffix`.

One difference remains in the reduction itself: this is a fixed-point,
incremental implementation with configurable tours and an enumeration-node
cap, whereas the paper's exact BKZ parameters and success probability are not
fully specified. The thresholds and recovery results here are therefore
empirical for this backend, not a bit-for-bit reproduction of the paper's
reduction schedule.

### JSONL schema

One line per verified key, fields in this exact order:

| Field | JSON type | Meaning |
| --- | --- | --- |
| `pubkey` | string | 64 hex characters, x-only output key. |
| `privkey` | string | 64 hex characters, even-Y recovered private scalar. |
| `bias_bits` | number | Characterized suffix width `b` for the recovered pattern. |
| `bias_type` | string | `zero_suffix` for `c = 0`, or `common_suffix` for fixed nonzero low bits. |
| `bias_suffix` | string | Binary fixed suffix of width `bias_bits` (for example `000000` or `000001`). |
| `m` | number | Canonical threshold for the characterized `bias_bits`. The signed fallback may actually use the larger `b-1` threshold; the log's lattice-model line records that window size. |
| `history_signatures` | number | Number of verified key-path signatures in the pooled history. |
| `biased_signatures` | number | For `zero_suffix`, recovered nonces with at least `bias_bits` trailing zeros up to sign; for `common_suffix`, recovered nonces with exact residue equal to `bias_suffix`. |
| `stepping_window_index` | number | Start offset of the disjoint window that recovered the key (0 without stepping). |
| `height_start` | number | Minimum block height among the characterized biased signatures. |
| `height_end` | number | Maximum block height among the characterized biased signatures. |
| `txid_start` | string | First characterized txid, display/big-endian hex. |
| `txid_end` | string | Last characterized txid, display/big-endian hex. |
| `sighash_type` | number | Sighash type of the recovering window's first record. |
| `verified` | boolean | Always `true`. |
| `shard` | number | Input shard index. |
| `found_at_utc` | string | UTC timestamp. |
| `tool_version` | string | `0.1.0`. |

The writer is single-threaded, appends, and flushes every line. It deduplicates
by public key within a run and across resume. On resume, a truncated final line
is removed while every earlier complete line is preserved; a complete final
JSON object that merely lost its newline is terminated and kept. Without
`--resume`, the output file is overwritten. The checkpoint stores the last
processed public key, shard, and counters every 100 processed keys or five
minutes.

Exit code `0` means the scan completed (even with zero findings); exit code `2`
means a fatal input, schema, checkpoint, or output error.

Treat `found_lattice*.jsonl` as secret: it contains private keys. The binary
does not use the network, create transactions, sign, or publish anything.

### Synthetic end-to-end fixture

`examples/synthetic_pipeline.rs` creates deterministic, real P2TR key-path
spends. Each BIP340 signature signs the BIP341 sighash of a synthetic
transaction, is accepted by `extract_transaction`, and is written to Parquet
shards through the normal output writer. The fixture contains five test keys:

| Scenario | Signatures | Nonces | Expected result |
| --- | ---: | --- | --- |
| `one_key_52_b6_canonical` | 52 | all have exactly 6 zero suffix bits | recovered, `b=6`, `m=52`, window `0` |
| `one_key_150_b6_canonical` | 150 | all have exactly 6 zero suffix bits | recovered, `b=6`, `m=52`, window `0`, full history `150` |
| `one_key_150_b8_second_window` | 150 | 37 signatures with 8 zero suffix bits at indices `37..74`; rest ordinary | recovered only with stepping, `b=8`, `m=37`, window `37` |
| `one_key_150_b6_signed` | 150 | all have 6 zero suffix bits with odd-Y `R`, so BIP340 uses negative nonces | recovered through signed fallback, `b=6`, window `0` |
| `one_key_36_short` | 36 | all have exactly 6 zero suffix bits | skipped as shorter than the minimum threshold, no finding |

The fixture can be regenerated and run through verification and lattice
analysis with:

```sh
scripts/run_synthetic_pipeline.sh
python3 scripts/check_synthetic_findings.py \
  out/synthetic-demo/manifest.json \
  out/synthetic-demo/found_lattice.jsonl
```

Measured on this workspace after the reference-centering fix: 538 records in 4
shards; `taproot-fastcheck` reported all 538 signatures valid; `taproot-lattice`
with `--bias-bits 6,7,8 --stepping true --threads 8` recovered all 4 expected
keys in 51.6 s, skipped the 36-signature key, and rejected 437 curve-invalid
candidate scalars. The generated artifacts (including test private keys) are
under `out/synthetic-demo/`.

### Performance benchmarks

`examples/lattice_bench.rs` builds deterministic weak-nonce BIP340 records,
writes them through the normal Parquet writer, and times only `run_lattice`;
fixture generation, Parquet writing, and process startup are excluded. Raw
measurements are in
[`docs/performance/lattice-benchmarks.csv`](docs/performance/lattice-benchmarks.csv)
with host/build metadata in
[`docs/performance/benchmark-environment.json`](docs/performance/benchmark-environment.json).

Regenerate the CSV and all three plots in release mode:

```sh
CARGO_TARGET_DIR=/data/target python3 scripts/run_lattice_benchmarks.py
```

The plotting step needs Pillow (`python3 -m pip install pillow`). The host used
for these numbers has an Intel Xeon L5630 at 2.13 GHz, 16 logical CPUs, and
Linux x86_64; builds are release, with the default paper calibration
(52/44/37 signatures) and BKZ-20 with up to eight tours.

| Workload | Configuration | Measured result |
| --- | --- | --- |
| Worker scaling | 16 keys, 1–16 workers | 73.6 s at 1 worker → 9.6 s at 16 workers (7.65× speed-up, 48% efficiency) |
| Key scaling | 8 workers, 8–100 keys | 6.3 s for 8 keys → 72.9 s for 100 keys (1.27–1.50 keys/s) |
| Window size | 8 keys on 8 workers, median of 3 | 5.45 s at `b=6, m=52`; 3.17 s at `b=7, m=44`; 1.99 s at `b=8, m=37` |

Each of the 19 benchmark runs recovered every generated key with zero invalid
records. Thread and key scaling use one run per point; the window chart uses
the median of three runs and shows the min–max whisker.

![Worker-thread scaling](docs/performance/thread-scaling.png)

![Key-count scaling](docs/performance/key-scaling.png)

![Window-size scaling by bias](docs/performance/window-size.png)

## Verification status

Verified in this workspace:

```sh
cargo test --all-targets            # 103 tests: 96 pass, 7 ignored
cargo test --release --all-targets  # 103 tests: 101 pass, 2 explicit acceptance ignored
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

The two explicit lattice acceptance tests use synthetic signatures:

```sh
cargo test --release --test lattice_recovery \
  recovers_one_hundred_zero_suffix_keys -- --ignored
cargo test --release --test lattice_recovery \
  stepping_finds_an_interior_biased_run_and_non_stepping_misses_it -- --ignored
```

Measured on this host after the reference-centering fix: 100/100 synthetic keys
in 78.1 s with eight workers, and the stepping acceptance in 13.4 s with its
two-worker configuration. Compared with the first paper-aligned backend attempt
(139 s), the 100-key run is faster by using classic delta-3/4 LLL, a fixed-point
GSO with 768 fractional bits, and the integer-scaled paper basis. The default
BKZ tour cap is eight; earlier calibration before the centering correction
recovered 98/100 with five tours.

Test coverage (103 tests):

- **54 library unit tests** - P2TR script parsing, witness/annex classification,
  64/65-byte signature parsing, record binary round-trip, deterministic
  sharding, sort key ordering, Parquet merge/sort/round-trip and metadata,
  empty shards, output-directory cleanup, exact BTC amount parsing, RPC amount
  handling, config validation/summary formatting, and fastcheck verification
  (valid shards, invalid signature detection, metadata tampering and shard
  mismatch, contiguous shard discovery). Recovery unit tests cover the edge
  format, scalar/parity normalization, JSONL append/dedupe, input discovery,
  and Bloom false negatives. Lattice unit tests cover the fixed-point backend,
  reconstructed target vectors for the centered canonical and signed bases,
  signed and canonical embeddings, common-suffix parsing/deduplication and
  exact-residue characterization, the 52/44/37 thresholds, threshold
  deduplication, disjoint windows, full-history characterization, big-endian
  scalar conversion, checkpoint ordering, and JSONL schema/append/dedupe/repair,
  plus funding-filter directory validation.
- **Official BIP341 vectors** (`tests/bip341_vectors.rs`) — the checked-in
  `tests/fixtures/wallet-test-vectors.json` (from
  `bitcoin/bips`, `bip-0341/wallet-test-vectors.json`) exercises all seven
  key-path sighash types (`0x00`–`0x03`, `0x81`–`0x83`): BIP341 sighash matches
  the official value and the resulting BIP340 signatures verify.
- **Extraction vector tests** (`tests/extract_vectors.rs`, 3 tests) — official
  vectors through `extract_transaction` (7 records), annex key-path spends with an
  explicit 65-byte sighash type, tampered signatures rejected, script-path /
  empty-witness / 63-byte / invalid-sighash-type inputs counted but not
  recorded.
- **blk-dir integration tests** (`tests/blkdir.rs`, 10 tests) — a synthetic
  mined regtest chain written as multi-file `blk*.dat` (including an orphan
  fork and zero padding) is scanned end to end and checked for records, order,
  metadata, and fastcheck acceptance; also covers partial chains and
  `--allow-partial`, keeping/recreating the UTXO database, idempotent reruns
  with a different shard count, empty/missing directories, unknown magic,
  truncated records, missing genesis, merkle mismatch, and missing prevouts.
- **RPC mock tests** (`tests/scan_rpc_mock.rs`, 4 tests) — a local mock
  JSON-RPC server serves verbosity-3 blocks for an end-to-end scan, transient
  `getblock` errors are retried, and tip/range validation plus
  `--allow-partial` are checked.
- **Fastcheck recovery tests** (`tests/fastcheck_recovery.rs`, 14 tests) -
  synthetic shards contain genuinely valid BIP340 signatures with deliberately
  weak nonces. Covers `k=H(m)` over ten keys, `k=d`, `k=Q_x`/`k=Q_y`, small
  `k=12345` via BSGS and Bloom, same-key 2-cycle, two-key 4-cycle,
  underdetermined single shared nonce, path propagation from a solved cycle,
  forced external-sort runs, `--limit`, single-file input, non-keypath/invalid
  signature filtering, JSONL schema/append/dedupe, and missing-input handling.
- **Lattice recovery tests** (`tests/lattice_recovery.rs`, 8 tests) - short
  keys are skipped before any BKZ work; synthetic 52-signature zero-suffix and
  common-suffix `000001` keys are recovered through Parquet, BKZ, curve
  verification, and JSONL; resume skips an already-processed key, appends the
  next one, and removes a truncated tail without losing earlier lines; Parquet
  rows with invalid BIP340 signatures are counted and excluded; a split history
  is pooled across shard files; the 100-key `b=6` acceptance recovers and
  verifies 100/100 private keys; and the 200-signature stepping acceptance
  proves that a biased run in the disjoint window `[74, 111)` is missed with
  `--stepping false` and found with `--stepping true` even when `--max-windows`
  is set to 1.
- **Funding filter tests** (`tests/funding_filter.rs`, 3 tests) - a mock RPC
  checks `scantxoutset` descriptor filtering, multi-chunk raw-block replay with
  add/spend UTXO reconciliation, and automatic replay fallback above the key
  limit.
- **Fastcheck CLI test** (`tests/fastcheck_cli.rs`, 1 test) - runs the built
  binary in both recovery (`--in`/`--out-jsonl`) and pure-verification modes.
- **Lattice CLI tests** (`tests/lattice_cli.rs`, 5 tests) - `--help` lists all
  required options, explicit `--stepping false` plus comma-separated
  `--bias-bits` and `--bias-suffix` values reach input validation instead of
  failing in clap, `--log-level debug` produces the plan, key attack, window,
  lattice-init, BKZ-tour, and attack-done lines, and the built binary completes
  a real short-key Parquet shard end to end, writing an empty findings file and
  a checkpoint.

The synthetic tests and benchmark harness in this checkout exercise the
portable backend at the paper calibration: the 100-key acceptance recovers
100/100 keys at `b=6, m=52`, and the window benchmark recovers 8/8 keys at each
of `b=7, m=44` and `b=8, m=37`. The earlier fpylll comparison harness is absent
from this checkout.

**The lattice results above apply to synthetic data.** The paper's finding of
678 Taproot keys comes from its Bitcoin mainnet dataset. This workspace has
no full mainnet scan or recovery run, so the paper's figure is unverified here.
