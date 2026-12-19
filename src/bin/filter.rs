//! `taproot-filter`: keep only Parquet records whose x-only key currently has
//! at least one unspent P2TR output on the local bitcoind node.

use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use taproot_audit::funding::{format_summary, run_funding, FundingOptions, UtxoMethod};
use taproot_audit::rpc::RpcOptions;

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum MethodArg {
    /// Use scantxoutset for small candidate sets and block replay for large ones.
    Auto,
    /// Force scantxoutset with rawtr descriptors.
    Rpc,
    /// Force raw-block RPC replay from Taproot activation to the tip.
    Replay,
}

impl From<MethodArg> for UtxoMethod {
    fn from(value: MethodArg) -> Self {
        match value {
            MethodArg::Auto => UtxoMethod::Auto,
            MethodArg::Rpc => UtxoMethod::RpcScan,
            MethodArg::Replay => UtxoMethod::Replay,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "taproot-filter",
    version,
    about = "Filter Taproot Parquet shards to x-only keys with current unspent P2TR outputs"
)]
struct Args {
    /// A single shard_XX.parquet file or a directory of shard_*.parquet files.
    #[arg(long = "in", value_name = "PATH", default_value = "./out/parquet")]
    input: PathBuf,

    /// New directory for filtered shard_XX.parquet and shard_XX.meta.json files.
    /// Must differ from --in. Original files are never modified.
    #[arg(
        long = "out-dir",
        value_name = "PATH",
        default_value = "./out/parquet-funded"
    )]
    out_dir: PathBuf,

    /// Local bitcoind JSON-RPC URL.
    #[arg(
        long = "bitcoind-url",
        value_name = "URL",
        default_value = "http://127.0.0.1:8332"
    )]
    bitcoind_url: String,

    /// JSON-RPC user name.
    #[arg(long = "rpc-user", value_name = "USER")]
    rpc_user: Option<String>,

    /// JSON-RPC password.
    #[arg(long = "rpc-pass", value_name = "PASS")]
    rpc_pass: Option<String>,

    /// Per-request RPC socket timeout in seconds.
    #[arg(long = "rpc-timeout-secs", value_name = "N", default_value_t = 600)]
    rpc_timeout_secs: u64,

    /// Total RPC attempts per call (1 disables retries).
    #[arg(long = "rpc-retries", value_name = "N", default_value_t = 6)]
    rpc_retries: u32,

    /// UTXO query method: auto, rpc (scantxoutset), or replay.
    #[arg(long, value_enum, value_name = "METHOD", default_value = "auto")]
    method: MethodArg,

    /// In auto mode, maximum distinct keys for a single scantxoutset call.
    /// Larger corpora use block replay automatically.
    #[arg(
        long = "auto-rpc-max-keys",
        value_name = "N",
        default_value_t = 100_000
    )]
    auto_rpc_max_keys: usize,

    /// Blocks per parallel RPC fetch chunk in replay mode.
    #[arg(long = "chunk-blocks", value_name = "N", default_value_t = 200)]
    chunk_blocks: u32,

    /// Worker threads for replay (omit to use all available cores; never 0).
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// Replay start height (default: Taproot activation 709632 on mainnet, 0 otherwise).
    #[arg(long = "start-height", value_name = "N")]
    start_height: Option<u32>,

    /// Allow writing into an existing non-empty --out-dir (only stale shard
    /// outputs are cleaned; other files are left untouched).
    #[arg(long)]
    overwrite: bool,
}

fn init_logging() {
    let env = env_logger::Env::default().default_filter_or("info");
    let mut builder = env_logger::Builder::from_env(env);
    builder.target(env_logger::Target::Stderr);
    builder.format_timestamp_secs();
    let _ = builder.try_init();
}

fn run(args: Args) -> anyhow::Result<()> {
    if args.threads == Some(0) {
        anyhow::bail!("--threads must be at least 1 (omit it to use all cores)");
    }
    if args.chunk_blocks == 0 {
        anyhow::bail!("--chunk-blocks must be at least 1");
    }
    if args.auto_rpc_max_keys == 0 {
        anyhow::bail!("--auto-rpc-max-keys must be at least 1");
    }
    if args.rpc_retries == 0 {
        anyhow::bail!("--rpc-retries must be at least 1");
    }
    let rpc = RpcOptions {
        url: args.bitcoind_url,
        user: args.rpc_user,
        pass: args.rpc_pass,
        timeout_secs: args.rpc_timeout_secs,
        max_attempts: args.rpc_retries,
        retry_base_delay_ms: RpcOptions::default().retry_base_delay_ms,
    };
    let options = FundingOptions {
        input: args.input,
        out_dir: args.out_dir,
        rpc,
        method: args.method.into(),
        auto_rpc_max_keys: args.auto_rpc_max_keys,
        chunk_blocks: args.chunk_blocks,
        threads: args.threads.unwrap_or(0),
        start_height: args.start_height,
        overwrite: args.overwrite,
    };
    let summary = run_funding(&options)?;
    print!("{}", format_summary(&summary));
    Ok(())
}

fn main() {
    init_logging();
    let args = Args::parse();
    if let Err(err) = run(args) {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
