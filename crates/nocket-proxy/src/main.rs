//! Thin CLI binary (`nocket`) wrapping [`nocket_proxy::driver::VaneDriver`] and
//! [`nocket_proxy::server::VerifyingProxyServer`].
//!
//! Exit codes:
//! - `0`: Quorum-verified or PoW-verified success (or clean server shutdown).
//! - `2`: Invalid CLI arguments, invalid endpoint/listen/quorum config, or invalid/oversized file.
//! - `3`: Hard protocol divergence across independent upstreams.
//! - `4`: Quorum not met, unresolved skew, timeout, or PoW verification failure.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{ArgGroup, Parser, Subcommand};
use nocket_core::checkpoint::{format_bignum_be_hex, Checkpoint};
use nocket_core::filter::MAX_FILTER_BATCH_BYTES;
use nocket_core::ledger::BalanceStatus;
use nocket_core::quorum::DEFAULT_MAX_HEIGHT_SKEW;
use nocket_core::reducer::{
    concat_header_packs, pack_verified_pages, PackPagesError, PackedProofPack,
    MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES, MAX_VERIFY_PAGE_BYTES,
};
use nocket_core::rpc::{
    BlockSelector, Identity, SchnorrPubkey, TxDetailsPayload, TxLookup, NICKS_PER_NOCK,
};
use nocket_core::Digest;
use nocket_proxy::checkpoints::{
    binding_kind_str, build_checkpoint_from_plan, verify_checkpoint_from_plan,
    verify_pack_from_plan, BuildCheckpointPlan, VerifyCheckpointPlan, VerifyPackPlan,
};
use nocket_proxy::config::{
    ListenAddr, VaneConfig, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_ENDPOINTS, DEFAULT_LISTEN_ADDR,
    DEFAULT_MAX_SKEW_RETRIES, DEFAULT_RPC_TIMEOUT_SECS,
};
use nocket_proxy::driver::VaneDriver;
use nocket_proxy::filter_mirror::DEFAULT_FILTER_MIRROR;
use nocket_proxy::filters::{
    build_filter_batch_from_driver, sha256_hex, verify_filter_batch_bytes, BuildFiltersPlan,
    VerifyFiltersPlan,
};
use nocket_proxy::fs_io::{
    atomic_write_file, read_bounded_input_files, read_bounded_regular_file, validate_out_path,
    FileReadError, MultiFileReadError, WriteMode, MAX_PACK_TOTAL_INPUT_BYTES,
};
use nocket_proxy::mirror_http::HyperMirrorClient;
use nocket_proxy::privacy::{load_static_decoy_pool, PrivacyConfig, DEFAULT_PRIVACY_DECOYS};
use nocket_proxy::scan::{
    run_private_scan, CachePlan, ScanPlan, ScanReport, MAX_REPORTED_MATCHED_ITEMS,
};
use nocket_proxy::server::VerifyingProxyServer;
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(
    name = "nocket",
    version,
    about = "Independent multi-RPC verifier, local verifying gRPC proxy, and native PoW CLI for Nockchain"
)]
struct Cli {
    /// Independent Nockchain public v2 gRPC endpoint URL (repeatable).
    #[arg(long = "endpoint", global = true)]
    endpoints: Vec<String>,

    /// Required quorum k (defaults to all configured endpoints).
    #[arg(long, global = true)]
    quorum: Option<usize>,

    /// Maximum tolerated tip height skew across independent upstreams.
    #[arg(long = "max-skew", global = true, default_value_t = DEFAULT_MAX_HEIGHT_SKEW)]
    max_skew: u64,

    /// Per-RPC unary timeout in seconds (1..=120).
    #[arg(long = "timeout-secs", global = true, default_value_t = DEFAULT_RPC_TIMEOUT_SECS)]
    timeout_secs: u64,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Query tip height and recent blocks across configured independent upstreams.
    Status,
    /// Query quorum-verified block details by height or base58 block ID.
    Block {
        /// Numeric block height or base58 Tip5 block digest.
        selector: String,
    },
    /// Query quorum-verified transaction details by base58 transaction ID.
    Tx {
        /// Base58 Tip5 transaction digest.
        tx_id: String,
    },
    /// Query quorum-verified balance across all pages by v1 first-name digest or legacy v0 pubkey.
    Balance {
        /// Base58 Tip5 first-name digest or base58 Cheetah Schnorr pubkey.
        identity: String,
    },
    /// Offline-verify a local `NPK1` proof-pack file on native CPU through `nocket-core`,
    /// optionally binding it to a pinned `NKC1` checkpoint.
    VerifyPack {
        /// Path to a local `NPK1` proof-pack file (capped at `MAX_PROOF_PACK_BYTES`).
        path: PathBuf,
        /// Optional `NKC1` checkpoint file to bind the pack against (`Included` or `Extended`).
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Optional expected 64-lowercase-hex `checkpoint_id` pin (requires `--checkpoint`).
        #[arg(long = "expected-checkpoint-id")]
        expected_checkpoint_id: Option<String>,
        /// Emit canonical single-line JSON metadata to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Offline-build a canonical `NKC1` (`Pinned`) checkpoint from a PoW-verified `NPK1` proof
    /// pack or raw jammed v1 page file.
    #[command(group(
        ArgGroup::new("checkpoint_source")
            .required(true)
            .args(["pack", "page"])
    ))]
    BuildCheckpoint {
        /// Local `NPK1` proof-pack file (PoW-verified offline before anchoring).
        #[arg(long)]
        pack: Option<PathBuf>,
        /// Local raw jammed v1 page file (PoW-verified offline before anchoring).
        #[arg(long)]
        page: Option<PathBuf>,
        /// Optional block height inside the input to anchor (defaults to pack tip / page height).
        #[arg(long)]
        height: Option<u64>,
        /// Optional epoch-aligned first height of an `NGF1` filter stream (paired with `--filter-header`; caller-asserted, not computed by `build-checkpoint`).
        #[arg(long = "filter-first-height")]
        filter_first_height: Option<u64>,
        /// Optional 64-lowercase-hex `FilterHeader` at the checkpoint height (paired with `--filter-first-height`; caller-asserted, verify via `verify-checkpoint --filters`).
        #[arg(long = "filter-header")]
        filter_header: Option<String>,
        /// Destination path for the canonical `NKC1` checkpoint file.
        #[arg(long)]
        out: PathBuf,
        /// Emit canonical single-line JSON metadata to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Offline-verify a local `NKC1` checkpoint file and optional `NPK1` pack / `NGF1` filter batch bindings.
    VerifyCheckpoint {
        /// Path to a local `NKC1` checkpoint file (capped at `MAX_CHECKPOINT_BYTES`).
        path: PathBuf,
        /// Optional expected 64-lowercase-hex `checkpoint_id` pin.
        #[arg(long = "expected-checkpoint-id")]
        expected_checkpoint_id: Option<String>,
        /// Optional local `NPK1` proof-pack file to verify and bind against the checkpoint.
        #[arg(long)]
        pack: Option<PathBuf>,
        /// Optional local `NGF1` filter batch file to verify against the checkpoint's `filter_anchor`.
        #[arg(long)]
        filters: Option<PathBuf>,
        /// Previous 64-lowercase-hex `FilterHeader` when `--filters` starts above `filter_anchor.first_height`.
        #[arg(long = "prev-filter-header")]
        prev_filter_header: Option<String>,
        /// Emit canonical single-line JSON metadata to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Verify consecutive raw jammed v1 page files and write a canonical `NPK1` proof pack.
    Pack {
        /// Destination path for the canonical `NPK1` proof-pack file.
        #[arg(long)]
        out: PathBuf,
        /// Emit canonical single-line JSON metadata to stdout.
        #[arg(long)]
        json: bool,
        /// Ordered raw jammed v1 page files (`1..=MAX_HEADERS_PER_PACK`).
        #[arg(required = true)]
        pages: Vec<PathBuf>,
    },
    /// Concatenate already-verified consecutive `NPK1` proof-pack files into one canonical pack
    /// (enforces framing, size ceiling, and height/parent/work continuity; zero STARK re-verifies).
    ConcatPacks {
        /// Destination path for the concatenated canonical `NPK1` proof-pack file.
        #[arg(long)]
        out: PathBuf,
        /// Emit canonical single-line JSON metadata to stdout.
        #[arg(long)]
        json: bool,
        /// Ordered pre-verified `NPK1` proof-pack files (`1..=MAX_HEADERS_PER_PACK`).
        #[arg(required = true)]
        packs: Vec<PathBuf>,
    },
    /// Fetch quorum-verified blocks and transactions over `[--from, --to]` and write a canonical
    /// `NGF1` compact block filter batch with `FILT-02` `FilterHeader` commitment.
    BuildFilters {
        /// First block height (inclusive).
        #[arg(long)]
        from: u64,
        /// Last block height (inclusive, span `1..=MAX_FILTERS_PER_BATCH`).
        #[arg(long)]
        to: u64,
        /// Destination path for the canonical `NGF1` filter batch file.
        #[arg(long)]
        out: PathBuf,
        /// Previous 64-lowercase-hex `FilterHeader` (defaults to `GENESIS_PREV` only when `--from 0`;
        /// required when `--from > 0` so callers never accidentally chain from zeros).
        #[arg(long = "prev-header")]
        prev_header: Option<String>,
        /// Emit canonical single-line JSON metadata to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Offline-verify a local `NGF1` compact block filter batch and optional `FilterHeader` chain.
    VerifyFilters {
        /// Path to a local `NGF1` filter batch file (capped at `MAX_FILTER_BATCH_BYTES`).
        path: PathBuf,
        /// Previous 64-lowercase-hex `FilterHeader` (defaults to `GENESIS_PREV` when `first_height == 0`).
        #[arg(long = "prev-header")]
        prev_header: Option<String>,
        /// Expected final 64-lowercase-hex `FilterHeader` after chaining all filters in the batch.
        #[arg(long = "expected-end-header")]
        expected_end_header: Option<String>,
        /// Expected first block height in the batch.
        #[arg(long = "expected-first-height")]
        expected_first_height: Option<u64>,
        /// Expected last block height in the batch.
        #[arg(long = "expected-last-height")]
        expected_last_height: Option<u64>,
        /// Emit canonical single-line JSON metadata to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Privately scan `NGF1` compact block filters locally for watched v1 note first-names and
    /// resolve hit blocks via `k-of-n` RPC quorum (`PRIV-01`: zero watched identities on wire).
    Scan {
        /// Base58 v1 note first-name digest to watch locally (repeatable).
        #[arg(long = "first-name", required = true)]
        first_names: Vec<String>,
        /// Static `filters/v1/` mirror origin URL (`https://`, or loopback `http://` for dev).
        #[arg(long = "filter-mirror", default_value = DEFAULT_FILTER_MIRROR)]
        filter_mirror: String,
        /// Optional expected epoch-aligned `head.first_height` pin.
        #[arg(long = "expected-first-height")]
        expected_first_height: Option<u64>,
        /// Optional expected 64-lowercase-hex `head.tip_filter_header` pin.
        #[arg(long = "expected-tip-filter-header")]
        expected_tip_filter_header: Option<String>,
        /// Optional local `NPK1` proof-pack file(s) for cryptographic PoW header & `tx_ids_root` binding.
        #[arg(long = "proof-pack")]
        proof_packs: Vec<PathBuf>,
        /// Optional local `NKC1` checkpoint file pinning chain state (and optional `FILT-02` filter anchor).
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Optional expected 64-lowercase-hex `checkpoint_id` pin (requires `--checkpoint`).
        #[arg(long = "expected-checkpoint-id")]
        expected_checkpoint_id: Option<String>,
        /// Local disk cache directory for verified immutable epochs/index (default: XDG/HOME cache).
        #[arg(long = "cache-dir", conflicts_with = "no_cache")]
        cache_dir: Option<PathBuf>,
        /// Disable local disk caching of immutable epochs and index manifests.
        #[arg(long = "no-cache", conflicts_with = "cache_dir")]
        no_cache: bool,
        /// Emit canonical single-line JSON report to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Run a local loopback-only verifying gRPC proxy for `nockchain-wallet` and local clients.
    Serve {
        /// Loopback listen address (`127.0.0.1:<port>` or `[::1]:<port>`).
        #[arg(long, default_value = DEFAULT_LISTEN_ADDR)]
        listen: String,
        /// Number of sticky real-UTXO decoy queries per `WalletGetBalance` page-1 call (`0..=15`; `0` disables privacy cover).
        #[arg(long = "privacy-decoys", default_value_t = DEFAULT_PRIVACY_DECOYS)]
        privacy_decoys: usize,
        /// Maximum CSPRNG-uniform per-slot jitter delay in milliseconds (`0..=2000`; defaults to `150` when `--privacy-decoys > 0`).
        #[arg(long = "privacy-jitter-ms")]
        privacy_jitter_ms: Option<u64>,
        /// Optional static file of newline-separated Base58 v1 `first_name` decoy digests.
        #[arg(long = "decoy-pool")]
        decoy_pool: Option<PathBuf>,
    },
}

fn print_checkpoint_anchor_summary(ckpt: &Checkpoint) {
    let a = ckpt.anchor();
    println!("Checkpoint ID: {}", ckpt.checkpoint_id().to_hex());
    println!("Network: {}", a.network().as_str());
    println!("Height: #{}", a.height());
    println!("Block ID: {}", a.block_id().to_base58());
    println!("Parent: {}", a.parent().to_base58());
    println!(
        "Accumulated work: {}",
        format_bignum_be_hex(a.accumulated_work().as_bignum())
    );
    match a.filter_anchor() {
        Some(fa) => println!(
            "Filter anchor: first_height=#{} filter_header={}",
            fa.first_height(),
            fa.filter_header().to_hex()
        ),
        None => println!("Filter anchor: none (header-only)"),
    }
}

struct BuildCheckpointArgs<'a> {
    pack: Option<PathBuf>,
    page: Option<PathBuf>,
    height: Option<u64>,
    filter_first_height: Option<u64>,
    filter_header: Option<&'a str>,
    out: PathBuf,
    json: bool,
}

fn run_build_checkpoint_command(args: BuildCheckpointArgs<'_>) -> ExitCode {
    let plan = match BuildCheckpointPlan::new(
        args.pack,
        args.page,
        args.height,
        args.filter_first_height,
        args.filter_header,
        args.out,
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    let built = match build_checkpoint_from_plan(&plan) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    if args.json {
        println!("{}", built.to_json());
    } else {
        let a = built.checkpoint.anchor();
        println!("Checkpoint: Built & written (canonical NKC1, Pinned)");
        print_checkpoint_anchor_summary(&built.checkpoint);
        println!("Bytes: {}", built.byte_len);
        println!("SHA-256: {}", built.sha256.to_hex());
        println!(
            "Note: Pinned checkpoints anchor trust at #{}; verify or share Checkpoint ID out-of-band.",
            a.height()
        );
        if a.filter_anchor().is_some() {
            println!(
                "Warning: --filter-header is caller-asserted and was not verified against filter batches by build-checkpoint; verify via 'nocket verify-checkpoint --filters'."
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_verify_checkpoint_command(
    path: PathBuf,
    expected_checkpoint_id: Option<&str>,
    pack: Option<PathBuf>,
    filters: Option<PathBuf>,
    prev_filter_header: Option<&str>,
    json: bool,
) -> ExitCode {
    let plan = match VerifyCheckpointPlan::new(
        path,
        expected_checkpoint_id,
        pack,
        filters,
        prev_filter_header,
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    let report = match verify_checkpoint_from_plan(&plan) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    if json {
        println!("{}", report.to_json());
    } else {
        let ckpt = &report.loaded.checkpoint;
        let a = ckpt.anchor();
        println!("Checkpoint: Verified (canonical NKC1, Pinned)");
        print_checkpoint_anchor_summary(ckpt);
        if let Some(binding) = &report.pack_binding {
            println!(
                "Pack binding: {} (#{}..=#{}, tip={})",
                binding_kind_str(binding.kind()),
                binding.first_height(),
                binding.last_height(),
                binding.tip_block_id().to_base58()
            );
        }
        if let Some(fb) = report.filter_binding {
            println!(
                "Filter binding: #{}..=#{} (end_filter_header={})",
                fb.first_height,
                fb.last_height,
                fb.end_filter_header.to_hex()
            );
            if fb.last_height > a.height() && report.pack_binding.is_none() {
                println!(
                    "Notice: filters above #{} extend past the checkpoint anchor; pass --pack covering post-checkpoint heights to bind their block_ids to PoW headers.",
                    a.height()
                );
            }
        }
        println!("Bytes: {}", report.loaded.byte_len);
        println!("SHA-256: {}", report.loaded.sha256.to_hex());
    }
    ExitCode::SUCCESS
}

fn run_verify_pack_command(
    path: PathBuf,
    checkpoint: Option<PathBuf>,
    expected_checkpoint_id: Option<&str>,
    json: bool,
) -> ExitCode {
    let plan = match VerifyPackPlan::new(path, checkpoint, expected_checkpoint_id) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    let report = match verify_pack_from_plan(&plan) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    if json {
        println!("{}", report.to_json());
    } else {
        println!("Proof pack: Verified (native CPU)");
        println!("Range: #{}..=#{}", report.first_height, report.last_height);
        println!("Tip height: {}", report.tip.height());
        println!("Tip block ID: {}", report.tip.block_id().to_base58());
        if let (Some(id), Some(height), Some(binding)) = (
            report.checkpoint_id,
            report.checkpoint_height,
            &report.pack_binding,
        ) {
            println!(
                "Checkpoint: {} (#{height}, id={})",
                binding_kind_str(binding.kind()),
                id.to_hex()
            );
        }
    }
    ExitCode::SUCCESS
}

fn fmt_pack_input_error(err: MultiFileReadError) -> String {
    match err {
        MultiFileReadError::EmptyInput => String::from("at least one page file is required"),
        MultiFileReadError::TooManyInputs { max_count } => {
            format!("page file count exceeds MAX_HEADERS_PER_PACK ({max_count})")
        }
        MultiFileReadError::InputRead {
            index,
            err: FileReadError::TooLarge { max_bytes },
        } => format!("page file #{index} exceeds size limit ({max_bytes} bytes)"),
        MultiFileReadError::InputRead { index, err } => format!("page file #{index}: {err}"),
        MultiFileReadError::CumulativeTooLarge { max_total_bytes } => {
            format!("cumulative raw page input exceeds {max_total_bytes} bytes")
        }
    }
}

/// Canonical single-line JSON metadata projected from [`PackedProofPack`] + edge `byte_len`/`sha256`.
fn format_pack_json(packed: &PackedProofPack, sha256: &str) -> String {
    format!(
        "{{\"schema_version\":1,\"first_height\":{},\"last_height\":{},\"count\":{},\"aipow_count\":{},\"zkpow_count\":{},\"tip_block_id\":\"{}\",\"byte_len\":{},\"sha256\":\"{}\"}}",
        packed.first_height,
        packed.last_height,
        packed.count,
        packed.aipow_count,
        packed.zkpow_count,
        packed.tip_block_id.to_base58(),
        packed.bytes.len(),
        sha256,
    )
}

fn pack_error_exit_code(err: &PackPagesError) -> ExitCode {
    match err {
        PackPagesError::EmptyInput
        | PackPagesError::TooManyPages
        | PackPagesError::PageTooLarge
        | PackPagesError::PackTooLarge => ExitCode::from(2),
        PackPagesError::Verify(_) => ExitCode::from(4),
    }
}

fn write_and_report_pack(
    parent: &Path,
    out: &Path,
    json: bool,
    packed: &PackedProofPack,
    headline: &str,
) -> ExitCode {
    if let Err(err) = atomic_write_file(parent, out, &packed.bytes, WriteMode::Standard) {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let sha256 = sha256_hex(&packed.bytes);
    if json {
        println!("{}", format_pack_json(packed, &sha256));
    } else {
        println!("Proof pack: {headline}");
        println!(
            "Range: #{}..=#{} (count={}, aipow={}, zkpow={})",
            packed.first_height,
            packed.last_height,
            packed.count,
            packed.aipow_count,
            packed.zkpow_count,
        );
        println!("Tip block ID: {}", packed.tip_block_id.to_base58());
        println!("Bytes: {}", packed.bytes.len());
        println!("SHA-256: {sha256}");
    }
    ExitCode::SUCCESS
}

fn run_pack_command(out: &Path, json: bool, page_paths: &[PathBuf]) -> ExitCode {
    let parent = match validate_out_path(out) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let raw_pages = match read_bounded_input_files(
        page_paths,
        false,
        MAX_HEADERS_PER_PACK,
        MAX_VERIFY_PAGE_BYTES,
        MAX_PACK_TOTAL_INPUT_BYTES,
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {}", fmt_pack_input_error(err));
            return ExitCode::from(2);
        }
    };
    let slices: Vec<&[u8]> = raw_pages.iter().map(Vec::as_slice).collect();
    let packed = match pack_verified_pages(&slices) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return pack_error_exit_code(&err);
        }
    };
    write_and_report_pack(
        &parent,
        out,
        json,
        &packed,
        "Written & verified (native CPU)",
    )
}

fn run_concat_packs_command(out: &Path, json: bool, pack_paths: &[PathBuf]) -> ExitCode {
    let parent = match validate_out_path(out) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let max_total = MAX_PROOF_PACK_BYTES.saturating_add(pack_paths.len().saturating_mul(8));
    let raw_packs = match read_bounded_input_files(
        pack_paths,
        false,
        MAX_HEADERS_PER_PACK,
        MAX_PROOF_PACK_BYTES,
        max_total,
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {}", fmt_pack_input_error(err));
            return ExitCode::from(2);
        }
    };
    let slices: Vec<&[u8]> = raw_packs.iter().map(Vec::as_slice).collect();
    let packed = match concat_header_packs(&slices) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return pack_error_exit_code(&err);
        }
    };
    write_and_report_pack(
        &parent,
        out,
        json,
        &packed,
        "Concatenated & continuity-checked (framing/work only; inputs assumed pre-verified)",
    )
}

fn run_verify_filters_command(
    path: &Path,
    prev_header: Option<&str>,
    expected_end_header: Option<&str>,
    expected_first_height: Option<u64>,
    expected_last_height: Option<u64>,
    json: bool,
) -> ExitCode {
    let plan = match VerifyFiltersPlan::new(
        prev_header,
        expected_end_header,
        expected_first_height,
        expected_last_height,
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    let bytes = match read_bounded_regular_file(path, MAX_FILTER_BATCH_BYTES) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let verified = match verify_filter_batch_bytes(&bytes, plan) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    if json {
        println!("{}", verified.to_json());
    } else {
        println!("Filter batch: Verified (canonical NGF1)");
        println!(
            "Range: #{}..=#{} (count={}, elements={})",
            verified.first_height, verified.last_height, verified.count, verified.total_elements
        );
        if let Some(chain) = verified.header_chain {
            println!("Prev FilterHeader: {}", chain.prev.to_hex());
            println!("End FilterHeader: {}", chain.end.to_hex());
        }
        println!("Tip block ID: {}", verified.tip_block_id.to_base58());
        println!("Bytes: {}", verified.byte_len);
        println!("SHA-256: {}", verified.sha256);
    }
    ExitCode::SUCCESS
}

struct RpcFlags<'a> {
    endpoints: &'a [String],
    quorum: Option<usize>,
    max_skew: u64,
    timeout_secs: u64,
}

async fn run_build_filters_command(
    rpc: &RpcFlags<'_>,
    from: u64,
    to: u64,
    out: &Path,
    prev_header: Option<&str>,
    json: bool,
) -> ExitCode {
    let plan = match BuildFiltersPlan::new(from, to, prev_header) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    let parent = match validate_out_path(out) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let (driver, _) = match build_driver(rpc.endpoints, rpc.quorum, rpc.max_skew, rpc.timeout_secs)
    {
        Ok(v) => v,
        Err(code) => return code,
    };
    let built = match build_filter_batch_from_driver(&driver, plan).await {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    if let Err(err) = atomic_write_file(&parent, out, &built.bytes, WriteMode::Standard) {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    if json {
        println!("{}", built.descriptor.to_json());
    } else {
        println!("Filter batch: Built & written (canonical NGF1)");
        println!(
            "Range: #{}..=#{} (count={}, elements={})",
            built.descriptor.first_height,
            built.descriptor.last_height,
            built.descriptor.count,
            built.descriptor.total_elements
        );
        println!("Prev FilterHeader: {}", built.header_chain.prev.to_hex());
        println!("End FilterHeader: {}", built.header_chain.end.to_hex());
        println!(
            "Tip block ID: {}",
            built.descriptor.tip_block_id.to_base58()
        );
        println!("Bytes: {}", built.descriptor.byte_len);
        println!("SHA-256: {}", built.descriptor.sha256);
    }
    ExitCode::SUCCESS
}

struct ScanArgs<'a> {
    first_names: &'a [String],
    filter_mirror: &'a str,
    expected_first_height: Option<u64>,
    expected_tip_filter_header: Option<&'a str>,
    proof_packs: Vec<PathBuf>,
    checkpoint: Option<PathBuf>,
    expected_checkpoint_id: Option<&'a str>,
    cache_dir: Option<&'a Path>,
    no_cache: bool,
    json: bool,
}

fn print_scan_report(report: &ScanReport) {
    println!("Privacy: Local NGF1 scan (zero watched identities sent on wire)");
    println!("Filter mirror: {}", report.filter_mirror);
    if let Some(cp) = &report.checkpoint {
        let id_hex = cp.checkpoint_id.to_hex();
        let pack_label = match &cp.pack_binding {
            Some(b) => binding_kind_str(b.kind()),
            None => "none",
        };
        println!(
            "Checkpoint: #{} (id={}..., filter_anchor={}, pack_binding={pack_label})",
            cp.height,
            &id_hex[..16],
            if cp.filter_anchored { "yes" } else { "no" },
        );
        if !cp.filter_anchored {
            println!(
                "Notice: header-only checkpoint pins block_id at #{} but does not authenticate GCS filter contents.",
                cp.height,
            );
        }
        if report.tip_height > cp.height {
            println!(
                "Notice: filters above #{} chain forward from the checkpoint but require PoW --proof-pack headers or independent mirrors for full inclusion proof.",
                cp.height,
            );
        }
    }
    println!(
        "Scanned: #{}..=#{} ({} filters; epochs={} cached, {} fetched; tail={})",
        report.first_height,
        report.tip_height,
        report.filters_scanned,
        report.epochs_cached,
        report.epochs_fetched,
        if report.tail_fetched { "yes" } else { "no" },
    );
    if report.first_height > 0 && !report.first_height_pinned {
        println!(
            "Notice: mirror starts at #{} (activity before #{} is outside this scan; pass --expected-first-height to pin)",
            report.first_height, report.first_height,
        );
    }
    let tip_hdr = report.tip_filter_header.to_hex();
    println!(
        "Tip: #{} {} (filter_header={}...)",
        report.tip_height,
        report.tip_block_id.to_base58(),
        &tip_hdr[..16],
    );
    println!(
        "Hits: {} ({} false positive(s), {} PoW-bound; RPC quorum {}/{})",
        report.filter_hits,
        report.false_positives,
        report.header_bound_hits,
        report.rpc_quorum_k,
        report.rpc_upstreams,
    );
    for entry in &report.balances {
        let b = &entry.balance;
        println!();
        println!("First-name: {}", b.first_name.to_base58());
        match b.status {
            BalanceStatus::Exact { balance_nicks } => {
                println!(
                    "Status: Exact {} ({balance_nicks} nicks)",
                    format_nock(balance_nicks)
                );
            }
            BalanceStatus::Bounded {
                min_nicks,
                max_nicks: Some(max_nicks),
            } => {
                println!(
                    "Status: Bounded {} .. {} ({} ambiguous multi-lock spend(s))",
                    format_nock(min_nicks),
                    format_nock(max_nicks),
                    b.ambiguous_count,
                );
            }
            BalanceStatus::Bounded {
                min_nicks,
                max_nicks: None,
            } => {
                if b.ambiguous_count > 0 {
                    println!(
                        "Status: Bounded >= {} ({} unexpanded v0 coinbase block(s), {} ambiguous multi-lock spend(s))",
                        format_nock(min_nicks),
                        b.incomplete_coinbase_count,
                        b.ambiguous_count,
                    );
                } else {
                    println!(
                        "Status: Bounded >= {} ({} unexpanded v0 coinbase block(s))",
                        format_nock(min_nicks),
                        b.incomplete_coinbase_count,
                    );
                }
            }
            BalanceStatus::Underflow {
                total_received,
                exact_spent,
            } => {
                println!(
                    "Status: Underflow (missing earlier history: spent {} > received {} since #{})",
                    format_nock(exact_spent),
                    format_nock(total_received),
                    report.first_height,
                );
            }
        }
        println!(
            "Received: {} ({} nicks) | Spent: {} ({} nicks)",
            format_nock(b.total_received),
            b.total_received,
            format_nock(b.exact_spent),
            b.exact_spent,
        );
        if entry.matched_height_count > 0 {
            let heights_str: Vec<String> = entry
                .matched_heights
                .iter()
                .map(|h| format!("#{h}"))
                .collect();
            let suffix = if entry.matched_height_count > MAX_REPORTED_MATCHED_ITEMS as u64 {
                format!(
                    " (showing first {MAX_REPORTED_MATCHED_ITEMS} of {})",
                    entry.matched_height_count
                )
            } else {
                String::new()
            };
            println!(
                "Matched heights ({}): {}{suffix}",
                entry.matched_height_count,
                heights_str.join(", ")
            );
        }
        if entry.matched_tx_count > 0 {
            let txs_str: Vec<String> = entry.matched_tx_ids.iter().map(|t| t.to_base58()).collect();
            let suffix = if entry.matched_tx_count > MAX_REPORTED_MATCHED_ITEMS as u64 {
                format!(
                    " (showing first {MAX_REPORTED_MATCHED_ITEMS} of {})",
                    entry.matched_tx_count
                )
            } else {
                String::new()
            };
            println!(
                "Matched txs ({}): {}{suffix}",
                entry.matched_tx_count,
                txs_str.join(", ")
            );
        }
    }
}

async fn run_scan_command(rpc: &RpcFlags<'_>, args: ScanArgs<'_>) -> ExitCode {
    let xdg = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let local_app = std::env::var("LOCALAPPDATA").ok();
    let cache_plan = match CachePlan::resolve(
        args.cache_dir,
        args.no_cache,
        xdg.as_deref(),
        home.as_deref(),
        local_app.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    let plan = match ScanPlan::new(
        args.first_names,
        args.filter_mirror,
        args.expected_first_height,
        args.expected_tip_filter_header,
        cache_plan,
        args.proof_packs,
        args.checkpoint,
        args.expected_checkpoint_id,
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };

    let (driver, _) = match build_driver(rpc.endpoints, rpc.quorum, rpc.max_skew, rpc.timeout_secs)
    {
        Ok(v) => v,
        Err(code) => return code,
    };

    let req_timeout = Duration::from_secs(rpc.timeout_secs);
    let conn_timeout = Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS).min(req_timeout);
    let fetcher = match HyperMirrorClient::new(plan.mirror().clone(), conn_timeout, req_timeout) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match run_private_scan(&plan, &fetcher, &driver).await {
        Ok(report) => {
            if args.json {
                println!("{}", report.to_json());
            } else {
                print_scan_report(&report);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            err.exit_code()
        }
    }
}

fn parse_block_selector(raw: &str) -> Result<BlockSelector, &'static str> {
    if let Ok(height) = raw.parse::<u64>() {
        return Ok(BlockSelector::Height(height));
    }
    if let Ok(digest) = Digest::from_base58(raw) {
        return Ok(BlockSelector::BlockId(digest));
    }
    Err("expected a numeric block height or valid base58 Tip5 block digest")
}

fn parse_identity(raw: &str) -> Result<Identity, &'static str> {
    if let Ok(digest) = Digest::from_base58(raw) {
        return Ok(Identity::FirstName(digest));
    }
    if let Ok(pk) = SchnorrPubkey::from_base58(raw) {
        return Ok(Identity::LegacyPubkey(pk));
    }
    Err("expected a valid base58 Tip5 first-name digest or legacy Cheetah Schnorr pubkey")
}

fn process_session_epoch() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let mixed = nanos ^ u64::from(std::process::id()).rotate_left(32);
    if mixed == 0 {
        1
    } else {
        mixed
    }
}

/// Format exact NOCK from nicks using [`NICKS_PER_NOCK`] (`1 NOCK = 2^16 = 65_536 nicks`),
/// with zero floating-point rounding.
fn format_nock(total_nicks: u128) -> String {
    let divisor = u128::from(NICKS_PER_NOCK);
    let whole = total_nicks / divisor;
    let rem = total_nicks % divisor;
    if rem == 0 {
        return format!("{whole}.0000 NOCK");
    }
    // 10^16 is exactly divisible by NICKS_PER_NOCK (2^16 = 65_536), so every nick fraction has
    // an exact 16-digit decimal expansion without floating-point rounding.
    const SCALE_10_16: u128 = 10_000_000_000_000_000;
    const _: () = assert!(SCALE_10_16.is_multiple_of(NICKS_PER_NOCK as u128));
    const FRAC_UNIT: u128 = SCALE_10_16 / (NICKS_PER_NOCK as u128);
    let frac = format!("{:016}", rem * FRAC_UNIT);
    let trimmed = frac.trim_end_matches('0');
    let display_frac = if trimmed.len() < 4 {
        &frac[..4]
    } else {
        trimmed
    };
    format!("{whole}.{display_frac} NOCK")
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    run(cli).await
}

fn build_driver(
    endpoints: &[String],
    quorum: Option<usize>,
    max_skew: u64,
    timeout_secs: u64,
) -> Result<(VaneDriver, Vec<String>), ExitCode> {
    let raw_endpoints: Vec<String> = if endpoints.is_empty() {
        DEFAULT_ENDPOINTS.iter().map(|s| (*s).to_owned()).collect()
    } else {
        endpoints.to_vec()
    };

    let rpc_timeout = Duration::from_secs(timeout_secs);
    let connect_timeout = Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS).min(rpc_timeout);

    let config = match VaneConfig::new(
        &raw_endpoints,
        quorum,
        max_skew,
        connect_timeout,
        rpc_timeout,
        DEFAULT_MAX_SKEW_RETRIES,
    ) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return Err(ExitCode::from(2));
        }
    };

    let canonical_upstreams: Vec<String> = config
        .endpoints()
        .iter()
        .map(|ep| ep.canonical_uri())
        .collect();
    let driver = match VaneDriver::new(config, process_session_epoch()) {
        Ok(drv) => drv,
        Err(err) => {
            eprintln!("error: {err}");
            return Err(ExitCode::from(2));
        }
    };
    Ok((driver, canonical_upstreams))
}

async fn run(cli: Cli) -> ExitCode {
    let Cli {
        endpoints,
        quorum,
        max_skew,
        timeout_secs,
        command,
    } = cli;

    let (driver, canonical_upstreams) = match command {
        Command::VerifyPack {
            path,
            checkpoint,
            expected_checkpoint_id,
            json,
        } => {
            return run_verify_pack_command(
                path,
                checkpoint,
                expected_checkpoint_id.as_deref(),
                json,
            );
        }
        Command::BuildCheckpoint {
            pack,
            page,
            height,
            filter_first_height,
            filter_header,
            out,
            json,
        } => {
            return run_build_checkpoint_command(BuildCheckpointArgs {
                pack,
                page,
                height,
                filter_first_height,
                filter_header: filter_header.as_deref(),
                out,
                json,
            });
        }
        Command::VerifyCheckpoint {
            path,
            expected_checkpoint_id,
            pack,
            filters,
            prev_filter_header,
            json,
        } => {
            return run_verify_checkpoint_command(
                path,
                expected_checkpoint_id.as_deref(),
                pack,
                filters,
                prev_filter_header.as_deref(),
                json,
            );
        }
        Command::Pack { out, json, pages } => return run_pack_command(&out, json, &pages),
        Command::ConcatPacks { out, json, packs } => {
            return run_concat_packs_command(&out, json, &packs);
        }
        Command::VerifyFilters {
            path,
            prev_header,
            expected_end_header,
            expected_first_height,
            expected_last_height,
            json,
        } => {
            return run_verify_filters_command(
                &path,
                prev_header.as_deref(),
                expected_end_header.as_deref(),
                expected_first_height,
                expected_last_height,
                json,
            );
        }
        Command::BuildFilters {
            from,
            to,
            out,
            prev_header,
            json,
        } => {
            let rpc = RpcFlags {
                endpoints: &endpoints,
                quorum,
                max_skew,
                timeout_secs,
            };
            return run_build_filters_command(&rpc, from, to, &out, prev_header.as_deref(), json)
                .await;
        }
        Command::Scan {
            first_names,
            filter_mirror,
            expected_first_height,
            expected_tip_filter_header,
            proof_packs,
            checkpoint,
            expected_checkpoint_id,
            cache_dir,
            no_cache,
            json,
        } => {
            let rpc = RpcFlags {
                endpoints: &endpoints,
                quorum,
                max_skew,
                timeout_secs,
            };
            let args = ScanArgs {
                first_names: &first_names,
                filter_mirror: &filter_mirror,
                expected_first_height,
                expected_tip_filter_header: expected_tip_filter_header.as_deref(),
                proof_packs,
                checkpoint,
                expected_checkpoint_id: expected_checkpoint_id.as_deref(),
                cache_dir: cache_dir.as_deref(),
                no_cache,
                json,
            };
            return run_scan_command(&rpc, args).await;
        }
        _ => match build_driver(&endpoints, quorum, max_skew, timeout_secs) {
            Ok(v) => v,
            Err(code) => return code,
        },
    };
    let total_upstreams = driver.upstream_count();

    match command {
        Command::Status => match driver.status().await {
            Ok(qv) => {
                println!("Quorum: {}/{} Verified", qv.agreeing.len(), total_upstreams);
                println!("Tip height: {}", qv.value.current_height);
                if let Some(tip) = qv.value.blocks.first() {
                    println!("Latest block: #{} {}", tip.height, tip.block_id.to_base58());
                    println!("Recent blocks ({}):", qv.value.blocks.len());
                    for b in &qv.value.blocks {
                        println!(
                            "  #{} {} (txs={}, ts={})",
                            b.height,
                            b.block_id.to_base58(),
                            b.tx_ids.len(),
                            b.timestamp
                        );
                    }
                } else {
                    println!("Recent blocks: (none returned)");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                err.exit_code()
            }
        },
        Command::Block { selector } => {
            let parsed = match parse_block_selector(&selector) {
                Ok(sel) => sel,
                Err(msg) => {
                    eprintln!("error: invalid block selector: {msg}");
                    return ExitCode::from(2);
                }
            };
            match driver.block(parsed).await {
                Ok(qv) => {
                    let b = &qv.value;
                    println!("Quorum: {}/{} Verified", qv.agreeing.len(), total_upstreams);
                    println!("Height: {}", b.height);
                    println!("Block ID: {}", b.block_id.to_base58());
                    println!("Parent: {}", b.parent.to_base58());
                    println!("Timestamp: {}", b.timestamp);
                    println!("Version: {}", b.version);
                    println!("PoW present: {}", b.pow_present);
                    println!("Transactions: {}", b.tx_ids.len());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    err.exit_code()
                }
            }
        }
        Command::Tx { tx_id } => {
            let parsed = match Digest::from_base58(&tx_id) {
                Ok(d) => d,
                Err(_) => {
                    eprintln!("error: invalid base58 transaction digest");
                    return ExitCode::from(2);
                }
            };
            match driver.tx(parsed).await {
                Ok(qv) => {
                    println!("Quorum: {}/{} Verified", qv.agreeing.len(), total_upstreams);
                    match qv.value {
                        TxLookup::Pending => {
                            println!("Status: Pending (in mempool)");
                        }
                        TxLookup::Confirmed(tx) => {
                            let version = match tx.payload {
                                TxDetailsPayload::V0 { .. } => "v0",
                                TxDetailsPayload::V1 { .. } => "v1",
                            };
                            println!("Status: Confirmed ({version})");
                            println!("Tx ID: {}", tx.tx_id.to_base58());
                            println!("Block: #{} {}", tx.height, tx.block_id.to_base58());
                            println!(
                                "Total output: {} ({} nicks)",
                                format_nock(u128::from(tx.total_output)),
                                tx.total_output
                            );
                            println!(
                                "Fee: {} ({} nicks)",
                                format_nock(u128::from(tx.fee)),
                                tx.fee
                            );
                            println!("Outputs: {}", tx.outputs.len());
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    err.exit_code()
                }
            }
        }
        Command::Balance { identity } => {
            let parsed = match parse_identity(&identity) {
                Ok(id) => id,
                Err(msg) => {
                    eprintln!("error: invalid identity: {msg}");
                    return ExitCode::from(2);
                }
            };
            match driver.balance(parsed).await {
                Ok(bal) => {
                    println!(
                        "Quorum: {}/{} Verified",
                        bal.agreeing.len(),
                        total_upstreams
                    );
                    println!("Snapshot: #{} {}", bal.height, bal.block_id.to_base58());
                    println!(
                        "Balance: {} ({} nicks)",
                        format_nock(bal.total_nicks),
                        bal.total_nicks
                    );
                    println!("Notes: {} (pages: {})", bal.notes.len(), bal.pages_fetched);
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    err.exit_code()
                }
            }
        }
        Command::VerifyPack { .. }
        | Command::BuildCheckpoint { .. }
        | Command::VerifyCheckpoint { .. }
        | Command::Pack { .. }
        | Command::ConcatPacks { .. }
        | Command::BuildFilters { .. }
        | Command::VerifyFilters { .. }
        | Command::Scan { .. } => ExitCode::from(2),
        Command::Serve {
            listen,
            privacy_decoys,
            privacy_jitter_ms,
            decoy_pool,
        } => {
            let listen_addr = match ListenAddr::parse(&listen) {
                Ok(addr) => addr,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };
            let static_pool = match decoy_pool {
                None => None,
                Some(path) => match load_static_decoy_pool(&path) {
                    Ok(pool) => Some(pool),
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(2);
                    }
                },
            };
            let privacy_cfg = match PrivacyConfig::new(
                privacy_decoys,
                privacy_jitter_ms,
                static_pool,
                total_upstreams,
            ) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };
            let privacy_summary = privacy_cfg.summary();
            let required_k = driver.required_quorum();
            let server = match VerifyingProxyServer::with_privacy(Arc::new(driver), privacy_cfg) {
                Ok(srv) => srv,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };
            let listener = match TcpListener::bind(listen_addr.socket_addr()).await {
                Ok(l) => l,
                Err(_) => {
                    eprintln!(
                        "error: failed to bind local listener on {}",
                        listen_addr.socket_addr()
                    );
                    return ExitCode::from(2);
                }
            };
            server.warm_privacy_pools();
            println!(
                "Listening on http://{} (quorum {}/{}; privacy: {}; upstreams: {})",
                listen_addr.socket_addr(),
                required_k,
                total_upstreams,
                privacy_summary,
                canonical_upstreams.join(", ")
            );
            let shutdown = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            match server
                .serve_with_incoming_shutdown(listener, shutdown)
                .await
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("error: local verifying gRPC server exited unexpectedly");
                    ExitCode::from(4)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::Write;

    use nocket_proxy::fs_io::AtomicWriteError;

    use super::*;

    fn read_bounded_pack_file(path: &Path) -> Result<Vec<u8>, FileReadError> {
        read_bounded_regular_file(path, MAX_PROOF_PACK_BYTES)
    }

    #[test]
    fn format_nock_is_exact_without_floats() {
        assert_eq!(format_nock(0), "0.0000 NOCK");
        assert_eq!(format_nock(u128::from(NICKS_PER_NOCK)), "1.0000 NOCK");
        assert_eq!(format_nock(u128::from(NICKS_PER_NOCK) / 2), "0.5000 NOCK");
        assert_eq!(format_nock(1), "0.0000152587890625 NOCK");
        assert_eq!(format_nock(350_000), "5.340576171875 NOCK");
    }

    #[test]
    fn bounded_pack_reader_rejects_oversized_file_and_directories() {
        let dir = std::env::temp_dir();
        assert_eq!(
            read_bounded_pack_file(&dir),
            Err(FileReadError::SymlinkOrNonRegular)
        );

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let oversized_path = dir.join(format!(
            "nocket_oversized_pack_{}_{nonce}.bin",
            std::process::id()
        ));
        {
            let mut f = match File::create(&oversized_path) {
                Ok(f) => f,
                Err(e) => panic!("create temp oversized file: {e}"),
            };
            let chunk = vec![0u8; 64 * 1024];
            let mut written = 0usize;
            while written <= MAX_PROOF_PACK_BYTES {
                let n = (MAX_PROOF_PACK_BYTES + 1 - written).min(chunk.len());
                if let Err(e) = f.write_all(&chunk[..n]) {
                    panic!("write chunk: {e}");
                }
                written += n;
            }
        }
        let res = read_bounded_pack_file(&oversized_path);
        let _ = std::fs::remove_file(&oversized_path);
        assert_eq!(
            res,
            Err(FileReadError::TooLarge {
                max_bytes: MAX_PROOF_PACK_BYTES
            })
        );
    }

    #[test]
    fn out_path_validation_handles_bare_filenames_and_refuses_bad_targets() {
        assert_eq!(
            validate_out_path(Path::new("tail.npk1")),
            Ok(PathBuf::from("."))
        );
        assert_eq!(
            validate_out_path(Path::new("/")),
            Err(AtomicWriteError::InvalidOutPath)
        );
        assert_eq!(
            validate_out_path(Path::new(".")),
            Err(AtomicWriteError::InvalidOutPath)
        );
        assert_eq!(
            validate_out_path(Path::new("..")),
            Err(AtomicWriteError::InvalidOutPath)
        );
        assert_eq!(
            validate_out_path(&std::env::temp_dir()),
            Err(AtomicWriteError::OutTargetForbidden)
        );
        let missing_parent = std::env::temp_dir()
            .join(format!("nocket_no_such_dir_{}", std::process::id()))
            .join("out.npk1");
        assert_eq!(
            validate_out_path(&missing_parent),
            Err(AtomicWriteError::OutParentNotDir)
        );
    }

    #[test]
    fn atomic_write_file_writes_bytes_and_leaves_zero_temp_files() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nocket_atomic_pack_dir_{}_{nonce}",
            std::process::id()
        ));
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("create temp dir: {e}");
        }
        let out = dir.join("pack.npk1");
        let payload = b"NPK1\x01\x00\x00\x00test-payload";
        assert_eq!(
            atomic_write_file(&dir, &out, payload, WriteMode::Standard),
            Ok(())
        );
        let read_back = match fs::read(&out) {
            Ok(b) => b,
            Err(e) => panic!("read written pack: {e}"),
        };
        assert_eq!(read_back, payload);

        let entries: Vec<_> = match fs::read_dir(&dir) {
            Ok(rd) => rd.filter_map(Result::ok).collect(),
            Err(e) => panic!("read dir: {e}"),
        };
        assert_eq!(
            entries.len(),
            1,
            "no temporary files may remain after rename"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
