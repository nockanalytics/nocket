//! Thin CLI binary (`nocket`) wrapping [`nocket_proxy::driver::VaneDriver`] and
//! [`nocket_proxy::server::VerifyingProxyServer`].
//!
//! Exit codes:
//! - `0`: Quorum-verified or PoW-verified success (or clean server shutdown).
//! - `2`: Invalid CLI arguments, invalid endpoint/listen/quorum config, or invalid/oversized file.
//! - `3`: Hard protocol divergence across independent upstreams.
//! - `4`: Quorum not met, unresolved skew, timeout, or PoW verification failure.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use nocket_core::filter::MAX_FILTER_BATCH_BYTES;
use nocket_core::quorum::DEFAULT_MAX_HEIGHT_SKEW;
use nocket_core::reducer::{
    concat_header_packs, pack_verified_pages, PackPagesError, PackedProofPack,
    MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES, MAX_VERIFY_PAGE_BYTES,
};
use nocket_core::rpc::{
    BlockSelector, Identity, SchnorrPubkey, TxDetailsPayload, TxLookup, NICKS_PER_NOCK,
};
use nocket_core::Digest;
use nocket_proxy::config::{
    ListenAddr, VaneConfig, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_ENDPOINTS, DEFAULT_LISTEN_ADDR,
    DEFAULT_MAX_SKEW_RETRIES, DEFAULT_RPC_TIMEOUT_SECS,
};
use nocket_proxy::driver::VaneDriver;
use nocket_proxy::filters::{
    build_filter_batch_from_driver, encode_lower_hex, sha256_hex, verify_filter_batch_bytes,
    BuildFiltersPlan, VerifyFiltersPlan,
};
use nocket_proxy::server::VerifyingProxyServer;
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;

/// Cumulative raw page input ceiling for `nocket pack` (`16 * MAX_PROOF_PACK_BYTES` = 64 MiB),
/// bounding CLI memory while accommodating large-tx raw pages whose stripped `NPK1` fits in 4 MiB.
const MAX_PACK_TOTAL_INPUT_BYTES: usize = 16 * MAX_PROOF_PACK_BYTES;
const MAX_TEMP_CREATE_ATTEMPTS: u32 = 16;

static TEMP_NONCE_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    /// Verify a local `NPK1` proof-pack file on native CPU through `nocket-core`.
    VerifyPack {
        /// Path to a local `NPK1` proof-pack file (capped at `MAX_PROOF_PACK_BYTES`).
        path: PathBuf,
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
    /// Run a local loopback-only verifying gRPC proxy for `nockchain-wallet` and local clients.
    Serve {
        /// Loopback listen address (`127.0.0.1:<port>` or `[::1]:<port>`).
        #[arg(long, default_value = DEFAULT_LISTEN_ADDR)]
        listen: String,
    },
}

#[derive(Debug, Eq, PartialEq)]
enum PackReadError {
    OpenFailed,
    NotRegularFile,
    TooLarge { max_bytes: usize },
    ReadFailed,
}

impl fmt::Display for PackReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenFailed => write!(f, "failed to open input file"),
            Self::NotRegularFile => write!(f, "input path must be a regular file"),
            Self::TooLarge { max_bytes } => {
                write!(f, "input file exceeds size limit ({max_bytes} bytes)")
            }
            Self::ReadFailed => write!(f, "failed reading input file"),
        }
    }
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, PackReadError> {
    let file = File::open(path).map_err(|_| PackReadError::OpenFailed)?;
    let meta = file.metadata().map_err(|_| PackReadError::OpenFailed)?;
    if !meta.is_file() {
        return Err(PackReadError::NotRegularFile);
    }
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| PackReadError::ReadFailed)?;
    if buf.len() > max_bytes {
        return Err(PackReadError::TooLarge { max_bytes });
    }
    Ok(buf)
}

fn read_bounded_pack_file(path: &Path) -> Result<Vec<u8>, PackReadError> {
    read_bounded_file(path, MAX_PROOF_PACK_BYTES)
}

#[derive(Debug, Eq, PartialEq)]
enum PackIoError {
    EmptyInput,
    TooManyInputs,
    InvalidOutPath,
    OutParentNotDir,
    OutTargetForbidden,
    InputRead(usize, PackReadError),
    CumulativeInputTooLarge,
    TempCreateFailed,
    WriteFailed,
    SyncFailed,
    RenameFailed,
}

impl fmt::Display for PackIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "at least one page file is required"),
            Self::TooManyInputs => write!(
                f,
                "page file count exceeds MAX_HEADERS_PER_PACK ({MAX_HEADERS_PER_PACK})"
            ),
            Self::InvalidOutPath => {
                write!(f, "--out must specify a regular file path with a filename")
            }
            Self::OutParentNotDir => write!(f, "--out parent directory does not exist"),
            Self::OutTargetForbidden => {
                write!(
                    f,
                    "--out must not point to an existing symlink, directory, or non-regular file"
                )
            }
            Self::InputRead(idx, PackReadError::TooLarge { max_bytes }) => {
                write!(f, "page file #{idx} exceeds size limit ({max_bytes} bytes)")
            }
            Self::InputRead(idx, err) => write!(f, "page file #{idx}: {err}"),
            Self::CumulativeInputTooLarge => write!(
                f,
                "cumulative raw page input exceeds {MAX_PACK_TOTAL_INPUT_BYTES} bytes"
            ),
            Self::TempCreateFailed => {
                write!(
                    f,
                    "failed to create temporary file in --out parent directory"
                )
            }
            Self::WriteFailed => write!(f, "failed writing NPK1 proof pack"),
            Self::SyncFailed => write!(f, "failed syncing NPK1 proof pack to disk"),
            Self::RenameFailed => write!(f, "failed atomically renaming NPK1 proof pack"),
        }
    }
}

/// Validate `--out` before running expensive work and return its normalized parent directory.
fn validate_out_path(out: &Path) -> Result<PathBuf, PackIoError> {
    if out.file_name().is_none() {
        return Err(PackIoError::InvalidOutPath);
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let parent_meta = fs::metadata(&parent).map_err(|_| PackIoError::OutParentNotDir)?;
    if !parent_meta.is_dir() {
        return Err(PackIoError::OutParentNotDir);
    }
    match fs::symlink_metadata(out) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PackIoError::OutTargetForbidden);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(PackIoError::OutTargetForbidden),
    }
    Ok(parent)
}

fn read_bounded_input_files(
    paths: &[PathBuf],
    max_each_bytes: usize,
    max_total_bytes: usize,
) -> Result<Vec<Vec<u8>>, PackIoError> {
    if paths.is_empty() {
        return Err(PackIoError::EmptyInput);
    }
    if paths.len() > MAX_HEADERS_PER_PACK {
        return Err(PackIoError::TooManyInputs);
    }
    let mut cumulative = 0usize;
    let mut inputs = Vec::with_capacity(paths.len());
    for (idx, path) in paths.iter().enumerate() {
        let bytes = read_bounded_file(path, max_each_bytes)
            .map_err(|err| PackIoError::InputRead(idx + 1, err))?;
        cumulative = cumulative
            .checked_add(bytes.len())
            .ok_or(PackIoError::CumulativeInputTooLarge)?;
        if cumulative > max_total_bytes {
            return Err(PackIoError::CumulativeInputTooLarge);
        }
        inputs.push(bytes);
    }
    Ok(inputs)
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn unpredictable_temp_name(attempt: u32) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(attempt.to_le_bytes());
    h.update(seq.to_le_bytes());
    h.update(nanos.to_le_bytes());
    let digest = h.finalize();
    let suffix = encode_lower_hex(&digest[..8]);
    format!(".nocket-tmp-{suffix}")
}

fn atomic_write_file(parent: &Path, out: &Path, bytes: &[u8]) -> Result<(), PackIoError> {
    let mut opened = None;
    for attempt in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let tmp_path = parent.join(unpredictable_temp_name(attempt));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => {
                opened = Some((tmp_path, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(PackIoError::TempCreateFailed),
        }
    }
    let Some((tmp_path, mut file)) = opened else {
        return Err(PackIoError::TempCreateFailed);
    };
    let mut guard = TempFileGuard::new(tmp_path.clone());
    file.write_all(bytes)
        .map_err(|_| PackIoError::WriteFailed)?;
    file.sync_all().map_err(|_| PackIoError::SyncFailed)?;
    drop(file);
    // Re-check destination symlink immediately before rename (tightens TOCTOU window).
    if let Ok(meta) = fs::symlink_metadata(out) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PackIoError::OutTargetForbidden);
        }
    }
    fs::rename(&tmp_path, out).map_err(|_| PackIoError::RenameFailed)?;
    guard.disarm();
    Ok(())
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
    if let Err(err) = atomic_write_file(parent, out, &packed.bytes) {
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
        MAX_VERIFY_PAGE_BYTES,
        MAX_PACK_TOTAL_INPUT_BYTES,
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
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
    let raw_packs = match read_bounded_input_files(pack_paths, MAX_PROOF_PACK_BYTES, max_total) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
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
    let bytes = match read_bounded_file(path, MAX_FILTER_BATCH_BYTES) {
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
    if let Err(err) = atomic_write_file(&parent, out, &built.bytes) {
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
        Command::VerifyPack { path } => {
            let bytes = match read_bounded_pack_file(&path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };
            match driver.verify_pack(bytes) {
                Ok(summary) => {
                    println!("Proof pack: Verified (native CPU)");
                    println!(
                        "Range: #{}..=#{}",
                        summary.first_height, summary.last_height
                    );
                    println!("Tip height: {}", summary.tip.height());
                    println!("Tip block ID: {}", summary.tip.block_id().to_base58());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    err.exit_code()
                }
            }
        }
        Command::Pack { .. }
        | Command::ConcatPacks { .. }
        | Command::BuildFilters { .. }
        | Command::VerifyFilters { .. } => ExitCode::from(2),
        Command::Serve { listen } => {
            let listen_addr = match ListenAddr::parse(&listen) {
                Ok(addr) => addr,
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
            let required_k = driver.required_quorum();
            let server = VerifyingProxyServer::new(Arc::new(driver));
            println!(
                "Listening on http://{} (quorum {}/{}; upstreams: {})",
                listen_addr.socket_addr(),
                required_k,
                total_upstreams,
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
    use std::io::Write;

    use super::*;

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
            Err(PackReadError::NotRegularFile)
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
            Err(PackReadError::TooLarge {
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
            Err(PackIoError::InvalidOutPath)
        );
        assert_eq!(
            validate_out_path(Path::new(".")),
            Err(PackIoError::InvalidOutPath)
        );
        assert_eq!(
            validate_out_path(Path::new("..")),
            Err(PackIoError::InvalidOutPath)
        );
        assert_eq!(
            validate_out_path(&std::env::temp_dir()),
            Err(PackIoError::OutTargetForbidden)
        );
        let missing_parent = std::env::temp_dir()
            .join(format!("nocket_no_such_dir_{}", std::process::id()))
            .join("out.npk1");
        assert_eq!(
            validate_out_path(&missing_parent),
            Err(PackIoError::OutParentNotDir)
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
        assert_eq!(atomic_write_file(&dir, &out, payload), Ok(()));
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
