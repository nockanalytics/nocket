//! Private client-side `NGF1` compact block filter scanner (`nocket scan`).
//!
//! Security & architecture invariants:
//! - `PRIV-01`: watched `Identity::FirstName` digests stay strictly inside this process and are
//!   never passed to [`MirrorFetcher`] or [`VaneDriver`] (`WalletGetBalance` is never called).
//! - Zero duplicated GCS, `FilterHeader`, or ledger math: every cryptographic and accounting
//!   operation delegates to `nocket_core::{filter, ledger}`.
//! - Single JSON encoder for `IdentityBalance` / `BalanceStatus`: [`ScanReport::to_json`] wraps
//!   `IdentityBalance::to_json()` verbatim.
//! - Sole CLI exit-code owner for `nocket scan` (`0`/`2`/`3`/`4`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nocket_core::checkpoint::{Checkpoint, CheckpointBinding};
use nocket_core::filter::{
    decode_filter_batch, verify_filter_header_chain, FilterError, FilterHeader, FILTER_EPOCH_SIZE,
    MAX_WATCHLIST_LEN,
};
use nocket_core::ledger::{IdentityBalance, LedgerError, WatchLedger, MAX_APPLIED_HIT_BLOCKS};
use nocket_core::reducer::{MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES};
use nocket_core::rpc::{
    BlockDetails, BlockSelector, CoinbaseSplit, Identity, SchnorrPubkey, TxDetails,
    TxDetailsPayload, TxLookup,
};
use nocket_core::{Digest, Header};

use crate::checkpoints::{
    bind_scan_headers_against_checkpoint, format_scan_checkpoint_json,
    load_verified_checkpoint_file, precheck_and_order_packs,
    validate_scan_first_height_against_checkpoint, verify_hit_block_against_checkpoint,
    verify_scan_batch_against_checkpoint, verify_scan_batch_descriptors_against_checkpoint,
    verify_scan_head_against_checkpoint, CheckpointCliError, CheckpointPinPlan,
    ScanCheckpointSummary,
};

use crate::config::{ConfigError, EndpointUrl};
use crate::driver::{DriverError, VaneDriver};
use crate::filter_mirror::{
    parse_filter_head_manifest, parse_filter_index_manifest, parse_hash_verified_index_manifest,
    CacheError, FilterBatchMeta, FilterDiskCache, MirrorMoldError, MirrorObject,
    MAX_FILTER_HEAD_JSON_BYTES,
};
use crate::fs_io::{
    read_bounded_input_files, validate_no_parent_traversal, CacheDirError, FileReadError,
    MultiFileReadError, MAX_PACK_TOTAL_INPUT_BYTES,
};
use crate::mirror_http::{MirrorFetcher, MirrorHttpError};

/// Maximum matched heights and matched tx IDs retained per identity in [`ScanReport`] previews.
pub const MAX_REPORTED_MATCHED_ITEMS: usize = 256;

/// Bounded preview log pairing an exact total count with the first `MAX_REPORTED_MATCHED_ITEMS`
/// entries in scan order (the preview cap never gates `total_count`).
#[derive(Clone, Debug, Eq, PartialEq)]
struct BoundedMatchLog<T> {
    total_count: u64,
    first_items: Vec<T>,
}

impl<T> BoundedMatchLog<T> {
    const fn new() -> Self {
        Self {
            total_count: 0,
            first_items: Vec::new(),
        }
    }

    fn push(&mut self, item: T) {
        self.total_count = self.total_count.saturating_add(1);
        if self.first_items.len() < MAX_REPORTED_MATCHED_ITEMS {
            self.first_items.push(item);
        }
    }
}

/// Validated disk-cache plan resolved prior to any I/O.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CachePlan {
    Disabled,
    Enabled {
        base: PathBuf,
        create_base: bool,
        owned_segments: Vec<String>,
    },
}

impl CachePlan {
    /// Resolve cache policy from explicit CLI flags and standard environment variables.
    ///
    /// - `no_cache = true`: disables disk caching.
    /// - `explicit_dir = Some(path)`: validates non-empty and no `..` traversal.
    /// - Default: `$XDG_CACHE_HOME/nocket/filters` (if set & absolute, no `..`), else
    ///   `$HOME/.cache/nocket/filters` on Unix (`%LOCALAPPDATA%\nocket\filters` on Windows).
    ///   Fails closed with [`ScanError::CacheDirEnvUnavailable`] if neither env var is set
    ///   (never silently falls back to `/tmp`).
    pub fn resolve(
        explicit_dir: Option<&Path>,
        no_cache: bool,
        xdg_cache_home: Option<&str>,
        home_dir: Option<&str>,
        local_app_data: Option<&str>,
    ) -> Result<Self, ScanError> {
        if no_cache {
            return Ok(Self::Disabled);
        }
        if let Some(dir) = explicit_dir {
            validate_no_parent_traversal(dir).map_err(ScanError::InvalidCacheDirArg)?;
            return Ok(Self::Enabled {
                base: dir.to_path_buf(),
                create_base: true,
                owned_segments: Vec::new(),
            });
        }
        if let Some(xdg) = xdg_cache_home.filter(|s| !s.is_empty()) {
            let base = PathBuf::from(xdg);
            if !base.is_absolute() {
                return Err(ScanError::InvalidCacheEnvVar {
                    var: "XDG_CACHE_HOME",
                    err: CacheDirError::RelativePath,
                });
            }
            validate_no_parent_traversal(&base).map_err(|err| ScanError::InvalidCacheEnvVar {
                var: "XDG_CACHE_HOME",
                err,
            })?;
            return Ok(Self::Enabled {
                base,
                create_base: true,
                owned_segments: vec![String::from("nocket"), String::from("filters")],
            });
        }
        #[cfg(windows)]
        if let Some(local) = local_app_data.filter(|s| !s.is_empty()) {
            let base = PathBuf::from(local);
            if !base.is_absolute() {
                return Err(ScanError::InvalidCacheEnvVar {
                    var: "LOCALAPPDATA",
                    err: CacheDirError::RelativePath,
                });
            }
            validate_no_parent_traversal(&base).map_err(|err| ScanError::InvalidCacheEnvVar {
                var: "LOCALAPPDATA",
                err,
            })?;
            return Ok(Self::Enabled {
                base,
                create_base: true,
                owned_segments: vec![String::from("nocket"), String::from("filters")],
            });
        }
        #[cfg(not(windows))]
        let _ = local_app_data;

        if let Some(home) = home_dir.filter(|s| !s.is_empty()) {
            let base = PathBuf::from(home);
            if !base.is_absolute() {
                return Err(ScanError::InvalidCacheEnvVar {
                    var: "HOME",
                    err: CacheDirError::RelativePath,
                });
            }
            validate_no_parent_traversal(&base)
                .map_err(|err| ScanError::InvalidCacheEnvVar { var: "HOME", err })?;
            return Ok(Self::Enabled {
                base,
                create_base: false,
                owned_segments: vec![
                    String::from(".cache"),
                    String::from("nocket"),
                    String::from("filters"),
                ],
            });
        }

        Err(ScanError::CacheDirEnvUnavailable)
    }

    fn open_cache(&self) -> Result<Option<FilterDiskCache>, CacheError> {
        match self {
            Self::Disabled => Ok(None),
            Self::Enabled {
                base,
                create_base,
                owned_segments,
            } => {
                let seg_refs: Vec<&str> = owned_segments.iter().map(String::as_str).collect();
                FilterDiskCache::open(base, *create_base, &seg_refs).map(Some)
            }
        }
    }
}

/// Validated pre-execution plan for `nocket scan`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanPlan {
    watchlist: Vec<Digest>,
    mirror: EndpointUrl,
    expected_first_height: Option<u64>,
    expected_tip_filter_header: Option<FilterHeader>,
    cache: CachePlan,
    proof_packs: Vec<PathBuf>,
    checkpoint: Option<CheckpointPinPlan>,
}

impl ScanPlan {
    /// Validate all `nocket scan` arguments before touching network or disk.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        raw_first_names: &[String],
        raw_mirror: &str,
        expected_first_height: Option<u64>,
        expected_tip_filter_header_hex: Option<&str>,
        cache: CachePlan,
        proof_packs: Vec<PathBuf>,
        checkpoint_path: Option<PathBuf>,
        expected_checkpoint_id_hex: Option<&str>,
    ) -> Result<Self, ScanError> {
        if raw_first_names.is_empty() {
            return Err(ScanError::EmptyWatchlist);
        }
        let mut seen = BTreeSet::new();
        let mut watchlist = Vec::with_capacity(raw_first_names.len());
        for (idx, raw) in raw_first_names.iter().enumerate() {
            if let Ok(digest) = Digest::from_base58(raw) {
                if seen.insert(digest) {
                    if watchlist.len() >= MAX_WATCHLIST_LEN {
                        return Err(ScanError::WatchlistTooLarge);
                    }
                    watchlist.push(digest);
                }
            } else if SchnorrPubkey::from_base58(raw).is_ok() {
                return Err(ScanError::UnsupportedLegacyPubkey { index: idx + 1 });
            } else {
                return Err(ScanError::InvalidFirstName { index: idx + 1 });
            }
        }

        let mirror = EndpointUrl::parse(raw_mirror).map_err(ScanError::InvalidMirrorUrl)?;

        if let Some(h) = expected_first_height {
            if !h.is_multiple_of(FILTER_EPOCH_SIZE) {
                return Err(ScanError::UnalignedExpectedFirstHeight { height: h });
            }
        }

        let expected_tip_filter_header = match expected_tip_filter_header_hex {
            Some(hex) => Some(
                FilterHeader::from_hex(hex).map_err(|_| ScanError::InvalidExpectedTipHeaderHex)?,
            ),
            None => None,
        };

        if proof_packs.len() > MAX_HEADERS_PER_PACK {
            return Err(ScanError::TooManyProofPacks);
        }
        for path in &proof_packs {
            if path.file_name().is_none() {
                return Err(ScanError::InvalidProofPackPath);
            }
        }

        let checkpoint = CheckpointPinPlan::new(checkpoint_path, expected_checkpoint_id_hex)
            .map_err(ScanError::Checkpoint)?;

        Ok(Self {
            watchlist,
            mirror,
            expected_first_height,
            expected_tip_filter_header,
            cache,
            proof_packs,
            checkpoint,
        })
    }

    pub fn watchlist(&self) -> &[Digest] {
        &self.watchlist
    }

    pub fn mirror(&self) -> &EndpointUrl {
        &self.mirror
    }

    pub const fn expected_first_height(&self) -> Option<u64> {
        self.expected_first_height
    }

    pub const fn expected_tip_filter_header(&self) -> Option<FilterHeader> {
        self.expected_tip_filter_header
    }

    pub fn cache(&self) -> &CachePlan {
        &self.cache
    }

    pub fn proof_packs(&self) -> &[PathBuf] {
        &self.proof_packs
    }

    pub fn checkpoint(&self) -> Option<&CheckpointPinPlan> {
        self.checkpoint.as_ref()
    }
}

/// Per-identity verified scan result wrapping `nocket_core::ledger::IdentityBalance`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityScanEntry {
    pub balance: IdentityBalance,
    pub matched_height_count: u64,
    pub matched_heights: Vec<u64>,
    pub matched_tx_count: u64,
    pub matched_tx_ids: Vec<Digest>,
}

/// Product noun returned by [`run_private_scan`]; human and `--json` printers are pure peeks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanReport {
    pub filter_mirror: String,
    pub first_height: u64,
    pub first_height_pinned: bool,
    pub tip_height: u64,
    pub tip_block_id: Digest,
    pub tip_filter_header: FilterHeader,
    pub epochs_total: usize,
    pub epochs_cached: usize,
    pub epochs_fetched: usize,
    pub tail_fetched: bool,
    pub filters_scanned: u64,
    pub filter_hits: usize,
    pub false_positives: usize,
    pub hit_blocks_applied: usize,
    pub header_bound_hits: usize,
    pub rpc_quorum_k: usize,
    pub rpc_upstreams: usize,
    pub checkpoint: Option<ScanCheckpointSummary>,
    pub balances: Vec<IdentityScanEntry>,
}

/// RFC 8259 infallible JSON string literal encoder (always returns a quoted valid JSON string).
fn encode_json_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl ScanReport {
    /// Canonical single-line JSON report (`schema_version: 1`) wrapping single-owner
    /// [`IdentityBalance::to_json`] verbatim.
    pub fn to_json(&self) -> String {
        let mut balances_json = String::from("[");
        for (idx, entry) in self.balances.iter().enumerate() {
            if idx > 0 {
                balances_json.push(',');
            }
            let mut heights_json = String::from("[");
            for (hi, h) in entry.matched_heights.iter().enumerate() {
                if hi > 0 {
                    heights_json.push(',');
                }
                heights_json.push_str(&h.to_string());
            }
            heights_json.push(']');

            let mut txs_json = String::from("[");
            for (ti, tx) in entry.matched_tx_ids.iter().enumerate() {
                if ti > 0 {
                    txs_json.push(',');
                }
                txs_json.push('"');
                txs_json.push_str(&tx.to_base58());
                txs_json.push('"');
            }
            txs_json.push(']');

            balances_json.push_str(&format!(
                "{{\"balance\":{},\"matched_height_count\":{},\"matched_heights\":{heights_json},\"matched_tx_count\":{},\"matched_tx_ids\":{txs_json}}}",
                entry.balance.to_json(),
                entry.matched_height_count,
                entry.matched_tx_count,
            ));
        }
        balances_json.push(']');

        let checkpoint_json = match &self.checkpoint {
            None => String::from("null"),
            Some(cp) => format_scan_checkpoint_json(cp),
        };

        format!(
            "{{\"schema_version\":1,\"filter_mirror\":{},\"first_height\":{},\"first_height_pinned\":{},\"tip_height\":{},\"tip_block_id\":\"{}\",\"tip_filter_header\":\"{}\",\"epochs_total\":{},\"epochs_cached\":{},\"epochs_fetched\":{},\"tail_fetched\":{},\"filters_scanned\":{},\"filter_hits\":{},\"false_positives\":{},\"hit_blocks_applied\":{},\"header_bound_hits\":{},\"rpc_quorum_k\":{},\"rpc_upstreams\":{},\"checkpoint\":{checkpoint_json},\"balances\":{balances_json}}}",
            encode_json_string(&self.filter_mirror),
            self.first_height,
            self.first_height_pinned,
            self.tip_height,
            self.tip_block_id.to_base58(),
            self.tip_filter_header.to_hex(),
            self.epochs_total,
            self.epochs_cached,
            self.epochs_fetched,
            self.tail_fetched,
            self.filters_scanned,
            self.filter_hits,
            self.false_positives,
            self.hit_blocks_applied,
            self.header_bound_hits,
            self.rpc_quorum_k,
            self.rpc_upstreams,
        )
    }
}

/// Closed, strictly redacted error enum and sole exit-code table for `nocket scan`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScanError {
    // Exit 2 — CLI / plan validation errors
    EmptyWatchlist,
    WatchlistTooLarge,
    UnsupportedLegacyPubkey {
        index: usize,
    },
    InvalidFirstName {
        index: usize,
    },
    InvalidMirrorUrl(ConfigError),
    UnalignedExpectedFirstHeight {
        height: u64,
    },
    InvalidExpectedTipHeaderHex,
    InvalidCacheDirArg(CacheDirError),
    InvalidCacheEnvVar {
        var: &'static str,
        err: CacheDirError,
    },
    CacheDirEnvUnavailable,
    TooManyProofPacks,
    InvalidProofPackPath,
    ProofPackRead(usize, FileReadError),
    ProofPackCumulativeTooLarge,

    // Single-owner checkpoint validation / verification errors (exit 2 or 4)
    Checkpoint(CheckpointCliError),

    // Exit 3 (Divergence) or 4 (other quorum/skew/verify failures)
    Driver(DriverError),

    // Exit 4 — runtime mirror, cache, integrity, or ledger failures
    MirrorHttp(MirrorHttpError),
    MirrorMold(MirrorMoldError),
    Cache(CacheError),
    ExpectedFirstHeightMismatch {
        expected: u64,
        observed: u64,
    },
    ExpectedTipFilterHeaderMismatch,
    MirrorBehindVerifiedTip {
        mirror_tip: u64,
        verified_tip: u64,
    },
    BatchByteLenMismatch,
    BatchSha256Mismatch,
    BatchHeightRangeMismatch,
    TipBlockIdMismatch,
    FilterHeaderBlockIdMismatch {
        height: u64,
    },
    Filter(FilterError),
    TooManyHitBlocks,
    HitBlockMismatch {
        height: u64,
    },
    HitBlockParentMismatch {
        height: u64,
    },
    UnconfirmedBlockTx {
        height: u64,
        tx_id: Digest,
    },
    TxIdMismatch {
        height: u64,
        expected: Digest,
    },
    Ledger(LedgerError),
    InternalLedgerInvariant,
}

impl ScanError {
    /// Sole exit-code mapping for `nocket scan` (`0`/`2`/`3`/`4`).
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::EmptyWatchlist
            | Self::WatchlistTooLarge
            | Self::UnsupportedLegacyPubkey { .. }
            | Self::InvalidFirstName { .. }
            | Self::InvalidMirrorUrl(_)
            | Self::UnalignedExpectedFirstHeight { .. }
            | Self::InvalidExpectedTipHeaderHex
            | Self::InvalidCacheDirArg(_)
            | Self::InvalidCacheEnvVar { .. }
            | Self::CacheDirEnvUnavailable
            | Self::TooManyProofPacks
            | Self::InvalidProofPackPath
            | Self::ProofPackRead(_, _)
            | Self::ProofPackCumulativeTooLarge => ExitCode::from(2),
            Self::Checkpoint(err) => err.exit_code(),
            Self::Driver(err) => err.exit_code(),
            Self::MirrorHttp(_)
            | Self::MirrorMold(_)
            | Self::Cache(_)
            | Self::ExpectedFirstHeightMismatch { .. }
            | Self::ExpectedTipFilterHeaderMismatch
            | Self::MirrorBehindVerifiedTip { .. }
            | Self::BatchByteLenMismatch
            | Self::BatchSha256Mismatch
            | Self::BatchHeightRangeMismatch
            | Self::TipBlockIdMismatch
            | Self::FilterHeaderBlockIdMismatch { .. }
            | Self::Filter(_)
            | Self::TooManyHitBlocks
            | Self::HitBlockMismatch { .. }
            | Self::HitBlockParentMismatch { .. }
            | Self::UnconfirmedBlockTx { .. }
            | Self::TxIdMismatch { .. }
            | Self::Ledger(_)
            | Self::InternalLedgerInvariant => ExitCode::from(4),
        }
    }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyWatchlist => write!(f, "at least one --first-name is required"),
            Self::WatchlistTooLarge => {
                write!(f, "watchlist exceeds MAX_WATCHLIST_LEN ({MAX_WATCHLIST_LEN})")
            }
            Self::UnsupportedLegacyPubkey { index } => write!(
                f,
                "--first-name #{index} is a legacy v0 Schnorr public key; private balance scanning supports v1 note first-name digests only"
            ),
            Self::InvalidFirstName { index } => {
                write!(f, "--first-name #{index} is not a valid base58 Tip5 digest")
            }
            Self::InvalidMirrorUrl(err) => write!(f, "invalid --filter-mirror: {err}"),
            Self::UnalignedExpectedFirstHeight { height } => write!(
                f,
                "--expected-first-height ({height}) must be a multiple of {FILTER_EPOCH_SIZE}"
            ),
            Self::InvalidExpectedTipHeaderHex => {
                write!(f, "--expected-tip-filter-header must be 64 lowercase hex characters")
            }
            Self::InvalidCacheDirArg(err) => write!(f, "invalid --cache-dir: {err}"),
            Self::InvalidCacheEnvVar { var, err } => {
                write!(f, "invalid {var} environment variable: {err}")
            }
            Self::CacheDirEnvUnavailable => {
                #[cfg(windows)]
                {
                    write!(
                        f,
                        "cannot determine default cache directory (none of XDG_CACHE_HOME, LOCALAPPDATA, or HOME is set); pass --cache-dir <PATH> or --no-cache"
                    )
                }
                #[cfg(not(windows))]
                {
                    write!(
                        f,
                        "cannot determine default cache directory (neither XDG_CACHE_HOME nor HOME is set); pass --cache-dir <PATH> or --no-cache"
                    )
                }
            }
            Self::TooManyProofPacks => {
                write!(f, "--proof-pack count exceeds MAX_HEADERS_PER_PACK ({MAX_HEADERS_PER_PACK})")
            }
            Self::InvalidProofPackPath => {
                write!(f, "--proof-pack must specify a regular file path")
            }
            Self::ProofPackRead(idx, err) => write!(f, "--proof-pack #{idx}: {err}"),
            Self::ProofPackCumulativeTooLarge => write!(
                f,
                "cumulative --proof-pack input exceeds {MAX_PACK_TOTAL_INPUT_BYTES} bytes"
            ),
            Self::Checkpoint(err) => write!(f, "{err}"),
            Self::Driver(err) => write!(f, "{err}"),
            Self::MirrorHttp(err) => write!(f, "{err}"),
            Self::MirrorMold(err) => write!(f, "{err}"),
            Self::Cache(err) => write!(f, "{err}"),
            Self::ExpectedFirstHeightMismatch { expected, observed } => write!(
                f,
                "mirror first_height mismatch: expected #{expected}, observed #{observed}"
            ),
            Self::ExpectedTipFilterHeaderMismatch => {
                write!(f, "mirror tip_filter_header disagrees with --expected-tip-filter-header")
            }
            Self::MirrorBehindVerifiedTip {
                mirror_tip,
                verified_tip,
            } => write!(
                f,
                "filter mirror tip (#{mirror_tip}) is behind PoW-verified --proof-pack tip (#{verified_tip})"
            ),
            Self::BatchByteLenMismatch => {
                write!(f, "downloaded filter batch byte length disagrees with manifest")
            }
            Self::BatchSha256Mismatch => {
                write!(f, "downloaded filter batch SHA-256 disagrees with manifest")
            }
            Self::BatchHeightRangeMismatch => {
                write!(f, "decoded filter batch height range disagrees with manifest")
            }
            Self::TipBlockIdMismatch => {
                write!(f, "final filter block_id disagrees with head.json tip_block_id")
            }
            Self::FilterHeaderBlockIdMismatch { height } => write!(
                f,
                "filter block_id at height #{height} disagrees with PoW-verified header"
            ),
            Self::Filter(err) => write!(f, "filter verification failed: {err}"),
            Self::TooManyHitBlocks => {
                write!(f, "filter hit count exceeds MAX_APPLIED_HIT_BLOCKS ({MAX_APPLIED_HIT_BLOCKS})")
            }
            Self::HitBlockMismatch { height } => write!(
                f,
                "RPC GetBlockDetails at height #{height} disagrees with verified filter (height, block_id)"
            ),
            Self::HitBlockParentMismatch { height } => write!(
                f,
                "adjacent hit block at height #{height} has parent disagreeing with previous hit block_id"
            ),
            Self::UnconfirmedBlockTx { height, tx_id } => write!(
                f,
                "transaction {} listed in block #{height} is not confirmed",
                tx_id.to_base58()
            ),
            Self::TxIdMismatch { height, expected } => write!(
                f,
                "RPC GetTransactionDetails at height #{height} returned wrong tx_id (expected {})",
                expected.to_base58()
            ),
            Self::Ledger(err) => write!(f, "local watch ledger error: {err}"),
            Self::InternalLedgerInvariant => {
                write!(f, "internal watch ledger state invariant violation")
            }
        }
    }
}

impl std::error::Error for ScanError {}

fn load_proof_packs(
    driver: &VaneDriver,
    paths: &[PathBuf],
    checkpoint: Option<&Checkpoint>,
) -> Result<Option<CheckpointBinding>, ScanError> {
    let raw_packs = read_bounded_input_files(
        paths,
        true,
        MAX_HEADERS_PER_PACK,
        MAX_PROOF_PACK_BYTES,
        MAX_PACK_TOTAL_INPUT_BYTES,
    )
    .map_err(|err| match err {
        MultiFileReadError::EmptyInput => ScanError::TooManyProofPacks,
        MultiFileReadError::TooManyInputs { .. } => ScanError::TooManyProofPacks,
        MultiFileReadError::InputRead { index, err } => ScanError::ProofPackRead(index, err),
        MultiFileReadError::CumulativeTooLarge { .. } => ScanError::ProofPackCumulativeTooLarge,
    })?;

    if raw_packs.is_empty() {
        return Ok(None);
    }

    // Pass 1 (0 STARKs): validate pack framing, overlap conflicts, contiguity, header cap,
    // and optional checkpoint anchor match, returning packs sorted ascending by `first_height`.
    let prechecked =
        precheck_and_order_packs(raw_packs, checkpoint, driver.verified_header_count())
            .map_err(ScanError::Checkpoint)?;

    // Pass 2: verify each pack once in ascending order (with exact cross-pack work pre-check).
    for bytes in prechecked.ordered_bytes {
        let _ = driver.plan_pack_bounds(&bytes).map_err(ScanError::Driver)?;
        driver.verify_pack(bytes).map_err(ScanError::Driver)?;
    }

    // Pass 3: bind the full verified header span against the optional checkpoint via `nocket-core`.
    let Some(ckpt) = checkpoint else {
        return Ok(None);
    };
    let span_count = prechecked
        .span_max
        .checked_sub(prechecked.span_min)
        .and_then(|d| d.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(ScanError::InternalLedgerInvariant)?;
    let mut verified_headers: Vec<Header> = Vec::with_capacity(span_count);
    for h in prechecked.span_min..=prechecked.span_max {
        let Some(hdr) = driver.verified_header(h) else {
            return Err(ScanError::InternalLedgerInvariant);
        };
        verified_headers.push(hdr);
    }
    let binding = bind_scan_headers_against_checkpoint(&verified_headers, ckpt)
        .map_err(ScanError::Checkpoint)?;
    Ok(Some(binding))
}

fn tx_touches_identity(tx: &TxDetails, target: Digest) -> bool {
    if tx.outputs.iter().any(|o| o.target_digest == target) {
        return true;
    }
    match &tx.payload {
        TxDetailsPayload::V0 { inputs, .. } => inputs.iter().any(|i| i.note_first_name == target),
        TxDetailsPayload::V1 { inputs } => inputs.iter().any(|i| i.note_first_name == target),
    }
}

/// Record direct block/tx matches for watched identities and report whether the block affected
/// the ledger (direct v1 coinbase/tx match including 0-nick entries, or v0 incomplete coinbase).
fn record_block_matches(
    details: &BlockDetails,
    txs: &[TxDetails],
    delta: &nocket_core::ledger::BlockLedgerDelta,
    match_logs: &mut BTreeMap<Digest, (BoundedMatchLog<u64>, BoundedMatchLog<Digest>)>,
) -> bool {
    let is_v1_coinbase = matches!(details.coinbase, CoinbaseSplit::V1(_));
    let mut had_ledger_effect = false;
    for (&id, entry) in &delta.entries {
        let mut matched_txs: Vec<Digest> = Vec::new();
        let mut seen_tx = BTreeSet::new();
        for tx in txs {
            if tx_touches_identity(tx, id) && seen_tx.insert(tx.tx_id) {
                matched_txs.push(tx.tx_id);
            }
        }
        // In v1 blocks, `WatchLedger::apply_hit_block` only inserts `id` into `delta.entries`
        // when a v1 coinbase recipient or transaction output/input actually touched `id`
        // (including 0-nick outputs/coinbases). In v0 blocks, every watched `id` is inserted with
        // `incomplete_coinbase = true` to conservatively downgrade `Exact` -> `Bounded >= min`.
        let direct_match = is_v1_coinbase || !matched_txs.is_empty();
        if direct_match {
            had_ledger_effect = true;
            if let Some((hlog, tlog)) = match_logs.get_mut(&id) {
                hlog.push(details.height);
                for tx_id in matched_txs {
                    tlog.push(tx_id);
                }
            }
        } else if entry.incomplete_coinbase {
            // Block actively downgraded balance status via unexpanded v0 coinbase; do not misreport
            // it as an inert false positive.
            had_ledger_effect = true;
        }
    }
    had_ledger_effect
}

/// Execute a full private client-side `NGF1` balance scan against `fetcher` + `driver`.
pub async fn run_private_scan<F: MirrorFetcher>(
    plan: &ScanPlan,
    fetcher: &F,
    driver: &VaneDriver,
) -> Result<ScanReport, ScanError> {
    // 0. Optional checkpoint load & verification (0 STARKs, 0 network).
    let loaded_checkpoint = match plan.checkpoint() {
        Some(pin) => {
            let loaded = load_verified_checkpoint_file(pin).map_err(ScanError::Checkpoint)?;
            validate_scan_first_height_against_checkpoint(
                &loaded.checkpoint,
                plan.expected_first_height(),
            )
            .map_err(ScanError::Checkpoint)?;
            Some(loaded)
        }
        None => None,
    };

    // 1. Optional PoW proof-pack verification (with pre-STARK continuity & checkpoint binding).
    let pack_binding = load_proof_packs(
        driver,
        plan.proof_packs(),
        loaded_checkpoint.as_ref().map(|c| &c.checkpoint),
    )?;

    // Open disk cache (if enabled) before network work so symlink/dir errors fail early.
    let cache = plan.cache().open_cache().map_err(ScanError::Cache)?;

    // 2. Fetch & mold `filters/v1/head.json`.
    let head_bytes = fetcher
        .fetch(MirrorObject::Head, MAX_FILTER_HEAD_JSON_BYTES)
        .await
        .map_err(ScanError::MirrorHttp)?;
    let head = parse_filter_head_manifest(&head_bytes).map_err(ScanError::MirrorMold)?;

    // 3. Pin & anti-freeze checks.
    if let Some(loaded) = &loaded_checkpoint {
        verify_scan_head_against_checkpoint(&loaded.checkpoint, &head)
            .map_err(ScanError::Checkpoint)?;
    }
    if let Some(expected_first) = plan.expected_first_height() {
        if head.first_height() != expected_first {
            return Err(ScanError::ExpectedFirstHeightMismatch {
                expected: expected_first,
                observed: head.first_height(),
            });
        }
    }
    if let Some(expected_tip) = plan.expected_tip_filter_header() {
        if head.tip_filter_header() != expected_tip {
            return Err(ScanError::ExpectedTipFilterHeaderMismatch);
        }
    }
    if let Some(verified_tip) = driver.verified_tip() {
        if head.tip_height() < verified_tip.height() {
            return Err(ScanError::MirrorBehindVerifiedTip {
                mirror_tip: head.tip_height(),
                verified_tip: verified_tip.height(),
            });
        }
    }
    if let Some(verified_at_tip) = driver.verified_header(head.tip_height()) {
        if head.tip_block_id() != verified_at_tip.block_id() {
            return Err(ScanError::FilterHeaderBlockIdMismatch {
                height: head.tip_height(),
            });
        }
    }

    // 4. Fetch/cache & unconditionally mold `index/*.json` (without double-hashing cache hits).
    let mut batches: Vec<FilterBatchMeta> = Vec::new();
    let mut epochs_total = 0usize;
    if let Some(idx_ptr) = head.index() {
        let (idx_bytes, from_cache) = match &cache {
            Some(c) => match c
                .read_verified(idx_ptr.path(), idx_ptr.byte_len(), idx_ptr.sha256())
                .map_err(ScanError::Cache)?
            {
                Some(b) => (b, true),
                None => (
                    fetcher
                        .fetch(MirrorObject::Path(idx_ptr.path()), idx_ptr.byte_len())
                        .await
                        .map_err(ScanError::MirrorHttp)?,
                    false,
                ),
            },
            None => (
                fetcher
                    .fetch(MirrorObject::Path(idx_ptr.path()), idx_ptr.byte_len())
                    .await
                    .map_err(ScanError::MirrorHttp)?,
                false,
            ),
        };
        let index_manifest = if from_cache {
            parse_hash_verified_index_manifest(&idx_bytes, idx_ptr).map_err(|_| {
                ScanError::Cache(CacheError::CorruptEntry {
                    filename: idx_ptr.cache_filename(),
                })
            })?
        } else {
            parse_filter_index_manifest(&idx_bytes, idx_ptr).map_err(ScanError::MirrorMold)?
        };
        if let Some(loaded) = &loaded_checkpoint {
            verify_scan_batch_descriptors_against_checkpoint(
                &loaded.checkpoint,
                index_manifest.epochs(),
            )
            .map_err(ScanError::Checkpoint)?;
        }
        if !from_cache {
            if let Some(c) = &cache {
                c.write_verified(idx_ptr.path(), idx_ptr.sha256(), &idx_bytes)
                    .map_err(ScanError::Cache)?;
            }
        }
        epochs_total = index_manifest.epochs().len();
        batches.extend_from_slice(index_manifest.epochs());
    }

    let tail_fetched = head.tail().is_some();
    if let Some(tail) = head.tail() {
        if let Some(loaded) = &loaded_checkpoint {
            verify_scan_batch_descriptors_against_checkpoint(&loaded.checkpoint, &[*tail])
                .map_err(ScanError::Checkpoint)?;
        }
        batches.push(*tail);
    }

    // 5. Scan all batches strictly locally in memory (continuity already proven by head + index molds).
    let watchlist_identities: Vec<Identity> = plan
        .watchlist()
        .iter()
        .copied()
        .map(Identity::FirstName)
        .collect();
    let mut epochs_cached = 0usize;
    let mut epochs_fetched = 0usize;
    let mut filters_scanned = 0u64;
    let mut hits: Vec<(u64, Digest)> = Vec::new();
    let last_batch_idx = batches.len().saturating_sub(1);
    let mut checkpoint_filter_checked = false;

    for (batch_idx, desc) in batches.iter().enumerate() {
        let is_epoch = desc.is_epoch();
        let (bytes, from_cache) = if is_epoch {
            match &cache {
                Some(c) => match c
                    .read_verified(desc.path(), desc.byte_len(), desc.sha256())
                    .map_err(ScanError::Cache)?
                {
                    Some(b) => {
                        epochs_cached += 1;
                        (b, true)
                    }
                    None => {
                        epochs_fetched += 1;
                        (
                            fetcher
                                .fetch(MirrorObject::Path(desc.path()), desc.byte_len())
                                .await
                                .map_err(ScanError::MirrorHttp)?,
                            false,
                        )
                    }
                },
                None => {
                    epochs_fetched += 1;
                    (
                        fetcher
                            .fetch(MirrorObject::Path(desc.path()), desc.byte_len())
                            .await
                            .map_err(ScanError::MirrorHttp)?,
                        false,
                    )
                }
            }
        } else {
            (
                fetcher
                    .fetch(MirrorObject::Path(desc.path()), desc.byte_len())
                    .await
                    .map_err(ScanError::MirrorHttp)?,
                false,
            )
        };

        let corrupt_cache_err = || match desc.cache_filename() {
            Some(filename) => ScanError::Cache(CacheError::CorruptEntry { filename }),
            None => ScanError::InternalLedgerInvariant,
        };

        if !from_cache {
            if bytes.len() != desc.byte_len() {
                return Err(ScanError::BatchByteLenMismatch);
            }
            if !desc.sha256().verify_bytes(&bytes) {
                return Err(ScanError::BatchSha256Mismatch);
            }
        }

        let filters = match decode_filter_batch(&bytes) {
            Ok(f) => f,
            Err(_) if from_cache => return Err(corrupt_cache_err()),
            Err(err) => return Err(ScanError::Filter(err)),
        };
        let (Some(first_f), Some(last_f)) = (filters.first(), filters.last()) else {
            return Err(ScanError::Filter(FilterError::EmptyBatch));
        };
        if first_f.height() != desc.first_height() || last_f.height() != desc.last_height() {
            return Err(if from_cache {
                corrupt_cache_err()
            } else {
                ScanError::BatchHeightRangeMismatch
            });
        }
        if let Err(err) = verify_filter_header_chain(
            desc.prev_filter_header(),
            &filters,
            desc.end_filter_header(),
        ) {
            return Err(if from_cache {
                corrupt_cache_err()
            } else {
                ScanError::Filter(err)
            });
        }
        if batch_idx == last_batch_idx && last_f.block_id() != head.tip_block_id() {
            return Err(ScanError::TipBlockIdMismatch);
        }
        if let Some(loaded) = &loaded_checkpoint {
            if verify_scan_batch_against_checkpoint(&loaded.checkpoint, desc, &filters)
                .map_err(ScanError::Checkpoint)?
            {
                checkpoint_filter_checked = true;
            }
        }

        for f in &filters {
            if let Some(hdr) = driver.verified_header(f.height()) {
                if f.block_id() != hdr.block_id() {
                    return Err(ScanError::FilterHeaderBlockIdMismatch { height: f.height() });
                }
            }
            if f.matches_any(&watchlist_identities)
                .map_err(ScanError::Filter)?
            {
                if hits.len() >= MAX_APPLIED_HIT_BLOCKS {
                    return Err(ScanError::TooManyHitBlocks);
                }
                hits.push((f.height(), f.block_id()));
            }
        }
        filters_scanned = filters_scanned.saturating_add(filters.len() as u64);

        if is_epoch && !from_cache {
            if let Some(c) = &cache {
                c.write_verified(desc.path(), desc.sha256(), &bytes)
                    .map_err(ScanError::Cache)?;
            }
        }
    }

    if loaded_checkpoint.is_some() && !checkpoint_filter_checked {
        return Err(ScanError::InternalLedgerInvariant);
    }

    // 6. Resolve hits via `VaneDriver` (`k-of-n` quorum, zero watched identities on wire).
    let mut ledger = WatchLedger::new(&watchlist_identities).map_err(ScanError::Ledger)?;
    let mut match_logs: BTreeMap<Digest, (BoundedMatchLog<u64>, BoundedMatchLog<Digest>)> = plan
        .watchlist()
        .iter()
        .copied()
        .map(|d| (d, (BoundedMatchLog::new(), BoundedMatchLog::new())))
        .collect();

    let mut false_positives = 0usize;
    let mut header_bound_hits = 0usize;
    let mut last_applied: Option<(u64, Digest)> = None;

    for &(hit_height, hit_block_id) in &hits {
        let block_qv = driver
            .block(BlockSelector::Height(hit_height))
            .await
            .map_err(ScanError::Driver)?;
        let details = block_qv.value;
        if details.height != hit_height || details.block_id != hit_block_id {
            return Err(ScanError::HitBlockMismatch { height: hit_height });
        }
        if let Some(loaded) = &loaded_checkpoint {
            verify_hit_block_against_checkpoint(&loaded.checkpoint, &details)
                .map_err(ScanError::Checkpoint)?;
        }
        if let Some((prev_h, prev_id)) = last_applied {
            if prev_h.checked_add(1) == Some(hit_height) && details.parent != prev_id {
                return Err(ScanError::HitBlockParentMismatch { height: hit_height });
            }
        }

        let mut txs = Vec::with_capacity(details.tx_ids.len());
        for &tx_id in &details.tx_ids {
            let tx_qv = driver.tx(tx_id).await.map_err(ScanError::Driver)?;
            match tx_qv.value {
                TxLookup::Confirmed(tx_details) => {
                    if tx_details.tx_id != tx_id {
                        return Err(ScanError::TxIdMismatch {
                            height: hit_height,
                            expected: tx_id,
                        });
                    }
                    txs.push(tx_details);
                }
                TxLookup::Pending => {
                    return Err(ScanError::UnconfirmedBlockTx {
                        height: hit_height,
                        tx_id,
                    });
                }
            }
        }

        let verified_hdr = driver.verified_header(hit_height);
        let delta = ledger
            .apply_hit_block(&details, &txs, verified_hdr.as_ref())
            .map_err(ScanError::Ledger)?;

        if delta.header_verified {
            header_bound_hits += 1;
        }
        let had_effect = record_block_matches(&details, &txs, &delta, &mut match_logs);
        if !had_effect {
            false_positives += 1;
        }
        last_applied = Some((hit_height, hit_block_id));
    }

    // 7. Build product noun `ScanReport` in input watchlist order.
    let mut balances = Vec::with_capacity(plan.watchlist().len());
    for &first_name in plan.watchlist() {
        let Some(balance) = ledger.balance(first_name) else {
            return Err(ScanError::InternalLedgerInvariant);
        };
        let Some((hlog, tlog)) = match_logs.remove(&first_name) else {
            return Err(ScanError::InternalLedgerInvariant);
        };
        balances.push(IdentityScanEntry {
            balance,
            matched_height_count: hlog.total_count,
            matched_heights: hlog.first_items,
            matched_tx_count: tlog.total_count,
            matched_tx_ids: tlog.first_items,
        });
    }

    let checkpoint_summary = loaded_checkpoint.map(|loaded| ScanCheckpointSummary {
        checkpoint_id: loaded.checkpoint.checkpoint_id(),
        height: loaded.checkpoint.anchor().height(),
        filter_anchored: loaded.checkpoint.anchor().filter_anchor().is_some(),
        pack_binding,
    });
    let first_height_pinned = plan.expected_first_height().is_some()
        || checkpoint_summary
            .as_ref()
            .is_some_and(|cp| cp.filter_anchored);

    Ok(ScanReport {
        filter_mirror: plan.mirror().canonical_uri(),
        first_height: head.first_height(),
        first_height_pinned,
        tip_height: head.tip_height(),
        tip_block_id: head.tip_block_id(),
        tip_filter_header: head.tip_filter_header(),
        epochs_total,
        epochs_cached,
        epochs_fetched,
        tail_fetched,
        filters_scanned,
        filter_hits: hits.len(),
        false_positives,
        hit_blocks_applied: ledger.applied_block_count(),
        header_bound_hits,
        rpc_quorum_k: driver.required_quorum(),
        rpc_upstreams: driver.upstream_count(),
        checkpoint: checkpoint_summary,
        balances,
    })
}

#[cfg(test)]
mod tests {
    use nocket_core::ledger::{BalanceStatus, BlockLedgerDelta, IdentityBlockDelta};
    use nocket_core::rpc::{CoinbaseSplit, TxInputV1, TxOutput};
    use nocket_core::{BigNum, Target, Work};

    use super::*;
    use crate::filter_mirror::DEFAULT_FILTER_MIRROR;

    fn d(seed: u64) -> Digest {
        match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
            Ok(v) => v,
            Err(e) => panic!("valid digest: {e}"),
        }
    }

    #[test]
    fn scan_plan_validates_watchlist_legacy_pubkey_pins_cache_and_redacts_errors() {
        let fn1 = d(10).to_base58();
        let fn2 = d(20).to_base58();
        let legacy_v0 = match SchnorrPubkey::from_belts([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]) {
            Ok(pk) => pk.to_base58(),
            Err(e) => panic!("valid legacy pubkey: {e}"),
        };
        const BAD_SENTINEL: &str = "SECRET_BAD_FIRST_NAME_SENTINEL_123";

        // Deduplicates watchlist and accepts aligned pin + valid hex
        let plan = match ScanPlan::new(
            &[fn1.clone(), fn2.clone(), fn1.clone()],
            DEFAULT_FILTER_MIRROR,
            Some(40_960),
            Some(&FilterHeader([0xab; 32]).to_hex()),
            CachePlan::Disabled,
            Vec::new(),
            None,
            None,
        ) {
            Ok(p) => p,
            Err(e) => panic!("valid scan plan: {e}"),
        };
        assert_eq!(plan.watchlist(), &[d(10), d(20)]);

        // Empty watchlist -> exit 2
        let err_empty = match ScanPlan::new(
            &[],
            DEFAULT_FILTER_MIRROR,
            None,
            None,
            CachePlan::Disabled,
            Vec::new(),
            None,
            None,
        ) {
            Ok(_) => panic!("empty watchlist must fail"),
            Err(e) => e,
        };
        assert_eq!(err_empty, ScanError::EmptyWatchlist);
        assert_eq!(err_empty.exit_code(), ExitCode::from(2));

        // Legacy v0 pubkey explicitly refused -> exit 2
        let err_legacy = match ScanPlan::new(
            &[legacy_v0],
            DEFAULT_FILTER_MIRROR,
            None,
            None,
            CachePlan::Disabled,
            Vec::new(),
            None,
            None,
        ) {
            Ok(_) => panic!("legacy v0 pubkey must fail"),
            Err(e) => e,
        };
        assert_eq!(err_legacy, ScanError::UnsupportedLegacyPubkey { index: 1 });
        assert_eq!(err_legacy.exit_code(), ExitCode::from(2));

        // Invalid first_name refused and redacted (sentinel omitted)
        let err_bad = match ScanPlan::new(
            &[String::from(BAD_SENTINEL)],
            DEFAULT_FILTER_MIRROR,
            None,
            None,
            CachePlan::Disabled,
            Vec::new(),
            None,
            None,
        ) {
            Ok(_) => panic!("invalid first_name must fail"),
            Err(e) => e,
        };
        assert_eq!(err_bad, ScanError::InvalidFirstName { index: 1 });
        assert!(!err_bad.to_string().contains(BAD_SENTINEL));
        assert_eq!(err_bad.exit_code(), ExitCode::from(2));

        // Unaligned expected_first_height -> exit 2
        let err_unaligned = match ScanPlan::new(
            std::slice::from_ref(&fn1),
            DEFAULT_FILTER_MIRROR,
            Some(40_961),
            None,
            CachePlan::Disabled,
            Vec::new(),
            None,
            None,
        ) {
            Ok(_) => panic!("unaligned height must fail"),
            Err(e) => e,
        };
        assert_eq!(
            err_unaligned,
            ScanError::UnalignedExpectedFirstHeight { height: 40_961 }
        );
        assert_eq!(err_unaligned.exit_code(), ExitCode::from(2));

        // Bad hex tip filter header -> exit 2
        let err_hex = match ScanPlan::new(
            std::slice::from_ref(&fn1),
            DEFAULT_FILTER_MIRROR,
            None,
            Some("not-hex"),
            CachePlan::Disabled,
            Vec::new(),
            None,
            None,
        ) {
            Ok(_) => panic!("bad hex must fail"),
            Err(e) => e,
        };
        assert_eq!(err_hex, ScanError::InvalidExpectedTipHeaderHex);
        assert_eq!(err_hex.exit_code(), ExitCode::from(2));

        // --expected-checkpoint-id without --checkpoint delegates to CheckpointCliError -> exit 2
        let err_pin_req = match ScanPlan::new(
            &[fn1],
            DEFAULT_FILTER_MIRROR,
            None,
            None,
            CachePlan::Disabled,
            Vec::new(),
            None,
            Some(&"aa".repeat(32)),
        ) {
            Ok(_) => panic!("expected-checkpoint-id without checkpoint must fail"),
            Err(e) => e,
        };
        assert_eq!(
            err_pin_req,
            ScanError::Checkpoint(CheckpointCliError::ExpectedCheckpointIdRequiresCheckpoint)
        );
        assert_eq!(err_pin_req.exit_code(), ExitCode::from(2));

        // CachePlan validation: empty / `..` / unset env vars all fail closed with exit 2
        let err_dotdot =
            match CachePlan::resolve(Some(Path::new("/tmp/a/../b")), false, None, None, None) {
                Ok(_) => panic!(".. cache dir must fail"),
                Err(e) => e,
            };
        assert_eq!(err_dotdot.exit_code(), ExitCode::from(2));

        let err_unset = match CachePlan::resolve(None, false, None, None, None) {
            Ok(_) => panic!("unset env vars must fail"),
            Err(e) => e,
        };
        assert_eq!(err_unset, ScanError::CacheDirEnvUnavailable);
        assert_eq!(err_unset.exit_code(), ExitCode::from(2));

        // Relative XDG_CACHE_HOME / HOME report InvalidCacheEnvVar(RelativePath), not --cache-dir EmptyPath.
        let err_rel_xdg = match CachePlan::resolve(None, false, Some("relative/cache"), None, None)
        {
            Ok(_) => panic!("relative XDG_CACHE_HOME must fail"),
            Err(e) => e,
        };
        assert_eq!(
            err_rel_xdg,
            ScanError::InvalidCacheEnvVar {
                var: "XDG_CACHE_HOME",
                err: CacheDirError::RelativePath,
            }
        );
        assert!(err_rel_xdg.to_string().contains("XDG_CACHE_HOME"));
        assert!(!err_rel_xdg.to_string().contains("--cache-dir"));
        assert_eq!(err_rel_xdg.exit_code(), ExitCode::from(2));

        // Watchlist > MAX_WATCHLIST_LEN fails closed -> exit 2
        let too_many: Vec<String> = (1..=(MAX_WATCHLIST_LEN as u64 + 1))
            .map(|i| d(i * 10).to_base58())
            .collect();
        let err_many = match ScanPlan::new(
            &too_many,
            DEFAULT_FILTER_MIRROR,
            None,
            None,
            CachePlan::Disabled,
            Vec::new(),
            None,
            None,
        ) {
            Ok(_) => panic!("watchlist > MAX_WATCHLIST_LEN must fail"),
            Err(e) => e,
        };
        assert_eq!(err_many, ScanError::WatchlistTooLarge);
        assert_eq!(err_many.exit_code(), ExitCode::from(2));
    }

    #[test]
    fn bounded_match_log_counts_all_257_matches_while_capping_preview_at_256() {
        let watched = d(77);
        let other = d(88);
        let mut match_logs =
            BTreeMap::from([(watched, (BoundedMatchLog::new(), BoundedMatchLog::new()))]);
        let mut expected_heights = Vec::new();
        let mut expected_txs = Vec::new();

        for i in 0u64..257 {
            let h = 40_960 + i;
            let blk_id = d(1_000 + i);
            let tx_id = d(10_000 + i);
            expected_heights.push(h);
            expected_txs.push(tx_id);

            let details = BlockDetails {
                height: h,
                block_id: blk_id,
                parent: d(999 + i),
                version: 1,
                timestamp: 1_700_000_000 + i,
                epoch_counter: 1,
                target: Target::new(match BigNum::from_le_bytes(&[1]) {
                    Ok(v) => v,
                    Err(e) => panic!("target bignum: {e}"),
                }),
                accumulated_work: Work::new({
                    let mut raw = (1u64 + i).to_le_bytes().to_vec();
                    while raw.last() == Some(&0) {
                        raw.pop();
                    }
                    match BigNum::from_le_bytes(&raw) {
                        Ok(v) => v,
                        Err(e) => panic!("work bignum: {e}"),
                    }
                }),
                pow_present: true,
                msg_raw: Vec::new(),
                tx_ids: vec![tx_id],
                coinbase: CoinbaseSplit::V1(Vec::new()),
            };
            let tx = TxDetails {
                tx_id,
                block_id: blk_id,
                parent: details.parent,
                height: h,
                timestamp: details.timestamp,
                size_bytes: 128,
                total_output: 10,
                fee: 1,
                outputs: vec![TxOutput {
                    target_digest: watched,
                    amount: 10,
                    lock_summary: String::new(),
                }],
                payload: TxDetailsPayload::V1 {
                    inputs: vec![TxInputV1 {
                        note_first_name: other,
                    }],
                },
            };
            let mut entries = BTreeMap::new();
            entries.insert(
                watched,
                IdentityBlockDelta {
                    received_nicks: 10,
                    exact_spent_nicks: 0,
                    ambiguous_spends: Vec::new(),
                    ambiguous_count: 0,
                    ambiguous_max_sum: 0,
                    incomplete_coinbase: false,
                },
            );
            let delta = BlockLedgerDelta {
                height: h,
                block_id: blk_id,
                header_verified: false,
                entries,
            };
            let active = record_block_matches(&details, &[tx], &delta, &mut match_logs);
            assert!(active);
        }

        let (hlog, tlog) = match match_logs.get(&watched) {
            Some(l) => l,
            None => panic!("missing match log"),
        };
        assert_eq!(hlog.total_count, 257);
        assert_eq!(hlog.first_items.len(), MAX_REPORTED_MATCHED_ITEMS);
        assert_eq!(
            hlog.first_items,
            expected_heights[..MAX_REPORTED_MATCHED_ITEMS]
        );

        assert_eq!(tlog.total_count, 257);
        assert_eq!(tlog.first_items.len(), MAX_REPORTED_MATCHED_ITEMS);
        assert_eq!(tlog.first_items, expected_txs[..MAX_REPORTED_MATCHED_ITEMS]);

        // Zero-nick v1 tx match is NOT misclassified as a false positive, and v0 incomplete
        // coinbase blocks are NOT misclassified as inert false positives either.
        let zero_tx_id = d(99_999);
        let zero_blk = BlockDetails {
            height: 50_000,
            block_id: d(50_000),
            parent: d(49_999),
            version: 1,
            timestamp: 1_700_050_000,
            epoch_counter: 1,
            target: Target::new(match BigNum::from_le_bytes(&[1]) {
                Ok(v) => v,
                Err(e) => panic!("{e}"),
            }),
            accumulated_work: Work::new(match BigNum::from_le_bytes(&[2]) {
                Ok(v) => v,
                Err(e) => panic!("{e}"),
            }),
            pow_present: true,
            msg_raw: Vec::new(),
            tx_ids: vec![zero_tx_id],
            coinbase: CoinbaseSplit::V1(Vec::new()),
        };
        let zero_tx = TxDetails {
            tx_id: zero_tx_id,
            block_id: zero_blk.block_id,
            parent: zero_blk.parent,
            height: zero_blk.height,
            timestamp: zero_blk.timestamp,
            size_bytes: 64,
            total_output: 0,
            fee: 0,
            outputs: vec![TxOutput {
                target_digest: watched,
                amount: 0,
                lock_summary: String::new(),
            }],
            payload: TxDetailsPayload::V1 {
                inputs: vec![TxInputV1 {
                    note_first_name: other,
                }],
            },
        };
        let zero_delta = BlockLedgerDelta {
            height: zero_blk.height,
            block_id: zero_blk.block_id,
            header_verified: false,
            entries: BTreeMap::from([(
                watched,
                IdentityBlockDelta {
                    received_nicks: 0,
                    exact_spent_nicks: 0,
                    ambiguous_spends: Vec::new(),
                    ambiguous_count: 0,
                    ambiguous_max_sum: 0,
                    incomplete_coinbase: false,
                },
            )]),
        };
        let mut edge_logs =
            BTreeMap::from([(watched, (BoundedMatchLog::new(), BoundedMatchLog::new()))]);
        assert!(record_block_matches(
            &zero_blk,
            &[zero_tx],
            &zero_delta,
            &mut edge_logs
        ));
        assert_eq!(edge_logs[&watched].0.first_items, vec![50_000]);
        assert_eq!(edge_logs[&watched].1.first_items, vec![zero_tx_id]);

        let mut v0_blk = zero_blk;
        v0_blk.height = 100;
        v0_blk.tx_ids.clear();
        v0_blk.coinbase = CoinbaseSplit::V0Summary {
            entry_count: 1,
            note: String::new(),
        };
        let v0_delta = BlockLedgerDelta {
            height: 100,
            block_id: v0_blk.block_id,
            header_verified: false,
            entries: BTreeMap::from([(
                watched,
                IdentityBlockDelta {
                    received_nicks: 0,
                    exact_spent_nicks: 0,
                    ambiguous_spends: Vec::new(),
                    ambiguous_count: 0,
                    ambiguous_max_sum: 0,
                    incomplete_coinbase: true,
                },
            )]),
        };
        assert!(record_block_matches(
            &v0_blk,
            &[],
            &v0_delta,
            &mut edge_logs
        ));
        assert_eq!(edge_logs[&watched].0.first_items, vec![50_000]);

        // Also check ScanReport::to_json embeds IdentityBalance::to_json verbatim, includes
        // `first_height_pinned`, and properly escapes JSON characters in `filter_mirror`.
        let bal = IdentityBalance {
            first_name: watched,
            total_received: 2_570,
            exact_spent: 0,
            ambiguous_count: 0,
            ambiguous_max_sum: 0,
            ambiguous_spends: Vec::new(),
            incomplete_coinbase_count: 0,
            incomplete_coinbase_heights: Vec::new(),
            status: BalanceStatus::Exact {
                balance_nicks: 2_570,
            },
        };
        let report = ScanReport {
            filter_mirror: String::from("https://snapshots.nockanalytics.com:443/\"quoted\""),
            first_height: 40_960,
            first_height_pinned: true,
            tip_height: 41_216,
            tip_block_id: d(1_256),
            tip_filter_header: FilterHeader([0x44; 32]),
            epochs_total: 0,
            epochs_cached: 0,
            epochs_fetched: 0,
            tail_fetched: true,
            filters_scanned: 257,
            filter_hits: 257,
            false_positives: 0,
            hit_blocks_applied: 257,
            header_bound_hits: 0,
            rpc_quorum_k: 2,
            rpc_upstreams: 2,
            checkpoint: None,
            balances: vec![IdentityScanEntry {
                balance: bal.clone(),
                matched_height_count: hlog.total_count,
                matched_heights: hlog.first_items.clone(),
                matched_tx_count: tlog.total_count,
                matched_tx_ids: tlog.first_items.clone(),
            }],
        };
        let json = report.to_json();
        let parsed: serde_json::Value = match serde_json::from_str(&json) {
            Ok(v) => v,
            Err(e) => panic!("ScanReport::to_json must be valid JSON: {e}"),
        };
        assert_eq!(parsed["first_height_pinned"], serde_json::json!(true));
        assert_eq!(parsed["checkpoint"], serde_json::Value::Null);
        assert_eq!(
            parsed["filter_mirror"],
            serde_json::json!("https://snapshots.nockanalytics.com:443/\"quoted\"")
        );
        assert!(json.contains(&format!("\"balance\":{}", bal.to_json())));
        assert!(json.contains("\"matched_height_count\":257"));
        assert!(json.contains("\"matched_tx_count\":257"));
    }
}
