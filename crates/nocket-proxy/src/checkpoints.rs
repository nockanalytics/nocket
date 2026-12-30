//! Single-owner CLI orchestration for `NKC1` checkpoints (`build-checkpoint`, `verify-checkpoint`,
//! `verify-pack --checkpoint`, and `scan --checkpoint`).
//!
//! Workspace Laws & Security Invariants:
//! - Zero `NKC1` codec, PoW verification, `NPK1` framing, or `FILT-02` math in `nocket-proxy`:
//!   every cryptographic and structural invariant delegates strictly to `nocket_core::{checkpoint,
//!   filter, reducer}`.
//! - All file-size ceilings are imported directly from `nocket-core` (`MAX_CHECKPOINT_BYTES`,
//!   `MAX_PROOF_PACK_BYTES`, `MAX_VERIFY_PAGE_BYTES`, `MAX_FILTER_BATCH_BYTES`,
//!   `MAX_CACHED_HEADERS`) — zero shadow numeric literals.
//! - Offline commands (`build-checkpoint`, `verify-checkpoint`, `verify-pack`) run on a fresh
//!   offline 1-of-1 `KernelState` with zero RPC endpoints or network calls.
//! - Single JSON binding noun (`format_pack_binding_json`, key `"pack_binding"`) and uniform
//!   base-10 decimal-string encoding for all `u64` height fields matching `docs/checkpoints-v1.md`.
//! - Strictly redacted `Display` outputs (zero raw untrusted paths, hex inputs, or watched IDs).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nocket_core::checkpoint::{
    format_bignum_be_hex, verify_filter_header_against_checkpoint,
    verify_headers_against_checkpoint, verify_pack_against_checkpoint, Checkpoint,
    CheckpointAnchor, CheckpointBinding, CheckpointBindingKind, CheckpointError, CheckpointId,
    CheckpointProof, FilterAnchor, Network, MAX_CHECKPOINT_BYTES,
};
use nocket_core::filter::{
    decode_filter_batch, BlockFilter, FilterError, FilterHeader, MAX_FILTER_BATCH_BYTES,
};
use nocket_core::quorum::{KofN, QuorumOutcome, SkewPolicy, UpstreamFailure, UpstreamId};
use nocket_core::reducer::{
    reduce, Card, Event, KernelState, PackPlanEntry, PackPlanError, ReducerError, RequestId,
    MAX_CACHED_HEADERS, MAX_PROOF_PACK_BYTES, MAX_VERIFY_PAGE_BYTES,
};
use nocket_core::rpc::BlockDetails;
use nocket_core::{Digest, Header, VerifyError};

use crate::filter_mirror::{FilterBatchMeta, FilterHeadManifest, Sha256Hex};
use crate::fs_io::{
    atomic_write_file, read_bounded_regular_file, validate_out_path, AtomicWriteError,
    FileReadError, WriteMode,
};

fn offline_kernel() -> Result<KernelState, CheckpointCliError> {
    let k_of_n =
        KofN::new(1, vec![UpstreamId(0)]).map_err(|_| CheckpointCliError::InternalInvariant)?;
    Ok(KernelState::init(k_of_n, SkewPolicy::default_policy()))
}

pub fn binding_kind_str(kind: CheckpointBindingKind) -> &'static str {
    match kind {
        CheckpointBindingKind::Included => "included",
        CheckpointBindingKind::Extended => "extended",
    }
}

/// Single-owner CLI pin plan shared by `verify-checkpoint`, `verify-pack --checkpoint`, and
/// `scan --checkpoint`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointPinPlan {
    path: PathBuf,
    expected_checkpoint_id: Option<CheckpointId>,
}

impl CheckpointPinPlan {
    /// Parse and validate `--checkpoint` + optional `--expected-checkpoint-id` before any I/O.
    pub fn new(
        checkpoint_path: Option<PathBuf>,
        expected_checkpoint_id_hex: Option<&str>,
    ) -> Result<Option<Self>, CheckpointCliError> {
        let Some(path) = checkpoint_path else {
            if expected_checkpoint_id_hex.is_some() {
                return Err(CheckpointCliError::ExpectedCheckpointIdRequiresCheckpoint);
            }
            return Ok(None);
        };
        if path.file_name().is_none() {
            return Err(CheckpointCliError::InvalidCheckpointPath);
        }
        let expected_checkpoint_id = match expected_checkpoint_id_hex {
            Some(hex) => Some(
                CheckpointId::from_hex(hex)
                    .map_err(|_| CheckpointCliError::InvalidExpectedCheckpointIdHex)?,
            ),
            None => None,
        };
        Ok(Some(Self {
            path,
            expected_checkpoint_id,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub const fn expected_checkpoint_id(&self) -> Option<CheckpointId> {
        self.expected_checkpoint_id
    }
}

/// Decoded and proof-verified `NKC1` checkpoint paired with its raw file length and SHA-256.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadedCheckpoint {
    pub checkpoint: Checkpoint,
    pub byte_len: usize,
    pub sha256: Sha256Hex,
}

/// Decode raw `NKC1` bytes, enforce `verify_proof()` BEFORE any ID pin, and check optional
/// `expected_checkpoint_id`.
pub fn decode_and_verify_checkpoint_bytes(
    bytes: &[u8],
    expected_checkpoint_id: Option<CheckpointId>,
) -> Result<LoadedCheckpoint, CheckpointCliError> {
    let checkpoint = Checkpoint::decode_nkc1(bytes).map_err(CheckpointCliError::Checkpoint)?;
    checkpoint
        .verify_proof()
        .map_err(CheckpointCliError::Checkpoint)?;
    if let Some(expected) = expected_checkpoint_id {
        if checkpoint.checkpoint_id() != expected {
            return Err(CheckpointCliError::ExpectedCheckpointIdMismatch);
        }
    }
    Ok(LoadedCheckpoint {
        checkpoint,
        byte_len: bytes.len(),
        sha256: Sha256Hex::of_bytes(bytes),
    })
}

/// Read, decode, proof-verify, and pin-check an `NKC1` file from a validated [`CheckpointPinPlan`].
pub fn load_verified_checkpoint_file(
    pin: &CheckpointPinPlan,
) -> Result<LoadedCheckpoint, CheckpointCliError> {
    let bytes = read_bounded_regular_file(pin.path(), MAX_CHECKPOINT_BYTES)
        .map_err(CheckpointCliError::CheckpointFileRead)?;
    decode_and_verify_checkpoint_bytes(&bytes, pin.expected_checkpoint_id())
}

/// Closed header input source for `nocket build-checkpoint`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointHeaderSource {
    Pack(PathBuf),
    Page(PathBuf),
}

/// Validated pre-execution plan for `nocket build-checkpoint`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildCheckpointPlan {
    source: CheckpointHeaderSource,
    height: Option<u64>,
    filter_anchor: Option<FilterAnchor>,
    out: PathBuf,
    out_parent: PathBuf,
}

impl BuildCheckpointPlan {
    /// Validate all `build-checkpoint` CLI flags and output path BEFORE reading inputs or running PoW.
    pub fn new(
        pack: Option<PathBuf>,
        page: Option<PathBuf>,
        height: Option<u64>,
        filter_first_height: Option<u64>,
        filter_header_hex: Option<&str>,
        out: PathBuf,
    ) -> Result<Self, CheckpointCliError> {
        let source = match (pack, page) {
            (Some(p), None) => {
                if p.file_name().is_none() {
                    return Err(CheckpointCliError::InvalidInputPath);
                }
                CheckpointHeaderSource::Pack(p)
            }
            (None, Some(p)) => {
                if p.file_name().is_none() {
                    return Err(CheckpointCliError::InvalidInputPath);
                }
                CheckpointHeaderSource::Page(p)
            }
            _ => return Err(CheckpointCliError::InvalidHeaderSourceCombination),
        };

        let filter_anchor = match (filter_first_height, filter_header_hex) {
            (None, None) => None,
            (Some(first_h), Some(hex)) => {
                let fh = FilterHeader::from_hex(hex)
                    .map_err(|_| CheckpointCliError::InvalidFilterHeaderHex)?;
                let fa = FilterAnchor::new(first_h, fh)
                    .map_err(CheckpointCliError::InvalidFilterAnchor)?;
                if let Some(target_h) = height {
                    if fa.first_height() > target_h {
                        return Err(CheckpointCliError::FilterAnchorAfterTargetHeight {
                            first_height: fa.first_height(),
                            height: target_h,
                        });
                    }
                }
                Some(fa)
            }
            _ => return Err(CheckpointCliError::IncompleteFilterAnchorFlags),
        };

        let out_parent = validate_out_path(&out).map_err(CheckpointCliError::OutPath)?;

        Ok(Self {
            source,
            height,
            filter_anchor,
            out,
            out_parent,
        })
    }
}

/// Built canonical `NKC1` checkpoint artifact written atomically to disk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltCheckpoint {
    pub checkpoint: Checkpoint,
    pub byte_len: usize,
    pub sha256: Sha256Hex,
}

impl BuiltCheckpoint {
    /// Canonical single-line JSON envelope wrapping [`Checkpoint::to_json`] verbatim.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema_version\":1,\"checkpoint\":{},\"byte_len\":{},\"sha256\":\"{}\"}}",
            self.checkpoint.to_json(),
            self.byte_len,
            self.sha256.to_hex(),
        )
    }
}

/// Validated pre-execution plan for `nocket verify-checkpoint`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyCheckpointPlan {
    pin: CheckpointPinPlan,
    pack_path: Option<PathBuf>,
    filters_path: Option<PathBuf>,
    prev_filter_header: Option<FilterHeader>,
}

impl VerifyCheckpointPlan {
    pub fn new(
        path: PathBuf,
        expected_checkpoint_id_hex: Option<&str>,
        pack_path: Option<PathBuf>,
        filters_path: Option<PathBuf>,
        prev_filter_header_hex: Option<&str>,
    ) -> Result<Self, CheckpointCliError> {
        let Some(pin) = CheckpointPinPlan::new(Some(path), expected_checkpoint_id_hex)? else {
            return Err(CheckpointCliError::InvalidCheckpointPath);
        };
        if let Some(ref p) = pack_path {
            if p.file_name().is_none() {
                return Err(CheckpointCliError::InvalidInputPath);
            }
        }
        if let Some(ref f) = filters_path {
            if f.file_name().is_none() {
                return Err(CheckpointCliError::InvalidInputPath);
            }
        }
        let prev_filter_header = match prev_filter_header_hex {
            None => None,
            Some(_) if filters_path.is_none() => {
                return Err(CheckpointCliError::PrevFilterHeaderRequiresFilters);
            }
            Some(hex) => Some(
                FilterHeader::from_hex(hex)
                    .map_err(|_| CheckpointCliError::InvalidPrevFilterHeaderHex)?,
            ),
        };
        Ok(Self {
            pin,
            pack_path,
            filters_path,
            prev_filter_header,
        })
    }
}

/// Verified `FILT-02` filter batch binding reported by `verify-checkpoint`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedFilterBinding {
    pub first_height: u64,
    pub last_height: u64,
    pub end_filter_header: FilterHeader,
}

/// Verified result of `nocket verify-checkpoint`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCheckpointReport {
    pub loaded: LoadedCheckpoint,
    pub pack_binding: Option<CheckpointBinding>,
    pub filter_binding: Option<VerifiedFilterBinding>,
}

impl VerifiedCheckpointReport {
    /// Canonical single-line JSON envelope wrapping [`Checkpoint::to_json`] and
    /// [`format_pack_binding_json`] verbatim.
    pub fn to_json(&self) -> String {
        let pack_json = match &self.pack_binding {
            None => String::from("null"),
            Some(b) => format_pack_binding_json(b),
        };
        let filter_json = match self.filter_binding {
            None => String::from("null"),
            Some(fb) => {
                format_filter_binding_json(fb.first_height, fb.last_height, fb.end_filter_header)
            }
        };
        format!(
            "{{\"schema_version\":1,\"checkpoint\":{},\"byte_len\":{},\"sha256\":\"{}\",\"pack_binding\":{pack_json},\"filter_binding\":{filter_json}}}",
            self.loaded.checkpoint.to_json(),
            self.loaded.byte_len,
            self.loaded.sha256.to_hex(),
        )
    }
}

/// Validated pre-execution plan for offline `nocket verify-pack`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyPackPlan {
    pack_path: PathBuf,
    checkpoint_pin: Option<CheckpointPinPlan>,
}

impl VerifyPackPlan {
    pub fn new(
        pack_path: PathBuf,
        checkpoint_path: Option<PathBuf>,
        expected_checkpoint_id_hex: Option<&str>,
    ) -> Result<Self, CheckpointCliError> {
        if pack_path.file_name().is_none() {
            return Err(CheckpointCliError::InvalidInputPath);
        }
        let checkpoint_pin = CheckpointPinPlan::new(checkpoint_path, expected_checkpoint_id_hex)?;
        Ok(Self {
            pack_path,
            checkpoint_pin,
        })
    }
}

/// Verified result of offline `nocket verify-pack` (with optional checkpoint binding).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPackReport {
    pub first_height: u64,
    pub last_height: u64,
    pub tip: Header,
    pub byte_len: usize,
    pub sha256: Sha256Hex,
    pub checkpoint_id: Option<CheckpointId>,
    pub checkpoint_height: Option<u64>,
    pub pack_binding: Option<CheckpointBinding>,
}

impl VerifiedPackReport {
    /// Canonical single-line JSON envelope (all `u64` height fields as base-10 decimal strings).
    pub fn to_json(&self) -> String {
        let ckpt_id_json = match self.checkpoint_id {
            None => String::from("null"),
            Some(id) => format!("\"{}\"", id.to_hex()),
        };
        let ckpt_height_json = match self.checkpoint_height {
            None => String::from("null"),
            Some(h) => format!("\"{h}\""),
        };
        let pack_binding_json = match &self.pack_binding {
            None => String::from("null"),
            Some(b) => format_pack_binding_json(b),
        };
        format!(
            "{{\"schema_version\":1,\"first_height\":\"{}\",\"last_height\":\"{}\",\"tip_height\":\"{}\",\"tip_block_id\":\"{}\",\"tip_accumulated_work_hex\":\"{}\",\"byte_len\":{},\"sha256\":\"{}\",\"checkpoint_id\":{ckpt_id_json},\"checkpoint_height\":{ckpt_height_json},\"pack_binding\":{pack_binding_json}}}",
            self.first_height,
            self.last_height,
            self.tip.height(),
            self.tip.block_id().to_base58(),
            format_bignum_be_hex(self.tip.accumulated_work().as_bignum()),
            self.byte_len,
            self.sha256.to_hex(),
        )
    }
}

/// Checkpoint verification summary embedded inside [`crate::scan::ScanReport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanCheckpointSummary {
    pub checkpoint_id: CheckpointId,
    pub height: u64,
    pub filter_anchored: bool,
    pub pack_binding: Option<CheckpointBinding>,
}

/// Single canonical JSON encoder for [`CheckpointBinding`] (reused across all CLI envelopes).
pub fn format_pack_binding_json(binding: &CheckpointBinding) -> String {
    format!(
        "{{\"kind\":\"{}\",\"first_height\":\"{}\",\"last_height\":\"{}\",\"tip_block_id\":\"{}\",\"tip_accumulated_work_hex\":\"{}\"}}",
        binding_kind_str(binding.kind()),
        binding.first_height(),
        binding.last_height(),
        binding.tip_block_id().to_base58(),
        format_bignum_be_hex(binding.tip_accumulated_work().as_bignum()),
    )
}

/// Single canonical JSON encoder for filter-anchor batch bindings.
pub fn format_filter_binding_json(
    first_height: u64,
    last_height: u64,
    end_header: FilterHeader,
) -> String {
    format!(
        "{{\"first_height\":\"{first_height}\",\"last_height\":\"{last_height}\",\"end_filter_header\":\"{}\"}}",
        end_header.to_hex(),
    )
}

/// Single canonical JSON encoder for [`ScanCheckpointSummary`].
pub fn format_scan_checkpoint_json(summary: &ScanCheckpointSummary) -> String {
    let pack_binding_json = match &summary.pack_binding {
        None => String::from("null"),
        Some(b) => format_pack_binding_json(b),
    };
    format!(
        "{{\"checkpoint_id\":\"{}\",\"height\":\"{}\",\"filter_anchored\":{},\"pack_binding\":{pack_binding_json}}}",
        summary.checkpoint_id.to_hex(),
        summary.height,
        summary.filter_anchored,
    )
}

/// Closed, strictly redacted error enum and sole exit-code owner for CLI checkpoint operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointCliError {
    // Exit 2 — CLI argument, flag-combination, and file I/O errors
    InvalidCheckpointPath,
    InvalidInputPath,
    InvalidHeaderSourceCombination,
    ExpectedCheckpointIdRequiresCheckpoint,
    InvalidExpectedCheckpointIdHex,
    IncompleteFilterAnchorFlags,
    InvalidFilterHeaderHex,
    InvalidFilterAnchor(CheckpointError),
    FilterAnchorAfterTargetHeight {
        first_height: u64,
        height: u64,
    },
    PrevFilterHeaderRequiresFilters,
    InvalidPrevFilterHeaderHex,
    TargetHeightOutsideInput {
        requested: u64,
        first_height: u64,
        last_height: u64,
    },
    CheckpointFirstHeightConflict {
        expected: u64,
        limit_height: u64,
        has_filter_anchor: bool,
    },
    CheckpointFileRead(FileReadError),
    PackFileRead(FileReadError),
    PageFileRead(FileReadError),
    FilterFileRead(FileReadError),
    OutPath(AtomicWriteError),
    AtomicWrite(AtomicWriteError),
    TooManyProofPackHeaders,

    // Exit 4 — cryptographic, continuity, tamper, or integrity refusals
    Checkpoint(CheckpointError),
    ExpectedCheckpointIdMismatch,
    PackVerify(VerifyError),
    PackReducer(ReducerError),
    PageVerify(VerifyError),
    PageVerificationFailed,
    FilterDecode(FilterError),
    PackConflict {
        height: u64,
    },
    DiscontinuousPacks {
        prev: u64,
        next: u64,
    },
    MirrorBehindCheckpoint {
        mirror_tip: u64,
        checkpoint_height: u64,
    },
    CheckpointBeforeMirrorRange {
        checkpoint_height: u64,
        mirror_first_height: u64,
    },
    ExpectedFirstHeightMismatch {
        expected: u64,
        observed: u64,
    },
    HitBlockCheckpointMismatch {
        height: u64,
    },
    InternalInvariant,
}

impl CheckpointCliError {
    /// Deterministic CLI exit code (`2` for invalid flags/files/bounds, `4` for cryptographic/integrity).
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidCheckpointPath
            | Self::InvalidInputPath
            | Self::InvalidHeaderSourceCombination
            | Self::ExpectedCheckpointIdRequiresCheckpoint
            | Self::InvalidExpectedCheckpointIdHex
            | Self::IncompleteFilterAnchorFlags
            | Self::InvalidFilterHeaderHex
            | Self::InvalidFilterAnchor(_)
            | Self::FilterAnchorAfterTargetHeight { .. }
            | Self::PrevFilterHeaderRequiresFilters
            | Self::InvalidPrevFilterHeaderHex
            | Self::TargetHeightOutsideInput { .. }
            | Self::CheckpointFirstHeightConflict { .. }
            | Self::CheckpointFileRead(_)
            | Self::PackFileRead(_)
            | Self::PageFileRead(_)
            | Self::FilterFileRead(_)
            | Self::OutPath(_)
            | Self::AtomicWrite(_)
            | Self::TooManyProofPackHeaders => ExitCode::from(2),
            Self::Checkpoint(_)
            | Self::ExpectedCheckpointIdMismatch
            | Self::PackVerify(_)
            | Self::PackReducer(_)
            | Self::PageVerify(_)
            | Self::PageVerificationFailed
            | Self::FilterDecode(_)
            | Self::PackConflict { .. }
            | Self::DiscontinuousPacks { .. }
            | Self::MirrorBehindCheckpoint { .. }
            | Self::CheckpointBeforeMirrorRange { .. }
            | Self::ExpectedFirstHeightMismatch { .. }
            | Self::HitBlockCheckpointMismatch { .. }
            | Self::InternalInvariant => ExitCode::from(4),
        }
    }
}

impl fmt::Display for CheckpointCliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCheckpointPath => {
                write!(f, "--checkpoint must specify a regular file path")
            }
            Self::InvalidInputPath => {
                write!(f, "input argument must specify a regular file path")
            }
            Self::InvalidHeaderSourceCombination => {
                write!(f, "exactly one of --pack or --page must be supplied")
            }
            Self::ExpectedCheckpointIdRequiresCheckpoint => {
                write!(f, "--expected-checkpoint-id requires --checkpoint")
            }
            Self::InvalidExpectedCheckpointIdHex => {
                write!(
                    f,
                    "--expected-checkpoint-id must be 64 lowercase hex characters"
                )
            }
            Self::IncompleteFilterAnchorFlags => {
                write!(
                    f,
                    "--filter-first-height and --filter-header must be provided together"
                )
            }
            Self::InvalidFilterHeaderHex => {
                write!(f, "--filter-header must be 64 lowercase hex characters")
            }
            Self::InvalidFilterAnchor(err) => write!(f, "invalid filter anchor flags: {err}"),
            Self::FilterAnchorAfterTargetHeight {
                first_height,
                height,
            } => write!(
                f,
                "--filter-first-height ({first_height}) exceeds target checkpoint height ({height})"
            ),
            Self::PrevFilterHeaderRequiresFilters => {
                write!(f, "--prev-filter-header requires --filters")
            }
            Self::InvalidPrevFilterHeaderHex => {
                write!(
                    f,
                    "--prev-filter-header must be 64 lowercase hex characters"
                )
            }
            Self::TargetHeightOutsideInput {
                requested,
                first_height,
                last_height,
            } => write!(
                f,
                "requested --height #{requested} lies outside input range #{first_height}..=#{last_height}"
            ),
            Self::CheckpointFirstHeightConflict {
                expected,
                limit_height,
                has_filter_anchor,
            } => {
                if *has_filter_anchor {
                    write!(
                        f,
                        "--expected-first-height (#{expected}) conflicts with checkpoint filter_anchor first_height (#{limit_height})"
                    )
                } else {
                    write!(
                        f,
                        "--expected-first-height (#{expected}) exceeds checkpoint height (#{limit_height})"
                    )
                }
            }
            Self::CheckpointFileRead(err) => write!(f, "checkpoint file: {err}"),
            Self::PackFileRead(err) => write!(f, "proof-pack file: {err}"),
            Self::PageFileRead(err) => write!(f, "raw page file: {err}"),
            Self::FilterFileRead(err) => write!(f, "filter batch file: {err}"),
            Self::OutPath(err) | Self::AtomicWrite(err) => write!(f, "{err}"),
            Self::TooManyProofPackHeaders => write!(
                f,
                "supplied --proof-pack headers exceed MAX_CACHED_HEADERS ({MAX_CACHED_HEADERS})"
            ),
            Self::Checkpoint(err) => write!(f, "checkpoint verification failed: {err}"),
            Self::ExpectedCheckpointIdMismatch => {
                write!(f, "checkpoint_id disagrees with --expected-checkpoint-id")
            }
            Self::PackVerify(err) => write!(f, "proof pack verification failed: {err}"),
            Self::PackReducer(err) => write!(f, "proof pack rejected by kernel: {err:?}"),
            Self::PageVerify(err) => write!(f, "raw page verification failed: {err}"),
            Self::PageVerificationFailed => write!(f, "raw page verification failed"),
            Self::FilterDecode(err) => write!(f, "filter batch verification failed: {err}"),
            Self::PackConflict { height } => write!(
                f,
                "supplied proof packs contain conflicting headers at height #{height}"
            ),
            Self::DiscontinuousPacks { prev, next } => write!(
                f,
                "supplied proof packs are discontinuous between #{prev} and #{next}"
            ),
            Self::MirrorBehindCheckpoint {
                mirror_tip,
                checkpoint_height,
            } => write!(
                f,
                "filter mirror tip (#{mirror_tip}) is behind checkpoint height (#{checkpoint_height})"
            ),
            Self::CheckpointBeforeMirrorRange {
                checkpoint_height,
                mirror_first_height,
            } => write!(
                f,
                "header-only checkpoint height (#{checkpoint_height}) precedes mirror first_height (#{mirror_first_height}) and cannot bind any scanned filter"
            ),
            Self::ExpectedFirstHeightMismatch { expected, observed } => write!(
                f,
                "mirror first_height mismatch: checkpoint requires #{expected}, observed #{observed}"
            ),
            Self::HitBlockCheckpointMismatch { height } => write!(
                f,
                "RPC GetBlockDetails at height #{height} disagrees with pinned checkpoint anchor"
            ),
            Self::InternalInvariant => write!(f, "internal checkpoint verification invariant error"),
        }
    }
}

impl std::error::Error for CheckpointCliError {}

fn verify_pack_on_offline_kernel(
    kernel: KernelState,
    bytes: Vec<u8>,
) -> Result<(KernelState, u64, u64, Header), CheckpointCliError> {
    let request_id = RequestId(1);
    let (next, cards) = reduce(kernel, Event::ProofPack { request_id, bytes });
    for card in cards {
        match card {
            Card::ProofPackVerified {
                request_id: cid,
                first_height,
                last_height,
                tip,
            } if cid == request_id => return Ok((next, first_height, last_height, tip)),
            Card::ProofPackRejected {
                request_id: cid,
                error,
            } if cid == request_id => return Err(CheckpointCliError::PackVerify(error)),
            Card::EventRejected { reason, .. } => {
                return Err(CheckpointCliError::PackReducer(reason));
            }
            _ => {}
        }
    }
    Err(CheckpointCliError::InternalInvariant)
}

fn verify_single_page_on_offline_kernel(bytes: Vec<u8>) -> Result<Header, CheckpointCliError> {
    let kernel = offline_kernel()?;
    let request_id = RequestId(1);
    let (after_start, start_cards) = reduce(kernel, Event::StartHeaderTip { request_id });
    for card in start_cards {
        if let Card::EventRejected { reason, .. } = card {
            return Err(CheckpointCliError::PackReducer(reason));
        }
    }
    let (_after_page, page_cards) = reduce(
        after_start,
        Event::VerifiedPage {
            request_id,
            upstream: UpstreamId(0),
            bytes,
        },
    );
    for card in page_cards {
        match card {
            Card::HeaderTipResolved {
                request_id: cid,
                outcome: QuorumOutcome::Quorum(qv),
            } if cid == request_id => return Ok(qv.value),
            Card::HeaderTipResolved {
                request_id: cid,
                outcome: QuorumOutcome::QuorumNotMet(q),
            } if cid == request_id => {
                if let Some((_, UpstreamFailure::Verify(err))) = q.failures.first() {
                    return Err(CheckpointCliError::PageVerify(err.clone()));
                }
                return Err(CheckpointCliError::PageVerificationFailed);
            }
            Card::EventRejected { reason, .. } => {
                return Err(CheckpointCliError::PackReducer(reason));
            }
            _ => {}
        }
    }
    Err(CheckpointCliError::InternalInvariant)
}

/// Execute `nocket build-checkpoint` strictly offline from a validated [`BuildCheckpointPlan`].
pub fn build_checkpoint_from_plan(
    plan: &BuildCheckpointPlan,
) -> Result<BuiltCheckpoint, CheckpointCliError> {
    let header = match &plan.source {
        CheckpointHeaderSource::Pack(path) => {
            let bytes = read_bounded_regular_file(path, MAX_PROOF_PACK_BYTES)
                .map_err(CheckpointCliError::PackFileRead)?;
            let kernel = offline_kernel()?;
            let pack_plan = kernel
                .plan_pack_verification(RequestId(1), bytes.clone())
                .map_err(|err| match err {
                    PackPlanError::Verify(v) => CheckpointCliError::PackVerify(v),
                    PackPlanError::Reducer(r) => CheckpointCliError::PackReducer(r),
                })?;
            let target_height = plan.height.unwrap_or(pack_plan.last_height());
            if target_height < pack_plan.first_height() || target_height > pack_plan.last_height() {
                return Err(CheckpointCliError::TargetHeightOutsideInput {
                    requested: target_height,
                    first_height: pack_plan.first_height(),
                    last_height: pack_plan.last_height(),
                });
            }
            if let Some(fa) = plan.filter_anchor {
                if fa.first_height() > target_height {
                    return Err(CheckpointCliError::FilterAnchorAfterTargetHeight {
                        first_height: fa.first_height(),
                        height: target_height,
                    });
                }
            }
            let (verified_kernel, _, _, _) = verify_pack_on_offline_kernel(kernel, bytes)?;
            verified_kernel
                .verified_header(target_height)
                .cloned()
                .ok_or(CheckpointCliError::InternalInvariant)?
        }
        CheckpointHeaderSource::Page(path) => {
            let bytes = read_bounded_regular_file(path, MAX_VERIFY_PAGE_BYTES)
                .map_err(CheckpointCliError::PageFileRead)?;
            let verified_hdr = verify_single_page_on_offline_kernel(bytes)?;
            let target_height = plan.height.unwrap_or(verified_hdr.height());
            if target_height != verified_hdr.height() {
                return Err(CheckpointCliError::TargetHeightOutsideInput {
                    requested: target_height,
                    first_height: verified_hdr.height(),
                    last_height: verified_hdr.height(),
                });
            }
            if let Some(fa) = plan.filter_anchor {
                if fa.first_height() > target_height {
                    return Err(CheckpointCliError::FilterAnchorAfterTargetHeight {
                        first_height: fa.first_height(),
                        height: target_height,
                    });
                }
            }
            verified_hdr
        }
    };

    let anchor = CheckpointAnchor::from_header(Network::Mainnet, &header, plan.filter_anchor)
        .map_err(CheckpointCliError::Checkpoint)?;
    let checkpoint = Checkpoint::new(anchor, CheckpointProof::Pinned);
    let encoded = checkpoint.encode_nkc1();
    atomic_write_file(&plan.out_parent, &plan.out, &encoded, WriteMode::Standard)
        .map_err(CheckpointCliError::AtomicWrite)?;

    Ok(BuiltCheckpoint {
        checkpoint,
        byte_len: encoded.len(),
        sha256: Sha256Hex::of_bytes(&encoded),
    })
}

/// Execute `nocket verify-checkpoint` strictly offline with upfront I/O, cheap filter checks
/// before STARKs, and post-checkpoint header/filter cross-checking (`SEC-01`).
pub fn verify_checkpoint_from_plan(
    plan: &VerifyCheckpointPlan,
) -> Result<VerifiedCheckpointReport, CheckpointCliError> {
    // 1. Read ALL supplied input files upfront so exit-2 I/O errors fail fast with 0 STARKs.
    let ckpt_bytes = read_bounded_regular_file(plan.pin.path(), MAX_CHECKPOINT_BYTES)
        .map_err(CheckpointCliError::CheckpointFileRead)?;
    let pack_bytes = match &plan.pack_path {
        Some(path) => Some(
            read_bounded_regular_file(path, MAX_PROOF_PACK_BYTES)
                .map_err(CheckpointCliError::PackFileRead)?,
        ),
        None => None,
    };
    let filter_bytes = match &plan.filters_path {
        Some(path) => Some(
            read_bounded_regular_file(path, MAX_FILTER_BATCH_BYTES)
                .map_err(CheckpointCliError::FilterFileRead)?,
        ),
        None => None,
    };

    // 2. Decode & proof-verify checkpoint (`StarkV1` fails closed before ID pin).
    let loaded =
        decode_and_verify_checkpoint_bytes(&ckpt_bytes, plan.pin.expected_checkpoint_id())?;

    // 3. Cheap `NGF1` decode & `FILT-02` anchor verification BEFORE STARK CPU work.
    let mut verified_filters: Option<Vec<BlockFilter>> = None;
    let mut filter_binding: Option<VerifiedFilterBinding> = None;
    if let Some(fb) = filter_bytes {
        let filters = decode_filter_batch(&fb).map_err(CheckpointCliError::FilterDecode)?;
        let end_filter_header = verify_filter_header_against_checkpoint(
            &loaded.checkpoint,
            plan.prev_filter_header,
            &filters,
        )
        .map_err(CheckpointCliError::Checkpoint)?;
        let (Some(first), Some(last)) = (filters.first(), filters.last()) else {
            return Err(CheckpointCliError::FilterDecode(FilterError::EmptyBatch));
        };
        filter_binding = Some(VerifiedFilterBinding {
            first_height: first.height(),
            last_height: last.height(),
            end_filter_header,
        });
        verified_filters = Some(filters);
    }

    // 4. Verify `NPK1` pack against checkpoint (pre-STARK continuity gate + PoW STARKs) and
    //    cross-check every overlapping filter height against PoW-verified headers (`SEC-01`).
    let mut pack_binding: Option<CheckpointBinding> = None;
    if let Some(pb) = pack_bytes {
        let (headers, binding) = verify_pack_against_checkpoint(&pb, &loaded.checkpoint)
            .map_err(CheckpointCliError::Checkpoint)?;
        if let Some(filters) = &verified_filters {
            let header_ids: BTreeMap<u64, Digest> =
                headers.iter().map(|h| (h.height(), h.block_id())).collect();
            for f in filters {
                if let Some(&hdr_block_id) = header_ids.get(&f.height()) {
                    if f.block_id() != hdr_block_id {
                        return Err(CheckpointCliError::Checkpoint(
                            CheckpointError::FilterBlockIdMismatch { height: f.height() },
                        ));
                    }
                }
            }
        }
        pack_binding = Some(binding);
    }

    Ok(VerifiedCheckpointReport {
        loaded,
        pack_binding,
        filter_binding,
    })
}

/// Execute offline `nocket verify-pack` with optional checkpoint binding.
pub fn verify_pack_from_plan(
    plan: &VerifyPackPlan,
) -> Result<VerifiedPackReport, CheckpointCliError> {
    let pack_bytes = read_bounded_regular_file(&plan.pack_path, MAX_PROOF_PACK_BYTES)
        .map_err(CheckpointCliError::PackFileRead)?;
    let byte_len = pack_bytes.len();
    let sha256 = Sha256Hex::of_bytes(&pack_bytes);

    match &plan.checkpoint_pin {
        None => {
            let kernel = offline_kernel()?;
            let (_verified, first_height, last_height, tip) =
                verify_pack_on_offline_kernel(kernel, pack_bytes)?;
            Ok(VerifiedPackReport {
                first_height,
                last_height,
                tip,
                byte_len,
                sha256,
                checkpoint_id: None,
                checkpoint_height: None,
                pack_binding: None,
            })
        }
        Some(pin) => {
            let ckpt_bytes = read_bounded_regular_file(pin.path(), MAX_CHECKPOINT_BYTES)
                .map_err(CheckpointCliError::CheckpointFileRead)?;
            let loaded =
                decode_and_verify_checkpoint_bytes(&ckpt_bytes, pin.expected_checkpoint_id())?;
            let (headers, binding) =
                verify_pack_against_checkpoint(&pack_bytes, &loaded.checkpoint)
                    .map_err(CheckpointCliError::Checkpoint)?;
            let tip = headers
                .last()
                .cloned()
                .ok_or(CheckpointCliError::InternalInvariant)?;
            Ok(VerifiedPackReport {
                first_height: binding.first_height(),
                last_height: binding.last_height(),
                tip,
                byte_len,
                sha256,
                checkpoint_id: Some(loaded.checkpoint.checkpoint_id()),
                checkpoint_height: Some(loaded.checkpoint.anchor().height()),
                pack_binding: Some(binding),
            })
        }
    }
}

/// Pre-checked, ascending-ordered proof packs ready for single-pass `VaneDriver::verify_pack`.
pub struct PrecheckedPacks {
    pub ordered_bytes: Vec<Vec<u8>>,
    pub span_min: u64,
    pub span_max: u64,
}

/// Pre-validate `--expected-first-height` against a loaded checkpoint BEFORE STARKs or network.
pub fn validate_scan_first_height_against_checkpoint(
    checkpoint: &Checkpoint,
    expected_first_height: Option<u64>,
) -> Result<(), CheckpointCliError> {
    let Some(expected) = expected_first_height else {
        return Ok(());
    };
    let anchor = checkpoint.anchor();
    if let Some(fa) = anchor.filter_anchor() {
        if expected != fa.first_height() {
            return Err(CheckpointCliError::CheckpointFirstHeightConflict {
                expected,
                limit_height: fa.first_height(),
                has_filter_anchor: true,
            });
        }
    } else if expected > anchor.height() {
        return Err(CheckpointCliError::CheckpointFirstHeightConflict {
            expected,
            limit_height: anchor.height(),
            has_filter_anchor: false,
        });
    }
    Ok(())
}

/// Zero-STARK multi-pack continuity, overlap, cap, and checkpoint anchor pre-checker (`SEC-02`,
/// `SEC-09`). Returns packs sorted ascending by `first_height`.
pub fn precheck_and_order_packs(
    raw_packs: Vec<Vec<u8>>,
    checkpoint: Option<&Checkpoint>,
    driver_cached_headers: usize,
) -> Result<PrecheckedPacks, CheckpointCliError> {
    if raw_packs.is_empty() {
        return Err(CheckpointCliError::InternalInvariant);
    }

    let mut indexed_packs: Vec<(u64, u64, Vec<u8>)> = Vec::with_capacity(raw_packs.len());
    let mut merged: BTreeMap<u64, PackPlanEntry> = BTreeMap::new();

    for bytes in raw_packs {
        let kernel = offline_kernel()?;
        let pack_plan = kernel
            .plan_pack_verification(RequestId(1), bytes.clone())
            .map_err(|err| match err {
                PackPlanError::Verify(v) => CheckpointCliError::PackVerify(v),
                PackPlanError::Reducer(r) => CheckpointCliError::PackReducer(r),
            })?;
        for entry in pack_plan.entries() {
            if let Some(existing) = merged.get(&entry.height) {
                if existing.block_id != entry.block_id
                    || existing.parent != entry.parent
                    || existing.pow_kind != entry.pow_kind
                {
                    return Err(CheckpointCliError::PackConflict {
                        height: entry.height,
                    });
                }
            } else {
                if merged.len() >= MAX_CACHED_HEADERS {
                    return Err(CheckpointCliError::TooManyProofPackHeaders);
                }
                merged.insert(entry.height, entry.clone());
            }
        }
        indexed_packs.push((pack_plan.first_height(), pack_plan.last_height(), bytes));
    }

    // Check adjacent-key height contiguity and parent links BEFORE span-length cap (`SEC-09`) so
    // two disconnected 1-block packs spanning > MAX_CACHED_HEADERS report `DiscontinuousPacks` (4).
    let mut prev_entry: Option<&PackPlanEntry> = None;
    for entry in merged.values() {
        if let Some(prev) = prev_entry {
            if prev.height.checked_add(1) != Some(entry.height) {
                return Err(CheckpointCliError::DiscontinuousPacks {
                    prev: prev.height,
                    next: entry.height,
                });
            }
            if entry.parent != prev.block_id {
                return Err(CheckpointCliError::Checkpoint(
                    CheckpointError::ParentMismatch,
                ));
            }
        }
        prev_entry = Some(entry);
    }

    let (Some((&span_min, first_entry)), Some((&span_max, _))) =
        (merged.first_key_value(), merged.last_key_value())
    else {
        return Err(CheckpointCliError::InternalInvariant);
    };

    if driver_cached_headers.saturating_add(merged.len()) > MAX_CACHED_HEADERS {
        return Err(CheckpointCliError::TooManyProofPackHeaders);
    }

    if let Some(ckpt) = checkpoint {
        let anchor = ckpt.anchor();
        if span_min <= anchor.height() && anchor.height() <= span_max {
            let Some(entry) = merged.get(&anchor.height()) else {
                return Err(CheckpointCliError::InternalInvariant);
            };
            if entry.block_id != anchor.block_id() {
                return Err(CheckpointCliError::Checkpoint(
                    CheckpointError::BlockIdMismatch,
                ));
            }
            if entry.parent != anchor.parent() {
                return Err(CheckpointCliError::Checkpoint(
                    CheckpointError::ParentMismatch,
                ));
            }
        } else if anchor.height().checked_add(1) == Some(span_min) {
            if first_entry.parent != anchor.block_id() {
                return Err(CheckpointCliError::Checkpoint(
                    CheckpointError::ParentMismatch,
                ));
            }
        } else {
            return Err(CheckpointCliError::Checkpoint(
                CheckpointError::DiscontinuousRange {
                    checkpoint_height: anchor.height(),
                    first_height: span_min,
                    last_height: span_max,
                },
            ));
        }
    }

    indexed_packs.sort_by_key(|(first_h, last_h, _)| (*first_h, *last_h));
    let ordered_bytes = indexed_packs.into_iter().map(|(_, _, b)| b).collect();

    Ok(PrecheckedPacks {
        ordered_bytes,
        span_min,
        span_max,
    })
}

/// Bind PoW-verified headers loaded by `nocket scan` strictly through `nocket-core`.
pub fn bind_scan_headers_against_checkpoint(
    headers: &[Header],
    checkpoint: &Checkpoint,
) -> Result<CheckpointBinding, CheckpointCliError> {
    verify_headers_against_checkpoint(headers, checkpoint).map_err(CheckpointCliError::Checkpoint)
}

/// Pre-download `head.json` pinning & anti-freeze check for `nocket scan --checkpoint` (`SEC-06`).
pub fn verify_scan_head_against_checkpoint(
    checkpoint: &Checkpoint,
    head: &FilterHeadManifest,
) -> Result<(), CheckpointCliError> {
    let anchor = checkpoint.anchor();
    if head.tip_height() < anchor.height() {
        return Err(CheckpointCliError::MirrorBehindCheckpoint {
            mirror_tip: head.tip_height(),
            checkpoint_height: anchor.height(),
        });
    }
    if head.tip_height() == anchor.height() {
        if head.tip_block_id() != anchor.block_id() {
            return Err(CheckpointCliError::Checkpoint(
                CheckpointError::FilterBlockIdMismatch {
                    height: anchor.height(),
                },
            ));
        }
        if let Some(fa) = anchor.filter_anchor() {
            if head.tip_filter_header() != fa.filter_header() {
                return Err(CheckpointCliError::Checkpoint(
                    CheckpointError::FilterHeaderMismatch {
                        expected: fa.filter_header(),
                        observed: head.tip_filter_header(),
                    },
                ));
            }
        }
    }

    if let Some(fa) = anchor.filter_anchor() {
        if head.first_height() != fa.first_height() {
            return Err(CheckpointCliError::ExpectedFirstHeightMismatch {
                expected: fa.first_height(),
                observed: head.first_height(),
            });
        }
        if let Some(idx_ptr) = head.index() {
            if idx_ptr.last_height() == anchor.height()
                && idx_ptr.end_filter_header() != fa.filter_header()
            {
                return Err(CheckpointCliError::Checkpoint(
                    CheckpointError::FilterHeaderMismatch {
                        expected: fa.filter_header(),
                        observed: idx_ptr.end_filter_header(),
                    },
                ));
            }
        }
    } else if head.first_height() > anchor.height() {
        return Err(CheckpointCliError::CheckpointBeforeMirrorRange {
            checkpoint_height: anchor.height(),
            mirror_first_height: head.first_height(),
        });
    }

    Ok(())
}

/// Pre-download epoch/tail descriptor check for `nocket scan --checkpoint` (`SEC-06`).
pub fn verify_scan_batch_descriptors_against_checkpoint(
    checkpoint: &Checkpoint,
    batches: &[FilterBatchMeta],
) -> Result<(), CheckpointCliError> {
    let anchor = checkpoint.anchor();
    let Some(fa) = anchor.filter_anchor() else {
        return Ok(());
    };
    for desc in batches {
        if desc.last_height() == anchor.height() && desc.end_filter_header() != fa.filter_header() {
            return Err(CheckpointCliError::Checkpoint(
                CheckpointError::FilterHeaderMismatch {
                    expected: fa.filter_header(),
                    observed: desc.end_filter_header(),
                },
            ));
        }
    }
    Ok(())
}

fn verify_filter_block_id_at(
    desc: &FilterBatchMeta,
    filters: &[BlockFilter],
    target_height: u64,
    expected_block_id: Digest,
) -> Result<(), CheckpointCliError> {
    let idx = target_height
        .checked_sub(desc.first_height())
        .and_then(|d| usize::try_from(d).ok())
        .ok_or(CheckpointCliError::Checkpoint(
            CheckpointError::FilterBlockIdMismatch {
                height: target_height,
            },
        ))?;
    let filter = filters.get(idx).ok_or(CheckpointCliError::Checkpoint(
        CheckpointError::FilterBlockIdMismatch {
            height: target_height,
        },
    ))?;
    if filter.block_id() != expected_block_id {
        return Err(CheckpointCliError::Checkpoint(
            CheckpointError::FilterBlockIdMismatch {
                height: target_height,
            },
        ));
    }
    Ok(())
}

/// Verify a decoded filter batch against `checkpoint` during `nocket scan` (`TC-01`, `TC-06`,
/// `SEC-03`). Returns `Ok(true)` iff this batch covered `anchor.height()`.
pub fn verify_scan_batch_against_checkpoint(
    checkpoint: &Checkpoint,
    desc: &FilterBatchMeta,
    filters: &[BlockFilter],
) -> Result<bool, CheckpointCliError> {
    let anchor = checkpoint.anchor();
    let covers_anchor =
        desc.first_height() <= anchor.height() && anchor.height() <= desc.last_height();

    // Unconditionally check `anchor.height() - 1` against `anchor.parent()` for BOTH
    // filter-anchored and header-only checkpoints whenever present in this batch.
    if let Some(prev_h) = anchor.height().checked_sub(1) {
        if desc.first_height() <= prev_h && prev_h <= desc.last_height() {
            verify_filter_block_id_at(desc, filters, prev_h, anchor.parent())?;
        }
    }

    if !covers_anchor {
        return Ok(false);
    }

    if let Some(fa) = anchor.filter_anchor() {
        let prev_opt = if desc.first_height() == fa.first_height() {
            None
        } else {
            Some(desc.prev_filter_header())
        };
        let _end = verify_filter_header_against_checkpoint(checkpoint, prev_opt, filters)
            .map_err(CheckpointCliError::Checkpoint)?;
        return Ok(true);
    }

    // Header-only checkpoint (`filter_anchor == None`): verify `anchor.block_id()` at `anchor.height()`.
    verify_filter_block_id_at(desc, filters, anchor.height(), anchor.block_id())?;
    Ok(true)
}

/// Cross-check a quorum-verified RPC hit block against `checkpoint` across all 3 exact/adjacent
/// heights (`anchor.height() - 1`, all 6 consensus fields at `anchor.height()`, and
/// `anchor.height() + 1`) (`TC-04`, `SEC-03`).
pub fn verify_hit_block_against_checkpoint(
    checkpoint: &Checkpoint,
    details: &BlockDetails,
) -> Result<(), CheckpointCliError> {
    let anchor = checkpoint.anchor();
    if details.height.checked_add(1) == Some(anchor.height()) {
        if details.block_id != anchor.parent() {
            return Err(CheckpointCliError::HitBlockCheckpointMismatch {
                height: details.height,
            });
        }
    } else if details.height == anchor.height() {
        if details.block_id != anchor.block_id()
            || details.parent != anchor.parent()
            || details.timestamp != anchor.timestamp()
            || details.epoch_counter != anchor.epoch_counter()
            || &details.target != anchor.target()
            || &details.accumulated_work != anchor.accumulated_work()
        {
            return Err(CheckpointCliError::HitBlockCheckpointMismatch {
                height: details.height,
            });
        }
    } else if anchor.height().checked_add(1) == Some(details.height)
        && details.parent != anchor.block_id()
    {
        return Err(CheckpointCliError::HitBlockCheckpointMismatch {
            height: details.height,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use nocket_core::checkpoint::StarkV1Proof;
    use nocket_core::rpc::CoinbaseSplit;
    use nocket_core::{BigNum, Target, Work};

    use super::*;

    fn must<T, E: fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    fn d(seed: u64) -> Digest {
        must(
            Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]),
            "valid digest",
        )
    }

    fn sample_checkpoint(height: u64, with_filter: bool) -> Checkpoint {
        let fa = if with_filter {
            Some(must(
                FilterAnchor::new(204_800, FilterHeader([0xab; 32])),
                "filter anchor",
            ))
        } else {
            None
        };
        let target = Target::new(must(BigNum::from_le_bytes(&[0x42]), "target"));
        let work = Work::new(must(BigNum::from_le_bytes(&[0x99, 0x01]), "work"));
        let anchor = must(
            CheckpointAnchor::new(
                Network::Mainnet,
                height,
                d(100),
                d(99),
                9_223_372_093_650_000_000,
                12,
                target,
                work,
                fa,
            ),
            "anchor",
        );
        Checkpoint::new(anchor, CheckpointProof::Pinned)
    }

    fn sample_details(ckpt: &Checkpoint) -> BlockDetails {
        let a = ckpt.anchor();
        BlockDetails {
            block_id: a.block_id(),
            height: a.height(),
            parent: a.parent(),
            pow_present: true,
            timestamp: a.timestamp(),
            epoch_counter: a.epoch_counter(),
            target: a.target().clone(),
            accumulated_work: a.accumulated_work().clone(),
            tx_ids: Vec::new(),
            coinbase: CoinbaseSplit::V1(Vec::new()),
            msg_raw: Vec::new(),
            version: 1,
        }
    }

    #[test]
    fn pin_and_command_plans_validate_flags_exit_codes_and_redaction() {
        const SENTINEL_HEX: &str = "SENTINEL_BAD_HEX_999_NOT_VALID";
        const SENTINEL_PATH: &str = "/nonexistent/SENTINEL_PATH_777/missing.nkc1";

        // CheckpointPinPlan: None/None -> Ok(None)
        assert_eq!(must(CheckpointPinPlan::new(None, None), "empty pin"), None);

        // --expected-checkpoint-id without --checkpoint -> exit 2
        let err_req = match CheckpointPinPlan::new(None, Some(&"aa".repeat(32))) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        assert_eq!(
            err_req,
            CheckpointCliError::ExpectedCheckpointIdRequiresCheckpoint
        );
        assert_eq!(err_req.exit_code(), ExitCode::from(2));

        // Invalid hex sentinel -> exact variant + redacted Display (`TC-07`)
        let err_hex =
            match CheckpointPinPlan::new(Some(PathBuf::from("ckpt.nkc1")), Some(SENTINEL_HEX)) {
                Ok(_) => panic!("expected invalid hex"),
                Err(e) => e,
            };
        assert_eq!(err_hex, CheckpointCliError::InvalidExpectedCheckpointIdHex);
        assert!(!err_hex.to_string().contains(SENTINEL_HEX));
        assert_eq!(err_hex.exit_code(), ExitCode::from(2));

        // Missing file path sentinel -> exact FileReadError::NotFound + redacted Display (`TC-07`)
        let missing_pin = must(
            CheckpointPinPlan::new(Some(PathBuf::from(SENTINEL_PATH)), None),
            "pin plan",
        );
        let pin = match missing_pin {
            Some(p) => p,
            None => panic!("expected Some"),
        };
        let err_missing = match load_verified_checkpoint_file(&pin) {
            Ok(_) => panic!("missing file must fail"),
            Err(e) => e,
        };
        assert_eq!(
            err_missing,
            CheckpointCliError::CheckpointFileRead(FileReadError::NotFound)
        );
        assert!(!err_missing.to_string().contains(SENTINEL_PATH));
        assert_eq!(err_missing.exit_code(), ExitCode::from(2));

        // BuildCheckpointPlan: unpaired filter flags, unaligned first_height, zero filter_header,
        // first_height > target_height, and redacted invalid filter_header hex.
        let tmp_out = std::env::temp_dir().join("nocket_ckpt_plan_test.nkc1");
        assert_eq!(
            BuildCheckpointPlan::new(
                Some(PathBuf::from("a.npk1")),
                None,
                Some(206_292),
                Some(204_800),
                None,
                tmp_out.clone(),
            ),
            Err(CheckpointCliError::IncompleteFilterAnchorFlags)
        );
        let err_fh = match BuildCheckpointPlan::new(
            Some(PathBuf::from("a.npk1")),
            None,
            Some(206_292),
            Some(204_800),
            Some(SENTINEL_HEX),
            tmp_out.clone(),
        ) {
            Ok(_) => panic!("bad filter hex"),
            Err(e) => e,
        };
        assert_eq!(err_fh, CheckpointCliError::InvalidFilterHeaderHex);
        assert!(!err_fh.to_string().contains(SENTINEL_HEX));
        assert_eq!(
            BuildCheckpointPlan::new(
                Some(PathBuf::from("a.npk1")),
                None,
                Some(206_292),
                Some(204_801),
                Some(&"11".repeat(32)),
                tmp_out.clone(),
            ),
            Err(CheckpointCliError::InvalidFilterAnchor(
                CheckpointError::UnalignedFilterFirstHeight {
                    first_height: 204_801
                }
            ))
        );
        assert_eq!(
            BuildCheckpointPlan::new(
                Some(PathBuf::from("a.npk1")),
                None,
                Some(206_292),
                Some(204_800),
                Some(&"00".repeat(32)),
                tmp_out.clone(),
            ),
            Err(CheckpointCliError::InvalidFilterAnchor(
                CheckpointError::ZeroFilterHeader
            ))
        );
        assert_eq!(
            BuildCheckpointPlan::new(
                Some(PathBuf::from("a.npk1")),
                None,
                Some(204_799),
                Some(204_800),
                Some(&"11".repeat(32)),
                tmp_out,
            ),
            Err(CheckpointCliError::FilterAnchorAfterTargetHeight {
                first_height: 204_800,
                height: 204_799,
            })
        );

        // VerifyCheckpointPlan: --prev-filter-header without --filters -> exit 2
        let err_prev = match VerifyCheckpointPlan::new(
            PathBuf::from("c.nkc1"),
            None,
            None,
            None,
            Some(&"22".repeat(32)),
        ) {
            Ok(_) => panic!("prev without filters"),
            Err(e) => e,
        };
        assert_eq!(
            err_prev,
            CheckpointCliError::PrevFilterHeaderRequiresFilters
        );
        assert_eq!(err_prev.exit_code(), ExitCode::from(2));
    }

    #[test]
    fn stark_v1_fails_closed_before_checkpoint_id_pin_and_mismatch_is_redacted() {
        let ckpt = sample_checkpoint(206_292, true);
        let pinned_bytes = ckpt.encode_nkc1();
        let wrong_id = CheckpointId::from_hex(&"ff".repeat(32));
        let wrong_id = must(wrong_id, "wrong id");

        // Mismatched expected_checkpoint_id on Pinned -> ExpectedCheckpointIdMismatch, redacted (`SEC-08`)
        let err_pin = match decode_and_verify_checkpoint_bytes(&pinned_bytes, Some(wrong_id)) {
            Ok(_) => panic!("wrong pin must fail"),
            Err(e) => e,
        };
        assert_eq!(err_pin, CheckpointCliError::ExpectedCheckpointIdMismatch);
        assert!(!err_pin.to_string().contains(&ckpt.checkpoint_id().to_hex()));
        assert!(!err_pin.to_string().contains(&wrong_id.to_hex()));
        assert_eq!(err_pin.exit_code(), ExitCode::from(4));

        // Reserved StarkV1 with mismatched pin MUST fail on UnsupportedProofKind FIRST (`TC-07` note)
        let stark = Checkpoint::new(
            ckpt.anchor().clone(),
            CheckpointProof::StarkV1(must(StarkV1Proof::new(vec![0xde, 0xad]), "stark")),
        );
        let stark_bytes = stark.encode_nkc1();
        let err_stark = match decode_and_verify_checkpoint_bytes(&stark_bytes, Some(wrong_id)) {
            Ok(_) => panic!("stark_v1 must fail closed"),
            Err(e) => e,
        };
        assert_eq!(
            err_stark,
            CheckpointCliError::Checkpoint(CheckpointError::UnsupportedProofKind)
        );
        assert_eq!(err_stark.exit_code(), ExitCode::from(4));
    }

    #[test]
    fn hit_block_checkpoint_cross_check_kills_all_six_consensus_field_and_adjacent_mutants() {
        let ckpt = sample_checkpoint(206_292, false);
        let exact = sample_details(&ckpt);
        assert_eq!(verify_hit_block_against_checkpoint(&ckpt, &exact), Ok(()));

        // Mutant 1..6: mutate each of the 6 consensus fields at anchor.height()
        let mut m1 = exact.clone();
        m1.block_id = d(501);
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &m1),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_292 })
        );
        let mut m2 = exact.clone();
        m2.parent = d(502);
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &m2),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_292 })
        );
        let mut m3 = exact.clone();
        m3.timestamp += 1;
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &m3),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_292 })
        );
        let mut m4 = exact.clone();
        m4.epoch_counter += 1;
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &m4),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_292 })
        );
        let mut m5 = exact.clone();
        m5.target = Target::new(must(BigNum::from_le_bytes(&[0x43]), "t"));
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &m5),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_292 })
        );
        let mut m6 = exact.clone();
        m6.accumulated_work = Work::new(must(BigNum::from_le_bytes(&[0x9a, 0x01]), "w"));
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &m6),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_292 })
        );

        // Adjacent height - 1: block_id must match anchor.parent()
        let mut prev_ok = exact.clone();
        prev_ok.height = 206_291;
        prev_ok.block_id = ckpt.anchor().parent();
        assert_eq!(verify_hit_block_against_checkpoint(&ckpt, &prev_ok), Ok(()));
        let mut prev_bad = prev_ok;
        prev_bad.block_id = d(507);
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &prev_bad),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_291 })
        );

        // Adjacent height + 1: parent must match anchor.block_id()
        let mut next_ok = exact.clone();
        next_ok.height = 206_293;
        next_ok.parent = ckpt.anchor().block_id();
        assert_eq!(verify_hit_block_against_checkpoint(&ckpt, &next_ok), Ok(()));
        let mut next_bad = next_ok;
        next_bad.parent = d(508);
        assert_eq!(
            verify_hit_block_against_checkpoint(&ckpt, &next_bad),
            Err(CheckpointCliError::HitBlockCheckpointMismatch { height: 206_293 })
        );

        // Non-adjacent height is unaffected
        let mut far = exact;
        far.height = 206_295;
        far.parent = d(509);
        assert_eq!(verify_hit_block_against_checkpoint(&ckpt, &far), Ok(()));
    }

    #[test]
    fn json_formatters_encode_large_u64_heights_as_exact_decimal_strings() {
        let large_h: u64 = (1u64 << 53) + 1; // 9007199254740993 > JS Number.MAX_SAFE_INTEGER
        let ckpt = sample_checkpoint(large_h, false);
        let tip_work = ckpt.anchor().accumulated_work().clone();
        let fb_json = format_filter_binding_json(large_h - 1, large_h, FilterHeader([0x33; 32]));
        let parsed: serde_json::Value = must(serde_json::from_str(&fb_json), "parse fb json");
        assert_eq!(parsed["first_height"], format!("{}", large_h - 1));
        assert_eq!(parsed["last_height"], format!("{large_h}"));

        // Verify exact string encoding on BuiltCheckpoint JSON wrapper
        let bytes = ckpt.encode_nkc1();
        let built = BuiltCheckpoint {
            checkpoint: ckpt.clone(),
            byte_len: bytes.len(),
            sha256: Sha256Hex::of_bytes(&bytes),
        };
        let v: serde_json::Value = must(serde_json::from_str(&built.to_json()), "parse built");
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["checkpoint"]["height"], format!("{large_h}"));
        assert_eq!(
            v["checkpoint"]["accumulated_work_hex"],
            format_bignum_be_hex(tip_work.as_bignum())
        );
    }

    #[test]
    fn precheck_and_order_packs_enforces_ordering_gaps_and_pre_stark_fork_checks() {
        const P500: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205500.jam");
        const P291: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
        const P292: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
        const P293: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

        let pack_500 = must(nocket_core::reducer::pack_verified_pages(&[P500]), "p500").bytes;
        let pack_291 = must(nocket_core::reducer::pack_verified_pages(&[P291]), "p291").bytes;
        let pack_292 = must(nocket_core::reducer::pack_verified_pages(&[P292]), "p292").bytes;
        let pack_293 = must(nocket_core::reducer::pack_verified_pages(&[P293]), "p293").bytes;

        // 1. Out-of-order contiguous packs [293, 291, 292] sort ascending [291, 292, 293].
        let pre = must(
            precheck_and_order_packs(
                vec![pack_293.clone(), pack_291.clone(), pack_292.clone()],
                None,
                0,
            ),
            "sort contiguous",
        );
        assert_eq!(pre.span_min, 206_291);
        assert_eq!(pre.span_max, 206_293);
        assert_eq!(
            pre.ordered_bytes,
            vec![pack_291.clone(), pack_292.clone(), pack_293.clone()]
        );

        // 1b. Tie-breaking on equal first_height orders shorter prefix [291..=292] before
        //     superset [291..=293] so Pass 2 avoids re-running STARKs on the shorter pack.
        let pack_291_292 = must(
            nocket_core::reducer::pack_verified_pages(&[P291, P292]),
            "p291_292",
        )
        .bytes;
        let pack_291_293 = must(
            nocket_core::reducer::pack_verified_pages(&[P291, P292, P293]),
            "p291_293",
        )
        .bytes;
        let pre_tie = must(
            precheck_and_order_packs(vec![pack_291_293.clone(), pack_291_292.clone()], None, 0),
            "sort equal first_height by last_height",
        );
        assert_eq!(pre_tie.ordered_bytes, vec![pack_291_292, pack_291_293]);

        // 2. Gap > MAX_CACHED_HEADERS (205_500 + 206_291 = 791 blocks apart) MUST report
        //    DiscontinuousPacks (exit 4), NOT TooManyProofPackHeaders (`SEC-09`).
        let err_gap = match precheck_and_order_packs(vec![pack_500, pack_291.clone()], None, 0) {
            Ok(_) => panic!("gap must fail"),
            Err(e) => e,
        };
        assert_eq!(
            err_gap,
            CheckpointCliError::DiscontinuousPacks {
                prev: 205_500,
                next: 206_291,
            }
        );
        assert_eq!(err_gap.exit_code(), ExitCode::from(4));

        // 3. Pre-STARK wrong-fork Included (block_id mismatch at 206_292) -> BlockIdMismatch (exit 4).
        let wrong_292_ckpt = sample_checkpoint(206_292, false);
        let err_inc =
            match precheck_and_order_packs(vec![pack_292.clone()], Some(&wrong_292_ckpt), 0) {
                Ok(_) => panic!("wrong-fork included must fail"),
                Err(e) => e,
            };
        assert_eq!(
            err_inc,
            CheckpointCliError::Checkpoint(CheckpointError::BlockIdMismatch)
        );
        assert_eq!(err_inc.exit_code(), ExitCode::from(4));

        // 4. Pre-STARK wrong-fork Extended (parent mismatch at 206_293) -> ParentMismatch (exit 4).
        let err_ext = match precheck_and_order_packs(vec![pack_293], Some(&wrong_292_ckpt), 0) {
            Ok(_) => panic!("wrong-fork extended must fail"),
            Err(e) => e,
        };
        assert_eq!(
            err_ext,
            CheckpointCliError::Checkpoint(CheckpointError::ParentMismatch)
        );
        assert_eq!(err_ext.exit_code(), ExitCode::from(4));
    }

    #[test]
    fn header_only_batch_check_verifies_both_anchor_and_anchor_minus_one_parent() {
        let ckpt = sample_checkpoint(204_801, false);
        let anchor = ckpt.anchor();
        let f_prev_ok = must(BlockFilter::encode(204_800, anchor.parent(), &[]), "f_prev");
        let f_cur_ok = must(
            BlockFilter::encode(204_801, anchor.block_id(), &[]),
            "f_cur",
        );
        let f_prev_bad = must(BlockFilter::encode(204_800, d(888), &[]), "f_prev_bad");

        let sha = Sha256Hex::of_bytes(b"meta").to_hex();
        let tail_path = format!("filters/v1/tails/204800-204801-{}.ngf1", &sha[..16]);
        let end_hex = FilterHeader([0x22; 32]).to_hex();
        let head_json = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":204800,\"updated_at_unix_s\":1798300000,\"tip_height\":204801,\"tip_block_id\":\"{}\",\"tip_filter_header\":\"{end_hex}\",\"index\":null,\"tail\":{{\"path\":\"{tail_path}\",\"first_height\":204800,\"last_height\":204801,\"prev_filter_header\":\"{}\",\"end_filter_header\":\"{end_hex}\",\"byte_len\":4,\"sha256\":\"{sha}\"}}}}",
            anchor.block_id().to_base58(),
            FilterHeader::GENESIS_PREV.to_hex(),
        );
        let head = must(
            crate::filter_mirror::parse_filter_head_manifest(head_json.as_bytes()),
            "parse head",
        );
        let meta = match head.tail() {
            Some(t) => *t,
            None => panic!("expected tail"),
        };
        assert_eq!(
            verify_scan_batch_against_checkpoint(&ckpt, &meta, &[f_prev_ok, f_cur_ok.clone()]),
            Ok(true)
        );
        assert_eq!(
            verify_scan_batch_against_checkpoint(
                &ckpt,
                &meta,
                &[f_prev_bad.clone(), f_cur_ok.clone()]
            ),
            Err(CheckpointCliError::Checkpoint(
                CheckpointError::FilterBlockIdMismatch { height: 204_800 }
            ))
        );

        // Filter-anchored checkpoint MUST ALSO catch a mismatched parent block_id at anchor.height() - 1
        // even if its caller-asserted filter_header matches the forged batch.
        let forged_fh = must(
            nocket_core::filter::compute_filter_header_chain(
                FilterHeader::GENESIS_PREV,
                &[f_prev_bad.clone(), f_cur_ok.clone()],
            ),
            "forged fh",
        );
        let fa_ckpt = Checkpoint::new(
            must(
                CheckpointAnchor::new(
                    Network::Mainnet,
                    anchor.height(),
                    anchor.block_id(),
                    anchor.parent(),
                    anchor.timestamp(),
                    anchor.epoch_counter(),
                    anchor.target().clone(),
                    anchor.accumulated_work().clone(),
                    Some(must(FilterAnchor::new(204_800, forged_fh), "fa")),
                ),
                "fa anchor",
            ),
            CheckpointProof::Pinned,
        );
        assert_eq!(
            verify_scan_batch_against_checkpoint(&fa_ckpt, &meta, &[f_prev_bad, f_cur_ok]),
            Err(CheckpointCliError::Checkpoint(
                CheckpointError::FilterBlockIdMismatch { height: 204_800 }
            ))
        );
    }
}
