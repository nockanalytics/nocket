//! Pure `#![no_std] + alloc`, `#[forbid(unsafe_code)]` private compact-block filter scanner
//! and local `WatchLedger` browser vane over `nocket-core`.
//!
//! Workspace Laws:
//! - Zero I/O, zero `fetch`, zero OPFS, zero `nocket-pow` dependency.
//! - Reuses `nocket-core`'s single-owner `decode_filter_batch`, `verify_filter_header_chain`,
//!   `decode_rpc_reply`, `quorum_block_details`, `quorum_tx_details`, and `WatchLedger`.
//! - Never constructs a `Header`; peeks read-only `nocket_core::Header` via `verified_header`.
//! - Serializes every `u64` height/count and `u128` nick balance as canonical base-10 decimal
//!   strings in JSON so JS `BigInt` loses zero precision.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use nocket_core::checkpoint::{
    verify_block_details_against_checkpoint, verify_filter_batch_for_checkpoint, Checkpoint,
    CheckpointError, CheckpointId, FilterBatchBinding,
};
use nocket_core::filter::{
    decode_filter_batch, verify_filter_header_chain, FilterError, FilterHeader, MAX_WATCHLIST_LEN,
};
use nocket_core::ledger::{LedgerError, WatchLedger, MAX_APPLIED_HIT_BLOCKS};
use nocket_core::quorum::{
    quorum_block_details, quorum_tx_details, KofN, KofNError, QuorumOutcome, UpstreamFailure,
    UpstreamId, UpstreamReply, MAX_UPSTREAMS,
};
use nocket_core::rpc::{
    decode_rpc_reply, BlockDetails, BlockDetailsReply, Identity, MoldError, RpcKind, RpcReply,
    SchnorrPubkey, TxDetails, TxLookup,
};
use nocket_core::{Digest, Header};

use crate::grpc_web::{
    frame_grpc_web_data, grpc_web_error_code, grpc_web_error_to_upstream_failure,
    unwrap_grpc_web_unary as grpc_web_unwrap_unary, write_varint, GrpcWebError, HttpGrpcStatus,
    GRPC_WEB_ERROR_CODES,
};
use crate::vane::{
    checkpoint_error_code, dedup_codes, kofn_error_code, mold_error_code, CHECKPOINT_ERROR_CODES,
    KOFN_ERROR_CODES, MOLD_ERROR_CODES,
};

/// Maximum concurrent in-flight transaction reply slots held in [`ActiveHitRound`].
pub const MAX_CONCURRENT_TX_ROUNDS: usize = 4;

/// Scanner-owned error variants (exhaustive via `error_code_table!`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScannerOwnError {
    InvalidBase58Digest,
    NoActiveHitRound,
    ActiveHitRoundExists,
    BlockDetailsNotFinalized,
    BlockDetailsAlreadyFinalized,
    InvalidUpstreamId,
    DuplicateUpstreamReply,
    InvalidTxIndex,
    TooManyConcurrentTxRounds,
    TxAlreadyFinalized,
    IncompleteTxRound,
    TxMetadataMismatch,
    ExpectedBlockMismatch,
    ExpectedTxMismatch,
    Divergence,
    HeightSkew,
    PropagationSkew,
    QuorumNotMet,
    PendingTransaction,
    InvalidQuorumInput,
    FirstHeightChanged,
    PendingBatchExists,
    NoPendingBatch,
    ScanContinuityMismatch,
    TipMismatch,
    RoundIncomplete,
    UnexpectedHitBlock,
    UncommittedHitBlocks,
}

/// Closed fail-closed error enum for [`VaneFilterScanner`] and gRPC-Web request/response framing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScannerError {
    Policy(KofNError),
    Filter(FilterError),
    Ledger(LedgerError),
    Mold(MoldError),
    Checkpoint(CheckpointError),
    GrpcWeb(GrpcWebError),
    Own(ScannerOwnError),
}

error_code_table!(FILTER_ERROR_CODES, filter_error_code, FilterError => {
    FilterError::PayloadTooLarge => "filter_payload_too_large",
    FilterError::TruncatedHeader => "truncated_header",
    FilterError::BadMagic => "bad_magic",
    FilterError::EmptyBatch => "empty_batch",
    FilterError::TooManyFilters => "too_many_filters",
    FilterError::EntryCountExceedsPayload => "entry_count_exceeds_payload",
    FilterError::TruncatedEntry => "truncated_entry",
    FilterError::TrailingBytes => "trailing_bytes",
    FilterError::TooManyElements => "too_many_elements",
    FilterError::FilterTooLarge => "filter_too_large",
    FilterError::NonEmptyZeroElementFilter => "non_empty_zero_element_filter",
    FilterError::TruncatedBitstream => "truncated_bitstream",
    FilterError::ValueOutOfRange => "value_out_of_range",
    FilterError::NonCanonicalPadding => "non_canonical_padding",
    FilterError::NonContiguousHeights { .. } => "non_contiguous_heights",
    FilterError::InvalidDigest(_) => "invalid_digest",
    FilterError::InvalidIdentity(_) => "invalid_identity",
    FilterError::WatchlistTooLarge => "watchlist_too_large",
    FilterError::RangeMismatch { .. } => "range_mismatch",
    FilterError::UnverifiedHeight(_) => "unverified_height",
    FilterError::BlockIdMismatch { .. } => "block_id_mismatch",
    FilterError::InvalidFilterHeaderHex => "invalid_filter_header_hex",
    FilterError::InvalidGenesisPrevHeader => "invalid_genesis_prev_header",
    FilterError::FilterHeaderMismatch { .. } => "filter_header_mismatch",
});

error_code_table!(LEDGER_ERROR_CODES, ledger_error_code, LedgerError => {
    LedgerError::WatchlistTooLarge => "watchlist_too_large",
    LedgerError::UnsupportedLegacyPubkey => "unsupported_legacy_pubkey",
    LedgerError::TooManyAppliedBlocks => "too_many_applied_blocks",
    LedgerError::AlreadyApplied { .. } => "already_applied",
    LedgerError::BlockConflict { .. } => "block_conflict",
    LedgerError::InvalidBlock(_) => "invalid_block",
    LedgerError::HeaderMetadataMismatch => "header_metadata_mismatch",
    LedgerError::HeaderCommitmentMismatch => "header_commitment_mismatch",
    LedgerError::HeaderVerifyError(_) => "header_verify_error",
    LedgerError::ArithmeticOverflow => "arithmetic_overflow",
});

error_code_table!(SCANNER_OWN_ERROR_CODES, scanner_own_error_code, ScannerOwnError => {
    ScannerOwnError::InvalidBase58Digest => "invalid_base58_digest",
    ScannerOwnError::NoActiveHitRound => "no_active_hit_round",
    ScannerOwnError::ActiveHitRoundExists => "active_hit_round_exists",
    ScannerOwnError::BlockDetailsNotFinalized => "block_details_not_finalized",
    ScannerOwnError::BlockDetailsAlreadyFinalized => "block_details_already_finalized",
    ScannerOwnError::InvalidUpstreamId => "invalid_upstream_id",
    ScannerOwnError::DuplicateUpstreamReply => "duplicate_upstream_reply",
    ScannerOwnError::InvalidTxIndex => "invalid_tx_index",
    ScannerOwnError::TooManyConcurrentTxRounds => "too_many_concurrent_tx_rounds",
    ScannerOwnError::TxAlreadyFinalized => "tx_already_finalized",
    ScannerOwnError::IncompleteTxRound => "incomplete_tx_round",
    ScannerOwnError::TxMetadataMismatch => "tx_metadata_mismatch",
    ScannerOwnError::ExpectedBlockMismatch => "expected_block_mismatch",
    ScannerOwnError::ExpectedTxMismatch => "expected_tx_mismatch",
    ScannerOwnError::Divergence => "divergence",
    ScannerOwnError::HeightSkew => "height_skew",
    ScannerOwnError::PropagationSkew => "propagation_skew",
    ScannerOwnError::QuorumNotMet => "quorum_not_met",
    ScannerOwnError::PendingTransaction => "pending_transaction",
    ScannerOwnError::InvalidQuorumInput => "invalid_quorum_input",
    ScannerOwnError::FirstHeightChanged => "first_height_changed",
    ScannerOwnError::PendingBatchExists => "pending_batch_exists",
    ScannerOwnError::NoPendingBatch => "no_pending_batch",
    ScannerOwnError::ScanContinuityMismatch => "scan_continuity_mismatch",
    ScannerOwnError::TipMismatch => "tip_mismatch",
    ScannerOwnError::RoundIncomplete => "round_incomplete",
    ScannerOwnError::UnexpectedHitBlock => "unexpected_hit_block",
    ScannerOwnError::UncommittedHitBlocks => "uncommitted_hit_blocks",
});

/// Derive the deduplicated catalog of every leaf code emitted by [`ScannerError::code`]
/// directly from the 7 compile-time-exhaustive `error_code_table!` tables.
pub fn scanner_error_codes() -> Vec<&'static str> {
    dedup_codes(&[
        KOFN_ERROR_CODES,
        FILTER_ERROR_CODES,
        LEDGER_ERROR_CODES,
        MOLD_ERROR_CODES,
        CHECKPOINT_ERROR_CODES,
        GRPC_WEB_ERROR_CODES,
        SCANNER_OWN_ERROR_CODES,
    ])
}

impl ScannerError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Policy(err) => kofn_error_code(err),
            Self::Filter(err) => filter_error_code(err),
            Self::Ledger(err) => ledger_error_code(err),
            Self::Mold(err) => mold_error_code(err),
            Self::Checkpoint(err) => checkpoint_error_code(err),
            Self::GrpcWeb(err) => grpc_web_error_code(err),
            Self::Own(err) => scanner_own_error_code(err),
        }
    }

    pub fn to_json(&self) -> String {
        format!("{{\"code\":\"{}\"}}", self.code())
    }
}

fn resolve_quorum_outcome<T>(
    outcome: QuorumOutcome<T>,
    required_k: usize,
    mismatch_field: &'static str,
    mismatch_err: ScannerOwnError,
) -> Result<T, ScannerError> {
    match outcome {
        QuorumOutcome::Quorum(qv) => Ok(qv.value),
        QuorumOutcome::Divergence(_) => Err(ScannerError::Own(ScannerOwnError::Divergence)),
        QuorumOutcome::HeightSkew(_) => Err(ScannerError::Own(ScannerOwnError::HeightSkew)),
        QuorumOutcome::PropagationSkew(_) => {
            Err(ScannerError::Own(ScannerOwnError::PropagationSkew))
        }
        QuorumOutcome::QuorumNotMet(qnm) => {
            let mismatches = qnm
                .failures
                .iter()
                .filter(|(_, f)| {
                    matches!(
                        f,
                        UpstreamFailure::Mold(MoldError::InconsistentField(field))
                            if *field == mismatch_field
                    )
                })
                .count();
            Err(ScannerError::Own(if mismatches >= required_k {
                mismatch_err
            } else {
                ScannerOwnError::QuorumNotMet
            }))
        }
        QuorumOutcome::InvalidInput(_) => {
            Err(ScannerError::Own(ScannerOwnError::InvalidQuorumInput))
        }
    }
}

/// Encode a canonical gRPC-Web framed `nockchain.public.v2.GetBlockDetailsRequest { height }`.
///
/// Emits field 1 (`oneof selector { uint64 height = 1; }`) unconditionally, including `height == 0`.
pub fn encode_get_block_details_request(height: u64) -> Vec<u8> {
    let mut proto = Vec::with_capacity(11);
    proto.push(0x08); // field 1, wire type 0 (varint)
    write_varint(&mut proto, height);
    frame_grpc_web_data(&proto)
        .unwrap_or_else(|_| unreachable!("GetBlockDetailsRequest is <= 11 bytes"))
}

/// Encode a canonical gRPC-Web framed `nockchain.public.v2.GetTransactionDetailsRequest { tx_id }`.
///
/// Validates `tx_id_b58` via [`Digest::from_base58`] before encoding.
pub fn encode_get_transaction_details_request(tx_id_b58: &str) -> Result<Vec<u8>, ScannerError> {
    let digest = Digest::from_base58(tx_id_b58)
        .map_err(|_| ScannerError::Own(ScannerOwnError::InvalidBase58Digest))?;
    let canonical = digest.to_base58();
    let hash_bytes = canonical.as_bytes();

    // Inner message `nockchain.common.v1.Base58Hash { string hash = 1; }`
    let mut inner = Vec::with_capacity(2 + hash_bytes.len());
    inner.push(0x0a); // field 1, wire type 2 (length-delimited)
    write_varint(&mut inner, hash_bytes.len() as u64);
    inner.extend_from_slice(hash_bytes);

    // Outer message `nockchain.public.v2.GetTransactionDetailsRequest { Base58Hash tx_id = 1; }`
    let mut outer = Vec::with_capacity(2 + inner.len());
    outer.push(0x0a); // field 1, wire type 2 (length-delimited)
    write_varint(&mut outer, inner.len() as u64);
    outer.extend_from_slice(&inner);

    frame_grpc_web_data(&outer).map_err(ScannerError::GrpcWeb)
}

const BLOCK_SELECTOR_MISMATCH_FIELD: &str = "block_details.selector";
const TX_ID_MISMATCH_FIELD: &str = "tx_details.tx_id";

/// `ScannerError` mold over [`crate::grpc_web::unwrap_grpc_web_unary`].
pub fn unwrap_grpc_web_unary(
    raw_bytes: &[u8],
    http_grpc_status: HttpGrpcStatus,
) -> Result<&[u8], ScannerError> {
    grpc_web_unwrap_unary(raw_bytes, http_grpc_status).map_err(ScannerError::GrpcWeb)
}

fn parse_watch_first_name(raw: &str) -> Result<Digest, ScannerError> {
    if SchnorrPubkey::from_base58(raw).is_ok() {
        return Err(ScannerError::Ledger(LedgerError::UnsupportedLegacyPubkey));
    }
    Digest::from_base58(raw).map_err(|_| ScannerError::Own(ScannerOwnError::InvalidBase58Digest))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ScannedBatchCursor {
    last_height: u64,
    prev_filter_header: FilterHeader,
    end_filter_header: FilterHeader,
    tip_block_id: Digest,
    header_bound_count: u32,
    verified_checkpoint_id: Option<CheckpointId>,
    scanned_under_checkpoint_id: Option<CheckpointId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FinalizedFilterTip {
    first_height: u64,
    tip_height: u64,
    tip_block_id: Digest,
    tip_filter_header: FilterHeader,
}

struct ActiveHitRound {
    expected_height: u64,
    expected_block_id: Digest,
    policy: KofN,
    block_replies: Vec<UpstreamReply<BlockDetailsReply>>,
    finalized_block: Option<BlockDetails>,
    pending_tx_replies: BTreeMap<usize, Vec<UpstreamReply<TxLookup<TxDetails>>>>,
    confirmed_txs: Vec<Option<TxDetails>>,
}

struct PendingBatch {
    first_height: u64,
    rollback_floor: Option<u64>,
    cursor: ScannedBatchCursor,
    remaining_hits: BTreeMap<u64, Digest>,
    round: Option<ActiveHitRound>,
}

/// Closed scanner phase union making hit-round-without-pending-batch unrepresentable.
enum ScannerPhase {
    Idle,
    Pending(Box<PendingBatch>),
}

/// Pure stateful browser scanner managing a local `Identity::FirstName` watchlist, `FILT-02`
/// batch verification cursors, `k-of-n` hit-block quorum rounds, and [`WatchLedger`].
pub struct VaneFilterScanner {
    watchlist: Vec<Identity>,
    ledger: WatchLedger,
    pinned_first_height: Option<u64>,
    committed_batches: BTreeMap<u64, ScannedBatchCursor>,
    last_finalized_tip: Option<FinalizedFilterTip>,
    phase: ScannerPhase,
}

impl Default for VaneFilterScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl VaneFilterScanner {
    pub fn new() -> Self {
        let ledger = match WatchLedger::new(&[]) {
            Ok(l) => l,
            Err(_) => unreachable!("empty WatchLedger::new cannot fail"),
        };
        Self {
            watchlist: Vec::new(),
            ledger,
            pinned_first_height: None,
            committed_batches: BTreeMap::new(),
            last_finalized_tip: None,
            phase: ScannerPhase::Idle,
        }
    }

    fn reset_ledger_state(&mut self) -> Result<(), ScannerError> {
        self.ledger = WatchLedger::new(&self.watchlist).map_err(ScannerError::Ledger)?;
        self.pinned_first_height = None;
        self.committed_batches.clear();
        self.last_finalized_tip = None;
        self.phase = ScannerPhase::Idle;
        Ok(())
    }

    fn active_round_mut(&mut self) -> Result<&mut ActiveHitRound, ScannerError> {
        match &mut self.phase {
            ScannerPhase::Pending(pending) => match pending.round.as_mut() {
                Some(round) => Ok(round),
                None => Err(ScannerError::Own(ScannerOwnError::NoActiveHitRound)),
            },
            ScannerPhase::Idle => Err(ScannerError::Own(ScannerOwnError::NoActiveHitRound)),
        }
    }

    fn clear_active_round(&mut self) {
        if let ScannerPhase::Pending(pending) = &mut self.phase {
            pending.round = None;
        }
    }

    pub fn add_watch_first_name(&mut self, first_name_b58: &str) -> Result<String, ScannerError> {
        let digest = parse_watch_first_name(first_name_b58)?;
        let item = Identity::FirstName(digest);
        if self.watchlist.binary_search(&item).is_ok() {
            return Ok(self.watchlist_json());
        }
        if self.watchlist.len() >= MAX_WATCHLIST_LEN {
            return Err(ScannerError::Ledger(LedgerError::WatchlistTooLarge));
        }
        self.watchlist.push(item);
        self.watchlist.sort();
        self.reset_ledger_state()?;
        Ok(self.watchlist_json())
    }

    pub fn remove_watch_first_name(
        &mut self,
        first_name_b58: &str,
    ) -> Result<String, ScannerError> {
        let digest = parse_watch_first_name(first_name_b58)?;
        let item = Identity::FirstName(digest);
        if let Ok(idx) = self.watchlist.binary_search(&item) {
            self.watchlist.remove(idx);
            self.reset_ledger_state()?;
        }
        Ok(self.watchlist_json())
    }

    pub fn set_watchlist(&mut self, entries: &[String]) -> Result<String, ScannerError> {
        let mut parsed = Vec::with_capacity(entries.len());
        for raw in entries {
            let digest = parse_watch_first_name(raw)?;
            parsed.push(Identity::FirstName(digest));
        }
        parsed.sort();
        parsed.dedup();
        if parsed.len() > MAX_WATCHLIST_LEN {
            return Err(ScannerError::Ledger(LedgerError::WatchlistTooLarge));
        }
        if parsed != self.watchlist {
            self.watchlist = parsed;
            self.reset_ledger_state()?;
        }
        Ok(self.watchlist_json())
    }

    pub fn watchlist_json(&self) -> String {
        let mut out = String::from("[");
        for (idx, item) in self.watchlist.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            if let Identity::FirstName(d) = item {
                out.push('"');
                out.push_str(&d.to_base58());
                out.push('"');
            }
        }
        out.push(']');
        out
    }

    /// Decode and verify an `NGF1` batch, bind to any cached PoW headers via `header_at`,
    /// reconcile against previously committed cursors, and return matched hit heights.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_filter_batch<'a, F>(
        &mut self,
        bytes: &[u8],
        prev_filter_header_hex: &str,
        expected_end_filter_header_hex: &str,
        expected_first_height: u64,
        expected_last_height: u64,
        checkpoint: Option<&Checkpoint>,
        header_at: F,
    ) -> Result<String, ScannerError>
    where
        F: Fn(u64) -> Option<&'a Header>,
    {
        match &self.phase {
            ScannerPhase::Idle => {}
            ScannerPhase::Pending(pending) if pending.round.is_some() => {
                return Err(ScannerError::Own(ScannerOwnError::ActiveHitRoundExists));
            }
            ScannerPhase::Pending(_) => {
                return Err(ScannerError::Own(ScannerOwnError::PendingBatchExists));
            }
        }

        let prev = FilterHeader::from_hex(prev_filter_header_hex).map_err(ScannerError::Filter)?;
        let expected_end =
            FilterHeader::from_hex(expected_end_filter_header_hex).map_err(ScannerError::Filter)?;

        // Pre-mutation first_height pinning check: never mutate WatchLedger before refusing drift.
        if let Some(pinned) = self.pinned_first_height {
            if expected_first_height < pinned
                || (prev == FilterHeader::GENESIS_PREV && expected_first_height != pinned)
            {
                return Err(ScannerError::Own(ScannerOwnError::FirstHeightChanged));
            }
        }

        let filters = decode_filter_batch(bytes).map_err(ScannerError::Filter)?;
        let (Some(first_filter), Some(last_filter)) = (filters.first(), filters.last()) else {
            return Err(ScannerError::Filter(FilterError::EmptyBatch));
        };
        if first_filter.height() != expected_first_height
            || last_filter.height() != expected_last_height
        {
            return Err(ScannerError::Filter(FilterError::RangeMismatch {
                expected_from: expected_first_height,
                expected_to: expected_last_height,
                observed_from: first_filter.height(),
                observed_to: last_filter.height(),
            }));
        }

        let tip_block_id = last_filter.block_id();
        let verified_end = verify_filter_header_chain(prev, &filters, expected_end)
            .map_err(ScannerError::Filter)?;

        let scanned_under_checkpoint_id = checkpoint.map(Checkpoint::checkpoint_id);
        let verified_checkpoint_id = if let Some(cp) = checkpoint {
            let binding = verify_filter_batch_for_checkpoint(cp, Some(prev), &filters)
                .map_err(ScannerError::Checkpoint)?;
            matches!(
                binding,
                FilterBatchBinding::Included { .. } | FilterBatchBinding::HeaderOnlyIncluded
            )
            .then(|| cp.checkpoint_id())
        } else {
            None
        };

        let mut header_bound_count = 0u32;
        for f in &filters {
            if let Some(hdr) = header_at(f.height()) {
                if f.block_id() != hdr.block_id() {
                    return Err(ScannerError::Filter(FilterError::BlockIdMismatch {
                        height: f.height(),
                        expected: hdr.block_id(),
                        observed: f.block_id(),
                    }));
                }
                header_bound_count = header_bound_count.saturating_add(1);
            }
        }

        let filter_count = u32::try_from(filters.len())
            .map_err(|_| ScannerError::Filter(FilterError::TooManyFilters))?;
        let new_cursor = ScannedBatchCursor {
            last_height: expected_last_height,
            prev_filter_header: prev,
            end_filter_header: verified_end,
            tip_block_id,
            header_bound_count,
            verified_checkpoint_id,
            scanned_under_checkpoint_id,
        };

        enum BatchReconcile {
            AlreadyScanned,
            ExtendPrefix {
                prefix_len: usize,
                prefix_last_height: u64,
            },
            FullScan,
        }

        let action = match self.committed_batches.get(&expected_first_height).copied() {
            Some(existing)
                if existing.last_height == expected_last_height
                    && existing.prev_filter_header == prev
                    && existing.end_filter_header == verified_end
                    && existing.tip_block_id == tip_block_id
                    && existing.verified_checkpoint_id == verified_checkpoint_id
                    && existing.scanned_under_checkpoint_id == scanned_under_checkpoint_id =>
            {
                BatchReconcile::AlreadyScanned
            }
            Some(existing)
                if existing.last_height < expected_last_height
                    && existing.prev_filter_header == prev
                    && existing.verified_checkpoint_id == verified_checkpoint_id
                    && existing.scanned_under_checkpoint_id == scanned_under_checkpoint_id =>
            {
                let prefix_len = usize::try_from(existing.last_height - expected_first_height + 1)
                    .map_err(|_| ScannerError::Filter(FilterError::TooManyFilters))?;
                let prefix_matches = prefix_len > 0
                    && prefix_len < filters.len()
                    && verify_filter_header_chain(
                        prev,
                        &filters[..prefix_len],
                        existing.end_filter_header,
                    )
                    .is_ok()
                    && filters[prefix_len - 1].block_id() == existing.tip_block_id;
                if prefix_matches {
                    BatchReconcile::ExtendPrefix {
                        prefix_len,
                        prefix_last_height: existing.last_height,
                    }
                } else {
                    BatchReconcile::FullScan
                }
            }
            _ => BatchReconcile::FullScan,
        };

        let mut hit_heights: Vec<u64> = Vec::new();
        let mut hit_block_ids: Vec<Digest> = Vec::new();
        let already_scanned;

        let (scan_slice, rollback_floor) = match action {
            BatchReconcile::AlreadyScanned => {
                already_scanned = true;
                (&[][..], None)
            }
            BatchReconcile::ExtendPrefix {
                prefix_len,
                prefix_last_height,
            } => {
                already_scanned = false;
                let floor = prefix_last_height.checked_add(1);
                if let Some(after_prefix) = floor {
                    let _ = self.ledger.rollback_from(after_prefix);
                }
                if let Some(after_key) = expected_first_height.checked_add(1) {
                    let _ = self.committed_batches.split_off(&after_key);
                }
                if self
                    .last_finalized_tip
                    .is_some_and(|t| t.tip_height > prefix_last_height)
                {
                    self.last_finalized_tip = None;
                }
                (&filters[prefix_len..], floor)
            }
            BatchReconcile::FullScan => {
                already_scanned = false;
                let _ = self.ledger.rollback_from(expected_first_height);
                let _ = self.committed_batches.split_off(&expected_first_height);
                if self
                    .last_finalized_tip
                    .is_some_and(|t| t.tip_height >= expected_first_height)
                {
                    self.last_finalized_tip = None;
                }
                (&filters[..], Some(expected_first_height))
            }
        };

        let mut remaining_hits = BTreeMap::new();
        for f in scan_slice {
            if f.matches_any(&self.watchlist)
                .map_err(ScannerError::Filter)?
            {
                hit_heights.push(f.height());
                hit_block_ids.push(f.block_id());
                remaining_hits.insert(f.height(), f.block_id());
            }
        }
        self.phase = ScannerPhase::Pending(Box::new(PendingBatch {
            first_height: expected_first_height,
            rollback_floor,
            cursor: new_cursor,
            remaining_hits,
            round: None,
        }));

        let mut hit_heights_json = String::from("[");
        for (idx, h) in hit_heights.iter().enumerate() {
            if idx > 0 {
                hit_heights_json.push(',');
            }
            hit_heights_json.push_str(&format!("\"{h}\""));
        }
        hit_heights_json.push(']');

        let mut hit_ids_json = String::from("[");
        for (idx, id) in hit_block_ids.iter().enumerate() {
            if idx > 0 {
                hit_ids_json.push(',');
            }
            hit_ids_json.push('"');
            hit_ids_json.push_str(&id.to_base58());
            hit_ids_json.push('"');
        }
        hit_ids_json.push(']');

        Ok(format!(
            "{{\"first_height\":\"{expected_first_height}\",\"last_height\":\"{expected_last_height}\",\"filter_count\":{filter_count},\"end_filter_header\":\"{}\",\"tip_block_id\":\"{}\",\"hit_heights\":{hit_heights_json},\"hit_block_ids\":{hit_ids_json},\"header_bound_count\":{header_bound_count},\"already_scanned\":{already_scanned}}}",
            verified_end.to_hex(),
            tip_block_id.to_base58(),
        ))
    }

    /// Commit the active pending batch cursor after all its hits have been applied.
    pub fn mark_batch_scanned(&mut self, first_height: u64) -> Result<(), ScannerError> {
        let cursor = match &self.phase {
            ScannerPhase::Idle => return Err(ScannerError::Own(ScannerOwnError::NoPendingBatch)),
            ScannerPhase::Pending(pending) if pending.round.is_some() => {
                return Err(ScannerError::Own(ScannerOwnError::ActiveHitRoundExists));
            }
            ScannerPhase::Pending(pending) => {
                if pending.first_height != first_height {
                    return Err(ScannerError::Own(ScannerOwnError::NoPendingBatch));
                }
                if !pending.remaining_hits.is_empty() {
                    return Err(ScannerError::Own(ScannerOwnError::UncommittedHitBlocks));
                }
                pending.cursor
            }
        };
        self.phase = ScannerPhase::Idle;
        self.committed_batches.insert(first_height, cursor);
        Ok(())
    }

    /// Abort any active hit round and uncommitted pending batch in a single phase reset,
    /// rolling back only uncommitted heights newly scanned by the pending batch.
    pub fn abort_pending_batch(&mut self) -> u32 {
        match core::mem::replace(&mut self.phase, ScannerPhase::Idle) {
            ScannerPhase::Idle => 0,
            ScannerPhase::Pending(pending) => match pending.rollback_floor {
                Some(floor) => u32::try_from(self.ledger.rollback_from(floor)).unwrap_or(u32::MAX),
                None => 0,
            },
        }
    }

    /// Verify cross-batch height + `FILT-02` hash continuity from `first_height` through
    /// `tip_height`, verify `tip_block_id` / `tip_filter_header` (and cached PoW header),
    /// truncate any stale state above `tip_height`, and pin `first_height`.
    pub fn finalize_scan<'a, F>(
        &mut self,
        first_height: u64,
        tip_height: u64,
        tip_block_id_b58: &str,
        tip_filter_header_hex: &str,
        checkpoint: Option<&Checkpoint>,
        header_at: F,
    ) -> Result<(), ScannerError>
    where
        F: Fn(u64) -> Option<&'a Header>,
    {
        match &self.phase {
            ScannerPhase::Idle => {}
            ScannerPhase::Pending(pending) if pending.round.is_some() => {
                return Err(ScannerError::Own(ScannerOwnError::ActiveHitRoundExists));
            }
            ScannerPhase::Pending(_) => {
                return Err(ScannerError::Own(ScannerOwnError::PendingBatchExists));
            }
        }
        let tip_block_id = Digest::from_base58(tip_block_id_b58)
            .map_err(|_| ScannerError::Own(ScannerOwnError::InvalidBase58Digest))?;
        let tip_filter_header =
            FilterHeader::from_hex(tip_filter_header_hex).map_err(ScannerError::Filter)?;

        let required_checkpoint = match checkpoint {
            Some(cp) => {
                cp.verify_proof().map_err(ScannerError::Checkpoint)?;
                let cp_h = cp.anchor().height();
                if let Some(fa) = cp.anchor().filter_anchor() {
                    if first_height != fa.first_height() {
                        return Err(ScannerError::Checkpoint(
                            CheckpointError::FilterAnchorFirstHeightMismatch {
                                anchor_first_height: fa.first_height(),
                                batch_first_height: first_height,
                            },
                        ));
                    }
                }
                if first_height > cp_h || tip_height < cp_h {
                    return Err(ScannerError::Checkpoint(
                        CheckpointError::DiscontinuousFilterRange {
                            checkpoint_height: cp_h,
                            first_height,
                            last_height: tip_height,
                        },
                    ));
                }
                Some((cp_h, cp.anchor().parent(), cp.checkpoint_id()))
            }
            None => None,
        };

        if let Some(pinned) = self.pinned_first_height {
            if pinned != first_height {
                return Err(ScannerError::Own(ScannerOwnError::FirstHeightChanged));
            }
        }

        // Fail closed if any orphaned committed batch exists strictly below `first_height`.
        let Some((&lowest_first, &first_cursor)) = self.committed_batches.first_key_value() else {
            return Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch));
        };
        if lowest_first != first_height {
            return Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch));
        }
        if first_cursor.prev_filter_header != FilterHeader::GENESIS_PREV {
            return Err(ScannerError::Filter(FilterError::InvalidGenesisPrevHeader));
        }

        let mut expected_next_first = first_height;
        let mut expected_prev_header = FilterHeader::GENESIS_PREV;
        let mut final_cursor: Option<ScannedBatchCursor> = None;
        let mut checkpoint_anchor_verified = required_checkpoint.is_none();

        for (&batch_first, &cursor) in self.committed_batches.range(first_height..=tip_height) {
            if batch_first != expected_next_first
                || cursor.prev_filter_header != expected_prev_header
            {
                return Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch));
            }
            if let Some((cp_h, cp_parent, cp_id)) = required_checkpoint {
                if batch_first <= cp_h
                    && cp_h <= cursor.last_height
                    && cursor.verified_checkpoint_id == Some(cp_id)
                {
                    checkpoint_anchor_verified = true;
                }
                if cp_h.checked_sub(1) == Some(cursor.last_height)
                    && cursor.tip_block_id != cp_parent
                {
                    return Err(ScannerError::Checkpoint(
                        CheckpointError::FilterBlockIdMismatch { height: cp_h - 1 },
                    ));
                }
                let adj_lo = cp_h.saturating_sub(1);
                let adj_hi = cp_h.saturating_add(1);
                if batch_first <= adj_hi
                    && cursor.last_height >= adj_lo
                    && cursor.scanned_under_checkpoint_id != Some(cp_id)
                {
                    return Err(ScannerError::Checkpoint(
                        CheckpointError::DiscontinuousFilterRange {
                            checkpoint_height: cp_h,
                            first_height,
                            last_height: tip_height,
                        },
                    ));
                }
            }
            expected_prev_header = cursor.end_filter_header;
            final_cursor = Some(cursor);
            if cursor.last_height >= tip_height {
                break;
            }
            match cursor.last_height.checked_add(1) {
                Some(next) => expected_next_first = next,
                None => return Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch)),
            }
        }

        let Some(last_cursor) = final_cursor else {
            return Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch));
        };
        if last_cursor.last_height != tip_height
            || last_cursor.tip_block_id != tip_block_id
            || last_cursor.end_filter_header != tip_filter_header
        {
            return Err(ScannerError::Own(ScannerOwnError::TipMismatch));
        }
        if let Some((cp_h, _, _)) = required_checkpoint {
            if !checkpoint_anchor_verified {
                return Err(ScannerError::Checkpoint(
                    CheckpointError::DiscontinuousFilterRange {
                        checkpoint_height: cp_h,
                        first_height,
                        last_height: tip_height,
                    },
                ));
            }
        }

        if let Some(hdr) = header_at(tip_height) {
            if hdr.block_id() != tip_block_id {
                return Err(ScannerError::Filter(FilterError::BlockIdMismatch {
                    height: tip_height,
                    expected: hdr.block_id(),
                    observed: tip_block_id,
                }));
            }
        }

        if let Some(after_tip) = tip_height.checked_add(1) {
            let _ = self.ledger.rollback_from(after_tip);
            let _ = self.committed_batches.split_off(&after_tip);
        }

        self.pinned_first_height = Some(first_height);
        self.last_finalized_tip = Some(FinalizedFilterTip {
            first_height,
            tip_height,
            tip_block_id,
            tip_filter_header,
        });
        Ok(())
    }

    pub fn begin_hit_block(
        &mut self,
        height: u64,
        expected_block_id_b58: &str,
        required_k: u16,
        upstream_count: u16,
    ) -> Result<(), ScannerError> {
        match &self.phase {
            ScannerPhase::Idle => return Err(ScannerError::Own(ScannerOwnError::NoPendingBatch)),
            ScannerPhase::Pending(pending) if pending.round.is_some() => {
                return Err(ScannerError::Own(ScannerOwnError::ActiveHitRoundExists));
            }
            ScannerPhase::Pending(_) => {}
        }
        let expected_block_id = Digest::from_base58(expected_block_id_b58)
            .map_err(|_| ScannerError::Own(ScannerOwnError::InvalidBase58Digest))?;
        if usize::from(upstream_count) > MAX_UPSTREAMS {
            return Err(ScannerError::Policy(KofNError::TooManyUpstreams));
        }
        let upstreams: Vec<UpstreamId> = (0..upstream_count).map(UpstreamId).collect();
        let policy = KofN::new(usize::from(required_k), upstreams).map_err(ScannerError::Policy)?;

        if self.ledger.has_block(height, expected_block_id) {
            return Err(ScannerError::Ledger(LedgerError::AlreadyApplied { height }));
        }
        if let ScannerPhase::Pending(pending) = &self.phase {
            if pending.remaining_hits.get(&height) != Some(&expected_block_id) {
                return Err(ScannerError::Own(ScannerOwnError::UnexpectedHitBlock));
            }
        }
        if self.ledger.applied_block_count() >= MAX_APPLIED_HIT_BLOCKS {
            return Err(ScannerError::Ledger(LedgerError::TooManyAppliedBlocks));
        }

        if let ScannerPhase::Pending(pending) = &mut self.phase {
            pending.round = Some(ActiveHitRound {
                expected_height: height,
                expected_block_id,
                policy,
                block_replies: Vec::new(),
                finalized_block: None,
                pending_tx_replies: BTreeMap::new(),
                confirmed_txs: Vec::new(),
            });
        }
        Ok(())
    }

    fn validate_block_reply_slot(
        round: &ActiveHitRound,
        upstream: UpstreamId,
    ) -> Result<(), ScannerError> {
        if round.finalized_block.is_some() {
            return Err(ScannerError::Own(
                ScannerOwnError::BlockDetailsAlreadyFinalized,
            ));
        }
        if round.policy.upstreams().binary_search(&upstream).is_err() {
            return Err(ScannerError::Own(ScannerOwnError::InvalidUpstreamId));
        }
        if round.block_replies.iter().any(|r| r.upstream == upstream) {
            return Err(ScannerError::Own(ScannerOwnError::DuplicateUpstreamReply));
        }
        Ok(())
    }

    pub fn push_block_details_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: HttpGrpcStatus,
    ) -> Result<(), ScannerError> {
        let round = self.active_round_mut()?;
        let upstream = UpstreamId(upstream_id);
        Self::validate_block_reply_slot(round, upstream)?;

        let expected_height = round.expected_height;
        let expected_block_id = round.expected_block_id;
        let outcome = match grpc_web_unwrap_unary(grpc_web_bytes, http_grpc_status) {
            Ok(proto_bytes) => match decode_rpc_reply(RpcKind::GetBlockDetails, proto_bytes) {
                Ok(RpcReply::BlockDetails(Ok(reply))) => {
                    if reply.details.height != expected_height
                        || reply.details.block_id != expected_block_id
                    {
                        Err(UpstreamFailure::Mold(MoldError::InconsistentField(
                            BLOCK_SELECTOR_MISMATCH_FIELD,
                        )))
                    } else {
                        Ok(reply)
                    }
                }
                Ok(RpcReply::BlockDetails(Err(op_err))) => Err(UpstreamFailure::Rpc(op_err)),
                Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
            },
            Err(unwrap_err) => Err(grpc_web_error_to_upstream_failure(unwrap_err)),
        };

        round
            .block_replies
            .push(UpstreamReply { upstream, outcome });
        Ok(())
    }

    pub fn push_block_details_failure(
        &mut self,
        upstream_id: u16,
        is_timeout: bool,
    ) -> Result<(), ScannerError> {
        let round = self.active_round_mut()?;
        let upstream = UpstreamId(upstream_id);
        Self::validate_block_reply_slot(round, upstream)?;
        let failure = if is_timeout {
            UpstreamFailure::Timeout
        } else {
            UpstreamFailure::Transport
        };
        round.block_replies.push(UpstreamReply {
            upstream,
            outcome: Err(failure),
        });
        Ok(())
    }

    pub fn finalize_block_details(&mut self) -> Result<String, ScannerError> {
        let round = self.active_round_mut()?;
        if round.finalized_block.is_some() {
            return Err(ScannerError::Own(
                ScannerOwnError::BlockDetailsAlreadyFinalized,
            ));
        }
        if round.block_replies.len() != round.policy.n() {
            return Err(ScannerError::Own(ScannerOwnError::RoundIncomplete));
        }

        let required_k = round.policy.k();
        let details = match resolve_quorum_outcome(
            quorum_block_details(&round.block_replies, &round.policy),
            required_k,
            BLOCK_SELECTOR_MISMATCH_FIELD,
            ScannerOwnError::ExpectedBlockMismatch,
        ) {
            Ok(d) => d,
            Err(err) => {
                self.clear_active_round();
                return Err(err);
            }
        };

        let mut tx_ids_json = String::from("[");
        for (idx, tx_id) in details.tx_ids.iter().enumerate() {
            if idx > 0 {
                tx_ids_json.push(',');
            }
            tx_ids_json.push('"');
            tx_ids_json.push_str(&tx_id.to_base58());
            tx_ids_json.push('"');
        }
        tx_ids_json.push(']');

        let out = format!(
            "{{\"height\":\"{}\",\"block_id\":\"{}\",\"tx_ids\":{tx_ids_json}}}",
            details.height,
            details.block_id.to_base58(),
        );

        round.block_replies.clear();
        round.confirmed_txs = vec![None; details.tx_ids.len()];
        round.finalized_block = Some(details);
        Ok(out)
    }

    fn validate_tx_reply_slot(
        round: &ActiveHitRound,
        tx_index: u32,
        upstream: UpstreamId,
    ) -> Result<(usize, Digest), ScannerError> {
        let Some(details) = round.finalized_block.as_ref() else {
            return Err(ScannerError::Own(ScannerOwnError::BlockDetailsNotFinalized));
        };
        let idx = usize::try_from(tx_index)
            .map_err(|_| ScannerError::Own(ScannerOwnError::InvalidTxIndex))?;
        let Some(&expected_tx_id) = details.tx_ids.get(idx) else {
            return Err(ScannerError::Own(ScannerOwnError::InvalidTxIndex));
        };
        if round.confirmed_txs[idx].is_some() {
            return Err(ScannerError::Own(ScannerOwnError::TxAlreadyFinalized));
        }
        if round.policy.upstreams().binary_search(&upstream).is_err() {
            return Err(ScannerError::Own(ScannerOwnError::InvalidUpstreamId));
        }
        if let Some(existing) = round.pending_tx_replies.get(&idx) {
            if existing.iter().any(|r| r.upstream == upstream) {
                return Err(ScannerError::Own(ScannerOwnError::DuplicateUpstreamReply));
            }
        } else if round.pending_tx_replies.len() >= MAX_CONCURRENT_TX_ROUNDS {
            return Err(ScannerError::Own(
                ScannerOwnError::TooManyConcurrentTxRounds,
            ));
        }
        Ok((idx, expected_tx_id))
    }

    pub fn push_tx_details_frame(
        &mut self,
        tx_index: u32,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: HttpGrpcStatus,
    ) -> Result<(), ScannerError> {
        let round = self.active_round_mut()?;
        let upstream = UpstreamId(upstream_id);
        let (idx, expected_tx_id) = Self::validate_tx_reply_slot(round, tx_index, upstream)?;

        let outcome = match grpc_web_unwrap_unary(grpc_web_bytes, http_grpc_status) {
            Ok(proto_bytes) => {
                match decode_rpc_reply(RpcKind::GetTransactionDetails, proto_bytes) {
                    Ok(RpcReply::TransactionDetails(Ok(TxLookup::Confirmed(tx))))
                        if tx.tx_id != expected_tx_id =>
                    {
                        Err(UpstreamFailure::Mold(MoldError::InconsistentField(
                            TX_ID_MISMATCH_FIELD,
                        )))
                    }
                    Ok(RpcReply::TransactionDetails(Ok(lookup))) => Ok(lookup),
                    Ok(RpcReply::TransactionDetails(Err(op_err))) => {
                        Err(UpstreamFailure::Rpc(op_err))
                    }
                    Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                    Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
                }
            }
            Err(unwrap_err) => Err(grpc_web_error_to_upstream_failure(unwrap_err)),
        };

        round
            .pending_tx_replies
            .entry(idx)
            .or_default()
            .push(UpstreamReply { upstream, outcome });
        Ok(())
    }

    pub fn push_tx_details_failure(
        &mut self,
        tx_index: u32,
        upstream_id: u16,
        is_timeout: bool,
    ) -> Result<(), ScannerError> {
        let round = self.active_round_mut()?;
        let upstream = UpstreamId(upstream_id);
        let (idx, _) = Self::validate_tx_reply_slot(round, tx_index, upstream)?;
        let failure = if is_timeout {
            UpstreamFailure::Timeout
        } else {
            UpstreamFailure::Transport
        };
        round
            .pending_tx_replies
            .entry(idx)
            .or_default()
            .push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            });
        Ok(())
    }

    pub fn finalize_tx_details(&mut self, tx_index: u32) -> Result<(), ScannerError> {
        let round = self.active_round_mut()?;
        let Some(details) = round.finalized_block.as_ref() else {
            return Err(ScannerError::Own(ScannerOwnError::BlockDetailsNotFinalized));
        };
        let idx = usize::try_from(tx_index)
            .map_err(|_| ScannerError::Own(ScannerOwnError::InvalidTxIndex))?;
        if idx >= details.tx_ids.len() {
            return Err(ScannerError::Own(ScannerOwnError::InvalidTxIndex));
        }
        if round.confirmed_txs[idx].is_some() {
            return Err(ScannerError::Own(ScannerOwnError::TxAlreadyFinalized));
        }
        if round.pending_tx_replies.get(&idx).map_or(0, Vec::len) != round.policy.n() {
            return Err(ScannerError::Own(ScannerOwnError::RoundIncomplete));
        }
        let replies = round.pending_tx_replies.remove(&idx).unwrap_or_default();

        let required_k = round.policy.k();
        let lookup = match resolve_quorum_outcome(
            quorum_tx_details(&replies, &round.policy),
            required_k,
            TX_ID_MISMATCH_FIELD,
            ScannerOwnError::ExpectedTxMismatch,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.clear_active_round();
                return Err(err);
            }
        };
        let tx = match lookup {
            TxLookup::Confirmed(tx) => tx,
            TxLookup::Pending => {
                self.clear_active_round();
                return Err(ScannerError::Own(ScannerOwnError::PendingTransaction));
            }
        };
        if tx.height != details.height
            || tx.block_id != details.block_id
            || tx.parent != details.parent
        {
            self.clear_active_round();
            return Err(ScannerError::Own(ScannerOwnError::TxMetadataMismatch));
        }

        round.confirmed_txs[idx] = Some(tx);
        Ok(())
    }

    pub fn commit_hit_block<'a, F>(
        &mut self,
        checkpoint: Option<&Checkpoint>,
        header_at: F,
    ) -> Result<String, ScannerError>
    where
        F: Fn(u64) -> Option<&'a Header>,
    {
        let (expected_cp_id, round) = match &mut self.phase {
            ScannerPhase::Pending(pending) => match pending.round.take() {
                Some(r) => (pending.cursor.scanned_under_checkpoint_id, r),
                None => return Err(ScannerError::Own(ScannerOwnError::NoActiveHitRound)),
            },
            ScannerPhase::Idle => return Err(ScannerError::Own(ScannerOwnError::NoActiveHitRound)),
        };
        let Some(details) = round.finalized_block else {
            return Err(ScannerError::Own(ScannerOwnError::BlockDetailsNotFinalized));
        };
        let mut txs = Vec::with_capacity(round.confirmed_txs.len());
        for maybe_tx in round.confirmed_txs {
            match maybe_tx {
                Some(tx) => txs.push(tx),
                None => return Err(ScannerError::Own(ScannerOwnError::IncompleteTxRound)),
            }
        }

        if let Some(expected_id) = expected_cp_id {
            let Some(cp) = checkpoint else {
                return Err(ScannerError::Checkpoint(
                    CheckpointError::HitBlockMismatch {
                        height: details.height,
                    },
                ));
            };
            if cp.checkpoint_id() != expected_id {
                return Err(ScannerError::Checkpoint(
                    CheckpointError::HitBlockMismatch {
                        height: details.height,
                    },
                ));
            }
            verify_block_details_against_checkpoint(cp, &details)
                .map_err(ScannerError::Checkpoint)?;
        } else if let Some(cp) = checkpoint {
            verify_block_details_against_checkpoint(cp, &details)
                .map_err(ScannerError::Checkpoint)?;
        }

        let verified_header = header_at(details.height);
        let delta = self
            .ledger
            .apply_hit_block(&details, &txs, verified_header)
            .map_err(ScannerError::Ledger)?;

        if let ScannerPhase::Pending(pending) = &mut self.phase {
            pending.remaining_hits.remove(&details.height);
        }

        let touched_count = u32::try_from(delta.entries.len()).unwrap_or(u32::MAX);
        let applied_block_count = self.applied_block_count();

        Ok(format!(
            "{{\"height\":\"{}\",\"block_id\":\"{}\",\"header_verified\":{},\"touched_count\":{touched_count},\"applied_block_count\":{applied_block_count}}}",
            delta.height,
            delta.block_id.to_base58(),
            delta.header_verified,
        ))
    }

    pub fn abort_hit_block(&mut self) {
        self.clear_active_round();
    }

    pub fn rollback_from(&mut self, from_height: u64) -> u32 {
        self.phase = ScannerPhase::Idle;
        self.committed_batches
            .retain(|_, cur| cur.last_height < from_height);
        if self
            .last_finalized_tip
            .is_some_and(|t| t.tip_height >= from_height)
        {
            self.last_finalized_tip = None;
        }
        u32::try_from(self.ledger.rollback_from(from_height)).unwrap_or(u32::MAX)
    }

    pub fn applied_block_count(&self) -> u32 {
        u32::try_from(self.ledger.applied_block_count()).unwrap_or(u32::MAX)
    }

    pub fn has_applied_block(&self, height: u64, block_id_b58: &str) -> Result<bool, ScannerError> {
        let block_id = Digest::from_base58(block_id_b58)
            .map_err(|_| ScannerError::Own(ScannerOwnError::InvalidBase58Digest))?;
        Ok(self.ledger.has_block(height, block_id))
    }

    pub fn balances_json(&self) -> String {
        let mut out = String::from("[");
        let mut first = true;
        for item in &self.watchlist {
            let Identity::FirstName(digest) = *item else {
                continue;
            };
            let Some(bal) = self.ledger.balance(digest) else {
                continue;
            };
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&bal.to_json());
        }
        out.push(']');
        out
    }

    /// Single authoritative kernel status peek (8 closed keys).
    pub fn status_json(&self) -> String {
        let first_height_json = match self.pinned_first_height {
            Some(h) => format!("\"{h}\""),
            None => String::from("null"),
        };
        let (tip_h_json, tip_id_json, tip_hdr_json) = match self.last_finalized_tip {
            Some(t) => (
                format!("\"{}\"", t.tip_height),
                format!("\"{}\"", t.tip_block_id.to_base58()),
                format!("\"{}\"", t.tip_filter_header.to_hex()),
            ),
            None => (
                String::from("null"),
                String::from("null"),
                String::from("null"),
            ),
        };
        let mut header_bound_count = 0u32;
        for cur in self.committed_batches.values() {
            header_bound_count = header_bound_count.saturating_add(cur.header_bound_count);
        }
        let applied_block_count = self.applied_block_count();
        let watchlist_json = self.watchlist_json();
        let balances_json = self.balances_json();

        format!(
            "{{\"first_height\":{first_height_json},\"tip_height\":{tip_h_json},\"tip_block_id\":{tip_id_json},\"tip_filter_header\":{tip_hdr_json},\"header_bound_count\":{header_bound_count},\"applied_block_count\":{applied_block_count},\"watchlist\":{watchlist_json},\"balances\":{balances_json}}}"
        )
    }
}

#[cfg(test)]
#[path = "filters_tests.rs"]
mod tests;
