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
    verify_filter_batch_for_checkpoint, Checkpoint, CheckpointError, CheckpointId,
    FilterBatchBinding,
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
    SchnorrPubkey, TxDetails, TxLookup, MAX_RPC_REPLY_BYTES,
};
use nocket_core::{Digest, Header};

use crate::vane::{
    checkpoint_error_code, kofn_error_code, CHECKPOINT_ERROR_CODES, KOFN_ERROR_CODES,
};

/// Maximum uncompressed gRPC-Web trailers frame size (`0x80` frame, 8 KiB).
pub const MAX_GRPC_WEB_TRAILERS_BYTES: usize = 8_192;
/// Maximum total gRPC-Web unary response payload bytes (`data header(5) + data + trailer header(5) + trailers`).
pub const MAX_GRPC_WEB_RESPONSE_BYTES: usize =
    MAX_RPC_REPLY_BYTES + 5 + 5 + MAX_GRPC_WEB_TRAILERS_BYTES;
/// Maximum concurrent in-flight transaction reply slots held in [`ActiveHitRound`].
pub const MAX_CONCURRENT_TX_ROUNDS: usize = 4;

const GRPC_WEB_DATA_FLAG: u8 = 0x00;
const GRPC_WEB_TRAILERS_FLAG: u8 = 0x80;
const GRPC_WEB_COMPRESSED_MASK: u8 = 0x01;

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
    GrpcWebFrameTooLarge,
    GrpcWebMalformedFrame,
    GrpcWebUnsupportedCompression,
    GrpcWebMissingStatus,
    GrpcWebErrorStatus,
}

/// Closed fail-closed error enum for [`VaneFilterScanner`] and gRPC-Web request/response framing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScannerError {
    Policy(KofNError),
    Filter(FilterError),
    Ledger(LedgerError),
    Mold(MoldError),
    Checkpoint(CheckpointError),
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

error_code_table!(MOLD_ERROR_CODES, mold_error_code, MoldError => {
    MoldError::PayloadTooLarge => "rpc_payload_too_large",
    MoldError::WireDecode => "wire_decode",
    MoldError::MissingField(_) => "missing_field",
    MoldError::InvalidField(_) => "invalid_field",
    MoldError::FieldTooLarge(_) => "field_too_large",
    MoldError::InvalidEnumValue(_, _) => "invalid_enum_value",
    MoldError::InvalidBase58Hash(_) => "invalid_base58_hash",
    MoldError::InvalidBase58Pubkey(_) => "invalid_base58_pubkey",
    MoldError::BeltOutOfField(_) => "belt_out_of_field",
    MoldError::NonCanonicalBigNum => "non_canonical_bignum",
    MoldError::InconsistentField(_) => "inconsistent_field",
    MoldError::DuplicateEntry(_) => "duplicate_entry",
    MoldError::TooManyEntries(_) => "too_many_entries",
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
    ScannerOwnError::GrpcWebFrameTooLarge => "grpc_web_frame_too_large",
    ScannerOwnError::GrpcWebMalformedFrame => "grpc_web_malformed_frame",
    ScannerOwnError::GrpcWebUnsupportedCompression => "grpc_web_unsupported_compression",
    ScannerOwnError::GrpcWebMissingStatus => "grpc_web_missing_status",
    ScannerOwnError::GrpcWebErrorStatus => "grpc_web_error_status",
});

/// Derive the deduplicated catalog of every leaf code emitted by [`ScannerError::code`]
/// directly from the 6 compile-time-exhaustive `error_code_table!` tables.
pub fn scanner_error_codes() -> Vec<&'static str> {
    let tables: [&[&'static str]; 6] = [
        KOFN_ERROR_CODES,
        FILTER_ERROR_CODES,
        LEDGER_ERROR_CODES,
        MOLD_ERROR_CODES,
        CHECKPOINT_ERROR_CODES,
        SCANNER_OWN_ERROR_CODES,
    ];
    let mut out = Vec::new();
    for table in tables {
        for &code in table {
            if !out.contains(&code) {
                out.push(code);
            }
        }
    }
    out
}

impl ScannerError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Policy(err) => kofn_error_code(err),
            Self::Filter(err) => filter_error_code(err),
            Self::Ledger(err) => ledger_error_code(err),
            Self::Mold(err) => mold_error_code(err),
            Self::Checkpoint(err) => checkpoint_error_code(err),
            Self::Own(err) => scanner_own_error_code(err),
        }
    }

    pub fn to_json(&self) -> String {
        format!("{{\"code\":\"{}\"}}", self.code())
    }
}

fn map_quorum_outcome<T>(outcome: QuorumOutcome<T>) -> Result<T, ScannerError> {
    match outcome {
        QuorumOutcome::Quorum(qv) => Ok(qv.value),
        QuorumOutcome::Divergence(_) => Err(ScannerError::Own(ScannerOwnError::Divergence)),
        QuorumOutcome::HeightSkew(_) => Err(ScannerError::Own(ScannerOwnError::HeightSkew)),
        QuorumOutcome::PropagationSkew(_) => {
            Err(ScannerError::Own(ScannerOwnError::PropagationSkew))
        }
        QuorumOutcome::QuorumNotMet(_) => Err(ScannerError::Own(ScannerOwnError::QuorumNotMet)),
        QuorumOutcome::InvalidInput(_) => {
            Err(ScannerError::Own(ScannerOwnError::InvalidQuorumInput))
        }
    }
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn frame_grpc_web_data(proto: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(5 + proto.len());
    framed.push(GRPC_WEB_DATA_FLAG);
    let len_u32 = u32::try_from(proto.len())
        .unwrap_or_else(|_| unreachable!("request protobuf len always fits u32"));
    framed.extend_from_slice(&len_u32.to_be_bytes());
    framed.extend_from_slice(proto);
    framed
}

/// Encode a canonical gRPC-Web framed `nockchain.public.v2.GetBlockDetailsRequest { height }`.
///
/// Emits field 1 (`oneof selector { uint64 height = 1; }`) unconditionally, including `height == 0`.
pub fn encode_get_block_details_request(height: u64) -> Vec<u8> {
    let mut proto = Vec::with_capacity(11);
    proto.push(0x08); // field 1, wire type 0 (varint)
    write_varint(&mut proto, height);
    frame_grpc_web_data(&proto)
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

    Ok(frame_grpc_web_data(&outer))
}

fn is_rfc9110_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn trim_http_ows(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &s[start..end]
}

fn parse_grpc_web_trailers(payload: &[u8]) -> Result<bool, ScannerError> {
    let text = core::str::from_utf8(payload)
        .map_err(|_| ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame))?;
    let mut saw_empty_line = false;
    let mut status_ok = false;
    let mut saw_status = false;

    for raw_line in text.split('\n') {
        let line = match raw_line.strip_suffix('\r') {
            Some(stripped) => stripped,
            None => raw_line,
        };
        if line.is_empty() {
            saw_empty_line = true;
            continue;
        }
        if saw_empty_line {
            return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
        }
        for &b in line.as_bytes() {
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
            }
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
        };
        if name.is_empty() || !name.as_bytes().iter().all(|&b| is_rfc9110_tchar(b)) {
            return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
        }
        if name.eq_ignore_ascii_case("grpc-status") {
            if saw_status {
                return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
            }
            saw_status = true;
            let val = trim_http_ows(raw_val);
            if val == "0" {
                status_ok = true;
            } else {
                return Err(ScannerError::Own(ScannerOwnError::GrpcWebErrorStatus));
            }
        }
    }

    Ok(status_ok)
}

/// Strictly unwrap a unary `application/grpc-web+proto` response body into a zero-copy protobuf
/// message slice, validating uncompressed framing, bounds, trailing bytes, and `grpc-status: 0`.
pub fn unwrap_grpc_web_unary(
    raw_bytes: &[u8],
    http_grpc_status_ok: bool,
) -> Result<&[u8], ScannerError> {
    if raw_bytes.len() > MAX_GRPC_WEB_RESPONSE_BYTES {
        return Err(ScannerError::Own(ScannerOwnError::GrpcWebFrameTooLarge));
    }
    let mut off = 0usize;
    let mut data_span: Option<(usize, usize)> = None;
    let mut saw_trailers = false;
    let mut trailers_status_ok = false;

    while off < raw_bytes.len() {
        let header_end = off
            .checked_add(5)
            .filter(|&end| end <= raw_bytes.len())
            .ok_or(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame))?;
        let flag = raw_bytes[off];
        let len_arr: [u8; 4] = raw_bytes[off + 1..header_end]
            .try_into()
            .map_err(|_| ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame))?;
        let frame_len = usize::try_from(u32::from_be_bytes(len_arr))
            .map_err(|_| ScannerError::Own(ScannerOwnError::GrpcWebFrameTooLarge))?;
        off = header_end;

        if (flag & GRPC_WEB_COMPRESSED_MASK) != 0 {
            return Err(ScannerError::Own(
                ScannerOwnError::GrpcWebUnsupportedCompression,
            ));
        }

        let payload_end = off
            .checked_add(frame_len)
            .filter(|&end| end <= raw_bytes.len())
            .ok_or(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame))?;

        match flag {
            GRPC_WEB_DATA_FLAG => {
                if saw_trailers || data_span.is_some() {
                    return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
                }
                if frame_len > MAX_RPC_REPLY_BYTES {
                    return Err(ScannerError::Own(ScannerOwnError::GrpcWebFrameTooLarge));
                }
                data_span = Some((off, payload_end));
            }
            GRPC_WEB_TRAILERS_FLAG => {
                if saw_trailers {
                    return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
                }
                if frame_len > MAX_GRPC_WEB_TRAILERS_BYTES {
                    return Err(ScannerError::Own(ScannerOwnError::GrpcWebFrameTooLarge));
                }
                saw_trailers = true;
                trailers_status_ok = parse_grpc_web_trailers(&raw_bytes[off..payload_end])?;
            }
            _ => return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame)),
        }

        off = payload_end;
    }

    if saw_trailers {
        if !trailers_status_ok {
            return Err(ScannerError::Own(ScannerOwnError::GrpcWebMissingStatus));
        }
    } else if !http_grpc_status_ok {
        return Err(ScannerError::Own(ScannerOwnError::GrpcWebMissingStatus));
    }

    let Some((start, end)) = data_span else {
        return Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame));
    };
    Ok(&raw_bytes[start..end])
}

fn unwrap_error_to_upstream_failure(err: ScannerError) -> UpstreamFailure {
    match err {
        ScannerError::Own(ScannerOwnError::GrpcWebErrorStatus) => UpstreamFailure::Transport,
        ScannerError::Own(ScannerOwnError::GrpcWebFrameTooLarge) => {
            UpstreamFailure::Mold(MoldError::PayloadTooLarge)
        }
        _ => UpstreamFailure::Mold(MoldError::WireDecode),
    }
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

        let verified_checkpoint_id = if let Some(cp) = checkpoint {
            let binding = verify_filter_batch_for_checkpoint(cp, Some(prev), &filters)
                .map_err(ScannerError::Checkpoint)?;
            matches!(binding, FilterBatchBinding::Included { .. }).then(|| cp.checkpoint_id())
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
                    && existing.verified_checkpoint_id == verified_checkpoint_id =>
            {
                BatchReconcile::AlreadyScanned
            }
            Some(existing)
                if existing.last_height < expected_last_height
                    && existing.prev_filter_header == prev =>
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

        match action {
            BatchReconcile::AlreadyScanned => {
                already_scanned = true;
                self.phase = ScannerPhase::Pending(Box::new(PendingBatch {
                    first_height: expected_first_height,
                    rollback_floor: None,
                    cursor: new_cursor,
                    round: None,
                }));
            }
            BatchReconcile::ExtendPrefix {
                prefix_len,
                prefix_last_height,
            } => {
                already_scanned = false;
                if let Some(after_prefix) = prefix_last_height.checked_add(1) {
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
                for f in &filters[prefix_len..] {
                    if f.matches_any(&self.watchlist)
                        .map_err(ScannerError::Filter)?
                    {
                        hit_heights.push(f.height());
                        hit_block_ids.push(f.block_id());
                    }
                }
                self.phase = ScannerPhase::Pending(Box::new(PendingBatch {
                    first_height: expected_first_height,
                    rollback_floor: prefix_last_height.checked_add(1),
                    cursor: new_cursor,
                    round: None,
                }));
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
                for f in &filters {
                    if f.matches_any(&self.watchlist)
                        .map_err(ScannerError::Filter)?
                    {
                        hit_heights.push(f.height());
                        hit_block_ids.push(f.block_id());
                    }
                }
                self.phase = ScannerPhase::Pending(Box::new(PendingBatch {
                    first_height: expected_first_height,
                    rollback_floor: Some(expected_first_height),
                    cursor: new_cursor,
                    round: None,
                }));
            }
        }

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

        let required_fa_checkpoint = match checkpoint {
            Some(cp) => {
                cp.verify_proof().map_err(ScannerError::Checkpoint)?;
                match cp.anchor().filter_anchor() {
                    Some(fa) => {
                        if first_height != fa.first_height() {
                            return Err(ScannerError::Checkpoint(
                                CheckpointError::FilterAnchorFirstHeightMismatch {
                                    anchor_first_height: fa.first_height(),
                                    batch_first_height: first_height,
                                },
                            ));
                        }
                        if tip_height < cp.anchor().height() {
                            return Err(ScannerError::Checkpoint(
                                CheckpointError::DiscontinuousFilterRange {
                                    checkpoint_height: cp.anchor().height(),
                                    first_height,
                                    last_height: tip_height,
                                },
                            ));
                        }
                        Some((cp.anchor().height(), cp.checkpoint_id()))
                    }
                    None => None,
                }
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
        let mut checkpoint_anchor_verified = required_fa_checkpoint.is_none();

        for (&batch_first, &cursor) in self.committed_batches.range(first_height..=tip_height) {
            if batch_first != expected_next_first
                || cursor.prev_filter_header != expected_prev_header
            {
                return Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch));
            }
            if let Some((cp_h, cp_id)) = required_fa_checkpoint {
                if batch_first <= cp_h
                    && cp_h <= cursor.last_height
                    && cursor.verified_checkpoint_id == Some(cp_id)
                {
                    checkpoint_anchor_verified = true;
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
        if let Some((cp_h, _)) = required_fa_checkpoint {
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
        http_grpc_status_ok: bool,
    ) -> Result<(), ScannerError> {
        let round = self.active_round_mut()?;
        let upstream = UpstreamId(upstream_id);
        Self::validate_block_reply_slot(round, upstream)?;

        let outcome = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status_ok) {
            Ok(proto_bytes) => match decode_rpc_reply(RpcKind::GetBlockDetails, proto_bytes) {
                Ok(RpcReply::BlockDetails(Ok(reply))) => Ok(reply),
                Ok(RpcReply::BlockDetails(Err(op_err))) => Err(UpstreamFailure::Rpc(op_err)),
                Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
            },
            Err(unwrap_err) => Err(unwrap_error_to_upstream_failure(unwrap_err)),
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

        let details =
            match map_quorum_outcome(quorum_block_details(&round.block_replies, &round.policy)) {
                Ok(d) => d,
                Err(err) => {
                    self.clear_active_round();
                    return Err(err);
                }
            };

        if details.height != round.expected_height || details.block_id != round.expected_block_id {
            self.clear_active_round();
            return Err(ScannerError::Own(ScannerOwnError::ExpectedBlockMismatch));
        }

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
    ) -> Result<usize, ScannerError> {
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
        Ok(idx)
    }

    pub fn push_tx_details_frame(
        &mut self,
        tx_index: u32,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status_ok: bool,
    ) -> Result<(), ScannerError> {
        let round = self.active_round_mut()?;
        let upstream = UpstreamId(upstream_id);
        let idx = Self::validate_tx_reply_slot(round, tx_index, upstream)?;

        let outcome = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status_ok) {
            Ok(proto_bytes) => {
                match decode_rpc_reply(RpcKind::GetTransactionDetails, proto_bytes) {
                    Ok(RpcReply::TransactionDetails(Ok(lookup))) => Ok(lookup),
                    Ok(RpcReply::TransactionDetails(Err(op_err))) => {
                        Err(UpstreamFailure::Rpc(op_err))
                    }
                    Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                    Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
                }
            }
            Err(unwrap_err) => Err(unwrap_error_to_upstream_failure(unwrap_err)),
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
        let idx = Self::validate_tx_reply_slot(round, tx_index, upstream)?;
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
        let Some(replies) = round.pending_tx_replies.remove(&idx) else {
            self.clear_active_round();
            return Err(ScannerError::Own(ScannerOwnError::QuorumNotMet));
        };

        let lookup = match map_quorum_outcome(quorum_tx_details(&replies, &round.policy)) {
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
        if tx.tx_id != details.tx_ids[idx] {
            self.clear_active_round();
            return Err(ScannerError::Own(ScannerOwnError::ExpectedTxMismatch));
        }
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

    pub fn commit_hit_block<'a, F>(&mut self, header_at: F) -> Result<String, ScannerError>
    where
        F: Fn(u64) -> Option<&'a Header>,
    {
        let round = match &mut self.phase {
            ScannerPhase::Pending(pending) => match pending.round.take() {
                Some(r) => r,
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

        let verified_header = header_at(details.height);
        let delta = self
            .ledger
            .apply_hit_block(&details, &txs, verified_header)
            .map_err(ScannerError::Ledger)?;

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
mod tests {
    use nocket_core::filter::{
        compute_filter_header_chain, encode_filter_batch, BlockFilter, FilterHeader,
    };
    use nocket_core::reducer::pack_verified_pages;

    use crate::vane::NocketVane;

    use super::*;

    const MAINNET_206291_AIPOW: &[u8] =
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
    const MAINNET_206292_ZKPOW: &[u8] =
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");

    const FUND_FIRST_NAME_B58: &str = "8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn";
    const PROTOCOL_FUND_PKH_B58: &str = "9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up";
    const MINER_PKH_B58: &str = "8VcYwRR5uzvBpYSDYqmek2jTLUhHckjVQ1vZ5EbWjPg7d8gNavecgoF";

    fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    fn test_digest(seed: u64) -> Digest {
        ok(
            Digest::from_belts([seed + 1, seed + 2, seed + 3, seed + 4, seed + 5]),
            "test digest",
        )
    }

    fn pb_varint(out: &mut Vec<u8>, field_num: u32, val: u64) {
        let tag = u64::from(field_num) << 3;
        write_varint(out, tag);
        write_varint(out, val);
    }

    fn pb_bytes(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
        let tag = (u64::from(field_num) << 3) | 2;
        write_varint(out, tag);
        write_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    fn pb_str(out: &mut Vec<u8>, field_num: u32, s: &str) {
        pb_bytes(out, field_num, s.as_bytes());
    }

    fn pb_belt(val: u64) -> Vec<u8> {
        let mut out = Vec::new();
        pb_varint(&mut out, 1, val);
        out
    }

    fn pb_hash(d: Digest) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, b) in d.belts().iter().enumerate() {
            pb_bytes(&mut out, (i as u32) + 1, &pb_belt(*b));
        }
        out
    }

    fn pb_base58_hash(d: Digest) -> Vec<u8> {
        let mut out = Vec::new();
        pb_str(&mut out, 1, &d.to_base58());
        out
    }

    fn pb_nicks(amount: u64) -> Vec<u8> {
        let mut out = Vec::new();
        pb_varint(&mut out, 1, amount);
        out
    }

    fn pb_bignum_le(raw_le: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        pb_bytes(&mut out, 2, raw_le);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn pb_block_details_response(
        block_id: Digest,
        height: u64,
        parent: Digest,
        timestamp: u64,
        epoch_counter: u64,
        target_le: &[u8],
        work_le: &[u8],
        tx_ids: &[Digest],
        coinbase_v1: &[(Digest, u64)],
        msg_raw: &[u8],
        version: u32,
    ) -> Vec<u8> {
        let mut pow = Vec::new();
        pb_varint(&mut pow, 1, 1); // present = true

        let mut cb_v1 = Vec::new();
        for (lock_hash, amount) in coinbase_v1 {
            let mut entry = Vec::new();
            pb_bytes(&mut entry, 1, &pb_base58_hash(*lock_hash));
            pb_bytes(&mut entry, 2, &pb_nicks(*amount));
            pb_bytes(&mut cb_v1, 1, &entry);
        }
        let mut cb = Vec::new();
        pb_bytes(&mut cb, 2, &cb_v1);

        let mut page_msg = Vec::new();
        if !msg_raw.is_empty() {
            pb_bytes(&mut page_msg, 1, msg_raw);
        }

        let mut details = Vec::new();
        pb_bytes(&mut details, 1, &pb_hash(block_id));
        pb_varint(&mut details, 2, height);
        pb_bytes(&mut details, 3, &pb_hash(parent));
        pb_bytes(&mut details, 4, &pow);
        pb_varint(&mut details, 5, timestamp);
        pb_varint(&mut details, 6, epoch_counter);
        pb_bytes(&mut details, 7, &pb_bignum_le(target_le));
        pb_bytes(&mut details, 8, &pb_bignum_le(work_le));
        for tx_id in tx_ids {
            pb_bytes(&mut details, 9, &pb_base58_hash(*tx_id));
        }
        pb_bytes(&mut details, 10, &cb);
        pb_bytes(&mut details, 11, &page_msg);
        pb_varint(&mut details, 12, tx_ids.len() as u64);
        pb_varint(&mut details, 13, 1); // has_pow = true
        pb_varint(&mut details, 14, u64::from(version));

        let mut resp = Vec::new();
        pb_bytes(&mut resp, 1, &details);
        resp
    }

    fn pb_tx_details_v1_response(
        tx_id: Digest,
        block_id: Digest,
        parent: Digest,
        height: u64,
        inputs: &[Digest],
        outputs: &[(Digest, u64)],
    ) -> Vec<u8> {
        let total_output: u64 = outputs.iter().map(|(_, amt)| *amt).sum();
        let mut tx = Vec::new();
        pb_str(&mut tx, 1, &tx_id.to_base58());
        pb_bytes(&mut tx, 2, &pb_hash(block_id));
        pb_varint(&mut tx, 3, height);
        pb_varint(&mut tx, 4, 1_700_000_000);
        pb_varint(&mut tx, 5, 1); // version = 1
        pb_varint(&mut tx, 6, 256); // size_bytes
        pb_bytes(&mut tx, 8, &pb_nicks(total_output));
        pb_bytes(&mut tx, 9, &pb_nicks(0));
        for inp in inputs {
            let mut pb_in = Vec::new();
            pb_str(&mut pb_in, 1, &inp.to_base58());
            pb_bytes(&mut tx, 10, &pb_in);
        }
        for (target, amount) in outputs {
            let mut pb_out = Vec::new();
            pb_str(&mut pb_out, 1, &target.to_base58());
            pb_bytes(&mut pb_out, 2, &pb_nicks(*amount));
            pb_str(&mut pb_out, 3, "pkh");
            pb_bytes(&mut tx, 11, &pb_out);
        }
        pb_bytes(&mut tx, 12, &pb_hash(parent));

        let mut resp = Vec::new();
        pb_bytes(&mut resp, 1, &tx);
        resp
    }

    fn pb_tx_pending_response() -> Vec<u8> {
        let mut resp = Vec::new();
        pb_bytes(&mut resp, 2, &[]);
        resp
    }

    fn grpc_web_frame(proto: &[u8], trailers: Option<&str>) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + proto.len() + 32);
        out.push(0x00);
        out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
        out.extend_from_slice(proto);
        if let Some(t) = trailers {
            out.push(0x80);
            out.extend_from_slice(&(t.len() as u32).to_be_bytes());
            out.extend_from_slice(t.as_bytes());
        }
        out
    }

    #[test]
    fn request_encoders_are_byte_exact_and_fail_closed() {
        // Height 0 MUST still emit field 1 (`0x08 0x00`) because `height` is inside `oneof selector`.
        assert_eq!(
            encode_get_block_details_request(0),
            vec![0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00]
        );
        let d = ok(Digest::from_base58(FUND_FIRST_NAME_B58), "fund digest");
        let tx_req = ok(
            encode_get_transaction_details_request(FUND_FIRST_NAME_B58),
            "encode tx req",
        );
        assert_eq!(tx_req[0], 0x00);
        let expected_inner = pb_base58_hash(d);
        let mut expected_proto = Vec::new();
        pb_bytes(&mut expected_proto, 1, &expected_inner);
        assert_eq!(&tx_req[5..], expected_proto.as_slice());

        assert_eq!(
            encode_get_transaction_details_request("not-valid-base58!"),
            Err(ScannerError::Own(ScannerOwnError::InvalidBase58Digest))
        );
    }

    #[test]
    fn fresh_status_and_watchlist_validation_are_fail_closed() {
        let mut scanner = VaneFilterScanner::new();
        assert_eq!(
            scanner.status_json(),
            "{\"first_height\":null,\"tip_height\":null,\"tip_block_id\":null,\"tip_filter_header\":null,\"header_bound_count\":0,\"applied_block_count\":0,\"watchlist\":[],\"balances\":[]}"
        );

        // Real SchnorrPubkey base58 MUST be rejected as `unsupported_legacy_pubkey`.
        let legacy_pk = ok(
            SchnorrPubkey::from_belts([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]),
            "schnorr pubkey",
        );
        let legacy_b58 = legacy_pk.to_base58();
        assert_eq!(
            scanner.add_watch_first_name(&legacy_b58),
            Err(ScannerError::Ledger(LedgerError::UnsupportedLegacyPubkey))
        );
        assert_eq!(
            scanner.add_watch_first_name("0OIl-invalid"),
            Err(ScannerError::Own(ScannerOwnError::InvalidBase58Digest))
        );
        assert_eq!(scanner.watchlist_json(), "[]");

        // Valid Digest accepted & idempotent.
        let wl = ok(scanner.add_watch_first_name(FUND_FIRST_NAME_B58), "add");
        assert_eq!(wl, format!("[\"{FUND_FIRST_NAME_B58}\"]"));
        let wl2 = ok(scanner.add_watch_first_name(FUND_FIRST_NAME_B58), "idemp");
        assert_eq!(wl2, wl);

        // setWatchlist is atomic: if one entry is bad, existing watchlist is untouched.
        assert_eq!(
            scanner.set_watchlist(&[test_digest(10).to_base58(), legacy_b58,]),
            Err(ScannerError::Ledger(LedgerError::UnsupportedLegacyPubkey))
        );
        assert_eq!(scanner.watchlist_json(), wl);

        // MAX_WATCHLIST_LEN cap enforced.
        let mut too_many = Vec::with_capacity(MAX_WATCHLIST_LEN + 1);
        for i in 0..=MAX_WATCHLIST_LEN {
            too_many.push(test_digest(1000 + i as u64).to_base58());
        }
        assert_eq!(
            scanner.set_watchlist(&too_many),
            Err(ScannerError::Ledger(LedgerError::WatchlistTooLarge))
        );
        assert_eq!(scanner.watchlist_json(), wl);
    }

    #[test]
    fn grpc_web_unwrapper_enforces_strict_framing_and_trailers() {
        let payload = b"hello-proto";
        let ok_frame = grpc_web_frame(payload, Some("grpc-status: 0\r\n"));
        assert_eq!(unwrap_grpc_web_unary(&ok_frame, false), Ok(&payload[..]));

        // Header-only status=0 without trailers frame allowed iff http_grpc_status_ok == true.
        let no_trailers = grpc_web_frame(payload, None);
        assert_eq!(unwrap_grpc_web_unary(&no_trailers, true), Ok(&payload[..]));
        assert_eq!(
            unwrap_grpc_web_unary(&no_trailers, false),
            Err(ScannerError::Own(ScannerOwnError::GrpcWebMissingStatus))
        );

        // Compressed bit (0x01 or 0x81) refused.
        let mut comp = ok_frame.clone();
        comp[0] = 0x01;
        assert_eq!(
            unwrap_grpc_web_unary(&comp, true),
            Err(ScannerError::Own(
                ScannerOwnError::GrpcWebUnsupportedCompression
            ))
        );

        // Non-zero grpc-status refused.
        let err_status = grpc_web_frame(payload, Some("grpc-status: 13\r\ngrpc-message: boom\r\n"));
        assert_eq!(
            unwrap_grpc_web_unary(&err_status, true),
            Err(ScannerError::Own(ScannerOwnError::GrpcWebErrorStatus))
        );

        // Bare \r, control char, missing `:`, duplicate grpc-status, embedded blank line all refused.
        for bad_trailer in [
            "grpc-status: 0\rx-foo: 1\n",
            "grpc-status: 0\r\nx-bad: \x07\r\n",
            "grpc-status 0\r\n",
            "grpc-status: 0\r\ngrpc-status: 0\r\n",
            "grpc-status: 0\r\n\r\nx-after-blank: 1\r\n",
        ] {
            let f = grpc_web_frame(payload, Some(bad_trailer));
            assert_eq!(
                unwrap_grpc_web_unary(&f, true),
                Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame)),
                "expected malformed frame for trailer {bad_trailer:?}"
            );
        }

        // Truncated & trailing bytes refused.
        let mut trunc = ok_frame.clone();
        trunc.pop();
        assert_eq!(
            unwrap_grpc_web_unary(&trunc, true),
            Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame))
        );
        let mut trailing = ok_frame;
        trailing.push(0x00);
        assert_eq!(
            unwrap_grpc_web_unary(&trailing, true),
            Err(ScannerError::Own(ScannerOwnError::GrpcWebMalformedFrame))
        );
    }

    #[test]
    fn mainnet_206291_206292_header_bound_scan_ledger_and_tamper_refusal() {
        let pack = ok(
            pack_verified_pages(&[MAINNET_206291_AIPOW, MAINNET_206292_ZKPOW]),
            "pack 291..=292",
        );
        let mut vane = ok(NocketVane::new(1, 1), "vane");
        let poke = vane.poke_proof_pack(1, pack.bytes);
        assert!(poke.starts_with("{\"tag\":\"verified\""));

        let h291 = ok(vane.verified_header(206_291).ok_or("missing 291"), "h291").clone();
        let h292 = ok(vane.verified_header(206_292).ok_or("missing 292"), "h292").clone();
        let fund_fn = ok(Digest::from_base58(FUND_FIRST_NAME_B58), "fund fn");
        let fund_pkh = ok(Digest::from_base58(PROTOCOL_FUND_PKH_B58), "fund pkh");
        let miner_pkh = ok(Digest::from_base58(MINER_PKH_B58), "miner pkh");

        let f291 = ok(BlockFilter::encode(206_291, h291.block_id(), &[]), "f291");
        let f292 = ok(
            BlockFilter::encode(206_292, h292.block_id(), &[Identity::FirstName(fund_fn)]),
            "f292",
        );
        let filters = vec![f291.clone(), f292];
        let batch_bytes = ok(encode_filter_batch(&filters), "encode batch");
        let chain = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &filters),
            "chain",
        );
        let end_hex = chain.to_hex();
        let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

        let mut scanner = VaneFilterScanner::new();
        ok(scanner.add_watch_first_name(FUND_FIRST_NAME_B58), "watch");

        // Tampered block_id at #206,292 fails closed against PoW-verified header.
        let fake_f292 = ok(
            BlockFilter::encode(206_292, test_digest(999), &[Identity::FirstName(fund_fn)]),
            "fake f292",
        );
        let bad_filters = vec![f291, fake_f292];
        let bad_batch = ok(encode_filter_batch(&bad_filters), "encode bad batch");
        let bad_chain = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &bad_filters),
            "bad chain",
        );
        assert!(matches!(
            scanner.scan_filter_batch(
                &bad_batch,
                &genesis_hex,
                &bad_chain.to_hex(),
                206_291,
                206_292,
                None,
                |h| vane.verified_header(h),
            ),
            Err(ScannerError::Filter(FilterError::BlockIdMismatch {
                height: 206_292,
                ..
            }))
        ));

        // Honest batch succeeds with header_bound_count == 2 and hit_heights == ["206292"].
        let scan_json = ok(
            scanner.scan_filter_batch(
                &batch_bytes,
                &genesis_hex,
                &end_hex,
                206_291,
                206_292,
                None,
                |h| vane.verified_header(h),
            ),
            "scan honest",
        );
        assert!(scan_json.contains("\"header_bound_count\":2"));
        assert!(scan_json.contains("\"hit_heights\":[\"206292\"]"));
        assert!(scan_json.contains("\"already_scanned\":false"));

        // Mutation check: 1-nick coinbase tamper fails closed with `header_commitment_mismatch`.
        let tampered_proto = pb_block_details_response(
            h292.block_id(),
            206_292,
            h292.parent(),
            h292.timestamp(),
            h292.epoch_counter(),
            h292.target().as_bignum().as_le_bytes(),
            h292.accumulated_work().as_bignum().as_le_bytes(),
            &[],
            &[(fund_pkh, 20_132_660), (miner_pkh, 80_530_637)],
            h292.msg(),
            h292.version(),
        );
        let tampered_frame = grpc_web_frame(&tampered_proto, Some("grpc-status: 0\r\n"));
        ok(
            scanner.begin_hit_block(206_292, &h292.block_id().to_base58(), 2, 2),
            "begin tamper",
        );
        ok(
            scanner.push_block_details_frame(0, &tampered_frame, false),
            "u0",
        );
        ok(
            scanner.push_block_details_frame(1, &tampered_frame, false),
            "u1",
        );
        let _ = ok(scanner.finalize_block_details(), "finalize tamper");
        assert_eq!(
            scanner.commit_hit_block(|h| vane.verified_header(h)),
            Err(ScannerError::Ledger(LedgerError::HeaderCommitmentMismatch))
        );
        assert_eq!(scanner.applied_block_count(), 0);

        // Honest 2-of-2 #206,292 commits with header_verified: true and balance_nicks: "20132659".
        let honest_proto = pb_block_details_response(
            h292.block_id(),
            206_292,
            h292.parent(),
            h292.timestamp(),
            h292.epoch_counter(),
            h292.target().as_bignum().as_le_bytes(),
            h292.accumulated_work().as_bignum().as_le_bytes(),
            &[],
            &[(fund_pkh, 20_132_659), (miner_pkh, 80_530_637)],
            h292.msg(),
            h292.version(),
        );
        let honest_frame = grpc_web_frame(&honest_proto, Some("grpc-status: 0\r\n"));
        ok(
            scanner.begin_hit_block(206_292, &h292.block_id().to_base58(), 2, 2),
            "begin honest",
        );
        ok(
            scanner.push_block_details_frame(0, &honest_frame, false),
            "u0",
        );
        ok(
            scanner.push_block_details_frame(1, &honest_frame, false),
            "u1",
        );
        let start_json = ok(scanner.finalize_block_details(), "finalize honest");
        assert!(start_json.contains("\"tx_ids\":[]"));
        let commit_json = ok(
            scanner.commit_hit_block(|h| vane.verified_header(h)),
            "commit honest",
        );
        assert!(commit_json.contains("\"header_verified\":true"));
        assert!(commit_json.contains("\"applied_block_count\":1"));

        ok(scanner.mark_batch_scanned(206_291), "mark scanned");
        ok(
            scanner.finalize_scan(
                206_291,
                206_292,
                &h292.block_id().to_base58(),
                &end_hex,
                None,
                |h| vane.verified_header(h),
            ),
            "finalize scan",
        );

        let status = scanner.status_json();
        assert!(status.contains("\"first_height\":\"206291\""));
        assert!(status.contains("\"tip_height\":\"206292\""));
        assert!(status.contains("\"header_bound_count\":2"));
        assert!(status.contains("\"applied_block_count\":1"));
        assert!(status.contains("\"balance_nicks\":\"20132659\""));
    }

    #[test]
    fn prefix_extension_abort_retry_and_prefix_mismatch_rollback() {
        let alice = test_digest(500);
        let b2048 = test_digest(2048);
        let b2049 = test_digest(2049);
        let b2050 = test_digest(2050);
        let b2051 = test_digest(2051);
        let tx2049 = test_digest(9049);
        let tx2051 = test_digest(9051);
        let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

        let f2048 = ok(BlockFilter::encode(2048, b2048, &[]), "f2048");
        let f2049 = ok(
            BlockFilter::encode(2049, b2049, &[Identity::FirstName(alice)]),
            "f2049",
        );
        let f2050 = ok(BlockFilter::encode(2050, b2050, &[]), "f2050");
        let f2051 = ok(
            BlockFilter::encode(2051, b2051, &[Identity::FirstName(alice)]),
            "f2051",
        );

        let batch_50 = ok(
            encode_filter_batch(&[f2048.clone(), f2049.clone(), f2050.clone()]),
            "b50",
        );
        let chain_50 = ok(
            compute_filter_header_chain(
                FilterHeader::GENESIS_PREV,
                &[f2048.clone(), f2049.clone(), f2050.clone()],
            ),
            "c50",
        );

        let mut scanner = VaneFilterScanner::new();
        ok(scanner.add_watch_first_name(&alice.to_base58()), "watch");

        // Commit initial tail 2048..=2050 with confirmed hit at 2049 (+1000 nicks).
        let s1 = ok(
            scanner.scan_filter_batch(
                &batch_50,
                &genesis_hex,
                &chain_50.to_hex(),
                2048,
                2050,
                None,
                |_| None,
            ),
            "scan 50",
        );
        assert!(s1.contains("\"hit_heights\":[\"2049\"]"));

        // While pending_batch is active, a second scanFilterBatch fails with `pending_batch_exists` (TC-22).
        assert_eq!(
            scanner.scan_filter_batch(
                &batch_50,
                &genesis_hex,
                &chain_50.to_hex(),
                2048,
                2050,
                None,
                |_| None,
            ),
            Err(ScannerError::Own(ScannerOwnError::PendingBatchExists))
        );

        let blk2049 = grpc_web_frame(
            &pb_block_details_response(
                b2049,
                2049,
                b2048,
                100,
                1,
                &[1],
                &[1],
                &[tx2049],
                &[(test_digest(77), 100)],
                &[],
                1,
            ),
            Some("grpc-status: 0\r\n"),
        );
        let sender = test_digest(4242);
        let tx2049_frame = grpc_web_frame(
            &pb_tx_details_v1_response(tx2049, b2049, b2048, 2049, &[sender], &[(alice, 1000)]),
            Some("grpc-status: 0\r\n"),
        );

        // 2-of-3 quorum survives 1 malformed upstream reply on block details.
        ok(
            scanner.begin_hit_block(2049, &b2049.to_base58(), 2, 3),
            "begin 2049",
        );
        ok(scanner.push_block_details_frame(0, &blk2049, false), "b0");
        ok(scanner.push_block_details_frame(1, &blk2049, false), "b1");
        ok(
            scanner.push_block_details_frame(2, &[0x01, 0, 0, 0, 0], false),
            "b2 bad",
        );
        let _ = ok(scanner.finalize_block_details(), "fin 2049");
        ok(
            scanner.push_tx_details_frame(0, 0, &tx2049_frame, false),
            "t0",
        );
        ok(
            scanner.push_tx_details_frame(0, 1, &tx2049_frame, false),
            "t1",
        );
        ok(scanner.push_tx_details_failure(0, 2, true), "t2 timeout");
        ok(scanner.finalize_tx_details(0), "fin tx 2049");
        ok(scanner.commit_hit_block(|_| None), "commit 2049");
        ok(scanner.mark_batch_scanned(2048), "mark 50");
        ok(
            scanner.finalize_scan(
                2048,
                2050,
                &b2050.to_base58(),
                &chain_50.to_hex(),
                None,
                |_| None,
            ),
            "fin 50",
        );
        assert!(scanner
            .balances_json()
            .contains("\"balance_nicks\":\"1000\""));

        // Strict extension 2048..=2051 with matching prefix skips 2049 and only returns 2051 (SEC-09).
        let batch_51 = ok(
            encode_filter_batch(&[f2048.clone(), f2049, f2050.clone(), f2051.clone()]),
            "b51",
        );
        let chain_51 = ok(
            compute_filter_header_chain(
                FilterHeader::GENESIS_PREV,
                &[
                    f2048.clone(),
                    f2049_copy(&b2049, alice),
                    f2050.clone(),
                    f2051.clone(),
                ],
            ),
            "c51",
        );
        let s2 = ok(
            scanner.scan_filter_batch(
                &batch_51,
                &genesis_hex,
                &chain_51.to_hex(),
                2048,
                2051,
                None,
                |_| None,
            ),
            "scan 51",
        );
        assert!(s2.contains("\"hit_heights\":[\"2051\"]"));
        assert!(s2.contains("\"already_scanned\":false"));

        // Diverging 2-of-2 on 2051 -> divergence -> abortPendingBatch() preserves 2049 untouched (TC-22).
        let blk2051 = grpc_web_frame(
            &pb_block_details_response(
                b2051,
                2051,
                b2050,
                101,
                1,
                &[1],
                &[1],
                &[tx2051],
                &[(test_digest(77), 100)],
                &[],
                1,
            ),
            Some("grpc-status: 0\r\n"),
        );
        let tx2051_a = grpc_web_frame(
            &pb_tx_details_v1_response(tx2051, b2051, b2050, 2051, &[sender], &[(alice, 500)]),
            Some("grpc-status: 0\r\n"),
        );
        let tx2051_b = grpc_web_frame(
            &pb_tx_details_v1_response(tx2051, b2051, b2050, 2051, &[sender], &[(alice, 999)]),
            Some("grpc-status: 0\r\n"),
        );
        ok(
            scanner.begin_hit_block(2051, &b2051.to_base58(), 2, 2),
            "begin 2051",
        );
        ok(scanner.push_block_details_frame(0, &blk2051, false), "b0");
        ok(scanner.push_block_details_frame(1, &blk2051, false), "b1");
        let _ = ok(scanner.finalize_block_details(), "fin 2051");
        ok(scanner.push_tx_details_frame(0, 0, &tx2051_a, false), "t0");
        ok(scanner.push_tx_details_frame(0, 1, &tx2051_b, false), "t1");
        assert_eq!(
            scanner.finalize_tx_details(0),
            Err(ScannerError::Own(ScannerOwnError::Divergence))
        );
        assert_eq!(scanner.abort_pending_batch(), 0);
        assert!(scanner
            .balances_json()
            .contains("\"balance_nicks\":\"1000\""));
        assert_eq!(scanner.applied_block_count(), 1);

        // Retry of 2048..=2051 still reports hit_heights == ["2051"] and commits cleanly!
        let s2_retry = ok(
            scanner.scan_filter_batch(
                &batch_51,
                &genesis_hex,
                &chain_51.to_hex(),
                2048,
                2051,
                None,
                |_| None,
            ),
            "scan 51 retry",
        );
        assert!(s2_retry.contains("\"hit_heights\":[\"2051\"]"));
        ok(
            scanner.begin_hit_block(2051, &b2051.to_base58(), 2, 2),
            "begin 2051 retry",
        );
        ok(scanner.push_block_details_frame(0, &blk2051, false), "b0");
        ok(scanner.push_block_details_frame(1, &blk2051, false), "b1");
        let _ = ok(scanner.finalize_block_details(), "fin 2051 retry");
        ok(scanner.push_tx_details_frame(0, 0, &tx2051_a, false), "t0");
        ok(scanner.push_tx_details_frame(0, 1, &tx2051_a, false), "t1");
        ok(scanner.finalize_tx_details(0), "fin tx 2051 retry");
        ok(scanner.commit_hit_block(|_| None), "commit 2051");
        ok(scanner.mark_batch_scanned(2048), "mark 51");
        assert!(scanner
            .balances_json()
            .contains("\"balance_nicks\":\"1500\""));

        // Strict-extension prefix-mismatch else-arm (TC-21): longer batch 2048..=2052 with
        // identical prev_filter_header but replaced block_id/filter at 2049 MUST roll back 2049 & 2051,
        // drop old cursor, and return 2049 in hit_heights.
        let b2049_reorg = test_digest(8049);
        let b2052 = test_digest(2052);
        let f2049_reorg = ok(
            BlockFilter::encode(2049, b2049_reorg, &[Identity::FirstName(alice)]),
            "f2049 reorg",
        );
        let f2052 = ok(BlockFilter::encode(2052, b2052, &[]), "f2052");
        let reorg_filters = vec![f2048, f2049_reorg, f2050, f2051, f2052];
        let reorg_batch = ok(encode_filter_batch(&reorg_filters), "reorg batch");
        let reorg_chain = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &reorg_filters),
            "reorg chain",
        );
        let s_reorg = ok(
            scanner.scan_filter_batch(
                &reorg_batch,
                &genesis_hex,
                &reorg_chain.to_hex(),
                2048,
                2052,
                None,
                |_| None,
            ),
            "scan reorg",
        );
        assert!(s_reorg.contains("\"hit_heights\":[\"2049\",\"2051\"]"));
        assert_eq!(scanner.applied_block_count(), 0);
        assert!(scanner.balances_json().contains("\"balance_nicks\":\"0\""));
    }

    fn f2049_copy(b2049: &Digest, alice: Digest) -> BlockFilter {
        ok(
            BlockFilter::encode(2049, *b2049, &[Identity::FirstName(alice)]),
            "f2049 copy",
        )
    }

    #[test]
    fn cross_batch_chaining_first_height_pin_tx_errors_and_u128_precision() {
        let alice = test_digest(600);
        let b0 = test_digest(601);
        let b1 = test_digest(602);
        let b2 = test_digest(603);
        let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

        let f0 = ok(BlockFilter::encode(2048, b0, &[]), "f0");
        let f1 = ok(BlockFilter::encode(2049, b1, &[]), "f1");
        let f2 = ok(BlockFilter::encode(2050, b2, &[]), "f2");

        let batch_a = ok(encode_filter_batch(core::slice::from_ref(&f0)), "ba");
        let chain_a = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f0]),
            "ca",
        );
        let batch_b_broken = ok(encode_filter_batch(core::slice::from_ref(&f1)), "bb");
        let wrong_prev = ok(
            FilterHeader::from_hex(
                "abababababababababababababababababababababababababababababababab",
            ),
            "wrong prev",
        );
        let chain_b_broken = ok(compute_filter_header_chain(wrong_prev, &[f1]), "cb");

        let mut scanner = VaneFilterScanner::new();
        ok(scanner.add_watch_first_name(&alice.to_base58()), "watch");

        // Scan and finalize batch_a (pins first_height = 2048).
        let _ = ok(
            scanner.scan_filter_batch(
                &batch_a,
                &genesis_hex,
                &chain_a.to_hex(),
                2048,
                2048,
                None,
                |_| None,
            ),
            "scan a",
        );
        ok(scanner.mark_batch_scanned(2048), "mark a");
        ok(
            scanner.finalize_scan(2048, 2048, &b0.to_base58(), &chain_a.to_hex(), None, |_| {
                None
            }),
            "fin a",
        );

        // Pre-mutation first_height check rejects genesis batch at different first_height (SEC-10).
        let batch_shifted = ok(encode_filter_batch(core::slice::from_ref(&f2)), "shifted");
        let chain_shifted = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f2]),
            "cshifted",
        );
        assert_eq!(
            scanner.scan_filter_batch(
                &batch_shifted,
                &genesis_hex,
                &chain_shifted.to_hex(),
                2050,
                2050,
                None,
                |_| None,
            ),
            Err(ScannerError::Own(ScannerOwnError::FirstHeightChanged))
        );

        // Broken cross-batch prev_filter_header rejected by finalizeScan (`scan_continuity_mismatch`).
        let _ = ok(
            scanner.scan_filter_batch(
                &batch_b_broken,
                &wrong_prev.to_hex(),
                &chain_b_broken.to_hex(),
                2049,
                2049,
                None,
                |_| None,
            ),
            "scan broken b",
        );
        ok(scanner.mark_batch_scanned(2049), "mark broken b");
        assert_eq!(
            scanner.finalize_scan(
                2048,
                2049,
                &b1.to_base58(),
                &chain_b_broken.to_hex(),
                None,
                |_| None,
            ),
            Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch))
        );
        // Tip mismatch rejected on finalizeScan.
        assert_eq!(
            scanner.finalize_scan(2048, 2048, &b1.to_base58(), &chain_a.to_hex(), None, |_| {
                None
            }),
            Err(ScannerError::Own(ScannerOwnError::TipMismatch))
        );

        // Phase-union invariant: begin_hit_block without a pending batch fails closed (`NoPendingBatch`).
        let mut s2 = VaneFilterScanner::new();
        ok(s2.add_watch_first_name(&alice.to_base58()), "watch");
        assert_eq!(
            s2.begin_hit_block(10, &b1.to_base58(), 1, 1),
            Err(ScannerError::Own(ScannerOwnError::NoPendingBatch))
        );

        // Scan a 1-block pending batch at height 10 before opening nested hit-block rounds.
        let f10 = ok(
            BlockFilter::encode(10, b1, &[Identity::FirstName(alice)]),
            "f10",
        );
        let b10 = ok(encode_filter_batch(core::slice::from_ref(&f10)), "b10");
        let c10 = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f10]),
            "c10",
        );
        let _ = ok(
            s2.scan_filter_batch(&b10, &genesis_hex, &c10.to_hex(), 10, 10, None, |_| None),
            "scan 10",
        );

        let tx_ids: Vec<Digest> = (0..5).map(|i| test_digest(700 + i)).collect();
        let blk_5tx = grpc_web_frame(
            &pb_block_details_response(
                b1,
                10,
                b0,
                100,
                1,
                &[1],
                &[1],
                &tx_ids,
                &[(test_digest(77), 100)],
                &[],
                1,
            ),
            Some("grpc-status: 0\r\n"),
        );

        // PendingTransaction
        ok(s2.begin_hit_block(10, &b1.to_base58(), 1, 1), "begin pend");
        ok(s2.push_block_details_frame(0, &blk_5tx, false), "b0");
        let _ = ok(s2.finalize_block_details(), "fin");
        let pend_frame = grpc_web_frame(&pb_tx_pending_response(), Some("grpc-status: 0\r\n"));
        ok(s2.push_tx_details_frame(0, 0, &pend_frame, false), "t0");
        assert_eq!(
            s2.finalize_tx_details(0),
            Err(ScannerError::Own(ScannerOwnError::PendingTransaction))
        );

        // ExpectedTxMismatch (server returns wrong tx_id)
        ok(
            s2.begin_hit_block(10, &b1.to_base58(), 1, 1),
            "begin wrong tx",
        );
        ok(s2.push_block_details_frame(0, &blk_5tx, false), "b0");
        let _ = ok(s2.finalize_block_details(), "fin");
        let wrong_tx = grpc_web_frame(
            &pb_tx_details_v1_response(test_digest(9999), b1, b0, 10, &[], &[(alice, 10)]),
            Some("grpc-status: 0\r\n"),
        );
        ok(s2.push_tx_details_frame(0, 0, &wrong_tx, false), "t0");
        assert_eq!(
            s2.finalize_tx_details(0),
            Err(ScannerError::Own(ScannerOwnError::ExpectedTxMismatch))
        );

        // TooManyConcurrentTxRounds (> MAX_CONCURRENT_TX_ROUNDS = 4)
        ok(s2.begin_hit_block(10, &b1.to_base58(), 1, 1), "begin conc");
        ok(s2.push_block_details_frame(0, &blk_5tx, false), "b0");
        let start_5 = ok(s2.finalize_block_details(), "fin");
        let mut sorted_txs = tx_ids;
        sorted_txs.sort();
        assert!(start_5.contains(&sorted_txs[0].to_base58()));
        for (i, &tx_id) in sorted_txs.iter().enumerate().take(MAX_CONCURRENT_TX_ROUNDS) {
            let f = grpc_web_frame(
                &pb_tx_details_v1_response(tx_id, b1, b0, 10, &[], &[(alice, 10)]),
                Some("grpc-status: 0\r\n"),
            );
            ok(s2.push_tx_details_frame(i as u32, 0, &f, false), "slot");
        }
        let extra = grpc_web_frame(
            &pb_tx_details_v1_response(sorted_txs[4], b1, b0, 10, &[], &[(alice, 10)]),
            Some("grpc-status: 0\r\n"),
        );
        assert_eq!(
            s2.push_tx_details_frame(4, 0, &extra, false),
            Err(ScannerError::Own(
                ScannerOwnError::TooManyConcurrentTxRounds
            ))
        );
        assert_eq!(s2.abort_pending_batch(), 0);

        // u128 balance > u64::MAX serialized losslessly across 2 blocks each paying u64::MAX - 10.
        let big_amt = u64::MAX - 10;
        let expected_u128 = u128::from(big_amt) * 2;
        let sender = test_digest(4243);
        let b20 = test_digest(810);
        let b21 = test_digest(812);
        let f20 = ok(
            BlockFilter::encode(20, b20, &[Identity::FirstName(alice)]),
            "f20",
        );
        let f21 = ok(
            BlockFilter::encode(21, b21, &[Identity::FirstName(alice)]),
            "f21",
        );
        let big_batch = ok(
            encode_filter_batch(&[f20.clone(), f21.clone()]),
            "big batch",
        );
        let big_chain = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f20, f21]),
            "big chain",
        );
        let _ = ok(
            s2.scan_filter_batch(
                &big_batch,
                &genesis_hex,
                &big_chain.to_hex(),
                20,
                21,
                None,
                |_| None,
            ),
            "scan big",
        );
        for (h, bid, par, tid) in [
            (20u64, b20, test_digest(809), test_digest(811)),
            (21u64, b21, b20, test_digest(813)),
        ] {
            let blk = grpc_web_frame(
                &pb_block_details_response(
                    bid,
                    h,
                    par,
                    100,
                    1,
                    &[1],
                    &[1],
                    &[tid],
                    &[(test_digest(77), 100)],
                    &[],
                    1,
                ),
                Some("grpc-status: 0\r\n"),
            );
            let txf = grpc_web_frame(
                &pb_tx_details_v1_response(tid, bid, par, h, &[sender], &[(alice, big_amt)]),
                Some("grpc-status: 0\r\n"),
            );
            ok(s2.begin_hit_block(h, &bid.to_base58(), 1, 1), "begin big");
            ok(s2.push_block_details_frame(0, &blk, false), "b0");
            let _ = ok(s2.finalize_block_details(), "fin big");
            ok(s2.push_tx_details_frame(0, 0, &txf, false), "t0");
            ok(s2.finalize_tx_details(0), "fin tx big");
            ok(s2.commit_hit_block(|_| None), "commit big");
        }
        ok(s2.mark_batch_scanned(20), "mark big");
        assert!(s2
            .balances_json()
            .contains(&format!("\"balance_nicks\":\"{expected_u128}\"")));

        // Orphaned committed batch strictly below `first_height` before pinning MUST be rejected
        // by `finalize_scan` (`ScanContinuityMismatch`) rather than silently retained.
        let mut s_orphan = VaneFilterScanner::new();
        ok(s_orphan.add_watch_first_name(&alice.to_base58()), "watch");
        let f_low = ok(BlockFilter::encode(0, test_digest(910), &[]), "f_low");
        let b_low = ok(encode_filter_batch(core::slice::from_ref(&f_low)), "b_low");
        let c_low = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f_low]),
            "c_low",
        );
        let _ = ok(
            s_orphan.scan_filter_batch(&b_low, &genesis_hex, &c_low.to_hex(), 0, 0, None, |_| None),
            "scan low",
        );
        ok(s_orphan.mark_batch_scanned(0), "mark low");

        let b_hi_id = test_digest(911);
        let f_hi = ok(BlockFilter::encode(2048, b_hi_id, &[]), "f_hi");
        let b_hi = ok(encode_filter_batch(core::slice::from_ref(&f_hi)), "b_hi");
        let c_hi = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f_hi]),
            "c_hi",
        );
        let _ = ok(
            s_orphan.scan_filter_batch(
                &b_hi,
                &genesis_hex,
                &c_hi.to_hex(),
                2048,
                2048,
                None,
                |_| None,
            ),
            "scan hi",
        );
        ok(s_orphan.mark_batch_scanned(2048), "mark hi");
        assert_eq!(
            s_orphan.finalize_scan(
                2048,
                2048,
                &b_hi_id.to_base58(),
                &c_hi.to_hex(),
                None,
                |_| None
            ),
            Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch))
        );
    }

    #[test]
    fn scanner_enforces_checkpoint_filter_anchor_and_sec02_truncation_and_retroactive_pin() {
        use nocket_core::checkpoint::{CheckpointAnchor, CheckpointProof, FilterAnchor, Network};
        use nocket_core::{BigNum, Target, Work};

        let alice = test_digest(1200);
        let b_59 = test_digest(1259);
        let b_60 = test_digest(1260);
        let b_61 = test_digest(1261);
        let b_62 = test_digest(1262);
        let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

        let f_59 = ok(BlockFilter::encode(40_959, b_59, &[]), "f_59");
        let f_60 = ok(
            BlockFilter::encode(40_960, b_60, &[Identity::FirstName(alice)]),
            "f_60",
        );
        let f_61 = ok(BlockFilter::encode(40_961, b_61, &[]), "f_61");
        let f_62 = ok(BlockFilter::encode(40_962, b_62, &[]), "f_62");

        let fh_60 = ok(
            compute_filter_header_chain(FilterHeader::GENESIS_PREV, core::slice::from_ref(&f_60)),
            "fh_60",
        );
        let fh_61 = ok(
            compute_filter_header_chain(fh_60, core::slice::from_ref(&f_61)),
            "fh_61",
        );
        let fh_62 = ok(
            compute_filter_header_chain(fh_61, core::slice::from_ref(&f_62)),
            "fh_62",
        );

        let target = Target::new(ok(BigNum::from_le_bytes(&[0xff]), "target"));
        let work = Work::new(ok(BigNum::from_le_bytes(&[0x01, 0x02]), "work"));
        let fa = ok(FilterAnchor::new(40_960, fh_61), "fa");
        let cp = Checkpoint::new(
            ok(
                CheckpointAnchor::new(
                    Network::Mainnet,
                    40_961,
                    b_61,
                    b_60,
                    170_141_183_460_469_231,
                    1,
                    target,
                    work,
                    Some(fa),
                ),
                "anchor",
            ),
            CheckpointProof::Pinned,
        );

        // 1. Tampered filter at 40960 fails with FilterHeaderMismatch.
        let mut s = VaneFilterScanner::new();
        let f_60_bad = ok(BlockFilter::encode(40_960, b_60, &[]), "f_60_bad");
        let fh_61_bad = ok(
            compute_filter_header_chain(
                FilterHeader::GENESIS_PREV,
                &[f_60_bad.clone(), f_61.clone()],
            ),
            "fh_61_bad",
        );
        let bad_batch = ok(encode_filter_batch(&[f_60_bad, f_61.clone()]), "bad_batch");
        assert_eq!(
            s.scan_filter_batch(
                &bad_batch,
                &genesis_hex,
                &fh_61_bad.to_hex(),
                40_960,
                40_961,
                Some(&cp),
                |_| None,
            ),
            Err(ScannerError::Checkpoint(
                CheckpointError::FilterHeaderMismatch {
                    expected: fh_61,
                    observed: fh_61_bad,
                }
            ))
        );

        // 2. first_h < fa.first_height fails with FilterAnchorFirstHeightMismatch.
        let fh_before = ok(
            compute_filter_header_chain(
                FilterHeader::GENESIS_PREV,
                &[f_59.clone(), f_60.clone(), f_61.clone()],
            ),
            "fh_before",
        );
        let before_batch = ok(
            encode_filter_batch(&[f_59, f_60.clone(), f_61.clone()]),
            "before",
        );
        assert_eq!(
            s.scan_filter_batch(
                &before_batch,
                &genesis_hex,
                &fh_before.to_hex(),
                40_959,
                40_961,
                Some(&cp),
                |_| None,
            ),
            Err(ScannerError::Checkpoint(
                CheckpointError::FilterAnchorFirstHeightMismatch {
                    anchor_first_height: 40_960,
                    batch_first_height: 40_959,
                }
            ))
        );

        // 3. SEC-02 truncation: scanning only [40960] and calling finalize_scan before cp_h (40961)
        //    MUST fail closed with DiscontinuousFilterRange.
        let b_60_only = ok(encode_filter_batch(core::slice::from_ref(&f_60)), "b_60");
        let _ = ok(
            s.scan_filter_batch(
                &b_60_only,
                &genesis_hex,
                &fh_60.to_hex(),
                40_960,
                40_960,
                Some(&cp),
                |_| None,
            ),
            "scan 40960",
        );
        ok(s.mark_batch_scanned(40_960), "mark 40960");
        assert_eq!(
            s.finalize_scan(
                40_960,
                40_960,
                &b_60.to_base58(),
                &fh_60.to_hex(),
                Some(&cp),
                |_| None
            ),
            Err(ScannerError::Checkpoint(
                CheckpointError::DiscontinuousFilterRange {
                    checkpoint_height: 40_961,
                    first_height: 40_960,
                    last_height: 40_960,
                }
            ))
        );

        // 4. Mid-span Included [40961] with prev = fh_60 verifies; Extended [40962] rejects wrong
        //    prev and accepts fh_61; finalize_scan [40960..=40962] succeeds.
        let b_61_only = ok(encode_filter_batch(core::slice::from_ref(&f_61)), "b_61");
        let _ = ok(
            s.scan_filter_batch(
                &b_61_only,
                &fh_60.to_hex(),
                &fh_61.to_hex(),
                40_961,
                40_961,
                Some(&cp),
                |_| None,
            ),
            "scan mid 40961",
        );
        ok(s.mark_batch_scanned(40_961), "mark 40961");

        let b_62_only = ok(encode_filter_batch(core::slice::from_ref(&f_62)), "b_62");
        let wrong_fh_62 = ok(
            compute_filter_header_chain(fh_60, core::slice::from_ref(&f_62)),
            "wrong fh_62",
        );
        assert_eq!(
            s.scan_filter_batch(
                &b_62_only,
                &fh_60.to_hex(),
                &wrong_fh_62.to_hex(),
                40_962,
                40_962,
                Some(&cp),
                |_| None,
            ),
            Err(ScannerError::Checkpoint(
                CheckpointError::FilterHeaderMismatch {
                    expected: fh_61,
                    observed: fh_60,
                }
            ))
        );
        let _ = ok(
            s.scan_filter_batch(
                &b_62_only,
                &fh_61.to_hex(),
                &fh_62.to_hex(),
                40_962,
                40_962,
                Some(&cp),
                |_| None,
            ),
            "scan ext 40962",
        );
        ok(s.mark_batch_scanned(40_962), "mark 40962");
        ok(
            s.finalize_scan(
                40_960,
                40_962,
                &b_62.to_base58(),
                &fh_62.to_hex(),
                Some(&cp),
                |_| None,
            ),
            "finalize 40960..=40962",
        );

        // 5. SEC-02 retroactive pin: batch scanned while unpinned (verified_checkpoint_id == None)
        //    MUST be rejected by finalize_scan(Some(&cp)) until re-scanned against cp.
        let mut s_retro = VaneFilterScanner::new();
        let b_60_61 = ok(encode_filter_batch(&[f_60, f_61]), "b_60_61");
        let _ = ok(
            s_retro.scan_filter_batch(
                &b_60_61,
                &genesis_hex,
                &fh_61.to_hex(),
                40_960,
                40_961,
                None,
                |_| None,
            ),
            "scan unpinned",
        );
        ok(s_retro.mark_batch_scanned(40_960), "mark unpinned");
        assert_eq!(
            s_retro.finalize_scan(
                40_960,
                40_961,
                &b_61.to_base58(),
                &fh_61.to_hex(),
                Some(&cp),
                |_| None,
            ),
            Err(ScannerError::Checkpoint(
                CheckpointError::DiscontinuousFilterRange {
                    checkpoint_height: 40_961,
                    first_height: 40_960,
                    last_height: 40_961,
                }
            ))
        );
        // Re-scanning with Some(&cp) must NOT take AlreadyScanned (stamps verified_checkpoint_id)
        // and then finalize_scan succeeds.
        let rescan_json = ok(
            s_retro.scan_filter_batch(
                &b_60_61,
                &genesis_hex,
                &fh_61.to_hex(),
                40_960,
                40_961,
                Some(&cp),
                |_| None,
            ),
            "rescan pinned",
        );
        assert!(rescan_json.contains("\"already_scanned\":false"));
        ok(s_retro.mark_batch_scanned(40_960), "mark rescan");
        ok(
            s_retro.finalize_scan(
                40_960,
                40_961,
                &b_61.to_base58(),
                &fh_61.to_hex(),
                Some(&cp),
                |_| None,
            ),
            "finalize after rescan",
        );
    }
}
