//! Pure `#![no_std] + alloc`, `#[forbid(unsafe_code)]` browser vane over `nocket-core`.
//!
//! Workspace Laws:
//! - Zero I/O, zero `fetch`, zero OPFS, zero `nocket-pow` dependency (`TC-01`, `TC-02`, `TC-03`).
//! - Never constructs a `Header`; peeks read-only `nocket_core::Header` from `KernelState`.
//! - Persists and reloads strictly via `KernelState::on_save` / `KernelState::on_load` (`TC-09`).
//! - Owns `Option<KernelState>` (crash-only on poisoned state; zero dummy placeholder kernels).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use nocket_core::checkpoint::{
    format_bignum_be_hex, Checkpoint, CheckpointError, MAX_CHECKPOINT_ANCHOR_BYTES,
    MAX_CHECKPOINT_BYTES, NKC1_MAGIC,
};
use nocket_core::filter::{
    FilterHeader, FILTER_EPOCH_SIZE, MAX_FILTERS_PER_BATCH, MAX_FILTER_BATCH_BYTES,
    MAX_WATCHLIST_LEN, NGF1_MAGIC,
};
use nocket_core::quorum::{
    KofN, KofNError, SkewPolicy, UpstreamId, DEFAULT_MAX_HEIGHT_SKEW, MAX_UPSTREAMS,
};
use nocket_core::reducer::{
    reduce, Card, Event, KernelState, PackPlanError, PackVerifyPlan, QueryFailure, ReducerError,
    RequestId, SaveError, MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES, MAX_SAVE_BYTES, NKS1_MAGIC,
};
use nocket_core::rpc::{
    MoldError, RpcKind, MAX_BALANCE_NOTES, MAX_BALANCE_PAGES, MAX_NOTES_PER_PAGE,
    MAX_PAGE_TOKEN_BYTES, MAX_RAW_TX_BYTES, MAX_RPC_REPLY_BYTES,
};
use nocket_core::{Digest, Header, ProofKind, VerifyError, MAX_BASE58_LEN, MAX_TXS_PER_BLOCK};

use crate::filters::{scanner_error_codes, MAX_CONCURRENT_TX_ROUNDS};
use crate::grpc_web::{
    MAX_GRPC_WEB_REQUEST_BYTES, MAX_GRPC_WEB_RESPONSE_BYTES, MAX_GRPC_WEB_TRAILERS_BYTES,
};
use crate::wallet_rpc::MAX_WALLET_HEIGHT_SKEW;
use crate::wallet_vane::wallet_rpc_error_codes;

/// Default single-mirror attested-pack policy owned by `nocket-wasm` (`TC-02`).
pub const DEFAULT_REQUIRED_K: u16 = 1;
pub const DEFAULT_UPSTREAM_COUNT: u16 = 1;

/// Export authoritative kernel bounds, default policy, `NKS1`/`NGF1`/`NKC1` magic, and closed
/// error-code catalogs so browser vanes never maintain shadow copies (`TC-02`, `TC-12`).
pub fn kernel_limits_json() -> String {
    let magic = core::str::from_utf8(NKS1_MAGIC)
        .unwrap_or_else(|_| unreachable!("NKS1_MAGIC is valid ASCII"));
    let ngf1_magic = core::str::from_utf8(NGF1_MAGIC)
        .unwrap_or_else(|_| unreachable!("NGF1_MAGIC is valid ASCII"));
    let nkc1_magic = core::str::from_utf8(NKC1_MAGIC)
        .unwrap_or_else(|_| unreachable!("NKC1_MAGIC is valid ASCII"));
    let filter_genesis_prev_hex = FilterHeader::GENESIS_PREV.to_hex();
    let rpc_path_get_block_details = RpcKind::GetBlockDetails.grpc_path();
    let rpc_path_get_transaction_details = RpcKind::GetTransactionDetails.grpc_path();
    let rpc_path_wallet_get_balance = RpcKind::WalletGetBalance.grpc_path();
    let rpc_path_wallet_send_transaction = RpcKind::WalletSendTransaction.grpc_path();
    let rpc_path_transaction_accepted = RpcKind::TransactionAccepted.grpc_path();
    let verify_codes = format_json_str_array(VERIFY_ERROR_CODES);
    let reducer_codes = format_json_str_array(REDUCER_ERROR_CODES);
    let derived_scanner_codes = scanner_error_codes();
    let scanner_codes = format_json_str_array(&derived_scanner_codes);
    let derived_checkpoint_codes = dedup_codes(&[CHECKPOINT_ERROR_CODES]);
    let checkpoint_codes = format_json_str_array(&derived_checkpoint_codes);
    let derived_save_codes = save_error_codes();
    let save_codes = format_json_str_array(&derived_save_codes);
    let anchor_too_large_save_code = save_error_code(&SaveError::AnchorTooLarge);
    let tamper_reducer_codes = format_json_str_array(TAMPER_REDUCER_ERROR_CODES);
    let derived_wallet_rpc_codes = wallet_rpc_error_codes();
    let wallet_rpc_codes = format_json_str_array(&derived_wallet_rpc_codes);
    format!(
        "{{\"max_proof_pack_bytes\":{MAX_PROOF_PACK_BYTES},\"max_headers_per_pack\":{MAX_HEADERS_PER_PACK},\"max_save_bytes\":{MAX_SAVE_BYTES},\"max_base58_len\":{MAX_BASE58_LEN},\"nks1_magic\":\"{magic}\",\"default_required_k\":{DEFAULT_REQUIRED_K},\"default_upstream_count\":{DEFAULT_UPSTREAM_COUNT},\"verify_error_codes\":{verify_codes},\"reducer_error_codes\":{reducer_codes},\"filter_epoch_size\":{FILTER_EPOCH_SIZE},\"max_filter_batch_bytes\":{MAX_FILTER_BATCH_BYTES},\"max_filters_per_batch\":{MAX_FILTERS_PER_BATCH},\"max_watchlist_len\":{MAX_WATCHLIST_LEN},\"max_rpc_reply_bytes\":{MAX_RPC_REPLY_BYTES},\"max_grpc_web_trailers_bytes\":{MAX_GRPC_WEB_TRAILERS_BYTES},\"max_grpc_web_response_bytes\":{MAX_GRPC_WEB_RESPONSE_BYTES},\"max_grpc_web_request_bytes\":{MAX_GRPC_WEB_REQUEST_BYTES},\"max_concurrent_tx_rounds\":{MAX_CONCURRENT_TX_ROUNDS},\"max_txs_per_block\":{MAX_TXS_PER_BLOCK},\"max_upstreams\":{MAX_UPSTREAMS},\"ngf1_magic\":\"{ngf1_magic}\",\"filter_genesis_prev_hex\":\"{filter_genesis_prev_hex}\",\"rpc_path_get_block_details\":\"{rpc_path_get_block_details}\",\"rpc_path_get_transaction_details\":\"{rpc_path_get_transaction_details}\",\"rpc_path_wallet_get_balance\":\"{rpc_path_wallet_get_balance}\",\"rpc_path_wallet_send_transaction\":\"{rpc_path_wallet_send_transaction}\",\"rpc_path_transaction_accepted\":\"{rpc_path_transaction_accepted}\",\"scanner_error_codes\":{scanner_codes},\"nkc1_magic\":\"{nkc1_magic}\",\"max_checkpoint_anchor_bytes\":{MAX_CHECKPOINT_ANCHOR_BYTES},\"max_checkpoint_bytes\":{MAX_CHECKPOINT_BYTES},\"checkpoint_error_codes\":{checkpoint_codes},\"save_error_codes\":{save_codes},\"anchor_too_large_save_code\":\"{anchor_too_large_save_code}\",\"tamper_reducer_error_codes\":{tamper_reducer_codes},\"max_raw_tx_bytes\":{MAX_RAW_TX_BYTES},\"max_page_token_bytes\":{MAX_PAGE_TOKEN_BYTES},\"max_notes_per_page\":{MAX_NOTES_PER_PAGE},\"max_wallet_balance_pages\":{MAX_BALANCE_PAGES},\"max_wallet_balance_notes\":{MAX_BALANCE_NOTES},\"max_wallet_height_skew\":{MAX_WALLET_HEIGHT_SKEW},\"default_max_height_skew\":{DEFAULT_MAX_HEIGHT_SKEW},\"wallet_rpc_error_codes\":{wallet_rpc_codes}}}"
    )
}

/// Decode an untrusted `NKC1` checkpoint blob into its canonical JSON audit projection.
pub fn decode_checkpoint_json(bytes: &[u8]) -> Result<String, VaneError> {
    let cp = Checkpoint::decode_nkc1(bytes).map_err(VaneError::Checkpoint)?;
    Ok(cp.to_json())
}

pub(crate) fn dedup_codes(tables: &[&[&'static str]]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for table in tables {
        for &code in *table {
            if !out.contains(&code) {
                out.push(code);
            }
        }
    }
    out
}

fn format_json_str_array(items: &[&str]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(item);
        out.push('"');
    }
    out.push(']');
    out
}

/// Closed fail-closed error enum returned by [`NocketVane`] constructors, checkpoint pinning,
/// and `NKS1` save/load.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaneError {
    Policy(KofNError),
    Save(SaveError),
    Checkpoint(CheckpointError),
    Reducer(ReducerError),
}

impl VaneError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Policy(err) => kofn_error_code(err),
            Self::Save(err) => save_error_code(err),
            Self::Checkpoint(err) => checkpoint_error_code(err),
            Self::Reducer(err) => reducer_error_code(err),
        }
    }

    pub fn to_json(&self) -> String {
        format!("{{\"code\":\"{}\"}}", self.code())
    }
}

/// Continuity-checked verification plan wrapping [`PackVerifyPlan`] for parallel browser workers.
pub struct VanePackPlan {
    inner: PackVerifyPlan,
}

impl VanePackPlan {
    /// Canonical JSON manifest of the validated entries and starting verification index.
    pub fn manifest_json(&self) -> String {
        let reorg_json = match self.inner.reorg_fork_height() {
            Some(h) => format!("\"{h}\""),
            None => String::from("null"),
        };
        let mut out = format!(
            "{{\"first_height\":\"{}\",\"last_height\":\"{}\",\"verify_from_index\":{},\"reorg_fork_height\":{reorg_json},\"entries\":[",
            self.inner.first_height(),
            self.inner.last_height(),
            self.inner.verify_from_index()
        );
        for (idx, entry) in self.inner.entries().iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"height\":\"{}\",\"block_id\":\"{}\",\"parent\":\"{}\",\"pow_kind\":\"{}\"}}",
                entry.height,
                entry.block_id.to_base58(),
                entry.parent.to_base58(),
                pow_kind_tag(entry.pow_kind),
            ));
        }
        out.push_str("]}");
        out
    }

    /// Frame entry `index` into a canonical 1-block `NPK1` pack owned by `nocket-pow`.
    pub fn entry_pack(&self, index: u32) -> Result<Vec<u8>, String> {
        let idx = usize::try_from(index)
            .map_err(|_| String::from("{\"code\":\"invalid_pack_format\"}"))?;
        self.inner
            .entry_pack(idx)
            .map_err(|err| format!("{{\"code\":\"{}\"}}", verify_error_code(&err)))
    }

    /// Wall-clock pre-STARK timestamp check over all unverified entries in this plan.
    ///
    /// Returns the exact closed-tag `"rejected"` JSON matching [`NocketVane::poke_proof_pack`]
    /// if any entry exceeds `now_unix_secs + MAX_FUTURE_TIMESTAMP_SECS`.
    pub fn check_timestamps_not_in_future(
        &self,
        request_id: u32,
        now_unix_secs: u64,
    ) -> Result<(), String> {
        self.inner
            .check_timestamps_not_in_future(now_unix_secs)
            .map_err(|err| format_rejected_json(u64::from(request_id), &err))
    }

    /// Frame the unverified suffix `entries[verify_from_index..]` into one canonical `NPK1` pack.
    pub fn unverified_suffix_pack(&self) -> Result<Vec<u8>, String> {
        self.inner
            .unverified_suffix_pack()
            .map_err(|err| format!("{{\"code\":\"{}\"}}", verify_error_code(&err)))
    }
}

/// Pure stateful browser vane wrapping [`KernelState`] with zero I/O or FFI types.
pub struct NocketVane {
    state: Option<KernelState>,
}

impl NocketVane {
    /// Initialize an empty verifier kernel with `required_k`-of-`upstream_count` policy.
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, VaneError> {
        let policy = build_kofn_policy(required_k, upstream_count)?;
        Ok(Self {
            state: Some(KernelState::init(policy, SkewPolicy::default_policy())),
        })
    }

    /// Initialize an empty verifier kernel pinned to a validated `NKC1` checkpoint.
    pub fn new_with_checkpoint(
        required_k: u16,
        upstream_count: u16,
        checkpoint_nkc1: &[u8],
    ) -> Result<Self, VaneError> {
        let policy = build_kofn_policy(required_k, upstream_count)?;
        let cp = Checkpoint::decode_nkc1(checkpoint_nkc1).map_err(VaneError::Checkpoint)?;
        let state = KernelState::init_with_checkpoint(policy, SkewPolicy::default_policy(), cp)
            .map_err(VaneError::Checkpoint)?;
        Ok(Self { state: Some(state) })
    }

    /// Restore a verifier kernel from opaque `NKS1` bytes, cryptographically re-verifying any
    /// saved anchor proof bytes inside `nocket-core` (`TC-09`).
    pub fn load_nks1(bytes: &[u8]) -> Result<Self, VaneError> {
        let state = KernelState::on_load(bytes).map_err(VaneError::Save)?;
        Ok(Self { state: Some(state) })
    }

    /// Restore a verifier kernel from opaque `NKS1` bytes while enforcing an exact `NKC1`
    /// checkpoint pin (anti-downgrade and anti-swap fail closed before STARK verification).
    pub fn load_nks1_with_checkpoint(
        nks1_bytes: &[u8],
        checkpoint_nkc1: &[u8],
    ) -> Result<Self, VaneError> {
        let cp = Checkpoint::decode_nkc1(checkpoint_nkc1).map_err(VaneError::Checkpoint)?;
        let state =
            KernelState::on_load_with_checkpoint(nks1_bytes, &cp).map_err(VaneError::Save)?;
        Ok(Self { state: Some(state) })
    }

    /// Pin an `NKC1` checkpoint onto this kernel via `Event::PinCheckpoint`, returning the
    /// pinned checkpoint JSON on success and always preserving kernel usability on rejection.
    pub fn pin_checkpoint(&mut self, checkpoint_nkc1: Vec<u8>) -> Result<String, VaneError> {
        let Some(state) = self.state.take() else {
            unreachable!("nocket-wasm vane state poisoned");
        };
        let (next_state, cards) = reduce(
            state,
            Event::PinCheckpoint {
                bytes: checkpoint_nkc1,
            },
        );
        self.state = Some(next_state);
        match cards.as_slice() {
            [] => match self.state_ref().checkpoint() {
                Some(cp) => Ok(cp.to_json()),
                None => unreachable!("Event::PinCheckpoint succeeded without setting checkpoint"),
            },
            [Card::EventRejected {
                request_id: None,
                reason,
            }] => Err(VaneError::Reducer(reason.clone())),
            _ => unreachable!("Event::PinCheckpoint returned unexpected card"),
        }
    }

    /// Peek the currently pinned checkpoint as canonical JSON, or `None` if unpinned.
    pub fn checkpoint_json(&self) -> Option<String> {
        self.state_ref().checkpoint().map(Checkpoint::to_json)
    }

    /// Peek the currently pinned checkpoint for internal cross-vane enforcement.
    pub(crate) fn checkpoint(&self) -> Option<&Checkpoint> {
        self.state_ref().checkpoint()
    }

    /// Serialize kernel policy, watchlist, and raw untrusted anchor proof bytes into `NKS1`.
    pub fn save_nks1(&self) -> Result<Vec<u8>, VaneError> {
        self.state_ref().on_save().map_err(VaneError::Save)
    }

    /// Number of verified headers cached inside the kernel (`<= MAX_CACHED_HEADERS`).
    pub fn verified_header_count(&self) -> u32 {
        u32::try_from(self.state_ref().verified_header_count())
            .unwrap_or_else(|_| unreachable!("verified_header_count <= MAX_CACHED_HEADERS"))
    }

    /// Peek the verified header cached at `height`, if present.
    pub(crate) fn verified_header(&self, height: u64) -> Option<&Header> {
        self.state_ref().verified_header(height)
    }

    /// Peek the verified tip height, if any PoW header is cached.
    pub(crate) fn verified_tip_height(&self) -> Option<u64> {
        self.state_ref().verified_tip().map(Header::height)
    }

    /// Single-owner delegation to [`KernelState::verify_balance_snapshot`].
    pub(crate) fn verify_balance_snapshot(
        &self,
        height: u64,
        block_id: Digest,
        max_height_skew: u64,
    ) -> Result<(), QueryFailure> {
        self.state_ref()
            .verify_balance_snapshot(height, block_id, max_height_skew)
    }

    /// Peek the current verified tip as a canonical JSON object, or `None` if unverified.
    pub fn verified_tip_json(&self) -> Option<String> {
        let state = self.state_ref();
        let count = self.verified_header_count();
        state.verified_tip().map(|tip| format_tip_json(tip, count))
    }

    /// Validate an untrusted `NPK1` pack's envelope, framing, internal continuity, and cache
    /// linkage (0 STARK verifications), returning a [`VanePackPlan`] or the exact closed-tag
    /// rejection JSON matching [`Self::poke_proof_pack`].
    pub fn plan_pack(&self, request_id: u32, bytes: Vec<u8>) -> Result<VanePackPlan, String> {
        self.state_ref()
            .plan_pack_verification(RequestId(u64::from(request_id)), bytes)
            .map(|inner| VanePackPlan { inner })
            .map_err(|err| match err {
                PackPlanError::Verify(verify_err) => {
                    format_rejected_json(u64::from(request_id), &verify_err)
                }
                PackPlanError::Reducer(reason) => {
                    format_event_rejected_json(u64::from(request_id), &reason)
                }
            })
    }

    /// Poke an untrusted `NPK1` proof pack by value into `nocket-core::reducer::reduce`
    /// (zero second heap copy) and return a canonical closed-tag JSON outcome.
    pub fn poke_proof_pack(&mut self, request_id: u32, bytes: Vec<u8>) -> String {
        let Some(state) = self.state.take() else {
            unreachable!("nocket-wasm vane state poisoned");
        };
        let (next_state, cards) = reduce(
            state,
            Event::ProofPack {
                request_id: RequestId(u64::from(request_id)),
                bytes,
            },
        );
        self.state = Some(next_state);
        let count = self.verified_header_count();

        match cards.as_slice() {
            [Card::ProofPackVerified {
                request_id,
                first_height,
                last_height,
                tip,
                reorg_fork_height,
            }] => {
                let tip_json = format_tip_json(tip, count);
                let reorg_json = match reorg_fork_height {
                    Some(h) => format!("\"{h}\""),
                    None => String::from("null"),
                };
                format!(
                    "{{\"tag\":\"verified\",\"request_id\":{},\"first_height\":\"{}\",\"last_height\":\"{}\",\"tip\":{},\"reorg_fork_height\":{reorg_json}}}",
                    request_id.0, first_height, last_height, tip_json
                )
            }
            [Card::ProofPackRejected { request_id, error }] => {
                format_rejected_json(request_id.0, error)
            }
            [Card::EventRejected {
                request_id: Some(req_id),
                reason,
            }] => format_event_rejected_json(req_id.0, reason),
            _ => unreachable!("Event::ProofPack returned unexpected card"),
        }
    }

    fn state_ref(&self) -> &KernelState {
        match self.state.as_ref() {
            Some(state) => state,
            None => unreachable!("nocket-wasm vane state poisoned"),
        }
    }
}

fn build_kofn_policy(required_k: u16, upstream_count: u16) -> Result<KofN, VaneError> {
    if usize::from(upstream_count) > MAX_UPSTREAMS {
        return Err(VaneError::Policy(KofNError::TooManyUpstreams));
    }
    let upstreams: Vec<UpstreamId> = (0..upstream_count).map(UpstreamId).collect();
    KofN::new(usize::from(required_k), upstreams).map_err(VaneError::Policy)
}

fn pow_kind_tag(kind: ProofKind) -> &'static str {
    match kind {
        ProofKind::AiPow => "aipow",
        ProofKind::ZkPow => "zkpow",
    }
}

fn format_rejected_json(request_id: u64, error: &VerifyError) -> String {
    format!(
        "{{\"tag\":\"rejected\",\"request_id\":{request_id},\"code\":\"{}\"}}",
        verify_error_code(error)
    )
}

fn format_event_rejected_json(request_id: u64, reason: &ReducerError) -> String {
    format!(
        "{{\"tag\":\"event_rejected\",\"request_id\":{request_id},\"code\":\"{}\"}}",
        reducer_error_code(reason)
    )
}

/// Single JSON projection over verified `nocket_core::Header` (no second tip noun).
fn format_tip_json(header: &Header, verified_header_count: u32) -> String {
    let work_hex = format_bignum_be_hex(header.accumulated_work().as_bignum());
    format!(
        "{{\"height\":\"{}\",\"block_id\":\"{}\",\"parent\":\"{}\",\"pow_kind\":\"{}\",\"timestamp\":\"{}\",\"epoch_counter\":\"{}\",\"accumulated_work_hex\":\"{}\",\"verified_header_count\":{}}}",
        header.height(),
        header.block_id().to_base58(),
        header.parent().to_base58(),
        pow_kind_tag(header.pow_kind()),
        header.timestamp(),
        header.epoch_counter(),
        work_hex,
        verified_header_count,
    )
}

error_code_table!(pub(crate) KOFN_ERROR_CODES, pub(crate) kofn_error_code, KofNError => {
    KofNError::ZeroQuorum => "zero_quorum",
    KofNError::EmptyUpstreams => "empty_upstreams",
    KofNError::QuorumExceedsUpstreams => "quorum_exceeds_upstreams",
    KofNError::TooManyUpstreams => "too_many_upstreams",
    KofNError::DuplicateUpstream(_) => "duplicate_upstream",
});

error_code_table!(pub(crate) MOLD_ERROR_CODES, pub(crate) mold_error_code, MoldError => {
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

error_code_table!(pub(crate) CHECKPOINT_ERROR_CODES, pub(crate) checkpoint_error_code, CheckpointError => {
    CheckpointError::PayloadTooLarge => "payload_too_large",
    CheckpointError::Truncated => "truncated",
    CheckpointError::BadMagic => "bad_magic",
    CheckpointError::UnsupportedSchemaVersion(_) => "unsupported_schema_version",
    CheckpointError::UnsupportedNetwork(_) => "unsupported_network",
    CheckpointError::InvalidDigest(_) => "invalid_digest",
    CheckpointError::InvalidBigNum(_) => "invalid_bignum",
    CheckpointError::ZeroTarget => "zero_target",
    CheckpointError::TargetAboveMax => "target_above_max",
    CheckpointError::ZeroAccumulatedWork => "zero_accumulated_work",
    CheckpointError::SelfParentCycle => "self_parent_cycle",
    CheckpointError::InvalidEpochCounter(_) => "invalid_epoch_counter",
    CheckpointError::InvalidFilterAnchorTag(_) => "invalid_filter_anchor_tag",
    CheckpointError::UnalignedFilterFirstHeight { .. } => "unaligned_filter_first_height",
    CheckpointError::ZeroFilterHeader => "zero_filter_header",
    CheckpointError::FilterAnchorAfterCheckpoint { .. } => "filter_anchor_after_checkpoint",
    CheckpointError::UnknownProofTag(_) => "unknown_proof_tag",
    CheckpointError::EmptyProofPayload => "empty_proof_payload",
    CheckpointError::ProofTooLarge => "proof_too_large",
    CheckpointError::TrailingBytes => "trailing_bytes",
    CheckpointError::InvalidCheckpointIdHex => "invalid_checkpoint_id_hex",
    CheckpointError::UnsupportedProofKind => "unsupported_proof_kind",
    CheckpointError::PackTooLarge => "pack_too_large",
    CheckpointError::EmptyHeaders => "empty_headers",
    CheckpointError::TooManyHeaders => "too_many_headers",
    CheckpointError::NonContiguousHeaders { .. } => "non_contiguous_headers",
    CheckpointError::DiscontinuousRange { .. } => "discontinuous_range",
    CheckpointError::BlockIdMismatch => "block_id_mismatch",
    CheckpointError::ParentMismatch => "parent_mismatch",
    CheckpointError::TimestampMismatch => "timestamp_mismatch",
    CheckpointError::EpochCounterMismatch => "epoch_counter_mismatch",
    CheckpointError::TargetMismatch => "target_mismatch",
    CheckpointError::WorkMismatch => "work_mismatch",
    CheckpointError::Verify(_) => "verify_failed",
    CheckpointError::MissingFilterAnchor => "missing_filter_anchor",
    CheckpointError::MissingPrevFilterHeader => "missing_prev_filter_header",
    CheckpointError::InvalidFilterGenesisPrev => "invalid_filter_genesis_prev",
    CheckpointError::UnexpectedPrevFilterHeader => "unexpected_prev_filter_header",
    CheckpointError::FilterAnchorFirstHeightMismatch { .. } => "filter_anchor_first_height_mismatch",
    CheckpointError::DiscontinuousFilterRange { .. } => "discontinuous_filter_range",
    CheckpointError::FilterBlockIdMismatch { .. } => "filter_block_id_mismatch",
    CheckpointError::FilterHeaderMismatch { .. } => "filter_header_mismatch",
    CheckpointError::HitBlockMismatch { .. } => "hit_block_checkpoint_mismatch",
    CheckpointError::Filter(_) => "filter_error",
});

macro_rules! delegating_error_code_table {
    (
        $const_name:ident, $fn_name:ident, $ty:ty => {
            own: { $( $own_pat:pat => $own_code:expr, )+ },
            delegate: { $( $del_pat:pat => $del_expr:expr, )+ },
        }
    ) => {
        const $const_name: &[&str] = &[ $( $own_code ),+ ];

        const fn $fn_name(err: &$ty) -> &'static str {
            match err {
                $( $own_pat => $own_code, )+
                $( $del_pat => $del_expr, )+
            }
        }
    };
}

delegating_error_code_table!(SAVE_OWN_ERROR_CODES, save_error_code, SaveError => {
    own: {
        SaveError::PayloadTooLarge => "payload_too_large",
        SaveError::Truncated => "truncated",
        SaveError::BadMagic => "bad_magic",
        SaveError::TrailingBytes => "trailing_bytes",
        SaveError::InvalidUpstreamOrder => "invalid_upstream_order",
        SaveError::WatchlistTooLarge => "watchlist_too_large",
        SaveError::WatchlistExceedsPayload => "watchlist_exceeds_payload",
        SaveError::UnknownWatchTag(_) => "unknown_watch_tag",
        SaveError::UnsortedOrDuplicateWatchItem => "unsorted_or_duplicate_watch_item",
        SaveError::InvalidDigest(_) => "invalid_digest",
        SaveError::InvalidPubkey(_) => "invalid_pubkey",
        SaveError::UnknownAnchorTag(_) => "unknown_anchor_tag",
        SaveError::EmptyAnchorPayload => "empty_anchor_payload",
        SaveError::AnchorTooLarge => "anchor_too_large",
        SaveError::TooManyPackHeaders => "too_many_pack_headers",
        SaveError::Verify(_) => "verify_failed",
        SaveError::CheckpointDowngrade => "checkpoint_downgrade",
        SaveError::CheckpointMismatch { .. } => "checkpoint_mismatch",
    },
    delegate: {
        SaveError::InvalidPolicy(e) => kofn_error_code(e),
        SaveError::Checkpoint(e) => checkpoint_error_code(e),
    },
});

fn save_error_codes() -> Vec<&'static str> {
    dedup_codes(&[
        SAVE_OWN_ERROR_CODES,
        KOFN_ERROR_CODES,
        CHECKPOINT_ERROR_CODES,
    ])
}

const CODE_HEADER_CONFLICT: &str = "header_conflict_with_verified_cache";
const CODE_CHECKPOINT_CONFLICT: &str = "checkpoint_conflict";

pub const TAMPER_REDUCER_ERROR_CODES: &[&str] = &[CODE_HEADER_CONFLICT, CODE_CHECKPOINT_CONFLICT];

error_code_table!(pub REDUCER_ERROR_CODES, reducer_error_code, ReducerError => {
    ReducerError::WatchlistTooLarge => "watchlist_too_large",
    ReducerError::InvalidIdentity(_) => "invalid_identity",
    ReducerError::DuplicateRequestId(_) => "duplicate_request_id",
    ReducerError::TooManyInFlightRequests => "too_many_in_flight_requests",
    ReducerError::UnknownRequestId(_) => "unknown_request_id",
    ReducerError::UnexpectedEventForRequest(_) => "unexpected_event_for_request",
    ReducerError::UnexpectedUpstream { .. } => "unexpected_upstream",
    ReducerError::DuplicateUpstreamReply { .. } => "duplicate_upstream_reply",
    ReducerError::RpcKindMismatch { .. } => "rpc_kind_mismatch",
    ReducerError::InvalidFilterRange { .. } => "invalid_filter_range",
    ReducerError::UnverifiedFilterHeight(_) => "unverified_filter_height",
    ReducerError::InvalidRawTxBytes => "invalid_raw_tx_bytes",
    ReducerError::PayloadTooLarge => "payload_too_large",
    ReducerError::TooManyPackHeaders => "too_many_pack_headers",
    ReducerError::DisconnectedProofPack => "disconnected_proof_pack",
    ReducerError::HeaderConflictWithVerifiedCache { .. } => CODE_HEADER_CONFLICT,
    ReducerError::InvalidCheckpoint(_) => "invalid_checkpoint",
    ReducerError::CheckpointAlreadyPinned { .. } => "checkpoint_already_pinned",
    ReducerError::CheckpointConflict(_) => CODE_CHECKPOINT_CONFLICT,
});

error_code_table!(pub VERIFY_ERROR_CODES, verify_error_code, VerifyError => {
    VerifyError::BeltOutOfField(_) => "belt_out_of_field",
    VerifyError::InvalidBase58Digest => "invalid_base58_digest",
    VerifyError::NonCanonicalBigNum => "non_canonical_bignum",
    VerifyError::TargetIsZero => "target_is_zero",
    VerifyError::TargetAboveMax => "target_above_max",
    VerifyError::InvalidEpochCounter(_) => "invalid_epoch_counter",
    VerifyError::ContinuityEpochCounterMismatch => "continuity_epoch_counter_mismatch",
    VerifyError::TimestampBelowMedian => "timestamp_below_median",
    VerifyError::TimestampTooFarInFuture => "timestamp_too_far_in_future",
    VerifyError::TargetOutOfAsertBounds => "target_out_of_asert_bounds",
    VerifyError::WorkCollapseDetected => "work_collapse_detected",
    VerifyError::ThresholdOverflow => "threshold_overflow",
    VerifyError::InvalidShape => "invalid_shape",
    VerifyError::JamDecode(_) => "jam_decode",
    VerifyError::InvalidPageStructure(_) => "invalid_page_structure",
    VerifyError::MissingProof => "missing_proof",
    VerifyError::AiPowBeforeActivation(_) => "aipow_before_activation",
    VerifyError::InvalidProofKind(_) => "invalid_proof_kind",
    VerifyError::BlockIdMismatch => "block_id_mismatch",
    VerifyError::EmptyPack => "empty_pack",
    VerifyError::InvalidPackFormat(_) => "invalid_pack_format",
    VerifyError::TrailingBytes => "trailing_bytes",
    VerifyError::PackExceedsLimit => "pack_exceeds_limit",
    VerifyError::ContinuityParentMismatch => "continuity_parent_mismatch",
    VerifyError::ContinuityHeightMismatch => "continuity_height_mismatch",
    VerifyError::ContinuityWorkMismatch => "continuity_work_mismatch",
    VerifyError::NonCanonicalCertificate => "non_canonical_certificate",
    VerifyError::InvalidArtifact(_) => "invalid_artifact",
    VerifyError::CommitMismatch => "commit_mismatch",
    VerifyError::InvalidAuxInclusion(_) => "invalid_aux_inclusion",
    VerifyError::InvalidMoeRouting(_) => "invalid_moe_routing",
    VerifyError::JackpotAboveTarget => "jackpot_above_target",
    VerifyError::StatementBindingMismatch(_) => "statement_binding_mismatch",
    VerifyError::UnknownSetupShape => "unknown_setup_shape",
    VerifyError::InvalidSetupTable(_) => "invalid_setup_table",
    VerifyError::StarkVerificationFailed => "stark_verification_failed",
    VerifyError::DivisionByZero => "division_by_zero",
    VerifyError::InvalidDomainOrder(_) => "invalid_domain_order",
    VerifyError::InvalidZkMathInput(_) => "invalid_zk_math_input",
    VerifyError::MerkleVerificationFailed => "merkle_verification_failed",
    VerifyError::InvalidZkProofStructure => "invalid_zk_proof_structure",
    VerifyError::InvalidZkProofVersion(_) => "invalid_zk_proof_version",
    VerifyError::InvalidProofVersionForHeight { .. } => "invalid_proof_version_for_height",
    VerifyError::UnknownProofDataTag => "unknown_proof_data_tag",
    VerifyError::NoncanonicalPolyArrayShape => "noncanonical_poly_array_shape",
    VerifyError::NoncanonicalPolyInProof => "noncanonical_poly_in_proof",
    VerifyError::ZkProofLimitExceeded => "zk_proof_limit_exceeded",
    VerifyError::ZkProofPrefixTooShort => "zk_proof_prefix_too_short",
    VerifyError::PuzzleMismatch => "puzzle_mismatch",
    VerifyError::FreshStreamRequired => "fresh_stream_required",
    VerifyError::ZkPowTargetNotMet => "zkpow_target_not_met",
    VerifyError::ZkConstraintTableDigestMismatch => "zk_constraint_table_digest_mismatch",
    VerifyError::InvalidZkConstraintTable => "invalid_zk_constraint_table",
    VerifyError::InvalidStarkParams => "invalid_stark_params",
    VerifyError::InvalidMegaFactor(_) => "invalid_mega_factor",
    VerifyError::UnsupportedZkProofVersion(_) => "unsupported_zk_proof_version",
    VerifyError::InvalidZkProofStream => "invalid_zk_proof_stream",
    VerifyError::InvalidPuzzleWitness => "invalid_puzzle_witness",
    VerifyError::ZkLinkingMismatch => "zk_linking_mismatch",
    VerifyError::ZkCompositionMismatch => "zk_composition_mismatch",
    VerifyError::ZkFriVerificationFailed => "zk_fri_verification_failed",
    VerifyError::ZkDeepVerificationFailed => "zk_deep_verification_failed",
});

#[cfg(test)]
mod tests {
    use alloc::vec;

    use nocket_core::checkpoint::{CheckpointAnchor, CheckpointProof, Network, StarkV1Proof};
    use nocket_core::reducer::{pack_verified_pages, MAX_PROOF_PACK_BYTES};
    use nocket_core::BigNum;

    use super::*;

    const MAINNET_147499_ZKPOW: &[u8] =
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_147499.jam");
    const MAINNET_206291_AIPOW: &[u8] =
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
    const MAINNET_206292_ZKPOW: &[u8] =
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
    const MAINNET_206293_AIPOW: &[u8] =
        include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

    fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    #[test]
    fn kernel_limits_json_exports_exact_bounds_and_complete_code_catalogs() {
        let json = kernel_limits_json();
        assert!(json.contains("\"max_proof_pack_bytes\":4194304"));
        assert!(json.contains("\"max_headers_per_pack\":2048"));
        assert!(json.contains("\"max_save_bytes\":5242880"));
        assert!(json.contains("\"max_base58_len\":55"));
        assert!(json.contains("\"nks1_magic\":\"NKS1\""));
        assert!(json.contains("\"default_required_k\":1"));
        assert!(json.contains("\"default_upstream_count\":1"));
        assert!(json.contains("\"filter_epoch_size\":2048"));
        assert!(json.contains("\"max_filter_batch_bytes\":4194304"));
        assert!(json.contains("\"max_filters_per_batch\":2048"));
        assert!(json.contains("\"max_watchlist_len\":4096"));
        assert!(json.contains("\"max_rpc_reply_bytes\":4194304"));
        assert!(json.contains("\"max_grpc_web_trailers_bytes\":8192"));
        assert!(json.contains("\"max_grpc_web_response_bytes\":4202506"));
        assert!(json.contains("\"max_grpc_web_request_bytes\":1049600"));
        assert!(json.contains("\"max_concurrent_tx_rounds\":4"));
        assert!(json.contains("\"max_txs_per_block\":10000"));
        assert!(json.contains("\"max_upstreams\":32"));
        assert!(json.contains("\"ngf1_magic\":\"NGF1\""));
        assert!(json.contains(
            "\"filter_genesis_prev_hex\":\"0000000000000000000000000000000000000000000000000000000000000000\""
        ));
        assert!(json.contains(
            "\"rpc_path_get_block_details\":\"/nockchain.public.v2.NockchainBlockService/GetBlockDetails\""
        ));
        assert!(json.contains(
            "\"rpc_path_get_transaction_details\":\"/nockchain.public.v2.NockchainBlockService/GetTransactionDetails\""
        ));
        assert!(json.contains(
            "\"rpc_path_wallet_get_balance\":\"/nockchain.public.v2.NockchainService/WalletGetBalance\""
        ));
        assert!(json.contains(
            "\"rpc_path_wallet_send_transaction\":\"/nockchain.public.v2.NockchainService/WalletSendTransaction\""
        ));
        assert!(json.contains(
            "\"rpc_path_transaction_accepted\":\"/nockchain.public.v2.NockchainService/TransactionAccepted\""
        ));
        assert!(json.contains("\"max_raw_tx_bytes\":1048576"));
        assert!(json.contains("\"max_page_token_bytes\":1024"));
        assert!(json.contains("\"max_notes_per_page\":2000"));
        assert!(json.contains("\"max_wallet_balance_pages\":64"));
        assert!(json.contains("\"max_wallet_balance_notes\":20000"));
        assert!(json.contains("\"max_wallet_height_skew\":64"));
        assert!(json.contains("\"default_max_height_skew\":2"));
        let derived_wallet_rpc = wallet_rpc_error_codes();
        assert!(derived_wallet_rpc.contains(&"incomparable_pagination"));
        assert!(derived_wallet_rpc.contains(&"snapshot_cursor_mismatch"));
        assert!(derived_wallet_rpc.contains(&"grpc_web_frame_too_large"));
        assert!(derived_wallet_rpc.contains(&"rpc_payload_too_large"));
        assert!(derived_wallet_rpc.contains(&"unsupported_legacy_pubkey"));
        for code in &derived_wallet_rpc {
            assert!(json.contains(&format!("\"{code}\"")));
        }

        assert!(json.contains("\"nkc1_magic\":\"NKC1\""));
        assert!(json.contains("\"max_checkpoint_anchor_bytes\":256"));
        assert!(json.contains("\"max_checkpoint_bytes\":524553"));
        assert!(json.contains("\"anchor_too_large_save_code\":\"anchor_too_large\""));
        assert!(json.contains(
            "\"tamper_reducer_error_codes\":[\"header_conflict_with_verified_cache\",\"checkpoint_conflict\"]"
        ));

        assert_eq!(REDUCER_ERROR_CODES.len(), 19);
        assert_eq!(VERIFY_ERROR_CODES.len(), 62);
        assert_eq!(CHECKPOINT_ERROR_CODES.len(), 44);
        for (i, a) in CHECKPOINT_ERROR_CODES.iter().enumerate() {
            assert!(!a.is_empty());
            assert!(!CHECKPOINT_ERROR_CODES[i + 1..].contains(a));
            assert!(json.contains(&format!("\"{a}\"")));
        }
        let derived_save = save_error_codes();
        assert!(derived_save.contains(&"checkpoint_downgrade"));
        assert!(derived_save.contains(&"checkpoint_mismatch"));
        assert!(derived_save.contains(&"anchor_too_large"));
        for (i, a) in derived_save.iter().enumerate() {
            assert!(!a.is_empty());
            assert!(!derived_save[i + 1..].contains(a));
            assert!(json.contains(&format!("\"{a}\"")));
        }
        for (i, a) in REDUCER_ERROR_CODES.iter().enumerate() {
            assert!(!a.is_empty());
            assert!(!REDUCER_ERROR_CODES[i + 1..].contains(a));
            assert!(json.contains(&format!("\"{a}\"")));
        }
        for (i, a) in VERIFY_ERROR_CODES.iter().enumerate() {
            assert!(!a.is_empty());
            assert!(!VERIFY_ERROR_CODES[i + 1..].contains(a));
            assert!(json.contains(&format!("\"{a}\"")));
        }

        // `scanner_error_codes()` is derived directly from compile-time-exhaustive
        // `error_code_table!` tables over all 5 error enums (zero second hand-maintained catalog).
        let derived_scanner = scanner_error_codes();
        assert!(!derived_scanner.is_empty());
        for (i, a) in derived_scanner.iter().enumerate() {
            assert!(!a.is_empty());
            assert!(!derived_scanner[i + 1..].contains(a));
            assert!(json.contains(&format!("\"{a}\"")));
        }
        assert!(derived_scanner.contains(&kofn_error_code(&KofNError::ZeroQuorum)));
        assert!(derived_scanner.contains(&"unsupported_legacy_pubkey"));
        assert!(derived_scanner.contains(&"block_id_mismatch"));
        assert!(derived_scanner.contains(&"divergence"));
        assert!(derived_scanner.contains(&"grpc_web_error_status"));

        assert!(
            REDUCER_ERROR_CODES.contains(&reducer_error_code(&ReducerError::DisconnectedProofPack))
        );
        assert!(REDUCER_ERROR_CODES.contains(&reducer_error_code(&ReducerError::PayloadTooLarge)));
        assert!(
            VERIFY_ERROR_CODES.contains(&verify_error_code(&VerifyError::ZkCompositionMismatch))
        );
        assert!(
            VERIFY_ERROR_CODES.contains(&verify_error_code(&VerifyError::ZkFriVerificationFailed))
        );
    }

    #[test]
    fn bignum_be_hex_preserves_js_bigint_ordering() {
        let zero = ok(BigNum::from_le_bytes(&[0x00]), "zero");
        let n15 = ok(BigNum::from_le_bytes(&[0x0f]), "15");
        let n255 = ok(BigNum::from_le_bytes(&[0xff]), "255");
        let n256 = ok(BigNum::from_le_bytes(&[0x00, 0x01]), "256");
        let multi = ok(BigNum::from_le_bytes(&[0x34, 0x12, 0x0a]), "0xa1234");

        assert_eq!(format_bignum_be_hex(&zero), "0x0");
        assert_eq!(format_bignum_be_hex(&n15), "0xf");
        assert_eq!(format_bignum_be_hex(&n255), "0xff");
        assert_eq!(format_bignum_be_hex(&n256), "0x100");
        assert_eq!(format_bignum_be_hex(&multi), "0xa1234");
    }

    #[test]
    fn constructor_rejects_invalid_kofn_matrix_before_allocation() {
        assert_eq!(
            NocketVane::new(0, 1).err().map(|e| e.to_json()),
            Some(String::from("{\"code\":\"zero_quorum\"}"))
        );
        assert_eq!(
            NocketVane::new(1, 0).err().map(|e| e.to_json()),
            Some(String::from("{\"code\":\"empty_upstreams\"}"))
        );
        assert_eq!(
            NocketVane::new(3, 2).err().map(|e| e.to_json()),
            Some(String::from("{\"code\":\"quorum_exceeds_upstreams\"}"))
        );
        assert_eq!(
            NocketVane::new(1, (MAX_UPSTREAMS as u16) + 1)
                .err()
                .map(|e| e.to_json()),
            Some(String::from("{\"code\":\"too_many_upstreams\"}"))
        );
    }

    #[test]
    fn vane_verifies_v3_v5_packs_roundtrips_nks1_and_fails_closed_on_tampers() {
        let pack_v3 = ok(pack_verified_pages(&[MAINNET_147499_ZKPOW]), "pack v3").bytes;
        let pack_v5 = ok(pack_verified_pages(&[MAINNET_206292_ZKPOW]), "pack v5").bytes;

        // 1. Fresh vane starts empty.
        let mut vane_v3 = ok(NocketVane::new(1, 1), "init v3 vane");
        assert_eq!(vane_v3.verified_tip_json(), None);
        assert_eq!(vane_v3.verified_header_count(), 0);

        // 2. ZkPow V3 (#147,499) verifies cleanly.
        let res_v3 = vane_v3.poke_proof_pack(1, pack_v3.clone());
        assert!(res_v3.starts_with(
            "{\"tag\":\"verified\",\"request_id\":1,\"first_height\":\"147499\",\"last_height\":\"147499\",\"tip\":{"
        ));
        assert!(res_v3.contains("\"pow_kind\":\"zkpow\""));
        assert!(res_v3
            .contains("\"block_id\":\"9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D\""));
        assert_eq!(vane_v3.verified_header_count(), 1);

        // 3. ZkPow V5 (#206,292) verifies cleanly + non-empty NKS1 save/load round-trip (TC-06).
        let mut vane = ok(NocketVane::new(1, 1), "init v5 vane");
        let res_v5 = vane.poke_proof_pack(2, pack_v5.clone());
        assert!(res_v5.starts_with(
            "{\"tag\":\"verified\",\"request_id\":2,\"first_height\":\"206292\",\"last_height\":\"206292\",\"tip\":{"
        ));
        let tip_before = match vane.verified_tip_json() {
            Some(t) => t,
            None => panic!("expected verified tip #206,292"),
        };
        assert!(tip_before.contains("\"height\":\"206292\""));
        assert!(tip_before.contains("\"pow_kind\":\"zkpow\""));
        assert!(tip_before.contains("\"verified_header_count\":1"));
        assert_eq!(vane.verified_header_count(), 1);

        let saved = ok(vane.save_nks1(), "save_nks1 on verified #206,292");
        let restored = ok(
            NocketVane::load_nks1(&saved),
            "load_nks1 on verified #206,292",
        );
        assert_eq!(restored.verified_tip_json(), Some(tip_before.clone()));
        assert_eq!(restored.verified_header_count(), 1);

        // Flip 1 bit inside the saved anchor proof payload -> SaveError::Verify -> "verify_failed".
        let mut bad_saved = saved;
        let mid = bad_saved.len() / 2;
        bad_saved[mid] ^= 0x01;
        let load_err = match NocketVane::load_nks1(&bad_saved) {
            Ok(_) => panic!("tampered NKS1 anchor must fail closed"),
            Err(e) => e,
        };
        assert_eq!(load_err.to_json(), "{\"code\":\"verify_failed\"}");

        // 4. Oversized pack (> MAX_PROOF_PACK_BYTES) -> event_rejected / payload_too_large; tip unchanged.
        let oversized = vec![0u8; MAX_PROOF_PACK_BYTES + 1];
        assert_eq!(
            vane.poke_proof_pack(3, oversized),
            "{\"tag\":\"event_rejected\",\"request_id\":3,\"code\":\"payload_too_large\"}"
        );
        assert_eq!(vane.verified_tip_json(), Some(tip_before.clone()));

        // 5. Disconnected pack (#147,499 poked after #206,292) -> disconnected_proof_pack; tip unchanged.
        assert_eq!(
            vane.poke_proof_pack(4, pack_v3),
            "{\"tag\":\"event_rejected\",\"request_id\":4,\"code\":\"disconnected_proof_pack\"}"
        );
        assert_eq!(vane.verified_tip_json(), Some(tip_before.clone()));

        // 6. Real STARK-tampered #206,292 pack (passes NPK1 framing, block_id, target, jam decode)
        // -> rejected with exact STARK error code `zk_composition_mismatch`.
        let mut bad_v5 = pack_v5;
        let mut bad_page = MAINNET_206292_ZKPOW.to_vec();
        bad_page[1_000] ^= 0x01;
        let pow_tampered = ok(nocket_pow::extract_pow_artifact_jam(&bad_page), "pow jam");
        let h292 = ok(nocket_pow::verify_page(MAINNET_206292_ZKPOW), "verify 292");
        let stark_tamper_pack = ok(
            nocket_pow::encode_header_pack(&[(&h292, &pow_tampered)]),
            "encode tampered v5 pack",
        );
        let mut fresh_for_tamper = ok(NocketVane::new(1, 1), "fresh vane");
        let tamper_res = fresh_for_tamper.poke_proof_pack(5, stark_tamper_pack);
        assert_eq!(
            tamper_res,
            "{\"tag\":\"rejected\",\"request_id\":5,\"code\":\"zk_composition_mismatch\"}"
        );
        assert_eq!(fresh_for_tamper.verified_tip_json(), None);

        // Also confirm outer NPK1 tamper on existing vane leaves verified tip untouched.
        let last = bad_v5.len() - 1;
        bad_v5[last] ^= 0x01;
        let existing_tamper = vane.poke_proof_pack(6, bad_v5);
        assert!(existing_tamper.starts_with("{\"tag\":\"rejected\",\"request_id\":6,\"code\":"));
        assert_eq!(vane.verified_tip_json(), Some(tip_before));
    }

    #[test]
    fn vane_plan_pack_emits_manifest_frames_singletons_and_rejects_fail_closed() {
        let pack_v3 = ok(pack_verified_pages(&[MAINNET_147499_ZKPOW]), "pack v3").bytes;
        let pack_v5 = ok(pack_verified_pages(&[MAINNET_206292_ZKPOW]), "pack v5").bytes;

        let mut vane = ok(NocketVane::new(1, 1), "init vane");
        let plan = ok(vane.plan_pack(7, pack_v5.clone()), "plan v5");
        let manifest = plan.manifest_json();
        assert!(manifest.contains("\"first_height\":\"206292\""));
        assert!(manifest.contains("\"last_height\":\"206292\""));
        assert!(manifest.contains("\"verify_from_index\":0"));
        assert!(manifest.contains("\"pow_kind\":\"zkpow\""));
        assert_eq!(plan.entry_pack(0), Ok(pack_v5.clone()));
        assert_eq!(
            plan.entry_pack(1),
            Err(String::from("{\"code\":\"invalid_pack_format\"}"))
        );

        // Oversized and corrupt packs return exact closed-tag outcome JSON.
        assert_eq!(
            vane.plan_pack(8, vec![0u8; MAX_PROOF_PACK_BYTES + 1]).err(),
            Some(String::from(
                "{\"tag\":\"event_rejected\",\"request_id\":8,\"code\":\"payload_too_large\"}"
            ))
        );
        assert_eq!(
            vane.plan_pack(9, vec![0u8; 4]).err(),
            Some(String::from(
                "{\"tag\":\"rejected\",\"request_id\":9,\"code\":\"invalid_pack_format\"}"
            ))
        );

        // After verifying #206,292, disconnected #147,499 fails closed in plan_pack.
        let _ = vane.poke_proof_pack(10, pack_v5);
        assert_eq!(
            vane.plan_pack(11, pack_v3).err(),
            Some(String::from(
                "{\"tag\":\"event_rejected\",\"request_id\":11,\"code\":\"disconnected_proof_pack\"}"
            ))
        );
    }

    #[test]
    fn vane_checkpoint_decode_pin_roundtrip_and_anti_downgrade() {
        let h_291 = ok(nocket_pow::verify_page(MAINNET_206291_AIPOW), "verify 291");
        let h_292 = ok(nocket_pow::verify_page(MAINNET_206292_ZKPOW), "verify 292");
        let cp_291 = Checkpoint::new(
            ok(
                CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
                "anchor 291",
            ),
            CheckpointProof::Pinned,
        );
        let cp_292 = Checkpoint::new(
            ok(
                CheckpointAnchor::from_header(Network::Mainnet, &h_292, None),
                "anchor 292",
            ),
            CheckpointProof::Pinned,
        );
        let stark_cp_291 = Checkpoint::new(
            cp_291.anchor().clone(),
            CheckpointProof::StarkV1(ok(StarkV1Proof::new(vec![0xab; 16]), "stark")),
        );

        let nkc1_291 = cp_291.encode_nkc1();
        let nkc1_292 = cp_292.encode_nkc1();
        let nkc1_stark = stark_cp_291.encode_nkc1();

        // (a) decode_checkpoint_json matches exact Checkpoint::to_json() for Pinned and StarkV1.
        assert_eq!(decode_checkpoint_json(&nkc1_291), Ok(cp_291.to_json()));
        assert_eq!(
            decode_checkpoint_json(&nkc1_stark),
            Ok(stark_cp_291.to_json())
        );

        // (b) new_with_checkpoint rejects StarkV1 with unsupported_proof_kind.
        assert_eq!(
            NocketVane::new_with_checkpoint(1, 1, &nkc1_stark)
                .err()
                .map(|e| e.to_json()),
            Some(String::from("{\"code\":\"unsupported_proof_kind\"}"))
        );

        // (c) pin_checkpoint rejection restores state cleanly (no poisoning).
        let mut vane_pin = ok(NocketVane::new(1, 1), "init vane");
        assert_eq!(vane_pin.checkpoint_json(), None);
        assert_eq!(
            vane_pin
                .pin_checkpoint(nkc1_stark)
                .err()
                .map(|e| e.to_json()),
            Some(String::from("{\"code\":\"invalid_checkpoint\"}"))
        );
        assert_eq!(vane_pin.checkpoint_json(), None);
        assert_eq!(
            vane_pin.pin_checkpoint(nkc1_291.clone()),
            Ok(cp_291.to_json())
        );
        assert_eq!(vane_pin.checkpoint_json(), Some(cp_291.to_json()));
        assert_eq!(
            vane_pin
                .pin_checkpoint(nkc1_292.clone())
                .err()
                .map(|e| e.to_json()),
            Some(String::from("{\"code\":\"checkpoint_already_pinned\"}"))
        );
        assert_eq!(vane_pin.checkpoint_json(), Some(cp_291.to_json()));

        // (d) Pinned #206,291 verifies pack3, rejects pack_v3 with checkpoint_conflict,
        //     and enforces anti-downgrade / anti-swap on load_nks1_with_checkpoint.
        let pack_v3 = ok(pack_verified_pages(&[MAINNET_147499_ZKPOW]), "pack v3").bytes;
        let pack3 = ok(
            pack_verified_pages(&[
                MAINNET_206291_AIPOW,
                MAINNET_206292_ZKPOW,
                MAINNET_206293_AIPOW,
            ]),
            "pack3",
        )
        .bytes;

        let mut pinned = ok(
            NocketVane::new_with_checkpoint(1, 1, &nkc1_291),
            "new_with_checkpoint",
        );
        assert_eq!(
            pinned.poke_proof_pack(1, pack_v3),
            "{\"tag\":\"event_rejected\",\"request_id\":1,\"code\":\"checkpoint_conflict\"}"
        );
        let ok_res = pinned.poke_proof_pack(2, pack3.clone());
        assert!(ok_res.starts_with(
            "{\"tag\":\"verified\",\"request_id\":2,\"first_height\":\"206291\",\"last_height\":\"206293\","
        ));
        let saved_pinned = ok(pinned.save_nks1(), "save pinned");
        let restored = ok(
            NocketVane::load_nks1_with_checkpoint(&saved_pinned, &nkc1_291),
            "load_nks1_with_checkpoint",
        );
        assert_eq!(restored.checkpoint_json(), Some(cp_291.to_json()));
        assert_eq!(restored.verified_header_count(), 3);

        // Wrong expected checkpoint -> checkpoint_mismatch.
        assert_eq!(
            NocketVane::load_nks1_with_checkpoint(&saved_pinned, &nkc1_292)
                .err()
                .map(|e| e.to_json()),
            Some(String::from("{\"code\":\"checkpoint_mismatch\"}"))
        );

        // Unpinned NKS1 -> checkpoint_downgrade.
        let mut unpinned = ok(NocketVane::new(1, 1), "unpinned");
        let _ = unpinned.poke_proof_pack(3, pack3);
        let saved_unpinned = ok(unpinned.save_nks1(), "save unpinned");
        assert_eq!(
            NocketVane::load_nks1_with_checkpoint(&saved_unpinned, &nkc1_291)
                .err()
                .map(|e| e.to_json()),
            Some(String::from("{\"code\":\"checkpoint_downgrade\"}"))
        );
    }
}
