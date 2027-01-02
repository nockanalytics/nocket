#![no_std]

//! Thin `wasm-bindgen` browser vane over `nocket-core`.
//!
//! Zero `fetch`, zero OPFS, zero DOM/Worker I/O, and zero hand-written `unsafe`: all business
//! logic lives in `#[forbid(unsafe_code)]` submodules (`vane` and `filters`).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use nocket_core::checkpoint::Checkpoint;
use nocket_core::Header;
use wasm_bindgen::prelude::*;

/// Generate both an exhaustive `const fn` error-code mapper and its exported `&[&str]` catalog
/// from a single table so new enum variants cannot drift from `kernel_limits_json()`.
macro_rules! error_code_table {
    (
        $vis:vis $const_name:ident, $fn_vis:vis $fn_name:ident, $ty:ty => {
            $( $pat:pat => $code:expr, )+
        }
    ) => {
        $vis const $const_name: &[&str] = &[ $( $code ),+ ];

        $fn_vis const fn $fn_name(err: &$ty) -> &'static str {
            match err {
                $( $pat => $code, )+
            }
        }
    };
}

#[forbid(unsafe_code)]
mod filters;
#[forbid(unsafe_code)]
mod grpc_web;
#[forbid(unsafe_code)]
mod vane;
#[forbid(unsafe_code)]
mod wallet_rpc;
#[forbid(unsafe_code)]
mod wallet_vane;

pub use filters::{
    encode_get_block_details_request as vane_encode_get_block_details_request,
    encode_get_transaction_details_request as vane_encode_get_transaction_details_request,
    scanner_error_codes, unwrap_grpc_web_unary, ScannerError, ScannerOwnError, VaneFilterScanner,
    MAX_CONCURRENT_TX_ROUNDS,
};
pub use grpc_web::{
    frame_grpc_web_data, GrpcWebError, HttpGrpcStatus, MAX_GRPC_WEB_REQUEST_BYTES,
    MAX_GRPC_WEB_RESPONSE_BYTES, MAX_GRPC_WEB_TRAILERS_BYTES,
};
pub use vane::{
    decode_checkpoint_json as vane_decode_checkpoint_json,
    kernel_limits_json as vane_kernel_limits_json, NocketVane, VaneError, VanePackPlan,
};
pub use wallet_rpc::{BalancePhase, RoundError, RoundOwnError, MAX_WALLET_HEIGHT_SKEW};
pub use wallet_vane::{
    encode_wallet_get_balance_by_first_name_request as vane_encode_wallet_get_balance_by_first_name_request,
    vane_encode_transaction_accepted_request, vane_encode_wallet_send_transaction_request,
    wallet_rpc_error_codes, EdgeValidationError, VaneBalanceRound, VaneBroadcastRound,
    VaneTxAcceptedRound, WalletVaneError, RPC_ERROR_CODES,
};

/// Export authoritative kernel limits, `NKS1`/`NGF1`/`NKC1` magic, default policy, gRPC paths,
/// and closed error-code catalogs as canonical JSON so browser vanes never maintain shadow copies.
#[wasm_bindgen(js_name = kernelLimitsJson)]
pub fn kernel_limits_json() -> String {
    vane::kernel_limits_json()
}

/// Decode an untrusted `NKC1` checkpoint blob into its canonical JSON audit projection (accepts
/// reserved `StarkV1` envelopes for read-only inspection).
#[wasm_bindgen(js_name = decodeCheckpointJson)]
pub fn decode_checkpoint_json(bytes: &[u8]) -> Result<String, JsValue> {
    vane::decode_checkpoint_json(bytes).map_err(|err| JsValue::from_str(&err.to_json()))
}

/// Encode a canonical gRPC-Web framed `GetBlockDetailsRequest { height }`.
#[wasm_bindgen(js_name = encodeGetBlockDetailsRequest)]
pub fn encode_get_block_details_request(height: u64) -> Vec<u8> {
    filters::encode_get_block_details_request(height)
}

/// Encode a canonical gRPC-Web framed `GetTransactionDetailsRequest { tx_id }`.
#[wasm_bindgen(js_name = encodeGetTransactionDetailsRequest)]
pub fn encode_get_transaction_details_request(tx_id_b58: &str) -> Result<Vec<u8>, JsValue> {
    filters::encode_get_transaction_details_request(tx_id_b58)
        .map_err(|err| JsValue::from_str(&err.to_json()))
}

/// Encode a canonical gRPC-Web framed `WalletGetBalanceRequest` selected by v1 note `first_name`.
#[wasm_bindgen(js_name = encodeWalletGetBalanceByFirstNameRequest)]
pub fn encode_wallet_get_balance_by_first_name_request(
    first_name_b58: &str,
    page_token: Option<String>,
    page_limit: Option<u32>,
) -> Result<Vec<u8>, JsValue> {
    wallet_vane::encode_wallet_get_balance_by_first_name_request(
        first_name_b58,
        page_token.as_deref(),
        page_limit,
    )
    .map_err(|err| JsValue::from_str(&err.to_json()))
}

/// Validate `raw_tx_proto_bytes` and encode a canonical gRPC-Web framed
/// `WalletSendTransactionRequest` preserving `raw_tx_proto_bytes` verbatim in field 2.
#[wasm_bindgen(js_name = encodeWalletSendTransactionRequest)]
pub fn encode_wallet_send_transaction_request(
    tx_id_b58: &str,
    raw_tx_proto_bytes: &[u8],
) -> Result<Vec<u8>, JsValue> {
    wallet_vane::vane_encode_wallet_send_transaction_request(tx_id_b58, raw_tx_proto_bytes)
        .map_err(|err| JsValue::from_str(&err.to_json()))
}

/// Encode a canonical gRPC-Web framed `TransactionAcceptedRequest`.
#[wasm_bindgen(js_name = encodeTransactionAcceptedRequest)]
pub fn encode_transaction_accepted_request(tx_id_b58: &str) -> Result<Vec<u8>, JsValue> {
    wallet_vane::vane_encode_transaction_accepted_request(tx_id_b58)
        .map_err(|err| JsValue::from_str(&err.to_json()))
}

/// Continuity-checked `NPK1` pack handle for slicing canonical 1-block packs across workers.
#[wasm_bindgen]
pub struct NocketPackPlan {
    inner: VanePackPlan,
}

#[wasm_bindgen]
impl NocketPackPlan {
    #[wasm_bindgen(js_name = manifestJson)]
    pub fn manifest_json(&self) -> String {
        self.inner.manifest_json()
    }

    #[wasm_bindgen(js_name = entryPack)]
    pub fn entry_pack(&self, index: u32) -> Result<Vec<u8>, JsValue> {
        self.inner
            .entry_pack(index)
            .map_err(|err| JsValue::from_str(&err))
    }

    #[wasm_bindgen(js_name = checkTimestampsNotInFuture)]
    pub fn check_timestamps_not_in_future(
        &self,
        request_id: u32,
        now_unix_secs: u64,
    ) -> Result<(), JsValue> {
        self.inner
            .check_timestamps_not_in_future(request_id, now_unix_secs)
            .map_err(|err| JsValue::from_str(&err))
    }

    #[wasm_bindgen(js_name = unverifiedSuffixPack)]
    pub fn unverified_suffix_pack(&self) -> Result<Vec<u8>, JsValue> {
        self.inner
            .unverified_suffix_pack()
            .map_err(|err| JsValue::from_str(&err))
    }
}

/// Stateful browser verifier handle wrapping `nocket_core::reducer::KernelState`.
#[wasm_bindgen]
pub struct NocketWasm {
    inner: NocketVane,
}

impl NocketWasm {
    pub(crate) fn verified_header(&self, height: u64) -> Option<&Header> {
        self.inner.verified_header(height)
    }

    pub(crate) fn checkpoint(&self) -> Option<&Checkpoint> {
        self.inner.checkpoint()
    }
}

#[wasm_bindgen]
impl NocketWasm {
    #[wasm_bindgen(constructor)]
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, JsValue> {
        NocketVane::new(required_k, upstream_count)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = newWithCheckpoint)]
    pub fn new_with_checkpoint(
        required_k: u16,
        upstream_count: u16,
        checkpoint_nkc1: &[u8],
    ) -> Result<Self, JsValue> {
        NocketVane::new_with_checkpoint(required_k, upstream_count, checkpoint_nkc1)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = loadNks1)]
    pub fn load_nks1(bytes: &[u8]) -> Result<Self, JsValue> {
        NocketVane::load_nks1(bytes)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = loadNks1WithCheckpoint)]
    pub fn load_nks1_with_checkpoint(
        nks1_bytes: &[u8],
        checkpoint_nkc1: &[u8],
    ) -> Result<Self, JsValue> {
        NocketVane::load_nks1_with_checkpoint(nks1_bytes, checkpoint_nkc1)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pinCheckpoint)]
    pub fn pin_checkpoint(&mut self, checkpoint_nkc1: Vec<u8>) -> Result<String, JsValue> {
        self.inner
            .pin_checkpoint(checkpoint_nkc1)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = checkpointJson)]
    pub fn checkpoint_json(&self) -> Option<String> {
        self.inner.checkpoint_json()
    }

    #[wasm_bindgen(js_name = saveNks1)]
    pub fn save_nks1(&self) -> Result<Vec<u8>, JsValue> {
        self.inner
            .save_nks1()
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = planPack)]
    pub fn plan_pack(&self, request_id: u32, bytes: Vec<u8>) -> Result<NocketPackPlan, JsValue> {
        self.inner
            .plan_pack(request_id, bytes)
            .map(|inner| NocketPackPlan { inner })
            .map_err(|err| JsValue::from_str(&err))
    }

    #[wasm_bindgen(js_name = pokeProofPack)]
    pub fn poke_proof_pack(&mut self, request_id: u32, bytes: Vec<u8>) -> String {
        self.inner.poke_proof_pack(request_id, bytes)
    }

    #[wasm_bindgen(js_name = verifiedTipJson)]
    pub fn verified_tip_json(&self) -> Option<String> {
        self.inner.verified_tip_json()
    }

    #[wasm_bindgen(js_name = verifiedHeaderCount)]
    pub fn verified_header_count(&self) -> u32 {
        self.inner.verified_header_count()
    }
}

/// Stateful browser private filter scanner & local `WatchLedger` handle.
#[wasm_bindgen]
pub struct NocketFilterScanner {
    inner: VaneFilterScanner,
}

impl Default for NocketFilterScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl NocketFilterScanner {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: VaneFilterScanner::new(),
        }
    }

    #[wasm_bindgen(js_name = addWatchFirstName)]
    pub fn add_watch_first_name(&mut self, first_name_b58: &str) -> Result<String, JsValue> {
        self.inner
            .add_watch_first_name(first_name_b58)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = removeWatchFirstName)]
    pub fn remove_watch_first_name(&mut self, first_name_b58: &str) -> Result<String, JsValue> {
        self.inner
            .remove_watch_first_name(first_name_b58)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = setWatchlist)]
    pub fn set_watchlist(&mut self, entries: Vec<String>) -> Result<String, JsValue> {
        self.inner
            .set_watchlist(&entries)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = watchlistJson)]
    pub fn watchlist_json(&self) -> String {
        self.inner.watchlist_json()
    }

    #[wasm_bindgen(js_name = scanFilterBatch)]
    pub fn scan_filter_batch(
        &mut self,
        bytes: &[u8],
        prev_filter_header_hex: &str,
        expected_end_filter_header_hex: &str,
        expected_first_height: u64,
        expected_last_height: u64,
        verifier: &NocketWasm,
    ) -> Result<String, JsValue> {
        self.inner
            .scan_filter_batch(
                bytes,
                prev_filter_header_hex,
                expected_end_filter_header_hex,
                expected_first_height,
                expected_last_height,
                verifier.checkpoint(),
                |h| verifier.verified_header(h),
            )
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = markBatchScanned)]
    pub fn mark_batch_scanned(&mut self, first_height: u64) -> Result<(), JsValue> {
        self.inner
            .mark_batch_scanned(first_height)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = abortPendingBatch)]
    pub fn abort_pending_batch(&mut self) -> u32 {
        self.inner.abort_pending_batch()
    }

    #[wasm_bindgen(js_name = finalizeScan)]
    pub fn finalize_scan(
        &mut self,
        first_height: u64,
        tip_height: u64,
        tip_block_id_b58: &str,
        tip_filter_header_hex: &str,
        verifier: &NocketWasm,
    ) -> Result<(), JsValue> {
        self.inner
            .finalize_scan(
                first_height,
                tip_height,
                tip_block_id_b58,
                tip_filter_header_hex,
                verifier.checkpoint(),
                |h| verifier.verified_header(h),
            )
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = beginHitBlock)]
    pub fn begin_hit_block(
        &mut self,
        height: u64,
        expected_block_id_b58: &str,
        required_k: u16,
        upstream_count: u16,
    ) -> Result<(), JsValue> {
        self.inner
            .begin_hit_block(height, expected_block_id_b58, required_k, upstream_count)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushBlockDetailsFrame)]
    pub fn push_block_details_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: &str,
    ) -> Result<(), JsValue> {
        let status = HttpGrpcStatus::parse_tag(http_grpc_status)
            .map_err(|err| JsValue::from_str(&ScannerError::GrpcWeb(err).to_json()))?;
        self.inner
            .push_block_details_frame(upstream_id, grpc_web_bytes, status)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushBlockDetailsFailure)]
    pub fn push_block_details_failure(
        &mut self,
        upstream_id: u16,
        is_timeout: bool,
    ) -> Result<(), JsValue> {
        self.inner
            .push_block_details_failure(upstream_id, is_timeout)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = finalizeBlockDetails)]
    pub fn finalize_block_details(&mut self) -> Result<String, JsValue> {
        self.inner
            .finalize_block_details()
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushTxDetailsFrame)]
    pub fn push_tx_details_frame(
        &mut self,
        tx_index: u32,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: &str,
    ) -> Result<(), JsValue> {
        let status = HttpGrpcStatus::parse_tag(http_grpc_status)
            .map_err(|err| JsValue::from_str(&ScannerError::GrpcWeb(err).to_json()))?;
        self.inner
            .push_tx_details_frame(tx_index, upstream_id, grpc_web_bytes, status)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushTxDetailsFailure)]
    pub fn push_tx_details_failure(
        &mut self,
        tx_index: u32,
        upstream_id: u16,
        is_timeout: bool,
    ) -> Result<(), JsValue> {
        self.inner
            .push_tx_details_failure(tx_index, upstream_id, is_timeout)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = finalizeTxDetails)]
    pub fn finalize_tx_details(&mut self, tx_index: u32) -> Result<(), JsValue> {
        self.inner
            .finalize_tx_details(tx_index)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = commitHitBlock)]
    pub fn commit_hit_block(&mut self, verifier: &NocketWasm) -> Result<String, JsValue> {
        self.inner
            .commit_hit_block(verifier.checkpoint(), |h| verifier.verified_header(h))
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = abortHitBlock)]
    pub fn abort_hit_block(&mut self) {
        self.inner.abort_hit_block();
    }

    #[wasm_bindgen(js_name = rollbackFrom)]
    pub fn rollback_from(&mut self, from_height: u64) -> u32 {
        self.inner.rollback_from(from_height)
    }

    #[wasm_bindgen(js_name = appliedBlockCount)]
    pub fn applied_block_count(&self) -> u32 {
        self.inner.applied_block_count()
    }

    #[wasm_bindgen(js_name = hasAppliedBlock)]
    pub fn has_applied_block(&self, height: u64, block_id_b58: &str) -> Result<bool, JsValue> {
        self.inner
            .has_applied_block(height, block_id_b58)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = balancesJson)]
    pub fn balances_json(&self) -> String {
        self.inner.balances_json()
    }

    #[wasm_bindgen(js_name = statusJson)]
    pub fn status_json(&self) -> String {
        self.inner.status_json()
    }
}

/// Stateful multi-page cursor-pinned `k-of-n` quorum round for `WalletGetBalance`.
#[wasm_bindgen]
pub struct NocketBalanceRound {
    inner: VaneBalanceRound,
}

#[wasm_bindgen]
impl NocketBalanceRound {
    #[wasm_bindgen(constructor)]
    pub fn new(
        expected_first_name_b58: &str,
        required_k: u16,
        upstream_count: u16,
        max_height_skew: u64,
    ) -> Result<Self, JsValue> {
        VaneBalanceRound::new(
            expected_first_name_b58,
            required_k,
            upstream_count,
            max_height_skew,
        )
        .map(|inner| Self { inner })
        .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushFrame)]
    pub fn push_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: &str,
    ) -> Result<(), JsValue> {
        let status = HttpGrpcStatus::parse_tag(http_grpc_status)
            .map_err(|err| JsValue::from_str(&WalletVaneError::GrpcWeb(err).to_json()))?;
        self.inner
            .push_frame(upstream_id, grpc_web_bytes, status)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushFailure)]
    pub fn push_failure(&mut self, upstream_id: u16, is_timeout: bool) -> Result<(), JsValue> {
        self.inner
            .push_failure(upstream_id, is_timeout)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = finalizePage)]
    pub fn finalize_page(&mut self) -> Result<String, JsValue> {
        self.inner
            .finalize_page()
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = finalizePageWithVerifier)]
    pub fn finalize_page_with_verifier(
        &mut self,
        verifier: &NocketWasm,
    ) -> Result<String, JsValue> {
        self.inner
            .finalize_page_with_verifier(&verifier.inner)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = beginNextPage)]
    pub fn begin_next_page(&mut self) -> Result<(), JsValue> {
        self.inner
            .begin_next_page()
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }
}

/// Stateful `k-of-n` broadcast round for `WalletSendTransaction`.
#[wasm_bindgen]
pub struct NocketBroadcastRound {
    inner: VaneBroadcastRound,
}

#[wasm_bindgen]
impl NocketBroadcastRound {
    #[wasm_bindgen(constructor)]
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, JsValue> {
        VaneBroadcastRound::new(required_k, upstream_count)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushFrame)]
    pub fn push_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: &str,
    ) -> Result<(), JsValue> {
        let status = HttpGrpcStatus::parse_tag(http_grpc_status)
            .map_err(|err| JsValue::from_str(&WalletVaneError::GrpcWeb(err).to_json()))?;
        self.inner
            .push_frame(upstream_id, grpc_web_bytes, status)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushFailure)]
    pub fn push_failure(&mut self, upstream_id: u16, is_timeout: bool) -> Result<(), JsValue> {
        self.inner
            .push_failure(upstream_id, is_timeout)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = finalize)]
    pub fn finalize(&mut self) -> Result<String, JsValue> {
        self.inner
            .finalize()
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }
}

/// Stateful `k-of-n` quorum round for `TransactionAccepted`.
#[wasm_bindgen]
pub struct NocketTxAcceptedRound {
    inner: VaneTxAcceptedRound,
}

#[wasm_bindgen]
impl NocketTxAcceptedRound {
    #[wasm_bindgen(constructor)]
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, JsValue> {
        VaneTxAcceptedRound::new(required_k, upstream_count)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushFrame)]
    pub fn push_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: &str,
    ) -> Result<(), JsValue> {
        let status = HttpGrpcStatus::parse_tag(http_grpc_status)
            .map_err(|err| JsValue::from_str(&WalletVaneError::GrpcWeb(err).to_json()))?;
        self.inner
            .push_frame(upstream_id, grpc_web_bytes, status)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = pushFailure)]
    pub fn push_failure(&mut self, upstream_id: u16, is_timeout: bool) -> Result<(), JsValue> {
        self.inner
            .push_failure(upstream_id, is_timeout)
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = finalize)]
    pub fn finalize(&mut self) -> Result<String, JsValue> {
        self.inner
            .finalize()
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }
}
