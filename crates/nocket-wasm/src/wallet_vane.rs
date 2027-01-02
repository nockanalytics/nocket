//! Wire adapter and canonical JSON/Base64 vane over [`crate::wallet_rpc`] (`TC-01`, `TC-07`).
//!
//! Responsibilities strictly bounded to edge molding:
//! - Validates Base58 digests / page limits, encodes gRPC-Web request frames via `nocket_core::rpc`
//!   + `crate::grpc_web::frame_grpc_web_data`.
//! - Unwraps upstream gRPC-Web response frames, decodes via `nocket_core::rpc::decode_rpc_reply`,
//!   and pokes [`crate::wallet_rpc`] domain reducers.
//! - Serializes verified domain products to canonical RFC 8259 JSON with RFC 4648 standard Base64
//!   and consensus-derived `proto_note_b64` via `nocket_core::rpc::encode_note_v2_proto`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use nocket_core::quorum::{UpstreamFailure, UpstreamId};
use nocket_core::reducer::QueryFailure;
use nocket_core::rpc::{
    decode_rpc_reply, encode_note_v2_proto, encode_transaction_accepted_request,
    encode_wallet_get_balance_request, encode_wallet_send_transaction_request, Identity, MoldError,
    NotePayload, RpcErrorCode, RpcKind, RpcReply, SchnorrPubkey, DEFAULT_PAGE_LIMIT,
    EMPTY_PAGE_TOKEN, MAX_NOTES_PER_PAGE,
};
use nocket_core::Digest;

use crate::grpc_web::{
    frame_grpc_web_data, grpc_web_error_code, grpc_web_error_to_upstream_failure,
    unwrap_grpc_web_unary, GrpcWebError, HttpGrpcStatus, GRPC_WEB_ERROR_CODES,
};
use crate::vane::{
    dedup_codes, kofn_error_code, mold_error_code, NocketVane, KOFN_ERROR_CODES, MOLD_ERROR_CODES,
};
use crate::wallet_rpc::{
    reduce_balance, reduce_balance_with_verifier, reduce_broadcast, reduce_tx_accepted,
    round_own_error_code, BalanceEvent, BalanceSessionState, BroadcastEvent, BroadcastRoundState,
    RoundError, RoundOwnError, TxAcceptedEvent, TxAcceptedRoundState, VerifiedBalancePage,
    VerifiedBroadcast, VerifiedTxAccepted, ROUND_ERROR_CODES,
};

/// Edge-only validation errors raised before entering [`crate::wallet_rpc`] reducers (`TC-07`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeValidationError {
    InvalidBase58Digest,
    UnsupportedLegacyPubkey,
    PageLimitTooLarge,
}

error_code_table!(
    pub(crate) EDGE_VALIDATION_ERROR_CODES,
    pub(crate) edge_validation_error_code,
    EdgeValidationError => {
        EdgeValidationError::InvalidBase58Digest => "invalid_base58_digest",
        EdgeValidationError::UnsupportedLegacyPubkey => "unsupported_legacy_pubkey",
        EdgeValidationError::PageLimitTooLarge => "page_limit_too_large",
    }
);

error_code_table!(
    pub RPC_ERROR_CODES,
    rpc_error_code,
    RpcErrorCode => {
        RpcErrorCode::Unspecified => "unspecified",
        RpcErrorCode::InvalidRequest => "invalid_request",
        RpcErrorCode::PeekFailed => "peek_failed",
        RpcErrorCode::PeekReturnedNoData => "peek_returned_no_data",
        RpcErrorCode::PokeFailed => "poke_failed",
        RpcErrorCode::NackAppError => "nack_app_error",
        RpcErrorCode::Timeout => "timeout",
        RpcErrorCode::InternalError => "internal_error",
        RpcErrorCode::NotFound => "not_found",
        RpcErrorCode::PermissionDenied => "permission_denied",
        RpcErrorCode::InvalidWire => "invalid_wire",
        RpcErrorCode::KernelError => "kernel_error",
    }
);

/// Closed fail-closed error enum returned by all wallet RPC encoders and quorum round vanes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WalletVaneError {
    Round(RoundError),
    GrpcWeb(GrpcWebError),
    Mold(MoldError),
    Edge(EdgeValidationError),
}

impl WalletVaneError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Round(RoundError::Policy(err)) => kofn_error_code(err),
            Self::Round(RoundError::Own(err)) => round_own_error_code(err),
            Self::GrpcWeb(err) => grpc_web_error_code(err),
            Self::Mold(err) => mold_error_code(err),
            Self::Edge(err) => edge_validation_error_code(err),
        }
    }

    pub fn to_json(&self) -> String {
        format!("{{\"code\":\"{}\"}}", self.code())
    }
}

/// Deduplicated union of every leaf error code emitted by [`WalletVaneError::code`].
pub fn wallet_rpc_error_codes() -> Vec<&'static str> {
    dedup_codes(&[
        KOFN_ERROR_CODES,
        ROUND_ERROR_CODES,
        GRPC_WEB_ERROR_CODES,
        MOLD_ERROR_CODES,
        EDGE_VALIDATION_ERROR_CODES,
    ])
}

fn parse_first_name_digest(raw: &str) -> Result<Digest, WalletVaneError> {
    if SchnorrPubkey::from_base58(raw).is_ok() {
        return Err(WalletVaneError::Edge(
            EdgeValidationError::UnsupportedLegacyPubkey,
        ));
    }
    Digest::from_base58(raw)
        .map_err(|_| WalletVaneError::Edge(EdgeValidationError::InvalidBase58Digest))
}

fn parse_tx_id_digest(raw: &str) -> Result<Digest, WalletVaneError> {
    Digest::from_base58(raw)
        .map_err(|_| WalletVaneError::Edge(EdgeValidationError::InvalidBase58Digest))
}

/// Encode a canonical gRPC-Web framed `WalletGetBalanceRequest` selected by v1 note `first_name`.
pub fn encode_wallet_get_balance_by_first_name_request(
    first_name_b58: &str,
    page_token: Option<&str>,
    page_limit: Option<u32>,
) -> Result<Vec<u8>, WalletVaneError> {
    let digest = parse_first_name_digest(first_name_b58)?;
    let token = match page_token {
        Some(t) => t,
        None => EMPTY_PAGE_TOKEN,
    };
    let limit = match page_limit {
        Some(l) => l,
        None => DEFAULT_PAGE_LIMIT,
    };
    if usize::try_from(limit).map_or(true, |n| n > MAX_NOTES_PER_PAGE) {
        return Err(WalletVaneError::Edge(
            EdgeValidationError::PageLimitTooLarge,
        ));
    }
    let proto = encode_wallet_get_balance_request(Identity::FirstName(digest), limit, token, 0)
        .map_err(WalletVaneError::Mold)?;
    frame_grpc_web_data(&proto).map_err(WalletVaneError::GrpcWeb)
}

/// Validate `raw_tx_proto_bytes` and encode a canonical gRPC-Web framed `WalletSendTransactionRequest`
/// preserving `raw_tx_proto_bytes` verbatim in field 2.
pub fn vane_encode_wallet_send_transaction_request(
    tx_id_b58: &str,
    raw_tx_proto_bytes: &[u8],
) -> Result<Vec<u8>, WalletVaneError> {
    let tx_id = parse_tx_id_digest(tx_id_b58)?;
    let proto = encode_wallet_send_transaction_request(tx_id, raw_tx_proto_bytes)
        .map_err(WalletVaneError::Mold)?;
    frame_grpc_web_data(&proto).map_err(WalletVaneError::GrpcWeb)
}

/// Encode a canonical gRPC-Web framed `TransactionAcceptedRequest`.
pub fn vane_encode_transaction_accepted_request(
    tx_id_b58: &str,
) -> Result<Vec<u8>, WalletVaneError> {
    let tx_id = parse_tx_id_digest(tx_id_b58)?;
    let proto = encode_transaction_accepted_request(tx_id);
    frame_grpc_web_data(&proto).map_err(WalletVaneError::GrpcWeb)
}

/// RFC 4648 standard Base64 encoder streaming directly into `out` with overflow-safe reservation.
pub(crate) fn push_base64_std(out: &mut String, bytes: &[u8]) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if let Some(encoded_len) = bytes.len().div_ceil(3).checked_mul(4) {
        out.reserve(encoded_len);
    }
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match chunks.remainder() {
        [] => {}
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => unreachable!("chunks_exact(3) remainder length is strictly < 3"),
    }
}

/// Strict RFC 8259 JSON string escaper wrapping `s` in double quotes.
pub(crate) fn push_json_escaped_str(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(HEX[usize::from(b >> 4)] as char);
                out.push(HEX[usize::from(b & 0x0f)] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_u16_array(out: &mut String, ids: &[UpstreamId]) {
    out.push('[');
    for (idx, id) in ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}", id.0);
    }
    out.push(']');
}

fn format_verified_balance_page_json(
    page: &VerifiedBalancePage,
) -> Result<String, WalletVaneError> {
    let mut out = String::with_capacity(256 + page.notes.len().saturating_mul(256));
    let _ = write!(
        out,
        "{{\"height\":\"{}\",\"block_id\":\"{}\",\"agreeing\":",
        page.height,
        page.block_id.to_base58(),
    );
    push_u16_array(&mut out, &page.agreeing);
    let _ = write!(
        out,
        ",\"has_more\":{},\"next_page_tokens\":{{",
        if page.has_more { "true" } else { "false" }
    );
    for (idx, (id, tok)) in page.next_page_tokens.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\":", id.0);
        push_json_escaped_str(&mut out, tok);
    }
    out.push_str("},\"notes\":[");
    for (idx, note) in page.notes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let proto_bytes = encode_note_v2_proto(note).map_err(WalletVaneError::Mold)?;
        let version: u8 = match &note.payload {
            NotePayload::V0 { .. } => 0,
            NotePayload::V1 { .. } => 1,
        };
        let _ = write!(
            out,
            "{{\"version\":{},\"origin_page\":\"{}\",\"name_first\":\"{}\",\"name_last\":\"{}\",\"assets\":\"{}\",\"note_data\":[",
            version,
            note.origin_page,
            note.name.first.to_base58(),
            note.name.last.to_base58(),
            note.assets,
        );
        if let NotePayload::V1 { note_data } = &note.payload {
            for (didx, entry) in note_data.iter().enumerate() {
                if didx > 0 {
                    out.push(',');
                }
                out.push_str("{\"key\":");
                push_json_escaped_str(&mut out, &entry.key);
                out.push_str(",\"blob_b64\":\"");
                push_base64_std(&mut out, &entry.blob);
                out.push_str("\"}");
            }
        }
        out.push_str("],\"proto_note_b64\":\"");
        push_base64_std(&mut out, &proto_bytes);
        out.push_str("\"}");
    }
    out.push_str("]}");
    Ok(out)
}

fn format_broadcast_json(res: &VerifiedBroadcast) -> String {
    let mut out = String::with_capacity(128);
    let _ = write!(
        out,
        "{{\"required_k\":{},\"accepted_count\":{},\"quorum_met\":{},\"accepted\":",
        res.required_k,
        res.summary.accepted.len(),
        if res.quorum_met { "true" } else { "false" }
    );
    push_u16_array(&mut out, &res.summary.accepted);
    out.push_str(",\"failed\":[");
    for (idx, (id, failure)) in res.summary.failed.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let (reason, operator_code): (&'static str, Option<&'static str>) = match failure {
            UpstreamFailure::Timeout => ("timeout", None),
            UpstreamFailure::Transport => ("transport", None),
            UpstreamFailure::Rpc(op) => ("operator_error", Some(rpc_error_code(&op.code))),
            UpstreamFailure::Mold(_) | UpstreamFailure::Verify(_) | UpstreamFailure::Filter(_) => {
                ("mold_error", None)
            }
        };
        let _ = write!(
            out,
            "{{\"upstream_id\":{},\"reason\":\"{}\",\"operator_code\":",
            id.0, reason
        );
        match operator_code {
            Some(code) => {
                out.push('"');
                out.push_str(code);
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn format_tx_accepted_json(res: &VerifiedTxAccepted) -> String {
    let mut out = String::with_capacity(64);
    let _ = write!(
        out,
        "{{\"accepted\":{},\"agreeing\":",
        if res.accepted { "true" } else { "false" }
    );
    push_u16_array(&mut out, &res.agreeing);
    out.push('}');
    out
}

/// Pure stateful browser vane for multi-page cursor-pinned `WalletGetBalance` quorum rounds.
pub struct VaneBalanceRound {
    state: BalanceSessionState,
}

impl VaneBalanceRound {
    pub fn new(
        expected_first_name_b58: &str,
        required_k: u16,
        upstream_count: u16,
        max_height_skew: u64,
    ) -> Result<Self, WalletVaneError> {
        let expected_first_name = parse_first_name_digest(expected_first_name_b58)?;
        let state = BalanceSessionState::new(
            expected_first_name,
            required_k,
            upstream_count,
            max_height_skew,
        )
        .map_err(WalletVaneError::Round)?;
        Ok(Self { state })
    }

    pub fn push_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: HttpGrpcStatus,
    ) -> Result<(), WalletVaneError> {
        let reply = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status) {
            Ok(proto) => match decode_rpc_reply(RpcKind::WalletGetBalance, proto) {
                Ok(RpcReply::Balance(Ok(balance))) => Ok(balance),
                Ok(RpcReply::Balance(Err(op))) => Err(UpstreamFailure::Rpc(op)),
                Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
            },
            Err(unwrap_err) => Err(grpc_web_error_to_upstream_failure(unwrap_err)),
        };
        let _ = reduce_balance(
            &mut self.state,
            BalanceEvent::PushReply {
                upstream: UpstreamId(upstream_id),
                reply,
            },
        )
        .map_err(WalletVaneError::Round)?;
        Ok(())
    }

    pub fn push_failure(
        &mut self,
        upstream_id: u16,
        is_timeout: bool,
    ) -> Result<(), WalletVaneError> {
        let failure = if is_timeout {
            UpstreamFailure::Timeout
        } else {
            UpstreamFailure::Transport
        };
        let _ = reduce_balance(
            &mut self.state,
            BalanceEvent::PushReply {
                upstream: UpstreamId(upstream_id),
                reply: Err(failure),
            },
        )
        .map_err(WalletVaneError::Round)?;
        Ok(())
    }

    pub fn finalize_page(&mut self) -> Result<String, WalletVaneError> {
        let page = match reduce_balance(&mut self.state, BalanceEvent::FinalizePage)
            .map_err(WalletVaneError::Round)?
        {
            Some(page) => page,
            None => unreachable!("FinalizePage always returns VerifiedBalancePage on Ok"),
        };
        format_verified_balance_page_json(&page)
    }

    /// Finalize the current balance page while cross-checking `(height, block_id)` and freshness
    /// against `verifier`'s PoW-verified headers and pinned checkpoint (single-owner kernel check).
    pub fn finalize_page_with_verifier(
        &mut self,
        verifier: &NocketVane,
    ) -> Result<String, WalletVaneError> {
        let page = match reduce_balance_with_verifier(
            &mut self.state,
            BalanceEvent::FinalizePage,
            verifier.verified_tip_height(),
            |height, block_id, max_height_skew| {
                verifier
                    .verify_balance_snapshot(height, block_id, max_height_skew)
                    .map_err(|failure| match failure {
                        QueryFailure::StaleSnapshot { .. } => RoundOwnError::StaleBalanceSnapshot,
                        QueryFailure::VerifiedHeaderMismatch { .. }
                        | QueryFailure::UnknownCursor(_)
                        | QueryFailure::CursorKindMismatch(_)
                        | QueryFailure::CursorSelectorMismatch(_)
                        | QueryFailure::SnapshotCursorMismatch { .. }
                        | QueryFailure::CursorProgressViolation(_) => {
                            RoundOwnError::VerifiedHeaderMismatch
                        }
                    })
            },
        )
        .map_err(WalletVaneError::Round)?
        {
            Some(page) => page,
            None => unreachable!("FinalizePage always returns VerifiedBalancePage on Ok"),
        };
        format_verified_balance_page_json(&page)
    }

    pub fn begin_next_page(&mut self) -> Result<(), WalletVaneError> {
        let _ = reduce_balance(&mut self.state, BalanceEvent::BeginNextPage)
            .map_err(WalletVaneError::Round)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn replies_is_empty(&self) -> bool {
        self.state.replies_is_empty()
    }

    #[cfg(test)]
    pub(crate) fn phase(&self) -> crate::wallet_rpc::BalancePhase {
        self.state.phase()
    }
}

/// Pure stateful browser vane for `WalletSendTransaction` broadcast quorum rounds.
pub struct VaneBroadcastRound {
    state: BroadcastRoundState,
}

impl VaneBroadcastRound {
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, WalletVaneError> {
        let state =
            BroadcastRoundState::new(required_k, upstream_count).map_err(WalletVaneError::Round)?;
        Ok(Self { state })
    }

    pub fn push_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: HttpGrpcStatus,
    ) -> Result<(), WalletVaneError> {
        let reply = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status) {
            Ok(proto) => match decode_rpc_reply(RpcKind::WalletSendTransaction, proto) {
                Ok(RpcReply::SendTransaction(Ok(()))) => Ok(()),
                Ok(RpcReply::SendTransaction(Err(op))) => Err(UpstreamFailure::Rpc(op)),
                Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
            },
            Err(unwrap_err) => Err(grpc_web_error_to_upstream_failure(unwrap_err)),
        };
        let _ = reduce_broadcast(
            &mut self.state,
            BroadcastEvent::PushReply {
                upstream: UpstreamId(upstream_id),
                reply,
            },
        )
        .map_err(WalletVaneError::Round)?;
        Ok(())
    }

    pub fn push_failure(
        &mut self,
        upstream_id: u16,
        is_timeout: bool,
    ) -> Result<(), WalletVaneError> {
        let failure = if is_timeout {
            UpstreamFailure::Timeout
        } else {
            UpstreamFailure::Transport
        };
        let _ = reduce_broadcast(
            &mut self.state,
            BroadcastEvent::PushReply {
                upstream: UpstreamId(upstream_id),
                reply: Err(failure),
            },
        )
        .map_err(WalletVaneError::Round)?;
        Ok(())
    }

    pub fn finalize(&mut self) -> Result<String, WalletVaneError> {
        let res = match reduce_broadcast(&mut self.state, BroadcastEvent::Finalize)
            .map_err(WalletVaneError::Round)?
        {
            Some(res) => res,
            None => unreachable!("Finalize always returns VerifiedBroadcast on Ok"),
        };
        Ok(format_broadcast_json(&res))
    }

    #[cfg(test)]
    pub(crate) fn replies_is_empty(&self) -> bool {
        self.state.replies_is_empty()
    }
}

/// Pure stateful browser vane for `TransactionAccepted` quorum rounds.
pub struct VaneTxAcceptedRound {
    state: TxAcceptedRoundState,
}

impl VaneTxAcceptedRound {
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, WalletVaneError> {
        let state = TxAcceptedRoundState::new(required_k, upstream_count)
            .map_err(WalletVaneError::Round)?;
        Ok(Self { state })
    }

    pub fn push_frame(
        &mut self,
        upstream_id: u16,
        grpc_web_bytes: &[u8],
        http_grpc_status: HttpGrpcStatus,
    ) -> Result<(), WalletVaneError> {
        let reply = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status) {
            Ok(proto) => match decode_rpc_reply(RpcKind::TransactionAccepted, proto) {
                Ok(RpcReply::TransactionAccepted(Ok(accepted))) => Ok(accepted),
                Ok(RpcReply::TransactionAccepted(Err(op))) => Err(UpstreamFailure::Rpc(op)),
                Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
            },
            Err(unwrap_err) => Err(grpc_web_error_to_upstream_failure(unwrap_err)),
        };
        let _ = reduce_tx_accepted(
            &mut self.state,
            TxAcceptedEvent::PushReply {
                upstream: UpstreamId(upstream_id),
                reply,
            },
        )
        .map_err(WalletVaneError::Round)?;
        Ok(())
    }

    pub fn push_failure(
        &mut self,
        upstream_id: u16,
        is_timeout: bool,
    ) -> Result<(), WalletVaneError> {
        let failure = if is_timeout {
            UpstreamFailure::Timeout
        } else {
            UpstreamFailure::Transport
        };
        let _ = reduce_tx_accepted(
            &mut self.state,
            TxAcceptedEvent::PushReply {
                upstream: UpstreamId(upstream_id),
                reply: Err(failure),
            },
        )
        .map_err(WalletVaneError::Round)?;
        Ok(())
    }

    pub fn finalize(&mut self) -> Result<String, WalletVaneError> {
        let res = match reduce_tx_accepted(&mut self.state, TxAcceptedEvent::Finalize)
            .map_err(WalletVaneError::Round)?
        {
            Some(res) => res,
            None => unreachable!("Finalize always returns VerifiedTxAccepted on Ok"),
        };
        Ok(format_tx_accepted_json(&res))
    }

    #[cfg(test)]
    pub(crate) fn replies_is_empty(&self) -> bool {
        self.state.replies_is_empty()
    }
}

#[cfg(test)]
#[path = "wallet_vane_tests.rs"]
mod tests;
