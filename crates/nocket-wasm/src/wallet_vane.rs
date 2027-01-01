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
use nocket_core::rpc::{
    decode_rpc_reply, encode_note_v2_proto, encode_transaction_accepted_request,
    encode_wallet_get_balance_request, encode_wallet_send_transaction_request, Identity, MoldError,
    NotePayload, RpcErrorCode, RpcKind, RpcReply, SchnorrPubkey, DEFAULT_PAGE_LIMIT,
    EMPTY_PAGE_TOKEN, MAX_NOTES_PER_PAGE,
};
use nocket_core::Digest;

use crate::grpc_web::{
    frame_grpc_web_data, grpc_web_error_code, grpc_web_error_to_upstream_failure,
    unwrap_grpc_web_unary, GrpcWebError, GRPC_WEB_ERROR_CODES,
};
use crate::vane::{
    dedup_codes, kofn_error_code, mold_error_code, KOFN_ERROR_CODES, MOLD_ERROR_CODES,
};
use crate::wallet_rpc::{
    reduce_balance, reduce_broadcast, reduce_tx_accepted, round_own_error_code, BalanceEvent,
    BalanceSessionState, BroadcastEvent, BroadcastRoundState, RoundError, TxAcceptedEvent,
    TxAcceptedRoundState, VerifiedBalancePage, VerifiedBroadcast, VerifiedTxAccepted,
    ROUND_ERROR_CODES,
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
        http_grpc_status_ok: bool,
    ) -> Result<(), WalletVaneError> {
        let reply = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status_ok) {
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
        http_grpc_status_ok: bool,
    ) -> Result<(), WalletVaneError> {
        let reply = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status_ok) {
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
        http_grpc_status_ok: bool,
    ) -> Result<(), WalletVaneError> {
        let reply = match unwrap_grpc_web_unary(grpc_web_bytes, http_grpc_status_ok) {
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
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;

    use nocket_core::quorum::KofNError;
    use nocket_core::rpc::{
        encode_note_v2_proto, encode_transaction_accepted_request,
        encode_wallet_get_balance_request, encode_wallet_send_transaction_request, Identity,
        MoldError, Note, NoteDataEntry, NoteName, NotePayload, SchnorrPubkey, MAX_BALANCE_NOTES,
        MAX_BALANCE_PAGES, MAX_NOTES_PER_PAGE,
    };
    use nocket_core::Digest;

    use super::{
        encode_wallet_get_balance_by_first_name_request, push_base64_std, push_json_escaped_str,
        vane_encode_transaction_accepted_request, vane_encode_wallet_send_transaction_request,
        EdgeValidationError, VaneBalanceRound, VaneBroadcastRound, VaneTxAcceptedRound,
        WalletVaneError,
    };
    use crate::grpc_web::{frame_grpc_web_data, unwrap_grpc_web_unary, write_varint};
    use crate::wallet_rpc::{BalancePhase, RoundError, RoundOwnError, MAX_WALLET_HEIGHT_SKEW};

    fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    fn mk_digest(seed: u64) -> Digest {
        ok(
            Digest::from_belts([
                seed.wrapping_mul(7) + 11,
                seed.wrapping_mul(13) + 17,
                seed.wrapping_mul(19) + 23,
                seed.wrapping_mul(29) + 31,
                seed.wrapping_mul(37) + 41,
            ]),
            "digest",
        )
    }

    fn mk_pubkey(seed: u64) -> SchnorrPubkey {
        ok(
            SchnorrPubkey::from_belts(
                [seed, seed + 1, seed + 2, seed + 3, seed + 4, seed + 5],
                [
                    seed + 10,
                    seed + 11,
                    seed + 12,
                    seed + 13,
                    seed + 14,
                    seed + 15,
                ],
            ),
            "pubkey",
        )
    }

    fn pb_varint(out: &mut Vec<u8>, field_num: u64, val: u64) {
        write_varint(out, field_num << 3);
        write_varint(out, val);
    }

    fn pb_bytes(out: &mut Vec<u8>, field_num: u64, data: &[u8]) {
        write_varint(out, (field_num << 3) | 2);
        write_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    fn pb_str(out: &mut Vec<u8>, field_num: u64, s: &str) {
        pb_bytes(out, field_num, s.as_bytes());
    }

    fn pb_hash(d: Digest) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, &b) in d.belts().iter().enumerate() {
            let mut belt = Vec::new();
            pb_varint(&mut belt, 1, b);
            pb_bytes(&mut out, (i as u64) + 1, &belt);
        }
        out
    }

    fn pb_name(first: Digest, last: Digest) -> Vec<u8> {
        let mut out = Vec::new();
        pb_bytes(&mut out, 1, &pb_hash(first));
        pb_bytes(&mut out, 2, &pb_hash(last));
        out
    }

    fn pb_u64_wrapper(val: u64) -> Vec<u8> {
        let mut out = Vec::new();
        if val != 0 {
            pb_varint(&mut out, 1, val);
        }
        out
    }

    fn grpc_web_ok(proto: &[u8]) -> Vec<u8> {
        let mut out = ok(frame_grpc_web_data(proto), "frame data");
        let trailer = b"grpc-status: 0\r\n";
        out.push(0x80);
        out.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
        out.extend_from_slice(trailer);
        out
    }

    fn pb_v1_note_bytes(
        origin_page: u64,
        first: Digest,
        last: Digest,
        assets: u64,
        note_data: &[(&str, &[u8])],
        extra_unknown: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut nd = Vec::new();
        for (k, blob) in note_data {
            let mut entry = Vec::new();
            pb_str(&mut entry, 1, k);
            pb_bytes(&mut entry, 2, blob);
            pb_bytes(&mut nd, 1, &entry);
        }
        let mut v1 = Vec::new();
        pb_bytes(&mut v1, 1, &pb_u64_wrapper(1)); // NoteVersion = 1
        pb_bytes(&mut v1, 2, &pb_u64_wrapper(origin_page));
        pb_bytes(&mut v1, 3, &pb_name(first, last));
        pb_bytes(&mut v1, 4, &nd);
        pb_bytes(&mut v1, 5, &pb_u64_wrapper(assets));
        if let Some(extra) = extra_unknown {
            v1.extend_from_slice(extra);
        }
        let mut note = Vec::new();
        pb_bytes(&mut note, 2, &v1); // Note.v1 = 2
        note
    }

    fn pb_balance_response_frame(
        height: u64,
        block_id: Digest,
        next_page_token: &str,
        entries: &[(Digest, Digest, Vec<u8>)],
    ) -> Vec<u8> {
        let mut bal = Vec::new();
        for (first, last, note_bytes) in entries {
            let mut entry = Vec::new();
            pb_bytes(&mut entry, 1, &pb_name(*first, *last));
            pb_bytes(&mut entry, 2, note_bytes);
            pb_bytes(&mut bal, 1, &entry);
        }
        pb_bytes(&mut bal, 2, &pb_u64_wrapper(height));
        pb_bytes(&mut bal, 3, &pb_hash(block_id));
        let mut page = Vec::new();
        if !next_page_token.is_empty() {
            pb_str(&mut page, 1, next_page_token);
        }
        pb_bytes(&mut bal, 4, &page);

        let mut resp = Vec::new();
        pb_bytes(&mut resp, 1, &bal);
        grpc_web_ok(&resp)
    }

    fn pb_send_tx_ack_frame() -> Vec<u8> {
        let mut resp = Vec::new();
        pb_bytes(&mut resp, 1, &[]); // Acknowledged {}
        grpc_web_ok(&resp)
    }

    fn pb_error_status_frame(code_i32: u64, message: &str) -> Vec<u8> {
        let mut err = Vec::new();
        pb_varint(&mut err, 1, code_i32);
        pb_str(&mut err, 2, message);
        let mut resp = Vec::new();
        pb_bytes(&mut resp, 2, &err);
        grpc_web_ok(&resp)
    }

    fn pb_tx_accepted_frame(accepted: bool) -> Vec<u8> {
        let mut resp = Vec::new();
        pb_varint(&mut resp, 1, u64::from(accepted));
        grpc_web_ok(&resp)
    }

    fn minimal_raw_tx_bytes(tx_id: Digest) -> Vec<u8> {
        let mut ws = Vec::new();
        pb_bytes(&mut ws, 3, &pb_u64_wrapper(1_000));
        let mut spend = Vec::new();
        pb_bytes(&mut spend, 2, &ws);
        let mut se = Vec::new();
        pb_bytes(&mut se, 1, &pb_name(mk_digest(10), mk_digest(11)));
        pb_bytes(&mut se, 2, &spend);
        let mut raw = Vec::new();
        pb_bytes(&mut raw, 1, &pb_u64_wrapper(1));
        pb_bytes(&mut raw, 2, &pb_hash(tx_id));
        pb_bytes(&mut raw, 3, &se);
        raw
    }

    fn encode_b64(bytes: &[u8]) -> String {
        let mut out = String::new();
        push_base64_std(&mut out, bytes);
        out
    }

    #[test]
    fn json_escaper_and_base64_std_match_independent_rfc_literals() {
        let mut escaped = String::new();
        push_json_escaped_str(&mut escaped, "a\"b\\c\nd\u{0000}e\u{001f}");
        assert_eq!(escaped, "\"a\\\"b\\\\c\\nd\\u0000e\\u001f\"");

        assert_eq!(encode_b64(&[0xfb, 0xff]), "+/8=");
        assert_eq!(encode_b64(&[]), "");
        assert_eq!(encode_b64(b"f"), "Zg==");
        assert_eq!(encode_b64(b"fo"), "Zm8=");
        assert_eq!(encode_b64(b"foo"), "Zm9v");
    }

    #[test]
    fn wasm_request_encoders_frame_exact_core_payloads_and_refuse_invalid_inputs() {
        let first = mk_digest(50);
        let tx_id = mk_digest(51);

        // 1. WalletGetBalanceByFirstName
        let bal_framed = ok(
            encode_wallet_get_balance_by_first_name_request(
                &first.to_base58(),
                Some("tok"),
                Some(25),
            ),
            "encode balance",
        );
        let bal_expected_proto = ok(
            encode_wallet_get_balance_request(Identity::FirstName(first), 25, "tok", 0),
            "core encode balance",
        );
        assert_eq!(bal_framed[0], 0x00);
        assert_eq!(
            u32::from_be_bytes([bal_framed[1], bal_framed[2], bal_framed[3], bal_framed[4]])
                as usize,
            bal_expected_proto.len()
        );
        assert_eq!(
            ok(unwrap_grpc_web_unary(&bal_framed, true), "unwrap bal"),
            bal_expected_proto.as_slice()
        );

        // Refuses legacy pubkey, bad Base58, and page_limit > MAX_NOTES_PER_PAGE.
        let legacy_pk = mk_pubkey(7);
        assert_eq!(
            encode_wallet_get_balance_by_first_name_request(&legacy_pk.to_base58(), None, None)
                .map_err(|e| e.to_json()),
            Err("{\"code\":\"unsupported_legacy_pubkey\"}".to_string())
        );
        assert_eq!(
            encode_wallet_get_balance_by_first_name_request("0OIl-bad", None, None)
                .map_err(|e| e.to_json()),
            Err("{\"code\":\"invalid_base58_digest\"}".to_string())
        );
        assert_eq!(
            encode_wallet_get_balance_by_first_name_request(
                &first.to_base58(),
                None,
                Some((MAX_NOTES_PER_PAGE + 1) as u32)
            )
            .map_err(|e| e.to_json()),
            Err("{\"code\":\"page_limit_too_large\"}".to_string())
        );

        // 2. WalletSendTransaction
        let raw_tx = minimal_raw_tx_bytes(tx_id);
        let send_framed = ok(
            vane_encode_wallet_send_transaction_request(&tx_id.to_base58(), &raw_tx),
            "encode send",
        );
        let send_expected_proto = ok(
            encode_wallet_send_transaction_request(tx_id, &raw_tx),
            "core encode send",
        );
        assert_eq!(
            ok(unwrap_grpc_web_unary(&send_framed, true), "unwrap send"),
            send_expected_proto.as_slice()
        );
        assert_eq!(
            vane_encode_wallet_send_transaction_request("bad!", &raw_tx),
            Err(WalletVaneError::Edge(
                EdgeValidationError::InvalidBase58Digest
            ))
        );
        assert_eq!(
            vane_encode_wallet_send_transaction_request(&tx_id.to_base58(), &[]),
            Err(WalletVaneError::Mold(MoldError::MissingField("raw_tx")))
        );

        // 3. TransactionAccepted
        let acc_framed = ok(
            vane_encode_transaction_accepted_request(&tx_id.to_base58()),
            "encode accepted",
        );
        let acc_expected_proto = encode_transaction_accepted_request(tx_id);
        assert_eq!(
            ok(unwrap_grpc_web_unary(&acc_framed, true), "unwrap acc"),
            acc_expected_proto.as_slice()
        );
    }

    #[test]
    fn balance_round_never_echoes_raw_upstream_note_bytes_and_pins_distinctive_json() {
        let first = mk_digest(60);
        let last = mk_digest(61);
        let block_id = mk_digest(62);
        let special_key = "a\"b\\c\n\u{0000}";
        let special_blob: &[u8] = &[0xfb, 0xff];

        // Upstream 0 and upstream 1 carry DISTINCT unknown fields on the same NoteV1.
        let raw_note_0 = pb_v1_note_bytes(
            u64::MAX,
            first,
            last,
            u64::MAX,
            &[(special_key, special_blob)],
            Some(&[0xfa, 0x01, 0x02, 0xaa, 0xbb]),
        );
        let raw_note_1 = pb_v1_note_bytes(
            u64::MAX,
            first,
            last,
            u64::MAX,
            &[(special_key, special_blob)],
            Some(&[0xfa, 0x01, 0x02, 0xcc, 0xdd]),
        );
        assert_ne!(raw_note_0, raw_note_1);

        let frame_0 = pb_balance_response_frame(
            u64::MAX,
            block_id,
            "tok\"0",
            &[(first, last, raw_note_0.clone())],
        );
        let frame_1 = pb_balance_response_frame(
            u64::MAX,
            block_id,
            "tok\\1",
            &[(first, last, raw_note_1.clone())],
        );

        let mut round = ok(VaneBalanceRound::new(&first.to_base58(), 2, 2, 2), "new");
        ok(round.push_frame(0, &frame_0, false), "push 0");
        ok(round.push_frame(1, &frame_1, false), "push 1");
        let json = ok(round.finalize_page(), "finalize");
        assert!(round.replies_is_empty());

        // Compute canonical consensus-derived `proto_note_b64`.
        let agreed_note = Note {
            origin_page: u64::MAX,
            name: NoteName { first, last },
            assets: u64::MAX,
            payload: NotePayload::V1 {
                note_data: vec![NoteDataEntry {
                    key: special_key.to_string(),
                    blob: special_blob.to_vec(),
                }],
            },
        };
        let canonical_proto = ok(encode_note_v2_proto(&agreed_note), "canonical proto");
        assert_ne!(canonical_proto, raw_note_0);
        assert_ne!(canonical_proto, raw_note_1);
        let canonical_b64 = encode_b64(&canonical_proto);

        let expected_json = alloc::format!(
            "{{\"height\":\"{}\",\"block_id\":\"{}\",\"agreeing\":[0,1],\"has_more\":true,\"next_page_tokens\":{{\"0\":\"tok\\\"0\",\"1\":\"tok\\\\1\"}},\"notes\":[{{\"version\":1,\"origin_page\":\"{}\",\"name_first\":\"{}\",\"name_last\":\"{}\",\"assets\":\"{}\",\"note_data\":[{{\"key\":\"a\\\"b\\\\c\\n\\u0000\",\"blob_b64\":\"+/8=\"}}],\"proto_note_b64\":\"{}\"}}]}}",
            u64::MAX,
            block_id.to_base58(),
            u64::MAX,
            first.to_base58(),
            last.to_base58(),
            u64::MAX,
            canonical_b64,
        );
        assert_eq!(json, expected_json);
    }

    #[test]
    fn balance_round_enforces_multipage_cursor_pinning_and_all_session_refuses() {
        let first = mk_digest(70);
        let last_1 = mk_digest(71);
        let last_2 = mk_digest(72);
        let (lo_last, hi_last) = if last_1 < last_2 {
            (last_1, last_2)
        } else {
            (last_2, last_1)
        };
        let block_a = mk_digest(73);
        let block_b = mk_digest(74);

        let note_lo = pb_v1_note_bytes(10, first, lo_last, 100, &[], None);
        let note_hi = pb_v1_note_bytes(10, first, hi_last, 200, &[], None);

        // 1. Happy 2-page session + page_not_finalized + no_more_pages + round_incomplete usability.
        let p1_0 =
            pb_balance_response_frame(100, block_a, "p1-u0", &[(first, lo_last, note_lo.clone())]);
        let p1_1 =
            pb_balance_response_frame(100, block_a, "p1-u1", &[(first, lo_last, note_lo.clone())]);
        let p2_0 =
            pb_balance_response_frame(100, block_a, "", &[(first, hi_last, note_hi.clone())]);
        let p2_1 =
            pb_balance_response_frame(100, block_a, "", &[(first, hi_last, note_hi.clone())]);

        let mut sess = ok(VaneBalanceRound::new(&first.to_base58(), 2, 2, 2), "sess");
        // beginNextPage while CollectingPage -> page_not_finalized (round stays usable).
        assert_eq!(
            sess.begin_next_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::PageNotFinalized
            )))
        );
        ok(sess.push_frame(0, &p1_0, false), "p1 push 0");
        // Duplicate upstream refused; round stays usable.
        assert_eq!(
            sess.push_frame(0, &p1_0, false),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::DuplicateUpstreamReply
            )))
        );
        // Finalize before all upstreams report -> round_incomplete (round stays usable!).
        assert_eq!(
            sess.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::RoundIncomplete
            )))
        );
        ok(sess.push_frame(1, &p1_1, false), "p1 push 1");
        let j1 = ok(sess.finalize_page(), "p1 finalize");
        assert!(j1.contains("\"has_more\":true"));
        assert!(sess.replies_is_empty());
        // Pushing before beginNextPage -> round_already_finalized.
        assert_eq!(
            sess.push_frame(0, &p2_0, false),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::RoundAlreadyFinalized
            )))
        );

        ok(sess.begin_next_page(), "begin p2");
        ok(sess.push_frame(0, &p2_0, false), "p2 push 0");
        ok(sess.push_frame(1, &p2_1, false), "p2 push 1");
        let j2 = ok(sess.finalize_page(), "p2 finalize");
        assert!(j2.contains("\"has_more\":false,\"next_page_tokens\":{}"));
        assert_eq!(sess.phase(), BalancePhase::Complete);
        // beginNextPage after has_more == false -> no_more_pages.
        assert_eq!(
            sess.begin_next_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::NoMorePages
            )))
        );

        // 2. Snapshot cursor mismatch across pages (block_b != block_a).
        let mut snap = ok(VaneBalanceRound::new(&first.to_base58(), 2, 2, 2), "snap");
        ok(snap.push_frame(0, &p1_0, false), "push 0");
        ok(snap.push_frame(1, &p1_1, false), "push 1");
        ok(snap.finalize_page(), "fin p1");
        ok(snap.begin_next_page(), "next");
        let p2_bad_block =
            pb_balance_response_frame(100, block_b, "", &[(first, hi_last, note_hi.clone())]);
        ok(snap.push_frame(0, &p2_bad_block, false), "push 0");
        ok(snap.push_frame(1, &p2_bad_block, false), "push 1");
        assert_eq!(
            snap.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::SnapshotCursorMismatch
            )))
        );
        assert!(snap.replies_is_empty());
        assert_eq!(snap.phase(), BalancePhase::Complete);

        // 3. Non-monotonic note replay across pages -> cursor_progress_violation.
        let mut replay = ok(VaneBalanceRound::new(&first.to_base58(), 2, 2, 2), "replay");
        ok(replay.push_frame(0, &p1_0, false), "push 0");
        ok(replay.push_frame(1, &p1_1, false), "push 1");
        ok(replay.finalize_page(), "fin p1");
        ok(replay.begin_next_page(), "next");
        let p2_replay =
            pb_balance_response_frame(100, block_a, "", &[(first, lo_last, note_lo.clone())]);
        ok(replay.push_frame(0, &p2_replay, false), "push 0");
        ok(replay.push_frame(1, &p2_replay, false), "push 1");
        assert_eq!(
            replay.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::CursorProgressViolation
            )))
        );

        // 3b. Empty continuation page after has_more == true -> cursor_progress_violation
        //     (matches `nocket_core::reducer` `CursorGuard::Balance`).
        let mut empty_p2 = ok(
            VaneBalanceRound::new(&first.to_base58(), 2, 2, 2),
            "empty_p2",
        );
        ok(empty_p2.push_frame(0, &p1_0, false), "push 0");
        ok(empty_p2.push_frame(1, &p1_1, false), "push 1");
        ok(empty_p2.finalize_page(), "fin p1");
        ok(empty_p2.begin_next_page(), "next");
        let p2_empty = pb_balance_response_frame(100, block_a, "", &[]);
        ok(empty_p2.push_frame(0, &p2_empty, false), "push 0");
        ok(empty_p2.push_frame(1, &p2_empty, false), "push 1");
        assert_eq!(
            empty_p2.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::CursorProgressViolation
            )))
        );
        assert!(empty_p2.replies_is_empty());
        assert_eq!(empty_p2.phase(), BalancePhase::Complete);

        // 4. Wrong note.name.first -> expected_first_name_mismatch.
        let wrong_first = mk_digest(79);
        let wrong_note = pb_v1_note_bytes(10, wrong_first, lo_last, 100, &[], None);
        let wrong_frame =
            pb_balance_response_frame(100, block_a, "", &[(wrong_first, lo_last, wrong_note)]);
        let mut wrong_fn = ok(
            VaneBalanceRound::new(&first.to_base58(), 2, 2, 2),
            "wrong_fn",
        );
        ok(wrong_fn.push_frame(0, &wrong_frame, false), "push 0");
        ok(wrong_fn.push_frame(1, &wrong_frame, false), "push 1");
        assert_eq!(
            wrong_fn.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::ExpectedFirstNameMismatch
            )))
        );

        // 5. 2-of-3 fault tolerance + non-agreeing upstream refused on page 2.
        let mut three = ok(VaneBalanceRound::new(&first.to_base58(), 2, 3, 2), "three");
        ok(three.push_frame(0, &p1_0, false), "push 0");
        ok(three.push_frame(1, &p1_1, false), "push 1");
        ok(three.push_failure(2, true), "fail 2");
        let j_three = ok(three.finalize_page(), "fin p1");
        assert!(j_three.contains("\"agreeing\":[0,1]"));
        ok(three.begin_next_page(), "next");
        assert_eq!(
            three.push_frame(2, &p2_0, false),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::InvalidUpstreamId
            )))
        );

        // 6. Incomparable pagination (same height & block_id, nested page sizes).
        let p_nested_1 =
            pb_balance_response_frame(100, block_a, "more", &[(first, lo_last, note_lo.clone())]);
        let p_nested_2 = pb_balance_response_frame(
            100,
            block_a,
            "",
            &[(first, lo_last, note_lo), (first, hi_last, note_hi)],
        );
        let mut incomp = ok(VaneBalanceRound::new(&first.to_base58(), 2, 2, 2), "incomp");
        ok(incomp.push_frame(0, &p_nested_1, false), "push 0");
        ok(incomp.push_frame(1, &p_nested_2, false), "push 1");
        assert_eq!(
            incomp.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::IncomparablePagination
            )))
        );
        assert!(incomp.replies_is_empty());
        assert_eq!(incomp.phase(), BalancePhase::Complete);
    }

    #[test]
    fn balance_round_enforces_max_pages_max_notes_height_skew_and_divergence_cleanup() {
        let first = mk_digest(80);
        let block_a = mk_digest(81);

        // 0. Constructor refuses max_height_skew > MAX_WALLET_HEIGHT_SKEW.
        assert_eq!(
            VaneBalanceRound::new(&first.to_base58(), 2, 2, MAX_WALLET_HEIGHT_SKEW + 1).err(),
            Some(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::HeightSkewTooLarge
            )))
        );

        // 1. Concrete height skew arithmetic at max_height_skew = 2: 100 vs 102 -> height_skew;
        //    100 vs 103 -> quorum_not_met (and replies dropped on error finalize!).
        let f100 = pb_balance_response_frame(100, block_a, "", &[]);
        let f102 = pb_balance_response_frame(102, mk_digest(82), "", &[]);
        let f103 = pb_balance_response_frame(103, mk_digest(83), "", &[]);

        let mut skew_hit = ok(VaneBalanceRound::new(&first.to_base58(), 2, 2, 2), "skew");
        ok(skew_hit.push_frame(0, &f100, false), "push 0");
        ok(skew_hit.push_frame(1, &f102, false), "push 1");
        assert_eq!(
            skew_hit.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::HeightSkew
            )))
        );
        assert!(skew_hit.replies_is_empty());
        assert_eq!(skew_hit.phase(), BalancePhase::Complete);

        let mut skew_miss = ok(
            VaneBalanceRound::new(&first.to_base58(), 2, 2, 2),
            "skew_miss",
        );
        ok(skew_miss.push_frame(0, &f100, false), "push 0");
        ok(skew_miss.push_frame(1, &f103, false), "push 1");
        assert_eq!(
            skew_miss.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::QuorumNotMet
            )))
        );
        assert!(skew_miss.replies_is_empty());
        assert_eq!(skew_miss.phase(), BalancePhase::Complete);

        // 2. Hard divergence at same height drops replies and transitions to terminal Complete (`TC-08`).
        let f100_conflict = pb_balance_response_frame(100, mk_digest(84), "", &[]);
        let mut div = ok(VaneBalanceRound::new(&first.to_base58(), 2, 2, 2), "div");
        ok(div.push_frame(0, &f100, false), "push 0");
        ok(div.push_frame(1, &f100_conflict, false), "push 1");
        assert_eq!(
            div.finalize_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::Divergence
            )))
        );
        assert!(div.replies_is_empty());
        assert_eq!(div.phase(), BalancePhase::Complete);

        // 3. Cumulative pages_fetched > MAX_BALANCE_PAGES -> too_many_balance_pages.
        let mut page_cap = ok(
            VaneBalanceRound::new(&first.to_base58(), 1, 1, 2),
            "page_cap",
        );
        let mut last_digests: Vec<Digest> = (1u64..=(MAX_BALANCE_PAGES as u64 + 1))
            .map(|i| ok(Digest::from_belts([i, 0, 0, 0, 0]), "mono digest"))
            .collect();
        last_digests.sort();
        for (idx, last) in last_digests.iter().take(MAX_BALANCE_PAGES).enumerate() {
            if idx > 0 {
                ok(page_cap.begin_next_page(), "begin page");
            }
            let note = pb_v1_note_bytes(1, first, *last, 1, &[], None);
            let frame = pb_balance_response_frame(100, block_a, "next", &[(first, *last, note)]);
            ok(page_cap.push_frame(0, &frame, false), "push");
            ok(page_cap.finalize_page(), "fin");
        }
        assert_eq!(
            page_cap.begin_next_page(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::TooManyBalancePages
            )))
        );

        // 4. Cumulative total_notes > MAX_BALANCE_NOTES -> too_many_balance_notes (`TC-08`).
        //    21 pages of 1,000 notes = 21,000 > 20,000 (MAX_BALANCE_NOTES), each page <= MAX_NOTES_PER_PAGE.
        let mut note_cap = ok(
            VaneBalanceRound::new(&first.to_base58(), 1, 1, 2),
            "note_cap",
        );
        let per_page = 1_000usize;
        let pages_needed = (MAX_BALANCE_NOTES / per_page) + 1;
        assert!(pages_needed <= MAX_BALANCE_PAGES);
        for page_idx in 0..pages_needed {
            if page_idx > 0 {
                ok(note_cap.begin_next_page(), "begin note_cap page");
            }
            let mut entries = Vec::with_capacity(per_page);
            for item_idx in 0..per_page {
                let seq = (page_idx * per_page + item_idx + 1) as u64;
                // Keep [0, 0, 0, 0, seq] strictly increasing under Digest::Ord (lexicographic belts).
                let last = ok(Digest::from_belts([0, 0, 0, 0, seq]), "seq digest");
                let note = pb_v1_note_bytes(1, first, last, 1, &[], None);
                entries.push((first, last, note));
            }
            let frame = pb_balance_response_frame(100, block_a, "more", &entries);
            ok(note_cap.push_frame(0, &frame, false), "push note_cap");
            let res = note_cap.finalize_page();
            if page_idx + 1 < pages_needed {
                ok(res, "within note cap");
            } else {
                assert_eq!(
                    res,
                    Err(WalletVaneError::Round(RoundError::Own(
                        RoundOwnError::TooManyBalanceNotes
                    )))
                );
                assert!(note_cap.replies_is_empty());
                assert_eq!(note_cap.phase(), BalancePhase::Complete);
            }
        }
    }

    #[test]
    fn broadcast_round_summarizes_quorum_partial_operator_errors_and_completeness() {
        assert_eq!(
            VaneBroadcastRound::new(0, 2).err(),
            Some(WalletVaneError::Round(RoundError::Policy(
                KofNError::ZeroQuorum
            )))
        );

        // 1. 2-of-2 accepted.
        let ack = pb_send_tx_ack_frame();
        let mut ok_round = ok(VaneBroadcastRound::new(2, 2), "ok_round");
        ok(ok_round.push_frame(0, &ack, false), "push 0");
        // Finalize before upstream 1 reports -> round_incomplete (stays usable).
        assert_eq!(
            ok_round.finalize(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::RoundIncomplete
            )))
        );
        ok(ok_round.push_frame(1, &ack, false), "push 1");
        let ok_json = ok(ok_round.finalize(), "fin ok");
        assert!(ok_round.replies_is_empty());
        assert_eq!(
            ok_json,
            "{\"required_k\":2,\"accepted_count\":2,\"quorum_met\":true,\"accepted\":[0,1],\"failed\":[]}"
        );

        // 2. 1-of-2 partial with operator PokeFailed (code 4).
        let poke_failed = pb_error_status_frame(4, "rejected by kernel");
        let mut partial = ok(VaneBroadcastRound::new(2, 2), "partial");
        ok(partial.push_frame(0, &ack, false), "push 0");
        ok(partial.push_frame(1, &poke_failed, false), "push 1");
        let partial_json = ok(partial.finalize(), "fin partial");
        assert_eq!(
            partial_json,
            "{\"required_k\":2,\"accepted_count\":1,\"quorum_met\":false,\"accepted\":[0],\"failed\":[{\"upstream_id\":1,\"reason\":\"operator_error\",\"operator_code\":\"poke_failed\"}]}"
        );

        // 3. 0-of-2 timeout + transport.
        let mut fail_all = ok(VaneBroadcastRound::new(2, 2), "fail_all");
        ok(fail_all.push_failure(0, true), "timeout 0");
        ok(fail_all.push_failure(1, false), "transport 1");
        let fail_json = ok(fail_all.finalize(), "fin fail");
        assert_eq!(
            fail_json,
            "{\"required_k\":2,\"accepted_count\":0,\"quorum_met\":false,\"accepted\":[],\"failed\":[{\"upstream_id\":0,\"reason\":\"timeout\",\"operator_code\":null},{\"upstream_id\":1,\"reason\":\"transport\",\"operator_code\":null}]}"
        );
    }

    #[test]
    fn tx_accepted_round_covers_quorum_propagation_skew_quorum_not_met_and_incomplete() {
        let f_true = pb_tx_accepted_frame(true);
        let f_false = pb_tx_accepted_frame(false);

        // 1. 2-of-2 true.
        let mut yes = ok(VaneTxAcceptedRound::new(2, 2), "yes");
        ok(yes.push_frame(0, &f_true, false), "push 0");
        assert_eq!(
            yes.finalize(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::RoundIncomplete
            )))
        );
        ok(yes.push_frame(1, &f_true, false), "push 1");
        assert_eq!(
            ok(yes.finalize(), "fin yes"),
            "{\"accepted\":true,\"agreeing\":[0,1]}"
        );
        assert!(yes.replies_is_empty());

        // 2. 2-of-2 false.
        let mut no = ok(VaneTxAcceptedRound::new(2, 2), "no");
        ok(no.push_frame(0, &f_false, false), "push 0");
        ok(no.push_frame(1, &f_false, false), "push 1");
        assert_eq!(
            ok(no.finalize(), "fin no"),
            "{\"accepted\":false,\"agreeing\":[0,1]}"
        );

        // 3. Split true/false -> propagation_skew (replies dropped).
        let mut split = ok(VaneTxAcceptedRound::new(2, 2), "split");
        ok(split.push_frame(0, &f_true, false), "push 0");
        ok(split.push_frame(1, &f_false, false), "push 1");
        assert_eq!(
            split.finalize(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::PropagationSkew
            )))
        );
        assert!(split.replies_is_empty());

        // 4. 1 ok + 1 timeout on 2-of-2 -> quorum_not_met.
        let mut qnm = ok(VaneTxAcceptedRound::new(2, 2), "qnm");
        ok(qnm.push_frame(0, &f_true, false), "push 0");
        ok(qnm.push_failure(1, true), "fail 1");
        assert_eq!(
            qnm.finalize(),
            Err(WalletVaneError::Round(RoundError::Own(
                RoundOwnError::QuorumNotMet
            )))
        );
    }
}
