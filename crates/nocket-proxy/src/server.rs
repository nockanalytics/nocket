//! Local loopback-only verifying gRPC server (`nocket serve`).
//!
//! Serves ONLY the 7 allowlisted `nockchain.public.v2` unary RPCs (`NockchainService` +
//! `NockchainBlockService`) backed by [`VaneDriver`] (`nocket-core` reducer) and strict
//! field-for-field domain re-encoding ([`crate::reencode`]).
//!
//! Security & architecture invariants:
//! - Zero verification logic, zero quorum logic, and zero session-epoch storage in this module.
//! - Zero raw-bytes passthrough from upstreams.
//! - Zero gRPC compression (`tonic` `default-features = false` at workspace level).
//! - Single process-wide concurrency semaphore bounded strictly below `MAX_IN_FLIGHT_REQUESTS`.
//! - Exhaustive `DriverError -> tonic::Status` mapping (zero wildcard catch-all buckets).

use std::future::Future;
use std::sync::Arc;

use nocket_core::reducer::{PageCursorId, QueryFailure, ReducerError, MAX_RAW_TX_BYTES};
use nocket_core::rpc::{
    BlockSelector, Identity, SchnorrPubkey, MAX_BLOCKS_PER_PAGE, MAX_NOTES_PER_PAGE,
    MAX_PAGE_TOKEN_BYTES, MAX_RPC_REPLY_BYTES,
};
use nocket_core::Digest;
use nocket_proto::common::v1 as pb_v1;
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use nocket_proto::public::v2::nockchain_service_server::{
    NockchainService, NockchainServiceServer,
};
use prost::Message as _;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use crate::config::MAX_CONCURRENT_SERVER_RPCS;
use crate::driver::{DriverError, VaneDriver};
use crate::reencode::{
    encode_balance_response, encode_block_details_response, encode_blocks_response,
    encode_send_tx_ack, encode_tx_accepted_response, encode_tx_block_response,
    encode_tx_details_response, ReencodeError,
};
use crate::transport::MAX_RPC_REQUEST_BYTES;

const CURSOR_PREFIX: &str = "nkt1:";
const CURSOR_EPOCH_HEX_LEN: usize = 16;
const CURSOR_MAX_ID_DEC_LEN: usize = 20;

/// Maximum byte width of a local client pagination cursor (`nkt1:<16-hex>:<u64>`).
pub const MAX_CLIENT_CURSOR_BYTES: usize =
    CURSOR_PREFIX.len() + CURSOR_EPOCH_HEX_LEN + 1 + CURSOR_MAX_ID_DEC_LEN;

const _: () = assert!(MAX_CLIENT_CURSOR_BYTES <= MAX_PAGE_TOKEN_BYTES);

/// Encode a kernel [`PageCursorId`] bound to `session_epoch` into a canonical local client token.
pub fn encode_client_cursor(session_epoch: u64, id: PageCursorId) -> String {
    let mut out = String::with_capacity(MAX_CLIENT_CURSOR_BYTES);
    use std::fmt::Write as _;
    let _ = write!(out, "{CURSOR_PREFIX}{session_epoch:016x}:{}", id.0);
    out
}

/// Strictly decode a local client `page_token` against `session_epoch`.
///
/// - `""` -> `Ok(None)` (first page).
/// - `"nkt1:<16 lowercase hex matching epoch>:<canonical nonzero u64>"` -> `Ok(Some(PageCursorId))`.
/// - Everything else -> `Err(Status::invalid_argument)`.
pub fn decode_client_cursor(session_epoch: u64, raw: &str) -> Result<Option<PageCursorId>, Status> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > MAX_CLIENT_CURSOR_BYTES {
        return Err(Status::invalid_argument("invalid or expired page_token"));
    }
    let Some(rest) = raw.strip_prefix(CURSOR_PREFIX) else {
        return Err(Status::invalid_argument("invalid or expired page_token"));
    };
    let Some((epoch_hex, id_str)) = rest.split_once(':') else {
        return Err(Status::invalid_argument("invalid or expired page_token"));
    };
    if epoch_hex.len() != CURSOR_EPOCH_HEX_LEN
        || !epoch_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Status::invalid_argument("invalid or expired page_token"));
    }
    let parsed_epoch = u64::from_str_radix(epoch_hex, 16)
        .map_err(|_| Status::invalid_argument("invalid or expired page_token"))?;
    if parsed_epoch != session_epoch {
        return Err(Status::invalid_argument("invalid or expired page_token"));
    }
    if id_str.is_empty() || !id_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Status::invalid_argument("invalid or expired page_token"));
    }
    let id = id_str
        .parse::<u64>()
        .map_err(|_| Status::invalid_argument("invalid or expired page_token"))?;
    if id == 0 || id.to_string() != id_str {
        return Err(Status::invalid_argument("invalid or expired page_token"));
    }
    Ok(Some(PageCursorId(id)))
}

fn parse_pb_hash(hash: Option<pb_v1::Hash>, field: &'static str) -> Result<Digest, Status> {
    let h = hash.ok_or_else(|| Status::invalid_argument(format!("missing {field}")))?;
    let belts = [
        h.belt_1
            .ok_or_else(|| Status::invalid_argument(format!("missing {field}.belt_1")))?
            .value,
        h.belt_2
            .ok_or_else(|| Status::invalid_argument(format!("missing {field}.belt_2")))?
            .value,
        h.belt_3
            .ok_or_else(|| Status::invalid_argument(format!("missing {field}.belt_3")))?
            .value,
        h.belt_4
            .ok_or_else(|| Status::invalid_argument(format!("missing {field}.belt_4")))?
            .value,
        h.belt_5
            .ok_or_else(|| Status::invalid_argument(format!("missing {field}.belt_5")))?
            .value,
    ];
    Digest::from_belts(belts)
        .map_err(|_| Status::invalid_argument(format!("invalid {field} digest belt")))
}

fn parse_base58_hash(
    hash: Option<pb_v1::Base58Hash>,
    field: &'static str,
) -> Result<Digest, Status> {
    let h = hash.ok_or_else(|| Status::invalid_argument(format!("missing {field}")))?;
    Digest::from_base58(&h.hash)
        .map_err(|_| Status::invalid_argument(format!("invalid base58 {field}")))
}

fn parse_page_request(
    page: Option<pb_v1::PageRequest>,
    max_items: usize,
    session_epoch: u64,
) -> Result<(u32, u64, Option<PageCursorId>), Status> {
    let Some(req) = page else {
        return Ok((0, 0, None));
    };
    if usize::try_from(req.client_page_items_limit).map_or(true, |lim| lim > max_items) {
        return Err(Status::invalid_argument(
            "client_page_items_limit exceeds maximum allowed",
        ));
    }
    if req.max_bytes > MAX_RPC_REPLY_BYTES as u64 {
        return Err(Status::invalid_argument(
            "max_bytes exceeds MAX_RPC_REPLY_BYTES",
        ));
    }
    let cursor = decode_client_cursor(session_epoch, &req.page_token)?;
    Ok((req.client_page_items_limit, req.max_bytes, cursor))
}

/// Strictly exhaustive, redacted `DriverError -> tonic::Status` mapping (zero wildcard arms).
pub fn driver_error_to_status(err: DriverError) -> Status {
    let msg = err.to_string();
    match err {
        DriverError::Divergence(_) => Status::data_loss(msg),
        DriverError::HeightSkew(_)
        | DriverError::PropagationSkew(_)
        | DriverError::QuorumNotMet(_)
        | DriverError::BroadcastQuorumNotMet { .. } => Status::unavailable(msg),
        DriverError::QueryFailed(reason) => match reason {
            QueryFailure::UnknownCursor(_)
            | QueryFailure::CursorKindMismatch(_)
            | QueryFailure::CursorSelectorMismatch(_) => Status::invalid_argument(msg),
            QueryFailure::SnapshotCursorMismatch { .. }
            | QueryFailure::CursorProgressViolation(_) => Status::aborted(msg),
        },
        DriverError::ReducerRejected(reason) => match reason {
            ReducerError::TooManyInFlightRequests => Status::resource_exhausted(msg),
            ReducerError::WatchlistTooLarge
            | ReducerError::InvalidIdentity(_)
            | ReducerError::InvalidFilterRange { .. }
            | ReducerError::InvalidRawTxBytes
            | ReducerError::PayloadTooLarge
            | ReducerError::TooManyPackHeaders => Status::invalid_argument(msg),
            ReducerError::DuplicateRequestId(_)
            | ReducerError::UnknownRequestId(_)
            | ReducerError::UnexpectedEventForRequest(_)
            | ReducerError::UnexpectedUpstream { .. }
            | ReducerError::DuplicateUpstreamReply { .. }
            | ReducerError::RpcKindMismatch { .. }
            | ReducerError::UnverifiedFilterHeight(_)
            | ReducerError::DisconnectedProofPack
            | ReducerError::HeaderConflictWithVerifiedCache { .. } => Status::internal(msg),
        },
        DriverError::ProofPackRejected(_)
        | DriverError::TooManyBalancePages { .. }
        | DriverError::TooManyBalanceNotes { .. }
        | DriverError::UnexpectedOutcome => Status::internal(msg),
    }
}

fn reencode_error_to_status(err: ReencodeError) -> Status {
    Status::internal(format!("failed to encode verified domain response: {err}"))
}

/// Thin verifying gRPC server implementing `NockchainService` and `NockchainBlockService`.
#[derive(Clone)]
pub struct VerifyingProxyServer {
    driver: Arc<VaneDriver>,
    concurrency: Arc<Semaphore>,
}

impl VerifyingProxyServer {
    /// Wrap a shared [`VaneDriver`] with a single process-wide concurrency gate.
    pub fn new(driver: Arc<VaneDriver>) -> Self {
        Self {
            driver,
            concurrency: Arc::new(Semaphore::new(MAX_CONCURRENT_SERVER_RPCS)),
        }
    }

    pub fn driver(&self) -> &Arc<VaneDriver> {
        &self.driver
    }

    fn acquire_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, Status> {
        self.concurrency
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("proxy concurrency limit reached"))
    }

    /// Serve `NockchainService` and `NockchainBlockService` on an already-bound loopback
    /// `TcpListener` until `shutdown` resolves.
    pub async fn serve_with_incoming_shutdown<F>(
        self,
        listener: TcpListener,
        shutdown: F,
    ) -> Result<(), tonic::transport::Error>
    where
        F: Future<Output = ()>,
    {
        let nockchain_svc = NockchainServiceServer::new(self.clone())
            .max_decoding_message_size(MAX_RPC_REQUEST_BYTES)
            .max_encoding_message_size(MAX_RPC_REPLY_BYTES);
        let block_svc = NockchainBlockServiceServer::new(self)
            .max_decoding_message_size(MAX_RPC_REQUEST_BYTES)
            .max_encoding_message_size(MAX_RPC_REPLY_BYTES);

        Server::builder()
            .add_service(nockchain_svc)
            .add_service(block_svc)
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
            .await
    }
}

#[tonic::async_trait]
impl NockchainService for VerifyingProxyServer {
    async fn wallet_get_balance(
        &self,
        request: Request<pb_pub::WalletGetBalanceRequest>,
    ) -> Result<Response<pb_pub::WalletGetBalanceResponse>, Status> {
        let _permit = self.acquire_permit()?;
        let req = request.into_inner();

        let selector = match req.selector {
            Some(pb_pub::wallet_get_balance_request::Selector::Address(pk)) => {
                let parsed = SchnorrPubkey::from_base58(&pk.key)
                    .map_err(|_| Status::invalid_argument("invalid base58 wallet address"))?;
                Identity::LegacyPubkey(parsed)
            }
            Some(pb_pub::wallet_get_balance_request::Selector::FirstName(h)) => {
                let parsed = Digest::from_base58(&h.hash)
                    .map_err(|_| Status::invalid_argument("invalid base58 first_name"))?;
                Identity::FirstName(parsed)
            }
            None => return Err(Status::invalid_argument("missing balance selector")),
        };

        let session_epoch = self.driver.session_epoch();
        let (limit, max_bytes, cursor) =
            parse_page_request(req.page, MAX_NOTES_PER_PAGE, session_epoch)?;

        let (qv, next_cursor) = self
            .driver
            .balance_page(selector, limit, max_bytes, cursor)
            .await
            .map_err(driver_error_to_status)?;

        let next_token = match next_cursor {
            Some(cid) => encode_client_cursor(session_epoch, cid),
            None => String::new(),
        };
        let resp =
            encode_balance_response(&qv.value, next_token).map_err(reencode_error_to_status)?;
        Ok(Response::new(resp))
    }

    async fn wallet_send_transaction(
        &self,
        request: Request<pb_pub::WalletSendTransactionRequest>,
    ) -> Result<Response<pb_pub::WalletSendTransactionResponse>, Status> {
        let _permit = self.acquire_permit()?;
        let req = request.into_inner();

        let tx_id = parse_pb_hash(req.tx_id, "tx_id")?;
        let raw_tx = req
            .raw_tx
            .ok_or_else(|| Status::invalid_argument("missing raw_tx"))?;
        if raw_tx.version.is_none() {
            return Err(Status::invalid_argument("missing raw_tx.version"));
        }
        if raw_tx.spends.is_empty() {
            return Err(Status::invalid_argument("raw_tx.spends must be non-empty"));
        }
        let raw_tx_id = parse_pb_hash(raw_tx.id, "raw_tx.id")?;
        if raw_tx_id != tx_id {
            return Err(Status::invalid_argument("tx_id does not match raw_tx.id"));
        }

        let raw_tx_bytes = raw_tx.encode_to_vec();
        if raw_tx_bytes.is_empty() || raw_tx_bytes.len() > MAX_RAW_TX_BYTES {
            return Err(Status::invalid_argument("raw_tx exceeds MAX_RAW_TX_BYTES"));
        }

        let _summary = self
            .driver
            .broadcast(tx_id, raw_tx_bytes)
            .await
            .map_err(driver_error_to_status)?;
        Ok(Response::new(encode_send_tx_ack()))
    }

    async fn transaction_accepted(
        &self,
        request: Request<pb_pub::TransactionAcceptedRequest>,
    ) -> Result<Response<pb_pub::TransactionAcceptedResponse>, Status> {
        let _permit = self.acquire_permit()?;
        let tx_id = parse_base58_hash(request.into_inner().tx_id, "tx_id")?;

        let qv = self
            .driver
            .tx_accepted(tx_id)
            .await
            .map_err(driver_error_to_status)?;
        Ok(Response::new(encode_tx_accepted_response(qv.value)))
    }
}

#[tonic::async_trait]
impl NockchainBlockService for VerifyingProxyServer {
    async fn get_blocks(
        &self,
        request: Request<pb_pub::GetBlocksRequest>,
    ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
        let _permit = self.acquire_permit()?;
        let req = request.into_inner();

        let session_epoch = self.driver.session_epoch();
        let (limit, max_bytes, cursor) =
            parse_page_request(req.page, MAX_BLOCKS_PER_PAGE, session_epoch)?;

        let (qv, next_cursor) = self
            .driver
            .blocks_page(limit, max_bytes, cursor)
            .await
            .map_err(driver_error_to_status)?;

        let next_token = match next_cursor {
            Some(cid) => encode_client_cursor(session_epoch, cid),
            None => String::new(),
        };
        let resp =
            encode_blocks_response(&qv.value, next_token).map_err(reencode_error_to_status)?;
        Ok(Response::new(resp))
    }

    async fn get_block_details(
        &self,
        request: Request<pb_pub::GetBlockDetailsRequest>,
    ) -> Result<Response<pb_pub::GetBlockDetailsResponse>, Status> {
        let _permit = self.acquire_permit()?;
        let selector = match request.into_inner().selector {
            Some(pb_pub::get_block_details_request::Selector::Height(h)) => {
                BlockSelector::Height(h)
            }
            Some(pb_pub::get_block_details_request::Selector::BlockId(b)) => {
                let d = Digest::from_base58(&b.hash)
                    .map_err(|_| Status::invalid_argument("invalid base58 block_id"))?;
                BlockSelector::BlockId(d)
            }
            None => return Err(Status::invalid_argument("missing block selector")),
        };

        let qv = self
            .driver
            .block(selector)
            .await
            .map_err(driver_error_to_status)?;
        let resp = encode_block_details_response(&qv.value, qv.agreed_raw_page_bytes)
            .map_err(reencode_error_to_status)?;
        Ok(Response::new(resp))
    }

    async fn get_transaction_block(
        &self,
        request: Request<pb_pub::GetTransactionBlockRequest>,
    ) -> Result<Response<pb_pub::GetTransactionBlockResponse>, Status> {
        let _permit = self.acquire_permit()?;
        let tx_id = parse_base58_hash(request.into_inner().tx_id, "tx_id")?;

        let qv = self
            .driver
            .tx_block(tx_id)
            .await
            .map_err(driver_error_to_status)?;
        Ok(Response::new(encode_tx_block_response(&qv.value)))
    }

    async fn get_transaction_details(
        &self,
        request: Request<pb_pub::GetTransactionDetailsRequest>,
    ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
        let _permit = self.acquire_permit()?;
        let tx_id = parse_base58_hash(request.into_inner().tx_id, "tx_id")?;

        let qv = self
            .driver
            .tx(tx_id)
            .await
            .map_err(driver_error_to_status)?;
        let resp = encode_tx_details_response(&qv.value).map_err(reencode_error_to_status)?;
        Ok(Response::new(resp))
    }
}

#[cfg(test)]
mod tests {
    use tonic::Code;

    use super::*;

    #[test]
    fn canonical_client_cursor_codec_accepts_exact_and_rejects_malformed_or_wrong_epoch() {
        assert_eq!(decode_client_cursor(1, "").ok(), Some(None));

        let tok_e1 = encode_client_cursor(1, PageCursorId(42));
        assert_eq!(tok_e1, "nkt1:0000000000000001:42");
        assert!(tok_e1.len() <= MAX_CLIENT_CURSOR_BYTES);
        assert_eq!(
            decode_client_cursor(1, &tok_e1).ok(),
            Some(Some(PageCursorId(42)))
        );

        let tok_max = encode_client_cursor(u64::MAX, PageCursorId(u64::MAX));
        assert_eq!(tok_max.len(), MAX_CLIENT_CURSOR_BYTES);
        assert_eq!(
            decode_client_cursor(u64::MAX, &tok_max).ok(),
            Some(Some(PageCursorId(u64::MAX)))
        );

        // Wrong epoch (session 1 token presented to session 2)
        let err_epoch = match decode_client_cursor(2, &tok_e1) {
            Ok(v) => panic!("wrong epoch must be refused, got {v:?}"),
            Err(s) => s,
        };
        assert_eq!(err_epoch.code(), Code::InvalidArgument);

        // Uppercase hex, leading zeros, plus sign, zero id, oversized
        for bad in [
            "nkt1:000000000000000A:1",
            "nkt1:0000000000000001:01",
            "nkt1:0000000000000001:+1",
            "nkt1:0000000000000001:0",
            "nkt1:0000000000000001:",
            "nkt2:0000000000000001:1",
            "nkt1:0000000000000001:18446744073709551616",
            "nkt1:0000000000000001:123456789012345678901",
        ] {
            let status = match decode_client_cursor(1, bad) {
                Ok(v) => panic!("bad cursor {bad:?} must fail, got {v:?}"),
                Err(s) => s,
            };
            assert_eq!(status.code(), Code::InvalidArgument);
        }
    }
}
