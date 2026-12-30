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
use crate::privacy::{
    BalanceCoverPlan, CoveredBalanceError, PrivacyConfig, PrivacyConfigError, PrivacyCoordinator,
    PrivacyRuntimeError,
};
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
            | ReducerError::TooManyPackHeaders
            | ReducerError::InvalidCheckpoint(_) => Status::invalid_argument(msg),
            ReducerError::DuplicateRequestId(_)
            | ReducerError::UnknownRequestId(_)
            | ReducerError::UnexpectedEventForRequest(_)
            | ReducerError::UnexpectedUpstream { .. }
            | ReducerError::DuplicateUpstreamReply { .. }
            | ReducerError::RpcKindMismatch { .. }
            | ReducerError::UnverifiedFilterHeight(_)
            | ReducerError::DisconnectedProofPack
            | ReducerError::HeaderConflictWithVerifiedCache { .. }
            | ReducerError::CheckpointAlreadyPinned { .. }
            | ReducerError::CheckpointConflict(_) => Status::internal(msg),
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

fn privacy_runtime_error_to_status(err: PrivacyRuntimeError) -> Status {
    let msg = err.to_string();
    match err {
        PrivacyRuntimeError::PoolUnavailable | PrivacyRuntimeError::EntropyUnavailable => {
            Status::unavailable(msg)
        }
        PrivacyRuntimeError::WaiterLimitReached => Status::resource_exhausted(msg),
    }
}

#[derive(Clone)]
enum Privacy {
    Disabled,
    Active(Arc<PrivacyCoordinator>),
}

/// Thin verifying gRPC server implementing `NockchainService` and `NockchainBlockService`.
#[derive(Clone)]
pub struct VerifyingProxyServer {
    driver: Arc<VaneDriver>,
    concurrency: Arc<Semaphore>,
    privacy: Privacy,
}

impl VerifyingProxyServer {
    /// Wrap a shared [`VaneDriver`] with a single process-wide concurrency gate and privacy
    /// disabled (backwards-compatible default for programmatic callers and tests).
    pub fn new(driver: Arc<VaneDriver>) -> Self {
        Self {
            driver,
            concurrency: Arc::new(Semaphore::new(MAX_CONCURRENT_SERVER_RPCS)),
            privacy: Privacy::Disabled,
        }
    }

    /// Wrap a shared [`VaneDriver`] with a validated [`PrivacyConfig`].
    pub fn with_privacy(
        driver: Arc<VaneDriver>,
        config: PrivacyConfig,
    ) -> Result<Self, PrivacyConfigError> {
        let privacy = match PrivacyCoordinator::from_config_for_driver(&driver, &config)? {
            None => Privacy::Disabled,
            Some(coord) => Privacy::Active(Arc::new(coord)),
        };
        Ok(Self {
            driver,
            concurrency: Arc::new(Semaphore::new(MAX_CONCURRENT_SERVER_RPCS)),
            privacy,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_privacy_coordinator(
        driver: Arc<VaneDriver>,
        coordinator: Arc<PrivacyCoordinator>,
    ) -> Self {
        Self {
            driver,
            concurrency: Arc::new(Semaphore::new(MAX_CONCURRENT_SERVER_RPCS)),
            privacy: Privacy::Active(coordinator),
        }
    }

    /// Trigger non-blocking background warmup of asymmetric privacy decoy pools (no-op when
    /// privacy is disabled or using a static decoy pool).
    pub fn warm_privacy_pools(&self) {
        if let Privacy::Active(coord) = &self.privacy {
            coord.trigger_warmup();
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

        let (qv, next_cursor) = match &self.privacy {
            Privacy::Disabled => {
                let _permit = self.acquire_permit()?;
                self.driver
                    .balance_page(selector, limit, max_bytes, cursor)
                    .await
                    .map_err(driver_error_to_status)?
            }
            Privacy::Active(coord) => {
                let Identity::FirstName(real) = selector else {
                    return Err(Status::failed_precondition(
                        "privacy mode supports v1 first_name queries only; pass --privacy-decoys 0 for legacy v0 addresses",
                    ));
                };

                if cursor.is_some() {
                    let _permit = self.acquire_permit()?;
                    let delay = coord
                        .jitter_delay()
                        .map_err(privacy_runtime_error_to_status)?;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    self.driver
                        .balance_page(selector, limit, max_bytes, cursor)
                        .await
                        .map_err(driver_error_to_status)?
                } else {
                    let cohorts = match coord.plan_balance_cover(real).await {
                        BalanceCoverPlan::Covered(c) => c,
                        BalanceCoverPlan::Unavailable(err) => {
                            return Err(privacy_runtime_error_to_status(err));
                        }
                    };
                    let _permit = self.acquire_permit()?;
                    coord
                        .execute_covered_balance(&self.driver, real, limit, max_bytes, &cohorts)
                        .await
                        .map_err(|err| match err {
                            CoveredBalanceError::Privacy(p) => privacy_runtime_error_to_status(p),
                            CoveredBalanceError::Driver(d) => driver_error_to_status(d),
                        })?
                }
            }
        };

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
    use std::time::Duration;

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

    #[derive(Clone)]
    struct FixedSeedRng(Arc<std::sync::Mutex<u64>>);

    impl FixedSeedRng {
        fn new(seed: u64) -> Self {
            Self(Arc::new(std::sync::Mutex::new(seed)))
        }
    }

    impl crate::privacy::RngSource for FixedSeedRng {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), crate::privacy::EntropyError> {
            let mut st = match self.0.lock() {
                Ok(g) => g,
                Err(_) => return Err(crate::privacy::EntropyError),
            };
            let mut offset = 0usize;
            while offset < dest.len() {
                *st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = *st;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                let take = (dest.len() - offset).min(8);
                dest[offset..offset + take].copy_from_slice(&bytes[..take]);
                offset += take;
            }
            Ok(())
        }
    }

    /// Returns `12` (`>= threshold` for bounds `2, 3, 4` and `12 % k == 0` for `k in {2, 3, 4}`),
    /// deterministically pinning `real_pos == 0` without tripping rejection sampling on `0 < threshold`.
    struct PinSlotZeroRng;

    impl crate::privacy::RngSource for PinSlotZeroRng {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), crate::privacy::EntropyError> {
            let bytes = 12u64.to_le_bytes();
            for (idx, b) in dest.iter_mut().enumerate() {
                *b = bytes[idx % 8];
            }
            Ok(())
        }
    }

    fn test_digest(seed: u64) -> Digest {
        match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
            Ok(v) => v,
            Err(e) => panic!("digest: {e:?}"),
        }
    }

    fn test_v1_entry(
        first: Digest,
        last: Digest,
        assets: u64,
    ) -> nocket_proto::common::v2::BalanceEntry {
        use crate::reencode::encode_hash;
        use nocket_proto::common::{v1, v2};
        let name = v1::Name {
            first: Some(encode_hash(first)),
            last: Some(encode_hash(last)),
        };
        v2::BalanceEntry {
            name: Some(name),
            note: Some(v2::Note {
                note_version: Some(v2::note::NoteVersion::V1(v2::NoteV1 {
                    version: Some(v1::NoteVersion { value: 1 }),
                    origin_page: Some(v1::BlockHeight { value: 1 }),
                    name: Some(name),
                    note_data: Some(v2::NoteData {
                        entries: vec![v2::NoteDataEntry {
                            key: "k".to_owned(),
                            blob: vec![1],
                        }],
                    }),
                    assets: Some(v1::Nicks { value: assets }),
                })),
            }),
        }
    }

    #[derive(Clone)]
    struct InCrateMockState {
        real: Digest,
        real_assets: u64,
        decoy_delay: Duration,
        completed_decoys: Arc<std::sync::atomic::AtomicUsize>,
        arrival_order: Arc<std::sync::Mutex<Vec<Digest>>>,
        park_blocks: Option<Arc<tokio::sync::Notify>>,
        blocks_arrived: Arc<std::sync::atomic::AtomicUsize>,
        block_lock_base: u64,
        residue_mod: u64,
        residue_rem: u64,
    }

    #[derive(Clone)]
    struct InCrateMock(Arc<InCrateMockState>);

    #[tonic::async_trait]
    impl NockchainService for InCrateMock {
        async fn wallet_get_balance(
            &self,
            request: Request<pb_pub::WalletGetBalanceRequest>,
        ) -> Result<Response<pb_pub::WalletGetBalanceResponse>, Status> {
            use crate::reencode::encode_hash;
            use nocket_proto::common::{v1, v2};
            let first = match request.into_inner().selector {
                Some(pb_pub::wallet_get_balance_request::Selector::FirstName(h)) => {
                    Digest::from_base58(&h.hash).map_err(|_| Status::invalid_argument("bad"))?
                }
                _ => return Err(Status::invalid_argument("missing")),
            };
            let is_real = first == self.0.real;
            if !is_real && !self.0.decoy_delay.is_zero() {
                tokio::time::sleep(self.0.decoy_delay).await;
            }
            if let Ok(mut g) = self.0.arrival_order.lock() {
                g.push(first);
            }
            if !is_real {
                self.0
                    .completed_decoys
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let assets = if is_real { self.0.real_assets } else { 5_000 };
            Ok(Response::new(pb_pub::WalletGetBalanceResponse {
                result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                    v2::Balance {
                        notes: vec![test_v1_entry(first, test_digest(9_900), assets)],
                        height: Some(v1::BlockHeight { value: 20 }),
                        block_id: Some(encode_hash(test_digest(20_020))),
                        page: Some(v1::PageResponse {
                            next_page_token: String::new(),
                        }),
                    },
                )),
            }))
        }

        async fn wallet_send_transaction(
            &self,
            _request: Request<pb_pub::WalletSendTransactionRequest>,
        ) -> Result<Response<pb_pub::WalletSendTransactionResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn transaction_accepted(
            &self,
            _request: Request<pb_pub::TransactionAcceptedRequest>,
        ) -> Result<Response<pb_pub::TransactionAcceptedResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    #[tonic::async_trait]
    impl NockchainBlockService for InCrateMock {
        async fn get_blocks(
            &self,
            _request: Request<pb_pub::GetBlocksRequest>,
        ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
            use crate::reencode::encode_hash;
            use nocket_proto::common::v1;
            self.0
                .blocks_arrived
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(gate) = &self.0.park_blocks {
                gate.notified().await;
            }
            Ok(Response::new(pb_pub::GetBlocksResponse {
                result: Some(pb_pub::get_blocks_response::Result::Blocks(
                    pb_pub::BlocksData {
                        blocks: vec![pb_pub::BlockEntry {
                            block_id: Some(encode_hash(test_digest(20_020))),
                            height: 20,
                            parent: Some(encode_hash(test_digest(20_019))),
                            timestamp: 1_750_000_000,
                            tx_ids: Vec::new(),
                        }],
                        current_height: 20,
                        page: Some(v1::PageResponse {
                            next_page_token: String::new(),
                        }),
                    },
                )),
            }))
        }

        async fn get_block_details(
            &self,
            request: Request<pb_pub::GetBlockDetailsRequest>,
        ) -> Result<Response<pb_pub::GetBlockDetailsResponse>, Status> {
            use crate::reencode::encode_hash;
            use nocket_proto::common::v1;
            let height = match request.into_inner().selector {
                Some(pb_pub::get_block_details_request::Selector::Height(h)) => h,
                _ => return Err(Status::invalid_argument("height")),
            };
            if height % self.0.residue_mod != self.0.residue_rem {
                return Err(Status::not_found("wrong residue"));
            }
            let lock = test_digest(self.0.block_lock_base + height);
            let raw_num = vec![100u8];
            Ok(Response::new(pb_pub::GetBlockDetailsResponse {
                result: Some(pb_pub::get_block_details_response::Result::Details(
                    pb_pub::BlockDetails {
                        block_id: Some(encode_hash(test_digest(20_000 + height))),
                        height,
                        parent: Some(encode_hash(test_digest(20_000 + height.saturating_sub(1)))),
                        pow: Some(pb_pub::ProofOfWork {
                            present: false,
                            raw_proof: None,
                        }),
                        timestamp: 1_750_000_000 + height,
                        epoch_counter: 1,
                        target: Some(pb_pub::BigNum {
                            display: "100".to_owned(),
                            raw_bytes: raw_num.clone(),
                            hex: "0x64".to_owned(),
                        }),
                        accumulated_work: Some(pb_pub::BigNum {
                            display: "100".to_owned(),
                            raw_bytes: raw_num,
                            hex: "0x64".to_owned(),
                        }),
                        tx_ids: Vec::new(),
                        coinbase: Some(pb_pub::CoinbaseSplit {
                            version: Some(pb_pub::coinbase_split::Version::V1(
                                pb_pub::CoinbaseSplitV1 {
                                    entries: vec![pb_pub::CoinbaseSplitV1Entry {
                                        lock_hash: Some(v1::Base58Hash {
                                            hash: lock.to_base58(),
                                        }),
                                        amount: Some(v1::Nicks { value: 5_000 }),
                                    }],
                                },
                            )),
                        }),
                        msg: Some(pb_pub::PageMsg {
                            raw: Vec::new(),
                            decoded: String::new(),
                        }),
                        tx_count: 0,
                        has_pow: false,
                        version: 1,
                        raw_page_bytes: None,
                    },
                )),
            }))
        }

        async fn get_transaction_block(
            &self,
            _request: Request<pb_pub::GetTransactionBlockRequest>,
        ) -> Result<Response<pb_pub::GetTransactionBlockResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn get_transaction_details(
            &self,
            _request: Request<pb_pub::GetTransactionDetailsRequest>,
        ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    async fn spawn_in_crate_mock(
        state: Arc<InCrateMockState>,
    ) -> (
        String,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind: {e}"),
        };
        let addr = match listener.local_addr() {
            Ok(a) => format!("http://{a}"),
            Err(e) => panic!("addr: {e}"),
        };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let svc = InCrateMock(state);
        let handle = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(NockchainServiceServer::new(svc.clone()))
                .add_service(NockchainBlockServiceServer::new(svc))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = rx.await;
                })
                .await;
        });
        (addr, tx, handle)
    }

    #[tokio::test]
    async fn pinned_real_at_slot_zero_completes_all_delayed_decoys_before_return_on_ok_and_divergence(
    ) {
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let real = test_digest(1_000);
        let pool: Vec<Digest> = (2_000..2_008).map(test_digest).collect();
        let decoy_count = 3usize;

        for (assets_right, expect_ok) in [(77_000u64, true), (99_999u64, false)] {
            let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let m0 = Arc::new(InCrateMockState {
                real,
                real_assets: 77_000,
                decoy_delay: Duration::from_millis(30),
                completed_decoys: Arc::clone(&completed),
                arrival_order: Arc::new(std::sync::Mutex::new(Vec::new())),
                park_blocks: None,
                blocks_arrived: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                block_lock_base: 100,
                residue_mod: 2,
                residue_rem: 0,
            });
            let m1 = Arc::new(InCrateMockState {
                real,
                real_assets: assets_right,
                decoy_delay: Duration::from_millis(30),
                completed_decoys: Arc::clone(&completed),
                arrival_order: Arc::new(std::sync::Mutex::new(Vec::new())),
                park_blocks: None,
                blocks_arrived: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                block_lock_base: 500,
                residue_mod: 2,
                residue_rem: 1,
            });
            let (addr0, stop0, h0) = spawn_in_crate_mock(Arc::clone(&m0)).await;
            let (addr1, stop1, h1) = spawn_in_crate_mock(Arc::clone(&m1)).await;

            let vcfg = match crate::config::VaneConfig::new(
                &[addr0, addr1],
                Some(2),
                1,
                Duration::from_secs(2),
                Duration::from_secs(5),
                0,
            ) {
                Ok(c) => c,
                Err(e) => panic!("vcfg: {e:?}"),
            };
            let driver = Arc::new(match VaneDriver::new(vcfg, 1) {
                Ok(d) => d,
                Err(e) => panic!("drv: {e:?}"),
            });
            let pcfg = match PrivacyConfig::new(decoy_count, Some(0), Some(pool.clone()), 2) {
                Ok(c) => c,
                Err(e) => panic!("pcfg: {e:?}"),
            };
            // PinSlotZeroRng pins `uniform_below` -> 0 for bounds 2..=4 so `real_pos == 0` on both upstreams!
            let coord = match PrivacyCoordinator::from_config_with_rng(
                &driver,
                &pcfg,
                Arc::new(PinSlotZeroRng),
            ) {
                Ok(Some(c)) => Arc::new(c),
                other => panic!("coord: {other:?}"),
            };
            let server = VerifyingProxyServer::with_privacy_coordinator(driver, coord);

            let res = server
                .wallet_get_balance(Request::new(pb_pub::WalletGetBalanceRequest {
                    selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                        pb_v1::Base58Hash {
                            hash: real.to_base58(),
                        },
                    )),
                    page: None,
                }))
                .await;

            // At the EXACT instant `wallet_get_balance` returns, ALL N * decoy_count delayed decoys
            // MUST already be completed, AND `real` was indeed slot 0 on both upstreams!
            assert_eq!(completed.load(Ordering::SeqCst), 2 * decoy_count);
            for m in [&m0, &m1] {
                let order = match m.arrival_order.lock() {
                    Ok(g) => g.clone(),
                    Err(_) => panic!("poisoned"),
                };
                assert_eq!(order.len(), decoy_count + 1);
                assert_eq!(order[0], real, "ZeroRng must place real at slot 0");
            }
            if expect_ok {
                assert!(res.is_ok());
            } else {
                let err = match res {
                    Ok(v) => panic!("expected DataLoss, got {v:?}"),
                    Err(e) => e,
                };
                assert_eq!(err.code(), Code::DataLoss);
            }

            let _ = stop0.send(());
            let _ = stop1.send(());
            let _ = h0.await;
            let _ = h1.await;
        }
    }

    #[tokio::test]
    async fn deterministic_rng_seeds_pin_distinct_wire_arrival_permutations() {
        use std::time::Duration;

        let real = test_digest(1_100);
        let pool: Vec<Digest> = (2_100..2_110).map(test_digest).collect();
        let decoy_count = 3usize;

        let mut orders = Vec::new();
        for seed in [7u64, 999_999u64] {
            let m0 = Arc::new(InCrateMockState {
                real,
                real_assets: 10_000,
                decoy_delay: Duration::ZERO,
                completed_decoys: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                arrival_order: Arc::new(std::sync::Mutex::new(Vec::new())),
                park_blocks: None,
                blocks_arrived: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                block_lock_base: 100,
                residue_mod: 1,
                residue_rem: 0,
            });
            let (addr0, stop0, h0) = spawn_in_crate_mock(Arc::clone(&m0)).await;
            let vcfg = match crate::config::VaneConfig::new(
                &[addr0],
                Some(1),
                1,
                Duration::from_secs(2),
                Duration::from_secs(5),
                0,
            ) {
                Ok(c) => c,
                Err(e) => panic!("vcfg: {e:?}"),
            };
            let driver = Arc::new(match VaneDriver::new(vcfg, 1) {
                Ok(d) => d,
                Err(e) => panic!("drv: {e:?}"),
            });
            let pcfg = match PrivacyConfig::new(decoy_count, Some(0), Some(pool.clone()), 1) {
                Ok(c) => c,
                Err(e) => panic!("pcfg: {e:?}"),
            };
            let coord = match PrivacyCoordinator::from_config_with_rng(
                &driver,
                &pcfg,
                Arc::new(FixedSeedRng::new(seed)),
            ) {
                Ok(Some(c)) => Arc::new(c),
                other => panic!("coord: {other:?}"),
            };
            let server = VerifyingProxyServer::with_privacy_coordinator(driver, coord);
            assert!(server
                .wallet_get_balance(Request::new(pb_pub::WalletGetBalanceRequest {
                    selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                        pb_v1::Base58Hash {
                            hash: real.to_base58(),
                        },
                    )),
                    page: None,
                }))
                .await
                .is_ok());
            let order = match m0.arrival_order.lock() {
                Ok(g) => g.clone(),
                Err(_) => panic!("poisoned"),
            };
            assert_eq!(order.len(), decoy_count + 1);
            orders.push(order);

            let _ = stop0.send(());
            let _ = h0.await;
        }
        assert_ne!(
            orders[0], orders[1],
            "distinct RNG seeds must yield distinct wire arrival permutations"
        );
    }

    #[tokio::test]
    async fn watch_inflight_waiters_never_lose_wakeup_and_saturation_returns_resource_exhausted() {
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        use crate::privacy::MAX_CONCURRENT_HARVEST_WAITERS;

        let real = test_digest(3_000);
        let decoy_count = 3usize;
        let gate = Arc::new(tokio::sync::Notify::new());
        let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let m0 = Arc::new(InCrateMockState {
            real,
            real_assets: 55_000,
            decoy_delay: Duration::ZERO,
            completed_decoys: Arc::clone(&completed),
            arrival_order: Arc::new(std::sync::Mutex::new(Vec::new())),
            park_blocks: Some(Arc::clone(&gate)),
            blocks_arrived: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            block_lock_base: 1_000,
            residue_mod: 2,
            residue_rem: 0,
        });
        let m1 = Arc::new(InCrateMockState {
            real,
            real_assets: 55_000,
            decoy_delay: Duration::ZERO,
            completed_decoys: Arc::clone(&completed),
            arrival_order: Arc::new(std::sync::Mutex::new(Vec::new())),
            park_blocks: Some(Arc::clone(&gate)),
            blocks_arrived: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            block_lock_base: 2_000,
            residue_mod: 2,
            residue_rem: 1,
        });
        let (addr0, stop0, h0) = spawn_in_crate_mock(Arc::clone(&m0)).await;
        let (addr1, stop1, h1) = spawn_in_crate_mock(Arc::clone(&m1)).await;

        let vcfg = match crate::config::VaneConfig::new(
            &[addr0, addr1],
            Some(2),
            1,
            Duration::from_secs(2),
            Duration::from_secs(15),
            0,
        ) {
            Ok(c) => c,
            Err(e) => panic!("vcfg: {e:?}"),
        };
        let driver = Arc::new(match VaneDriver::new(vcfg, 1) {
            Ok(d) => d,
            Err(e) => panic!("drv: {e:?}"),
        });
        let pcfg = match PrivacyConfig::new(decoy_count, Some(0), None, 2) {
            Ok(c) => c,
            Err(e) => panic!("pcfg: {e:?}"),
        };
        let coord = match PrivacyCoordinator::from_config_with_rng(
            &driver,
            &pcfg,
            Arc::new(FixedSeedRng::new(12345)),
        ) {
            Ok(Some(c)) => Arc::new(c),
            other => panic!("coord: {other:?}"),
        };
        let server = VerifyingProxyServer::with_privacy_coordinator(driver, Arc::clone(&coord));

        // 1. Spawn MAX_CONCURRENT_HARVEST_WAITERS concurrent callers so ALL permits are parked on
        //    the `InFlight` watch::Receiver (`TC-12`).
        let mut waiter_tasks = Vec::with_capacity(MAX_CONCURRENT_HARVEST_WAITERS);
        for _ in 0..MAX_CONCURRENT_HARVEST_WAITERS {
            let srv = server.clone();
            waiter_tasks.push(tokio::spawn(async move {
                srv.wallet_get_balance(Request::new(pb_pub::WalletGetBalanceRequest {
                    selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                        pb_v1::Base58Hash {
                            hash: real.to_base58(),
                        },
                    )),
                    page: None,
                }))
                .await
            }));
        }

        // Wait until all MAX_CONCURRENT_HARVEST_WAITERS permits are occupied on the parked harvest.
        for _ in 0..200 {
            if coord.available_harvest_waiter_permits() == 0
                && m0.blocks_arrived.load(Ordering::SeqCst) >= 1
                && m1.blocks_arrived.load(Ordering::SeqCst) >= 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(coord.available_harvest_waiter_permits(), 0);

        // 2. While saturated, caller MAX_CONCURRENT_HARVEST_WAITERS + 1 fails immediately with
        //    Code::ResourceExhausted and 0 naked WalletGetBalance(real) sent!
        let sat_err = match server
            .wallet_get_balance(Request::new(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: real.to_base58(),
                    },
                )),
                page: None,
            }))
            .await
        {
            Ok(v) => panic!("expected ResourceExhausted, got {v:?}"),
            Err(e) => e,
        };
        assert_eq!(sat_err.code(), Code::ResourceExhausted);
        assert_eq!(completed.load(Ordering::SeqCst), 0);

        // 3. Release harvest -> every parked waiter receives Ready without lost wakeup and returns Ok!
        gate.notify_waiters();
        for task in waiter_tasks {
            let resp = match task.await {
                Ok(Ok(r)) => r.into_inner(),
                other => panic!("parked waiter failed: {other:?}"),
            };
            assert!(matches!(
                resp.result,
                Some(pb_pub::wallet_get_balance_response::Result::Balance(_))
            ));
        }

        // 4. Subsequent call after HarvestPhase::Ready resolves immediately with positive decoys!
        completed.store(0, Ordering::SeqCst);
        let ready_res = server
            .wallet_get_balance(Request::new(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: real.to_base58(),
                    },
                )),
                page: None,
            }))
            .await;
        assert!(ready_res.is_ok());
        assert_eq!(completed.load(Ordering::SeqCst), 2 * decoy_count);

        let _ = stop0.send(());
        let _ = stop1.send(());
        let _ = h0.await;
        let _ = h1.await;
    }
}
