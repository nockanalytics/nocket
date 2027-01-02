//! Hermetic local HTTP/2 gRPC, real TLS ClientHello, wire-bomb non-bypass, and native CPU
//! `verify-pack` integration tests for `nocket-proxy`.

use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nocket_core::quorum::{Divergence, UpstreamFailure, UpstreamId, DEFAULT_MAX_HEIGHT_SKEW};
use nocket_core::reducer::MAX_PROOF_PACK_BYTES;
use nocket_core::rpc::{
    BlockSelector, Identity, MoldError, NoteName, RpcKind, TxLookup, MAX_WIRE_FIELDS,
};
use nocket_core::Digest;
use nocket_pow::{encode_header_pack, extract_pow_artifact_jam, verify_page};
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use nocket_proto::public::v2::nockchain_service_server::{
    NockchainService, NockchainServiceServer,
};
use nocket_proxy::config::{EndpointUrl, VaneConfig};
use nocket_proxy::driver::{DriverError, VaneDriver};
use nocket_proxy::transport::{RawBytesCodec, UpstreamClient};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

const MAINNET_205500: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205500.jam");
const MAINNET_205501: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205501.jam");

fn must<T, E: std::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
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

fn pb_hash(x: Digest) -> pb_v1::Hash {
    let b = x.belts();
    pb_v1::Hash {
        belt_1: Some(pb_v1::Belt { value: b[0] }),
        belt_2: Some(pb_v1::Belt { value: b[1] }),
        belt_3: Some(pb_v1::Belt { value: b[2] }),
        belt_4: Some(pb_v1::Belt { value: b[3] }),
        belt_5: Some(pb_v1::Belt { value: b[4] }),
    }
}

fn pb_name(first: Digest, last: Digest) -> pb_v1::Name {
    pb_v1::Name {
        first: Some(pb_hash(first)),
        last: Some(pb_hash(last)),
    }
}

fn pb_bignum_u64(v: u64) -> pb_pub::BigNum {
    let raw = if v == 0 {
        Vec::new()
    } else {
        let mut bytes = v.to_le_bytes().to_vec();
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        bytes
    };
    pb_pub::BigNum {
        display: v.to_string(),
        raw_bytes: raw,
        hex: format!("{v:x}"),
    }
}

fn v1_balance_entry(first_seed: u64, last_seed: u64, assets: u64) -> pb_v2::BalanceEntry {
    let first = d(first_seed);
    let last = d(last_seed);
    pb_v2::BalanceEntry {
        name: Some(pb_name(first, last)),
        note: Some(pb_v2::Note {
            note_version: Some(pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                version: Some(pb_v1::NoteVersion { value: 1 }),
                origin_page: Some(pb_v1::BlockHeight { value: 205_499 }),
                name: Some(pb_name(first, last)),
                note_data: Some(pb_v2::NoteData { entries: vec![] }),
                assets: Some(pb_v1::Nicks { value: assets }),
            })),
        }),
    }
}

#[derive(Clone)]
struct MockBehavior {
    current_height: u64,
    empty_blocks: bool,
    block_id_seed: u64,
    tx_pending: bool,
    balance_page1_token: String,
    balance_expected_page2_token: String,
    balance_page2_sleep: Option<Duration>,
    blocks_sleep: Option<Duration>,
    blocks_unavailable: bool,
}

impl MockBehavior {
    fn matching(token: &str) -> Self {
        Self {
            current_height: 205_500,
            empty_blocks: false,
            block_id_seed: 500,
            tx_pending: false,
            balance_page1_token: token.to_owned(),
            balance_expected_page2_token: token.to_owned(),
            balance_page2_sleep: None,
            blocks_sleep: None,
            blocks_unavailable: false,
        }
    }
}

#[derive(Clone)]
struct MockNode {
    cfg: Arc<MockBehavior>,
}

#[tonic::async_trait]
impl NockchainService for MockNode {
    async fn wallet_get_balance(
        &self,
        request: Request<pb_pub::WalletGetBalanceRequest>,
    ) -> Result<Response<pb_pub::WalletGetBalanceResponse>, Status> {
        let req = request.into_inner();
        let token = req
            .page
            .as_ref()
            .map(|p| p.page_token.as_str())
            .unwrap_or("");

        if token.is_empty() {
            let resp = pb_pub::WalletGetBalanceResponse {
                result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                    pb_v2::Balance {
                        notes: vec![v1_balance_entry(10, 110, 100_000)],
                        height: Some(pb_v1::BlockHeight { value: 205_500 }),
                        block_id: Some(pb_hash(d(500))),
                        page: Some(pb_v1::PageResponse {
                            next_page_token: self.cfg.balance_page1_token.clone(),
                        }),
                    },
                )),
            };
            return Ok(Response::new(resp));
        }

        if token != self.cfg.balance_expected_page2_token {
            return Err(Status::invalid_argument("wrong upstream cursor token"));
        }

        if let Some(delay) = self.cfg.balance_page2_sleep {
            tokio::time::sleep(delay).await;
        }

        let resp = pb_pub::WalletGetBalanceResponse {
            result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                pb_v2::Balance {
                    notes: vec![v1_balance_entry(10, 220, 250_000)],
                    height: Some(pb_v1::BlockHeight { value: 205_500 }),
                    block_id: Some(pb_hash(d(500))),
                    page: Some(pb_v1::PageResponse {
                        next_page_token: String::new(),
                    }),
                },
            )),
        };
        Ok(Response::new(resp))
    }

    async fn wallet_send_transaction(
        &self,
        _request: Request<pb_pub::WalletSendTransactionRequest>,
    ) -> Result<Response<pb_pub::WalletSendTransactionResponse>, Status> {
        Err(Status::unimplemented("not used in PR 6"))
    }

    async fn transaction_accepted(
        &self,
        _request: Request<pb_pub::TransactionAcceptedRequest>,
    ) -> Result<Response<pb_pub::TransactionAcceptedResponse>, Status> {
        Ok(Response::new(pb_pub::TransactionAcceptedResponse {
            result: Some(pb_pub::transaction_accepted_response::Result::Accepted(
                true,
            )),
        }))
    }
}

#[tonic::async_trait]
impl NockchainBlockService for MockNode {
    async fn get_blocks(
        &self,
        _request: Request<pb_pub::GetBlocksRequest>,
    ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
        if self.cfg.blocks_unavailable {
            return Err(Status::unavailable("operator down"));
        }
        if let Some(delay) = self.cfg.blocks_sleep {
            tokio::time::sleep(delay).await;
        }
        let blocks = if self.cfg.empty_blocks {
            Vec::new()
        } else {
            vec![
                pb_pub::BlockEntry {
                    block_id: Some(pb_hash(d(self.cfg.block_id_seed))),
                    height: self.cfg.current_height,
                    parent: Some(pb_hash(d(499))),
                    timestamp: 1_750_000_000,
                    tx_ids: vec![pb_v1::Base58Hash {
                        hash: d(900).to_base58(),
                    }],
                },
                pb_pub::BlockEntry {
                    block_id: Some(pb_hash(d(499))),
                    height: self.cfg.current_height.saturating_sub(1),
                    parent: Some(pb_hash(d(498))),
                    timestamp: 1_749_999_900,
                    tx_ids: vec![],
                },
            ]
        };
        Ok(Response::new(pb_pub::GetBlocksResponse {
            result: Some(pb_pub::get_blocks_response::Result::Blocks(
                pb_pub::BlocksData {
                    blocks,
                    current_height: self.cfg.current_height,
                    page: Some(pb_v1::PageResponse {
                        next_page_token: String::new(),
                    }),
                },
            )),
        }))
    }

    async fn get_block_details(
        &self,
        _request: Request<pb_pub::GetBlockDetailsRequest>,
    ) -> Result<Response<pb_pub::GetBlockDetailsResponse>, Status> {
        let tx_digest = d(900);
        let details = pb_pub::BlockDetails {
            block_id: Some(pb_hash(d(self.cfg.block_id_seed))),
            height: self.cfg.current_height,
            parent: Some(pb_hash(d(499))),
            pow: Some(pb_pub::ProofOfWork {
                present: true,
                raw_proof: None,
            }),
            timestamp: 1_750_000_000,
            epoch_counter: 12,
            target: Some(pb_bignum_u64(10_000)),
            accumulated_work: Some(pb_bignum_u64(999_999)),
            tx_ids: vec![pb_v1::Base58Hash {
                hash: tx_digest.to_base58(),
            }],
            coinbase: Some(pb_pub::CoinbaseSplit {
                version: Some(pb_pub::coinbase_split::Version::V1(
                    pb_pub::CoinbaseSplitV1 {
                        entries: vec![pb_pub::CoinbaseSplitV1Entry {
                            lock_hash: Some(pb_v1::Base58Hash {
                                hash: d(777).to_base58(),
                            }),
                            amount: Some(pb_v1::Nicks { value: 65_536 }),
                        }],
                    },
                )),
            }),
            msg: Some(pb_pub::PageMsg {
                raw: b"ok".to_vec(),
                decoded: "ok".to_owned(),
            }),
            tx_count: 1,
            has_pow: true,
            version: 1,
            raw_page_bytes: Some(147_408),
        };
        Ok(Response::new(pb_pub::GetBlockDetailsResponse {
            result: Some(pb_pub::get_block_details_response::Result::Details(details)),
        }))
    }

    async fn get_transaction_block(
        &self,
        _request: Request<pb_pub::GetTransactionBlockRequest>,
    ) -> Result<Response<pb_pub::GetTransactionBlockResponse>, Status> {
        Ok(Response::new(pb_pub::GetTransactionBlockResponse {
            result: Some(pb_pub::get_transaction_block_response::Result::Pending(
                pb_pub::TransactionPending {},
            )),
        }))
    }

    async fn get_transaction_details(
        &self,
        request: Request<pb_pub::GetTransactionDetailsRequest>,
    ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
        let tx_id = match request.into_inner().tx_id {
            Some(h) => h.hash,
            None => String::new(),
        };
        if self.cfg.tx_pending {
            return Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
                result: Some(pb_pub::get_transaction_details_response::Result::Pending(
                    pb_pub::TransactionPending {},
                )),
            }));
        }
        let details = pb_pub::TransactionDetails {
            tx_id,
            block_id: Some(pb_hash(d(self.cfg.block_id_seed))),
            height: self.cfg.current_height,
            timestamp: 1_750_000_000,
            version: 1,
            size_bytes: 512,
            total_input: None,
            total_output_required: Some(
                pb_pub::transaction_details::TotalOutputRequired::TotalOutput(pb_v1::Nicks {
                    value: 65_536,
                }),
            ),
            fee_required: Some(pb_pub::transaction_details::FeeRequired::Fee(
                pb_v1::Nicks { value: 1_000 },
            )),
            inputs: vec![pb_pub::TransactionInput {
                note_name_b58: d(10).to_base58(),
                amount: None,
                source_tx_id: String::new(),
                coinbase: false,
            }],
            outputs: vec![pb_pub::TransactionOutput {
                note_name_b58: d(30).to_base58(),
                amount_required: Some(pb_pub::transaction_output::AmountRequired::Amount(
                    pb_v1::Nicks { value: 65_536 },
                )),
                lock_summary: "pkh(1/1)".to_owned(),
            }],
            parent: Some(pb_hash(d(499))),
        };
        Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
            result: Some(pb_pub::get_transaction_details_response::Result::Details(
                details,
            )),
        }))
    }
}

async fn spawn_mock_node(behavior: MockBehavior) -> String {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind mock listener");
    let addr = must(listener.local_addr(), "mock local_addr");
    let node = MockNode {
        cfg: Arc::new(behavior),
    };
    let incoming = TcpListenerStream::new(listener);
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(NockchainServiceServer::new(node.clone()))
            .add_service(NockchainBlockServiceServer::new(node))
            .serve_with_incoming(incoming)
            .await;
    });
    format!("http://{addr}")
}

fn driver_for(endpoints: &[String], quorum: Option<usize>, timeout_secs: u64) -> VaneDriver {
    let cfg = must(
        VaneConfig::new(
            endpoints,
            quorum,
            DEFAULT_MAX_HEIGHT_SKEW,
            Duration::from_secs(1),
            Duration::from_secs(timeout_secs),
            1,
        ),
        "valid test VaneConfig",
    );
    must(VaneDriver::new(cfg, 1), "construct VaneDriver")
}

#[tokio::test]
async fn https_upstream_client_transmits_real_tls_client_hello() {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind raw tcp");
    let addr = must(listener.local_addr(), "raw tcp addr");

    let accept_task = tokio::spawn(async move {
        let (mut stream, _) = must(listener.accept().await, "accept tcp");
        let mut buf = [0u8; 64];
        let n = must(
            tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await,
            "read timeout",
        );
        let n = must(n, "read bytes");
        (n, buf)
    });

    let ep = must(
        EndpointUrl::parse(&format!("https://{addr}")),
        "parse https loopback",
    );
    let client = must(
        UpstreamClient::new(&ep, Duration::from_secs(2), Duration::from_secs(2)),
        "build https UpstreamClient",
    );
    assert!(client.tls_enabled());

    // Initiate one RPC call; the raw listener closes after reading the handshake preamble.
    let call_res = client.call_raw(RpcKind::GetBlocks, Vec::new()).await;
    assert!(call_res.is_err());

    let (n, buf) = must(accept_task.await, "join accept_task");
    assert!(n >= 2, "expected TLS record header, got {n} bytes");
    // Genuine TLS Handshake record (0x16 = Handshake, 0x03 = TLS major version),
    // NOT plaintext HTTP/2 connection preface ("PRI * HTTP/2.0").
    assert_eq!(buf[0], 0x16);
    assert_eq!(buf[1], 0x03);
    assert!(!buf[..n].starts_with(b"PRI *"));
}

#[tokio::test]
async fn two_of_two_status_empty_blocks_block_and_tx_confirmed_or_pending() {
    let u0 = spawn_mock_node(MockBehavior::matching("")).await;
    let u1 = spawn_mock_node(MockBehavior::matching("")).await;
    let driver = driver_for(&[u0, u1], Some(2), 5);

    let status = must(driver.status().await, "2/2 status");
    assert_eq!(status.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert_eq!(status.value.current_height, 205_500);
    assert_eq!(status.value.blocks.len(), 2);

    let blk = must(
        driver.block(BlockSelector::Height(205_500)).await,
        "2/2 block",
    );
    assert_eq!(blk.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert_eq!(blk.value.block_id, d(500));

    let tx_id = d(900);
    let tx = must(driver.tx(tx_id).await, "2/2 confirmed tx");
    assert_eq!(tx.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    match tx.value {
        TxLookup::Confirmed(det) => {
            assert_eq!(det.tx_id, tx_id);
            assert_eq!(det.total_output, 65_536);
            assert_eq!(det.fee, 1_000);
        }
        TxLookup::Pending => panic!("expected confirmed tx"),
    }

    // Empty blocks snapshot + Pending tx
    let mut empty_b = MockBehavior::matching("");
    empty_b.empty_blocks = true;
    empty_b.tx_pending = true;
    let e0 = spawn_mock_node(empty_b.clone()).await;
    let e1 = spawn_mock_node(empty_b).await;
    let empty_driver = driver_for(&[e0, e1], Some(2), 5);

    let empty_status = must(empty_driver.status().await, "2/2 empty-blocks status");
    assert!(empty_status.value.blocks.is_empty());
    assert_eq!(empty_status.value.current_height, 205_500);

    let pending_tx = must(empty_driver.tx(tx_id).await, "2/2 pending tx");
    assert_eq!(pending_tx.value, TxLookup::Pending);
}

#[tokio::test]
async fn state_responsive_paginated_balance_preserves_distinct_per_upstream_tokens() {
    // Server 0 accepts ONLY "tok-a" for Page 2; Server 1 accepts ONLY "tok-b" for Page 2.
    let u0 = spawn_mock_node(MockBehavior::matching("tok-a")).await;
    let u1 = spawn_mock_node(MockBehavior::matching("tok-b")).await;
    let driver = driver_for(&[u0, u1], Some(2), 5);

    let bal = must(
        driver.balance(Identity::FirstName(d(10))).await,
        "2/2 paginated balance",
    );
    assert_eq!(bal.pages_fetched, 2);
    assert_eq!(bal.notes.len(), 2);
    assert_eq!(bal.total_nicks, 350_000);
    assert_eq!(bal.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert_eq!(
        bal.notes[0].name,
        NoteName {
            first: d(10),
            last: d(110),
        }
    );
    assert_eq!(
        bal.notes[1].name,
        NoteName {
            first: d(10),
            last: d(220),
        }
    );
}

#[tokio::test]
async fn two_of_three_paginated_balance_intersects_agreeing_set_across_pages() {
    let u0 = spawn_mock_node(MockBehavior::matching("tok-a")).await;
    let u1 = spawn_mock_node(MockBehavior::matching("tok-b")).await;
    let mut slow_u2 = MockBehavior::matching("tok-c");
    slow_u2.balance_page2_sleep = Some(Duration::from_secs(3));
    let u2 = spawn_mock_node(slow_u2).await;

    let driver = driver_for(&[u0, u1, u2], Some(2), 1);

    let bal = must(
        driver.balance(Identity::FirstName(d(10))).await,
        "2/3 paginated balance",
    );
    assert_eq!(bal.pages_fetched, 2);
    assert_eq!(bal.total_nicks, 350_000);
    // Page 1 agreed on [0, 1, 2]; Page 2 timed out on 2 -> intersection MUST be [0, 1].
    assert_eq!(bal.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
}

#[tokio::test]
async fn split_brain_divergence_returns_divergence_with_exit_code_3() {
    let u0 = spawn_mock_node(MockBehavior::matching("")).await;
    let mut forked = MockBehavior::matching("");
    forked.block_id_seed = 999;
    let u1 = spawn_mock_node(forked).await;

    let driver = driver_for(&[u0, u1], Some(2), 5);
    let err = match driver.block(BlockSelector::Height(205_500)).await {
        Ok(v) => panic!("expected divergence, got {v:?}"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), ExitCode::from(3));
    match err {
        DriverError::Divergence(div) => {
            assert!(matches!(*div, Divergence::ConflictingBlockDetails { .. }));
        }
        other => panic!("expected Divergence, got {other:?}"),
    }
}

#[tokio::test]
async fn timeout_and_partial_outage_behave_fail_closed_and_tolerate_quorum_slack() {
    // 1-of-2 hangs past 1s timeout -> QuorumNotMet (exit 4)
    let u0 = spawn_mock_node(MockBehavior::matching("")).await;
    let mut hanging = MockBehavior::matching("");
    hanging.blocks_sleep = Some(Duration::from_secs(3));
    let u1 = spawn_mock_node(hanging).await;
    let d_2of2 = driver_for(&[u0.clone(), u1], Some(2), 1);

    let err = match d_2of2.status().await {
        Ok(v) => panic!("expected QuorumNotMet on timeout, got {v:?}"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), ExitCode::from(4));
    match err {
        DriverError::QuorumNotMet(q) => {
            assert_eq!(q.required_k, 2);
            assert_eq!(q.ok_count, 1);
            assert_eq!(q.failures, vec![(UpstreamId(1), UpstreamFailure::Timeout)]);
        }
        other => panic!("expected QuorumNotMet, got {other:?}"),
    }

    // 2-of-3 with 1 Status::unavailable -> 2/3 Verified
    let u1_ok = spawn_mock_node(MockBehavior::matching("")).await;
    let mut down = MockBehavior::matching("");
    down.blocks_unavailable = true;
    let u2_down = spawn_mock_node(down).await;
    let d_2of3 = driver_for(&[u0, u1_ok, u2_down], Some(2), 2);
    let qv = must(d_2of3.status().await, "2/3 status with 1 unavailable");
    assert_eq!(qv.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
}

/// Raw HTTP/2 gRPC service emitting a raw protobuf wire-field bomb verbatim without prost encoding.
#[derive(Clone)]
struct RawWireBombService {
    payload: Arc<Vec<u8>>,
}

struct RawBombUnary {
    payload: Arc<Vec<u8>>,
}

impl tonic::server::UnaryService<Vec<u8>> for RawBombUnary {
    type Response = Vec<u8>;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

    fn call(&mut self, _request: Request<Vec<u8>>) -> Self::Future {
        let bytes = (*self.payload).clone();
        Box::pin(async move { Ok(Response::new(bytes)) })
    }
}

impl tonic::server::NamedService for RawWireBombService {
    const NAME: &'static str = "nockchain.public.v2.NockchainBlockService";
}

impl tonic::codegen::Service<http::Request<tonic::body::Body>> for RawWireBombService {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let payload = self.payload.clone();
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(RawBytesCodec);
            let resp = grpc.unary(RawBombUnary { payload }, req).await;
            Ok(resp)
        })
    }
}

#[tokio::test]
async fn raw_wire_prescanner_bomb_flows_untouched_through_codec_and_is_refused_by_core() {
    // 2 bytes per empty length-delimited field (`0x0a 0x00`) × (MAX_WIRE_FIELDS + 1) = ~700 KiB
    // (well below MAX_RPC_REPLY_BYTES = 4 MiB, strictly above MAX_WIRE_FIELDS = 350_000).
    let mut bomb = Vec::with_capacity((MAX_WIRE_FIELDS + 1) * 2);
    for _ in 0..=MAX_WIRE_FIELDS {
        bomb.push(0x0a);
        bomb.push(0x00);
    }

    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind bomb listener");
    let addr = must(listener.local_addr(), "bomb local_addr");
    let svc = RawWireBombService {
        payload: Arc::new(bomb),
    };
    let incoming = TcpListenerStream::new(listener);
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await;
    });

    let u0 = spawn_mock_node(MockBehavior::matching("")).await;
    let u1 = format!("http://{addr}");
    let driver = driver_for(&[u0, u1], Some(2), 5);

    let err = match driver.status().await {
        Ok(v) => panic!("wire bomb must not pass quorum, got {v:?}"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), ExitCode::from(4));
    match err {
        DriverError::QuorumNotMet(q) => {
            assert_eq!(
                q.failures,
                vec![(
                    UpstreamId(1),
                    UpstreamFailure::Mold(MoldError::TooManyEntries("wire_fields"))
                )]
            );
        }
        other => panic!("expected QuorumNotMet with TooManyEntries(wire_fields), got {other:?}"),
    }
}

#[tokio::test]
async fn native_cpu_verify_pack_verifies_real_mainnet_and_rejects_tamper_and_oversized_file() {
    let h0 = must(verify_page(MAINNET_205500), "verify mainnet 205500");
    let h1 = must(verify_page(MAINNET_205501), "verify mainnet 205501");
    let pow0 = must(
        extract_pow_artifact_jam(MAINNET_205500),
        "extract pow 205500",
    );
    let pow1 = must(
        extract_pow_artifact_jam(MAINNET_205501),
        "extract pow 205501",
    );
    let pack = must(
        encode_header_pack(&[(&h0, &pow0), (&h1, &pow1)]),
        "encode real mainnet NPK1 pack",
    );
    let driver = driver_for(&["http://127.0.0.1:50051".to_owned()], Some(1), 5);

    let summary = must(driver.verify_pack(pack.clone()), "verify real mainnet pack");
    assert_eq!(summary.first_height, 205_500);
    assert_eq!(summary.last_height, 205_501);
    assert_eq!(summary.tip.height(), 205_501);

    let mut tampered = pack;
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    let err = match driver.verify_pack(tampered) {
        Ok(v) => panic!("tampered pack must be rejected, got {v:?}"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), ExitCode::from(4));
    assert!(matches!(err, DriverError::ProofPackRejected(_)));

    // Exercise the real `nocket` CLI binary against a file of MAX_PROOF_PACK_BYTES + 1 bytes
    // and assert exit code 2 without reading past the ceiling.
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "nocket_cli_oversized_{}_{nonce}.npk1",
        std::process::id()
    ));
    {
        let mut f = must(std::fs::File::create(&path), "create oversized pack file");
        let chunk = vec![0u8; 64 * 1024];
        let mut written = 0usize;
        while written <= MAX_PROOF_PACK_BYTES {
            let n = (MAX_PROOF_PACK_BYTES + 1 - written).min(chunk.len());
            must(f.write_all(&chunk[..n]), "write oversized chunk");
            written += n;
        }
    }

    let bin = env!("CARGO_BIN_EXE_nocket");
    let out = must(
        Command::new(bin).args(["verify-pack"]).arg(&path).output(),
        "run nocket verify-pack",
    );
    let _ = std::fs::remove_file(&path);
    assert_eq!(out.status.code(), Some(2));
}

const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

#[tokio::test]
async fn native_cpu_verify_pack_and_cli_verify_mixed_aipow_zkpow_chain() {
    let h291 = must(verify_page(MAINNET_206291_AIPOW), "verify mainnet 206291");
    let h292 = must(verify_page(MAINNET_206292_ZKPOW), "verify mainnet 206292");
    let h293 = must(verify_page(MAINNET_206293_AIPOW), "verify mainnet 206293");
    let p291 = must(extract_pow_artifact_jam(MAINNET_206291_AIPOW), "pow 206291");
    let p292 = must(extract_pow_artifact_jam(MAINNET_206292_ZKPOW), "pow 206292");
    let p293 = must(extract_pow_artifact_jam(MAINNET_206293_AIPOW), "pow 206293");

    let mixed_pack = must(
        encode_header_pack(&[(&h291, &p291), (&h292, &p292), (&h293, &p293)]),
        "encode 3-block mixed NPK1 pack",
    );
    let driver = driver_for(&["http://127.0.0.1:50051".to_owned()], Some(1), 5);

    let summary = must(
        driver.verify_pack(mixed_pack.clone()),
        "driver verify mixed pack",
    );
    assert_eq!(summary.first_height, 206_291);
    assert_eq!(summary.last_height, 206_293);
    assert_eq!(summary.tip.height(), 206_293);
    assert_eq!(summary.tip.block_id(), h293.block_id());

    // Exercise the real `nocket verify-pack` CLI binary on the 3-block mixed pack.
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ok_path = std::env::temp_dir().join(format!(
        "nocket_cli_mixed_ok_{}_{nonce}.npk1",
        std::process::id()
    ));
    must(std::fs::write(&ok_path, &mixed_pack), "write mixed pack");
    let bin = env!("CARGO_BIN_EXE_nocket");
    let ok_out = must(
        Command::new(bin)
            .args(["verify-pack"])
            .arg(&ok_path)
            .output(),
        "run nocket verify-pack on mixed pack",
    );
    let _ = std::fs::remove_file(&ok_path);
    assert_eq!(ok_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        stdout.contains("#206291..=#206293"),
        "stdout missing mixed range: {stdout}"
    );
    assert!(
        stdout.contains(&h293.block_id().to_base58()),
        "stdout missing tip block ID: {stdout}"
    );

    // Tamper the ZkPow #206,292 payload inside the mixed pack and assert fail-closed exit code 4.
    let mut bad_p292 = p292;
    let mid = bad_p292.len() / 2;
    bad_p292[mid] ^= 0x01;
    let bad_pack = must(
        encode_header_pack(&[(&h291, &p291), (&h292, &bad_p292), (&h293, &p293)]),
        "encode tampered mixed pack",
    );
    let err = match driver.verify_pack(bad_pack.clone()) {
        Ok(v) => panic!("tampered mixed pack must fail, got {v:?}"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), ExitCode::from(4));
    assert!(matches!(err, DriverError::ProofPackRejected(_)));

    let bad_path = std::env::temp_dir().join(format!(
        "nocket_cli_mixed_bad_{}_{nonce}.npk1",
        std::process::id()
    ));
    must(std::fs::write(&bad_path, &bad_pack), "write bad mixed pack");
    let bad_out = must(
        Command::new(bin)
            .args(["verify-pack"])
            .arg(&bad_path)
            .output(),
        "run nocket verify-pack on tampered mixed pack",
    );
    let _ = std::fs::remove_file(&bad_path);
    assert_eq!(bad_out.status.code(), Some(4));
}

#[test]
fn cli_pack_verifies_mixed_chain_outputs_canonical_json_and_fails_closed() {
    use sha2::{Digest as _, Sha256};

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work_dir = std::env::temp_dir().join(format!(
        "nocket_cli_pack_test_{}_{nonce}",
        std::process::id()
    ));
    must(std::fs::create_dir_all(&work_dir), "create work_dir");

    let p291_file = work_dir.join("206291.jam");
    let p292_file = work_dir.join("206292.jam");
    let p293_file = work_dir.join("206293.jam");
    must(
        std::fs::write(&p291_file, MAINNET_206291_AIPOW),
        "write 206291",
    );
    must(
        std::fs::write(&p292_file, MAINNET_206292_ZKPOW),
        "write 206292",
    );
    must(
        std::fs::write(&p293_file, MAINNET_206293_AIPOW),
        "write 206293",
    );

    let bin = env!("CARGO_BIN_EXE_nocket");
    let out_pack = work_dir.join("mixed_3.npk1");

    // 1. Offline `nocket pack --out ... --json <3 mixed pages>` succeeds with exit 0.
    let pack_out = must(
        Command::new(bin)
            .args(["pack", "--out"])
            .arg(&out_pack)
            .arg("--json")
            .arg(&p291_file)
            .arg(&p292_file)
            .arg(&p293_file)
            .output(),
        "run nocket pack",
    );
    assert_eq!(
        pack_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let written_bytes = must(std::fs::read(&out_pack), "read written mixed_3.npk1");
    let expected_sha = {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let d = Sha256::digest(&written_bytes);
        let mut s = String::with_capacity(64);
        for b in d {
            s.push(HEX[usize::from(b >> 4)] as char);
            s.push(HEX[usize::from(b & 0x0f)] as char);
        }
        s
    };
    const BLOCK_206293_B58: &str = "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9";
    let expected_json = format!(
        "{{\"schema_version\":1,\"first_height\":206291,\"last_height\":206293,\"count\":3,\"aipow_count\":2,\"zkpow_count\":1,\"tip_block_id\":\"{BLOCK_206293_B58}\",\"byte_len\":{},\"sha256\":\"{}\"}}",
        written_bytes.len(),
        expected_sha,
    );
    let stdout = String::from_utf8_lossy(&pack_out.stdout);
    assert_eq!(stdout.trim(), expected_json);

    // 2. Round-trip the written file through `nocket verify-pack`.
    let verify_out = must(
        Command::new(bin)
            .args(["verify-pack"])
            .arg(&out_pack)
            .output(),
        "run nocket verify-pack on packed file",
    );
    assert_eq!(verify_out.status.code(), Some(0));
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(verify_stdout.contains("#206291..=#206293"));
    assert!(verify_stdout.contains(BLOCK_206293_B58));

    // 3. Bare filename `--out tail.npk1` normalizes empty parent to `.` and succeeds.
    let bare_out = must(
        Command::new(bin)
            .current_dir(&work_dir)
            .args(["pack", "--out", "tail.npk1"])
            .arg(&p292_file)
            .output(),
        "run nocket pack bare filename",
    );
    assert_eq!(bare_out.status.code(), Some(0));
    assert!(work_dir.join("tail.npk1").is_file());

    // 4. Disconnected / reversed input exits 4 and MUST NOT create `--out`.
    let bad_chain_out = work_dir.join("should_not_exist.npk1");
    let rev = must(
        Command::new(bin)
            .args(["pack", "--out"])
            .arg(&bad_chain_out)
            .arg(&p293_file)
            .arg(&p292_file)
            .output(),
        "run nocket pack reversed",
    );
    assert_eq!(rev.status.code(), Some(4));
    assert!(!bad_chain_out.exists());

    // 5. Invalid CLI/filesystem targets exit 2 without creating or clobbering.
    let dir_target = must(
        Command::new(bin)
            .args(["pack", "--out"])
            .arg(&work_dir)
            .arg(&p292_file)
            .output(),
        "run nocket pack into dir",
    );
    assert_eq!(dir_target.status.code(), Some(2));

    let missing_parent = work_dir.join("no_such_subdir").join("out.npk1");
    let missing_parent_res = must(
        Command::new(bin)
            .args(["pack", "--out"])
            .arg(&missing_parent)
            .arg(&p292_file)
            .output(),
        "run nocket pack missing parent",
    );
    assert_eq!(missing_parent_res.status.code(), Some(2));

    let missing_input = must(
        Command::new(bin)
            .args(["pack", "--out"])
            .arg(work_dir.join("never.npk1"))
            .arg(work_dir.join("does_not_exist.jam"))
            .output(),
        "run nocket pack missing input",
    );
    assert_eq!(missing_input.status.code(), Some(2));

    #[cfg(unix)]
    {
        let link_target = work_dir.join("link_target.npk1");
        must(
            std::fs::write(&link_target, b"sentinel"),
            "write link target",
        );
        let symlink_path = work_dir.join("out_symlink.npk1");
        must(
            std::os::unix::fs::symlink(&link_target, &symlink_path),
            "create symlink",
        );
        let sym_res = must(
            Command::new(bin)
                .args(["pack", "--out"])
                .arg(&symlink_path)
                .arg(&p292_file)
                .output(),
            "run nocket pack into symlink",
        );
        assert_eq!(sym_res.status.code(), Some(2));
        assert_eq!(
            must(std::fs::read(&link_target), "read sentinel"),
            b"sentinel"
        );
    }

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn cli_concat_packs_splices_verified_packs_matches_direct_pack_and_fails_closed() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work_dir = std::env::temp_dir().join(format!(
        "nocket_cli_concat_packs_test_{}_{nonce}",
        std::process::id()
    ));
    must(std::fs::create_dir_all(&work_dir), "create work_dir");

    let p291_jam = work_dir.join("206291.jam");
    let p292_jam = work_dir.join("206292.jam");
    let p293_jam = work_dir.join("206293.jam");
    must(std::fs::write(&p291_jam, MAINNET_206291_AIPOW), "write 291");
    must(std::fs::write(&p292_jam, MAINNET_206292_ZKPOW), "write 292");
    must(std::fs::write(&p293_jam, MAINNET_206293_AIPOW), "write 293");

    let bin = env!("CARGO_BIN_EXE_nocket");
    let direct_out = work_dir.join("direct_3.npk1");
    let p1_npk = work_dir.join("206291.npk1");
    let p2_npk = work_dir.join("206292.npk1");
    let p3_npk = work_dir.join("206293.npk1");

    let direct_res = must(
        Command::new(bin)
            .args(["pack", "--out"])
            .arg(&direct_out)
            .arg("--json")
            .arg(&p291_jam)
            .arg(&p292_jam)
            .arg(&p293_jam)
            .output(),
        "direct pack 3",
    );
    assert_eq!(direct_res.status.code(), Some(0));

    for (jam, npk) in [
        (&p291_jam, &p1_npk),
        (&p292_jam, &p2_npk),
        (&p293_jam, &p3_npk),
    ] {
        let r = must(
            Command::new(bin)
                .args(["pack", "--out"])
                .arg(npk)
                .arg(jam)
                .output(),
            "single pack",
        );
        assert_eq!(r.status.code(), Some(0));
    }

    // 1. `nocket concat-packs --out ... --json` matches `nocket pack` bytes & JSON bit-for-bit.
    let concat_out = work_dir.join("concat_3.npk1");
    let concat_res = must(
        Command::new(bin)
            .args(["concat-packs", "--out"])
            .arg(&concat_out)
            .arg("--json")
            .arg(&p1_npk)
            .arg(&p2_npk)
            .arg(&p3_npk)
            .output(),
        "concat-packs 3",
    );
    assert_eq!(
        concat_res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&concat_res.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&concat_res.stdout).trim(),
        String::from_utf8_lossy(&direct_res.stdout).trim()
    );
    assert_eq!(
        must(std::fs::read(&concat_out), "read concat_3"),
        must(std::fs::read(&direct_out), "read direct_3")
    );

    // 2. Round-trip concatenated pack through `nocket verify-pack`.
    let verify_res = must(
        Command::new(bin)
            .args(["verify-pack"])
            .arg(&concat_out)
            .output(),
        "verify concat_3",
    );
    assert_eq!(verify_res.status.code(), Some(0));

    // 3. Gapped packs (`206291`, `206293`) fail closed with exit 4 and never create `--out`.
    let bad_out = work_dir.join("bad_gap.npk1");
    let gap_res = must(
        Command::new(bin)
            .args(["concat-packs", "--out"])
            .arg(&bad_out)
            .arg(&p1_npk)
            .arg(&p3_npk)
            .output(),
        "concat-packs gap",
    );
    assert_eq!(gap_res.status.code(), Some(4));
    assert!(!bad_out.exists());

    // 4. Invalid filesystem target exits 2.
    let dir_res = must(
        Command::new(bin)
            .args(["concat-packs", "--out"])
            .arg(&work_dir)
            .arg(&p1_npk)
            .output(),
        "concat-packs dir target",
    );
    assert_eq!(dir_res.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&work_dir);
}
