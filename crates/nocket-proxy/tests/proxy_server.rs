//! End-to-end integration tests for [`VerifyingProxyServer`] (`nocket serve`).
//!
//! Spins up real local mock upstream `tonic` servers + real `VerifyingProxyServer` on `127.0.0.1:0`
//! and drives it with generated `NockchainServiceClient`, `NockchainBlockServiceClient`, and
//! `NockchainMetricsServiceClient` (the exact tonic client types used by `nockchain-wallet`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nocket_core::quorum::DEFAULT_MAX_HEIGHT_SKEW;
use nocket_core::Digest;
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_client::NockchainBlockServiceClient;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use nocket_proto::public::v2::nockchain_metrics_service_client::NockchainMetricsServiceClient;
use nocket_proto::public::v2::nockchain_service_client::NockchainServiceClient;
use nocket_proto::public::v2::nockchain_service_server::{
    NockchainService, NockchainServiceServer,
};
use nocket_proxy::config::VaneConfig;
use nocket_proxy::driver::VaneDriver;
use nocket_proxy::reencode::encode_hash;
use nocket_proxy::server::VerifyingProxyServer;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Code, Request, Response, Status};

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

fn pb_name(first: Digest, last: Digest) -> pb_v1::Name {
    pb_v1::Name {
        first: Some(encode_hash(first)),
        last: Some(encode_hash(last)),
    }
}

fn pb_bignum_u64(v: u64) -> pb_pub::BigNum {
    let raw = if v == 0 {
        vec![0]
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
        hex: format!("0x{v:x}"),
    }
}

fn v1_balance_entry(first: Digest, last: Digest, assets: u64, key: &str) -> pb_v2::BalanceEntry {
    pb_v2::BalanceEntry {
        name: Some(pb_name(first, last)),
        note: Some(pb_v2::Note {
            note_version: Some(pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                version: Some(pb_v1::NoteVersion { value: 1 }),
                origin_page: Some(pb_v1::BlockHeight { value: 205_499 }),
                name: Some(pb_name(first, last)),
                note_data: Some(pb_v2::NoteData {
                    entries: vec![pb_v2::NoteDataEntry {
                        key: key.to_owned(),
                        blob: vec![0x01],
                    }],
                }),
                assets: Some(pb_v1::Nicks { value: assets }),
            })),
        }),
    }
}

#[derive(Clone)]
struct UpstreamCfg {
    page1_note: (Digest, Digest, u64, String),
    page1_token: String,
    expected_page2_token: String,
    page2_note: (Digest, Digest, u64, String),
    balance_block_id: Digest,
    send_tx_ok: bool,
    send_tx_err_msg: String,
    tx_accepted_val: bool,
    tx_pending: bool,
    blocks_page1_token: String,
    blocks_expected_page2_token: String,
    hang_balance: Option<Duration>,
    hits: Arc<AtomicUsize>,
}

impl UpstreamCfg {
    fn standard(bal_tok: &str, blk_tok: &str) -> Self {
        Self {
            page1_note: (d(10), d(110), 100_000, "p1".to_owned()),
            page1_token: bal_tok.to_owned(),
            expected_page2_token: bal_tok.to_owned(),
            page2_note: (d(10), d(220), 250_000, "p2".to_owned()),
            balance_block_id: d(500),
            send_tx_ok: true,
            send_tx_err_msg: String::new(),
            tx_accepted_val: true,
            tx_pending: false,
            blocks_page1_token: blk_tok.to_owned(),
            blocks_expected_page2_token: blk_tok.to_owned(),
            hang_balance: None,
            hits: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[derive(Clone)]
struct MockUpstream {
    cfg: Arc<UpstreamCfg>,
}

#[tonic::async_trait]
impl NockchainService for MockUpstream {
    async fn wallet_get_balance(
        &self,
        request: Request<pb_pub::WalletGetBalanceRequest>,
    ) -> Result<Response<pb_pub::WalletGetBalanceResponse>, Status> {
        self.cfg.hits.fetch_add(1, Ordering::SeqCst);
        if let Some(delay) = self.cfg.hang_balance {
            tokio::time::sleep(delay).await;
        }
        let token = request
            .into_inner()
            .page
            .map(|p| p.page_token)
            .unwrap_or_default();

        if token.is_empty() {
            let (f, l, amt, key) = &self.cfg.page1_note;
            return Ok(Response::new(pb_pub::WalletGetBalanceResponse {
                result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                    pb_v2::Balance {
                        notes: vec![v1_balance_entry(*f, *l, *amt, key)],
                        height: Some(pb_v1::BlockHeight { value: 205_500 }),
                        block_id: Some(encode_hash(self.cfg.balance_block_id)),
                        page: Some(pb_v1::PageResponse {
                            next_page_token: self.cfg.page1_token.clone(),
                        }),
                    },
                )),
            }));
        }

        if token != self.cfg.expected_page2_token {
            return Err(Status::invalid_argument(
                "unexpected upstream balance cursor",
            ));
        }

        let (f, l, amt, key) = &self.cfg.page2_note;
        Ok(Response::new(pb_pub::WalletGetBalanceResponse {
            result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                pb_v2::Balance {
                    notes: vec![v1_balance_entry(*f, *l, *amt, key)],
                    height: Some(pb_v1::BlockHeight { value: 205_500 }),
                    block_id: Some(encode_hash(self.cfg.balance_block_id)),
                    page: Some(pb_v1::PageResponse {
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
        self.cfg.hits.fetch_add(1, Ordering::SeqCst);
        if self.cfg.send_tx_ok {
            Ok(Response::new(pb_pub::WalletSendTransactionResponse {
                result: Some(pb_pub::wallet_send_transaction_response::Result::Ack(
                    pb_v1::Acknowledged {},
                )),
            }))
        } else {
            Ok(Response::new(pb_pub::WalletSendTransactionResponse {
                result: Some(pb_pub::wallet_send_transaction_response::Result::Error(
                    pb_v1::ErrorStatus {
                        code: pb_v1::ErrorCode::PokeFailed as i32,
                        message: self.cfg.send_tx_err_msg.clone(),
                        details: Some("SECRET_OPERATOR_DETAILS".to_owned()),
                    },
                )),
            }))
        }
    }

    async fn transaction_accepted(
        &self,
        _request: Request<pb_pub::TransactionAcceptedRequest>,
    ) -> Result<Response<pb_pub::TransactionAcceptedResponse>, Status> {
        self.cfg.hits.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(pb_pub::TransactionAcceptedResponse {
            result: Some(pb_pub::transaction_accepted_response::Result::Accepted(
                self.cfg.tx_accepted_val,
            )),
        }))
    }
}

#[tonic::async_trait]
impl NockchainBlockService for MockUpstream {
    async fn get_blocks(
        &self,
        request: Request<pb_pub::GetBlocksRequest>,
    ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
        self.cfg.hits.fetch_add(1, Ordering::SeqCst);
        let token = request
            .into_inner()
            .page
            .map(|p| p.page_token)
            .unwrap_or_default();

        if token.is_empty() {
            return Ok(Response::new(pb_pub::GetBlocksResponse {
                result: Some(pb_pub::get_blocks_response::Result::Blocks(
                    pb_pub::BlocksData {
                        blocks: vec![pb_pub::BlockEntry {
                            block_id: Some(encode_hash(d(500))),
                            height: 205_500,
                            parent: Some(encode_hash(d(499))),
                            timestamp: 1_750_000_000,
                            tx_ids: vec![pb_v1::Base58Hash {
                                hash: d(900).to_base58(),
                            }],
                        }],
                        current_height: 205_500,
                        page: Some(pb_v1::PageResponse {
                            next_page_token: self.cfg.blocks_page1_token.clone(),
                        }),
                    },
                )),
            }));
        }

        if token != self.cfg.blocks_expected_page2_token {
            return Err(Status::invalid_argument(
                "unexpected upstream blocks cursor",
            ));
        }

        Ok(Response::new(pb_pub::GetBlocksResponse {
            result: Some(pb_pub::get_blocks_response::Result::Blocks(
                pb_pub::BlocksData {
                    blocks: vec![pb_pub::BlockEntry {
                        block_id: Some(encode_hash(d(499))),
                        height: 205_499,
                        parent: Some(encode_hash(d(498))),
                        timestamp: 1_749_999_900,
                        tx_ids: vec![],
                    }],
                    current_height: 205_500,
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
        self.cfg.hits.fetch_add(1, Ordering::SeqCst);
        let details = pb_pub::BlockDetails {
            block_id: Some(encode_hash(d(500))),
            height: 205_500,
            parent: Some(encode_hash(d(499))),
            pow: Some(pb_pub::ProofOfWork {
                present: true,
                raw_proof: None,
            }),
            timestamp: 1_750_000_000,
            epoch_counter: 12,
            target: Some(pb_bignum_u64(10_000)),
            accumulated_work: Some(pb_bignum_u64(999_999)),
            tx_ids: vec![pb_v1::Base58Hash {
                hash: d(900).to_base58(),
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
                raw: b"verified".to_vec(),
                decoded: "verified".to_owned(),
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
        self.cfg.hits.fetch_add(1, Ordering::SeqCst);
        if self.cfg.tx_pending {
            return Ok(Response::new(pb_pub::GetTransactionBlockResponse {
                result: Some(pb_pub::get_transaction_block_response::Result::Pending(
                    pb_pub::TransactionPending {},
                )),
            }));
        }
        Ok(Response::new(pb_pub::GetTransactionBlockResponse {
            result: Some(pb_pub::get_transaction_block_response::Result::Block(
                pb_pub::TransactionBlockData {
                    block_id: Some(encode_hash(d(500))),
                    height: 205_500,
                    parent: Some(encode_hash(d(499))),
                    timestamp: 1_750_000_000,
                },
            )),
        }))
    }

    async fn get_transaction_details(
        &self,
        request: Request<pb_pub::GetTransactionDetailsRequest>,
    ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
        self.cfg.hits.fetch_add(1, Ordering::SeqCst);
        if self.cfg.tx_pending {
            return Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
                result: Some(pb_pub::get_transaction_details_response::Result::Pending(
                    pb_pub::TransactionPending {},
                )),
            }));
        }
        let tx_id = match request.into_inner().tx_id {
            Some(h) => h.hash,
            None => String::new(),
        };
        Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
            result: Some(pb_pub::get_transaction_details_response::Result::Details(
                pb_pub::TransactionDetails {
                    tx_id,
                    block_id: Some(encode_hash(d(500))),
                    height: 205_500,
                    timestamp: 1_750_000_000,
                    version: 1,
                    size_bytes: 512,
                    total_input: None,
                    total_output_required: Some(
                        pb_pub::transaction_details::TotalOutputRequired::TotalOutput(
                            pb_v1::Nicks { value: 65_536 },
                        ),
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
                    parent: Some(encode_hash(d(499))),
                },
            )),
        }))
    }
}

async fn spawn_upstream(cfg: UpstreamCfg) -> (String, Arc<AtomicUsize>) {
    let hits = cfg.hits.clone();
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind upstream");
    let addr = must(listener.local_addr(), "upstream local_addr");
    let node = MockUpstream { cfg: Arc::new(cfg) };
    let incoming = TcpListenerStream::new(listener);
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(NockchainServiceServer::new(node.clone()))
            .add_service(NockchainBlockServiceServer::new(node))
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{addr}"), hits)
}

async fn spawn_proxy(
    upstreams: &[String],
    quorum: usize,
    timeout_secs: u64,
    session_epoch: u64,
) -> (String, Arc<VaneDriver>, oneshot::Sender<()>) {
    let cfg = must(
        VaneConfig::new(
            upstreams,
            Some(quorum),
            DEFAULT_MAX_HEIGHT_SKEW,
            Duration::from_secs(1),
            Duration::from_secs(timeout_secs),
            1,
        ),
        "valid proxy config",
    );
    let driver = Arc::new(must(
        VaneDriver::new(cfg, session_epoch),
        "construct proxy VaneDriver",
    ));
    let proxy = VerifyingProxyServer::new(driver.clone());

    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind proxy");
    let addr = must(listener.local_addr(), "proxy local_addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = proxy
            .serve_with_incoming_shutdown(listener, async {
                let _ = rx_stop.await;
            })
            .await;
    });
    (format!("http://{addr}"), driver, tx_stop)
}

async fn connect_channel(url: String) -> Channel {
    let ep = must(Endpoint::from_shared(url), "parse local proxy uri");
    must(ep.connect().await, "connect local proxy channel")
}

fn valid_raw_tx(tx_id: Digest) -> pb_v2::RawTransaction {
    pb_v2::RawTransaction {
        version: Some(pb_v1::NoteVersion { value: 1 }),
        id: Some(encode_hash(tx_id)),
        spends: vec![pb_v2::SpendEntry {
            name: Some(pb_name(d(10), d(110))),
            spend: None,
        }],
    }
}

#[tokio::test]
async fn wallet_autopager_paginates_disjoint_pages_and_rejects_cross_session_cursor() {
    let (u0, _) = spawn_upstream(UpstreamCfg::standard("tok-a", "blk-a")).await;
    let (u1, _) = spawn_upstream(UpstreamCfg::standard("tok-b", "blk-b")).await;

    let (proxy1_url, _, stop1) = spawn_proxy(&[u0.clone(), u1.clone()], 2, 5, 1).await;
    let (proxy2_url, _, stop2) = spawn_proxy(&[u0, u1], 2, 5, 2).await;

    let mut wallet1 = NockchainServiceClient::new(connect_channel(proxy1_url).await);
    let mut wallet2 = NockchainServiceClient::new(connect_channel(proxy2_url).await);

    // Emulate unmodified `nockchain-wallet` autopager across 2 disjoint pages:
    // Page 1 has ONLY (d(10), d(110)) = 100_000 nicks; Page 2 has ONLY (d(20), d(220)) = 250_000 nicks.
    let mut page_token = String::new();
    let mut first_page_token = String::new();
    let mut all_notes = Vec::new();
    let mut snap_h = None;
    let mut snap_id = None;
    let mut pages = 0usize;

    loop {
        let resp = must(
            wallet1
                .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                    selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                        pb_v1::Base58Hash {
                            hash: d(10).to_base58(),
                        },
                    )),
                    page: Some(pb_v1::PageRequest {
                        client_page_items_limit: 0,
                        page_token: page_token.clone(),
                        max_bytes: 0,
                    }),
                })
                .await,
            "wallet_get_balance page",
        )
        .into_inner();
        let bal = match resp.result {
            Some(pb_pub::wallet_get_balance_response::Result::Balance(b)) => b,
            other => panic!("expected Balance, got {other:?}"),
        };
        if snap_h.is_none() {
            snap_h = bal.height;
            snap_id = bal.block_id;
        }
        assert_eq!(bal.height, snap_h);
        assert_eq!(bal.block_id, snap_id);
        all_notes.extend(bal.notes);
        pages += 1;

        let next = bal.page.map(|p| p.next_page_token).unwrap_or_default();
        if pages == 1 {
            assert!(next.starts_with("nkt1:0000000000000001:"));
            first_page_token = next.clone();
        }
        if next.is_empty() {
            break;
        }
        page_token = next;
    }

    assert_eq!(pages, 2);
    assert_eq!(all_notes.len(), 2);
    assert_eq!(all_notes[0].name, Some(pb_name(d(10), d(110))));
    assert_eq!(all_notes[1].name, Some(pb_name(d(10), d(220))));

    let total_nicks: u64 = all_notes
        .iter()
        .map(|entry| match &entry.note {
            Some(pb_v2::Note {
                note_version: Some(pb_v2::note::NoteVersion::V1(v1)),
            }) => v1.assets.map(|a| a.value).unwrap_or(0),
            other => panic!("expected V1 note, got {other:?}"),
        })
        .sum();
    assert_eq!(total_nicks, 350_000);

    // TC-15: Presenting session 1's cursor token to session 2 (distinct epoch = 2) MUST fail!
    let cross_err = match wallet2
        .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
            selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                pb_v1::Base58Hash {
                    hash: d(10).to_base58(),
                },
            )),
            page: Some(pb_v1::PageRequest {
                client_page_items_limit: 0,
                page_token: first_page_token,
                max_bytes: 0,
            }),
        })
        .await
    {
        Ok(v) => panic!("cross-session cursor must be rejected, got {v:?}"),
        Err(s) => s,
    };
    assert_eq!(cross_err.code(), Code::InvalidArgument);

    let _ = stop1.send(());
    let _ = stop2.send(());
}

#[tokio::test]
async fn all_seven_rpcs_work_end_to_end_and_metrics_is_unimplemented() {
    let (u0, h0) = spawn_upstream(UpstreamCfg::standard("tok-a", "blk-a")).await;
    let (u1, h1) = spawn_upstream(UpstreamCfg::standard("tok-b", "blk-b")).await;
    let (proxy_url, _, stop) = spawn_proxy(&[u0, u1], 2, 5, 7).await;

    let chan = connect_channel(proxy_url).await;
    let mut svc = NockchainServiceClient::new(chan.clone());
    let mut blk = NockchainBlockServiceClient::new(chan.clone());
    let mut metrics = NockchainMetricsServiceClient::new(chan);

    // TC-10: tx_id != raw_tx.id -> InvalidArgument with ZERO upstream hits!
    let bad_tx_err = match svc
        .wallet_send_transaction(pb_pub::WalletSendTransactionRequest {
            tx_id: Some(encode_hash(d(900))),
            raw_tx: Some(valid_raw_tx(d(901))),
        })
        .await
    {
        Ok(v) => panic!("mismatched tx_id must fail, got {v:?}"),
        Err(s) => s,
    };
    assert_eq!(bad_tx_err.code(), Code::InvalidArgument);
    assert_eq!(h0.load(Ordering::SeqCst), 0);
    assert_eq!(h1.load(Ordering::SeqCst), 0);

    // Missing version / empty spends -> InvalidArgument with ZERO upstream hits!
    let empty_spends_err = match svc
        .wallet_send_transaction(pb_pub::WalletSendTransactionRequest {
            tx_id: Some(encode_hash(d(900))),
            raw_tx: Some(pb_v2::RawTransaction {
                version: Some(pb_v1::NoteVersion { value: 1 }),
                id: Some(encode_hash(d(900))),
                spends: Vec::new(),
            }),
        })
        .await
    {
        Ok(v) => panic!("empty spends must fail, got {v:?}"),
        Err(s) => s,
    };
    assert_eq!(empty_spends_err.code(), Code::InvalidArgument);
    assert_eq!(h0.load(Ordering::SeqCst), 0);
    assert_eq!(h1.load(Ordering::SeqCst), 0);

    // 2/2 WalletSendTransaction Ack
    let send_resp = must(
        svc.wallet_send_transaction(pb_pub::WalletSendTransactionRequest {
            tx_id: Some(encode_hash(d(900))),
            raw_tx: Some(valid_raw_tx(d(900))),
        })
        .await,
        "2/2 send_tx",
    )
    .into_inner();
    assert!(matches!(
        send_resp.result,
        Some(pb_pub::wallet_send_transaction_response::Result::Ack(_))
    ));

    // TransactionAccepted
    let acc = must(
        svc.transaction_accepted(pb_pub::TransactionAcceptedRequest {
            tx_id: Some(pb_v1::Base58Hash {
                hash: d(900).to_base58(),
            }),
        })
        .await,
        "2/2 tx_accepted",
    )
    .into_inner();
    assert!(matches!(
        acc.result,
        Some(pb_pub::transaction_accepted_response::Result::Accepted(
            true
        ))
    ));

    // GetBlocks (2 pages via opaque client cursor)
    let p1 = must(
        blk.get_blocks(pb_pub::GetBlocksRequest { page: None })
            .await,
        "get_blocks p1",
    )
    .into_inner();
    let b1 = match p1.result {
        Some(pb_pub::get_blocks_response::Result::Blocks(b)) => b,
        other => panic!("expected Blocks, got {other:?}"),
    };
    assert_eq!(b1.blocks.len(), 1);
    assert_eq!(b1.blocks[0].height, 205_500);
    let blk_cursor = b1.page.map(|p| p.next_page_token).unwrap_or_default();
    assert!(blk_cursor.starts_with("nkt1:0000000000000007:"));

    let p2 = must(
        blk.get_blocks(pb_pub::GetBlocksRequest {
            page: Some(pb_v1::PageRequest {
                client_page_items_limit: 0,
                page_token: blk_cursor,
                max_bytes: 0,
            }),
        })
        .await,
        "get_blocks p2",
    )
    .into_inner();
    let b2 = match p2.result {
        Some(pb_pub::get_blocks_response::Result::Blocks(b)) => b,
        other => panic!("expected Blocks p2, got {other:?}"),
    };
    assert_eq!(b2.blocks.len(), 1);
    assert_eq!(b2.blocks[0].height, 205_499);
    assert!(b2
        .page
        .map(|p| p.next_page_token)
        .unwrap_or_default()
        .is_empty());

    // GetBlockDetails
    let det = must(
        blk.get_block_details(pb_pub::GetBlockDetailsRequest {
            selector: Some(pb_pub::get_block_details_request::Selector::Height(205_500)),
        })
        .await,
        "get_block_details",
    )
    .into_inner();
    match det.result {
        Some(pb_pub::get_block_details_response::Result::Details(d_pb)) => {
            assert_eq!(d_pb.height, 205_500);
            assert_eq!(d_pb.raw_page_bytes, Some(147_408));
        }
        other => panic!("expected Details, got {other:?}"),
    }

    // GetTransactionBlock (Confirmed)
    let tb = must(
        blk.get_transaction_block(pb_pub::GetTransactionBlockRequest {
            tx_id: Some(pb_v1::Base58Hash {
                hash: d(900).to_base58(),
            }),
        })
        .await,
        "get_transaction_block",
    )
    .into_inner();
    assert!(matches!(
        tb.result,
        Some(pb_pub::get_transaction_block_response::Result::Block(_))
    ));

    // GetTransactionDetails (Confirmed)
    let td = must(
        blk.get_transaction_details(pb_pub::GetTransactionDetailsRequest {
            tx_id: Some(pb_v1::Base58Hash {
                hash: d(900).to_base58(),
            }),
        })
        .await,
        "get_transaction_details",
    )
    .into_inner();
    assert!(matches!(
        td.result,
        Some(pb_pub::get_transaction_details_response::Result::Details(_))
    ));

    // Unallowlisted NockchainMetricsService MUST return Unimplemented
    let metrics_err = match metrics
        .get_explorer_metrics(pb_pub::GetExplorerMetricsRequest {})
        .await
    {
        Ok(v) => panic!("metrics service must not be exposed, got {v:?}"),
        Err(s) => s,
    };
    assert_eq!(metrics_err.code(), Code::Unimplemented);

    let _ = stop.send(());
}

#[tokio::test]
async fn partial_broadcast_and_propagation_skew_surface_exact_redacted_unavailable() {
    let u0_cfg = UpstreamCfg::standard("", "");
    let mut u1_cfg = UpstreamCfg::standard("", "");
    u1_cfg.send_tx_ok = false;
    u1_cfg.send_tx_err_msg = "\x1b[31mINJECT_BROADCAST\x1b[0m".to_owned();
    u1_cfg.tx_accepted_val = false;

    let (u0, _) = spawn_upstream(u0_cfg).await;
    let (u1, _) = spawn_upstream(u1_cfg).await;
    let (proxy_url, _, stop) = spawn_proxy(&[u0, u1], 2, 5, 11).await;

    let mut svc = NockchainServiceClient::new(connect_channel(proxy_url).await);

    // TC-08: 1/2 partial broadcast -> Code::Unavailable with exact accepted=1/2 & required_k=2,
    // and ZERO untrusted operator ANSI/error text.
    let err = match svc
        .wallet_send_transaction(pb_pub::WalletSendTransactionRequest {
            tx_id: Some(encode_hash(d(900))),
            raw_tx: Some(valid_raw_tx(d(900))),
        })
        .await
    {
        Ok(v) => panic!("1/2 broadcast must not return Ack, got {v:?}"),
        Err(s) => s,
    };
    assert_eq!(err.code(), Code::Unavailable);
    assert!(err.message().contains("accepted=1/2"));
    assert!(err.message().contains("required_k=2"));
    assert!(!err.message().contains("INJECT_BROADCAST"));
    assert!(!err.message().contains("SECRET_OPERATOR_DETAILS"));
    assert!(!err.message().contains('\x1b'));

    // Propagation skew (true vs false on TransactionAccepted) -> Code::Unavailable
    let skew_err = match svc
        .transaction_accepted(pb_pub::TransactionAcceptedRequest {
            tx_id: Some(pb_v1::Base58Hash {
                hash: d(900).to_base58(),
            }),
        })
        .await
    {
        Ok(v) => panic!("propagation skew must fail, got {v:?}"),
        Err(s) => s,
    };
    assert_eq!(skew_err.code(), Code::Unavailable);

    let _ = stop.send(());
}

#[tokio::test]
async fn split_brain_balance_divergence_returns_data_loss_and_redacts_sentinels() {
    // TC-09: Inject distinctive sentinel note name, cursor token, and ANSI escape into conflicting replies.
    let sentinel_first = d(701);
    let sentinel_last = d(801);
    let sentinel_cursor = "SECRET_CURSOR_777";
    let sentinel_ansi = "\x1b[31mINJECT\x1b[0m";

    let mut u0_cfg = UpstreamCfg::standard(sentinel_cursor, "");
    u0_cfg.page1_note = (
        sentinel_first,
        sentinel_last,
        100_000,
        sentinel_ansi.to_owned(),
    );

    let mut u1_cfg = UpstreamCfg::standard(sentinel_cursor, "");
    u1_cfg.balance_block_id = d(999);
    u1_cfg.page1_note = (
        sentinel_first,
        sentinel_last,
        100_000,
        sentinel_ansi.to_owned(),
    );

    let (u0, _) = spawn_upstream(u0_cfg).await;
    let (u1, _) = spawn_upstream(u1_cfg).await;
    let (proxy_url, _, stop) = spawn_proxy(&[u0, u1], 2, 5, 13).await;

    let mut svc = NockchainServiceClient::new(connect_channel(proxy_url).await);
    let err = match svc
        .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
            selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                pb_v1::Base58Hash {
                    hash: sentinel_first.to_base58(),
                },
            )),
            page: None,
        })
        .await
    {
        Ok(v) => panic!("split-brain balance must return DataLoss, got {v:?}"),
        Err(s) => s,
    };
    assert_eq!(err.code(), Code::DataLoss);
    let msg = err.message();
    assert!(!msg.contains(&sentinel_first.to_base58()));
    assert!(!msg.contains(&sentinel_last.to_base58()));
    assert!(!msg.contains(sentinel_cursor));
    assert!(!msg.contains("INJECT"));
    assert!(!msg.contains('\x1b'));

    let _ = stop.send(());
}

#[tokio::test]
async fn client_disconnect_mid_flight_drains_kernel_active_requests() {
    // TC-06: With hanging upstreams, prove live hazard (`active_request_count() == 1`),
    // drop the client RPC future, then assert `active_request_count() == 0`.
    let mut u0_cfg = UpstreamCfg::standard("", "");
    u0_cfg.hang_balance = Some(Duration::from_secs(10));
    let mut u1_cfg = UpstreamCfg::standard("", "");
    u1_cfg.hang_balance = Some(Duration::from_secs(10));

    let (u0, _) = spawn_upstream(u0_cfg).await;
    let (u1, _) = spawn_upstream(u1_cfg).await;
    let (proxy_url, driver, stop) = spawn_proxy(&[u0, u1], 2, 10, 17).await;

    let mut svc = NockchainServiceClient::new(connect_channel(proxy_url).await);

    let rpc_task = tokio::spawn(async move {
        let _ = svc
            .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: d(10).to_base58(),
                    },
                )),
                page: None,
            })
            .await;
    });

    // Wait up to 2s for the server handler to register the live in-flight request in KernelState.
    let mut observed_live = false;
    for _ in 0..100 {
        if driver.active_request_count() == 1 {
            observed_live = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        observed_live,
        "expected active_request_count() == 1 while upstreams are hanging"
    );

    // Abort/drop the client task so tonic cancels the server RPC future and triggers PendingDrainGuard::drop.
    rpc_task.abort();
    let _ = rpc_task.await;

    let mut drained = false;
    for _ in 0..100 {
        if driver.active_request_count() == 0 {
            drained = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        drained,
        "expected active_request_count() == 0 after mid-flight disconnect, got {}",
        driver.active_request_count()
    );

    let _ = stop.send(());
}
