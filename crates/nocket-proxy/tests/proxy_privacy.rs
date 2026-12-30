//! Hermetic end-to-end integration tests for `nocket serve` wallet privacy (`PRIV-PROXY-02`..`05`).
//!
//! Spins up real local mock `tonic` upstreams + real `VerifyingProxyServer::with_privacy` on
//! `127.0.0.1:0` and asserts every wire transcript, asymmetric corpus isolation, anti-whale /
//! zero-UTXO filtering, static pool, continuation page, skew-retry cover, and fail-closed contract.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nocket_core::quorum::DEFAULT_MAX_HEIGHT_SKEW;
use nocket_core::rpc::SchnorrPubkey;
use nocket_core::{coinbase_v1_first_name, Digest};
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use nocket_proto::public::v2::nockchain_service_client::NockchainServiceClient;
use nocket_proto::public::v2::nockchain_service_server::{
    NockchainService, NockchainServiceServer,
};
use nocket_proxy::config::VaneConfig;
use nocket_proxy::driver::VaneDriver;
use nocket_proxy::privacy::{load_static_decoy_pool, PrivacyConfig};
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

fn cb_first(lock_hash: Digest) -> Digest {
    must(coinbase_v1_first_name(lock_hash), "coinbase v1 first_name")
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
                origin_page: Some(pb_v1::BlockHeight { value: 1 }),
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

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecordedBalanceCall {
    selector_first_name: Option<Digest>,
    is_legacy_address: bool,
    limit: u32,
    max_bytes: u64,
    page_token: String,
}

#[derive(Clone)]
struct MockBalanceEntry {
    notes: Vec<pb_v2::BalanceEntry>,
    next_page_token: String,
    page2_notes: Vec<pb_v2::BalanceEntry>,
    height: u64,
    block_id: Digest,
}

#[derive(Clone)]
struct MockBlock {
    height: u64,
    block_id: Digest,
    parent: Digest,
    coinbase_v1: Vec<(Digest, u64)>,
}

struct MockPrivacyUpstreamState {
    tip_height: u64,
    fail_all_block_rpcs: bool,
    blocks: BTreeMap<u64, MockBlock>,
    balances: BTreeMap<Digest, MockBalanceEntry>,
    /// Optional per-call height override sequence for `real` digest (to test `HeightSkew` retry).
    skew_heights_for: Option<(Digest, Vec<u64>)>,
    skew_call_idx: AtomicUsize,
    /// Optional: fail decoy `WalletGetBalance` calls (any selector != `allow_only`).
    fail_decoys_except: Option<Digest>,
    block_rpc_count: AtomicUsize,
    balance_calls: Mutex<Vec<RecordedBalanceCall>>,
    recording_enabled: AtomicBool,
}

impl MockPrivacyUpstreamState {
    fn new(tip_height: u64) -> Self {
        Self {
            tip_height,
            fail_all_block_rpcs: false,
            blocks: BTreeMap::new(),
            balances: BTreeMap::new(),
            skew_heights_for: None,
            skew_call_idx: AtomicUsize::new(0),
            fail_decoys_except: None,
            block_rpc_count: AtomicUsize::new(0),
            balance_calls: Mutex::new(Vec::new()),
            recording_enabled: AtomicBool::new(false),
        }
    }

    fn start_recording(&self) {
        if let Ok(mut g) = self.balance_calls.lock() {
            g.clear();
        }
        self.recording_enabled.store(true, Ordering::SeqCst);
    }

    fn recorded_calls(&self) -> Vec<RecordedBalanceCall> {
        match self.balance_calls.lock() {
            Ok(g) => g.clone(),
            Err(_) => panic!("balance_calls mutex poisoned"),
        }
    }

    fn block_rpc_count(&self) -> usize {
        self.block_rpc_count.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MockPrivacyUpstream {
    state: Arc<MockPrivacyUpstreamState>,
}

#[tonic::async_trait]
impl NockchainService for MockPrivacyUpstream {
    async fn wallet_get_balance(
        &self,
        request: Request<pb_pub::WalletGetBalanceRequest>,
    ) -> Result<Response<pb_pub::WalletGetBalanceResponse>, Status> {
        let inner = request.into_inner();
        let page = inner.page.unwrap_or(pb_v1::PageRequest {
            client_page_items_limit: 0,
            page_token: String::new(),
            max_bytes: 0,
        });

        let (selector_first_name, is_legacy_address) = match inner.selector {
            Some(pb_pub::wallet_get_balance_request::Selector::FirstName(h)) => {
                (Digest::from_base58(&h.hash).ok(), false)
            }
            Some(pb_pub::wallet_get_balance_request::Selector::Address(_)) => (None, true),
            None => (None, false),
        };

        if self.state.recording_enabled.load(Ordering::SeqCst) {
            if let Ok(mut g) = self.state.balance_calls.lock() {
                g.push(RecordedBalanceCall {
                    selector_first_name,
                    is_legacy_address,
                    limit: page.client_page_items_limit,
                    max_bytes: page.max_bytes,
                    page_token: page.page_token.clone(),
                });
            }
        }

        let Some(first_name) = selector_first_name else {
            return Err(Status::invalid_argument("missing or legacy selector"));
        };

        if let Some(allowed) = self.state.fail_decoys_except {
            if first_name != allowed && self.state.recording_enabled.load(Ordering::SeqCst) {
                return Err(Status::internal("simulated decoy upstream fault"));
            }
        }

        let entry = self.state.balances.get(&first_name);
        let (notes, next_token, mut height, block_id) = match entry {
            Some(e) if page.page_token.is_empty() => (
                e.notes.clone(),
                e.next_page_token.clone(),
                e.height,
                e.block_id,
            ),
            Some(e) if page.page_token == e.next_page_token && !e.next_page_token.is_empty() => {
                (e.page2_notes.clone(), String::new(), e.height, e.block_id)
            }
            Some(_) => return Err(Status::invalid_argument("unexpected upstream page token")),
            None => (Vec::new(), String::new(), self.state.tip_height, d(9_999)),
        };

        if let Some((skew_target, heights)) = &self.state.skew_heights_for {
            if *skew_target == first_name && self.state.recording_enabled.load(Ordering::SeqCst) {
                let idx = self.state.skew_call_idx.fetch_add(1, Ordering::SeqCst);
                if let Some(&override_h) = heights.get(idx) {
                    height = override_h;
                }
            }
        }

        Ok(Response::new(pb_pub::WalletGetBalanceResponse {
            result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
                pb_v2::Balance {
                    notes,
                    height: Some(pb_v1::BlockHeight { value: height }),
                    block_id: Some(encode_hash(block_id)),
                    page: Some(pb_v1::PageResponse {
                        next_page_token: next_token,
                    }),
                },
            )),
        }))
    }

    async fn wallet_send_transaction(
        &self,
        _request: Request<pb_pub::WalletSendTransactionRequest>,
    ) -> Result<Response<pb_pub::WalletSendTransactionResponse>, Status> {
        Ok(Response::new(pb_pub::WalletSendTransactionResponse {
            result: Some(pb_pub::wallet_send_transaction_response::Result::Ack(
                pb_v1::Acknowledged {},
            )),
        }))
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
impl NockchainBlockService for MockPrivacyUpstream {
    async fn get_blocks(
        &self,
        _request: Request<pb_pub::GetBlocksRequest>,
    ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
        self.state.block_rpc_count.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_all_block_rpcs {
            return Err(Status::unavailable("mock block service unavailable"));
        }
        let h = self.state.tip_height;
        Ok(Response::new(pb_pub::GetBlocksResponse {
            result: Some(pb_pub::get_blocks_response::Result::Blocks(
                pb_pub::BlocksData {
                    blocks: vec![pb_pub::BlockEntry {
                        block_id: Some(encode_hash(d(50_000 + h))),
                        height: h,
                        parent: Some(encode_hash(d(50_000 + h.saturating_sub(1)))),
                        timestamp: 1_750_000_000,
                        tx_ids: Vec::new(),
                    }],
                    current_height: h,
                    page: Some(pb_v1::PageResponse {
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
        self.state.block_rpc_count.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_all_block_rpcs {
            return Err(Status::unavailable("mock block details unavailable"));
        }
        let height = match request.into_inner().selector {
            Some(pb_pub::get_block_details_request::Selector::Height(h)) => h,
            _ => return Err(Status::invalid_argument("height selector expected")),
        };
        let Some(blk) = self.state.blocks.get(&height) else {
            return Err(Status::not_found("block not found"));
        };
        let entries = blk
            .coinbase_v1
            .iter()
            .map(|&(lock_hash, amt)| pb_pub::CoinbaseSplitV1Entry {
                lock_hash: Some(pb_v1::Base58Hash {
                    hash: lock_hash.to_base58(),
                }),
                amount: Some(pb_v1::Nicks { value: amt }),
            })
            .collect();
        Ok(Response::new(pb_pub::GetBlockDetailsResponse {
            result: Some(pb_pub::get_block_details_response::Result::Details(
                pb_pub::BlockDetails {
                    block_id: Some(encode_hash(blk.block_id)),
                    height: blk.height,
                    parent: Some(encode_hash(blk.parent)),
                    pow: Some(pb_pub::ProofOfWork {
                        present: false,
                        raw_proof: None,
                    }),
                    timestamp: 1_750_000_000 + blk.height,
                    epoch_counter: 1,
                    target: Some(pb_bignum_u64(100)),
                    accumulated_work: Some(pb_bignum_u64(1000 + blk.height)),
                    tx_ids: Vec::new(),
                    coinbase: Some(pb_pub::CoinbaseSplit {
                        version: Some(pb_pub::coinbase_split::Version::V1(
                            pb_pub::CoinbaseSplitV1 { entries },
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
        Err(Status::unimplemented("unused in privacy test"))
    }

    async fn get_transaction_details(
        &self,
        _request: Request<pb_pub::GetTransactionDetailsRequest>,
    ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
        Err(Status::unimplemented("unused in privacy test"))
    }
}

struct RunningServer {
    addr: String,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl RunningServer {
    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.handle.await;
    }
}

async fn spawn_mock_upstream(state: Arc<MockPrivacyUpstreamState>) -> RunningServer {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind mock upstream");
    let addr = format!("http://{}", must(listener.local_addr(), "local addr"));
    let (tx, rx) = oneshot::channel::<()>();
    let svc = MockPrivacyUpstream { state };
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(NockchainServiceServer::new(svc.clone()))
            .add_service(NockchainBlockServiceServer::new(svc))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                let _ = rx.await;
            })
            .await;
    });
    RunningServer {
        addr,
        shutdown: Some(tx),
        handle,
    }
}

async fn spawn_proxy(
    endpoints: &[String],
    quorum: usize,
    privacy: PrivacyConfig,
) -> (RunningServer, Arc<VaneDriver>) {
    let cfg = must(
        VaneConfig::new(
            endpoints,
            Some(quorum),
            DEFAULT_MAX_HEIGHT_SKEW,
            Duration::from_secs(2),
            Duration::from_secs(20),
            2,
        ),
        "vane config",
    );
    let driver = Arc::new(must(VaneDriver::new(cfg, 42), "vane driver"));
    let proxy = must(
        VerifyingProxyServer::with_privacy(Arc::clone(&driver), privacy),
        "verifying proxy with privacy",
    );
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind proxy");
    let addr = format!("http://{}", must(listener.local_addr(), "proxy addr"));
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = proxy
            .serve_with_incoming_shutdown(listener, async {
                let _ = rx.await;
            })
            .await;
    });
    (
        RunningServer {
            addr,
            shutdown: Some(tx),
            handle,
        },
        driver,
    )
}

async fn connect_client(addr: &str) -> NockchainServiceClient<Channel> {
    let ep = must(Endpoint::from_shared(addr.to_owned()), "client endpoint");
    let channel = must(ep.connect().await, "connect client");
    NockchainServiceClient::new(channel)
}

fn populate_disjoint_chains(
    up0: &mut MockPrivacyUpstreamState,
    up1: &mut MockPrivacyUpstreamState,
    real_r1: Digest,
    real_r2: Digest,
) -> (
    BTreeSet<Digest>,
    BTreeSet<Digest>,
    BTreeSet<Digest>,
    Digest,
    Digest,
    Digest,
    Digest,
) {
    // 16 blocks (0..=15): even heights go to upstream 0 (`h % 2 == 0`), odd heights to upstream 1 (`h % 2 == 1`).
    // Each upstream has 6 live non-whale exclusive digests + 2 shared digests + 1 zero-UTXO + 1 whale.
    let shared_locks = [d(500), d(501)];
    let shared_firsts: BTreeSet<Digest> = shared_locks.iter().map(|&l| cb_first(l)).collect();

    let mut a_only = BTreeSet::new();
    let mut b_only = BTreeSet::new();
    let zero_a = cb_first(d(700));
    let whale_a = cb_first(d(701));
    let zero_b = cb_first(d(800));
    let whale_b = cb_first(d(801));

    for i in 0..6u64 {
        let h_even = i * 2;
        let lock_a = d(100 + i);
        let first_a = cb_first(lock_a);
        a_only.insert(first_a);
        let mut cb_entries = vec![(lock_a, 10_000)];
        if i < 2 {
            cb_entries.push((shared_locks[i as usize], 10_000));
        }
        up0.blocks.insert(
            h_even,
            MockBlock {
                height: h_even,
                block_id: d(20_000 + h_even),
                parent: d(20_000 + h_even.saturating_sub(1)),
                coinbase_v1: cb_entries,
            },
        );
        up0.balances.insert(
            first_a,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(first_a, d(300 + i), 10_000, "a")],
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 15,
                block_id: d(20_015),
            },
        );

        let h_odd = i * 2 + 1;
        let lock_b = d(200 + i);
        let first_b = cb_first(lock_b);
        b_only.insert(first_b);
        let mut cb_entries_b = vec![(lock_b, 20_000)];
        if i < 2 {
            cb_entries_b.push((shared_locks[i as usize], 20_000));
        }
        up1.blocks.insert(
            h_odd,
            MockBlock {
                height: h_odd,
                block_id: d(20_000 + h_odd),
                parent: d(20_000 + h_odd.saturating_sub(1)),
                coinbase_v1: cb_entries_b,
            },
        );
        up1.balances.insert(
            first_b,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(first_b, d(400 + i), 20_000, "b")],
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 15,
                block_id: d(20_015),
            },
        );
    }

    // Add zero-UTXO and live-whale candidates on heights 12 (up0) and 13 (up1).
    up0.blocks.insert(
        12,
        MockBlock {
            height: 12,
            block_id: d(20_012),
            parent: d(20_011),
            coinbase_v1: vec![(d(700), 1_000), (d(701), 1_000)],
        },
    );
    up0.balances.insert(
        zero_a,
        MockBalanceEntry {
            notes: Vec::new(),
            next_page_token: String::new(),
            page2_notes: Vec::new(),
            height: 15,
            block_id: d(20_015),
        },
    );
    up0.balances.insert(
        whale_a,
        MockBalanceEntry {
            notes: vec![v1_balance_entry(whale_a, d(750), 999_999, "whale")],
            next_page_token: "whale-page-2".to_owned(),
            page2_notes: vec![v1_balance_entry(whale_a, d(751), 999_999, "whale2")],
            height: 15,
            block_id: d(20_015),
        },
    );

    up1.blocks.insert(
        13,
        MockBlock {
            height: 13,
            block_id: d(20_013),
            parent: d(20_012),
            coinbase_v1: vec![(d(800), 1_000), (d(801), 1_000)],
        },
    );
    up1.balances.insert(
        zero_b,
        MockBalanceEntry {
            notes: Vec::new(),
            next_page_token: String::new(),
            page2_notes: Vec::new(),
            height: 15,
            block_id: d(20_015),
        },
    );
    up1.balances.insert(
        whale_b,
        MockBalanceEntry {
            notes: vec![v1_balance_entry(whale_b, d(850), 999_999, "whale")],
            next_page_token: "whale-page-2".to_owned(),
            page2_notes: vec![v1_balance_entry(whale_b, d(851), 999_999, "whale2")],
            height: 15,
            block_id: d(20_015),
        },
    );

    // Shared digests are live on both upstreams (so they WOULD be harvested by both if not subtracted).
    for &sf in &shared_firsts {
        for up in [&mut *up0, &mut *up1] {
            up.balances.insert(
                sf,
                MockBalanceEntry {
                    notes: vec![v1_balance_entry(sf, d(550), 5_000, "shared")],
                    next_page_token: String::new(),
                    page2_notes: Vec::new(),
                    height: 15,
                    block_id: d(20_015),
                },
            );
        }
    }

    // Real wallet addresses R1 (2 pages) and R2 (1 page) on both upstreams.
    for (idx, up) in [&mut *up0, &mut *up1].into_iter().enumerate() {
        up.balances.insert(
            real_r1,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(real_r1, d(9001), 777_000, "r1-p1")],
                next_page_token: format!("up{idx}-cursor-p2"),
                page2_notes: vec![v1_balance_entry(real_r1, d(9002), 333_000, "r1-p2")],
                height: 15,
                block_id: d(20_015),
            },
        );
        up.balances.insert(
            real_r2,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(real_r2, d(9003), 123_000, "r2-p1")],
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 15,
                block_id: d(20_015),
            },
        );
    }

    (
        a_only,
        b_only,
        shared_firsts,
        zero_a,
        whale_a,
        zero_b,
        whale_b,
    )
}

#[tokio::test]
async fn asymmetric_isolation_anti_whale_sticky_polls_wire_page_request_and_continuation() {
    let real_r1 = d(1_001);
    let real_r2 = d(1_002);
    let mut s0 = MockPrivacyUpstreamState::new(15);
    let mut s1 = MockPrivacyUpstreamState::new(15);
    let (a_only, b_only, shared, zero_a, whale_a, zero_b, whale_b) =
        populate_disjoint_chains(&mut s0, &mut s1, real_r1, real_r2);

    let s0 = Arc::new(s0);
    let s1 = Arc::new(s1);
    let srv0 = spawn_mock_upstream(Arc::clone(&s0)).await;
    let srv1 = spawn_mock_upstream(Arc::clone(&s1)).await;

    let endpoints = vec![srv0.addr.clone(), srv1.addr.clone()];
    let decoy_count = 3usize;
    let privacy = must(
        PrivacyConfig::new(decoy_count, Some(0), None, 2),
        "privacy cfg",
    );
    let (proxy, driver) = spawn_proxy(&endpoints, 2, privacy).await;
    let mut client = connect_client(&proxy.addr).await;

    // Warmup runs on first WalletGetBalance; start recording BEFORE calling WalletGetBalance,
    // note that liveness probes use limit=64 while our real call uses distinctive limit=17, max_bytes=123_456.
    // Call once to warm pools, then record 5 consecutive polls cleanly.
    let first_resp = must(
        client
            .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: real_r1.to_base58(),
                    },
                )),
                page: Some(pb_v1::PageRequest {
                    client_page_items_limit: 17,
                    page_token: String::new(),
                    max_bytes: 123_456,
                }),
            })
            .await,
        "warmup + page 1",
    )
    .into_inner();
    let page1_bal = match first_resp.result {
        Some(pb_pub::wallet_get_balance_response::Result::Balance(b)) => b,
        other => panic!("expected balance, got {other:?}"),
    };
    assert_eq!(page1_bal.notes.len(), 1);
    let page2_token = match page1_bal.page {
        Some(p) => p.next_page_token,
        None => panic!("expected page response"),
    };
    assert!(page2_token.starts_with("nkt1:"));

    // 5 consecutive polls on R1: verify sticky cohort, asymmetric isolation, anti-whale/zero-UTXO exclusion,
    // and byte-identical PageRequest fields (limit=17, max_bytes=123_456, page_token="").
    let mut seen_sets_up0: Vec<BTreeSet<Digest>> = Vec::new();
    let mut seen_sets_up1: Vec<BTreeSet<Digest>> = Vec::new();

    for _ in 0..5 {
        s0.start_recording();
        s1.start_recording();
        let resp = must(
            client
                .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                    selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                        pb_v1::Base58Hash {
                            hash: real_r1.to_base58(),
                        },
                    )),
                    page: Some(pb_v1::PageRequest {
                        client_page_items_limit: 17,
                        page_token: String::new(),
                        max_bytes: 123_456,
                    }),
                })
                .await,
            "poll R1",
        )
        .into_inner();
        assert!(matches!(
            resp.result,
            Some(pb_pub::wallet_get_balance_response::Result::Balance(_))
        ));

        let c0 = s0.recorded_calls();
        let c1 = s1.recorded_calls();
        assert_eq!(c0.len(), decoy_count + 1);
        assert_eq!(c1.len(), decoy_count + 1);

        for rec in c0.iter().chain(c1.iter()) {
            assert_eq!(rec.limit, 17);
            assert_eq!(rec.max_bytes, 123_456);
            assert!(rec.page_token.is_empty());
        }

        let set0: BTreeSet<Digest> = c0.iter().filter_map(|r| r.selector_first_name).collect();
        let set1: BTreeSet<Digest> = c1.iter().filter_map(|r| r.selector_first_name).collect();
        assert_eq!(set0.len(), decoy_count + 1);
        assert_eq!(set1.len(), decoy_count + 1);
        assert!(set0.contains(&real_r1));
        assert!(set1.contains(&real_r1));

        for &decoy in set0.iter().filter(|&&x| x != real_r1) {
            assert!(
                b_only.contains(&decoy),
                "up0 decoy must come strictly from B_only"
            );
            assert!(!a_only.contains(&decoy));
            assert!(!shared.contains(&decoy));
            assert_ne!(decoy, zero_b);
            assert_ne!(decoy, whale_b);
        }
        for &decoy in set1.iter().filter(|&&x| x != real_r1) {
            assert!(
                a_only.contains(&decoy),
                "up1 decoy must come strictly from A_only"
            );
            assert!(!b_only.contains(&decoy));
            assert!(!shared.contains(&decoy));
            assert_ne!(decoy, zero_a);
            assert_ne!(decoy, whale_a);
        }

        seen_sets_up0.push(set0);
        seen_sets_up1.push(set1);
    }

    // 5-poll intersection cardinality MUST equal decoy_count + 1 (sticky, zero collapse).
    let inter0 = seen_sets_up0
        .iter()
        .skip(1)
        .fold(seen_sets_up0[0].clone(), |acc, s| {
            acc.intersection(s).copied().collect()
        });
    let inter1 = seen_sets_up1
        .iter()
        .skip(1)
        .fold(seen_sets_up1[0].clone(), |acc, s| {
            acc.intersection(s).copied().collect()
        });
    assert_eq!(inter0.len(), decoy_count + 1);
    assert_eq!(inter1.len(), decoy_count + 1);

    // Poll a different real identity R2 -> distinct cohort on upstream 0 (with pool of 6, 3-of-6).
    s0.start_recording();
    s1.start_recording();
    must(
        client
            .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: real_r2.to_base58(),
                    },
                )),
                page: None,
            })
            .await,
        "poll R2",
    );
    let r2_decoys_0: BTreeSet<Digest> = s0
        .recorded_calls()
        .into_iter()
        .filter_map(|r| r.selector_first_name)
        .filter(|&x| x != real_r2)
        .collect();
    assert_eq!(r2_decoys_0.len(), decoy_count);

    // Continuation page (page_token set): Ok status, N real calls, 0 decoy calls (`TC-10`).
    s0.start_recording();
    s1.start_recording();
    let p2_resp = must(
        client
            .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: real_r1.to_base58(),
                    },
                )),
                page: Some(pb_v1::PageRequest {
                    client_page_items_limit: 17,
                    page_token: page2_token,
                    max_bytes: 123_456,
                }),
            })
            .await,
        "continuation page 2",
    )
    .into_inner();
    assert!(matches!(
        p2_resp.result,
        Some(pb_pub::wallet_get_balance_response::Result::Balance(_))
    ));
    let p2_c0 = s0.recorded_calls();
    let p2_c1 = s1.recorded_calls();
    assert_eq!(p2_c0.len(), 1);
    assert_eq!(p2_c1.len(), 1);
    assert_eq!(p2_c0[0].selector_first_name, Some(real_r1));
    assert_eq!(p2_c1[0].selector_first_name, Some(real_r1));
    assert!(!p2_c0[0].page_token.is_empty());
    assert!(!p2_c1[0].page_token.is_empty());
    assert_eq!(driver.active_request_count(), 0);

    proxy.stop().await;
    srv0.stop().await;
    srv1.stop().await;
}

#[tokio::test]
async fn static_decoy_pool_serves_covered_balance_with_zero_harvest_rpcs() {
    let real = d(2_001);
    let file_digests = [d(3_001), d(3_002), d(3_003), d(3_004), d(3_005)];
    let file_set: BTreeSet<Digest> = file_digests.iter().copied().collect();

    let dir = std::env::temp_dir().join(format!("nocket_static_pool_it_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir), "create temp dir");
    let pool_path = dir.join("decoys.txt");
    let body: String = file_digests
        .iter()
        .map(|dig| format!("{}\n", dig.to_base58()))
        .collect();
    must(std::fs::write(&pool_path, body), "write decoy pool");
    let loaded = must(load_static_decoy_pool(&pool_path), "load static pool");
    let _ = std::fs::remove_dir_all(&dir);

    // Both mock upstreams fail ALL block RPCs so harvesting would fail if attempted.
    let mut s0 = MockPrivacyUpstreamState::new(15);
    let mut s1 = MockPrivacyUpstreamState::new(15);
    s0.fail_all_block_rpcs = true;
    s1.fail_all_block_rpcs = true;
    for up in [&mut s0, &mut s1] {
        up.balances.insert(
            real,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(real, d(9_100), 42_000, "static")],
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 15,
                block_id: d(20_015),
            },
        );
    }
    let s0 = Arc::new(s0);
    let s1 = Arc::new(s1);
    s0.start_recording();
    s1.start_recording();
    let srv0 = spawn_mock_upstream(Arc::clone(&s0)).await;
    let srv1 = spawn_mock_upstream(Arc::clone(&s1)).await;

    let endpoints = vec![srv0.addr.clone(), srv1.addr.clone()];
    let decoy_count = 3usize;
    let privacy = must(
        PrivacyConfig::new(decoy_count, Some(0), Some(loaded), 2),
        "static privacy cfg",
    );
    let (proxy, driver) = spawn_proxy(&endpoints, 2, privacy).await;
    let mut client = connect_client(&proxy.addr).await;

    let resp = must(
        client
            .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: real.to_base58(),
                    },
                )),
                page: None,
            })
            .await,
        "static pool balance",
    )
    .into_inner();
    assert!(matches!(
        resp.result,
        Some(pb_pub::wallet_get_balance_response::Result::Balance(_))
    ));

    // Zero harvest block RPCs AND positive decoy count == N * decoy_count strictly from file set (`TC-11`).
    assert_eq!(s0.block_rpc_count(), 0);
    assert_eq!(s1.block_rpc_count(), 0);
    let decoys0: Vec<Digest> = s0
        .recorded_calls()
        .into_iter()
        .filter_map(|r| r.selector_first_name)
        .filter(|&x| x != real)
        .collect();
    let decoys1: Vec<Digest> = s1
        .recorded_calls()
        .into_iter()
        .filter_map(|r| r.selector_first_name)
        .filter(|&x| x != real)
        .collect();
    assert_eq!(decoys0.len() + decoys1.len(), 2 * decoy_count);
    assert!(!decoys0.is_empty());
    for dig in decoys0.iter().chain(decoys1.iter()) {
        assert!(file_set.contains(dig));
    }
    assert_eq!(driver.active_request_count(), 0);

    proxy.stop().await;
    srv0.stop().await;
    srv1.stop().await;
}

#[tokio::test]
async fn two_of_three_resilience_when_third_upstream_returns_tip_zero_or_errors() {
    let real = d(4_001);
    for third_fails in [false, true] {
        let mut s0 = MockPrivacyUpstreamState::new(30);
        let mut s1 = MockPrivacyUpstreamState::new(30);
        let mut s2 = MockPrivacyUpstreamState::new(0); // malicious tip=0 or failing
        s2.fail_all_block_rpcs = third_fails;

        // Populate residue class j=0 (h % 3 == 0) on up0 and j=1 (h % 3 == 1) on up1.
        for i in 0..6u64 {
            let h0 = i * 3;
            let lock0 = d(4_100 + i);
            let f0 = cb_first(lock0);
            s0.blocks.insert(
                h0,
                MockBlock {
                    height: h0,
                    block_id: d(30_000 + h0),
                    parent: d(30_000 + h0.saturating_sub(1)),
                    coinbase_v1: vec![(lock0, 10_000)],
                },
            );
            s0.balances.insert(
                f0,
                MockBalanceEntry {
                    notes: vec![v1_balance_entry(f0, d(4_200 + i), 10_000, "u0")],
                    next_page_token: String::new(),
                    page2_notes: Vec::new(),
                    height: 30,
                    block_id: d(30_030),
                },
            );

            let h1 = i * 3 + 1;
            let lock1 = d(4_300 + i);
            let f1 = cb_first(lock1);
            s1.blocks.insert(
                h1,
                MockBlock {
                    height: h1,
                    block_id: d(30_000 + h1),
                    parent: d(30_000 + h1.saturating_sub(1)),
                    coinbase_v1: vec![(lock1, 10_000)],
                },
            );
            s1.balances.insert(
                f1,
                MockBalanceEntry {
                    notes: vec![v1_balance_entry(f1, d(4_400 + i), 10_000, "u1")],
                    next_page_token: String::new(),
                    page2_notes: Vec::new(),
                    height: 30,
                    block_id: d(30_030),
                },
            );
        }

        for up in [&mut s0, &mut s1, &mut s2] {
            up.balances.insert(
                real,
                MockBalanceEntry {
                    notes: vec![v1_balance_entry(real, d(4_900), 88_000, "ok")],
                    next_page_token: String::new(),
                    page2_notes: Vec::new(),
                    height: 30,
                    block_id: d(30_030),
                },
            );
        }

        let srv0 = spawn_mock_upstream(Arc::new(s0)).await;
        let srv1 = spawn_mock_upstream(Arc::new(s1)).await;
        let srv2 = spawn_mock_upstream(Arc::new(s2)).await;
        let endpoints = vec![srv0.addr.clone(), srv1.addr.clone(), srv2.addr.clone()];
        let privacy = must(PrivacyConfig::new(3, Some(0), None, 3), "3-upstream cfg");
        let (proxy, _) = spawn_proxy(&endpoints, 2, privacy).await;
        let mut client = connect_client(&proxy.addr).await;

        let resp = must(
            client
                .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                    selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                        pb_v1::Base58Hash {
                            hash: real.to_base58(),
                        },
                    )),
                    page: None,
                })
                .await,
            "2-of-3 covered balance",
        )
        .into_inner();
        assert!(matches!(
            resp.result,
            Some(pb_pub::wallet_get_balance_response::Result::Balance(_))
        ));

        proxy.stop().await;
        srv0.stop().await;
        srv1.stop().await;
        srv2.stop().await;
    }
}

#[tokio::test]
async fn fail_closed_on_unavailable_pool_and_legacy_pubkey_with_zero_real_balance_calls() {
    let real = d(5_001);
    let mut s0 = MockPrivacyUpstreamState::new(15);
    let mut s1 = MockPrivacyUpstreamState::new(15);
    s0.fail_all_block_rpcs = true;
    s1.fail_all_block_rpcs = true;
    let s0 = Arc::new(s0);
    let s1 = Arc::new(s1);
    s0.start_recording();
    s1.start_recording();
    let srv0 = spawn_mock_upstream(Arc::clone(&s0)).await;
    let srv1 = spawn_mock_upstream(Arc::clone(&s1)).await;

    let endpoints = vec![srv0.addr.clone(), srv1.addr.clone()];
    let privacy = must(PrivacyConfig::new(3, Some(0), None, 2), "privacy cfg");
    let (proxy, driver) = spawn_proxy(&endpoints, 2, privacy).await;
    let mut client = connect_client(&proxy.addr).await;

    // 1. Unreachable block harvest -> Code::Unavailable and ZERO WalletGetBalance calls on wire.
    let err = match client
        .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
            selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                pb_v1::Base58Hash {
                    hash: real.to_base58(),
                },
            )),
            page: None,
        })
        .await
    {
        Ok(v) => panic!("expected Unavailable, got {v:?}"),
        Err(status) => status,
    };
    assert_eq!(err.code(), Code::Unavailable);
    assert!(s0.recorded_calls().is_empty());
    assert!(s1.recorded_calls().is_empty());

    // 2. Legacy v0 SchnorrPubkey -> Code::FailedPrecondition and ZERO WalletGetBalance calls on wire.
    let pk = must(
        SchnorrPubkey::from_belts([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]),
        "valid pubkey",
    );
    let legacy_err = match client
        .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
            selector: Some(pb_pub::wallet_get_balance_request::Selector::Address(
                pb_v1::Base58Pubkey {
                    key: pk.to_base58(),
                },
            )),
            page: None,
        })
        .await
    {
        Ok(v) => panic!("expected FailedPrecondition, got {v:?}"),
        Err(status) => status,
    };
    assert_eq!(legacy_err.code(), Code::FailedPrecondition);
    assert!(s0.recorded_calls().is_empty());
    assert!(s1.recorded_calls().is_empty());
    assert_eq!(driver.active_request_count(), 0);

    proxy.stop().await;
    srv0.stop().await;
    srv1.stop().await;
}

#[tokio::test]
async fn decoy_fault_isolation_real_divergence_and_height_skew_retry_preserve_sticky_cohort() {
    let real = d(6_001);
    let decoys: Vec<Digest> = (6_100..6_106).map(d).collect();

    // Part A: Decoys return gRPC INTERNAL, real R returns quorum notes -> Ok; R skews on attempt 0
    // (height 15 vs 17, skew=2 > DEFAULT_MAX_HEIGHT_SKEW=1), then agrees on attempt 1 -> retry sends
    // the exact same sticky D+1 set on both upstreams (never naked R!).
    let mut s0 = MockPrivacyUpstreamState::new(17);
    let mut s1 = MockPrivacyUpstreamState::new(17);
    s0.fail_all_block_rpcs = true;
    s1.fail_all_block_rpcs = true;
    s0.fail_decoys_except = Some(real);
    s1.fail_decoys_except = Some(real);
    s0.skew_heights_for = Some((real, vec![15, 17]));
    s1.skew_heights_for = Some((real, vec![17, 17]));
    for up in [&mut s0, &mut s1] {
        up.balances.insert(
            real,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(real, d(6_900), 555_000, "skew-ok")],
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 17,
                block_id: d(20_017),
            },
        );
    }
    let s0 = Arc::new(s0);
    let s1 = Arc::new(s1);
    s0.start_recording();
    s1.start_recording();
    let srv0 = spawn_mock_upstream(Arc::clone(&s0)).await;
    let srv1 = spawn_mock_upstream(Arc::clone(&s1)).await;

    let endpoints = vec![srv0.addr.clone(), srv1.addr.clone()];
    let decoy_count = 3usize;
    let privacy = must(
        PrivacyConfig::new(decoy_count, Some(0), Some(decoys.clone()), 2),
        "static privacy",
    );
    let (proxy, driver) = spawn_proxy(&endpoints, 2, privacy).await;
    let mut client = connect_client(&proxy.addr).await;

    let resp = must(
        client
            .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
                selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                    pb_v1::Base58Hash {
                        hash: real.to_base58(),
                    },
                )),
                page: None,
            })
            .await,
        "skew retry + decoy fault isolation",
    )
    .into_inner();
    assert!(matches!(
        resp.result,
        Some(pb_pub::wallet_get_balance_response::Result::Balance(_))
    ));
    // Two attempts -> 2 * (decoy_count + 1) calls per upstream, with identical sticky set on both attempts!
    let c0 = s0.recorded_calls();
    let c1 = s1.recorded_calls();
    assert_eq!(c0.len(), 2 * (decoy_count + 1));
    assert_eq!(c1.len(), 2 * (decoy_count + 1));
    let a0_set0: BTreeSet<Digest> = c0[..decoy_count + 1]
        .iter()
        .filter_map(|r| r.selector_first_name)
        .collect();
    let a1_set0: BTreeSet<Digest> = c0[decoy_count + 1..]
        .iter()
        .filter_map(|r| r.selector_first_name)
        .collect();
    assert_eq!(a0_set0.len(), decoy_count + 1);
    assert_eq!(a0_set0, a1_set0);
    assert_eq!(driver.active_request_count(), 0);

    proxy.stop().await;
    srv0.stop().await;
    srv1.stop().await;

    // Part B: Divergence on R still returns Code::DataLoss while completing all decoys.
    let mut d0 = MockPrivacyUpstreamState::new(17);
    let mut d1 = MockPrivacyUpstreamState::new(17);
    d0.fail_all_block_rpcs = true;
    d1.fail_all_block_rpcs = true;
    d0.balances.insert(
        real,
        MockBalanceEntry {
            notes: vec![v1_balance_entry(real, d(6_901), 100_000, "left")],
            next_page_token: String::new(),
            page2_notes: Vec::new(),
            height: 17,
            block_id: d(20_017),
        },
    );
    d1.balances.insert(
        real,
        MockBalanceEntry {
            notes: vec![v1_balance_entry(real, d(6_901), 999_000, "right-conflict")],
            next_page_token: String::new(),
            page2_notes: Vec::new(),
            height: 17,
            block_id: d(20_017),
        },
    );
    let d0 = Arc::new(d0);
    let d1 = Arc::new(d1);
    d0.start_recording();
    d1.start_recording();
    let dsrv0 = spawn_mock_upstream(Arc::clone(&d0)).await;
    let dsrv1 = spawn_mock_upstream(Arc::clone(&d1)).await;
    let d_eps = vec![dsrv0.addr.clone(), dsrv1.addr.clone()];
    let d_privacy = must(
        PrivacyConfig::new(decoy_count, Some(0), Some(decoys), 2),
        "div privacy",
    );
    let (dproxy, ddriver) = spawn_proxy(&d_eps, 2, d_privacy).await;
    let mut dclient = connect_client(&dproxy.addr).await;

    let div_err = match dclient
        .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
            selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                pb_v1::Base58Hash {
                    hash: real.to_base58(),
                },
            )),
            page: None,
        })
        .await
    {
        Ok(v) => panic!("expected DataLoss, got {v:?}"),
        Err(status) => status,
    };
    assert_eq!(div_err.code(), Code::DataLoss);
    assert_eq!(d0.recorded_calls().len(), decoy_count + 1);
    assert_eq!(d1.recorded_calls().len(), decoy_count + 1);
    assert_eq!(ddriver.active_request_count(), 0);

    dproxy.stop().await;
    dsrv0.stop().await;
    dsrv1.stop().await;
}
