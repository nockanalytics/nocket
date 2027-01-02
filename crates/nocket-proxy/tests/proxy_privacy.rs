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
) -> (BTreeSet<Digest>, BTreeSet<Digest>, Digest, Digest) {
    // 64 shared blocks (0..=63) on BOTH upstreams (realistic honest nodes):
    // - Heights 0..=59 each have a unique live non-whale coinbase `first_name` (60 total) so the
    //   keyed per-session SHA-256 partition assigns ~30 blocks to up0 and ~30 to up1 with zero
    //   mod-2 hardcoding.
    // - Heights 0..=3 also include 2 shared lock hashes on both upstreams (verified subtracted if
    //   harvested by both, or exclusive if only one partition owns them).
    // - Heights 60..=63 hold zero-UTXO and multi-page whale candidates (must never be selected).
    let mut live_single_page = BTreeSet::new();
    let shared_locks = [d(500), d(501)];
    let shared_firsts: BTreeSet<Digest> = shared_locks.iter().map(|&l| cb_first(l)).collect();
    let zero_digest = cb_first(d(700));
    let whale_digest = cb_first(d(701));

    for h in 0..60u64 {
        let lock = d(1_000 + h);
        let first = cb_first(lock);
        live_single_page.insert(first);
        let mut cb_entries = vec![(lock, 10_000)];
        if h < 4 {
            cb_entries.push((shared_locks[(h % 2) as usize], 10_000));
        }
        let blk = MockBlock {
            height: h,
            block_id: d(20_000 + h),
            parent: d(20_000 + h.saturating_sub(1)),
            coinbase_v1: cb_entries,
        };
        let bal = MockBalanceEntry {
            notes: vec![v1_balance_entry(first, d(3_000 + h), 10_000, "live")],
            next_page_token: String::new(),
            page2_notes: Vec::new(),
            height: 63,
            block_id: d(20_063),
        };
        for up in [&mut *up0, &mut *up1] {
            up.blocks.insert(h, blk.clone());
            up.balances.insert(first, bal.clone());
        }
    }

    for h in 60..=63u64 {
        let blk = MockBlock {
            height: h,
            block_id: d(20_000 + h),
            parent: d(20_000 + h.saturating_sub(1)),
            coinbase_v1: vec![(d(700), 1_000), (d(701), 1_000)],
        };
        for up in [&mut *up0, &mut *up1] {
            up.blocks.insert(h, blk.clone());
        }
    }

    for up in [&mut *up0, &mut *up1] {
        up.balances.insert(
            zero_digest,
            MockBalanceEntry {
                notes: Vec::new(),
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 63,
                block_id: d(20_063),
            },
        );
        up.balances.insert(
            whale_digest,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(whale_digest, d(750), 999_999, "whale")],
                next_page_token: "whale-page-2".to_owned(),
                page2_notes: vec![v1_balance_entry(whale_digest, d(751), 999_999, "whale2")],
                height: 63,
                block_id: d(20_063),
            },
        );
        for &sf in &shared_firsts {
            up.balances.insert(
                sf,
                MockBalanceEntry {
                    notes: vec![v1_balance_entry(sf, d(550), 5_000, "shared")],
                    next_page_token: String::new(),
                    page2_notes: Vec::new(),
                    height: 63,
                    block_id: d(20_063),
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
                height: 63,
                block_id: d(20_063),
            },
        );
        up.balances.insert(
            real_r2,
            MockBalanceEntry {
                notes: vec![v1_balance_entry(real_r2, d(9003), 123_000, "r2-p1")],
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 63,
                block_id: d(20_063),
            },
        );
    }

    (live_single_page, shared_firsts, zero_digest, whale_digest)
}

#[tokio::test]
async fn asymmetric_isolation_anti_whale_sticky_polls_wire_page_request_and_continuation() {
    let real_r1 = d(1_001);
    let real_r2 = d(1_002);
    let mut s0 = MockPrivacyUpstreamState::new(63);
    let mut s1 = MockPrivacyUpstreamState::new(63);
    let (live_single_page, shared, zero_digest, whale_digest) =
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

    // Warmup runs on first WalletGetBalance; call once to warm pools, then record 5 polls cleanly.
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

    // 5 consecutive polls on R1: verify sticky cohort, asymmetric isolation (up0 decoys disjoint
    // from up1 decoys), anti-whale/zero-UTXO exclusion, and byte-identical PageRequest fields.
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

        let decoys0: BTreeSet<Digest> = set0.iter().copied().filter(|&x| x != real_r1).collect();
        let decoys1: BTreeSet<Digest> = set1.iter().copied().filter(|&x| x != real_r1).collect();
        assert!(
            decoys0.is_disjoint(&decoys1),
            "asymmetric cross-upstream pools must be mutually disjoint"
        );
        for &decoy in decoys0.iter().chain(decoys1.iter()) {
            assert!(
                live_single_page.contains(&decoy) || shared.contains(&decoy),
                "decoy must come from live single-page harvested digests"
            );
            assert_ne!(decoy, zero_digest);
            assert_ne!(decoy, whale_digest);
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
    let r1_decoys_0: BTreeSet<Digest> = inter0.iter().copied().filter(|&x| x != real_r1).collect();
    let r1_decoys_1: BTreeSet<Digest> = inter1.iter().copied().filter(|&x| x != real_r1).collect();

    // Poll a different real identity R2 -> MUST receive a completely DISJOINT cohort on BOTH upstreams!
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
    let r2_decoys_1: BTreeSet<Digest> = s1
        .recorded_calls()
        .into_iter()
        .filter_map(|r| r.selector_first_name)
        .filter(|&x| x != real_r2)
        .collect();
    assert_eq!(r2_decoys_0.len(), decoy_count);
    assert_eq!(r2_decoys_1.len(), decoy_count);
    assert!(
        r1_decoys_0.is_disjoint(&r2_decoys_0),
        "R1 and R2 cohorts on upstream 0 must be mutually disjoint"
    );
    assert!(
        r1_decoys_1.is_disjoint(&r2_decoys_1),
        "R1 and R2 cohorts on upstream 1 must be mutually disjoint"
    );

    // Invalid/expired continuation cursor MUST fail closed with InvalidArgument and 0 upstream RPCs!
    s0.start_recording();
    s1.start_recording();
    let bad_cursor_err = match client
        .wallet_get_balance(pb_pub::WalletGetBalanceRequest {
            selector: Some(pb_pub::wallet_get_balance_request::Selector::FirstName(
                pb_v1::Base58Hash {
                    hash: real_r2.to_base58(),
                },
            )),
            page: Some(pb_v1::PageRequest {
                client_page_items_limit: 17,
                page_token: page2_token.clone(), // belongs to real_r1, not real_r2!
                max_bytes: 123_456,
            }),
        })
        .await
    {
        Ok(v) => panic!("expected InvalidArgument for mismatched cursor, got {v:?}"),
        Err(status) => status,
    };
    assert_eq!(bad_cursor_err.code(), Code::InvalidArgument);
    assert!(s0.recorded_calls().is_empty());
    assert!(s1.recorded_calls().is_empty());

    // Continuation page (page_token set): MUST send decoy_count + 1 covered calls per agreeing
    // upstream using R1's exact sticky cohort (never naked R1!).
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
    assert_eq!(p2_c0.len(), decoy_count + 1);
    assert_eq!(p2_c1.len(), decoy_count + 1);
    let p2_set0: BTreeSet<Digest> = p2_c0.iter().filter_map(|r| r.selector_first_name).collect();
    let p2_set1: BTreeSet<Digest> = p2_c1.iter().filter_map(|r| r.selector_first_name).collect();
    assert_eq!(
        p2_set0, inter0,
        "page 2 must reuse R1's exact sticky cohort on up0"
    );
    assert_eq!(
        p2_set1, inter1,
        "page 2 must reuse R1's exact sticky cohort on up1"
    );
    for rec in p2_c0.iter().chain(p2_c1.iter()) {
        assert_eq!(rec.limit, 17);
        assert_eq!(rec.max_bytes, 123_456);
        if rec.selector_first_name == Some(real_r1) {
            assert!(!rec.page_token.is_empty());
        } else {
            assert!(rec.page_token.is_empty());
        }
    }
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
        let mut s0 = MockPrivacyUpstreamState::new(63);
        let mut s1 = MockPrivacyUpstreamState::new(63);
        let mut s2 = MockPrivacyUpstreamState::new(0); // malicious tip=0 or failing
        s2.fail_all_block_rpcs = third_fails;

        // Populate shared 64-block chain (0..=63) on honest s0 and s1 (realistic honest nodes).
        for h in 0..=63u64 {
            let lock = d(4_100 + h);
            let f = cb_first(lock);
            let blk = MockBlock {
                height: h,
                block_id: d(30_000 + h),
                parent: d(30_000 + h.saturating_sub(1)),
                coinbase_v1: vec![(lock, 10_000)],
            };
            let bal = MockBalanceEntry {
                notes: vec![v1_balance_entry(f, d(4_500 + h), 10_000, "live")],
                next_page_token: String::new(),
                page2_notes: Vec::new(),
                height: 63,
                block_id: d(30_063),
            };
            for up in [&mut s0, &mut s1] {
                up.blocks.insert(h, blk.clone());
                up.balances.insert(f, bal.clone());
            }
        }

        for up in [&mut s0, &mut s1, &mut s2] {
            up.balances.insert(
                real,
                MockBalanceEntry {
                    notes: vec![v1_balance_entry(real, d(4_900), 88_000, "ok")],
                    next_page_token: String::new(),
                    page2_notes: Vec::new(),
                    height: 63,
                    block_id: d(30_063),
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
async fn decoy_fault_isolation_real_divergence_and_height_skew_single_attempt_no_retry_oracle() {
    let real = d(6_001);
    let decoys: Vec<Digest> = (6_100..6_106).map(d).collect();

    // Part A: HeightSkew MUST fail closed after 1 single attempt with Code::Unavailable (ZERO
    // automatic retries, eliminating the active HeightSkew binary-search oracle!), while draining
    // all decoy slots and keeping decoy faults isolated when a subsequent caller poll agrees.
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

    // Poll 1: height 15 vs 17 -> Code::Unavailable after EXACTLY 1 attempt (decoy_count + 1 calls).
    let skew_err = match client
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
        Ok(v) => panic!("expected Unavailable on HeightSkew without auto-retry, got {v:?}"),
        Err(status) => status,
    };
    assert_eq!(skew_err.code(), Code::Unavailable);
    let c0_attempt1 = s0.recorded_calls();
    let c1_attempt1 = s1.recorded_calls();
    assert_eq!(
        c0_attempt1.len(),
        decoy_count + 1,
        "privacy mode MUST NOT auto-retry HeightSkew"
    );
    assert_eq!(c1_attempt1.len(), decoy_count + 1);
    let a0_set0: BTreeSet<Digest> = c0_attempt1
        .iter()
        .filter_map(|r| r.selector_first_name)
        .collect();

    // Poll 2 (separate caller-scheduled poll): upstreams now agree on height 17, decoys still fail
    // with INTERNAL -> succeeds with exact same sticky cohort!
    s0.start_recording();
    s1.start_recording();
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
        "subsequent caller poll + decoy fault isolation",
    )
    .into_inner();
    assert!(matches!(
        resp.result,
        Some(pb_pub::wallet_get_balance_response::Result::Balance(_))
    ));
    let c0_attempt2 = s0.recorded_calls();
    let c1_attempt2 = s1.recorded_calls();
    assert_eq!(c0_attempt2.len(), decoy_count + 1);
    assert_eq!(c1_attempt2.len(), decoy_count + 1);
    let a1_set0: BTreeSet<Digest> = c0_attempt2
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
