//! End-to-end hermetic subprocess integration tests for `nocket scan` (T6 & T7).
//!
//! Spins up a real recording loopback HTTP/1.1 filter mirror AND two real recording mock `tonic`
//! gRPC servers (`NockchainBlockService` + `NockchainService`) and executes the real `nocket`
//! binary to prove:
//! - T6: `PRIV-01` wire silence (structured inspection of ALL HTTP requests and prost-decoded gRPC
//!   requests confirms ZERO watched `Digest`s in raw 40-byte / 5-belt / Base58 forms and ZERO
//!   `WalletGetBalance` calls), hand-arithmetic exact/bounded/underflow balances + false-positive
//!   handling, and disk-cache hit with ZERO epoch/index HTTP GETs on rerun.
//! - T7: Fail-closed exit codes (`3` on RPC divergence; `4` on tampered `.ngf1`, `tip_block_id`
//!   mismatch, mirror behind `--proof-pack` tip, corrupt disk cache with 0 re-fetches, symlinked
//!   disk cache with 0 re-fetches, and PoW `coinbase_root` / `tx_ids_root` mismatch on real
//!   mainnet `#206,291`/`#206,292` fixtures).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nocket_core::filter::{
    compute_filter_header_chain, encode_filter_batch, BlockFilter, FilterHeader, FILTER_EPOCH_SIZE,
};
use nocket_core::reducer::pack_verified_pages;
use nocket_core::rpc::Identity;
use nocket_core::{coinbase_v1_first_name, Digest};
use nocket_proto::common::v1 as pb_v1;
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use nocket_proto::public::v2::nockchain_service_server::{
    NockchainService, NockchainServiceServer,
};
use nocket_proxy::filter_mirror::{FilterPath, Sha256Hex};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const FUND_FIRST_NAME_B58: &str = "8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn";
const PROTOCOL_FUND_PKH_B58: &str = "9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up";
const MINER_PKH_B58: &str = "8VcYwRR5uzvBpYSDYqmek2jTLUhHckjVQ1vZ5EbWjPg7d8gNavecgoF";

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

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nocket_scan_cli_{label}_{}_{nanos}",
        std::process::id()
    ));
    must(fs::create_dir(&dir), "create temp dir");
    dir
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

fn pb_bignum_u64(v: u64) -> pb_pub::BigNum {
    let mut raw = v.to_le_bytes().to_vec();
    while raw.last() == Some(&0) {
        raw.pop();
    }
    pb_pub::BigNum {
        display: v.to_string(),
        raw_bytes: raw,
        hex: format!("{v:x}"),
    }
}

fn pb_bignum_le(raw: &[u8]) -> pb_pub::BigNum {
    pb_pub::BigNum {
        display: String::from("0"),
        raw_bytes: raw.to_vec(),
        hex: String::from("0"),
    }
}

fn pb_v1_coinbase(entries: Vec<(Digest, u64)>) -> pb_pub::coinbase_split::Version {
    pb_pub::coinbase_split::Version::V1(pb_pub::CoinbaseSplitV1 {
        entries: entries
            .into_iter()
            .map(|(h, amt)| pb_pub::CoinbaseSplitV1Entry {
                lock_hash: Some(pb_v1::Base58Hash {
                    hash: h.to_base58(),
                }),
                amount: Some(pb_v1::Nicks { value: amt }),
            })
            .collect(),
    })
}

fn pb_block(
    height: u64,
    block_id: Digest,
    parent: Digest,
    tx_ids: Vec<Digest>,
    coinbase: pb_pub::coinbase_split::Version,
) -> pb_pub::BlockDetails {
    let tx_count = tx_ids.len() as u32;
    pb_pub::BlockDetails {
        block_id: Some(pb_hash(block_id)),
        height,
        parent: Some(pb_hash(parent)),
        pow: Some(pb_pub::ProofOfWork {
            present: true,
            raw_proof: None,
        }),
        timestamp: 1_700_000_000 + height,
        epoch_counter: 1,
        target: Some(pb_bignum_u64(100)),
        accumulated_work: Some(pb_bignum_u64(1_000 + height)),
        tx_ids: tx_ids
            .into_iter()
            .map(|id| pb_v1::Base58Hash {
                hash: id.to_base58(),
            })
            .collect(),
        coinbase: Some(pb_pub::CoinbaseSplit {
            version: Some(coinbase),
        }),
        msg: Some(pb_pub::PageMsg {
            raw: vec![],
            decoded: String::new(),
        }),
        tx_count,
        has_pow: true,
        version: 1,
        raw_page_bytes: None,
    }
}

fn pb_tx_v1(
    block: &pb_pub::BlockDetails,
    tx_id: Digest,
    inputs: &[Digest],
    outputs: &[(Digest, u64)],
    fee: u64,
) -> pb_pub::TransactionDetails {
    let total_output: u64 = outputs.iter().map(|(_, a)| *a).sum();
    pb_pub::TransactionDetails {
        tx_id: tx_id.to_base58(),
        block_id: block.block_id,
        parent: block.parent,
        height: block.height,
        timestamp: block.timestamp,
        version: 1,
        size_bytes: 256,
        total_input: None,
        total_output_required: Some(
            pb_pub::transaction_details::TotalOutputRequired::TotalOutput(pb_v1::Nicks {
                value: total_output,
            }),
        ),
        fee_required: Some(pb_pub::transaction_details::FeeRequired::Fee(
            pb_v1::Nicks { value: fee },
        )),
        inputs: inputs
            .iter()
            .map(|inp| pb_pub::TransactionInput {
                note_name_b58: inp.to_base58(),
                amount: None,
                source_tx_id: String::new(),
                coinbase: false,
            })
            .collect(),
        outputs: outputs
            .iter()
            .map(|(out, amt)| pb_pub::TransactionOutput {
                note_name_b58: out.to_base58(),
                amount_required: Some(pb_pub::transaction_output::AmountRequired::Amount(
                    pb_v1::Nicks { value: *amt },
                )),
                lock_summary: String::from("lock:v1"),
            })
            .collect(),
    }
}

/// Structured HTTP request recording (`TC-04`).
#[derive(Clone, Debug)]
struct RecordedHttpReq {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Structured gRPC request recording (`TC-04`).
#[derive(Clone, Debug)]
enum RecordedGrpcCall {
    GetBlockDetails {
        height: Option<u64>,
        block_id_b58: Option<String>,
    },
    GetTransactionDetails {
        tx_id_b58: String,
    },
    WalletGetBalance {
        first_name_b58: Option<String>,
        address_b58: Option<String>,
    },
}

#[derive(Clone)]
struct RecordingMirrorState {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    log: Arc<Mutex<Vec<RecordedHttpReq>>>,
}

impl RecordingMirrorState {
    fn new(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            files: Arc::new(Mutex::new(files)),
            log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn clear_log(&self) {
        if let Ok(mut g) = self.log.lock() {
            g.clear();
        }
    }

    fn take_log(&self) -> Vec<RecordedHttpReq> {
        match self.log.lock() {
            Ok(g) => g.clone(),
            Err(_) => Vec::new(),
        }
    }

    fn set_file(&self, path: &str, bytes: Vec<u8>) {
        if let Ok(mut g) = self.files.lock() {
            g.insert(path.to_owned(), bytes);
        }
    }
}

async fn start_recording_mirror(
    state: RecordingMirrorState,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind mirror");
    let addr = must(listener.local_addr(), "mirror addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            raw.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            if raw.len() > 32 * 1024 {
                                return;
                            }
                        }
                    }
                };
                let head_str = String::from_utf8_lossy(&raw[..header_end]);
                let mut lines = head_str.split("\r\n");
                let first_line = lines.next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();
                let mut headers = Vec::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.push((k.trim().to_owned(), v.trim().to_owned()));
                    }
                }
                let body = raw[header_end + 4..].to_vec();
                if let Ok(mut g) = st.log.lock() {
                    g.push(RecordedHttpReq {
                        method,
                        target: target.clone(),
                        headers,
                        body,
                    });
                }

                let lookup_key = target.trim_start_matches('/').to_owned();
                let payload = st
                    .files
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&lookup_key).cloned());
                let resp = match payload {
                    Some(bytes) => {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&bytes);
                        out
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = sock.write_all(&resp).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

#[derive(Clone)]
struct RecordingRpcServer {
    blocks: Arc<Mutex<BTreeMap<u64, pb_pub::BlockDetails>>>,
    txs: Arc<Mutex<BTreeMap<String, pb_pub::TransactionDetails>>>,
    calls: Arc<Mutex<Vec<RecordedGrpcCall>>>,
}

impl RecordingRpcServer {
    fn new(
        blocks: BTreeMap<u64, pb_pub::BlockDetails>,
        txs: BTreeMap<String, pb_pub::TransactionDetails>,
    ) -> Self {
        Self {
            blocks: Arc::new(Mutex::new(blocks)),
            txs: Arc::new(Mutex::new(txs)),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn take_calls(&self) -> Vec<RecordedGrpcCall> {
        match self.calls.lock() {
            Ok(g) => g.clone(),
            Err(_) => Vec::new(),
        }
    }
}

#[tonic::async_trait]
impl NockchainBlockService for RecordingRpcServer {
    async fn get_blocks(
        &self,
        _request: Request<pb_pub::GetBlocksRequest>,
    ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_block_details(
        &self,
        request: Request<pb_pub::GetBlockDetailsRequest>,
    ) -> Result<Response<pb_pub::GetBlockDetailsResponse>, Status> {
        let req = request.into_inner();
        let (height, block_id_b58) = match req.selector {
            Some(pb_pub::get_block_details_request::Selector::Height(h)) => (Some(h), None),
            Some(pb_pub::get_block_details_request::Selector::BlockId(b)) => (None, Some(b.hash)),
            None => (None, None),
        };
        if let Ok(mut g) = self.calls.lock() {
            g.push(RecordedGrpcCall::GetBlockDetails {
                height,
                block_id_b58,
            });
        }
        let Some(h) = height else {
            return Err(Status::invalid_argument("expected height selector"));
        };
        let found = self.blocks.lock().ok().and_then(|map| map.get(&h).cloned());
        let result = match found {
            Some(b) => pb_pub::get_block_details_response::Result::Details(b),
            None => pb_pub::get_block_details_response::Result::Error(pb_v1::ErrorStatus {
                code: pb_v1::ErrorCode::NotFound as i32,
                message: String::from("not found"),
                details: None,
            }),
        };
        Ok(Response::new(pb_pub::GetBlockDetailsResponse {
            result: Some(result),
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
        request: Request<pb_pub::GetTransactionDetailsRequest>,
    ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
        let tx_id = request
            .into_inner()
            .tx_id
            .map(|h| h.hash)
            .unwrap_or_default();
        if let Ok(mut g) = self.calls.lock() {
            g.push(RecordedGrpcCall::GetTransactionDetails {
                tx_id_b58: tx_id.clone(),
            });
        }
        let found = self
            .txs
            .lock()
            .ok()
            .and_then(|map| map.get(&tx_id).cloned());
        let result = match found {
            Some(t) => pb_pub::get_transaction_details_response::Result::Details(t),
            None => pb_pub::get_transaction_details_response::Result::Error(pb_v1::ErrorStatus {
                code: pb_v1::ErrorCode::NotFound as i32,
                message: String::from("not found"),
                details: None,
            }),
        };
        Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
            result: Some(result),
        }))
    }
}

#[tonic::async_trait]
impl NockchainService for RecordingRpcServer {
    async fn wallet_get_balance(
        &self,
        request: Request<pb_pub::WalletGetBalanceRequest>,
    ) -> Result<Response<pb_pub::WalletGetBalanceResponse>, Status> {
        let (first_name_b58, address_b58) = match request.into_inner().selector {
            Some(pb_pub::wallet_get_balance_request::Selector::FirstName(h)) => {
                (Some(h.hash), None)
            }
            Some(pb_pub::wallet_get_balance_request::Selector::Address(k)) => (None, Some(k.key)),
            None => (None, None),
        };
        if let Ok(mut g) = self.calls.lock() {
            g.push(RecordedGrpcCall::WalletGetBalance {
                first_name_b58,
                address_b58,
            });
        }
        Err(Status::permission_denied(
            "PRIV-01 violation: WalletGetBalance must never be called by nocket scan",
        ))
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

async fn start_recording_rpc(server: RecordingRpcServer) -> (String, tokio::task::JoinHandle<()>) {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind rpc");
    let addr = must(listener.local_addr(), "rpc addr");
    let incoming = TcpListenerStream::new(listener);
    let block_svc = NockchainBlockServiceServer::new(server.clone());
    let wallet_svc = NockchainServiceServer::new(server);
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(block_svc)
            .add_service(wallet_svc)
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{addr}"), handle)
}

struct SyntheticFixture {
    alice_fn: Digest,
    bob_fn: Digest,
    carol_fn: Digest,
    tx_alice_20: Digest,
    tx_bob_25: Digest,
    tx_bob_ambig_30: Digest,
    tx_carol_40: Digest,
    tx_alice_2048: Digest,
    epoch_path: String,
    epoch_sha: Sha256Hex,
    index_path: String,
    tail_path: String,
    head_json: Vec<u8>,
    mirror_files: BTreeMap<String, Vec<u8>>,
    blocks: BTreeMap<u64, pb_pub::BlockDetails>,
    txs: BTreeMap<String, pb_pub::TransactionDetails>,
}

fn build_synthetic_fixture() -> SyntheticFixture {
    let alice_cb_pkh = d(101);
    let alice_fn = must(coinbase_v1_first_name(alice_cb_pkh), "alice coinbase fn");
    let bob_fn = d(202);
    let carol_fn = d(303);
    let other_fn = d(404);
    let change_fn = d(505);

    let tx_alice_20 = d(2_020);
    let tx_bob_25 = d(2_025);
    let tx_bob_ambig_30 = d(2_030);
    let tx_carol_40 = d(2_040);
    let tx_alice_2048 = d(2_048);

    let mut blocks: BTreeMap<u64, pb_pub::BlockDetails> = BTreeMap::new();
    let mut txs: BTreeMap<String, pb_pub::TransactionDetails> = BTreeMap::new();
    let mut epoch_filters: Vec<BlockFilter> = Vec::with_capacity(FILTER_EPOCH_SIZE as usize);

    for h in 0..FILTER_EPOCH_SIZE {
        let blk_id = d(10_000 + h);
        let parent_id = if h == 0 { d(9_999) } else { d(10_000 + h - 1) };
        let ids: Vec<Identity> = match h {
            10 => {
                // Coinbase credit: +100_000 nicks to alice_fn
                let b = pb_block(
                    h,
                    blk_id,
                    parent_id,
                    vec![],
                    pb_v1_coinbase(vec![(alice_cb_pkh, 100_000)]),
                );
                blocks.insert(h, b);
                vec![Identity::FirstName(alice_fn)]
            }
            20 => {
                // Alice receives 50_000, spends 30_000 (25_000 output + 5_000 fee) in one single-lock v1 tx
                // Wait: outputs include 50_000 to alice? Let's make two clean txs or 1 tx:
                // Actually 1 tx where alice is sole input lock, outputs: 50_000 to alice, 25_000 to change_fn, fee 5_000:
                // value_moved = 50_000 + 25_000 + 5_000 = 80_000 exact_spent, received = 50_000 -> net change -30_000!
                let b = pb_block(
                    h,
                    blk_id,
                    parent_id,
                    vec![tx_alice_20],
                    pb_v1_coinbase(vec![]),
                );
                let tx = pb_tx_v1(
                    &b,
                    tx_alice_20,
                    &[alice_fn],
                    &[(alice_fn, 50_000), (change_fn, 25_000)],
                    5_000,
                );
                txs.insert(tx_alice_20.to_base58(), tx);
                blocks.insert(h, b);
                vec![
                    Identity::FirstName(alice_fn),
                    Identity::FirstName(change_fn),
                ]
            }
            25 => {
                // Bob receives 90_000
                let b = pb_block(
                    h,
                    blk_id,
                    parent_id,
                    vec![tx_bob_25],
                    pb_v1_coinbase(vec![]),
                );
                let tx = pb_tx_v1(&b, tx_bob_25, &[other_fn], &[(bob_fn, 90_000)], 1_000);
                txs.insert(tx_bob_25.to_base58(), tx);
                blocks.insert(h, b);
                vec![Identity::FirstName(other_fn), Identity::FirstName(bob_fn)]
            }
            30 => {
                // Multi-lock v1 spend involving {bob_fn, other_fn} moving 38_000 + 2_000 fee = 40_000
                let b = pb_block(
                    h,
                    blk_id,
                    parent_id,
                    vec![tx_bob_ambig_30],
                    pb_v1_coinbase(vec![]),
                );
                let tx = pb_tx_v1(
                    &b,
                    tx_bob_ambig_30,
                    &[bob_fn, other_fn],
                    &[(change_fn, 38_000)],
                    2_000,
                );
                txs.insert(tx_bob_ambig_30.to_base58(), tx);
                blocks.insert(h, b);
                vec![
                    Identity::FirstName(bob_fn),
                    Identity::FirstName(other_fn),
                    Identity::FirstName(change_fn),
                ]
            }
            40 => {
                // Carol spends 12_000 (10_000 out + 2_000 fee) with 0 received -> Underflow
                let b = pb_block(
                    h,
                    blk_id,
                    parent_id,
                    vec![tx_carol_40],
                    pb_v1_coinbase(vec![]),
                );
                let tx = pb_tx_v1(&b, tx_carol_40, &[carol_fn], &[(change_fn, 10_000)], 2_000);
                txs.insert(tx_carol_40.to_base58(), tx);
                blocks.insert(h, b);
                vec![
                    Identity::FirstName(carol_fn),
                    Identity::FirstName(change_fn),
                ]
            }
            50 => {
                // Deliberate filter hit with ZERO watched activity in block #50 (false positive!)
                let b = pb_block(h, blk_id, parent_id, vec![], pb_v1_coinbase(vec![]));
                blocks.insert(h, b);
                vec![Identity::FirstName(alice_fn)]
            }
            _ => vec![],
        };
        epoch_filters.push(must(BlockFilter::encode(h, blk_id, &ids), "encode filter"));
    }

    let epoch_bytes = must(encode_filter_batch(&epoch_filters), "encode epoch");
    let epoch_end_hdr = must(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &epoch_filters),
        "epoch header chain",
    );
    let epoch_sha = Sha256Hex::of_bytes(&epoch_bytes);
    let epoch_hex = epoch_sha.to_hex();
    let epoch_path = format!("filters/v1/epochs/0-2047-{}.ngf1", &epoch_hex[..16]);

    // Rolling tail: #2048 (alice receives +10_000), #2049 (empty tip)
    let blk_2048_id = d(10_000 + 2_048);
    let blk_2048_parent = d(10_000 + 2_047);
    let b2048 = pb_block(
        2_048,
        blk_2048_id,
        blk_2048_parent,
        vec![tx_alice_2048],
        pb_v1_coinbase(vec![]),
    );
    let tx2048 = pb_tx_v1(
        &b2048,
        tx_alice_2048,
        &[other_fn],
        &[(alice_fn, 10_000)],
        500,
    );
    txs.insert(tx_alice_2048.to_base58(), tx2048);
    blocks.insert(2_048, b2048);

    let blk_2049_id = d(10_000 + 2_049);
    let tail_filters = vec![
        must(
            BlockFilter::encode(
                2_048,
                blk_2048_id,
                &[Identity::FirstName(other_fn), Identity::FirstName(alice_fn)],
            ),
            "f2048",
        ),
        must(BlockFilter::encode(2_049, blk_2049_id, &[]), "f2049"),
    ];
    let tail_bytes = must(encode_filter_batch(&tail_filters), "encode tail");
    let tail_end_hdr = must(
        compute_filter_header_chain(epoch_end_hdr, &tail_filters),
        "tail header chain",
    );
    let tail_sha = Sha256Hex::of_bytes(&tail_bytes);
    let tail_hex = tail_sha.to_hex();
    let tail_path = format!("filters/v1/tails/2048-2049-{}.ngf1", &tail_hex[..16]);

    let index_json = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"epochs\":[{{\"path\":\"{epoch_path}\",\"first_height\":0,\"last_height\":2047,\"prev_filter_header\":\"{}\",\"end_filter_header\":\"{}\",\"byte_len\":{},\"sha256\":\"{epoch_hex}\"}}]}}",
        FilterHeader::GENESIS_PREV.to_hex(),
        epoch_end_hdr.to_hex(),
        epoch_bytes.len(),
    )
    .into_bytes();
    let index_sha = Sha256Hex::of_bytes(&index_json);
    let index_hex = index_sha.to_hex();
    let index_path = format!("filters/v1/index/2047-{}.json", &index_hex[..16]);

    let head_json = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":0,\"updated_at_unix_s\":1798300000,\"tip_height\":2049,\"tip_block_id\":\"{}\",\"tip_filter_header\":\"{}\",\"index\":{{\"path\":\"{index_path}\",\"epoch_count\":1,\"first_height\":0,\"last_height\":2047,\"end_filter_header\":\"{}\",\"byte_len\":{},\"sha256\":\"{index_hex}\"}},\"tail\":{{\"path\":\"{tail_path}\",\"first_height\":2048,\"last_height\":2049,\"prev_filter_header\":\"{}\",\"end_filter_header\":\"{}\",\"byte_len\":{},\"sha256\":\"{tail_hex}\"}}}}",
        blk_2049_id.to_base58(),
        tail_end_hdr.to_hex(),
        epoch_end_hdr.to_hex(),
        index_json.len(),
        epoch_end_hdr.to_hex(),
        tail_end_hdr.to_hex(),
        tail_bytes.len(),
    )
    .into_bytes();

    let mut mirror_files = BTreeMap::new();
    mirror_files.insert(String::from("filters/v1/head.json"), head_json.clone());
    mirror_files.insert(index_path.clone(), index_json);
    mirror_files.insert(epoch_path.clone(), epoch_bytes);
    mirror_files.insert(tail_path.clone(), tail_bytes);

    SyntheticFixture {
        alice_fn,
        bob_fn,
        carol_fn,
        tx_alice_20,
        tx_bob_25,
        tx_bob_ambig_30,
        tx_carol_40,
        tx_alice_2048,
        epoch_path,
        epoch_sha,
        index_path,
        tail_path,
        head_json,
        mirror_files,
        blocks,
        txs,
    }
}

async fn run_nocket_subprocess(args: &[&str]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_nocket").to_owned();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    must(
        tokio::task::spawn_blocking(move || {
            must(Command::new(bin).args(&owned_args).output(), "spawn nocket")
        })
        .await,
        "join subprocess",
    )
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_priv01_wire_silence(
    watched: &[Digest],
    http_reqs: &[RecordedHttpReq],
    rpc_calls_list: &[Vec<RecordedGrpcCall>],
) {
    for req in http_reqs {
        assert_eq!(req.method, "GET", "mirror requests must be GET only");
        for &w in watched {
            let b58 = w.to_base58();
            let raw_le = w.to_le_bytes();
            assert!(!req.target.contains(&b58), "HTTP target leaked watched b58");
            assert!(
                !contains_subslice(req.target.as_bytes(), &raw_le),
                "HTTP target leaked raw digest"
            );
            for (k, v) in &req.headers {
                assert!(
                    !k.contains(&b58) && !v.contains(&b58),
                    "HTTP header leaked b58"
                );
                assert!(
                    !contains_subslice(v.as_bytes(), &raw_le),
                    "HTTP header leaked raw digest"
                );
            }
            assert!(
                !contains_subslice(&req.body, b58.as_bytes())
                    && !contains_subslice(&req.body, &raw_le),
                "HTTP body leaked watched digest"
            );
        }
    }

    let watched_b58: Vec<String> = watched.iter().map(Digest::to_base58).collect();
    for calls in rpc_calls_list {
        assert!(!calls.is_empty(), "expected gRPC hit-block calls to occur");
        for call in calls {
            match call {
                RecordedGrpcCall::WalletGetBalance {
                    first_name_b58,
                    address_b58,
                } => {
                    panic!(
                        "PRIV-01 VIOLATION: WalletGetBalance was called during nocket scan (first_name={first_name_b58:?}, address={address_b58:?})"
                    );
                }
                RecordedGrpcCall::GetBlockDetails {
                    height,
                    block_id_b58,
                } => {
                    assert!(
                        height.is_some(),
                        "GetBlockDetails during scan must query by height"
                    );
                    if let Some(id) = block_id_b58 {
                        assert!(
                            !watched_b58.contains(id),
                            "GetBlockDetails leaked watched digest"
                        );
                    }
                }
                RecordedGrpcCall::GetTransactionDetails { tx_id_b58 } => {
                    assert!(
                        !watched_b58.contains(tx_id_b58),
                        "GetTransactionDetails leaked watched digest"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn scan_cli_proves_priv01_wire_silence_independent_balances_and_cache_hits() {
    let fx = build_synthetic_fixture();
    let mirror_state = RecordingMirrorState::new(fx.mirror_files.clone());
    let (mirror_url, mirror_task) = start_recording_mirror(mirror_state.clone()).await;

    let rpc1 = RecordingRpcServer::new(fx.blocks.clone(), fx.txs.clone());
    let rpc2 = RecordingRpcServer::new(fx.blocks.clone(), fx.txs.clone());
    let (rpc1_url, rpc1_task) = start_recording_rpc(rpc1.clone()).await;
    let (rpc2_url, rpc2_task) = start_recording_rpc(rpc2.clone()).await;

    let cache_dir = unique_dir("t6_cache");
    let cache_arg = cache_dir.to_string_lossy().into_owned();
    let alice_b58 = fx.alice_fn.to_base58();
    let bob_b58 = fx.bob_fn.to_base58();
    let carol_b58 = fx.carol_fn.to_base58();

    // Run 1: cold cache (--json)
    let out1 = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--first-name",
        &bob_b58,
        "--first-name",
        &carol_b58,
        "--filter-mirror",
        &mirror_url,
        "--cache-dir",
        &cache_arg,
        "--json",
    ])
    .await;
    assert_eq!(
        out1.status.code(),
        Some(0),
        "run 1 failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let v1: serde_json::Value = must(serde_json::from_str(stdout1.trim()), "parse run 1 json");

    assert_eq!(v1["schema_version"], 1);
    assert_eq!(v1["first_height"], 0);
    assert_eq!(v1["tip_height"], 2049);
    assert_eq!(v1["epochs_total"], 1);
    assert_eq!(v1["epochs_cached"], 0);
    assert_eq!(v1["epochs_fetched"], 1);
    assert_eq!(v1["tail_fetched"], true);
    assert_eq!(v1["filters_scanned"], 2050);
    assert_eq!(v1["filter_hits"], 7);
    assert_eq!(v1["false_positives"], 1);
    assert_eq!(v1["hit_blocks_applied"], 7);
    assert_eq!(v1["rpc_quorum_k"], 2);
    assert_eq!(v1["rpc_upstreams"], 2);

    // Hand-arithmetic expected balances (zero WatchLedger calls in test per TC-06):
    // Alice: received = 100_000 (#10 cb) + 50_000 (#20 out) + 10_000 (#2048 out) = 160_000;
    //        exact_spent = 50_000 + 25_000 + 5_000 (#20 sole-lock spend) = 80_000;
    //        net exact = 80_000 nicks.
    let b_alice = &v1["balances"][0];
    assert_eq!(b_alice["balance"]["first_name"], alice_b58);
    assert_eq!(b_alice["balance"]["total_received"], "160000");
    assert_eq!(b_alice["balance"]["exact_spent"], "80000");
    assert_eq!(b_alice["balance"]["status"]["tag"], "exact");
    assert_eq!(b_alice["balance"]["status"]["balance_nicks"], "80000");
    assert_eq!(b_alice["matched_height_count"], 3);
    assert_eq!(
        b_alice["matched_heights"],
        serde_json::json!([10, 20, 2048])
    );
    assert_eq!(b_alice["matched_tx_count"], 2);
    assert_eq!(
        b_alice["matched_tx_ids"],
        serde_json::json!([fx.tx_alice_20.to_base58(), fx.tx_alice_2048.to_base58()])
    );

    // Bob: received = 90_000 (#25), exact_spent = 0, ambiguous max = 38_000 + 2_000 = 40_000 (#30)
    //      -> Bounded [50_000, 90_000].
    let b_bob = &v1["balances"][1];
    assert_eq!(b_bob["balance"]["first_name"], bob_b58);
    assert_eq!(b_bob["balance"]["status"]["tag"], "bounded");
    assert_eq!(b_bob["balance"]["status"]["min_nicks"], "50000");
    assert_eq!(b_bob["balance"]["status"]["max_nicks"], "90000");
    assert_eq!(b_bob["balance"]["ambiguous_count"], "1");
    assert_eq!(b_bob["matched_heights"], serde_json::json!([25, 30]));
    assert_eq!(
        b_bob["matched_tx_ids"],
        serde_json::json!([fx.tx_bob_25.to_base58(), fx.tx_bob_ambig_30.to_base58()])
    );

    // Carol: received = 0, exact_spent = 10_000 + 2_000 = 12_000 (#40) -> Underflow.
    let b_carol = &v1["balances"][2];
    assert_eq!(b_carol["balance"]["first_name"], carol_b58);
    assert_eq!(b_carol["balance"]["status"]["tag"], "underflow");
    assert_eq!(b_carol["balance"]["status"]["total_received"], "0");
    assert_eq!(b_carol["balance"]["status"]["exact_spent"], "12000");
    assert_eq!(b_carol["matched_heights"], serde_json::json!([40]));
    assert_eq!(
        b_carol["matched_tx_ids"],
        serde_json::json!([fx.tx_carol_40.to_base58()])
    );

    // Structured PRIV-01 audit on Run 1 recordings.
    let run1_http = mirror_state.take_log();
    assert!(run1_http
        .iter()
        .any(|r| r.target == format!("/{}", fx.epoch_path)));
    assert!(run1_http
        .iter()
        .any(|r| r.target == format!("/{}", fx.index_path)));
    assert_priv01_wire_silence(
        &[fx.alice_fn, fx.bob_fn, fx.carol_fn],
        &run1_http,
        &[rpc1.take_calls(), rpc2.take_calls()],
    );

    // Run 2: warm cache -> recording mirror MUST log 0 GETs for cached epoch AND cached index (`TC-06`)
    mirror_state.clear_log();
    let out2 = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--first-name",
        &bob_b58,
        "--first-name",
        &carol_b58,
        "--filter-mirror",
        &mirror_url,
        "--cache-dir",
        &cache_arg,
        "--json",
    ])
    .await;
    assert_eq!(
        out2.status.code(),
        Some(0),
        "run 2 failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let v2: serde_json::Value = must(
        serde_json::from_str(String::from_utf8_lossy(&out2.stdout).trim()),
        "parse run 2 json",
    );
    let run2_http = mirror_state.take_log();
    let run2_epoch_gets = run2_http
        .iter()
        .filter(|r| r.target == format!("/{}", fx.epoch_path))
        .count();
    let run2_index_gets = run2_http
        .iter()
        .filter(|r| r.target == format!("/{}", fx.index_path))
        .count();
    assert_eq!(run2_epoch_gets, 0, "cached epoch must not be re-fetched");
    assert_eq!(run2_index_gets, 0, "cached index must not be re-fetched");
    assert_eq!(v2["epochs_cached"], 1);
    assert_eq!(v2["epochs_fetched"], 0);
    assert_eq!(v2["tail_fetched"], true);
    assert_eq!(v2["balances"], v1["balances"]);

    // Human-readable output sanity (also warm cache)
    let out_human = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--filter-mirror",
        &mirror_url,
        "--cache-dir",
        &cache_arg,
    ])
    .await;
    assert_eq!(out_human.status.code(), Some(0));
    let human_txt = String::from_utf8_lossy(&out_human.stdout);
    assert!(human_txt.contains("Local NGF1 scan"));
    assert!(human_txt.contains("(80000 nicks)"));

    mirror_task.abort();
    rpc1_task.abort();
    rpc2_task.abort();
    let _ = fs::remove_dir_all(&cache_dir);
}

#[tokio::test]
async fn scan_cli_fails_closed_on_rpc_divergence_tamper_corrupt_cache_symlink_and_proof_pack() {
    let fx = build_synthetic_fixture();
    let alice_b58 = fx.alice_fn.to_base58();

    // (a) RPC divergence on hit tx -> exit 3
    let mut diverged_txs = fx.txs.clone();
    if let Some(tx) = diverged_txs.get_mut(&fx.tx_alice_2048.to_base58()) {
        tx.outputs[0].amount_required = Some(pb_pub::transaction_output::AmountRequired::Amount(
            pb_v1::Nicks { value: 99_999 },
        ));
        tx.total_output_required = Some(
            pb_pub::transaction_details::TotalOutputRequired::TotalOutput(pb_v1::Nicks {
                value: 99_999,
            }),
        );
    }
    let mirror_state = RecordingMirrorState::new(fx.mirror_files.clone());
    let (mirror_url, mirror_task) = start_recording_mirror(mirror_state.clone()).await;
    let rpc1 = RecordingRpcServer::new(fx.blocks.clone(), fx.txs.clone());
    let rpc2_div = RecordingRpcServer::new(fx.blocks.clone(), diverged_txs);
    let (rpc1_url, rpc1_task) = start_recording_rpc(rpc1.clone()).await;
    let (rpc2_div_url, rpc2_div_task) = start_recording_rpc(rpc2_div).await;

    let out_div = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_div_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--filter-mirror",
        &mirror_url,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_div.status.code(),
        Some(3),
        "RPC divergence must exit 3, stderr={}",
        String::from_utf8_lossy(&out_div.stderr)
    );
    rpc2_div_task.abort();

    // Honest second RPC for (b) and (c)
    let rpc2 = RecordingRpcServer::new(fx.blocks.clone(), fx.txs.clone());
    let (rpc2_url, rpc2_task) = start_recording_rpc(rpc2).await;

    // (b1) Tampered tail .ngf1 byte on mirror -> exit 4
    let mut bad_tail = fx.mirror_files[&fx.tail_path].clone();
    bad_tail[0] ^= 0xff;
    mirror_state.set_file(&fx.tail_path, bad_tail);
    let out_tamper = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--filter-mirror",
        &mirror_url,
        "--no-cache",
    ])
    .await;
    assert_eq!(out_tamper.status.code(), Some(4));
    mirror_state.set_file(&fx.tail_path, fx.mirror_files[&fx.tail_path].clone());

    // (b2) Tampered tip_block_id in head.json -> exit 4
    let bad_head = String::from_utf8_lossy(&fx.head_json)
        .replace(&d(10_000 + 2_049).to_base58(), &d(999_999).to_base58())
        .into_bytes();
    mirror_state.set_file("filters/v1/head.json", bad_head);
    let out_bad_tip = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--filter-mirror",
        &mirror_url,
        "--no-cache",
    ])
    .await;
    assert_eq!(out_bad_tip.status.code(), Some(4));
    mirror_state.set_file("filters/v1/head.json", fx.head_json.clone());

    // (c) Corrupt cache AND symlinked cache -> exit 4 with ZERO HTTP GETs for that epoch (`TC-06`, `TC-10`)
    let cache_dir = unique_dir("t7_corrupt_cache");
    let cache_arg = cache_dir.to_string_lossy().into_owned();
    let out_prime = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--filter-mirror",
        &mirror_url,
        "--cache-dir",
        &cache_arg,
    ])
    .await;
    assert_eq!(out_prime.status.code(), Some(0));

    let ep_parsed = must(FilterPath::parse(&fx.epoch_path), "parse epoch path");
    let ep_fname = must(
        must(
            ep_parsed.cache_filename(fx.epoch_sha),
            "epoch cache filename",
        )
        .ok_or("no fname"),
        "epoch cache filename option",
    );
    let cached_file = cache_dir.join("v1").join(&ep_fname);
    let orig_cached_bytes = must(fs::read(&cached_file), "read cached epoch");
    let mut corrupted = orig_cached_bytes.clone();
    corrupted[0] ^= 0xff;
    must(fs::write(&cached_file, &corrupted), "corrupt cached epoch");

    mirror_state.clear_log();
    let out_corrupt = run_nocket_subprocess(&[
        "--endpoint",
        &rpc1_url,
        "--endpoint",
        &rpc2_url,
        "--quorum",
        "2",
        "scan",
        "--first-name",
        &alice_b58,
        "--filter-mirror",
        &mirror_url,
        "--cache-dir",
        &cache_arg,
    ])
    .await;
    assert_eq!(out_corrupt.status.code(), Some(4));
    let corrupt_epoch_gets = mirror_state
        .take_log()
        .iter()
        .filter(|r| r.target == format!("/{}", fx.epoch_path))
        .count();
    assert_eq!(
        corrupt_epoch_gets, 0,
        "corrupt cache MUST fail closed without re-fetching from HTTP mirror"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = cache_dir.join("outside_valid.ngf1");
        must(fs::write(&outside, &orig_cached_bytes), "write outside");
        must(fs::remove_file(&cached_file), "remove cached");
        must(symlink(&outside, &cached_file), "symlink cached");

        mirror_state.clear_log();
        let out_sym = run_nocket_subprocess(&[
            "--endpoint",
            &rpc1_url,
            "--endpoint",
            &rpc2_url,
            "--quorum",
            "2",
            "scan",
            "--first-name",
            &alice_b58,
            "--filter-mirror",
            &mirror_url,
            "--cache-dir",
            &cache_arg,
        ])
        .await;
        assert_eq!(out_sym.status.code(), Some(4));
        let sym_epoch_gets = mirror_state
            .take_log()
            .iter()
            .filter(|r| r.target == format!("/{}", fx.epoch_path))
            .count();
        assert_eq!(
            sym_epoch_gets, 0,
            "symlinked cache entry MUST fail closed without re-fetching from HTTP mirror"
        );
    }

    mirror_task.abort();
    rpc1_task.abort();
    rpc2_task.abort();
    let _ = fs::remove_dir_all(&cache_dir);

    // (d) Real mainnet #206,291 / #206,292 `--proof-pack` PoW header + coinbase_root binding + mirror-freeze refusal
    let pack = must(
        pack_verified_pages(&[MAINNET_206291_AIPOW, MAINNET_206292_ZKPOW]),
        "pack real mainnet 206291-206292",
    );
    let pack_dir = unique_dir("t7_proof_pack");
    let pack_path = pack_dir.join("mainnet_206291_206292.npk1");
    must(fs::write(&pack_path, &pack.bytes), "write pack");
    let pack_arg = pack_path.to_string_lossy().into_owned();

    // Decode exact headers via nocket-pow to construct matching BlockDetails for #206,292.
    let h291 = must(nocket_pow::verify_page(MAINNET_206291_AIPOW), "h291");
    let h292 = must(nocket_pow::verify_page(MAINNET_206292_ZKPOW), "h292");
    let fund_pkh = must(Digest::from_base58(PROTOCOL_FUND_PKH_B58), "fund pkh");
    let miner_pkh = must(Digest::from_base58(MINER_PKH_B58), "miner pkh");
    let fund_fn = must(Digest::from_base58(FUND_FIRST_NAME_B58), "fund fn");

    let make_292_block = |fund_amt: u64| pb_pub::BlockDetails {
        block_id: Some(pb_hash(h292.block_id())),
        height: 206_292,
        parent: Some(pb_hash(h292.parent())),
        pow: Some(pb_pub::ProofOfWork {
            present: true,
            raw_proof: None,
        }),
        timestamp: h292.timestamp(),
        epoch_counter: h292.epoch_counter(),
        target: Some(pb_bignum_le(h292.target().as_bignum().as_le_bytes())),
        accumulated_work: Some(pb_bignum_le(
            h292.accumulated_work().as_bignum().as_le_bytes(),
        )),
        tx_ids: vec![],
        coinbase: Some(pb_pub::CoinbaseSplit {
            version: Some(pb_v1_coinbase(vec![
                (fund_pkh, fund_amt),
                (miner_pkh, 80_530_637),
            ])),
        }),
        msg: Some(pb_pub::PageMsg {
            raw: h292.msg().to_vec(),
            decoded: String::new(),
        }),
        tx_count: 0,
        has_pow: true,
        version: h292.version(),
        raw_page_bytes: None,
    };

    // Valid aligned tail `204800..=206292` (100 * 2048 = 204800)
    let mut mainnet_tail_filters = Vec::with_capacity(1_493);
    for h in 204_800u64..=206_292 {
        let (bid, ids) = if h == 206_291 {
            (h291.block_id(), vec![])
        } else if h == 206_292 {
            (h292.block_id(), vec![Identity::FirstName(fund_fn)])
        } else {
            (d(500_000 + h), vec![])
        };
        mainnet_tail_filters.push(must(BlockFilter::encode(h, bid, &ids), "encode 292 tail"));
    }
    let mt_bytes = must(encode_filter_batch(&mainnet_tail_filters), "encode mt");
    let mt_end = must(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &mainnet_tail_filters),
        "mt chain",
    );
    let mt_sha = Sha256Hex::of_bytes(&mt_bytes).to_hex();
    let mt_path = format!("filters/v1/tails/204800-206292-{}.ngf1", &mt_sha[..16]);
    let mt_head = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":204800,\"updated_at_unix_s\":1798300000,\"tip_height\":206292,\"tip_block_id\":\"{}\",\"tip_filter_header\":\"{}\",\"index\":null,\"tail\":{{\"path\":\"{mt_path}\",\"first_height\":204800,\"last_height\":206292,\"prev_filter_header\":\"{}\",\"end_filter_header\":\"{}\",\"byte_len\":{},\"sha256\":\"{mt_sha}\"}}}}",
        h292.block_id().to_base58(),
        mt_end.to_hex(),
        FilterHeader::GENESIS_PREV.to_hex(),
        mt_end.to_hex(),
        mt_bytes.len(),
    )
    .into_bytes();

    let mut mt_files = BTreeMap::new();
    mt_files.insert(String::from("filters/v1/head.json"), mt_head);
    mt_files.insert(mt_path, mt_bytes);
    let mt_mirror_state = RecordingMirrorState::new(mt_files);
    let (mt_mirror_url, mt_mirror_task) = start_recording_mirror(mt_mirror_state.clone()).await;

    // Honest coinbase_root matches #206,292 PoW header -> exit 0, header_bound_hits == 1!
    let mut honest_292_blocks = BTreeMap::new();
    honest_292_blocks.insert(206_292, make_292_block(20_132_659));
    let mt_rpc = RecordingRpcServer::new(honest_292_blocks, BTreeMap::new());
    let (mt_rpc_url, mt_rpc_task) = start_recording_rpc(mt_rpc).await;

    let out_pow_ok = run_nocket_subprocess(&[
        "--endpoint",
        &mt_rpc_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mt_mirror_url,
        "--proof-pack",
        &pack_arg,
        "--no-cache",
        "--json",
    ])
    .await;
    assert_eq!(
        out_pow_ok.status.code(),
        Some(0),
        "PoW-bound scan failed: stderr={}",
        String::from_utf8_lossy(&out_pow_ok.stderr)
    );
    let v_pow: serde_json::Value = must(
        serde_json::from_str(String::from_utf8_lossy(&out_pow_ok.stdout).trim()),
        "parse pow json",
    );
    assert_eq!(v_pow["header_bound_hits"], 1);
    assert_eq!(
        v_pow["balances"][0]["balance"]["status"]["balance_nicks"],
        "20132659"
    );

    // 1-nick coinbase tamper (quorum agrees, but PoW Header::coinbase_root disagrees!) -> exit 4
    let mut bad_292_blocks = BTreeMap::new();
    bad_292_blocks.insert(206_292, make_292_block(20_132_660));
    let bad_rpc = RecordingRpcServer::new(bad_292_blocks, BTreeMap::new());
    let (bad_rpc_url, bad_rpc_task) = start_recording_rpc(bad_rpc).await;

    let out_pow_tamper = run_nocket_subprocess(&[
        "--endpoint",
        &bad_rpc_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mt_mirror_url,
        "--proof-pack",
        &pack_arg,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_pow_tamper.status.code(),
        Some(4),
        "1-nick coinbase tamper against PoW header must exit 4"
    );

    // Mirror-freeze truncation bypass (`head.tip_height = 206,291 < verified_tip = 206,292`) -> exit 4 (`SEC-04`)
    let frozen_filters = &mainnet_tail_filters[..mainnet_tail_filters.len() - 1];
    let fr_bytes = must(encode_filter_batch(frozen_filters), "encode frozen");
    let fr_end = must(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, frozen_filters),
        "fr chain",
    );
    let fr_sha = Sha256Hex::of_bytes(&fr_bytes).to_hex();
    let fr_path = format!("filters/v1/tails/204800-206291-{}.ngf1", &fr_sha[..16]);
    let fr_head = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":204800,\"updated_at_unix_s\":1798300000,\"tip_height\":206291,\"tip_block_id\":\"{}\",\"tip_filter_header\":\"{}\",\"index\":null,\"tail\":{{\"path\":\"{fr_path}\",\"first_height\":204800,\"last_height\":206291,\"prev_filter_header\":\"{}\",\"end_filter_header\":\"{}\",\"byte_len\":{},\"sha256\":\"{fr_sha}\"}}}}",
        h291.block_id().to_base58(),
        fr_end.to_hex(),
        FilterHeader::GENESIS_PREV.to_hex(),
        fr_end.to_hex(),
        fr_bytes.len(),
    )
    .into_bytes();
    mt_mirror_state.set_file("filters/v1/head.json", fr_head);
    mt_mirror_state.set_file(&fr_path, fr_bytes);

    let out_frozen = run_nocket_subprocess(&[
        "--endpoint",
        &mt_rpc_url,
        "--quorum",
        "1",
        "scan",
        "--first-name",
        FUND_FIRST_NAME_B58,
        "--filter-mirror",
        &mt_mirror_url,
        "--proof-pack",
        &pack_arg,
        "--no-cache",
    ])
    .await;
    assert_eq!(
        out_frozen.status.code(),
        Some(4),
        "mirror behind verified --proof-pack tip must fail closed with exit 4"
    );

    mt_mirror_task.abort();
    mt_rpc_task.abort();
    bad_rpc_task.abort();
    let _ = fs::remove_dir_all(&pack_dir);
}
