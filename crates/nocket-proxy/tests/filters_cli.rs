//! End-to-end hermetic multi-upstream gRPC subprocess tests for `nocket build-filters` and
//! `nocket verify-filters`.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nocket_core::filter::{decode_filter_batch, FilterHeader};
use nocket_core::rpc::Identity;
use nocket_core::{coinbase_v1_first_name, Digest};
use nocket_proto::common::v1 as pb_v1;
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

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

fn pb_block_details(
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

fn pb_v1_tx_details(
    block: &pb_pub::BlockDetails,
    tx_id: Digest,
    input_first: Digest,
    output_first: Digest,
    amount: u64,
    fee: u64,
) -> pb_pub::TransactionDetails {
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
                value: amount,
            }),
        ),
        fee_required: Some(pb_pub::transaction_details::FeeRequired::Fee(
            pb_v1::Nicks { value: fee },
        )),
        inputs: vec![pb_pub::TransactionInput {
            note_name_b58: input_first.to_base58(),
            amount: None,
            source_tx_id: String::new(),
            coinbase: false,
        }],
        outputs: vec![pb_pub::TransactionOutput {
            note_name_b58: output_first.to_base58(),
            amount_required: Some(pb_pub::transaction_output::AmountRequired::Amount(
                pb_v1::Nicks { value: amount },
            )),
            lock_summary: String::from("lock:v1"),
        }],
    }
}

#[derive(Clone)]
struct MockChainServer {
    blocks: Arc<BTreeMap<u64, pb_pub::BlockDetails>>,
    txs: Arc<BTreeMap<String, pb_pub::TransactionDetails>>,
}

#[tonic::async_trait]
impl NockchainBlockService for MockChainServer {
    async fn get_blocks(
        &self,
        _request: Request<pb_pub::GetBlocksRequest>,
    ) -> Result<Response<pb_pub::GetBlocksResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_block_details(
        &self,
        request: Request<pb_pub::GetBlockDetailsRequest>,
    ) -> Result<Response<pb_pub::GetBlockDetailsResponse>, Status> {
        let height = match request.into_inner().selector {
            Some(pb_pub::get_block_details_request::Selector::Height(h)) => h,
            _ => return Err(Status::invalid_argument("expected height selector")),
        };
        let Some(details) = self.blocks.get(&height).cloned() else {
            return Ok(Response::new(pb_pub::GetBlockDetailsResponse {
                result: Some(pb_pub::get_block_details_response::Result::Error(
                    pb_v1::ErrorStatus {
                        code: pb_v1::ErrorCode::NotFound as i32,
                        message: String::from("not found"),
                        details: None,
                    },
                )),
            }));
        };
        Ok(Response::new(pb_pub::GetBlockDetailsResponse {
            result: Some(pb_pub::get_block_details_response::Result::Details(details)),
        }))
    }

    async fn get_transaction_block(
        &self,
        _request: Request<pb_pub::GetTransactionBlockRequest>,
    ) -> Result<Response<pb_pub::GetTransactionBlockResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_transaction_details(
        &self,
        request: Request<pb_pub::GetTransactionDetailsRequest>,
    ) -> Result<Response<pb_pub::GetTransactionDetailsResponse>, Status> {
        let tx_id = match request.into_inner().tx_id {
            Some(h) => h.hash,
            None => return Err(Status::invalid_argument("missing tx_id")),
        };
        let Some(details) = self.txs.get(&tx_id).cloned() else {
            return Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
                result: Some(pb_pub::get_transaction_details_response::Result::Pending(
                    pb_pub::TransactionPending {},
                )),
            }));
        };
        Ok(Response::new(pb_pub::GetTransactionDetailsResponse {
            result: Some(pb_pub::get_transaction_details_response::Result::Details(
                details,
            )),
        }))
    }
}

async fn spawn_mock(
    blocks: BTreeMap<u64, pb_pub::BlockDetails>,
    txs: BTreeMap<String, pb_pub::TransactionDetails>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind mock");
    let addr = must(listener.local_addr(), "local addr");
    let svc = MockChainServer {
        blocks: Arc::new(blocks),
        txs: Arc::new(txs),
    };
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(NockchainBlockServiceServer::new(svc))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_build_and_verify_filters_end_to_end_and_failure_modes() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work_dir = std::env::temp_dir().join(format!(
        "nocket_cli_filters_test_{}_{nonce}",
        std::process::id()
    ));
    must(std::fs::create_dir_all(&work_dir), "create work_dir");

    let miner_pkh = d(100);
    let miner_cb_first = must(coinbase_v1_first_name(miner_pkh), "cb first_name");
    let tx_id_11 = d(11_001);
    let tx_in_11 = d(200);
    let tx_out_11 = d(300);

    let b10 = pb_block_details(
        10,
        d(1010),
        d(1009),
        vec![],
        pb_v1_coinbase(vec![(miner_pkh, 1_000)]),
    );
    let b11 = pb_block_details(
        11,
        d(1011),
        d(1010),
        vec![tx_id_11],
        pb_v1_coinbase(vec![(miner_pkh, 1_000)]),
    );
    let b12 = pb_block_details(12, d(1012), d(1011), vec![], pb_v1_coinbase(vec![]));

    let mut honest_blocks = BTreeMap::new();
    honest_blocks.insert(10, b10.clone());
    honest_blocks.insert(11, b11.clone());
    honest_blocks.insert(12, b12.clone());

    let mut honest_txs = BTreeMap::new();
    honest_txs.insert(
        tx_id_11.to_base58(),
        pb_v1_tx_details(&b11, tx_id_11, tx_in_11, tx_out_11, 500, 10),
    );

    let (ep1, h1) = spawn_mock(honest_blocks.clone(), honest_txs.clone()).await;
    let (ep2, h2) = spawn_mock(honest_blocks.clone(), honest_txs.clone()).await;

    let bin = env!("CARGO_BIN_EXE_nocket");
    let out_ngf1 = work_dir.join("10-12.ngf1");
    let prev_hex = FilterHeader([0x42; 32]).to_hex();

    // 1. Honest 2-of-2 `build-filters` succeeds and emits canonical JSON + valid NGF1.
    let build_res = must(
        Command::new(bin)
            .args([
                "--endpoint",
                &ep1,
                "--endpoint",
                &ep2,
                "--quorum",
                "2",
                "build-filters",
                "--from",
                "10",
                "--to",
                "12",
                "--prev-header",
                &prev_hex,
                "--out",
            ])
            .arg(&out_ngf1)
            .arg("--json")
            .output(),
        "run nocket build-filters",
    );
    assert_eq!(
        build_res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&build_res.stderr)
    );
    let build_json = String::from_utf8_lossy(&build_res.stdout).trim().to_owned();
    assert!(build_json.contains("\"first_height\":10"));
    assert!(build_json.contains("\"last_height\":12"));
    assert!(build_json.contains("\"count\":3"));
    assert!(build_json.contains("\"total_elements\":4"));

    // Extract end_filter_header from build_json and assert `verify-filters --json` matches bit-for-bit.
    let marker = "\"end_filter_header\":\"";
    let start = match build_json.find(marker) {
        Some(i) => i + marker.len(),
        None => panic!("missing end_filter_header in {build_json}"),
    };
    let end_hex = &build_json[start..start + 64];

    let verify_res = must(
        Command::new(bin)
            .args([
                "verify-filters",
                "--prev-header",
                &prev_hex,
                "--expected-end-header",
                end_hex,
                "--expected-first-height",
                "10",
                "--expected-last-height",
                "12",
                "--json",
            ])
            .arg(&out_ngf1)
            .output(),
        "run nocket verify-filters",
    );
    assert_eq!(
        verify_res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&verify_res.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&verify_res.stdout).trim(),
        build_json
    );

    // 2. Decoded filters hit on derived coinbase first_name + real tx input/output, and miss on raw pkh.
    let raw_bytes = must(std::fs::read(&out_ngf1), "read 10-12.ngf1");
    let decoded = must(decode_filter_batch(&raw_bytes), "decode_filter_batch");
    assert_eq!(decoded.len(), 3);
    assert_eq!(
        decoded[0].matches_any(&[Identity::FirstName(miner_cb_first)]),
        Ok(true)
    );
    assert_eq!(
        decoded[0].matches_any(&[Identity::FirstName(miner_pkh)]),
        Ok(false)
    );
    assert_eq!(
        decoded[1].matches_any(&[Identity::FirstName(tx_in_11)]),
        Ok(true)
    );
    assert_eq!(
        decoded[1].matches_any(&[Identity::FirstName(tx_out_11)]),
        Ok(true)
    );
    assert_eq!(decoded[2].element_count(), 0);

    // 3. `verify-filters` refuses missing --prev-header when --expected-end-header is given (exit 2),
    //    and refuses wrong --expected-end-header or tampered file (exit 4).
    let no_prev = must(
        Command::new(bin)
            .args(["verify-filters", "--expected-end-header", end_hex])
            .arg(&out_ngf1)
            .output(),
        "verify without prev",
    );
    assert_eq!(no_prev.status.code(), Some(2));

    let wrong_end = must(
        Command::new(bin)
            .args([
                "verify-filters",
                "--prev-header",
                &prev_hex,
                "--expected-end-header",
                &"ff".repeat(32),
            ])
            .arg(&out_ngf1)
            .output(),
        "verify wrong end header",
    );
    assert_eq!(wrong_end.status.code(), Some(4));

    let tampered_path = work_dir.join("tampered.ngf1");
    let mut tampered = raw_bytes.clone();
    tampered[0] ^= 0xff;
    must(std::fs::write(&tampered_path, &tampered), "write tampered");
    let bad_magic = must(
        Command::new(bin)
            .args(["verify-filters"])
            .arg(&tampered_path)
            .output(),
        "verify tampered",
    );
    assert_eq!(bad_magic.status.code(), Some(4));

    // 4. Mid-build parent-hash reorg (block 11 parent != block 10 block_id) fails closed (exit 4)
    //    and never creates `--out`.
    let mut reorg_blocks = honest_blocks.clone();
    let b11_reorg = pb_block_details(
        11,
        d(1011),
        d(9999),
        vec![],
        pb_v1_coinbase(vec![(miner_pkh, 1_000)]),
    );
    reorg_blocks.insert(11, b11_reorg);
    let (ep_reorg, h_reorg) = spawn_mock(reorg_blocks, BTreeMap::new()).await;
    let reorg_out = work_dir.join("reorg.ngf1");
    let reorg_res = must(
        Command::new(bin)
            .args([
                "--endpoint",
                &ep_reorg,
                "--quorum",
                "1",
                "build-filters",
                "--from",
                "10",
                "--to",
                "11",
                "--prev-header",
                &prev_hex,
                "--out",
            ])
            .arg(&reorg_out)
            .output(),
        "build-filters reorg",
    );
    assert_eq!(reorg_res.status.code(), Some(4));
    assert!(!reorg_out.exists());

    // 5. Upstream divergence between ep1 and ep_div fails closed with exit 3 and never creates `--out`.
    let mut div_blocks = honest_blocks.clone();
    let b11_div = pb_block_details(
        11,
        d(7777),
        d(1010),
        vec![],
        pb_v1_coinbase(vec![(miner_pkh, 1_000)]),
    );
    div_blocks.insert(11, b11_div);
    let (ep_div, h_div) = spawn_mock(div_blocks, BTreeMap::new()).await;
    let div_out = work_dir.join("div.ngf1");
    let div_res = must(
        Command::new(bin)
            .args([
                "--endpoint",
                &ep1,
                "--endpoint",
                &ep_div,
                "--quorum",
                "2",
                "build-filters",
                "--from",
                "10",
                "--to",
                "11",
                "--prev-header",
                &prev_hex,
                "--out",
            ])
            .arg(&div_out)
            .output(),
        "build-filters divergence",
    );
    assert_eq!(div_res.status.code(), Some(3));
    assert!(!div_out.exists());

    // 6. Unexpanded V0Summary coinbase fails closed with exit 2 and never creates `--out`.
    let mut v0_blocks = BTreeMap::new();
    v0_blocks.insert(
        5,
        pb_block_details(
            5,
            d(1005),
            d(1004),
            vec![],
            pb_pub::coinbase_split::Version::V0(pb_pub::CoinbaseSplitV0 {
                entries: vec![],
                entry_count: 1,
                note: String::from("V0 coinbase (sig-based)"),
            }),
        ),
    );
    let (ep_v0, h_v0) = spawn_mock(v0_blocks, BTreeMap::new()).await;
    let v0_out = work_dir.join("v0.ngf1");
    let v0_res = must(
        Command::new(bin)
            .args([
                "--endpoint",
                &ep_v0,
                "--quorum",
                "1",
                "build-filters",
                "--from",
                "5",
                "--to",
                "5",
                "--prev-header",
                &prev_hex,
                "--out",
            ])
            .arg(&v0_out)
            .output(),
        "build-filters unexpanded v0",
    );
    assert_eq!(v0_res.status.code(), Some(2));
    assert!(!v0_out.exists());

    // 6b. Unconfirmed (`Pending`) transaction listed in block fails closed with exit 4 and never creates `--out`.
    let (ep_pend, h_pend) = spawn_mock(honest_blocks.clone(), BTreeMap::new()).await;
    let pend_out = work_dir.join("pending_tx.ngf1");
    let pend_res = must(
        Command::new(bin)
            .args([
                "--endpoint",
                &ep_pend,
                "--quorum",
                "1",
                "build-filters",
                "--from",
                "10",
                "--to",
                "11",
                "--prev-header",
                &prev_hex,
                "--out",
            ])
            .arg(&pend_out)
            .output(),
        "build-filters unconfirmed tx",
    );
    assert_eq!(pend_res.status.code(), Some(4));
    assert!(!pend_out.exists());

    // 7. Missing --prev-header for --from > 0 fails closed with exit 2 before touching network.
    let missing_prev_out = work_dir.join("missing_prev.ngf1");
    let missing_prev_res = must(
        Command::new(bin)
            .args([
                "--endpoint",
                &ep1,
                "--quorum",
                "1",
                "build-filters",
                "--from",
                "10",
                "--to",
                "10",
                "--out",
            ])
            .arg(&missing_prev_out)
            .output(),
        "build-filters missing prev-header",
    );
    assert_eq!(missing_prev_res.status.code(), Some(2));
    assert!(!missing_prev_out.exists());

    // 8. Symlink `--out` target fails closed with exit 2 before touching network.
    #[cfg(unix)]
    {
        let sentinel = work_dir.join("sentinel.ngf1");
        must(std::fs::write(&sentinel, b"keep-me"), "write sentinel");
        let link = work_dir.join("out_link.ngf1");
        must(std::os::unix::fs::symlink(&sentinel, &link), "symlink");
        let sym_res = must(
            Command::new(bin)
                .args([
                    "--endpoint",
                    &ep1,
                    "--quorum",
                    "1",
                    "build-filters",
                    "--from",
                    "10",
                    "--to",
                    "10",
                    "--prev-header",
                    &prev_hex,
                    "--out",
                ])
                .arg(&link)
                .output(),
            "build-filters symlink",
        );
        assert_eq!(sym_res.status.code(), Some(2));
        assert_eq!(must(std::fs::read(&sentinel), "read sentinel"), b"keep-me");
    }

    h1.abort();
    h2.abort();
    h_reorg.abort();
    h_div.abort();
    h_v0.abort();
    h_pend.abort();
    let _ = std::fs::remove_dir_all(&work_dir);
}
