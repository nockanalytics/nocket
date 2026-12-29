//! Opt-in live mainnet multi-RPC smoke tests over real TLS (`rustls` + Mozilla `webpki-roots`).
//!
//! Run manually with:
//! `cargo test -p nocket-proxy --test live_mainnet --locked -- --ignored --nocapture`

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use nocket_core::filter::{
    compute_filter_header_chain, decode_filter_batch, encode_filter_batch,
    extract_block_identities, verify_filter_header_chain, BlockFilter, FilterHeader,
};
use nocket_core::ledger::{BalanceStatus, LedgerError, WatchLedger};
use nocket_core::quorum::UpstreamId;
use nocket_core::rpc::{BlockSelector, CoinbaseSplit, Identity, TxDetailsPayload, TxLookup};
use nocket_core::{coinbase_v1_first_name, Digest};
use nocket_pow::verify_page;
use nocket_proto::common::v1 as pb_v1;
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_client::NockchainBlockServiceClient;
use nocket_proxy::config::VaneConfig;
use nocket_proxy::driver::{DriverError, VaneDriver, VerifiedBalance};
use nocket_proxy::server::VerifyingProxyServer;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::transport::Endpoint;

const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");
const PROTOCOL_FUND_ADDRESS_B58: &str = "9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up";

fn must<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e}"),
    }
}

/// Retry `driver.balance` briefly ONLY on transient `DriverError::HeightSkew` (a new live block
/// propagating between independent mainnet nodes mid-test). Every other error fails immediately.
async fn balance_retry_on_skew(
    driver: &VaneDriver,
    selector: Identity,
    ctx: &str,
) -> VerifiedBalance {
    for attempt in 0..4u8 {
        match driver.balance(selector).await {
            Ok(v) => return v,
            Err(DriverError::HeightSkew(_)) if attempt < 3 => {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => panic!("{ctx}: {e}"),
        }
    }
    panic!("{ctx}: exhausted height-skew retries");
}

#[tokio::test]
#[ignore = "requires live internet access to mainnet gRPC endpoints"]
async fn live_mainnet_two_of_two_status_and_block_verified() {
    let config = must(VaneConfig::default_mainnet(), "default mainnet config");
    let driver = must(
        VaneDriver::new(config, 1),
        "construct live mainnet VaneDriver",
    );

    let status = must(driver.status().await, "live 2/2 status");
    assert_eq!(status.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert!(status.value.current_height > 0);

    let target_block = match status.value.blocks.first() {
        Some(b) => b,
        None => panic!("expected at least one recent block from live mainnet GetBlocks"),
    };
    let details = must(
        driver
            .block(BlockSelector::Height(target_block.height))
            .await,
        "live 2/2 block details",
    );
    assert_eq!(details.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert_eq!(details.value.height, target_block.height);
    assert_eq!(details.value.block_id, target_block.block_id);
}

#[tokio::test]
#[ignore = "requires live internet access to mainnet gRPC endpoints"]
async fn live_mainnet_local_verifying_proxy_serves_verified_blocks_and_details() {
    let config = must(VaneConfig::default_mainnet(), "default mainnet config");
    let driver = Arc::new(must(
        VaneDriver::new(config, 42),
        "construct live mainnet VaneDriver",
    ));
    let proxy = VerifyingProxyServer::new(driver);

    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind local proxy");
    let addr = must(listener.local_addr(), "local proxy addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = proxy
            .serve_with_incoming_shutdown(listener, async {
                let _ = rx_stop.await;
            })
            .await;
    });

    let channel = must(
        must(
            Endpoint::from_shared(format!("http://{addr}")),
            "parse local proxy uri",
        )
        .connect()
        .await,
        "connect local verifying proxy",
    );
    let mut client = NockchainBlockServiceClient::new(channel);

    let blocks_resp = must(
        client
            .get_blocks(pb_pub::GetBlocksRequest {
                page: Some(pb_v1::PageRequest {
                    client_page_items_limit: 3,
                    page_token: String::new(),
                    max_bytes: 0,
                }),
            })
            .await,
        "proxy get_blocks",
    )
    .into_inner();

    let blocks_data = match blocks_resp.result {
        Some(pb_pub::get_blocks_response::Result::Blocks(b)) => b,
        other => panic!("expected verified blocks from proxy, got {other:?}"),
    };
    assert!(blocks_data.current_height > 0);
    let first = match blocks_data.blocks.first() {
        Some(b) => b,
        None => panic!("expected at least one block"),
    };

    let det_resp = must(
        client
            .get_block_details(pb_pub::GetBlockDetailsRequest {
                selector: Some(pb_pub::get_block_details_request::Selector::Height(
                    first.height,
                )),
            })
            .await,
        "proxy get_block_details",
    )
    .into_inner();
    let det = match det_resp.result {
        Some(pb_pub::get_block_details_response::Result::Details(d)) => d,
        other => panic!("expected verified block details, got {other:?}"),
    };
    assert_eq!(det.height, first.height);
    assert_eq!(det.block_id, first.block_id);

    let _ = tx_stop.send(());
    let _ = server_task.await;
}

/// Live mainnet end-to-end verification across real 3-block mixed chain (`#206,291` AiPow with
/// 2 real transactions -> `#206,292` ZkPow -> `#206,293` AiPow):
///
/// - Production-derived inputs: live 2-of-2 `GetBlockDetails` + `GetTransactionDetails` over TLS
///   paired with locally STARK-verified `Header`s (`verify_page`).
/// - Independent ground truth: STARK-verified `Header::{tx_ids_root, coinbase_root}` and all 10
///   committed header fields must match live gRPC output bit-for-bit on a real multi-tx block.
#[tokio::test]
#[ignore = "requires live internet access to mainnet gRPC endpoints"]
async fn live_mainnet_verified_headers_filters_and_ledger_across_real_2tx_chain() {
    let config = must(VaneConfig::default_mainnet(), "default mainnet config");
    let driver = must(
        VaneDriver::new(config, 101),
        "construct live mainnet VaneDriver",
    );

    let verified_headers = [
        must(verify_page(MAINNET_206291_AIPOW), "verify_page #206,291"),
        must(verify_page(MAINNET_206292_ZKPOW), "verify_page #206,292"),
        must(verify_page(MAINNET_206293_AIPOW), "verify_page #206,293"),
    ];

    let mut live_blocks = Vec::with_capacity(3);
    let mut filters = Vec::with_capacity(3);

    for hdr in &verified_headers {
        let details = must(
            driver.block(BlockSelector::Height(hdr.height())).await,
            "live 2/2 GetBlockDetails",
        );
        assert_eq!(details.agreeing, vec![UpstreamId(0), UpstreamId(1)]);

        let mut txs = Vec::with_capacity(details.value.tx_ids.len());
        for &tx_id in &details.value.tx_ids {
            let tx_res = must(driver.tx(tx_id).await, "live 2/2 GetTransactionDetails");
            assert_eq!(tx_res.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
            match tx_res.value {
                TxLookup::Confirmed(tx_details) => txs.push(tx_details),
                other => panic!(
                    "expected Confirmed tx {} at height {}, got {other:?}",
                    tx_id.to_base58(),
                    hdr.height()
                ),
            }
        }

        let ids = must(
            extract_block_identities(&details.value, &txs),
            "extract_block_identities on live mainnet block",
        );
        let filter = must(
            BlockFilter::encode(details.value.height, details.value.block_id, &ids),
            "BlockFilter::encode on live mainnet block",
        );
        filters.push(filter);
        live_blocks.push((details.value, txs));
    }

    // Precondition: live #206,291 must carry 2 real mainnet transactions (multi-node tx_ids treap).
    assert_eq!(
        live_blocks[0].1.len(),
        2,
        "mainnet #206,291 must contain 2 real transactions"
    );

    // Round-trip NGF1 batch and FilterHeader chain commitment.
    let batch_bytes = must(encode_filter_batch(&filters), "encode_filter_batch");
    let decoded = must(decode_filter_batch(&batch_bytes), "decode_filter_batch");
    assert_eq!(decoded, filters);
    let anchor = FilterHeader([0x5a; 32]);
    let end_header = must(
        compute_filter_header_chain(anchor, &decoded),
        "compute_filter_header_chain",
    );
    assert_eq!(
        verify_filter_header_chain(anchor, &decoded, end_header),
        Ok(end_header)
    );

    // Collect real watched identities from live #206,291: a real coinbase recipient (derived vs raw),
    // a real tx output, and a real tx input.
    let (cb_pkh_291, cb_amt_291) = match &live_blocks[0].0.coinbase {
        CoinbaseSplit::V1(entries) => {
            assert!(
                entries.len() >= 2,
                "mainnet #206,291 must have >= 2 v1 coinbase entries"
            );
            entries[0]
        }
        other => panic!("expected V1 coinbase on #206,291, got {other:?}"),
    };
    let cb_first_291 = must(coinbase_v1_first_name(cb_pkh_291), "coinbase_v1_first_name");
    assert_ne!(
        cb_first_291, cb_pkh_291,
        "derived coinbase first_name must differ from raw recipient pkh"
    );
    let real_tx_out = live_blocks[0].1[0].outputs[0].target_digest;
    let real_tx_in = match &live_blocks[0].1[0].payload {
        TxDetailsPayload::V1 { inputs } => inputs[0].note_first_name,
        TxDetailsPayload::V0 { inputs, .. } => inputs[0].note_first_name,
    };
    let phantom = must(Digest::from_belts([9, 8, 7, 6, 5]), "phantom digest");

    // Filter must hit on derived coinbase first_name, real tx output, and real tx input — and miss
    // on raw unmapped recipient_hash (unless it happens to appear as a tx lock) and phantom digest.
    assert_eq!(
        filters[0].matches_any(&[Identity::FirstName(cb_first_291)]),
        Ok(true)
    );
    assert_eq!(
        filters[0].matches_any(&[Identity::FirstName(real_tx_out)]),
        Ok(true)
    );
    assert_eq!(
        filters[0].matches_any(&[Identity::FirstName(real_tx_in)]),
        Ok(true)
    );
    assert_eq!(
        filters[0].matches_any(&[Identity::FirstName(phantom)]),
        Ok(false)
    );

    // Watch all unique coinbase first_names + real tx output across the 3-block verified chain.
    let mut watch_set = BTreeSet::new();
    watch_set.insert(cb_first_291);
    watch_set.insert(real_tx_out);
    for (details, _) in &live_blocks {
        if let CoinbaseSplit::V1(entries) = &details.coinbase {
            for &(pkh, _) in entries {
                watch_set.insert(must(coinbase_v1_first_name(pkh), "cb first_name"));
            }
        }
    }
    let watchlist: Vec<Identity> = watch_set.iter().copied().map(Identity::FirstName).collect();
    let mut ledger = must(WatchLedger::new(&watchlist), "WatchLedger::new");

    // Exhaustive verified_header enforcement against live 2-of-2 RPC data on all 3 blocks.
    for (idx, ((details, txs), hdr)) in live_blocks.iter().zip(verified_headers.iter()).enumerate()
    {
        let delta = must(
            ledger.apply_hit_block(details, txs, Some(hdr)),
            &format!("apply_hit_block live #{}", hdr.height()),
        );
        assert!(delta.header_verified);
        assert_eq!(ledger.applied_block_count(), idx + 1);
    }

    // Verify real non-zero cumulative accounting before rollback.
    let cb_bal_after_3 = match ledger.balance(cb_first_291) {
        Some(b) => b,
        None => panic!("cb_first_291 must be in watchlist"),
    };
    assert!(
        cb_bal_after_3.total_received >= u128::from(cb_amt_291),
        "expected total_received >= #206,291 coinbase {cb_amt_291}, got {}",
        cb_bal_after_3.total_received
    );
    let out_bal_after_3 = match ledger.balance(real_tx_out) {
        Some(b) => b,
        None => panic!("real_tx_out must be in watchlist"),
    };
    assert!(
        out_bal_after_3.total_received >= u128::from(live_blocks[0].1[0].outputs[0].amount),
        "expected tx output credit on #206,291"
    );

    // Rollback #206,292..=#206,293 leaves #206,291 applied and exact.
    assert_eq!(ledger.rollback_from(206_292), 2);
    assert_eq!(ledger.applied_block_count(), 1);

    // Negative controls on live #206,291 after full rollback: 1-nick coinbase tamper and dropped
    // live tx_id MUST both fail closed with HeaderCommitmentMismatch.
    assert_eq!(ledger.rollback_from(206_291), 1);
    let mut tampered_cb = live_blocks[0].0.clone();
    if let CoinbaseSplit::V1(ref mut entries) = tampered_cb.coinbase {
        entries[0].1 = entries[0].1.saturating_add(1);
    }
    assert_eq!(
        ledger.apply_hit_block(&tampered_cb, &live_blocks[0].1, Some(&verified_headers[0])),
        Err(LedgerError::HeaderCommitmentMismatch)
    );

    let mut dropped_tx_block = live_blocks[0].0.clone();
    dropped_tx_block.tx_ids.pop();
    let dropped_txs = &live_blocks[0].1[..1];
    assert_eq!(
        ledger.apply_hit_block(&dropped_tx_block, dropped_txs, Some(&verified_headers[0])),
        Err(LedgerError::HeaderCommitmentMismatch)
    );
    assert_eq!(ledger.applied_block_count(), 0);
}

/// Independent live mainnet ground-truth proof for `coinbase_v1_first_name`:
///
/// Queries a live recent block (1 confirmation behind tip, well inside the 100-block consensus
/// coinbase timelock so the coinbase note is guaranteed unspent), derives the non-protocol-fund
/// miner's `first_name`, and asserts that BOTH independent mainnet RPC nodes' live UTXO state
/// (`WalletGetBalance`) contains that exact note at `(origin_page == height, assets == amount)`,
/// while querying the raw unmapped `recipient_hash` does NOT.
#[tokio::test]
#[ignore = "requires live internet access to mainnet gRPC endpoints"]
async fn live_mainnet_coinbase_v1_first_name_matches_live_utxo_set_within_timelock() {
    let config = must(VaneConfig::default_mainnet(), "default mainnet config");
    let driver = must(
        VaneDriver::new(config, 102),
        "construct live mainnet VaneDriver",
    );
    let protocol_fund_pkh = must(
        Digest::from_base58(PROTOCOL_FUND_ADDRESS_B58),
        "protocol fund pkh",
    );

    let status = must(driver.status().await, "live 2/2 status");
    assert_eq!(status.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert!(
        status.value.blocks.len() >= 2,
        "expected >= 2 recent blocks from live mainnet"
    );
    // Use 1 confirmation behind tip to avoid tip-race skew while remaining inside 100-block timelock.
    let target_height = status.value.blocks[1].height;
    let details_res = must(
        driver.block(BlockSelector::Height(target_height)).await,
        "live 2/2 GetBlockDetails",
    );
    assert_eq!(details_res.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    let details = details_res.value;

    let (miner_pkh, miner_amount) = match &details.coinbase {
        CoinbaseSplit::V1(entries) => {
            // Prefer a non-protocol-fund miner entry to prove derivation for arbitrary live miners.
            match entries
                .iter()
                .copied()
                .find(|&(pkh, amt)| pkh != protocol_fund_pkh && amt > 0)
            {
                Some(entry) => entry,
                None => panic!("expected non-protocol-fund v1 coinbase entry at #{target_height}"),
            }
        }
        other => panic!("expected V1 coinbase at live tip-1 #{target_height}, got {other:?}"),
    };

    let miner_first_name = must(
        coinbase_v1_first_name(miner_pkh),
        "derive live miner coinbase first_name",
    );

    // Fetch live block txs and verify filter hit + WatchLedger credit.
    let mut txs = Vec::with_capacity(details.tx_ids.len());
    for &tx_id in &details.tx_ids {
        let tx_res = must(driver.tx(tx_id).await, "live 2/2 GetTransactionDetails");
        match tx_res.value {
            TxLookup::Confirmed(t) => txs.push(t),
            other => panic!("expected confirmed tx at #{target_height}, got {other:?}"),
        }
    }
    let ids = must(
        extract_block_identities(&details, &txs),
        "extract_block_identities on live tip-1",
    );
    let filter = must(
        BlockFilter::encode(details.height, details.block_id, &ids),
        "BlockFilter::encode on live tip-1",
    );
    assert_eq!(
        filter.matches_any(&[Identity::FirstName(miner_first_name)]),
        Ok(true)
    );

    // Independent live ground truth: 2-of-2 WalletGetBalance on derived `miner_first_name` MUST
    // contain the exact unspent coinbase note minted at `origin_page == details.height`.
    let live_utxos = balance_retry_on_skew(
        &driver,
        Identity::FirstName(miner_first_name),
        "live 2/2 WalletGetBalance on derived coinbase first_name",
    )
    .await;
    assert_eq!(live_utxos.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    let found_coinbase_note = live_utxos.notes.iter().any(|n| {
        n.origin_page == details.height
            && n.name.first == miner_first_name
            && n.assets == miner_amount
    });
    assert!(
        found_coinbase_note,
        "live mainnet UTXO set for derived first_name {} missing coinbase note (origin={}, assets={})",
        miner_first_name.to_base58(),
        details.height,
        miner_amount
    );

    // Negative control: querying the raw unmapped `miner_pkh` MUST NOT find that coinbase note.
    let raw_pkh_utxos = balance_retry_on_skew(
        &driver,
        Identity::FirstName(miner_pkh),
        "live 2/2 WalletGetBalance on raw unmapped miner_pkh",
    )
    .await;
    assert_eq!(raw_pkh_utxos.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    let found_under_raw_pkh = raw_pkh_utxos
        .notes
        .iter()
        .any(|n| n.origin_page == details.height && n.assets == miner_amount);
    assert!(
        !found_under_raw_pkh,
        "raw unmapped miner_pkh unexpectedly contained coinbase note"
    );

    // WatchLedger applied to this live block credits at least exact `miner_amount` (exact if the
    // miner did not also spend in the same block, which is guaranteed for this newly minted note).
    let mut ledger = must(
        WatchLedger::new(&[Identity::FirstName(miner_first_name)]),
        "WatchLedger::new",
    );
    must(
        ledger.apply_hit_block(&details, &txs, None),
        "apply live tip-1 block to WatchLedger",
    );
    let bal = match ledger.balance(miner_first_name) {
        Some(b) => b,
        None => panic!("miner_first_name must be watched"),
    };
    assert_eq!(bal.total_received, u128::from(miner_amount));
    if bal.exact_spent == 0 && bal.ambiguous_count == 0 {
        assert_eq!(
            bal.status,
            BalanceStatus::Exact {
                balance_nicks: u128::from(miner_amount),
            }
        );
    }
}

/// Live mainnet CLI subprocess smoke test: runs `nocket build-filters --from 206291 --to 206293`
/// against default 2-of-2 public mainnet RPCs, verifies byte-identical `--json` round-trip via
/// offline `nocket verify-filters`, and confirms the built filters match `#206,291..=#206,293`.
#[test]
#[ignore = "requires live internet access to mainnet gRPC endpoints"]
fn live_mainnet_cli_build_and_verify_filters_206291_to_206293() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work_dir = std::env::temp_dir().join(format!(
        "nocket_live_cli_filters_{}_{nonce}",
        std::process::id()
    ));
    must(std::fs::create_dir_all(&work_dir), "create work_dir");
    let out = work_dir.join("206291-206293.ngf1");
    let bin = env!("CARGO_BIN_EXE_nocket");
    let prev_hex = FilterHeader([0x11; 32]).to_hex();

    let build_res = must(
        std::process::Command::new(bin)
            .args([
                "build-filters",
                "--from",
                "206291",
                "--to",
                "206293",
                "--prev-header",
                &prev_hex,
                "--out",
            ])
            .arg(&out)
            .arg("--json")
            .output(),
        "run live nocket build-filters",
    );
    assert_eq!(
        build_res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&build_res.stderr)
    );
    let build_json = String::from_utf8_lossy(&build_res.stdout).trim().to_owned();
    let marker = "\"end_filter_header\":\"";
    let start = match build_json.find(marker) {
        Some(i) => i + marker.len(),
        None => panic!("missing end_filter_header in {build_json}"),
    };
    let end_hex = &build_json[start..start + 64];

    let verify_res = must(
        std::process::Command::new(bin)
            .args([
                "verify-filters",
                "--prev-header",
                &prev_hex,
                "--expected-end-header",
                end_hex,
                "--expected-first-height",
                "206291",
                "--expected-last-height",
                "206293",
                "--json",
            ])
            .arg(&out)
            .output(),
        "run offline nocket verify-filters on live batch",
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

    // Independent ground truth (not self-referential): verify the written `.ngf1` file against
    // locally STARK-verified headers (`#206,291..=#206,293`) and the derived protocol-fund note.
    let expected_headers = [
        must(verify_page(MAINNET_206291_AIPOW), "verify_page #206,291"),
        must(verify_page(MAINNET_206292_ZKPOW), "verify_page #206,292"),
        must(verify_page(MAINNET_206293_AIPOW), "verify_page #206,293"),
    ];
    let raw_ngf1 = must(std::fs::read(&out), "read built 206291-206293.ngf1");
    let decoded = must(decode_filter_batch(&raw_ngf1), "decode built live NGF1");
    assert_eq!(decoded.len(), 3);
    for (filter, hdr) in decoded.iter().zip(expected_headers.iter()) {
        assert_eq!(filter.height(), hdr.height());
        assert_eq!(filter.block_id(), hdr.block_id());
    }
    // #206,291 carries 2 coinbase entries + 2 real transactions (must have >= 4 distinct elements).
    assert!(
        decoded[0].element_count() >= 4,
        "expected >= 4 elements in live #206,291 filter, got {}",
        decoded[0].element_count()
    );
    let protocol_fund_pkh = must(
        Digest::from_base58(PROTOCOL_FUND_ADDRESS_B58),
        "protocol fund pkh",
    );
    let fund_first_name = must(
        coinbase_v1_first_name(protocol_fund_pkh),
        "protocol fund first_name",
    );
    assert_eq!(
        decoded[0].matches_any(&[Identity::FirstName(fund_first_name)]),
        Ok(true)
    );
    assert_eq!(
        decoded[0].matches_any(&[Identity::FirstName(protocol_fund_pkh)]),
        Ok(false)
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}
