use nocket_core::filter::{
    compute_filter_header_chain, encode_filter_batch, BlockFilter, FilterHeader,
};
use nocket_core::reducer::pack_verified_pages;

use crate::vane::NocketVane;

use super::*;

const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");

const FUND_FIRST_NAME_B58: &str = "8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn";
const PROTOCOL_FUND_PKH_B58: &str = "9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up";
const MINER_PKH_B58: &str = "8VcYwRR5uzvBpYSDYqmek2jTLUhHckjVQ1vZ5EbWjPg7d8gNavecgoF";

fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn test_digest(seed: u64) -> Digest {
    ok(
        Digest::from_belts([seed + 1, seed + 2, seed + 3, seed + 4, seed + 5]),
        "test digest",
    )
}

fn pb_varint(out: &mut Vec<u8>, field_num: u32, val: u64) {
    let tag = u64::from(field_num) << 3;
    write_varint(out, tag);
    write_varint(out, val);
}

fn pb_bytes(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    let tag = (u64::from(field_num) << 3) | 2;
    write_varint(out, tag);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_str(out: &mut Vec<u8>, field_num: u32, s: &str) {
    pb_bytes(out, field_num, s.as_bytes());
}

fn pb_belt(val: u64) -> Vec<u8> {
    let mut out = Vec::new();
    pb_varint(&mut out, 1, val);
    out
}

fn pb_hash(d: Digest) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, b) in d.belts().iter().enumerate() {
        pb_bytes(&mut out, (i as u32) + 1, &pb_belt(*b));
    }
    out
}

fn pb_base58_hash(d: Digest) -> Vec<u8> {
    let mut out = Vec::new();
    pb_str(&mut out, 1, &d.to_base58());
    out
}

fn pb_nicks(amount: u64) -> Vec<u8> {
    let mut out = Vec::new();
    pb_varint(&mut out, 1, amount);
    out
}

fn pb_bignum_le(raw_le: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    pb_bytes(&mut out, 2, raw_le);
    out
}

#[allow(clippy::too_many_arguments)]
fn pb_block_details_response(
    block_id: Digest,
    height: u64,
    parent: Digest,
    timestamp: u64,
    epoch_counter: u64,
    target_le: &[u8],
    work_le: &[u8],
    tx_ids: &[Digest],
    coinbase_v1: &[(Digest, u64)],
    msg_raw: &[u8],
    version: u32,
) -> Vec<u8> {
    let mut pow = Vec::new();
    pb_varint(&mut pow, 1, 1); // present = true

    let mut cb_v1 = Vec::new();
    for (lock_hash, amount) in coinbase_v1 {
        let mut entry = Vec::new();
        pb_bytes(&mut entry, 1, &pb_base58_hash(*lock_hash));
        pb_bytes(&mut entry, 2, &pb_nicks(*amount));
        pb_bytes(&mut cb_v1, 1, &entry);
    }
    let mut cb = Vec::new();
    pb_bytes(&mut cb, 2, &cb_v1);

    let mut page_msg = Vec::new();
    if !msg_raw.is_empty() {
        pb_bytes(&mut page_msg, 1, msg_raw);
    }

    let mut details = Vec::new();
    pb_bytes(&mut details, 1, &pb_hash(block_id));
    pb_varint(&mut details, 2, height);
    pb_bytes(&mut details, 3, &pb_hash(parent));
    pb_bytes(&mut details, 4, &pow);
    pb_varint(&mut details, 5, timestamp);
    pb_varint(&mut details, 6, epoch_counter);
    pb_bytes(&mut details, 7, &pb_bignum_le(target_le));
    pb_bytes(&mut details, 8, &pb_bignum_le(work_le));
    for tx_id in tx_ids {
        pb_bytes(&mut details, 9, &pb_base58_hash(*tx_id));
    }
    pb_bytes(&mut details, 10, &cb);
    pb_bytes(&mut details, 11, &page_msg);
    pb_varint(&mut details, 12, tx_ids.len() as u64);
    pb_varint(&mut details, 13, 1); // has_pow = true
    pb_varint(&mut details, 14, u64::from(version));

    let mut resp = Vec::new();
    pb_bytes(&mut resp, 1, &details);
    resp
}

fn pb_tx_details_v1_response(
    tx_id: Digest,
    block_id: Digest,
    parent: Digest,
    height: u64,
    inputs: &[Digest],
    outputs: &[(Digest, u64)],
) -> Vec<u8> {
    let total_output: u64 = outputs.iter().map(|(_, amt)| *amt).sum();
    let mut tx = Vec::new();
    pb_str(&mut tx, 1, &tx_id.to_base58());
    pb_bytes(&mut tx, 2, &pb_hash(block_id));
    pb_varint(&mut tx, 3, height);
    pb_varint(&mut tx, 4, 1_700_000_000);
    pb_varint(&mut tx, 5, 1); // version = 1
    pb_varint(&mut tx, 6, 256); // size_bytes
    pb_bytes(&mut tx, 8, &pb_nicks(total_output));
    pb_bytes(&mut tx, 9, &pb_nicks(0));
    for inp in inputs {
        let mut pb_in = Vec::new();
        pb_str(&mut pb_in, 1, &inp.to_base58());
        pb_bytes(&mut tx, 10, &pb_in);
    }
    for (target, amount) in outputs {
        let mut pb_out = Vec::new();
        pb_str(&mut pb_out, 1, &target.to_base58());
        pb_bytes(&mut pb_out, 2, &pb_nicks(*amount));
        pb_str(&mut pb_out, 3, "pkh");
        pb_bytes(&mut tx, 11, &pb_out);
    }
    pb_bytes(&mut tx, 12, &pb_hash(parent));

    let mut resp = Vec::new();
    pb_bytes(&mut resp, 1, &tx);
    resp
}

fn pb_tx_pending_response() -> Vec<u8> {
    let mut resp = Vec::new();
    pb_bytes(&mut resp, 2, &[]);
    resp
}

fn grpc_web_frame(proto: &[u8], trailers: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + proto.len() + 32);
    out.push(0x00);
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(proto);
    if let Some(t) = trailers {
        out.push(0x80);
        out.extend_from_slice(&(t.len() as u32).to_be_bytes());
        out.extend_from_slice(t.as_bytes());
    }
    out
}

#[test]
fn request_encoders_are_byte_exact_and_fail_closed() {
    // Height 0 MUST still emit field 1 (`0x08 0x00`) because `height` is inside `oneof selector`.
    assert_eq!(
        encode_get_block_details_request(0),
        vec![0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00]
    );
    let d = ok(Digest::from_base58(FUND_FIRST_NAME_B58), "fund digest");
    let tx_req = ok(
        encode_get_transaction_details_request(FUND_FIRST_NAME_B58),
        "encode tx req",
    );
    assert_eq!(tx_req[0], 0x00);
    let expected_inner = pb_base58_hash(d);
    let mut expected_proto = Vec::new();
    pb_bytes(&mut expected_proto, 1, &expected_inner);
    assert_eq!(&tx_req[5..], expected_proto.as_slice());

    assert_eq!(
        encode_get_transaction_details_request("not-valid-base58!"),
        Err(ScannerError::Own(ScannerOwnError::InvalidBase58Digest))
    );
}

#[test]
fn fresh_status_and_watchlist_validation_are_fail_closed() {
    let mut scanner = VaneFilterScanner::new();
    assert_eq!(
        scanner.status_json(),
        "{\"first_height\":null,\"tip_height\":null,\"tip_block_id\":null,\"tip_filter_header\":null,\"header_bound_count\":0,\"applied_block_count\":0,\"watchlist\":[],\"balances\":[]}"
    );

    // Real SchnorrPubkey base58 MUST be rejected as `unsupported_legacy_pubkey`.
    let legacy_pk = ok(
        SchnorrPubkey::from_belts([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]),
        "schnorr pubkey",
    );
    let legacy_b58 = legacy_pk.to_base58();
    assert_eq!(
        scanner.add_watch_first_name(&legacy_b58),
        Err(ScannerError::Ledger(LedgerError::UnsupportedLegacyPubkey))
    );
    assert_eq!(
        scanner.add_watch_first_name("0OIl-invalid"),
        Err(ScannerError::Own(ScannerOwnError::InvalidBase58Digest))
    );
    assert_eq!(scanner.watchlist_json(), "[]");

    // Valid Digest accepted & idempotent.
    let wl = ok(scanner.add_watch_first_name(FUND_FIRST_NAME_B58), "add");
    assert_eq!(wl, format!("[\"{FUND_FIRST_NAME_B58}\"]"));
    let wl2 = ok(scanner.add_watch_first_name(FUND_FIRST_NAME_B58), "idemp");
    assert_eq!(wl2, wl);

    // setWatchlist is atomic: if one entry is bad, existing watchlist is untouched.
    assert_eq!(
        scanner.set_watchlist(&[test_digest(10).to_base58(), legacy_b58,]),
        Err(ScannerError::Ledger(LedgerError::UnsupportedLegacyPubkey))
    );
    assert_eq!(scanner.watchlist_json(), wl);

    // MAX_WATCHLIST_LEN cap enforced.
    let mut too_many = Vec::with_capacity(MAX_WATCHLIST_LEN + 1);
    for i in 0..=MAX_WATCHLIST_LEN {
        too_many.push(test_digest(1000 + i as u64).to_base58());
    }
    assert_eq!(
        scanner.set_watchlist(&too_many),
        Err(ScannerError::Ledger(LedgerError::WatchlistTooLarge))
    );
    assert_eq!(scanner.watchlist_json(), wl);
}

#[test]
fn grpc_web_unwrapper_enforces_strict_framing_and_trailers() {
    let payload = b"hello-proto";
    let ok_frame = grpc_web_frame(payload, Some("grpc-status: 0\r\n"));
    assert_eq!(
        unwrap_grpc_web_unary(&ok_frame, HttpGrpcStatus::Absent),
        Ok(&payload[..])
    );
    // HttpGrpcStatus::Error fails closed even when trailers claim grpc-status: 0.
    assert_eq!(
        unwrap_grpc_web_unary(&ok_frame, HttpGrpcStatus::Error),
        Err(ScannerError::GrpcWeb(GrpcWebError::ErrorStatus))
    );

    // Header-only status=0 without trailers frame allowed iff http_grpc_status == Ok.
    let no_trailers = grpc_web_frame(payload, None);
    assert_eq!(
        unwrap_grpc_web_unary(&no_trailers, HttpGrpcStatus::Ok),
        Ok(&payload[..])
    );
    assert_eq!(
        unwrap_grpc_web_unary(&no_trailers, HttpGrpcStatus::Absent),
        Err(ScannerError::GrpcWeb(GrpcWebError::MissingStatus))
    );

    // Compressed bit (0x01 or 0x81) refused.
    let mut comp = ok_frame.clone();
    comp[0] = 0x01;
    assert_eq!(
        unwrap_grpc_web_unary(&comp, HttpGrpcStatus::Ok),
        Err(ScannerError::GrpcWeb(GrpcWebError::UnsupportedCompression))
    );

    // Non-zero grpc-status refused.
    let err_status = grpc_web_frame(payload, Some("grpc-status: 13\r\ngrpc-message: boom\r\n"));
    assert_eq!(
        unwrap_grpc_web_unary(&err_status, HttpGrpcStatus::Ok),
        Err(ScannerError::GrpcWeb(GrpcWebError::ErrorStatus))
    );

    // Bare \r, control char, missing `:`, duplicate grpc-status, embedded blank line all refused.
    for bad_trailer in [
        "grpc-status: 0\rx-foo: 1\n",
        "grpc-status: 0\r\nx-bad: \x07\r\n",
        "grpc-status 0\r\n",
        "grpc-status: 0\r\ngrpc-status: 0\r\n",
        "grpc-status: 0\r\n\r\nx-after-blank: 1\r\n",
    ] {
        let f = grpc_web_frame(payload, Some(bad_trailer));
        assert_eq!(
            unwrap_grpc_web_unary(&f, HttpGrpcStatus::Ok),
            Err(ScannerError::GrpcWeb(GrpcWebError::MalformedFrame)),
            "expected malformed frame for trailer {bad_trailer:?}"
        );
    }

    // Truncated & trailing bytes refused.
    let mut trunc = ok_frame.clone();
    trunc.pop();
    assert_eq!(
        unwrap_grpc_web_unary(&trunc, HttpGrpcStatus::Ok),
        Err(ScannerError::GrpcWeb(GrpcWebError::MalformedFrame))
    );
    let mut trailing = ok_frame;
    trailing.push(0x00);
    assert_eq!(
        unwrap_grpc_web_unary(&trailing, HttpGrpcStatus::Ok),
        Err(ScannerError::GrpcWeb(GrpcWebError::MalformedFrame))
    );
}

#[test]
fn mainnet_206291_206292_header_bound_scan_ledger_and_tamper_refusal() {
    let pack = ok(
        pack_verified_pages(&[MAINNET_206291_AIPOW, MAINNET_206292_ZKPOW]),
        "pack 291..=292",
    );
    let mut vane = ok(NocketVane::new(1, 1), "vane");
    let poke = vane.poke_proof_pack(1, pack.bytes);
    assert!(poke.starts_with("{\"tag\":\"verified\""));

    let h291 = ok(vane.verified_header(206_291).ok_or("missing 291"), "h291").clone();
    let h292 = ok(vane.verified_header(206_292).ok_or("missing 292"), "h292").clone();
    let fund_fn = ok(Digest::from_base58(FUND_FIRST_NAME_B58), "fund fn");
    let fund_pkh = ok(Digest::from_base58(PROTOCOL_FUND_PKH_B58), "fund pkh");
    let miner_pkh = ok(Digest::from_base58(MINER_PKH_B58), "miner pkh");

    let f291 = ok(BlockFilter::encode(206_291, h291.block_id(), &[]), "f291");
    let f292 = ok(
        BlockFilter::encode(206_292, h292.block_id(), &[Identity::FirstName(fund_fn)]),
        "f292",
    );
    let filters = vec![f291.clone(), f292];
    let batch_bytes = ok(encode_filter_batch(&filters), "encode batch");
    let chain = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &filters),
        "chain",
    );
    let end_hex = chain.to_hex();
    let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

    let mut scanner = VaneFilterScanner::new();
    ok(scanner.add_watch_first_name(FUND_FIRST_NAME_B58), "watch");

    // Tampered block_id at #206,292 fails closed against PoW-verified header.
    let fake_f292 = ok(
        BlockFilter::encode(206_292, test_digest(999), &[Identity::FirstName(fund_fn)]),
        "fake f292",
    );
    let bad_filters = vec![f291, fake_f292];
    let bad_batch = ok(encode_filter_batch(&bad_filters), "encode bad batch");
    let bad_chain = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &bad_filters),
        "bad chain",
    );
    assert!(matches!(
        scanner.scan_filter_batch(
            &bad_batch,
            &genesis_hex,
            &bad_chain.to_hex(),
            206_291,
            206_292,
            None,
            |h| vane.verified_header(h),
        ),
        Err(ScannerError::Filter(FilterError::BlockIdMismatch {
            height: 206_292,
            ..
        }))
    ));

    // Honest batch succeeds with header_bound_count == 2 and hit_heights == ["206292"].
    let scan_json = ok(
        scanner.scan_filter_batch(
            &batch_bytes,
            &genesis_hex,
            &end_hex,
            206_291,
            206_292,
            None,
            |h| vane.verified_header(h),
        ),
        "scan honest",
    );
    assert!(scan_json.contains("\"header_bound_count\":2"));
    assert!(scan_json.contains("\"hit_heights\":[\"206292\"]"));
    assert!(scan_json.contains("\"already_scanned\":false"));

    // Mutation check: 1-nick coinbase tamper fails closed with `header_commitment_mismatch`.
    let tampered_proto = pb_block_details_response(
        h292.block_id(),
        206_292,
        h292.parent(),
        h292.timestamp(),
        h292.epoch_counter(),
        h292.target().as_bignum().as_le_bytes(),
        h292.accumulated_work().as_bignum().as_le_bytes(),
        &[],
        &[(fund_pkh, 20_132_660), (miner_pkh, 80_530_637)],
        h292.msg(),
        h292.version(),
    );
    let tampered_frame = grpc_web_frame(&tampered_proto, Some("grpc-status: 0\r\n"));
    ok(
        scanner.begin_hit_block(206_292, &h292.block_id().to_base58(), 2, 2),
        "begin tamper",
    );
    ok(
        scanner.push_block_details_frame(0, &tampered_frame, HttpGrpcStatus::Absent),
        "u0",
    );
    ok(
        scanner.push_block_details_frame(1, &tampered_frame, HttpGrpcStatus::Absent),
        "u1",
    );
    let _ = ok(scanner.finalize_block_details(), "finalize tamper");
    assert_eq!(
        scanner.commit_hit_block(None, |h| vane.verified_header(h)),
        Err(ScannerError::Ledger(LedgerError::HeaderCommitmentMismatch))
    );
    assert_eq!(scanner.applied_block_count(), 0);

    // Honest 2-of-2 #206,292 commits with header_verified: true and balance_nicks: "20132659".
    let honest_proto = pb_block_details_response(
        h292.block_id(),
        206_292,
        h292.parent(),
        h292.timestamp(),
        h292.epoch_counter(),
        h292.target().as_bignum().as_le_bytes(),
        h292.accumulated_work().as_bignum().as_le_bytes(),
        &[],
        &[(fund_pkh, 20_132_659), (miner_pkh, 80_530_637)],
        h292.msg(),
        h292.version(),
    );
    let honest_frame = grpc_web_frame(&honest_proto, Some("grpc-status: 0\r\n"));
    ok(
        scanner.begin_hit_block(206_292, &h292.block_id().to_base58(), 2, 2),
        "begin honest",
    );
    ok(
        scanner.push_block_details_frame(0, &honest_frame, HttpGrpcStatus::Absent),
        "u0",
    );
    ok(
        scanner.push_block_details_frame(1, &honest_frame, HttpGrpcStatus::Absent),
        "u1",
    );
    let start_json = ok(scanner.finalize_block_details(), "finalize honest");
    assert!(start_json.contains("\"tx_ids\":[]"));
    let commit_json = ok(
        scanner.commit_hit_block(None, |h| vane.verified_header(h)),
        "commit honest",
    );
    assert!(commit_json.contains("\"header_verified\":true"));
    assert!(commit_json.contains("\"applied_block_count\":1"));

    ok(scanner.mark_batch_scanned(206_291), "mark scanned");
    ok(
        scanner.finalize_scan(
            206_291,
            206_292,
            &h292.block_id().to_base58(),
            &end_hex,
            None,
            |h| vane.verified_header(h),
        ),
        "finalize scan",
    );

    let status = scanner.status_json();
    assert!(status.contains("\"first_height\":\"206291\""));
    assert!(status.contains("\"tip_height\":\"206292\""));
    assert!(status.contains("\"header_bound_count\":2"));
    assert!(status.contains("\"applied_block_count\":1"));
    assert!(status.contains("\"balance_nicks\":\"20132659\""));
}

#[test]
fn prefix_extension_abort_retry_and_prefix_mismatch_rollback() {
    let alice = test_digest(500);
    let b2048 = test_digest(2048);
    let b2049 = test_digest(2049);
    let b2050 = test_digest(2050);
    let b2051 = test_digest(2051);
    let tx2049 = test_digest(9049);
    let tx2051 = test_digest(9051);
    let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

    let f2048 = ok(BlockFilter::encode(2048, b2048, &[]), "f2048");
    let f2049 = ok(
        BlockFilter::encode(2049, b2049, &[Identity::FirstName(alice)]),
        "f2049",
    );
    let f2050 = ok(BlockFilter::encode(2050, b2050, &[]), "f2050");
    let f2051 = ok(
        BlockFilter::encode(2051, b2051, &[Identity::FirstName(alice)]),
        "f2051",
    );

    let batch_50 = ok(
        encode_filter_batch(&[f2048.clone(), f2049.clone(), f2050.clone()]),
        "b50",
    );
    let chain_50 = ok(
        compute_filter_header_chain(
            FilterHeader::GENESIS_PREV,
            &[f2048.clone(), f2049.clone(), f2050.clone()],
        ),
        "c50",
    );

    let mut scanner = VaneFilterScanner::new();
    ok(scanner.add_watch_first_name(&alice.to_base58()), "watch");

    // Commit initial tail 2048..=2050 with confirmed hit at 2049 (+1000 nicks).
    let s1 = ok(
        scanner.scan_filter_batch(
            &batch_50,
            &genesis_hex,
            &chain_50.to_hex(),
            2048,
            2050,
            None,
            |_| None,
        ),
        "scan 50",
    );
    assert!(s1.contains("\"hit_heights\":[\"2049\"]"));

    // While pending_batch is active, a second scanFilterBatch fails with `pending_batch_exists` (TC-22).
    assert_eq!(
        scanner.scan_filter_batch(
            &batch_50,
            &genesis_hex,
            &chain_50.to_hex(),
            2048,
            2050,
            None,
            |_| None,
        ),
        Err(ScannerError::Own(ScannerOwnError::PendingBatchExists))
    );

    let blk2049 = grpc_web_frame(
        &pb_block_details_response(
            b2049,
            2049,
            b2048,
            100,
            1,
            &[1],
            &[1],
            &[tx2049],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    let sender = test_digest(4242);
    let tx2049_frame = grpc_web_frame(
        &pb_tx_details_v1_response(tx2049, b2049, b2048, 2049, &[sender], &[(alice, 1000)]),
        Some("grpc-status: 0\r\n"),
    );

    // 2-of-3 quorum survives 1 malformed upstream reply on block details.
    ok(
        scanner.begin_hit_block(2049, &b2049.to_base58(), 2, 3),
        "begin 2049",
    );
    ok(
        scanner.push_block_details_frame(0, &blk2049, HttpGrpcStatus::Absent),
        "b0",
    );
    ok(
        scanner.push_block_details_frame(1, &blk2049, HttpGrpcStatus::Absent),
        "b1",
    );
    ok(
        scanner.push_block_details_frame(2, &[0x01, 0, 0, 0, 0], HttpGrpcStatus::Absent),
        "b2 bad",
    );
    let _ = ok(scanner.finalize_block_details(), "fin 2049");
    ok(
        scanner.push_tx_details_frame(0, 0, &tx2049_frame, HttpGrpcStatus::Absent),
        "t0",
    );
    ok(
        scanner.push_tx_details_frame(0, 1, &tx2049_frame, HttpGrpcStatus::Absent),
        "t1",
    );
    ok(scanner.push_tx_details_failure(0, 2, true), "t2 timeout");
    ok(scanner.finalize_tx_details(0), "fin tx 2049");
    ok(scanner.commit_hit_block(None, |_| None), "commit 2049");
    ok(scanner.mark_batch_scanned(2048), "mark 50");
    ok(
        scanner.finalize_scan(
            2048,
            2050,
            &b2050.to_base58(),
            &chain_50.to_hex(),
            None,
            |_| None,
        ),
        "fin 50",
    );
    assert!(scanner
        .balances_json()
        .contains("\"balance_nicks\":\"1000\""));

    // Strict extension 2048..=2051 with matching prefix skips 2049 and only returns 2051 (SEC-09).
    let batch_51 = ok(
        encode_filter_batch(&[f2048.clone(), f2049, f2050.clone(), f2051.clone()]),
        "b51",
    );
    let chain_51 = ok(
        compute_filter_header_chain(
            FilterHeader::GENESIS_PREV,
            &[
                f2048.clone(),
                f2049_copy(&b2049, alice),
                f2050.clone(),
                f2051.clone(),
            ],
        ),
        "c51",
    );
    let s2 = ok(
        scanner.scan_filter_batch(
            &batch_51,
            &genesis_hex,
            &chain_51.to_hex(),
            2048,
            2051,
            None,
            |_| None,
        ),
        "scan 51",
    );
    assert!(s2.contains("\"hit_heights\":[\"2051\"]"));
    assert!(s2.contains("\"already_scanned\":false"));

    // Diverging 2-of-2 on 2051 -> divergence -> abortPendingBatch() preserves 2049 untouched (TC-22).
    let blk2051 = grpc_web_frame(
        &pb_block_details_response(
            b2051,
            2051,
            b2050,
            101,
            1,
            &[1],
            &[1],
            &[tx2051],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    let tx2051_a = grpc_web_frame(
        &pb_tx_details_v1_response(tx2051, b2051, b2050, 2051, &[sender], &[(alice, 500)]),
        Some("grpc-status: 0\r\n"),
    );
    let tx2051_b = grpc_web_frame(
        &pb_tx_details_v1_response(tx2051, b2051, b2050, 2051, &[sender], &[(alice, 999)]),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        scanner.begin_hit_block(2051, &b2051.to_base58(), 2, 2),
        "begin 2051",
    );
    ok(
        scanner.push_block_details_frame(0, &blk2051, HttpGrpcStatus::Absent),
        "b0",
    );
    ok(
        scanner.push_block_details_frame(1, &blk2051, HttpGrpcStatus::Absent),
        "b1",
    );
    let _ = ok(scanner.finalize_block_details(), "fin 2051");
    ok(
        scanner.push_tx_details_frame(0, 0, &tx2051_a, HttpGrpcStatus::Absent),
        "t0",
    );
    ok(
        scanner.push_tx_details_frame(0, 1, &tx2051_b, HttpGrpcStatus::Absent),
        "t1",
    );
    assert_eq!(
        scanner.finalize_tx_details(0),
        Err(ScannerError::Own(ScannerOwnError::Divergence))
    );
    assert_eq!(scanner.abort_pending_batch(), 0);
    assert!(scanner
        .balances_json()
        .contains("\"balance_nicks\":\"1000\""));
    assert_eq!(scanner.applied_block_count(), 1);

    // Retry of 2048..=2051 still reports hit_heights == ["2051"] and commits cleanly!
    let s2_retry = ok(
        scanner.scan_filter_batch(
            &batch_51,
            &genesis_hex,
            &chain_51.to_hex(),
            2048,
            2051,
            None,
            |_| None,
        ),
        "scan 51 retry",
    );
    assert!(s2_retry.contains("\"hit_heights\":[\"2051\"]"));
    ok(
        scanner.begin_hit_block(2051, &b2051.to_base58(), 2, 2),
        "begin 2051 retry",
    );
    ok(
        scanner.push_block_details_frame(0, &blk2051, HttpGrpcStatus::Absent),
        "b0",
    );
    ok(
        scanner.push_block_details_frame(1, &blk2051, HttpGrpcStatus::Absent),
        "b1",
    );
    let _ = ok(scanner.finalize_block_details(), "fin 2051 retry");
    ok(
        scanner.push_tx_details_frame(0, 0, &tx2051_a, HttpGrpcStatus::Absent),
        "t0",
    );
    ok(
        scanner.push_tx_details_frame(0, 1, &tx2051_a, HttpGrpcStatus::Absent),
        "t1",
    );
    ok(scanner.finalize_tx_details(0), "fin tx 2051 retry");
    ok(scanner.commit_hit_block(None, |_| None), "commit 2051");
    ok(scanner.mark_batch_scanned(2048), "mark 51");
    assert!(scanner
        .balances_json()
        .contains("\"balance_nicks\":\"1500\""));

    // Strict-extension prefix-mismatch else-arm (TC-21): longer batch 2048..=2052 with
    // identical prev_filter_header but replaced block_id/filter at 2049 MUST roll back 2049 & 2051,
    // drop old cursor, and return 2049 in hit_heights.
    let b2049_reorg = test_digest(8049);
    let b2052 = test_digest(2052);
    let f2049_reorg = ok(
        BlockFilter::encode(2049, b2049_reorg, &[Identity::FirstName(alice)]),
        "f2049 reorg",
    );
    let f2052 = ok(BlockFilter::encode(2052, b2052, &[]), "f2052");
    let reorg_filters = vec![f2048, f2049_reorg, f2050, f2051, f2052];
    let reorg_batch = ok(encode_filter_batch(&reorg_filters), "reorg batch");
    let reorg_chain = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &reorg_filters),
        "reorg chain",
    );
    let s_reorg = ok(
        scanner.scan_filter_batch(
            &reorg_batch,
            &genesis_hex,
            &reorg_chain.to_hex(),
            2048,
            2052,
            None,
            |_| None,
        ),
        "scan reorg",
    );
    assert!(s_reorg.contains("\"hit_heights\":[\"2049\",\"2051\"]"));
    assert_eq!(scanner.applied_block_count(), 0);
    assert!(scanner.balances_json().contains("\"balance_nicks\":\"0\""));
}

fn f2049_copy(b2049: &Digest, alice: Digest) -> BlockFilter {
    ok(
        BlockFilter::encode(2049, *b2049, &[Identity::FirstName(alice)]),
        "f2049 copy",
    )
}

#[test]
fn cross_batch_chaining_first_height_pin_tx_errors_and_u128_precision() {
    let alice = test_digest(600);
    let b0 = test_digest(601);
    let b1 = test_digest(602);
    let b2 = test_digest(603);
    let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

    let f0 = ok(BlockFilter::encode(2048, b0, &[]), "f0");
    let f1 = ok(BlockFilter::encode(2049, b1, &[]), "f1");
    let f2 = ok(BlockFilter::encode(2050, b2, &[]), "f2");

    let batch_a = ok(encode_filter_batch(core::slice::from_ref(&f0)), "ba");
    let chain_a = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f0]),
        "ca",
    );
    let batch_b_broken = ok(encode_filter_batch(core::slice::from_ref(&f1)), "bb");
    let wrong_prev = ok(
        FilterHeader::from_hex("abababababababababababababababababababababababababababababababab"),
        "wrong prev",
    );
    let chain_b_broken = ok(compute_filter_header_chain(wrong_prev, &[f1]), "cb");

    let mut scanner = VaneFilterScanner::new();
    ok(scanner.add_watch_first_name(&alice.to_base58()), "watch");

    // Scan and finalize batch_a (pins first_height = 2048).
    let _ = ok(
        scanner.scan_filter_batch(
            &batch_a,
            &genesis_hex,
            &chain_a.to_hex(),
            2048,
            2048,
            None,
            |_| None,
        ),
        "scan a",
    );
    ok(scanner.mark_batch_scanned(2048), "mark a");
    ok(
        scanner.finalize_scan(2048, 2048, &b0.to_base58(), &chain_a.to_hex(), None, |_| {
            None
        }),
        "fin a",
    );

    // Pre-mutation first_height check rejects genesis batch at different first_height (SEC-10).
    let batch_shifted = ok(encode_filter_batch(core::slice::from_ref(&f2)), "shifted");
    let chain_shifted = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f2]),
        "cshifted",
    );
    assert_eq!(
        scanner.scan_filter_batch(
            &batch_shifted,
            &genesis_hex,
            &chain_shifted.to_hex(),
            2050,
            2050,
            None,
            |_| None,
        ),
        Err(ScannerError::Own(ScannerOwnError::FirstHeightChanged))
    );

    // Broken cross-batch prev_filter_header rejected by finalizeScan (`scan_continuity_mismatch`).
    let _ = ok(
        scanner.scan_filter_batch(
            &batch_b_broken,
            &wrong_prev.to_hex(),
            &chain_b_broken.to_hex(),
            2049,
            2049,
            None,
            |_| None,
        ),
        "scan broken b",
    );
    ok(scanner.mark_batch_scanned(2049), "mark broken b");
    assert_eq!(
        scanner.finalize_scan(
            2048,
            2049,
            &b1.to_base58(),
            &chain_b_broken.to_hex(),
            None,
            |_| None,
        ),
        Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch))
    );
    // Tip mismatch rejected on finalizeScan.
    assert_eq!(
        scanner.finalize_scan(2048, 2048, &b1.to_base58(), &chain_a.to_hex(), None, |_| {
            None
        }),
        Err(ScannerError::Own(ScannerOwnError::TipMismatch))
    );

    // Phase-union invariant: begin_hit_block without a pending batch fails closed (`NoPendingBatch`).
    let mut s2 = VaneFilterScanner::new();
    ok(s2.add_watch_first_name(&alice.to_base58()), "watch");
    assert_eq!(
        s2.begin_hit_block(10, &b1.to_base58(), 1, 1),
        Err(ScannerError::Own(ScannerOwnError::NoPendingBatch))
    );

    // Scan a 1-block pending batch at height 10 before opening nested hit-block rounds.
    let f10 = ok(
        BlockFilter::encode(10, b1, &[Identity::FirstName(alice)]),
        "f10",
    );
    let b10 = ok(encode_filter_batch(core::slice::from_ref(&f10)), "b10");
    let c10 = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f10]),
        "c10",
    );
    let _ = ok(
        s2.scan_filter_batch(&b10, &genesis_hex, &c10.to_hex(), 10, 10, None, |_| None),
        "scan 10",
    );

    let tx_ids: Vec<Digest> = (0..5).map(|i| test_digest(700 + i)).collect();
    let blk_5tx = grpc_web_frame(
        &pb_block_details_response(
            b1,
            10,
            b0,
            100,
            1,
            &[1],
            &[1],
            &tx_ids,
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );

    // PendingTransaction
    ok(s2.begin_hit_block(10, &b1.to_base58(), 1, 1), "begin pend");
    ok(
        s2.push_block_details_frame(0, &blk_5tx, HttpGrpcStatus::Absent),
        "b0",
    );
    let _ = ok(s2.finalize_block_details(), "fin");
    let pend_frame = grpc_web_frame(&pb_tx_pending_response(), Some("grpc-status: 0\r\n"));
    ok(
        s2.push_tx_details_frame(0, 0, &pend_frame, HttpGrpcStatus::Absent),
        "t0",
    );
    assert_eq!(
        s2.finalize_tx_details(0),
        Err(ScannerError::Own(ScannerOwnError::PendingTransaction))
    );

    // ExpectedTxMismatch (server returns wrong tx_id)
    ok(
        s2.begin_hit_block(10, &b1.to_base58(), 1, 1),
        "begin wrong tx",
    );
    ok(
        s2.push_block_details_frame(0, &blk_5tx, HttpGrpcStatus::Absent),
        "b0",
    );
    let _ = ok(s2.finalize_block_details(), "fin");
    let wrong_tx = grpc_web_frame(
        &pb_tx_details_v1_response(test_digest(9999), b1, b0, 10, &[], &[(alice, 10)]),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        s2.push_tx_details_frame(0, 0, &wrong_tx, HttpGrpcStatus::Absent),
        "t0",
    );
    assert_eq!(
        s2.finalize_tx_details(0),
        Err(ScannerError::Own(ScannerOwnError::ExpectedTxMismatch))
    );

    // TooManyConcurrentTxRounds (> MAX_CONCURRENT_TX_ROUNDS = 4)
    ok(s2.begin_hit_block(10, &b1.to_base58(), 1, 1), "begin conc");
    ok(
        s2.push_block_details_frame(0, &blk_5tx, HttpGrpcStatus::Absent),
        "b0",
    );
    let start_5 = ok(s2.finalize_block_details(), "fin");
    let mut sorted_txs = tx_ids;
    sorted_txs.sort();
    assert!(start_5.contains(&sorted_txs[0].to_base58()));
    for (i, &tx_id) in sorted_txs.iter().enumerate().take(MAX_CONCURRENT_TX_ROUNDS) {
        let f = grpc_web_frame(
            &pb_tx_details_v1_response(tx_id, b1, b0, 10, &[], &[(alice, 10)]),
            Some("grpc-status: 0\r\n"),
        );
        ok(
            s2.push_tx_details_frame(i as u32, 0, &f, HttpGrpcStatus::Absent),
            "slot",
        );
    }
    let extra = grpc_web_frame(
        &pb_tx_details_v1_response(sorted_txs[4], b1, b0, 10, &[], &[(alice, 10)]),
        Some("grpc-status: 0\r\n"),
    );
    assert_eq!(
        s2.push_tx_details_frame(4, 0, &extra, HttpGrpcStatus::Absent),
        Err(ScannerError::Own(
            ScannerOwnError::TooManyConcurrentTxRounds
        ))
    );
    assert_eq!(s2.abort_pending_batch(), 0);

    // u128 balance > u64::MAX serialized losslessly across 2 blocks each paying u64::MAX - 10.
    let big_amt = u64::MAX - 10;
    let expected_u128 = u128::from(big_amt) * 2;
    let sender = test_digest(4243);
    let b20 = test_digest(810);
    let b21 = test_digest(812);
    let f20 = ok(
        BlockFilter::encode(20, b20, &[Identity::FirstName(alice)]),
        "f20",
    );
    let f21 = ok(
        BlockFilter::encode(21, b21, &[Identity::FirstName(alice)]),
        "f21",
    );
    let big_batch = ok(
        encode_filter_batch(&[f20.clone(), f21.clone()]),
        "big batch",
    );
    let big_chain = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f20, f21]),
        "big chain",
    );
    let _ = ok(
        s2.scan_filter_batch(
            &big_batch,
            &genesis_hex,
            &big_chain.to_hex(),
            20,
            21,
            None,
            |_| None,
        ),
        "scan big",
    );
    for (h, bid, par, tid) in [
        (20u64, b20, test_digest(809), test_digest(811)),
        (21u64, b21, b20, test_digest(813)),
    ] {
        let blk = grpc_web_frame(
            &pb_block_details_response(
                bid,
                h,
                par,
                100,
                1,
                &[1],
                &[1],
                &[tid],
                &[(test_digest(77), 100)],
                &[],
                1,
            ),
            Some("grpc-status: 0\r\n"),
        );
        let txf = grpc_web_frame(
            &pb_tx_details_v1_response(tid, bid, par, h, &[sender], &[(alice, big_amt)]),
            Some("grpc-status: 0\r\n"),
        );
        ok(s2.begin_hit_block(h, &bid.to_base58(), 1, 1), "begin big");
        ok(
            s2.push_block_details_frame(0, &blk, HttpGrpcStatus::Absent),
            "b0",
        );
        let _ = ok(s2.finalize_block_details(), "fin big");
        ok(
            s2.push_tx_details_frame(0, 0, &txf, HttpGrpcStatus::Absent),
            "t0",
        );
        ok(s2.finalize_tx_details(0), "fin tx big");
        ok(s2.commit_hit_block(None, |_| None), "commit big");
    }
    ok(s2.mark_batch_scanned(20), "mark big");
    assert!(s2
        .balances_json()
        .contains(&format!("\"balance_nicks\":\"{expected_u128}\"")));

    // Orphaned committed batch strictly below `first_height` before pinning MUST be rejected
    // by `finalize_scan` (`ScanContinuityMismatch`) rather than silently retained.
    let mut s_orphan = VaneFilterScanner::new();
    ok(s_orphan.add_watch_first_name(&alice.to_base58()), "watch");
    let f_low = ok(BlockFilter::encode(0, test_digest(910), &[]), "f_low");
    let b_low = ok(encode_filter_batch(core::slice::from_ref(&f_low)), "b_low");
    let c_low = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f_low]),
        "c_low",
    );
    let _ = ok(
        s_orphan.scan_filter_batch(&b_low, &genesis_hex, &c_low.to_hex(), 0, 0, None, |_| None),
        "scan low",
    );
    ok(s_orphan.mark_batch_scanned(0), "mark low");

    let b_hi_id = test_digest(911);
    let f_hi = ok(BlockFilter::encode(2048, b_hi_id, &[]), "f_hi");
    let b_hi = ok(encode_filter_batch(core::slice::from_ref(&f_hi)), "b_hi");
    let c_hi = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f_hi]),
        "c_hi",
    );
    let _ = ok(
        s_orphan.scan_filter_batch(
            &b_hi,
            &genesis_hex,
            &c_hi.to_hex(),
            2048,
            2048,
            None,
            |_| None,
        ),
        "scan hi",
    );
    ok(s_orphan.mark_batch_scanned(2048), "mark hi");
    assert_eq!(
        s_orphan.finalize_scan(
            2048,
            2048,
            &b_hi_id.to_base58(),
            &c_hi.to_hex(),
            None,
            |_| None
        ),
        Err(ScannerError::Own(ScannerOwnError::ScanContinuityMismatch))
    );
}

#[test]
fn scanner_enforces_checkpoint_filter_anchor_and_sec02_truncation_and_retroactive_pin() {
    use nocket_core::checkpoint::{CheckpointAnchor, CheckpointProof, FilterAnchor, Network};
    use nocket_core::{BigNum, Target, Work};

    let alice = test_digest(1200);
    let b_59 = test_digest(1259);
    let b_60 = test_digest(1260);
    let b_61 = test_digest(1261);
    let b_62 = test_digest(1262);
    let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

    let f_59 = ok(BlockFilter::encode(40_959, b_59, &[]), "f_59");
    let f_60 = ok(
        BlockFilter::encode(40_960, b_60, &[Identity::FirstName(alice)]),
        "f_60",
    );
    let f_61 = ok(BlockFilter::encode(40_961, b_61, &[]), "f_61");
    let f_62 = ok(BlockFilter::encode(40_962, b_62, &[]), "f_62");

    let fh_60 = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, core::slice::from_ref(&f_60)),
        "fh_60",
    );
    let fh_61 = ok(
        compute_filter_header_chain(fh_60, core::slice::from_ref(&f_61)),
        "fh_61",
    );
    let fh_62 = ok(
        compute_filter_header_chain(fh_61, core::slice::from_ref(&f_62)),
        "fh_62",
    );

    let target = Target::new(ok(BigNum::from_le_bytes(&[0xff]), "target"));
    let work = Work::new(ok(BigNum::from_le_bytes(&[0x01, 0x02]), "work"));
    let fa = ok(FilterAnchor::new(40_960, fh_61), "fa");
    let cp = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                40_961,
                b_61,
                b_60,
                170_141_183_460_469_231,
                1,
                target,
                work,
                Some(fa),
            ),
            "anchor",
        ),
        CheckpointProof::Pinned,
    );

    // 1. Tampered filter at 40960 fails with FilterHeaderMismatch.
    let mut s = VaneFilterScanner::new();
    let f_60_bad = ok(BlockFilter::encode(40_960, b_60, &[]), "f_60_bad");
    let fh_61_bad = ok(
        compute_filter_header_chain(
            FilterHeader::GENESIS_PREV,
            &[f_60_bad.clone(), f_61.clone()],
        ),
        "fh_61_bad",
    );
    let bad_batch = ok(encode_filter_batch(&[f_60_bad, f_61.clone()]), "bad_batch");
    assert_eq!(
        s.scan_filter_batch(
            &bad_batch,
            &genesis_hex,
            &fh_61_bad.to_hex(),
            40_960,
            40_961,
            Some(&cp),
            |_| None,
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::FilterHeaderMismatch {
                expected: fh_61,
                observed: fh_61_bad,
            }
        ))
    );

    // 2. first_h < fa.first_height fails with FilterAnchorFirstHeightMismatch.
    let fh_before = ok(
        compute_filter_header_chain(
            FilterHeader::GENESIS_PREV,
            &[f_59.clone(), f_60.clone(), f_61.clone()],
        ),
        "fh_before",
    );
    let before_batch = ok(
        encode_filter_batch(&[f_59, f_60.clone(), f_61.clone()]),
        "before",
    );
    assert_eq!(
        s.scan_filter_batch(
            &before_batch,
            &genesis_hex,
            &fh_before.to_hex(),
            40_959,
            40_961,
            Some(&cp),
            |_| None,
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::FilterAnchorFirstHeightMismatch {
                anchor_first_height: 40_960,
                batch_first_height: 40_959,
            }
        ))
    );

    // 3. SEC-02 truncation: scanning only [40960] and calling finalize_scan before cp_h (40961)
    //    MUST fail closed with DiscontinuousFilterRange.
    let b_60_only = ok(encode_filter_batch(core::slice::from_ref(&f_60)), "b_60");
    let _ = ok(
        s.scan_filter_batch(
            &b_60_only,
            &genesis_hex,
            &fh_60.to_hex(),
            40_960,
            40_960,
            Some(&cp),
            |_| None,
        ),
        "scan 40960",
    );
    ok(s.mark_batch_scanned(40_960), "mark 40960");
    assert_eq!(
        s.finalize_scan(
            40_960,
            40_960,
            &b_60.to_base58(),
            &fh_60.to_hex(),
            Some(&cp),
            |_| None
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::DiscontinuousFilterRange {
                checkpoint_height: 40_961,
                first_height: 40_960,
                last_height: 40_960,
            }
        ))
    );

    // 4. Mid-span Included [40961] with prev = fh_60 verifies; Extended [40962] rejects wrong
    //    prev and accepts fh_61; finalize_scan [40960..=40962] succeeds.
    let b_61_only = ok(encode_filter_batch(core::slice::from_ref(&f_61)), "b_61");
    let _ = ok(
        s.scan_filter_batch(
            &b_61_only,
            &fh_60.to_hex(),
            &fh_61.to_hex(),
            40_961,
            40_961,
            Some(&cp),
            |_| None,
        ),
        "scan mid 40961",
    );
    ok(s.mark_batch_scanned(40_961), "mark 40961");

    let b_62_only = ok(encode_filter_batch(core::slice::from_ref(&f_62)), "b_62");
    let wrong_fh_62 = ok(
        compute_filter_header_chain(fh_60, core::slice::from_ref(&f_62)),
        "wrong fh_62",
    );
    assert_eq!(
        s.scan_filter_batch(
            &b_62_only,
            &fh_60.to_hex(),
            &wrong_fh_62.to_hex(),
            40_962,
            40_962,
            Some(&cp),
            |_| None,
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::FilterHeaderMismatch {
                expected: fh_61,
                observed: fh_60,
            }
        ))
    );
    let _ = ok(
        s.scan_filter_batch(
            &b_62_only,
            &fh_61.to_hex(),
            &fh_62.to_hex(),
            40_962,
            40_962,
            Some(&cp),
            |_| None,
        ),
        "scan ext 40962",
    );
    ok(s.mark_batch_scanned(40_962), "mark 40962");
    ok(
        s.finalize_scan(
            40_960,
            40_962,
            &b_62.to_base58(),
            &fh_62.to_hex(),
            Some(&cp),
            |_| None,
        ),
        "finalize 40960..=40962",
    );

    // 5. SEC-02 retroactive pin: batch scanned while unpinned (verified_checkpoint_id == None)
    //    MUST be rejected by finalize_scan(Some(&cp)) until re-scanned against cp.
    let mut s_retro = VaneFilterScanner::new();
    let b_60_61 = ok(encode_filter_batch(&[f_60, f_61]), "b_60_61");
    let _ = ok(
        s_retro.scan_filter_batch(
            &b_60_61,
            &genesis_hex,
            &fh_61.to_hex(),
            40_960,
            40_961,
            None,
            |_| None,
        ),
        "scan unpinned",
    );
    ok(s_retro.mark_batch_scanned(40_960), "mark unpinned");
    assert_eq!(
        s_retro.finalize_scan(
            40_960,
            40_961,
            &b_61.to_base58(),
            &fh_61.to_hex(),
            Some(&cp),
            |_| None,
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::DiscontinuousFilterRange {
                checkpoint_height: 40_961,
                first_height: 40_960,
                last_height: 40_961,
            }
        ))
    );
    // Re-scanning with Some(&cp) must NOT take AlreadyScanned (stamps verified_checkpoint_id)
    // and then finalize_scan succeeds.
    let rescan_json = ok(
        s_retro.scan_filter_batch(
            &b_60_61,
            &genesis_hex,
            &fh_61.to_hex(),
            40_960,
            40_961,
            Some(&cp),
            |_| None,
        ),
        "rescan pinned",
    );
    assert!(rescan_json.contains("\"already_scanned\":false"));
    ok(s_retro.mark_batch_scanned(40_960), "mark rescan");
    ok(
        s_retro.finalize_scan(
            40_960,
            40_961,
            &b_61.to_base58(),
            &fh_61.to_hex(),
            Some(&cp),
            |_| None,
        ),
        "finalize after rescan",
    );
}

#[test]
fn hit_round_isolates_single_byzantine_wrong_block_or_tx_selector_in_2_of_3() {
    let alice = test_digest(2100);
    let b0 = test_digest(2101);
    let b1 = test_digest(2102);
    let wrong_b = test_digest(2103);
    let tx0 = test_digest(2104);
    let wrong_tx_id = test_digest(2105);

    let f1 = ok(
        BlockFilter::encode(10, b1, &[Identity::FirstName(alice)]),
        "f1",
    );
    let batch = ok(encode_filter_batch(core::slice::from_ref(&f1)), "batch");
    let fh1 = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f1]),
        "fh1",
    );
    let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

    let mut s = VaneFilterScanner::new();
    ok(s.add_watch_first_name(&alice.to_base58()), "watch");
    let _ = ok(
        s.scan_filter_batch(&batch, &genesis_hex, &fh1.to_hex(), 10, 10, None, |_| None),
        "scan",
    );

    let good_blk = grpc_web_frame(
        &pb_block_details_response(
            b1,
            10,
            b0,
            100,
            1,
            &[1],
            &[1],
            &[tx0],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    let wrong_blk = grpc_web_frame(
        &pb_block_details_response(
            wrong_b,
            11,
            b1,
            101,
            2,
            &[1],
            &[1],
            &[wrong_tx_id],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );

    // 1. 2-of-3: upstream 2 returns wrong block selector -> isolated, honest 2-of-3 succeeds.
    ok(s.begin_hit_block(10, &b1.to_base58(), 2, 3), "begin 2/3");
    ok(
        s.push_block_details_frame(0, &good_blk, HttpGrpcStatus::Absent),
        "b0",
    );
    ok(
        s.push_block_details_frame(1, &good_blk, HttpGrpcStatus::Absent),
        "b1",
    );
    ok(
        s.push_block_details_frame(2, &wrong_blk, HttpGrpcStatus::Absent),
        "b2 wrong",
    );
    let fin_blk = ok(
        s.finalize_block_details(),
        "2-of-3 isolates single wrong block selector",
    );
    assert!(fin_blk.contains(&tx0.to_base58()));

    // 2. 2-of-3: upstream 2 returns wrong tx_id -> isolated, honest 2-of-3 succeeds.
    let sender = test_digest(2106);
    let good_tx = grpc_web_frame(
        &pb_tx_details_v1_response(tx0, b1, b0, 10, &[sender], &[(alice, 250)]),
        Some("grpc-status: 0\r\n"),
    );
    let wrong_tx = grpc_web_frame(
        &pb_tx_details_v1_response(wrong_tx_id, b1, b0, 10, &[sender], &[(alice, 250)]),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        s.push_tx_details_frame(0, 0, &good_tx, HttpGrpcStatus::Absent),
        "t0",
    );
    ok(
        s.push_tx_details_frame(0, 1, &good_tx, HttpGrpcStatus::Absent),
        "t1",
    );
    ok(
        s.push_tx_details_frame(0, 2, &wrong_tx, HttpGrpcStatus::Absent),
        "t2 wrong",
    );
    ok(
        s.finalize_tx_details(0),
        "2-of-3 isolates single wrong tx_id",
    );
    ok(s.commit_hit_block(None, |_| None), "commit hit");

    // 3. When >= k upstreams return wrong block selector, fail closed with ExpectedBlockMismatch.
    let mut s_fail = VaneFilterScanner::new();
    ok(s_fail.add_watch_first_name(&alice.to_base58()), "watch");
    let _ = ok(
        s_fail.scan_filter_batch(&batch, &genesis_hex, &fh1.to_hex(), 10, 10, None, |_| None),
        "scan",
    );
    ok(
        s_fail.begin_hit_block(10, &b1.to_base58(), 2, 3),
        "begin fail",
    );
    ok(
        s_fail.push_block_details_frame(0, &wrong_blk, HttpGrpcStatus::Absent),
        "w0",
    );
    ok(
        s_fail.push_block_details_frame(1, &wrong_blk, HttpGrpcStatus::Absent),
        "w1",
    );
    ok(
        s_fail.push_block_details_frame(2, &good_blk, HttpGrpcStatus::Absent),
        "g2",
    );
    assert_eq!(
        s_fail.finalize_block_details(),
        Err(ScannerError::Own(ScannerOwnError::ExpectedBlockMismatch))
    );
}

#[test]
fn header_only_checkpoint_pinning_cross_batch_parent_and_hit_block_checks() {
    use nocket_core::checkpoint::{CheckpointAnchor, CheckpointProof, Network};
    use nocket_core::{BigNum, Target, Work};

    let alice = test_digest(3100);
    let b_99 = test_digest(3199);
    let b_100 = test_digest(3200);
    let b_101 = test_digest(3201);
    let b_102 = test_digest(3202);
    let wrong_parent = test_digest(3999);
    let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

    let target = Target::new(ok(BigNum::from_le_bytes(&[0x42]), "target"));
    let work = Work::new(ok(BigNum::from_le_bytes(&[0x99, 0x01]), "work"));
    let cp = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                40_100,
                b_100,
                b_99,
                170_141_183_460_469_231,
                12,
                target,
                work,
                None,
            ),
            "header-only anchor",
        ),
        CheckpointProof::Pinned,
    );

    let f_99_ok = ok(BlockFilter::encode(40_099, b_99, &[]), "f_99_ok");
    let f_99_bad = ok(BlockFilter::encode(40_099, wrong_parent, &[]), "f_99_bad");
    let f_100_ok = ok(
        BlockFilter::encode(40_100, b_100, &[Identity::FirstName(alice)]),
        "f_100_ok",
    );
    let f_100_bad = ok(
        BlockFilter::encode(40_100, test_digest(3888), &[]),
        "f_100_bad",
    );
    let f_101_ok = ok(
        BlockFilter::encode(40_101, b_101, &[Identity::FirstName(alice)]),
        "f_101_ok",
    );
    let f_102_ok = ok(BlockFilter::encode(40_102, b_102, &[]), "f_102_ok");

    // 1. In-batch cp.height and cp.height - 1 mismatches are rejected for header-only cp.
    let mut s = VaneFilterScanner::new();
    ok(s.add_watch_first_name(&alice.to_base58()), "watch");

    let bad_cur_batch = ok(
        encode_filter_batch(&[f_99_ok.clone(), f_100_bad.clone()]),
        "bad cur",
    );
    let bad_cur_fh = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f_99_ok.clone(), f_100_bad]),
        "bad cur fh",
    );
    assert_eq!(
        s.scan_filter_batch(
            &bad_cur_batch,
            &genesis_hex,
            &bad_cur_fh.to_hex(),
            40_099,
            40_100,
            Some(&cp),
            |_| None,
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::FilterBlockIdMismatch { height: 40_100 }
        ))
    );

    let bad_prev_batch = ok(
        encode_filter_batch(&[f_99_bad.clone(), f_100_ok.clone()]),
        "bad prev",
    );
    let bad_prev_fh = ok(
        compute_filter_header_chain(
            FilterHeader::GENESIS_PREV,
            &[f_99_bad.clone(), f_100_ok.clone()],
        ),
        "bad prev fh",
    );
    assert_eq!(
        s.scan_filter_batch(
            &bad_prev_batch,
            &genesis_hex,
            &bad_prev_fh.to_hex(),
            40_099,
            40_100,
            Some(&cp),
            |_| None,
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::FilterBlockIdMismatch { height: 40_099 }
        ))
    );

    // 2. Cross-batch cp.height - 1 mismatch: batch [40099] scanned unpinned or pinned with
    //    wrong parent block_id fails in finalize_scan when batch [40100] is pinned.
    let mut s_cross = VaneFilterScanner::new();
    let b99_bad_only = ok(
        encode_filter_batch(core::slice::from_ref(&f_99_bad)),
        "b99_bad",
    );
    let fh99_bad = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, core::slice::from_ref(&f_99_bad)),
        "fh99_bad",
    );
    let _ = ok(
        s_cross.scan_filter_batch(
            &b99_bad_only,
            &genesis_hex,
            &fh99_bad.to_hex(),
            40_099,
            40_099,
            None,
            |_| None,
        ),
        "scan 99 unpinned",
    );
    ok(s_cross.mark_batch_scanned(40_099), "mark 99");
    let b100_only = ok(
        encode_filter_batch(core::slice::from_ref(&f_100_ok)),
        "b100",
    );
    let fh100_after_bad = ok(
        compute_filter_header_chain(fh99_bad, core::slice::from_ref(&f_100_ok)),
        "fh100",
    );
    let _ = ok(
        s_cross.scan_filter_batch(
            &b100_only,
            &fh99_bad.to_hex(),
            &fh100_after_bad.to_hex(),
            40_100,
            40_100,
            Some(&cp),
            |_| None,
        ),
        "scan 100",
    );
    ok(s_cross.mark_batch_scanned(40_100), "mark 100");
    assert_eq!(
        s_cross.finalize_scan(
            40_099,
            40_100,
            &b_100.to_base58(),
            &fh100_after_bad.to_hex(),
            Some(&cp),
            |_| None,
        ),
        Err(ScannerError::Checkpoint(
            CheckpointError::FilterBlockIdMismatch { height: 40_099 }
        ))
    );

    // 3. ExtendPrefix under newly pinned checkpoint forces FullScan (re-emits hit at 40100),
    //    while subsequent ExtendPrefix under the SAME checkpoint preserves fast suffix scan!
    let mut s_ext = VaneFilterScanner::new();
    ok(s_ext.add_watch_first_name(&alice.to_base58()), "watch");
    let b_99_100 = ok(
        encode_filter_batch(&[f_99_ok.clone(), f_100_ok.clone()]),
        "b 99..100",
    );
    let fh_100 = ok(
        compute_filter_header_chain(
            FilterHeader::GENESIS_PREV,
            &[f_99_ok.clone(), f_100_ok.clone()],
        ),
        "fh 100",
    );
    let _ = ok(
        s_ext.scan_filter_batch(
            &b_99_100,
            &genesis_hex,
            &fh_100.to_hex(),
            40_099,
            40_100,
            None,
            |_| None,
        ),
        "scan 99..100 unpinned",
    );
    // Commit hit block 40_100 while unpinned with forged timestamp (+1).
    let forged_100 = grpc_web_frame(
        &pb_block_details_response(
            b_100,
            40_100,
            b_99,
            cp.anchor().timestamp() + 1,
            cp.anchor().epoch_counter(),
            cp.anchor().target().as_bignum().as_le_bytes(),
            cp.anchor().accumulated_work().as_bignum().as_le_bytes(),
            &[],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        s_ext.begin_hit_block(40_100, &b_100.to_base58(), 1, 1),
        "begin 100",
    );
    ok(
        s_ext.push_block_details_frame(0, &forged_100, HttpGrpcStatus::Absent),
        "push 100",
    );
    let _ = ok(s_ext.finalize_block_details(), "fin 100");
    ok(
        s_ext.commit_hit_block(None, |_| None),
        "commit unpinned 100",
    );
    ok(s_ext.mark_batch_scanned(40_099), "mark unpinned 99..100");

    // Now extend to 40_101 WITH Some(&cp): scanned_under_checkpoint_id changed (None -> Some),
    // so ExtendPrefix MUST NOT run; FullScan rolls back 40_100 and re-emits BOTH 40_100 & 40_101!
    let b_99_101 = ok(
        encode_filter_batch(&[f_99_ok.clone(), f_100_ok.clone(), f_101_ok.clone()]),
        "b 99..101",
    );
    let fh_101 = ok(
        compute_filter_header_chain(fh_100, core::slice::from_ref(&f_101_ok)),
        "fh 101",
    );
    let ext_pinned = ok(
        s_ext.scan_filter_batch(
            &b_99_101,
            &genesis_hex,
            &fh_101.to_hex(),
            40_099,
            40_101,
            Some(&cp),
            |_| None,
        ),
        "rescan pinned 99..101",
    );
    assert!(ext_pinned.contains("\"hit_heights\":[\"40100\",\"40101\"]"));

    // Re-submitting forged timestamp at 40_100 under Some(&cp) fails closed with HitBlockMismatch
    // even when `header_at` is `None`!
    ok(
        s_ext.begin_hit_block(40_100, &b_100.to_base58(), 1, 1),
        "begin 100 forged",
    );
    ok(
        s_ext.push_block_details_frame(0, &forged_100, HttpGrpcStatus::Absent),
        "push 100 forged",
    );
    let _ = ok(s_ext.finalize_block_details(), "fin 100 forged");
    // Omitting the checkpoint (`None`) when the batch was scanned under `Some(&cp)` MUST fail closed!
    assert_eq!(
        s_ext.commit_hit_block(None, |_| None),
        Err(ScannerError::Checkpoint(
            CheckpointError::HitBlockMismatch { height: 40_100 }
        ))
    );
    ok(
        s_ext.begin_hit_block(40_100, &b_100.to_base58(), 1, 1),
        "begin 100 forged retry",
    );
    ok(
        s_ext.push_block_details_frame(0, &forged_100, HttpGrpcStatus::Absent),
        "push 100 forged retry",
    );
    let _ = ok(s_ext.finalize_block_details(), "fin 100 forged retry");
    assert_eq!(
        s_ext.commit_hit_block(Some(&cp), |_| None),
        Err(ScannerError::Checkpoint(
            CheckpointError::HitBlockMismatch { height: 40_100 }
        ))
    );

    // Honest 40_100 commits; forged parent at 40_101 fails with HitBlockMismatch; honest 40_101 commits.
    let honest_100 = grpc_web_frame(
        &pb_block_details_response(
            b_100,
            40_100,
            b_99,
            cp.anchor().timestamp(),
            cp.anchor().epoch_counter(),
            cp.anchor().target().as_bignum().as_le_bytes(),
            cp.anchor().accumulated_work().as_bignum().as_le_bytes(),
            &[],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        s_ext.begin_hit_block(40_100, &b_100.to_base58(), 1, 1),
        "begin 100 honest",
    );
    ok(
        s_ext.push_block_details_frame(0, &honest_100, HttpGrpcStatus::Absent),
        "push 100 honest",
    );
    let _ = ok(s_ext.finalize_block_details(), "fin 100 honest");
    ok(
        s_ext.commit_hit_block(Some(&cp), |_| None),
        "commit 100 honest",
    );

    let forged_101 = grpc_web_frame(
        &pb_block_details_response(
            b_101,
            40_101,
            wrong_parent,
            cp.anchor().timestamp() + 10,
            cp.anchor().epoch_counter() + 1,
            cp.anchor().target().as_bignum().as_le_bytes(),
            cp.anchor().accumulated_work().as_bignum().as_le_bytes(),
            &[],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        s_ext.begin_hit_block(40_101, &b_101.to_base58(), 1, 1),
        "begin 101 forged",
    );
    ok(
        s_ext.push_block_details_frame(0, &forged_101, HttpGrpcStatus::Absent),
        "push 101 forged",
    );
    let _ = ok(s_ext.finalize_block_details(), "fin 101 forged");
    assert_eq!(
        s_ext.commit_hit_block(Some(&cp), |_| None),
        Err(ScannerError::Checkpoint(
            CheckpointError::HitBlockMismatch { height: 40_101 }
        ))
    );

    let honest_101 = grpc_web_frame(
        &pb_block_details_response(
            b_101,
            40_101,
            b_100,
            cp.anchor().timestamp() + 10,
            cp.anchor().epoch_counter() + 1,
            cp.anchor().target().as_bignum().as_le_bytes(),
            cp.anchor().accumulated_work().as_bignum().as_le_bytes(),
            &[],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        s_ext.begin_hit_block(40_101, &b_101.to_base58(), 1, 1),
        "begin 101 honest",
    );
    ok(
        s_ext.push_block_details_frame(0, &honest_101, HttpGrpcStatus::Absent),
        "push 101 honest",
    );
    let _ = ok(s_ext.finalize_block_details(), "fin 101 honest");
    ok(
        s_ext.commit_hit_block(Some(&cp), |_| None),
        "commit 101 honest",
    );
    ok(s_ext.mark_batch_scanned(40_099), "mark 99..101");
    ok(
        s_ext.finalize_scan(
            40_099,
            40_101,
            &b_101.to_base58(),
            &fh_101.to_hex(),
            Some(&cp),
            |_| None,
        ),
        "finalize header-only 99..101",
    );

    // Extending 40_099..=40_102 under the SAME Some(&cp) preserves fast ExtendPrefix!
    let b_99_102 = ok(
        encode_filter_batch(&[f_99_ok, f_100_ok, f_101_ok, f_102_ok.clone()]),
        "b 99..102",
    );
    let fh_102 = ok(
        compute_filter_header_chain(fh_101, core::slice::from_ref(&f_102_ok)),
        "fh 102",
    );
    let fast_ext = ok(
        s_ext.scan_filter_batch(
            &b_99_102,
            &genesis_hex,
            &fh_102.to_hex(),
            40_099,
            40_102,
            Some(&cp),
            |_| None,
        ),
        "fast extend under same cp",
    );
    assert!(fast_ext.contains("\"hit_heights\":[]"));
    ok(s_ext.mark_batch_scanned(40_099), "mark 99..102");
    ok(
        s_ext.finalize_scan(
            40_099,
            40_102,
            &b_102.to_base58(),
            &fh_102.to_hex(),
            Some(&cp),
            |_| None,
        ),
        "finalize 99..102",
    );
}

#[test]
fn round_incomplete_and_remaining_hits_enforced_deterministically() {
    let alice = test_digest(4100);
    let b0 = test_digest(4101);
    let b1 = test_digest(4102);
    let tx0 = test_digest(4103);
    let sender = test_digest(4104);
    let genesis_hex = FilterHeader::GENESIS_PREV.to_hex();

    let f0 = ok(BlockFilter::encode(50, b0, &[]), "f0");
    let f1 = ok(
        BlockFilter::encode(51, b1, &[Identity::FirstName(alice)]),
        "f1",
    );
    let batch = ok(encode_filter_batch(&[f0.clone(), f1.clone()]), "batch");
    let fh = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f0, f1]),
        "fh",
    );

    let mut s = VaneFilterScanner::new();
    ok(s.add_watch_first_name(&alice.to_base58()), "watch");
    let _ = ok(
        s.scan_filter_batch(&batch, &genesis_hex, &fh.to_hex(), 50, 51, None, |_| None),
        "scan",
    );

    // Skipping hit block 51 fails mark_batch_scanned with UncommittedHitBlocks.
    assert_eq!(
        s.mark_batch_scanned(50),
        Err(ScannerError::Own(ScannerOwnError::UncommittedHitBlocks))
    );

    // Non-hit height 50 or wrong block_id at 51 fails begin_hit_block with UnexpectedHitBlock.
    assert_eq!(
        s.begin_hit_block(50, &b0.to_base58(), 2, 3),
        Err(ScannerError::Own(ScannerOwnError::UnexpectedHitBlock))
    );
    assert_eq!(
        s.begin_hit_block(51, &b0.to_base58(), 2, 3),
        Err(ScannerError::Own(ScannerOwnError::UnexpectedHitBlock))
    );

    // 2-of-3 round: finalize_block_details with only 2 of 3 replies returns RoundIncomplete
    // and preserves the round so pushing the 3rd reply succeeds.
    let blk = grpc_web_frame(
        &pb_block_details_response(
            b1,
            51,
            b0,
            100,
            1,
            &[1],
            &[1],
            &[tx0],
            &[(test_digest(77), 100)],
            &[],
            1,
        ),
        Some("grpc-status: 0\r\n"),
    );
    ok(s.begin_hit_block(51, &b1.to_base58(), 2, 3), "begin 51");
    ok(
        s.push_block_details_frame(0, &blk, HttpGrpcStatus::Absent),
        "b0",
    );
    ok(
        s.push_block_details_frame(1, &blk, HttpGrpcStatus::Absent),
        "b1",
    );
    assert_eq!(
        s.finalize_block_details(),
        Err(ScannerError::Own(ScannerOwnError::RoundIncomplete))
    );
    ok(s.push_block_details_failure(2, true), "b2 timeout");
    let _ = ok(s.finalize_block_details(), "finalize block after 3rd reply");

    // finalize_tx_details with 0, 1, or 2 of 3 replies returns RoundIncomplete and preserves round.
    assert_eq!(
        s.finalize_tx_details(0),
        Err(ScannerError::Own(ScannerOwnError::RoundIncomplete))
    );
    let txf = grpc_web_frame(
        &pb_tx_details_v1_response(tx0, b1, b0, 51, &[sender], &[(alice, 500)]),
        Some("grpc-status: 0\r\n"),
    );
    ok(
        s.push_tx_details_frame(0, 0, &txf, HttpGrpcStatus::Absent),
        "t0",
    );
    ok(
        s.push_tx_details_frame(0, 1, &txf, HttpGrpcStatus::Absent),
        "t1",
    );
    assert_eq!(
        s.finalize_tx_details(0),
        Err(ScannerError::Own(ScannerOwnError::RoundIncomplete))
    );
    ok(s.push_tx_details_failure(0, 2, false), "t2 fail");
    ok(s.finalize_tx_details(0), "finalize tx after 3rd reply");
    ok(s.commit_hit_block(None, |_| None), "commit 51");

    // Duplicate begin_hit_block for already-applied 51 reports AlreadyApplied (before UnexpectedHitBlock).
    assert_eq!(
        s.begin_hit_block(51, &b1.to_base58(), 2, 3),
        Err(ScannerError::Ledger(LedgerError::AlreadyApplied {
            height: 51
        }))
    );

    ok(
        s.mark_batch_scanned(50),
        "mark 50 after committing all hits",
    );
}
