//! Native dev-only helper that emits real mainnet `NPK1` test packs and `NGF1` compact-block
//! filter / gRPC-Web fixtures into a caller-supplied directory for
//! `crates/nocket-wasm/tests/wasm_bindgen_v8.mjs`, `packages/nocket-web/tests/filters.test.mjs`,
//! and `packages/nocket-web/tests/chromium_e2e.mjs` (zero duplicate binary fixtures checked into git).

use std::fs;
use std::path::{Path, PathBuf};

use nocket_core::checkpoint::{
    Checkpoint, CheckpointAnchor, CheckpointProof, FilterAnchor, Network, StarkV1Proof,
};
use nocket_core::filter::{
    compute_filter_header_chain, encode_filter_batch, BlockFilter, FilterHeader,
};
use nocket_core::reducer::pack_verified_pages;
use nocket_core::rpc::{
    encode_note_v2_proto, Identity, Note, NoteDataEntry, NoteName, NotePayload,
};
use nocket_core::Digest;

const MAINNET_147499_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

const FUND_FIRST_NAME_B58: &str = "8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn";
const PROTOCOL_FUND_PKH_B58: &str = "9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up";
const MINER_PKH_B58: &str = "8VcYwRR5uzvBpYSDYqmek2jTLUhHckjVQ1vZ5EbWjPg7d8gNavecgoF";

fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn synth_digest(seed: u64) -> Digest {
    ok(
        Digest::from_belts([
            seed.wrapping_mul(7) + 11,
            seed.wrapping_mul(13) + 17,
            seed.wrapping_mul(19) + 23,
            seed.wrapping_mul(29) + 31,
            seed.wrapping_mul(37) + 41,
        ]),
        "synth digest",
    )
}

fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn pb_varint(out: &mut Vec<u8>, field_num: u32, val: u64) {
    push_varint(out, u64::from(field_num) << 3);
    push_varint(out, val);
}

fn pb_bytes(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    push_varint(out, (u64::from(field_num) << 3) | 2);
    push_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_str(out: &mut Vec<u8>, field_num: u32, s: &str) {
    pb_bytes(out, field_num, s.as_bytes());
}

fn pb_hash(d: Digest) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, b) in d.belts().iter().enumerate() {
        let mut belt = Vec::new();
        pb_varint(&mut belt, 1, *b);
        pb_bytes(&mut out, (i as u32) + 1, &belt);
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

fn grpc_web_ok(proto: &[u8]) -> Vec<u8> {
    let trailer = b"grpc-status: 0\r\n";
    let mut out = Vec::with_capacity(5 + proto.len() + 5 + trailer.len());
    out.push(0x00);
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(proto);
    out.push(0x80);
    out.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    out.extend_from_slice(trailer);
    out
}

#[allow(clippy::too_many_arguments)]
fn pb_block_details_resp(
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
    pb_varint(&mut pow, 1, 1);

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
    pb_varint(&mut details, 13, 1);
    pb_varint(&mut details, 14, u64::from(version));

    let mut resp = Vec::new();
    pb_bytes(&mut resp, 1, &details);
    grpc_web_ok(&resp)
}

fn pb_tx_v1_resp(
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
    pb_varint(&mut tx, 4, 1_798_300_000);
    pb_varint(&mut tx, 5, 1);
    pb_varint(&mut tx, 6, 256);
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
    grpc_web_ok(&resp)
}

#[allow(clippy::too_many_arguments)]
fn pb_tx_v0_spend_resp(
    tx_id: Digest,
    block_id: Digest,
    parent: Digest,
    height: u64,
    spend_first_name: Digest,
    spend_amount: u64,
    source_tx_id: Digest,
    recipient: Digest,
) -> Vec<u8> {
    let mut tx = Vec::new();
    pb_str(&mut tx, 1, &tx_id.to_base58());
    pb_bytes(&mut tx, 2, &pb_hash(block_id));
    pb_varint(&mut tx, 3, height);
    pb_varint(&mut tx, 4, 1_798_300_100);
    pb_varint(&mut tx, 5, 0); // v0 exact spend
    pb_varint(&mut tx, 6, 300);
    pb_bytes(&mut tx, 7, &pb_nicks(spend_amount));
    pb_bytes(&mut tx, 8, &pb_nicks(spend_amount));
    pb_bytes(&mut tx, 9, &pb_nicks(0));

    let mut pb_in = Vec::new();
    pb_str(&mut pb_in, 1, &spend_first_name.to_base58());
    pb_bytes(&mut pb_in, 2, &pb_nicks(spend_amount));
    pb_str(&mut pb_in, 3, &source_tx_id.to_base58());
    pb_varint(&mut pb_in, 4, 0);
    pb_bytes(&mut tx, 10, &pb_in);

    let mut pb_out = Vec::new();
    pb_str(&mut pb_out, 1, &recipient.to_base58());
    pb_bytes(&mut pb_out, 2, &pb_nicks(spend_amount));
    pb_str(&mut pb_out, 3, "pkh");
    pb_bytes(&mut tx, 11, &pb_out);
    pb_bytes(&mut tx, 12, &pb_hash(parent));

    let mut resp = Vec::new();
    pb_bytes(&mut resp, 1, &tx);
    grpc_web_ok(&resp)
}

fn emit_filter_fixtures(out_dir: &Path) {
    let h291 = ok(
        nocket_pow::verify_page(MAINNET_206291_AIPOW),
        "verify 206291",
    );
    let h292 = ok(
        nocket_pow::verify_page(MAINNET_206292_ZKPOW),
        "verify 206292",
    );
    let h293 = ok(
        nocket_pow::verify_page(MAINNET_206293_AIPOW),
        "verify 206293",
    );

    let fund_fn = ok(Digest::from_base58(FUND_FIRST_NAME_B58), "fund first_name");
    let fund_pkh = ok(Digest::from_base58(PROTOCOL_FUND_PKH_B58), "fund pkh");
    let miner_pkh = ok(Digest::from_base58(MINER_PKH_B58), "miner pkh");
    let fp_fn = synth_digest(500_001);
    let unrelated_pkh = synth_digest(500_002);
    let recipient_fn = synth_digest(500_003);

    // Finalized epoch 99: 202752..=204799 (2048 blocks, hit at 202755 paying +50_000_000 to fund_fn).
    let tx_receive_id = synth_digest(600_001);
    let mut epoch99_filters = Vec::with_capacity(2048);
    let mut block_202755_id = synth_digest(202_755);
    let mut block_202754_id = synth_digest(202_754);
    for h in 202_752u64..=204_799u64 {
        let bid = synth_digest(h);
        if h == 202_754 {
            block_202754_id = bid;
        }
        if h == 202_755 {
            block_202755_id = bid;
            epoch99_filters.push(ok(
                BlockFilter::encode(h, bid, &[Identity::FirstName(fund_fn)]),
                "f202755",
            ));
        } else {
            epoch99_filters.push(ok(BlockFilter::encode(h, bid, &[]), "f_epoch"));
        }
    }
    let epoch99_bytes = ok(encode_filter_batch(&epoch99_filters), "encode epoch99");
    let epoch99_end = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &epoch99_filters),
        "epoch99 chain",
    );

    // Rolling tail v1: 204800..=206292 (1493 blocks, prev = epoch99_end)
    // - 204805: false positive for fp_fn
    // - 204810: v0 spend -10_000_000 from fund_fn
    // - 206291: real mainnet #206,291 block_id (PoW header bound)
    // - 206292: real mainnet #206,292 block_id + coinbase +20_132_659 to fund_fn (PoW header bound)
    let tx_spend_id = synth_digest(600_002);
    let block_204804_id = synth_digest(204_804);
    let block_204805_id = synth_digest(204_805);
    let block_204809_id = synth_digest(204_809);
    let block_204810_id = synth_digest(204_810);

    let mut tail_292_filters = Vec::with_capacity(1493);
    for h in 204_800u64..=206_292u64 {
        let f = if h == 204_805 {
            ok(
                BlockFilter::encode(h, block_204805_id, &[Identity::FirstName(fp_fn)]),
                "f204805 fp",
            )
        } else if h == 204_810 {
            ok(
                BlockFilter::encode(h, block_204810_id, &[Identity::FirstName(fund_fn)]),
                "f204810 spend",
            )
        } else if h == 206_291 {
            ok(BlockFilter::encode(h, h291.block_id(), &[]), "f206291 real")
        } else if h == 206_292 {
            ok(
                BlockFilter::encode(h, h292.block_id(), &[Identity::FirstName(fund_fn)]),
                "f206292 real",
            )
        } else {
            ok(BlockFilter::encode(h, synth_digest(h), &[]), "f_tail")
        };
        tail_292_filters.push(f);
    }
    let tail_292_bytes = ok(encode_filter_batch(&tail_292_filters), "encode tail292");
    let tail_292_end = ok(
        compute_filter_header_chain(epoch99_end, &tail_292_filters),
        "tail292 chain",
    );

    // Rolling tail v2: extends 204800..=206293 (identical prefix + hit at 206293 paying +5_000_000).
    let tx_bonus_id = synth_digest(600_003);
    let mut tail_293_filters = tail_292_filters.clone();
    tail_293_filters.push(ok(
        BlockFilter::encode(206_293, h293.block_id(), &[Identity::FirstName(fund_fn)]),
        "f206293 bonus",
    ));
    let tail_293_bytes = ok(encode_filter_batch(&tail_293_filters), "encode tail293");
    let tail_293_end = ok(
        compute_filter_header_chain(epoch99_end, &tail_293_filters),
        "tail293 chain",
    );

    // Tampered tail: valid NGF1 & FILT-02, but wrong block_id at #206,292 -> fails PoW binding.
    let tampered_292_id = synth_digest(999_292);
    let mut tail_tamper_filters = tail_292_filters;
    let last_idx = tail_tamper_filters.len() - 1;
    tail_tamper_filters[last_idx] = ok(
        BlockFilter::encode(206_292, tampered_292_id, &[Identity::FirstName(fund_fn)]),
        "f206292 tampered",
    );
    let tail_tamper_bytes = ok(
        encode_filter_batch(&tail_tamper_filters),
        "encode tail tamper",
    );
    let tail_tamper_end = ok(
        compute_filter_header_chain(epoch99_end, &tail_tamper_filters),
        "tail tamper chain",
    );

    // Standalone 1-block #206,292 filter for fast V8 binding gate.
    let single_292 = vec![ok(
        BlockFilter::encode(206_292, h292.block_id(), &[Identity::FirstName(fund_fn)]),
        "single 292",
    )];
    let single_292_bytes = ok(encode_filter_batch(&single_292), "encode single 292");
    let single_292_end = ok(
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &single_292),
        "single 292 chain",
    );

    // Framed gRPC-Web responses for every hit block & transaction.
    let rpc_block_202755 = pb_block_details_resp(
        block_202755_id,
        202_755,
        block_202754_id,
        1_798_200_000,
        10,
        &[1],
        &[1],
        &[tx_receive_id],
        &[(unrelated_pkh, 100)],
        &[],
        1,
    );
    let unrelated_sender_in = synth_digest(500_009);
    let rpc_tx_receive = pb_tx_v1_resp(
        tx_receive_id,
        block_202755_id,
        block_202754_id,
        202_755,
        &[unrelated_sender_in],
        &[(fund_fn, 50_000_000)],
    );
    let rpc_block_204805 = pb_block_details_resp(
        block_204805_id,
        204_805,
        block_204804_id,
        1_798_250_000,
        11,
        &[1],
        &[1],
        &[],
        &[(unrelated_pkh, 100)],
        &[],
        1,
    );
    let rpc_block_204810 = pb_block_details_resp(
        block_204810_id,
        204_810,
        block_204809_id,
        1_798_260_000,
        11,
        &[1],
        &[1],
        &[tx_spend_id],
        &[(unrelated_pkh, 100)],
        &[],
        1,
    );
    let rpc_tx_spend = pb_tx_v0_spend_resp(
        tx_spend_id,
        block_204810_id,
        block_204809_id,
        204_810,
        fund_fn,
        10_000_000,
        tx_receive_id,
        recipient_fn,
    );
    let rpc_block_206292 = pb_block_details_resp(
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
    let rpc_block_206293 = pb_block_details_resp(
        h293.block_id(),
        206_293,
        h293.parent(),
        h293.timestamp(),
        h293.epoch_counter(),
        h293.target().as_bignum().as_le_bytes(),
        h293.accumulated_work().as_bignum().as_le_bytes(),
        &[tx_bonus_id],
        &[(unrelated_pkh, 100)],
        h293.msg(),
        h293.version(),
    );
    let rpc_tx_bonus = pb_tx_v1_resp(
        tx_bonus_id,
        h293.block_id(),
        h293.parent(),
        206_293,
        &[unrelated_sender_in],
        &[(fund_fn, 5_000_000)],
    );
    let rpc_tx_bonus_divergent = pb_tx_v1_resp(
        tx_bonus_id,
        h293.block_id(),
        h293.parent(),
        206_293,
        &[unrelated_sender_in],
        &[(fund_fn, 9_999_999)],
    );

    ok(
        fs::write(out_dir.join("filter_epoch_99.ngf1"), &epoch99_bytes),
        "write epoch99",
    );
    ok(
        fs::write(out_dir.join("filter_tail_206292.ngf1"), &tail_292_bytes),
        "write tail292",
    );
    ok(
        fs::write(out_dir.join("filter_tail_206293.ngf1"), &tail_293_bytes),
        "write tail293",
    );
    ok(
        fs::write(
            out_dir.join("filter_tail_206292_tampered_id.ngf1"),
            &tail_tamper_bytes,
        ),
        "write tail tamper",
    );
    ok(
        fs::write(out_dir.join("filter_206292_only.ngf1"), &single_292_bytes),
        "write single 292",
    );
    ok(
        fs::write(out_dir.join("rpc_block_202755.bin"), &rpc_block_202755),
        "write rpc_block_202755",
    );
    ok(
        fs::write(out_dir.join("rpc_tx_receive.bin"), &rpc_tx_receive),
        "write rpc_tx_receive",
    );
    ok(
        fs::write(out_dir.join("rpc_block_204805.bin"), &rpc_block_204805),
        "write rpc_block_204805",
    );
    ok(
        fs::write(out_dir.join("rpc_block_204810.bin"), &rpc_block_204810),
        "write rpc_block_204810",
    );
    ok(
        fs::write(out_dir.join("rpc_tx_spend.bin"), &rpc_tx_spend),
        "write rpc_tx_spend",
    );
    ok(
        fs::write(out_dir.join("rpc_block_206292.bin"), &rpc_block_206292),
        "write rpc_block_206292",
    );
    ok(
        fs::write(out_dir.join("rpc_block_206293.bin"), &rpc_block_206293),
        "write rpc_block_206293",
    );
    ok(
        fs::write(out_dir.join("rpc_tx_bonus.bin"), &rpc_tx_bonus),
        "write rpc_tx_bonus",
    );
    ok(
        fs::write(
            out_dir.join("rpc_tx_bonus_divergent.bin"),
            &rpc_tx_bonus_divergent,
        ),
        "write rpc_tx_bonus_divergent",
    );

    let meta_json = format!(
        concat!(
            "{{\n",
            "  \"fund_first_name\": \"{}\",\n",
            "  \"fp_first_name\": \"{}\",\n",
            "  \"genesis_prev\": \"{}\",\n",
            "  \"epoch_99_end\": \"{}\",\n",
            "  \"tail_206292_end\": \"{}\",\n",
            "  \"tail_206293_end\": \"{}\",\n",
            "  \"tail_206292_tampered_end\": \"{}\",\n",
            "  \"tail_206292_tampered_tip_id\": \"{}\",\n",
            "  \"single_206292_end\": \"{}\",\n",
            "  \"tx_receive_id\": \"{}\",\n",
            "  \"tx_spend_id\": \"{}\",\n",
            "  \"tx_bonus_id\": \"{}\"\n",
            "}}\n"
        ),
        FUND_FIRST_NAME_B58,
        fp_fn.to_base58(),
        FilterHeader::GENESIS_PREV.to_hex(),
        epoch99_end.to_hex(),
        tail_292_end.to_hex(),
        tail_293_end.to_hex(),
        tail_tamper_end.to_hex(),
        tampered_292_id.to_base58(),
        single_292_end.to_hex(),
        tx_receive_id.to_base58(),
        tx_spend_id.to_base58(),
        tx_bonus_id.to_base58(),
    );
    ok(
        fs::write(out_dir.join("filters_e2e.json"), meta_json),
        "write filters_e2e.json",
    );
}

fn main() {
    let out_dir = match std::env::args_os().nth(1) {
        Some(p) => PathBuf::from(p),
        None => panic!("usage: emit_test_packs <output_dir>"),
    };
    ok(fs::create_dir_all(&out_dir), "create output dir");

    let pack_v3 = ok(pack_verified_pages(&[MAINNET_147499_ZKPOW]), "pack 147499");
    let pack_291 = ok(pack_verified_pages(&[MAINNET_206291_AIPOW]), "pack 206291");
    let pack_292 = ok(pack_verified_pages(&[MAINNET_206292_ZKPOW]), "pack 206292");
    let pack3 = ok(
        pack_verified_pages(&[
            MAINNET_206291_AIPOW,
            MAINNET_206292_ZKPOW,
            MAINNET_206293_AIPOW,
        ]),
        "pack 206291..=206293",
    );

    // Build an exact STARK-failing #206,292 pack (passes NPK1 framing, block_id, target, and jam
    // decode; fails algebraic composition check with `zk_composition_mismatch`).
    let h291 = ok(
        nocket_pow::verify_page(MAINNET_206291_AIPOW),
        "verify 206291",
    );
    let h292 = ok(
        nocket_pow::verify_page(MAINNET_206292_ZKPOW),
        "verify 206292",
    );
    let cp_291 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h291, None),
            "anchor 206291",
        ),
        CheckpointProof::Pinned,
    );
    let cp_292_fa = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(
                Network::Mainnet,
                &h292,
                Some(ok(
                    FilterAnchor::new(204_800, FilterHeader([0x7b; 32])),
                    "fa 206292",
                )),
            ),
            "anchor 206292",
        ),
        CheckpointProof::Pinned,
    );
    let cp_291_stark = Checkpoint::new(
        cp_291.anchor().clone(),
        CheckpointProof::StarkV1(ok(StarkV1Proof::new(vec![0xab; 16]), "stark 206291")),
    );
    ok(
        fs::write(out_dir.join("checkpoint_206291.nkc1"), cp_291.encode_nkc1()),
        "write checkpoint_206291.nkc1",
    );
    ok(
        fs::write(
            out_dir.join("checkpoint_206292_with_fa.nkc1"),
            cp_292_fa.encode_nkc1(),
        ),
        "write checkpoint_206292_with_fa.nkc1",
    );
    ok(
        fs::write(
            out_dir.join("checkpoint_206291_stark_v1.nkc1"),
            cp_291_stark.encode_nkc1(),
        ),
        "write checkpoint_206291_stark_v1.nkc1",
    );
    let cp_meta_json = format!(
        "{{\n  \"cp_206291_json\": {},\n  \"cp_206292_with_fa_json\": {},\n  \"cp_206291_stark_v1_json\": {}\n}}\n",
        cp_291.to_json(),
        cp_292_fa.to_json(),
        cp_291_stark.to_json(),
    );
    ok(
        fs::write(out_dir.join("checkpoints_meta.json"), cp_meta_json),
        "write checkpoints_meta.json",
    );
    let mut bad_page_292 = MAINNET_206292_ZKPOW.to_vec();
    bad_page_292[1_000] ^= 0x01;
    let bad_pow_292 = ok(
        nocket_pow::extract_pow_artifact_jam(&bad_page_292),
        "extract tampered pow 206292",
    );
    let pack_v5_tamper = ok(
        nocket_pow::encode_header_pack(&[(&h292, &bad_pow_292)]),
        "encode tampered 206292 pack",
    );

    ok(
        fs::write(out_dir.join("pack_v3.npk1"), &pack_v3.bytes),
        "write pack_v3.npk1",
    );
    ok(
        fs::write(out_dir.join("pack_291.npk1"), &pack_291.bytes),
        "write pack_291.npk1",
    );
    ok(
        fs::write(out_dir.join("pack_292.npk1"), &pack_292.bytes),
        "write pack_292.npk1",
    );
    ok(
        fs::write(out_dir.join("pack3.npk1"), &pack3.bytes),
        "write pack3.npk1",
    );
    ok(
        fs::write(out_dir.join("pack_v5_stark_tamper.npk1"), &pack_v5_tamper),
        "write pack_v5_stark_tamper.npk1",
    );
    let ids_json = format!(
        "{{\"147499\":\"{}\",\"206291\":\"{}\",\"206292\":\"{}\",\"206293\":\"{}\"}}\n",
        pack_v3.tip_block_id.to_base58(),
        pack_291.tip_block_id.to_base58(),
        pack_292.tip_block_id.to_base58(),
        pack3.tip_block_id.to_base58(),
    );
    ok(
        fs::write(out_dir.join("fixture_ids.json"), ids_json),
        "write fixture_ids.json",
    );

    emit_filter_fixtures(&out_dir);
    emit_wallet_rpc_fixtures(&out_dir);
}

fn pb_u64_wrap(val: u64) -> Vec<u8> {
    let mut out = Vec::new();
    if val != 0 {
        pb_varint(&mut out, 1, val);
    }
    out
}

fn pb_name(first: Digest, last: Digest) -> Vec<u8> {
    let mut out = Vec::new();
    pb_bytes(&mut out, 1, &pb_hash(first));
    pb_bytes(&mut out, 2, &pb_hash(last));
    out
}

fn pb_v1_note(
    origin_page: u64,
    first: Digest,
    last: Digest,
    assets: u64,
    note_data: &[(&str, &[u8])],
    unknown_tail: Option<&[u8]>,
) -> Vec<u8> {
    let mut nd = Vec::new();
    for (k, b) in note_data {
        let mut entry = Vec::new();
        pb_str(&mut entry, 1, k);
        pb_bytes(&mut entry, 2, b);
        pb_bytes(&mut nd, 1, &entry);
    }
    let mut v1 = Vec::new();
    pb_bytes(&mut v1, 1, &pb_u64_wrap(1));
    pb_bytes(&mut v1, 2, &pb_u64_wrap(origin_page));
    pb_bytes(&mut v1, 3, &pb_name(first, last));
    pb_bytes(&mut v1, 4, &nd);
    pb_bytes(&mut v1, 5, &pb_u64_wrap(assets));
    if let Some(extra) = unknown_tail {
        v1.extend_from_slice(extra);
    }
    let mut note = Vec::new();
    pb_bytes(&mut note, 2, &v1);
    note
}

fn pb_balance_frame(
    height: u64,
    block_id: Digest,
    next_page_token: &str,
    entries: &[(Digest, Digest, Vec<u8>)],
) -> Vec<u8> {
    let mut bal = Vec::new();
    for (first, last, note_bytes) in entries {
        let mut entry = Vec::new();
        pb_bytes(&mut entry, 1, &pb_name(*first, *last));
        pb_bytes(&mut entry, 2, note_bytes);
        pb_bytes(&mut bal, 1, &entry);
    }
    pb_bytes(&mut bal, 2, &pb_u64_wrap(height));
    pb_bytes(&mut bal, 3, &pb_hash(block_id));
    let mut page = Vec::new();
    if !next_page_token.is_empty() {
        pb_str(&mut page, 1, next_page_token);
    }
    pb_bytes(&mut bal, 4, &page);
    let mut resp = Vec::new();
    pb_bytes(&mut resp, 1, &bal);
    grpc_web_ok(&resp)
}

fn encode_b64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match chunks.remainder() {
        [] => {}
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => unreachable!(),
    }
    out
}

fn emit_wallet_rpc_fixtures(out_dir: &Path) {
    let first = ok(Digest::from_base58(FUND_FIRST_NAME_B58), "fund first_name");
    let last_p1 = ok(Digest::from_belts([0, 0, 0, 0, 1]), "last p1");
    let last_p2 = ok(Digest::from_belts([0, 0, 0, 0, 2]), "last p2");
    let block_id = synth_digest(501);
    let tx_id = synth_digest(502);

    let special_key = "a\"b\\c\n\u{0000}";
    let special_blob: &[u8] = &[0xfb, 0xff];

    // Page 1: upstream 0 and upstream 1 carry distinct unknown fields on the same NoteV1.
    let note_p1_u0 = pb_v1_note(
        u64::MAX,
        first,
        last_p1,
        u64::MAX,
        &[(special_key, special_blob)],
        Some(&[0xfa, 0x01, 0x02, 0x11, 0x22]),
    );
    let note_p1_u1 = pb_v1_note(
        u64::MAX,
        first,
        last_p1,
        u64::MAX,
        &[(special_key, special_blob)],
        Some(&[0xfa, 0x01, 0x02, 0x33, 0x44]),
    );
    let bal_p1_u0 = pb_balance_frame(
        u64::MAX,
        block_id,
        "tok\"0",
        &[(first, last_p1, note_p1_u0)],
    );
    let bal_p1_u1 = pb_balance_frame(
        u64::MAX,
        block_id,
        "tok\\1",
        &[(first, last_p1, note_p1_u1)],
    );

    // Page 2: terminal page (`has_more = false`) with strictly greater note_name.
    let note_p2 = pb_v1_note(206_292, first, last_p2, 65_536, &[], None);
    let bal_p2 = pb_balance_frame(u64::MAX, block_id, "", &[(first, last_p2, note_p2)]);

    let canonical_p1_note = Note {
        origin_page: u64::MAX,
        name: NoteName {
            first,
            last: last_p1,
        },
        assets: u64::MAX,
        payload: NotePayload::V1 {
            note_data: vec![NoteDataEntry {
                key: special_key.to_string(),
                blob: special_blob.to_vec(),
            }],
        },
    };
    let canonical_p1_b64 = encode_b64_std(&ok(
        encode_note_v2_proto(&canonical_p1_note),
        "canonical p1 note",
    ));

    // Broadcast responses: Ack & Operator PokeFailed (code 4).
    let mut ack_resp = Vec::new();
    pb_bytes(&mut ack_resp, 1, &[]);
    let send_ack = grpc_web_ok(&ack_resp);

    let mut op_err = Vec::new();
    pb_varint(&mut op_err, 1, 4); // ERROR_CODE_POKE_FAILED = 4
    pb_str(&mut op_err, 2, "kernel poke failed");
    let mut err_resp = Vec::new();
    pb_bytes(&mut err_resp, 2, &op_err);
    let send_poke_failed = grpc_web_ok(&err_resp);

    // TransactionAccepted responses: true & false.
    let mut acc_t = Vec::new();
    pb_varint(&mut acc_t, 1, 1);
    let tx_acc_true = grpc_web_ok(&acc_t);

    let mut acc_f = Vec::new();
    pb_varint(&mut acc_f, 1, 0);
    let tx_acc_false = grpc_web_ok(&acc_f);

    // Minimal valid RawTransaction v1 bytes for encodeWalletSendTransactionRequest.
    let mut ws = Vec::new();
    pb_bytes(&mut ws, 3, &pb_u64_wrap(1_000));
    let mut spend = Vec::new();
    pb_bytes(&mut spend, 2, &ws);
    let mut se = Vec::new();
    pb_bytes(&mut se, 1, &pb_name(first, last_p1));
    pb_bytes(&mut se, 2, &spend);
    let mut raw_tx = Vec::new();
    pb_bytes(&mut raw_tx, 1, &pb_u64_wrap(1));
    pb_bytes(&mut raw_tx, 2, &pb_hash(tx_id));
    pb_bytes(&mut raw_tx, 3, &se);

    ok(
        fs::write(out_dir.join("wallet_balance_p1_u0.bin"), &bal_p1_u0),
        "write p1_u0",
    );
    ok(
        fs::write(out_dir.join("wallet_balance_p1_u1.bin"), &bal_p1_u1),
        "write p1_u1",
    );
    ok(
        fs::write(out_dir.join("wallet_balance_p2.bin"), &bal_p2),
        "write p2",
    );
    ok(
        fs::write(out_dir.join("wallet_send_ack.bin"), &send_ack),
        "write ack",
    );
    ok(
        fs::write(
            out_dir.join("wallet_send_poke_failed.bin"),
            &send_poke_failed,
        ),
        "write poke_failed",
    );
    ok(
        fs::write(out_dir.join("wallet_tx_accepted_true.bin"), &tx_acc_true),
        "write acc_true",
    );
    ok(
        fs::write(out_dir.join("wallet_tx_accepted_false.bin"), &tx_acc_false),
        "write acc_false",
    );
    ok(
        fs::write(out_dir.join("wallet_raw_tx_v1.bin"), &raw_tx),
        "write raw_tx",
    );

    let meta_json = format!(
        "{{\n  \"first_name\": \"{}\",\n  \"last_p1\": \"{}\",\n  \"last_p2\": \"{}\",\n  \"block_id\": \"{}\",\n  \"tx_id\": \"{}\",\n  \"canonical_p1_proto_note_b64\": \"{}\"\n}}\n",
        first.to_base58(),
        last_p1.to_base58(),
        last_p2.to_base58(),
        block_id.to_base58(),
        tx_id.to_base58(),
        canonical_p1_b64,
    );
    ok(
        fs::write(out_dir.join("wallet_rpc_meta.json"), meta_json),
        "write wallet_rpc_meta.json",
    );
}
