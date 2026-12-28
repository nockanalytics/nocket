//! Native dev-only helper that emits real mainnet `NPK1` test packs into a caller-supplied
//! directory for `crates/nocket-wasm/tests/wasm_bindgen_v8.mjs` (zero duplicate binary fixtures
//! checked into git).

use std::fs;
use std::path::PathBuf;

use nocket_core::reducer::pack_verified_pages;

const MAINNET_147499_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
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
    let h292 = ok(
        nocket_pow::verify_page(MAINNET_206292_ZKPOW),
        "verify 206292",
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
}
