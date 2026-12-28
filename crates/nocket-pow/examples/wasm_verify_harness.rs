//! Zero-`unsafe` `wasm32-unknown-unknown` behavioral verification harness (`TC-05`).
//!
//! Built with `cargo build --release --target wasm32-unknown-unknown -p nocket-pow --example wasm_verify_harness --locked`
//! and executed inside Node.js V8 by `crates/nocket-pow/tests/wasm_verify.mjs`.
//! Any failed verification or tamper check panics (`wasm32` `unreachable` trap), causing V8 to
//! abort with a non-zero exit code.

use nocket_pow::{
    encode_header_pack, extract_pow_artifact_jam, verify_header_pack, verify_page, Digest,
    ProofKind, VerifyError,
};

const MAINNET_147499_ZKPOW: &[u8] = include_bytes!("../tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_206291_AIPOW: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] = include_bytes!("../tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206293.jam");

const BLOCK_147499_B58: &str = "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D";
const BLOCK_206291_B58: &str = "CFyG8fQtqev3SDXRYvHRVCSJR3oS9WfWFTQy14QBUY2QQGSfQyXDqo4";
const BLOCK_206292_B58: &str = "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj";
const BLOCK_206293_B58: &str = "62pkTGeAai3vL27vmER1DQF1w2JBNqneUrCnk7ddH1eN5XpsWDzhMz9";

fn ok_or_panic<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn main() {
    // 1. Live mainnet ZkPow V3 (#147,499) via verify_page.
    let h147499 = ok_or_panic(verify_page(MAINNET_147499_ZKPOW), "verify_page 147499");
    let expected_147499 = ok_or_panic(Digest::from_base58(BLOCK_147499_B58), "b58 147499");
    assert_eq!(h147499.height(), 147_499);
    assert_eq!(h147499.pow_kind(), ProofKind::ZkPow);
    assert_eq!(h147499.block_id(), expected_147499);

    // 2. Live mainnet mixed-puzzle chain (#206,291 AiPow -> #206,292 ZkPow V5 -> #206,293 AiPow).
    let h206291 = ok_or_panic(verify_page(MAINNET_206291_AIPOW), "verify_page 206291");
    let h206292 = ok_or_panic(verify_page(MAINNET_206292_ZKPOW), "verify_page 206292");
    let h206293 = ok_or_panic(verify_page(MAINNET_206293_AIPOW), "verify_page 206293");
    let expected_206291 = ok_or_panic(Digest::from_base58(BLOCK_206291_B58), "b58 206291");
    let expected_206292 = ok_or_panic(Digest::from_base58(BLOCK_206292_B58), "b58 206292");
    let expected_206293 = ok_or_panic(Digest::from_base58(BLOCK_206293_B58), "b58 206293");
    assert_eq!(h206291.height(), 206_291);
    assert_eq!(h206291.pow_kind(), ProofKind::AiPow);
    assert_eq!(h206291.block_id(), expected_206291);
    assert_eq!(h206292.height(), 206_292);
    assert_eq!(h206292.pow_kind(), ProofKind::ZkPow);
    assert_eq!(h206292.block_id(), expected_206292);
    assert_eq!(h206292.parent(), expected_206291);
    assert_eq!(h206293.height(), 206_293);
    assert_eq!(h206293.pow_kind(), ProofKind::AiPow);
    assert_eq!(h206293.block_id(), expected_206293);
    assert_eq!(h206293.parent(), expected_206292);

    // 3. Full 3-block mixed-puzzle NPK1 pack verification inside wasm32.
    let pow291 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206291_AIPOW), "pow 206291");
    let pow292 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206292_ZKPOW), "pow 206292");
    let pow293 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206293_AIPOW), "pow 206293");
    let pack3 = ok_or_panic(
        encode_header_pack(&[
            (&h206291, &pow291),
            (&h206292, &pow292),
            (&h206293, &pow293),
        ]),
        "encode mixed pack3",
    );
    let verified = ok_or_panic(verify_header_pack(&pack3, None), "verify mixed pack3");
    assert_eq!(verified.len(), 3);
    assert_eq!(verified[0].block_id(), h206291.block_id());
    assert_eq!(verified[1].block_id(), expected_206292);
    assert_eq!(verified[2].block_id(), h206293.block_id());

    // 4. Fail-closed tamper & SEC-01 DoS regressions inside wasm32.
    let mut trailing = pack3.clone();
    trailing.push(0x00);
    assert_eq!(
        verify_header_pack(&trailing, None),
        Err(VerifyError::TrailingBytes)
    );

    let replay = ok_or_panic(
        encode_header_pack(&[(&h206292, &pow292), (&h206292, &pow292)]),
        "encode replay pack",
    );
    assert_eq!(
        verify_header_pack(&replay, None),
        Err(VerifyError::ContinuityParentMismatch)
    );

    let mut bad_page = MAINNET_206292_ZKPOW.to_vec();
    let mid = bad_page.len() / 2;
    bad_page[mid] ^= 0x01;
    assert!(verify_page(&bad_page).is_err());
}
