//! End-to-end `nocket-core` mixed-puzzle chain tests over live mainnet blocks:
//! `#206,291` (`AiPow`) -> `#206,292` (`ZkPow V5`) -> `#206,293` (`AiPow`).
//!
//! Exercises:
//! - `HeaderTip` quorum advancing consecutively across `AiPow -> ZkPow -> AiPow` via `Event::VerifiedPage`.
//! - `Event::ProofPack` verifying both the unanchored 3-block mixed `NPK1` pack and an anchored
//!   2-block pack (`#206,292..=#206,293` anchored on `#206,291`).
//! - `NKS1` `on_save` -> `on_load` re-verification on a `ZkPow` tip page (`#206,292`) and a
//!   3-block mixed `NPK1` pack.
//! - Fail-closed rejection of tampered `#206,292` `ZkPow` pages and packs.

use nocket_core::quorum::{KofN, QuorumOutcome, SkewPolicy, UpstreamFailure, UpstreamId};
use nocket_core::reducer::{
    pack_verified_pages, reduce, Card, Event, KernelState, RequestId, SaveError,
};
use nocket_core::{Digest, ProofKind};
use nocket_pow::{encode_header_pack, extract_pow_artifact_jam};

const MAINNET_206291_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

const BLOCK_206292_B58: &str = "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj";

fn ok_or_panic<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn kofn(k: usize, ids: &[u16]) -> KofN {
    ok_or_panic(
        KofN::new(k, ids.iter().map(|&i| UpstreamId(i)).collect()),
        "valid KofN",
    )
}

fn drive_header_tip(state: KernelState, req_id: u64, page_bytes: &[u8]) -> (KernelState, Digest) {
    let (state, cards) = reduce(
        state,
        Event::StartHeaderTip {
            request_id: RequestId(req_id),
        },
    );
    assert_eq!(cards.len(), 2);
    let (state, cards0) = reduce(
        state,
        Event::VerifiedPage {
            request_id: RequestId(req_id),
            upstream: UpstreamId(0),
            bytes: page_bytes.to_vec(),
        },
    );
    assert!(cards0.is_empty());
    let (state, cards1) = reduce(
        state,
        Event::VerifiedPage {
            request_id: RequestId(req_id),
            upstream: UpstreamId(1),
            bytes: page_bytes.to_vec(),
        },
    );
    let committed_id = match cards1.as_slice() {
        [Card::HeaderTipResolved {
            request_id,
            outcome: QuorumOutcome::Quorum(qv),
        }] if *request_id == RequestId(req_id) => qv.value.block_id(),
        other => panic!("expected HeaderTipResolved quorum, got {other:?}"),
    };
    (state, committed_id)
}

#[test]
fn reducer_verifies_mixed_aipow_zkpow_aipow_chain_via_header_tip_proof_pack_and_nks1() {
    let policy = kofn(2, &[0, 1]);
    let expected_206292_id = ok_or_panic(Digest::from_base58(BLOCK_206292_B58), "b58 206292");

    // 1. HeaderTip 2-of-2 quorum advancing across AiPow (#206,291) -> ZkPow V5 (#206,292) -> AiPow (#206,293).
    let state = KernelState::init(policy.clone(), SkewPolicy::default_policy());
    let (state, id_291) = drive_header_tip(state, 1, MAINNET_206291_AIPOW);
    assert_eq!(state.verified_tip().map(|h| h.height()), Some(206_291));
    assert_eq!(
        state.verified_tip().map(|h| h.pow_kind()),
        Some(ProofKind::AiPow)
    );
    let anchored_state = state.clone();

    let (state, id_292) = drive_header_tip(state, 2, MAINNET_206292_ZKPOW);
    assert_eq!(id_292, expected_206292_id);
    assert_eq!(state.verified_tip().map(|h| h.height()), Some(206_292));
    assert_eq!(
        state.verified_tip().map(|h| h.pow_kind()),
        Some(ProofKind::ZkPow)
    );
    assert_eq!(state.verified_tip().map(|h| h.parent()), Some(id_291));
    let h292 = match state.verified_tip() {
        Some(h) => h.clone(),
        None => panic!("expected verified tip #206,292"),
    };

    // NKS1 on_save -> on_load re-verifies a ZkPow tip page from untrusted raw bytes
    // and fails closed on a 1-bit tamper.
    let saved_zk_tip = ok_or_panic(state.on_save(), "on_save ZkPow tip");
    let restored_zk_tip = ok_or_panic(KernelState::on_load(&saved_zk_tip), "on_load ZkPow tip");
    assert_eq!(
        restored_zk_tip.verified_tip().map(|h| h.height()),
        Some(206_292)
    );
    assert_eq!(
        restored_zk_tip.verified_tip().map(|h| h.block_id()),
        Some(expected_206292_id)
    );
    assert_eq!(
        restored_zk_tip.verified_tip().map(|h| h.pow_kind()),
        Some(ProofKind::ZkPow)
    );
    let mut bad_saved = saved_zk_tip;
    let mid = bad_saved.len() / 2;
    bad_saved[mid] ^= 0x01;
    assert!(matches!(
        KernelState::on_load(&bad_saved),
        Err(SaveError::Verify(_))
    ));

    // Advance restored ZkPow tip to #206,293 (AiPow).
    let (state, id_293) = drive_header_tip(restored_zk_tip, 3, MAINNET_206293_AIPOW);
    assert_eq!(state.verified_tip().map(|h| h.height()), Some(206_293));
    assert_eq!(
        state.verified_tip().map(|h| h.pow_kind()),
        Some(ProofKind::AiPow)
    );
    assert_eq!(state.verified_tip().map(|h| h.parent()), Some(id_292));
    let h293 = match state.verified_tip() {
        Some(h) => h.clone(),
        None => panic!("expected verified tip #206,293"),
    };

    // 2. Build 3-block mixed NPK1 pack via nocket_core::reducer::pack_verified_pages
    //    (#206,291..=#206,293) and anchored 2-block pack (#206,292..=#206,293).
    let packed3 = ok_or_panic(
        pack_verified_pages(&[
            MAINNET_206291_AIPOW,
            MAINNET_206292_ZKPOW,
            MAINNET_206293_AIPOW,
        ]),
        "pack_verified_pages 3-block mixed chain",
    );
    assert_eq!(packed3.first_height, 206_291);
    assert_eq!(packed3.last_height, 206_293);
    assert_eq!(packed3.count, 3);
    assert_eq!(packed3.aipow_count, 2);
    assert_eq!(packed3.zkpow_count, 1);
    assert_eq!(packed3.tip_block_id, id_293);
    let pack3 = packed3.bytes;

    let p292 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206292_ZKPOW), "pow 206292");
    let p293 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206293_AIPOW), "pow 206293");
    let pack2 = ok_or_panic(
        encode_header_pack(&[(&h292, &p292), (&h293, &p293)]),
        "encode pack2",
    );

    // Unanchored 3-block mixed ProofPack on fresh kernel + NKS1 roundtrip.
    let fresh = KernelState::init(policy.clone(), SkewPolicy::default_policy());
    let (after_pack3, cards) = reduce(
        fresh,
        Event::ProofPack {
            request_id: RequestId(10),
            bytes: pack3.clone(),
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::ProofPackVerified {
            request_id: RequestId(10),
            first_height: 206_291,
            last_height: 206_293,
            ..
        }]
    ));
    assert_eq!(
        after_pack3.verified_tip().map(|h| h.block_id()),
        Some(id_293)
    );

    let saved_pack = ok_or_panic(after_pack3.on_save(), "on_save mixed pack");
    let restored_pack = ok_or_panic(KernelState::on_load(&saved_pack), "on_load mixed pack");
    assert_eq!(
        restored_pack.verified_tip().map(|h| h.height()),
        Some(206_293)
    );
    assert_eq!(
        restored_pack.verified_tip().map(|h| h.block_id()),
        Some(id_293)
    );

    // Anchored 2-block pack (#206,292 ZkPow -> #206,293 AiPow) extending cached #206,291 AiPow.
    let (anchored_after, cards) = reduce(
        anchored_state,
        Event::ProofPack {
            request_id: RequestId(12),
            bytes: pack2,
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::ProofPackVerified {
            request_id: RequestId(12),
            first_height: 206_292,
            last_height: 206_293,
            ..
        }]
    ));
    assert_eq!(
        anchored_after.verified_tip().map(|h| h.block_id()),
        Some(id_293)
    );

    // 3. Fail-closed rejection on tampered #206,292 ZkPow page (HeaderTip) and tampered mixed pack.
    let mut bad_page = MAINNET_206292_ZKPOW.to_vec();
    let mid = bad_page.len() / 2;
    bad_page[mid] ^= 0x01;
    let bad_tip_state = KernelState::init(policy.clone(), SkewPolicy::default_policy());
    let (bad_tip_state, _) = reduce(
        bad_tip_state,
        Event::StartHeaderTip {
            request_id: RequestId(20),
        },
    );
    let (bad_tip_state, _) = reduce(
        bad_tip_state,
        Event::VerifiedPage {
            request_id: RequestId(20),
            upstream: UpstreamId(0),
            bytes: bad_page.clone(),
        },
    );
    let (bad_tip_state, fail_cards) = reduce(
        bad_tip_state,
        Event::VerifiedPage {
            request_id: RequestId(20),
            upstream: UpstreamId(1),
            bytes: bad_page,
        },
    );
    assert!(matches!(
        fail_cards.as_slice(),
        [Card::HeaderTipResolved {
            request_id: RequestId(20),
            outcome: QuorumOutcome::QuorumNotMet(nm),
        }] if nm.ok_count == 0
            && nm
                .failures
                .iter()
                .all(|(_, f)| matches!(f, UpstreamFailure::Verify(_)))
    ));
    assert!(bad_tip_state.verified_tip().is_none());

    let mut bad_pack = pack3;
    let last = bad_pack.len() - 1;
    bad_pack[last] ^= 0x01;
    let fresh_bad = KernelState::init(policy, SkewPolicy::default_policy());
    let (fresh_bad, bad_cards) = reduce(
        fresh_bad,
        Event::ProofPack {
            request_id: RequestId(21),
            bytes: bad_pack,
        },
    );
    assert!(matches!(
        bad_cards.as_slice(),
        [Card::ProofPackRejected {
            request_id: RequestId(21),
            ..
        }]
    ));
    assert!(fresh_bad.verified_tip().is_none());
}
