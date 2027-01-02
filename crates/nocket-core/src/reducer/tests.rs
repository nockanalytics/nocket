use alloc::collections::BTreeMap;
use alloc::vec;

use nocket_pow::work::block_work;
use nocket_pow::{BigNum, Digest, ProofKind, Target, Work};

use super::reorg::{
    check_cache_boundary_consensus, plan_headers_against_cache, resolve_header_tip_round,
    CacheAction, CacheHeaderView, HeaderTipResolution,
};
use super::ReducerError;
use crate::quorum::{KofN, SkewPolicy, UpstreamId, UpstreamReply, VerifiedHeaderView};

#[derive(Clone, Debug, Eq, PartialEq)]
struct StubCacheHeader {
    height: u64,
    block_id: Digest,
    parent: Digest,
    timestamp: u64,
    epoch_counter: u64,
    target: Target,
    work: Work,
    pow_kind: ProofKind,
}

impl VerifiedHeaderView for StubCacheHeader {
    fn height(&self) -> u64 {
        self.height
    }
    fn block_id(&self) -> Digest {
        self.block_id
    }
    fn parent(&self) -> Digest {
        self.parent
    }
    fn accumulated_work(&self) -> &Work {
        &self.work
    }
}

impl CacheHeaderView for StubCacheHeader {
    fn timestamp(&self) -> u64 {
        self.timestamp
    }

    fn epoch_counter(&self) -> u64 {
        self.epoch_counter
    }

    fn target(&self) -> &Target {
        &self.target
    }

    fn pow_kind(&self) -> ProofKind {
        self.pow_kind
    }
}

fn d(n: u64) -> Digest {
    match Digest::from_belts([n, 0, 0, 0, 0]) {
        Ok(v) => v,
        Err(_) => panic!("valid digest"),
    }
}

fn valid_target() -> Target {
    // 2^224 target (well below AI_POW_MAX_CONSENSUS_TARGET = 2^232 - 1).
    let mut raw = [0u8; 29];
    raw[28] = 0x01;
    match BigNum::from_le_bytes(&raw) {
        Ok(b) => Target::new(b),
        Err(_) => panic!("valid target"),
    }
}

fn work_u8(v: u8) -> Work {
    match BigNum::from_le_bytes(&[v]) {
        Ok(b) => Work::new(b),
        Err(_) => panic!("valid work"),
    }
}

#[test]
fn check_headers_against_cache_refuses_disconnected_fake_work_conflict_and_non_monotonic() {
    let target = valid_target();
    let h500 = StubCacheHeader {
        height: 205_500,
        block_id: d(500),
        parent: d(499),
        timestamp: 9_223_372_093_650_000_000,
        epoch_counter: 500,
        target: target.clone(),
        work: work_u8(100),
        pow_kind: ProofKind::AiPow,
    };
    let mut cache = BTreeMap::new();
    cache.insert(205_500, h500.clone());

    // 1. Disconnected floating pack at 205_505 -> DisconnectedProofPack.
    let h505_floating = StubCacheHeader {
        height: 205_505,
        block_id: d(505),
        parent: d(504),
        timestamp: 9_223_372_093_650_001_000,
        epoch_counter: 505,
        target: target.clone(),
        work: work_u8(200),
        pow_kind: ProofKind::AiPow,
    };
    assert_eq!(
        plan_headers_against_cache(&cache, None, &[h505_floating], true),
        Err(ReducerError::DisconnectedProofPack)
    );
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.get(&205_500), Some(&h500));

    // 2. Adjacent 205_501 with matching parent but forged accumulated_work != prev + block_work.
    let expected_delta = match block_work(205_501, ProofKind::AiPow, &target) {
        Ok(delta) => delta,
        Err(_) => panic!("valid block_work"),
    };
    let exact_work = match h500.work.checked_add(&expected_delta) {
        Ok(w) => w,
        Err(_) => panic!("valid work sum"),
    };
    let forged_work = match exact_work.checked_add(&work_u8(1)) {
        Ok(w) => w,
        Err(_) => panic!("valid forged work"),
    };
    let h501_forged = StubCacheHeader {
        height: 205_501,
        block_id: d(501),
        parent: d(500),
        timestamp: 9_223_372_093_650_000_214,
        epoch_counter: 501,
        target: target.clone(),
        work: forged_work,
        pow_kind: ProofKind::AiPow,
    };
    assert_eq!(
        plan_headers_against_cache(&cache, None, &[h501_forged], true),
        Err(ReducerError::HeaderConflictWithVerifiedCache {
            height: 205_501,
            cached: d(500),
            incoming: d(501),
        })
    );
    // Exact AiPow work passes!
    let h501_exact = StubCacheHeader {
        height: 205_501,
        block_id: d(501),
        parent: d(500),
        timestamp: 9_223_372_093_650_000_214,
        epoch_counter: 501,
        target: target.clone(),
        work: exact_work.clone(),
        pow_kind: ProofKind::AiPow,
    };
    assert_eq!(
        plan_headers_against_cache(&cache, None, &[h501_exact], true),
        Ok(CacheAction::Merge)
    );

    // 2b. ZkPow header at 205_501 accepts block_work(ZkPow) and rejects block_work(AiPow).
    let zk_delta = match block_work(205_501, ProofKind::ZkPow, &target) {
        Ok(delta) => delta,
        Err(_) => panic!("valid zk block_work"),
    };
    assert_ne!(zk_delta, expected_delta);
    let zk_exact_work = match h500.work.checked_add(&zk_delta) {
        Ok(w) => w,
        Err(_) => panic!("valid zk work sum"),
    };
    let h501_zk_wrong_delta = StubCacheHeader {
        height: 205_501,
        block_id: d(502),
        parent: d(500),
        timestamp: 9_223_372_093_650_000_214,
        epoch_counter: 501,
        target: target.clone(),
        work: exact_work,
        pow_kind: ProofKind::ZkPow,
    };
    assert_eq!(
        plan_headers_against_cache(&cache, None, &[h501_zk_wrong_delta], true),
        Err(ReducerError::HeaderConflictWithVerifiedCache {
            height: 205_501,
            cached: d(500),
            incoming: d(502),
        })
    );
    let h501_zk_exact = StubCacheHeader {
        height: 205_501,
        block_id: d(502),
        parent: d(500),
        timestamp: 9_223_372_093_650_000_214,
        epoch_counter: 501,
        target: target.clone(),
        work: zk_exact_work,
        pow_kind: ProofKind::ZkPow,
    };
    assert_eq!(
        plan_headers_against_cache(&cache, None, &[h501_zk_exact], true),
        Ok(CacheAction::Merge)
    );

    // 3. Same-height conflict (block_id B vs cached A) refuses on BOTH ProofPack (true) and HeaderTip (false).
    let h500_conflict = StubCacheHeader {
        height: 205_500,
        block_id: d(999),
        parent: d(499),
        timestamp: 9_223_372_093_650_000_000,
        epoch_counter: 500,
        target: target.clone(),
        work: work_u8(100),
        pow_kind: ProofKind::AiPow,
    };
    for require_connected in [true, false] {
        assert_eq!(
            plan_headers_against_cache(
                &cache,
                None,
                core::slice::from_ref(&h500_conflict),
                require_connected
            ),
            Err(ReducerError::HeaderConflictWithVerifiedCache {
                height: 205_500,
                cached: d(500),
                incoming: d(999),
            })
        );
        assert_eq!(cache.get(&205_500).map(|h| h.block_id), Some(d(500)));
    }

    // 4. Non-adjacent work monotonicity: height 205_505 with work <= 100 refuses even with require_connected = false.
    let h505_low_work = StubCacheHeader {
        height: 205_505,
        block_id: d(505),
        parent: d(504),
        timestamp: 9_223_372_093_650_001_000,
        epoch_counter: 505,
        target,
        work: work_u8(100),
        pow_kind: ProofKind::AiPow,
    };
    assert_eq!(
        plan_headers_against_cache(&cache, None, &[h505_low_work], false),
        Err(ReducerError::HeaderConflictWithVerifiedCache {
            height: 205_505,
            cached: d(500),
            incoming: d(505),
        })
    );
}

#[test]
fn resolve_header_tip_round_2_of_3_same_height_conflict_diverges_and_cache_conflict_rejects() {
    let target = valid_target();
    let policy = match KofN::new(2, vec![UpstreamId(0), UpstreamId(1), UpstreamId(2)]) {
        Ok(p) => p,
        Err(_) => panic!("valid KofN"),
    };
    let h_a = StubCacheHeader {
        height: 205_500,
        block_id: d(500),
        parent: d(499),
        timestamp: 9_223_372_093_650_000_000,
        epoch_counter: 500,
        target: target.clone(),
        work: work_u8(100),
        pow_kind: ProofKind::AiPow,
    };
    let h_b = StubCacheHeader {
        height: 205_500,
        block_id: d(777),
        parent: d(499),
        timestamp: 9_223_372_093_650_000_000,
        epoch_counter: 500,
        target,
        work: work_u8(100),
        pow_kind: ProofKind::AiPow,
    };

    // 2-of-3: two agreeing valid headers + 3rd conflicting same-height valid header -> Conflict (Divergence).
    let empty_cache: BTreeMap<u64, StubCacheHeader> = BTreeMap::new();
    let res = resolve_header_tip_round(
        &empty_cache,
        None,
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(h_a.clone()),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(h_a.clone()),
            },
            UpstreamReply {
                upstream: UpstreamId(2),
                outcome: Ok(h_b.clone()),
            },
        ],
        &policy,
        SkewPolicy::default_policy(),
        false,
    );
    assert_eq!(
        res,
        HeaderTipResolution::Conflict {
            height: 205_500,
            left: (UpstreamId(0), h_a.clone()),
            right: (UpstreamId(2), h_b.clone()),
        }
    );

    // Cache already has h_a; 2-of-3 quorum on conflicting h_b -> CacheRejected, cache stays h_a.
    let mut cache = BTreeMap::new();
    cache.insert(205_500, h_a);
    let res_cached = resolve_header_tip_round(
        &cache,
        None,
        &[
            UpstreamReply {
                upstream: UpstreamId(0),
                outcome: Ok(h_b.clone()),
            },
            UpstreamReply {
                upstream: UpstreamId(1),
                outcome: Ok(h_b.clone()),
            },
        ],
        &policy,
        SkewPolicy::default_policy(),
        false,
    );
    assert_eq!(
        res_cached,
        HeaderTipResolution::CacheRejected(ReducerError::HeaderConflictWithVerifiedCache {
            height: 205_500,
            cached: d(500),
            incoming: d(777),
        })
    );
    assert_eq!(cache.get(&205_500).map(|h| h.block_id), Some(d(500)));
}

#[test]
fn pack_verified_pages_error_matrix_and_pre_stark_size_boundary() {
    use super::reorg::pack_verified_pages_with_limit;
    use super::{
        pack_verified_pages, PackPagesError, VerifyError, MAX_HEADERS_PER_PACK,
        MAX_VERIFY_PAGE_BYTES,
    };

    const MAINNET_206292_ZKPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");

    // 1. Empty input -> EmptyInput.
    assert_eq!(pack_verified_pages(&[]), Err(PackPagesError::EmptyInput));

    // 2. Over MAX_HEADERS_PER_PACK -> TooManyPages before touching nocket-pow.
    let tiny: &[u8] = &[0u8];
    let too_many = vec![tiny; MAX_HEADERS_PER_PACK + 1];
    assert_eq!(
        pack_verified_pages(&too_many),
        Err(PackPagesError::TooManyPages)
    );

    // 3. Over MAX_VERIFY_PAGE_BYTES -> PageTooLarge before touching nocket-pow.
    let oversized = vec![0u8; MAX_VERIFY_PAGE_BYTES + 1];
    assert_eq!(
        pack_verified_pages(&[oversized.as_slice()]),
        Err(PackPagesError::PageTooLarge)
    );

    // 4. Valid ZkPow V5 (#206,292) succeeds and falsifies exact len - 1 vs len PackTooLarge boundary.
    let packed = match pack_verified_pages(&[MAINNET_206292_ZKPOW]) {
        Ok(p) => p,
        Err(e) => panic!("pack_verified_pages 206292 failed: {e}"),
    };
    assert_eq!(packed.first_height, 206_292);
    assert_eq!(packed.last_height, 206_292);
    assert_eq!(packed.count, 1);
    assert_eq!(packed.aipow_count, 0);
    assert_eq!(packed.zkpow_count, 1);
    assert_eq!(
        pack_verified_pages_with_limit(&[MAINNET_206292_ZKPOW], packed.bytes.len() - 1),
        Err(PackPagesError::PackTooLarge)
    );
    assert_eq!(
        pack_verified_pages_with_limit(&[MAINNET_206292_ZKPOW], packed.bytes.len()),
        Ok(packed.clone())
    );

    // 5. TC-08: STARK-failing #206,292 page returns Verify(MerkleVerificationFailed) at full
    //    ceiling and PackTooLarge (Pass 3 before Pass 4) when max_pack_bytes < encoded len.
    const ZKPOW_206292_STARK_MUTATION_OFFSET: usize = 1_000;
    let mut stark_failing_292 = MAINNET_206292_ZKPOW.to_vec();
    stark_failing_292[ZKPOW_206292_STARK_MUTATION_OFFSET] ^= 0x01;
    let stark_err = pack_verified_pages(&[&stark_failing_292]);
    assert!(
        matches!(
            stark_err,
            Err(PackPagesError::Verify(
                VerifyError::ZkFriVerificationFailed
                    | VerifyError::MerkleVerificationFailed
                    | VerifyError::ZkDeepVerificationFailed
                    | VerifyError::ZkCompositionMismatch
                    | VerifyError::ZkLinkingMismatch
            ))
        ),
        "pinned mutation offset must reach STARK/FRI verification, got {stark_err:?}"
    );
    // Any limit strictly below the single-block encoded length (packed.bytes.len() / 2 is well
    // below even 1-byte jam-length variance) MUST fail in Pass 3 with PackTooLarge, not Verify.
    assert_eq!(
        pack_verified_pages_with_limit(&[&stark_failing_292], packed.bytes.len() / 2),
        Err(PackPagesError::PackTooLarge)
    );
}

#[test]
fn plan_pack_verification_computes_verify_from_index_and_fails_closed() {
    use super::{
        concat_header_packs, pack_verified_pages, reduce, Event, KernelState, PackPlanError,
        ReducerError, RequestId, MAX_PROOF_PACK_BYTES,
    };

    const MAINNET_147499_ZKPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_zkpow_147499.jam");
    const MAINNET_206291_AIPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
    const MAINNET_206292_ZKPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
    const MAINNET_206293_AIPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

    let p_v3 = pack_verified_pages(&[MAINNET_147499_ZKPOW])
        .ok()
        .unwrap_or_else(|| panic!("pack 147499"));
    let p_291 = pack_verified_pages(&[MAINNET_206291_AIPOW])
        .ok()
        .unwrap_or_else(|| panic!("pack 206291"));
    let p_292 = pack_verified_pages(&[MAINNET_206292_ZKPOW])
        .ok()
        .unwrap_or_else(|| panic!("pack 206292"));
    let p_293 = pack_verified_pages(&[MAINNET_206293_AIPOW])
        .ok()
        .unwrap_or_else(|| panic!("pack 206293"));
    let pack3 = concat_header_packs(&[&p_291.bytes, &p_292.bytes, &p_293.bytes])
        .ok()
        .unwrap_or_else(|| panic!("concat pack3"));

    let kofn = KofN::new(1, vec![UpstreamId(0)])
        .ok()
        .unwrap_or_else(|| panic!("kofn"));
    let empty = KernelState::init(kofn, SkewPolicy::default_policy());

    // 1. Cold start plans all 3 entries starting at index 0 and frames exact singletons.
    let cold_plan = empty
        .plan_pack_verification(RequestId(1), pack3.bytes.clone())
        .ok()
        .unwrap_or_else(|| panic!("cold plan"));
    assert_eq!(cold_plan.first_height(), 206_291);
    assert_eq!(cold_plan.last_height(), 206_293);
    assert_eq!(cold_plan.verify_from_index(), 0);
    assert_eq!(cold_plan.entries().len(), 3);
    assert_eq!(cold_plan.entry_pack(0), Ok(p_291.bytes.clone()));
    assert_eq!(cold_plan.entry_pack(1), Ok(p_292.bytes.clone()));
    assert_eq!(cold_plan.entry_pack(2), Ok(p_293.bytes.clone()));
    assert!(cold_plan.entry_pack(3).is_err());

    // 2. With #206,291 verified in cache, overlapping pack3 (#206,291..=#206,293) skips index 0.
    let (state_291, _) = reduce(
        empty,
        Event::ProofPack {
            request_id: RequestId(2),
            bytes: p_291.bytes.clone(),
        },
    );
    let overlap_plan = state_291
        .plan_pack_verification(RequestId(3), pack3.bytes.clone())
        .ok()
        .unwrap_or_else(|| panic!("overlap plan"));
    assert_eq!(overlap_plan.verify_from_index(), 1);
    assert_eq!(overlap_plan.entries()[1].height, 206_292);

    // 2b. Non-advancing multi-block pack ending at current tip verifies from index 0 (no silent skip).
    let (state_293, _) = reduce(
        state_291.clone(),
        Event::ProofPack {
            request_id: RequestId(20),
            bytes: pack3.bytes.clone(),
        },
    );
    let non_advancing_plan = state_293
        .plan_pack_verification(RequestId(21), pack3.bytes.clone())
        .ok()
        .unwrap_or_else(|| panic!("non-advancing plan"));
    assert_eq!(non_advancing_plan.verify_from_index(), 0);

    // 3. Disconnected pack (#147,499) fails closed with DisconnectedProofPack before STARKs.
    assert_eq!(
        state_291.plan_pack_verification(RequestId(4), p_v3.bytes),
        Err(PackPlanError::Reducer(ReducerError::DisconnectedProofPack))
    );

    // 4. Oversized pack fails closed with PayloadTooLarge before parsing.
    assert_eq!(
        state_291.plan_pack_verification(RequestId(5), vec![0u8; MAX_PROOF_PACK_BYTES + 1]),
        Err(PackPlanError::Reducer(ReducerError::PayloadTooLarge))
    );

    // 5. Same-height differing block_id at #206,291 fails closed with HeaderConflictWithVerifiedCache.
    let mut conflicting = pack3.bytes;
    // Entry 0 declared_block_id starts at offset 8 (header) + 4 (version) = 12.
    conflicting[12] ^= 0x01;
    // Entry 1 parent must match entry 0's mutated block_id so Pass 2 internal continuity passes
    // and cache-conflict check fires directly.
    let entry1_parent_off = 8 + (p_291.bytes.len() - 8) + 4 + 40;
    conflicting[entry1_parent_off] ^= 0x01;
    assert!(matches!(
        state_291.plan_pack_verification(RequestId(6), conflicting),
        Err(PackPlanError::Reducer(
            ReducerError::HeaderConflictWithVerifiedCache {
                height: 206_291,
                ..
            }
        ))
    ));
}

#[test]
fn checkpoint_splice_overflow_and_short_anchor_pack_fail_closed_on_save() {
    use super::{
        pack_verified_pages, reduce, update_checkpoint_anchor_proof_pack, Event, KernelState,
        RequestId, SaveError, TipProofBytes,
    };
    use crate::checkpoint::{Checkpoint, CheckpointAnchor, CheckpointProof, Network};
    use nocket_pow::verify_page;

    const MAINNET_206291_AIPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
    const MAINNET_206292_ZKPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
    const MAINNET_206293_AIPOW: &[u8] =
        include_bytes!("../../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

    let h_291 = verify_page(MAINNET_206291_AIPOW)
        .ok()
        .unwrap_or_else(|| panic!("verify 206291"));
    let anchor = CheckpointAnchor::from_header(Network::Mainnet, &h_291, None)
        .ok()
        .unwrap_or_else(|| panic!("anchor 206291"));
    let cp_291 = Checkpoint::new(anchor, CheckpointProof::Pinned);

    let pack_291_292 = pack_verified_pages(&[MAINNET_206291_AIPOW, MAINNET_206292_ZKPOW])
        .ok()
        .unwrap_or_else(|| panic!("pack 291..=292"));
    let pack_293 = pack_verified_pages(&[MAINNET_206293_AIPOW])
        .ok()
        .unwrap_or_else(|| panic!("pack 293"));

    let kofn = KofN::new(1, vec![UpstreamId(0)])
        .ok()
        .unwrap_or_else(|| panic!("kofn"));
    let state =
        KernelState::init_with_checkpoint(kofn, SkewPolicy::default_policy(), cp_291.clone())
            .ok()
            .unwrap_or_else(|| panic!("init_with_checkpoint"));

    // Verify [206291, 206292] then [206293] so cache holds all 3 headers and tip is 206293.
    let (state, _) = reduce(
        state,
        Event::ProofPack {
            request_id: RequestId(1),
            bytes: pack_291_292.bytes.clone(),
        },
    );
    let (mut state_overflow, _) = reduce(
        state.clone(),
        Event::ProofPack {
            request_id: RequestId(2),
            bytes: pack_293.bytes.clone(),
        },
    );
    assert_eq!(
        state_overflow.verified_tip().map(|h| h.height()),
        Some(206_293)
    );

    // (1) TC-04: splice ceiling strictly below combined size clears anchor_proof -> AnchorTooLarge.
    let mut anchor_slot = Some(TipProofBytes::Pack {
        tip_height: 206_292,
        tip_block_id: pack_291_292.tip_block_id,
        bytes: pack_291_292.bytes.clone(),
    });
    let tight_limit = pack_291_292.bytes.len() + 1;
    update_checkpoint_anchor_proof_pack(
        &mut anchor_slot,
        &cp_291,
        206_293,
        206_293,
        pack_293.tip_block_id,
        None,
        pack_293.bytes.clone(),
        tight_limit,
    );
    assert_eq!(anchor_slot, None);
    state_overflow.anchor_proof = anchor_slot;
    assert_eq!(state_overflow.on_save(), Err(SaveError::AnchorTooLarge));

    // (2) TC-10: planting a shorter Some(Pack) ([206291, 206292]) against a 3-header cache
    //     (tip #206,293) MUST ALSO fail closed with SaveError::AnchorTooLarge.
    state_overflow.anchor_proof = Some(TipProofBytes::Pack {
        tip_height: 206_292,
        tip_block_id: pack_291_292.tip_block_id,
        bytes: pack_291_292.bytes.clone(),
    });
    assert_eq!(state_overflow.on_save(), Err(SaveError::AnchorTooLarge));

    // (3) Same-height differing tip_block_id on anchor_proof also fails closed with AnchorTooLarge.
    state_overflow.anchor_proof = Some(TipProofBytes::Pack {
        tip_height: 206_293,
        tip_block_id: pack_291_292.tip_block_id,
        bytes: pack_291_292.bytes,
    });
    assert_eq!(state_overflow.on_save(), Err(SaveError::AnchorTooLarge));
}

#[test]
fn validate_filter_batch_for_range_enforces_checkpoint_filter_anchor() {
    use super::validate_filter_batch_for_range;
    use crate::checkpoint::{Checkpoint, CheckpointAnchor, CheckpointProof, FilterAnchor, Network};
    use crate::filter::{
        compute_filter_header_chain, encode_filter_batch, BlockFilter, FilterError, FilterHeader,
    };
    use crate::rpc::Identity;

    let target = valid_target();
    let h_59 = StubCacheHeader {
        height: 40_959,
        block_id: d(59),
        parent: d(58),
        timestamp: 9_223_372_093_600_000_000,
        epoch_counter: 59,
        target: target.clone(),
        work: work_u8(59),
        pow_kind: ProofKind::AiPow,
    };
    let h_60 = StubCacheHeader {
        height: 40_960,
        block_id: d(60),
        parent: d(59),
        timestamp: 9_223_372_093_600_000_150,
        epoch_counter: 60,
        target: target.clone(),
        work: work_u8(60),
        pow_kind: ProofKind::AiPow,
    };
    let h_61 = StubCacheHeader {
        height: 40_961,
        block_id: d(61),
        parent: d(60),
        timestamp: 9_223_372_093_600_000_300,
        epoch_counter: 61,
        target: target.clone(),
        work: work_u8(61),
        pow_kind: ProofKind::AiPow,
    };
    let h_62 = StubCacheHeader {
        height: 40_962,
        block_id: d(62),
        parent: d(61),
        timestamp: 9_223_372_093_600_000_450,
        epoch_counter: 62,
        target: target.clone(),
        work: work_u8(62),
        pow_kind: ProofKind::AiPow,
    };
    let mut cache = BTreeMap::new();
    cache.insert(40_959, h_59);
    cache.insert(40_960, h_60);
    cache.insert(40_961, h_61);
    cache.insert(40_962, h_62);

    let f_59 = BlockFilter::encode(40_959, d(59), &[Identity::FirstName(d(100))])
        .ok()
        .unwrap_or_else(|| panic!("f_59"));
    let f_60 = BlockFilter::encode(40_960, d(60), &[Identity::FirstName(d(101))])
        .ok()
        .unwrap_or_else(|| panic!("f_60"));
    let f_61 = BlockFilter::encode(40_961, d(61), &[Identity::FirstName(d(102))])
        .ok()
        .unwrap_or_else(|| panic!("f_61"));
    let f_62 = BlockFilter::encode(40_962, d(62), &[Identity::FirstName(d(103))])
        .ok()
        .unwrap_or_else(|| panic!("f_62"));

    let fh_61 =
        compute_filter_header_chain(FilterHeader::GENESIS_PREV, &[f_60.clone(), f_61.clone()])
            .ok()
            .unwrap_or_else(|| panic!("fh_61"));
    let fa = FilterAnchor::new(40_960, fh_61)
        .ok()
        .unwrap_or_else(|| panic!("fa"));
    let anchor = CheckpointAnchor::new(
        Network::Mainnet,
        40_961,
        d(61),
        d(60),
        170_141_183_460_469_231,
        1,
        target,
        work_u8(61),
        Some(fa),
    )
    .ok()
    .unwrap_or_else(|| panic!("anchor"));
    let cp = Checkpoint::new(anchor, CheckpointProof::Pinned);

    // 1. Included at fa.first_height [40960..=40962] passes.
    let batch_inc = encode_filter_batch(&[f_60.clone(), f_61.clone(), f_62.clone()])
        .ok()
        .unwrap_or_else(|| panic!("encode inc"));
    assert!(validate_filter_batch_for_range(&cache, Some(&cp), 40_960, 40_962, &batch_inc).is_ok());

    // 2. Tampered filter inside [40960..=40961] fails with FilterHeaderMismatch.
    let f_60_tampered = BlockFilter::encode(40_960, d(60), &[Identity::FirstName(d(999))])
        .ok()
        .unwrap_or_else(|| panic!("f_60 tampered"));
    let expected_tampered = compute_filter_header_chain(
        FilterHeader::GENESIS_PREV,
        &[f_60_tampered.clone(), f_61.clone()],
    )
    .ok()
    .unwrap_or_else(|| panic!("tampered fh"));
    let batch_tampered = encode_filter_batch(&[f_60_tampered, f_61.clone()])
        .ok()
        .unwrap_or_else(|| panic!("encode tampered"));
    assert_eq!(
        validate_filter_batch_for_range(&cache, Some(&cp), 40_960, 40_961, &batch_tampered),
        Err(FilterError::FilterHeaderMismatch {
            expected: fh_61,
            observed: expected_tampered,
        })
    );

    // 3. first_h < fa.first_height ([40959..=40961]) fails with RangeMismatch.
    let batch_before = encode_filter_batch(&[f_59, f_60, f_61.clone()])
        .ok()
        .unwrap_or_else(|| panic!("encode before"));
    assert_eq!(
        validate_filter_batch_for_range(&cache, Some(&cp), 40_959, 40_961, &batch_before),
        Err(FilterError::RangeMismatch {
            expected_from: 40_960,
            expected_to: 40_961,
            observed_from: 40_959,
            observed_to: 40_961,
        })
    );

    // 4. Extended [40962] and mid-epoch [40961..=40962] (UncheckedWithoutPrev) pass.
    let batch_ext = encode_filter_batch(core::slice::from_ref(&f_62))
        .ok()
        .unwrap_or_else(|| panic!("encode ext"));
    assert!(validate_filter_batch_for_range(&cache, Some(&cp), 40_962, 40_962, &batch_ext).is_ok());
    let batch_mid = encode_filter_batch(&[f_61, f_62])
        .ok()
        .unwrap_or_else(|| panic!("encode mid"));
    assert!(validate_filter_batch_for_range(&cache, Some(&cp), 40_961, 40_962, &batch_mid).is_ok());
}

#[test]
fn heaviest_work_reorg_planner_boundary_consensus_and_non_adjacent_quorum_divergence() {
    use crate::checkpoint::{Checkpoint, CheckpointAnchor, CheckpointProof, Network};
    use crate::quorum::{evaluate_header_quorum, HeaderQuorumInner};
    use nocket_pow::work::URBIT_DA_UNIX_EPOCH_SECONDS;
    use nocket_pow::VerifyError;

    fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{msg}: {e:?}"),
        }
    }

    let target = valid_target();
    let delta = ok(block_work(205_501, ProofKind::AiPow, &target), "delta");
    let base_ts = URBIT_DA_UNIX_EPOCH_SECONDS + 1_790_000_000;

    let h500 = StubCacheHeader {
        height: 205_500,
        block_id: d(500),
        parent: d(499),
        timestamp: base_ts,
        epoch_counter: 500,
        target: target.clone(),
        work: work_u8(100),
        pow_kind: ProofKind::AiPow,
    };
    let w501 = ok(h500.work.checked_add(&delta), "w501");
    let h501_a = StubCacheHeader {
        height: 205_501,
        block_id: d(501),
        parent: d(500),
        timestamp: base_ts + 214,
        epoch_counter: 501,
        target: target.clone(),
        work: w501.clone(),
        pow_kind: ProofKind::AiPow,
    };
    let h501_b = StubCacheHeader {
        height: 205_501,
        block_id: d(1501),
        parent: d(500),
        timestamp: base_ts + 214,
        epoch_counter: 501,
        target: target.clone(),
        work: w501.clone(),
        pow_kind: ProofKind::AiPow,
    };
    let w502 = ok(w501.checked_add(&delta), "w502");
    let h502_b = StubCacheHeader {
        height: 205_502,
        block_id: d(1502),
        parent: d(1501),
        timestamp: base_ts + 428,
        epoch_counter: 502,
        target: target.clone(),
        work: w502,
        pow_kind: ProofKind::AiPow,
    };

    let mut cache = BTreeMap::new();
    cache.insert(205_500, h500.clone());
    cache.insert(205_501, h501_a.clone());

    // 1. Equal-work competing 1-block fork at #205,501 is REJECTED (not strictly heavier).
    assert_eq!(
        plan_headers_against_cache(&cache, None, core::slice::from_ref(&h501_b), true),
        Err(ReducerError::HeaderConflictWithVerifiedCache {
            height: 205_501,
            cached: d(501),
            incoming: d(1501),
        })
    );

    // 2. Strictly heavier 2-block competing fork [501_b, 502_b] -> Reorg { fork_height: 205_500 }.
    let action = plan_headers_against_cache(&cache, None, &[h501_b.clone(), h502_b.clone()], true);
    assert_eq!(
        action,
        Ok(CacheAction::Reorg {
            fork_height: 205_500
        })
    );
    assert_eq!(
        check_cache_boundary_consensus(
            &cache,
            None,
            &[h501_b.clone(), h502_b.clone()],
            CacheAction::Reorg {
                fork_height: 205_500
            },
        ),
        Ok(())
    );

    // 3. Rolling-tail competing fork starting BELOW cache's lowest height ([499, 500, 501_b, 502_b])
    //    still discovers fork_height = 205_500!
    let h499 = StubCacheHeader {
        height: 205_499,
        block_id: d(499),
        parent: d(498),
        timestamp: base_ts - 214,
        epoch_counter: 499,
        target: target.clone(),
        work: work_u8(50),
        pow_kind: ProofKind::AiPow,
    };
    let mut cache_500_501 = BTreeMap::new();
    let h500_linked = StubCacheHeader {
        work: ok(h499.work.checked_add(&delta), "w500"),
        ..h500.clone()
    };
    let h501_a_linked = StubCacheHeader {
        work: ok(h500_linked.work.checked_add(&delta), "w501a"),
        ..h501_a.clone()
    };
    let h501_b_linked = StubCacheHeader {
        work: ok(h500_linked.work.checked_add(&delta), "w501b"),
        ..h501_b.clone()
    };
    let h502_b_linked = StubCacheHeader {
        work: ok(h501_b_linked.work.checked_add(&delta), "w502b"),
        ..h502_b.clone()
    };
    cache_500_501.insert(205_500, h500_linked.clone());
    cache_500_501.insert(205_501, h501_a_linked);
    assert_eq!(
        plan_headers_against_cache(
            &cache_500_501,
            None,
            &[h499, h500_linked, h501_b_linked, h502_b_linked],
            true,
        ),
        Ok(CacheAction::Reorg {
            fork_height: 205_500
        })
    );

    // 4. Checkpoint finality guard: checkpoint pinned at #205,501 blocks reorg at fork_height=205_500!
    let cp_501 = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                205_501,
                h501_a.block_id,
                h501_a.parent,
                h501_a.timestamp,
                h501_a.epoch_counter,
                h501_a.target.clone(),
                h501_a.work.clone(),
                None,
            ),
            "cp_501",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        plan_headers_against_cache(
            &cache,
            Some(&cp_501),
            &[h501_b.clone(), h502_b.clone()],
            true,
        ),
        Err(ReducerError::HeaderConflictWithVerifiedCache {
            height: 205_501,
            cached: d(501),
            incoming: d(1501),
        })
    );

    // 5. Cold checkpoint-extended cache (cache has only {501_a}, cp is at 500) + competing fork
    //    [501_b, 502_b] extending cp at 500 -> Reorg { fork_height: 205_500 }!
    let cp_500 = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                205_500,
                h500.block_id,
                h500.parent,
                h500.timestamp,
                h500.epoch_counter,
                h500.target.clone(),
                h500.work.clone(),
                None,
            ),
            "cp_500",
        ),
        CheckpointProof::Pinned,
    );
    let mut cold_ext_cache = BTreeMap::new();
    cold_ext_cache.insert(205_501, h501_a);
    assert_eq!(
        plan_headers_against_cache(&cold_ext_cache, Some(&cp_500), &[h501_b, h502_b], true),
        Ok(CacheAction::Reorg {
            fork_height: 205_500
        })
    );

    // 6. Boundary consensus on Reorg enforces MTP-11 across cached ancestors <= fork_height.
    let mut deep_cache = BTreeMap::new();
    let mut prev_w = work_u8(10);
    for i in 0..=11u64 {
        let h_i = 205_490 + i;
        prev_w = ok(prev_w.checked_add(&delta), "w_i");
        deep_cache.insert(
            h_i,
            StubCacheHeader {
                height: h_i,
                block_id: d(490 + i),
                parent: d(489 + i),
                timestamp: base_ts + i * 214,
                epoch_counter: 490 + i,
                target: target.clone(),
                work: prev_w.clone(),
                pow_kind: ProofKind::AiPow,
            },
        );
    }
    let fork_h = 205_500u64;
    let fork_w = deep_cache[&fork_h].work.clone();
    let bad_ts_501 = StubCacheHeader {
        height: 205_501,
        block_id: d(9501),
        parent: d(500),
        timestamp: base_ts,
        epoch_counter: 501,
        target: target.clone(),
        work: ok(fork_w.checked_add(&delta), "w1"),
        pow_kind: ProofKind::AiPow,
    };
    let bad_ts_502 = StubCacheHeader {
        height: 205_502,
        block_id: d(9502),
        parent: d(9501),
        timestamp: base_ts + 12 * 214,
        epoch_counter: 502,
        target: target.clone(),
        work: ok(bad_ts_501.work.checked_add(&delta), "w2"),
        pow_kind: ProofKind::AiPow,
    };
    assert_eq!(
        check_cache_boundary_consensus(
            &deep_cache,
            None,
            &[bad_ts_501, bad_ts_502],
            CacheAction::Reorg {
                fork_height: fork_h
            },
        ),
        Err(VerifyError::TimestampBelowMedian)
    );

    // 7. Non-adjacent accumulated-work monotonicity in evaluate_header_quorum (`quorum.rs`):
    let policy = ok(KofN::new(2, vec![UpstreamId(0), UpstreamId(1)]), "kofn");
    let h_lo = StubCacheHeader {
        height: 205_500,
        block_id: d(500),
        parent: d(499),
        timestamp: base_ts,
        epoch_counter: 500,
        target: target.clone(),
        work: work_u8(200),
        pow_kind: ProofKind::AiPow,
    };
    let h_hi_low_work = StubCacheHeader {
        height: 205_505,
        block_id: d(505),
        parent: d(504),
        timestamp: base_ts + 1000,
        epoch_counter: 505,
        target,
        work: work_u8(150),
        pow_kind: ProofKind::AiPow,
    };
    assert_eq!(
        evaluate_header_quorum(
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(h_lo.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(h_hi_low_work.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        ),
        HeaderQuorumInner::Conflict {
            height: 205_505,
            left: (UpstreamId(0), h_lo),
            right: (UpstreamId(1), h_hi_low_work),
        }
    );
}
