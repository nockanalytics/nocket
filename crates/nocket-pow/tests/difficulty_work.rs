use nocket_pow::work::{
    block_work, effective_jackpot_threshold, hash_le_target, AI_POW_MAX_CONSENSUS_TARGET,
    MAX_TIP5_ATOM,
};
use nocket_pow::{
    epoch_for_height, BigNum, Digest, ProofKind, ProofVersion, Target, VerifyError, Work,
    AI_POW_ACTIVATION_HEIGHT, EPOCH_TABLE, PROOF_VERSION_1_START, PROOF_VERSION_2_START,
    PROOF_VERSION_3_START, ZK_POW_V5_PHASE,
};

#[test]
fn bignum_mold_refuses_non_canonical_encodings() {
    // Empty slice refused
    assert_eq!(
        BigNum::from_le_bytes(&[]),
        Err(VerifyError::NonCanonicalBigNum)
    );
    // Trailing zero byte on multi-byte slice (most-significant zero in LE) refused
    assert_eq!(
        BigNum::from_le_bytes(&[1, 0]),
        Err(VerifyError::NonCanonicalBigNum)
    );
    assert_eq!(
        BigNum::from_le_bytes(&[0, 0]),
        Err(VerifyError::NonCanonicalBigNum)
    );
    // Overlong (> 64 bytes) refused
    let too_long = [0xffu8; 65];
    assert_eq!(
        BigNum::from_le_bytes(&too_long),
        Err(VerifyError::NonCanonicalBigNum)
    );

    // Canonical zero [0x00] and 64-byte max accepted
    assert!(BigNum::from_le_bytes(&[0]).is_ok());
    assert!(BigNum::from_le_bytes(&[0xffu8; 64]).is_ok());

    // Exact numeric ordering (not byte lexicographical)
    let a = BigNum::from_le_bytes(&[0xff]).ok();
    let b = BigNum::from_le_bytes(&[0x00, 0x01]).ok();
    assert!(a < b);
}

#[test]
fn target_ceiling_and_threshold_overflow_fail_closed() {
    // AI_POW_MAX_CONSENSUS_TARGET = 2^232 - 1 (29 bytes of 0xff) is accepted
    let max_bn = BigNum::from_le_bytes(&[0xffu8; 29]);
    let Ok(max_bn) = max_bn else {
        panic!("29 bytes of 0xff must be canonical");
    };
    let max_target = Target::new(max_bn);
    assert_eq!(
        max_target.to_ai_pow_u256_le(),
        Ok(AI_POW_MAX_CONSENSUS_TARGET)
    );

    // At F_max = 2^24, max_target * F_max fits in u256 without overflow
    let scaled_max = effective_jackpot_threshold(&AI_POW_MAX_CONSENSUS_TARGET, 1u128 << 24);
    assert!(scaled_max.is_ok());

    // 2^232 (one above max) is refused with TargetAboveMax
    let mut above_max = [0u8; 30];
    above_max[29] = 1;
    let Ok(above_bn) = BigNum::from_le_bytes(&above_max) else {
        panic!("2^232 is canonical bignum");
    };
    assert_eq!(
        Target::new(above_bn).to_ai_pow_u256_le(),
        Err(VerifyError::TargetAboveMax)
    );

    // Threshold multiplication overflow returns ThresholdOverflow
    let mut raw_above = [0u8; 32];
    raw_above[29] = 1; // 2^232
    assert_eq!(
        effective_jackpot_threshold(&raw_above, 1u128 << 24),
        Err(VerifyError::ThresholdOverflow)
    );
}

#[test]
fn hash_le_target_boundary_accepts_equality_and_rejects_plus_one() {
    let mut threshold = [0u8; 32];
    threshold[0] = 0x10;
    threshold[31] = 0x05;

    assert!(hash_le_target(&threshold, &threshold));

    let mut above = threshold;
    above[0] = 0x11;
    assert!(!hash_le_target(&above, &threshold));

    let mut below = threshold;
    below[0] = 0x0f;
    assert!(hash_le_target(&below, &threshold));
}

#[test]
fn epoch_table_drives_work_transitions_at_exact_boundary_heights() {
    // Use a fixed small target (2^160) so floor(2^256 / (rate * (T + 1))) differs sharply per epoch.
    let mut target_bytes = [0u8; 21];
    target_bytes[20] = 1;
    let Ok(bn) = BigNum::from_le_bytes(&target_bytes) else {
        panic!("canonical 2^160");
    };
    let target = Target::new(bn);

    assert_eq!(EPOCH_TABLE.len(), 4);
    for pair in EPOCH_TABLE.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        assert!(prev.height_lo < next.height_lo);

        let before = epoch_for_height(next.height_lo - 1);
        let at = epoch_for_height(next.height_lo);
        assert_eq!(before, prev);
        assert_eq!(at, next);

        let w_before = block_work(next.height_lo - 1, ProofKind::AiPow, &target);
        let w_at = block_work(next.height_lo, ProofKind::AiPow, &target);
        assert!(w_before.is_ok());
        assert!(w_at.is_ok());
        if prev.rules.exchange_rate != next.rules.exchange_rate {
            assert_ne!(w_before, w_at);
        } else {
            assert_eq!(w_before, w_at);
        }
    }
}

#[test]
fn zk_block_work_block_work_dispatch_and_digest_to_bignum() {
    let Ok(max_bn) = BigNum::from_le_bytes(&MAX_TIP5_ATOM) else {
        panic!("MAX_TIP5_ATOM must be canonical");
    };
    // target == MAX_TIP5_ATOM -> Work == 1
    let Ok(one_bn) = BigNum::from_le_bytes(&[1]) else {
        panic!("canonical 1");
    };
    assert_eq!(
        block_work(
            ZK_POW_V5_PHASE,
            ProofKind::ZkPow,
            &Target::new(max_bn.clone())
        ),
        Ok(Work::new(one_bn))
    );

    // target == 0 -> TargetIsZero (both ZkPow and AiPow refuse zero target)
    let Ok(zero_bn) = BigNum::from_le_bytes(&[0]) else {
        panic!("canonical 0");
    };
    assert_eq!(
        block_work(
            ZK_POW_V5_PHASE,
            ProofKind::ZkPow,
            &Target::new(zero_bn.clone())
        ),
        Err(VerifyError::TargetIsZero)
    );
    assert_eq!(
        block_work(ZK_POW_V5_PHASE, ProofKind::AiPow, &Target::new(zero_bn)),
        Err(VerifyError::TargetIsZero)
    );

    // target > MAX_TIP5_ATOM -> TargetAboveMax
    let mut above = [0u8; 41];
    above[..40].copy_from_slice(&MAX_TIP5_ATOM);
    above[40] = 1;
    let Ok(above_bn) = BigNum::from_le_bytes(&above) else {
        panic!("canonical above max");
    };
    assert_eq!(
        block_work(ZK_POW_V5_PHASE, ProofKind::ZkPow, &Target::new(above_bn)),
        Err(VerifyError::TargetAboveMax)
    );

    // block_work before AI_POW_ACTIVATION_HEIGHT dispatches to zk work even if tagged AiPow;
    // at AI_POW_ACTIVATION_HEIGHT, AiPow and ZkPow produce distinct work credits.
    let mut t_bytes = [0u8; 21];
    t_bytes[20] = 1;
    let Ok(t_bn) = BigNum::from_le_bytes(&t_bytes) else {
        panic!("canonical 2^160");
    };
    let target = Target::new(t_bn);
    let zk_work = block_work(AI_POW_ACTIVATION_HEIGHT, ProofKind::ZkPow, &target);
    assert_eq!(
        block_work(AI_POW_ACTIVATION_HEIGHT - 1, ProofKind::AiPow, &target),
        zk_work
    );
    let ai_work = block_work(AI_POW_ACTIVATION_HEIGHT, ProofKind::AiPow, &target);
    assert!(ai_work.is_ok());
    assert_ne!(ai_work, zk_work);

    // Digest::to_bignum matches MAX_TIP5_ATOM for [P - 1; 5] and [0] for zero.
    let Ok(max_digest) = Digest::from_belts([0xffff_ffff_0000_0000; 5]) else {
        panic!("max digest");
    };
    assert_eq!(max_digest.to_bignum(), max_bn);
    let Ok(zero_digest) = Digest::from_belts([0; 5]) else {
        panic!("zero digest");
    };
    assert_eq!(zero_digest.to_bignum().as_le_bytes(), &[0]);
}

#[test]
fn proof_version_for_height_matches_every_consensus_boundary() {
    let cases = [
        (0u64, ProofVersion::V0),
        (PROOF_VERSION_1_START - 1, ProofVersion::V0),
        (PROOF_VERSION_1_START, ProofVersion::V1),
        (PROOF_VERSION_2_START - 1, ProofVersion::V1),
        (PROOF_VERSION_2_START, ProofVersion::V2),
        (PROOF_VERSION_3_START - 1, ProofVersion::V2),
        (PROOF_VERSION_3_START, ProofVersion::V3),
        (ZK_POW_V5_PHASE - 1, ProofVersion::V3),
        (ZK_POW_V5_PHASE, ProofVersion::V5),
    ];
    for (h, expected) in cases {
        assert_eq!(ProofVersion::for_height(h), expected, "height {h}");
    }
}

#[test]
fn asert_math_regime_anchors_epoch_timestamps_and_anti_compounding_guards() {
    use nocket_pow::work::{
        asert_next_target, check_epoch_counter_link, check_epoch_counter_value,
        check_sequence_consensus, check_single_header_consensus, check_timestamp_not_in_future,
        checkpoint_block_work_lower_bound, exact_regime_anchor_target, max_target_for_kind,
        AsertRegime, SequenceHeaderRef, ASERT_HALF_LIFE_SECS, BLOCKS_PER_EPOCH,
        MAX_FUTURE_TIMESTAMP_SECS, URBIT_DA_UNIX_EPOCH_SECONDS,
    };
    use nocket_pow::{CONSENSUS_BATCH_PHASE, HARDEN_PHASE};

    fn ok<T, E: core::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{msg}: {e:?}"),
        }
    }
    fn some<T>(opt: Option<T>, msg: &str) -> T {
        match opt {
            Some(v) => v,
            None => panic!("{msg}"),
        }
    }

    // 1. Epoch counter bounds & 2015 -> 0 wrap.
    assert_eq!(check_epoch_counter_value(0), Ok(()));
    assert_eq!(check_epoch_counter_value(BLOCKS_PER_EPOCH - 1), Ok(()));
    assert_eq!(
        check_epoch_counter_value(BLOCKS_PER_EPOCH),
        Err(VerifyError::InvalidEpochCounter(BLOCKS_PER_EPOCH))
    );
    assert_eq!(check_epoch_counter_link(0, 1), Ok(()));
    assert_eq!(check_epoch_counter_link(BLOCKS_PER_EPOCH - 1, 0), Ok(()));
    assert_eq!(
        check_epoch_counter_link(BLOCKS_PER_EPOCH - 1, 1),
        Err(VerifyError::ContinuityEpochCounterMismatch)
    );
    assert_eq!(
        check_epoch_counter_link(7, 9),
        Err(VerifyError::ContinuityEpochCounterMismatch)
    );

    // 2. Wall-clock future timestamp guard (Urbit @da bit-63 safe).
    let now_unix = 1_800_000_000u64;
    let exact_limit = URBIT_DA_UNIX_EPOCH_SECONDS + now_unix + MAX_FUTURE_TIMESTAMP_SECS;
    assert_eq!(check_timestamp_not_in_future(exact_limit, now_unix), Ok(()));
    assert_eq!(
        check_timestamp_not_in_future(exact_limit + 1, now_unix),
        Err(VerifyError::TimestampTooFarInFuture)
    );
    assert_eq!(
        check_timestamp_not_in_future(u64::MAX, now_unix),
        Err(VerifyError::TimestampTooFarInFuture)
    );

    // 3. Exact ASERT single-step transitions:
    let mut base_bytes = [0u8; 25];
    base_bytes[24] = 0x10; // 16 * 2^192
    let base_bn = ok(BigNum::from_le_bytes(&base_bytes), "base target");
    let base_target = Target::new(base_bn.clone());
    assert_eq!(
        asert_next_target(&base_target, 214, 214, ProofKind::AiPow),
        Ok(base_bn)
    );
    let mut doubled_bytes = [0u8; 25];
    doubled_bytes[24] = 0x20;
    let doubled_bn = ok(BigNum::from_le_bytes(&doubled_bytes), "2x target");
    assert_eq!(
        asert_next_target(
            &base_target,
            214 + i128::from(ASERT_HALF_LIFE_SECS),
            214,
            ProofKind::AiPow
        ),
        Ok(doubled_bn)
    );
    let mut halved_bytes = [0u8; 25];
    halved_bytes[24] = 0x08;
    let halved_bn = ok(BigNum::from_le_bytes(&halved_bytes), "0.5x target");
    assert_eq!(
        asert_next_target(
            &base_target,
            214 - i128::from(ASERT_HALF_LIFE_SECS),
            214,
            ProofKind::AiPow
        ),
        Ok(halved_bn)
    );
    let max_zk = max_target_for_kind(ProofKind::ZkPow);
    let max_ai = max_target_for_kind(ProofKind::AiPow);
    assert_eq!(
        asert_next_target(
            &base_target,
            214 + 140 * i128::from(ASERT_HALF_LIFE_SECS),
            214,
            ProofKind::ZkPow
        ),
        Ok(max_zk)
    );
    assert_eq!(
        asert_next_target(
            &base_target,
            214 + 80 * i128::from(ASERT_HALF_LIFE_SECS),
            214,
            ProofKind::AiPow
        ),
        Ok(max_ai.clone())
    );
    assert_eq!(
        asert_next_target(
            &base_target,
            -(400 * i128::from(ASERT_HALF_LIFE_SECS)),
            214,
            ProofKind::AiPow
        ),
        Ok(ok(BigNum::from_le_bytes(&[1]), "one"))
    );

    // 4. Stateless exact regime activation anchors refuse zero-work forgery at R.
    for (act_h, kind) in [
        (PROOF_VERSION_3_START, ProofKind::ZkPow),
        (AI_POW_ACTIVATION_HEIGHT, ProofKind::ZkPow),
        (AI_POW_ACTIVATION_HEIGHT, ProofKind::AiPow),
        (ZK_POW_V5_PHASE, ProofKind::ZkPow),
        (ZK_POW_V5_PHASE, ProofKind::AiPow),
        (HARDEN_PHASE, ProofKind::ZkPow),
        (HARDEN_PHASE, ProofKind::AiPow),
        (CONSENSUS_BATCH_PHASE, ProofKind::ZkPow),
        (CONSENSUS_BATCH_PHASE, ProofKind::AiPow),
    ] {
        let regime = AsertRegime::for_height(act_h);
        let expected = some(exact_regime_anchor_target(regime, kind), "exact anchor");
        assert_eq!(
            check_single_header_consensus(act_h, 0, kind, &expected),
            Ok(())
        );
        let forged_max = Target::new(max_target_for_kind(kind));
        assert_eq!(
            check_single_header_consensus(act_h, 0, kind, &forged_max),
            Err(VerifyError::TargetOutOfAsertBounds)
        );
    }

    // 4b. Second puzzle debut block after activation height R must also match exact anchor target.
    let anchor_170k_zk = some(
        exact_regime_anchor_target(AsertRegime::ConsensusBatch, ProofKind::ZkPow),
        "zk",
    );
    let anchor_170k_ai = some(
        exact_regime_anchor_target(AsertRegime::ConsensusBatch, ProofKind::AiPow),
        "ai",
    );
    let max_ai_target = Target::new(max_ai);
    let base_ts = URBIT_DA_UNIX_EPOCH_SECONDS + 1_790_000_000;
    let seq_debut_bad = [
        SequenceHeaderRef {
            height: CONSENSUS_BATCH_PHASE,
            timestamp: base_ts,
            epoch_counter: 0,
            pow_kind: ProofKind::ZkPow,
            target: &anchor_170k_zk,
        },
        SequenceHeaderRef {
            height: CONSENSUS_BATCH_PHASE + 1,
            timestamp: base_ts + 200,
            epoch_counter: 1,
            pow_kind: ProofKind::AiPow,
            target: &max_ai_target,
        },
    ];
    assert_eq!(
        check_sequence_consensus(&[], &seq_debut_bad, None),
        Err(VerifyError::TargetOutOfAsertBounds)
    );
    let seq_debut_ok = [
        seq_debut_bad[0],
        SequenceHeaderRef {
            target: &anchor_170k_ai,
            ..seq_debut_bad[1]
        },
    ];
    assert_eq!(check_sequence_consensus(&[], &seq_debut_ok, None), Ok(()));

    // 5. MTP-11 timestamp monotonicity (6..10 partial lower bound).
    let mut seq_mtp = Vec::new();
    for i in 0..7u64 {
        seq_mtp.push(SequenceHeaderRef {
            height: 206_000 + i,
            timestamp: base_ts + i * 214,
            epoch_counter: i,
            pow_kind: ProofKind::AiPow,
            target: &anchor_170k_ai,
        });
    }
    assert_eq!(check_sequence_consensus(&[], &seq_mtp, None), Ok(()));
    seq_mtp[6].timestamp = base_ts - 1;
    assert_eq!(
        check_sequence_consensus(&[], &seq_mtp, None),
        Err(VerifyError::TimestampBelowMedian)
    );

    // 6. Anti-compounding cross-lane work-collapse guard:
    let ai_w = ok(
        checkpoint_block_work_lower_bound(206_000, &anchor_170k_ai),
        "ai work",
    );
    let zk_easy_30x = ok(
        asert_next_target(
            &anchor_170k_zk,
            500 + 5 * i128::from(ASERT_HALF_LIFE_SECS),
            500,
            ProofKind::ZkPow,
        ),
        "32x zk",
    );
    let zk_easy_target = Target::new(zk_easy_30x);
    let ai_collapsed_bn = ok(
        asert_next_target(
            &anchor_170k_ai,
            214 + 11 * i128::from(ASERT_HALF_LIFE_SECS),
            214,
            ProofKind::AiPow,
        ),
        "2048x ai",
    );
    let ai_collapsed_target = Target::new(ai_collapsed_bn);
    let hop_seq = [
        SequenceHeaderRef {
            height: 206_001,
            timestamp: base_ts + 214,
            epoch_counter: 1,
            pow_kind: ProofKind::ZkPow,
            target: &zk_easy_target,
        },
        SequenceHeaderRef {
            height: 206_002,
            timestamp: base_ts + 428,
            epoch_counter: 2,
            pow_kind: ProofKind::AiPow,
            target: &ai_collapsed_target,
        },
    ];
    assert_eq!(
        check_sequence_consensus(&[], &hop_seq, Some((206_000, &ai_w))),
        Err(VerifyError::WorkCollapseDetected)
    );

    // 7. Anti-compounding same-puzzle unwindowed expansion (> 4x single step or > 16x cumulative rejected).
    let ai_8x = Target::new(ok(
        asert_next_target(
            &anchor_170k_ai,
            214 + 3 * i128::from(ASERT_HALF_LIFE_SECS),
            214,
            ProofKind::AiPow,
        ),
        "8x ai",
    ));
    let single_step_bad = [
        SequenceHeaderRef {
            height: 206_000,
            timestamp: base_ts,
            epoch_counter: 0,
            pow_kind: ProofKind::AiPow,
            target: &anchor_170k_ai,
        },
        SequenceHeaderRef {
            height: 206_001,
            timestamp: base_ts + 214,
            epoch_counter: 1,
            pow_kind: ProofKind::AiPow,
            target: &ai_8x,
        },
    ];
    assert_eq!(
        check_sequence_consensus(&[], &single_step_bad, None),
        Err(VerifyError::TargetOutOfAsertBounds)
    );
    let ai_3x_1 = Target::new(ok(
        asert_next_target(
            &anchor_170k_ai,
            214 + (i128::from(ASERT_HALF_LIFE_SECS) * 3) / 2,
            214,
            ProofKind::AiPow,
        ),
        "3x1",
    ));
    let ai_3x_2 = Target::new(ok(
        asert_next_target(
            &ai_3x_1,
            214 + (i128::from(ASERT_HALF_LIFE_SECS) * 3) / 2,
            214,
            ProofKind::AiPow,
        ),
        "3x2",
    ));
    let ai_3x_3 = Target::new(ok(
        asert_next_target(
            &ai_3x_2,
            214 + (i128::from(ASERT_HALF_LIFE_SECS) * 3) / 2,
            214,
            ProofKind::AiPow,
        ),
        "3x3",
    ));
    let compound_bad = [
        SequenceHeaderRef {
            height: 206_000,
            timestamp: base_ts,
            epoch_counter: 0,
            pow_kind: ProofKind::AiPow,
            target: &anchor_170k_ai,
        },
        SequenceHeaderRef {
            height: 206_001,
            timestamp: base_ts + 214,
            epoch_counter: 1,
            pow_kind: ProofKind::AiPow,
            target: &ai_3x_1,
        },
        SequenceHeaderRef {
            height: 206_002,
            timestamp: base_ts + 428,
            epoch_counter: 2,
            pow_kind: ProofKind::AiPow,
            target: &ai_3x_2,
        },
        SequenceHeaderRef {
            height: 206_003,
            timestamp: base_ts + 642,
            epoch_counter: 3,
            pow_kind: ProofKind::AiPow,
            target: &ai_3x_3,
        },
    ];
    assert_eq!(
        check_sequence_consensus(&[], &compound_bad, None),
        Err(VerifyError::TargetOutOfAsertBounds)
    );
}
