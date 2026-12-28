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

    // target == 0 -> Work == MAX_TIP5_ATOM
    let Ok(zero_bn) = BigNum::from_le_bytes(&[0]) else {
        panic!("canonical 0");
    };
    assert_eq!(
        block_work(ZK_POW_V5_PHASE, ProofKind::ZkPow, &Target::new(zero_bn)),
        Ok(Work::new(max_bn.clone()))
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
