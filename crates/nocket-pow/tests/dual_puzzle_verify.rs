use nocket_pow::{
    encode_header_pack, extract_pow_artifact_jam, pack_verified_pages, verify_header_pack,
    verify_page, BigNum, Digest, ProofKind, ProofVersion, Target, VerifyError, Work,
    AI_POW_ACTIVATION_HEIGHT, PROOF_VERSION_2_START,
};

const MAINNET_147499_ZKPOW: &[u8] = include_bytes!("fixtures/mainnet_zkpow_147499.jam");
const MAINNET_206291_AIPOW: &[u8] = include_bytes!("fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292_ZKPOW: &[u8] = include_bytes!("fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293_AIPOW: &[u8] = include_bytes!("fixtures/mainnet_aipow_206293.jam");

fn ok_or_panic<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn digest(belts: [u64; 5]) -> Digest {
    ok_or_panic(Digest::from_belts(belts), "valid digest belts")
}

fn bignum(le: &[u8]) -> BigNum {
    ok_or_panic(BigNum::from_le_bytes(le), "valid canonical bignum")
}

#[test]
fn mainnet_zkpow_v3_147499_and_v5_206292_verify_page_and_match_all_13_canonical_fields() {
    // 1. Live mainnet ZkPow V3 (#147,499)
    let h147 = ok_or_panic(verify_page(MAINNET_147499_ZKPOW), "verify_page 147499");
    assert_eq!(h147.version(), 1);
    assert_eq!(
        h147.block_id(),
        digest([
            10425952467326123121,
            11685491118788397488,
            10608442769212784782,
            13489582002995773887,
            12934910287023805922,
        ])
    );
    assert_eq!(
        h147.block_id().to_base58(),
        "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D"
    );
    assert_eq!(
        h147.parent(),
        digest([
            5375133194125395425,
            6878612643978844175,
            3246265938806418286,
            12850410860349410501,
            1162628865397050520,
        ])
    );
    assert_eq!(
        h147.block_commitment(),
        digest([
            12418199975009871351,
            8126608628591997331,
            12821516508621097822,
            8810698725501069865,
            15979306261450475388,
        ])
    );
    assert_eq!(
        h147.tx_ids_root(),
        digest([
            1730770831742798981,
            2676322185709933211,
            8329210750824781744,
            16756092452590401876,
            3547445316740171466,
        ])
    );
    assert_eq!(
        h147.coinbase_root(),
        digest([
            7140505659825570930,
            15706790494395140526,
            4591396140838318576,
            9153673612289946856,
            9219827672478506130,
        ])
    );
    assert_eq!(h147.height(), 147_499);
    assert_eq!(h147.timestamp(), 9_223_372_093_650_304_609);
    assert_eq!(h147.epoch_counter(), 331);
    assert_eq!(
        h147.target(),
        &Target::new(bignum(&[
            232, 157, 186, 150, 131, 155, 253, 66, 172, 40, 141, 143, 76, 160, 119, 234, 90, 14,
            110, 246, 11, 177, 162, 52, 62, 50, 129, 222, 169, 107, 57, 184, 89, 12, 61, 2,
        ]))
    );
    assert_eq!(
        h147.accumulated_work(),
        &Work::new(bignum(&[158, 239, 34, 211, 129, 3, 4]))
    );
    assert_eq!(h147.msg(), &[] as &[u8]);
    assert_eq!(h147.pow_kind(), ProofKind::ZkPow);

    // 2. Live mainnet ZkPow V5 (#206,292)
    let h292 = ok_or_panic(verify_page(MAINNET_206292_ZKPOW), "verify_page 206292");
    assert_eq!(h292.version(), 1);
    assert_eq!(
        h292.block_id(),
        digest([
            972699672244414421,
            4826519239546846546,
            3099084537239530933,
            9981285592329664572,
            9758685792978163594,
        ])
    );
    assert_eq!(
        h292.block_id().to_base58(),
        "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj"
    );
    assert_eq!(
        h292.parent(),
        digest([
            11501236325079720470,
            11537835113328813428,
            15492050029797403348,
            3288110698587852619,
            16326684788185177606,
        ])
    );
    assert_eq!(
        h292.block_commitment(),
        digest([
            13628773980891930561,
            17359482697288864816,
            6816543880806879671,
            4934533733634387989,
            12248548164508785729,
        ])
    );
    assert_eq!(
        h292.tx_ids_root(),
        digest([
            1730770831742798981,
            2676322185709933211,
            8329210750824781744,
            16756092452590401876,
            3547445316740171466,
        ])
    );
    assert_eq!(
        h292.coinbase_root(),
        digest([
            661949936400357545,
            1703823709037484870,
            16483491083229187899,
            10679330852505676176,
            8024432422145648616,
        ])
    );
    assert_eq!(h292.height(), 206_292);
    assert_eq!(h292.timestamp(), 9_223_372_093_658_978_848);
    assert_eq!(h292.epoch_counter(), 660);
    assert_eq!(
        h292.target(),
        &Target::new(bignum(&[
            44, 48, 89, 58, 45, 241, 207, 221, 117, 210, 2, 62, 240, 216, 216, 93, 89, 57, 189,
            124, 35, 11, 236, 33, 104, 172, 156, 238, 60, 223, 246, 54, 32, 72, 3,
        ]))
    );
    assert_eq!(
        h292.accumulated_work(),
        &Work::new(bignum(&[155, 29, 86, 128, 205, 128, 193, 217, 3]))
    );
    assert_eq!(h292.msg(), &[] as &[u8]);
    assert_eq!(h292.pow_kind(), ProofKind::ZkPow);
}

#[test]
fn mainnet_three_block_mixed_chain_pack_and_adversarial_negatives() {
    let h291 = ok_or_panic(verify_page(MAINNET_206291_AIPOW), "verify_page 206291");
    let h292 = ok_or_panic(verify_page(MAINNET_206292_ZKPOW), "verify_page 206292");
    let h293 = ok_or_panic(verify_page(MAINNET_206293_AIPOW), "verify_page 206293");
    let p291 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206291_AIPOW), "pow 206291");
    let p292 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206292_ZKPOW), "pow 206292");
    let p293 = ok_or_panic(extract_pow_artifact_jam(MAINNET_206293_AIPOW), "pow 206293");

    // 1. Unanchored 3-block mixed pack (#206,291 AiPow -> #206,292 ZkPow V5 -> #206,293 AiPow).
    let pack3 = ok_or_panic(
        encode_header_pack(&[(&h291, &p291), (&h292, &p292), (&h293, &p293)]),
        "encode pack3",
    );
    assert_eq!(
        verify_header_pack(&pack3, None),
        Ok(vec![h291.clone(), h292.clone(), h293.clone()])
    );

    // 2. Anchored 2-block mixed pack (#206,292 ZkPow -> #206,293 AiPow anchored on #206,291 AiPow).
    let pack2 = ok_or_panic(
        encode_header_pack(&[(&h292, &p292), (&h293, &p293)]),
        "encode pack2",
    );
    assert_eq!(
        verify_header_pack(&pack2, Some(&h291)),
        Ok(vec![h292.clone(), h293.clone()])
    );

    // 3. SEC-01 regressions: repeated ZkPow replay pack & trailing-byte pack fail in Pass 1/2 (0 STARK runs).
    let replay = ok_or_panic(
        encode_header_pack(&[(&h292, &p292), (&h292, &p292)]),
        "encode replay pack",
    );
    assert_eq!(
        verify_header_pack(&replay, None),
        Err(VerifyError::ContinuityParentMismatch)
    );
    let mut trailing = pack3;
    trailing.push(0x00);
    assert_eq!(
        verify_header_pack(&trailing, None),
        Err(VerifyError::TrailingBytes)
    );

    // 4. Single-entry ZkPow pack (#206,292) committed-field flip -> BlockIdMismatch.
    let pack_zk = ok_or_panic(encode_header_pack(&[(&h292, &p292)]), "encode pack_zk");
    assert_eq!(verify_header_pack(&pack_zk, None), Ok(vec![h292.clone()]));
    for offset in [12usize, 52, 180] {
        // 12 = block_id[0], 52 = parent[0], 180 = timestamp[0]
        let mut bad = pack_zk.clone();
        bad[offset] ^= 1;
        assert_eq!(
            verify_header_pack(&bad, None),
            Err(VerifyError::BlockIdMismatch),
            "ZkPow NPK1 flip at offset {offset} must hit BlockIdMismatch"
        );
    }

    // 5. TC-04 cross-kind spoof smoke using ProofKind::npk1_tag (zero raw 1/2 literals).
    let pow_kind_offset = |hdr: &nocket_pow::Header| -> usize {
        8 + 4
            + 160
            + 24
            + 2
            + hdr.target().as_bignum().as_le_bytes().len()
            + 2
            + hdr.accumulated_work().as_bignum().as_le_bytes().len()
            + 4
            + hdr.msg().len()
    };
    let zk_tag_off = pow_kind_offset(&h292);
    assert_eq!(pack_zk[zk_tag_off], ProofKind::ZkPow.npk1_tag());
    let mut spoof_zk_as_ai = pack_zk.clone();
    spoof_zk_as_ai[zk_tag_off] = ProofKind::AiPow.npk1_tag();
    // ZkPow #206,292 carries a 35-byte target > AI_POW_MAX_CONSENSUS_TARGET, so spoofing it as
    // AiPow fails closed in O(1) pre-STARK target bounds before cueing/Tip5.
    assert_eq!(
        verify_header_pack(&spoof_zk_as_ai, None),
        Err(VerifyError::TargetAboveMax)
    );

    let pack_ai = ok_or_panic(encode_header_pack(&[(&h291, &p291)]), "encode pack_ai");
    let ai_tag_off = pow_kind_offset(&h291);
    assert_eq!(pack_ai[ai_tag_off], ProofKind::AiPow.npk1_tag());
    let mut spoof_ai_as_zk = pack_ai.clone();
    spoof_ai_as_zk[ai_tag_off] = ProofKind::ZkPow.npk1_tag();
    assert!(matches!(
        verify_header_pack(&spoof_ai_as_zk, None),
        Err(VerifyError::InvalidZkProofVersion(_))
    ));

    // 6. TC-02: AiPow claiming height < AI_POW_ACTIVATION_HEIGHT -> AiPowBeforeActivation(h).
    let height_off = 8 + 4 + 160; // offset of entry[0].height (u64 LE)
    let pre_activation_h = AI_POW_ACTIVATION_HEIGHT - 1;
    let mut pre_ai = pack_ai;
    pre_ai[height_off..height_off + 8].copy_from_slice(&pre_activation_h.to_le_bytes());
    assert_eq!(
        verify_header_pack(&pre_ai, None),
        Err(VerifyError::AiPowBeforeActivation(pre_activation_h))
    );

    // 7. TC-07: ZkPow claiming legacy V2 height -> UnsupportedZkProofVersion(ProofVersion::V2).
    let legacy_h = PROOF_VERSION_2_START;
    assert_eq!(ProofVersion::for_height(legacy_h), ProofVersion::V2);
    assert!(!ProofVersion::for_height(legacy_h).uses_hardened_rules());
    let mut legacy_zk = pack_zk;
    legacy_zk[height_off..height_off + 8].copy_from_slice(&legacy_h.to_le_bytes());
    assert_eq!(
        verify_header_pack(&legacy_zk, None),
        Err(VerifyError::UnsupportedZkProofVersion(ProofVersion::V2))
    );
}

#[test]
fn pack_verified_pages_roundtrips_mixed_mainnet_chain_and_v3_singleton() {
    const LIMIT: usize = 4 * 1024 * 1024;

    // 1. Pre-AI ZkPow V3 (#147,499) singleton round-trip.
    let (pack_v3, headers_v3) = ok_or_panic(
        pack_verified_pages(&[MAINNET_147499_ZKPOW], LIMIT),
        "pack_verified_pages 147499",
    );
    assert_eq!(headers_v3.len(), 1);
    assert_eq!(headers_v3[0].height(), 147_499);
    assert_eq!(headers_v3[0].pow_kind(), ProofKind::ZkPow);
    assert_eq!(verify_header_pack(&pack_v3, None), Ok(headers_v3));

    // 2. Unbroken 3-block mixed chain (#206,291 AiPow -> #206,292 ZkPow V5 -> #206,293 AiPow).
    let (pack3, headers3) = ok_or_panic(
        pack_verified_pages(
            &[
                MAINNET_206291_AIPOW,
                MAINNET_206292_ZKPOW,
                MAINNET_206293_AIPOW,
            ],
            LIMIT,
        ),
        "pack_verified_pages 3-block mixed chain",
    );
    assert_eq!(headers3.len(), 3);
    assert_eq!(headers3[0].height(), 206_291);
    assert_eq!(headers3[0].pow_kind(), ProofKind::AiPow);
    assert_eq!(headers3[1].height(), 206_292);
    assert_eq!(headers3[1].pow_kind(), ProofKind::ZkPow);
    assert_eq!(headers3[2].height(), 206_293);
    assert_eq!(headers3[2].pow_kind(), ProofKind::AiPow);
    assert_eq!(verify_header_pack(&pack3, None), Ok(headers3.clone()));

    // 3. Exact pre-STARK size boundary on the 3-block mixed chain (len - 1 fails in 0 STARKs; len succeeds).
    assert_eq!(
        pack_verified_pages(
            &[
                MAINNET_206291_AIPOW,
                MAINNET_206292_ZKPOW,
                MAINNET_206293_AIPOW,
            ],
            pack3.len() - 1,
        ),
        Err(VerifyError::PackExceedsLimit)
    );
    assert_eq!(
        pack_verified_pages(
            &[
                MAINNET_206291_AIPOW,
                MAINNET_206292_ZKPOW,
                MAINNET_206293_AIPOW,
            ],
            pack3.len(),
        ),
        Ok((pack3, headers3))
    );
}
