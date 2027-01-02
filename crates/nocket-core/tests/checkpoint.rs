//! Non-vacuous tests for `nocket_core::checkpoint` (`NKC1` wire mold, domain-separated
//! `checkpoint_id`, reserved `StarkV1` max-fill bound & fail-closed gate ordering, real mainnet
//! AiPow/ZkPow inclusion & immediate extension, pre-STARK DoS gate, `FilterAnchor` chain binding,
//! and exact canonical JSON projection).

use nocket_core::checkpoint::{
    format_bignum_be_hex, verify_filter_batch_for_checkpoint,
    verify_filter_header_against_checkpoint, verify_headers_against_checkpoint,
    verify_pack_against_checkpoint, Checkpoint, CheckpointAnchor, CheckpointBindingKind,
    CheckpointError, CheckpointId, CheckpointProof, FilterAnchor, FilterBatchBinding, Network,
    StarkV1Proof, CHECKPOINT_ID_DOMAIN, CHECKPOINT_STARK_V1_DIGEST_DOMAIN,
    MAX_CHECKPOINT_ANCHOR_BYTES, MAX_CHECKPOINT_BYTES, MAX_STARK_V1_PROOF_BYTES, NKC1_MAGIC,
};
use nocket_core::filter::{encode_filter_batch, BlockFilter, FilterError, FilterHeader};
use nocket_core::quorum::{KofN, QuorumOutcome, SkewPolicy, UpstreamFailure, UpstreamId};
use nocket_core::reducer::{
    pack_verified_pages, reduce, Card, Event, KernelState, PackPlanError, ReducerError, RequestId,
    SaveError, MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES,
};
use nocket_core::rpc::Identity;
use nocket_core::{BigNum, Digest, Header, Target, VerifyError, Work};
use nocket_pow::work::MAX_TIP5_ATOM;
use nocket_pow::{split_header_pack, verify_header_pack, verify_page};

const MAINNET_147499: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_205500: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205500.jam");
const MAINNET_205501: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_205501.jam");
const MAINNET_206291: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_206292: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_206293: &[u8] =
    include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;

fn ok<T, E: core::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e}"),
    }
}

fn digest(seed: u64) -> Digest {
    ok(
        Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]),
        "valid digest",
    )
}

fn bignum(le: &[u8]) -> BigNum {
    ok(BigNum::from_le_bytes(le), "valid bignum")
}

fn target(le: &[u8]) -> Target {
    Target::new(bignum(le))
}

fn work(le: &[u8]) -> Work {
    Work::new(bignum(le))
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn independent_filter_header(prev: FilterHeader, filter: &BlockFilter) -> FilterHeader {
    let mut fh_hasher = blake3::Hasher::new();
    fh_hasher.update(b"nocket.filter-hash.v1");
    fh_hasher.update(&filter.height().to_le_bytes());
    fh_hasher.update(&filter.block_id().to_le_bytes());
    fh_hasher.update(&filter.element_count().to_le_bytes());
    fh_hasher.update(&(filter.as_bytes().len() as u32).to_le_bytes());
    fh_hasher.update(filter.as_bytes());
    let filter_hash = fh_hasher.finalize();

    let mut hdr_hasher = blake3::Hasher::new();
    hdr_hasher.update(b"nocket.filter-header.v1");
    hdr_hasher.update(filter_hash.as_bytes());
    hdr_hasher.update(prev.as_bytes());
    FilterHeader(*hdr_hasher.finalize().as_bytes())
}

fn verify_fixture_header(raw: &[u8]) -> Header {
    ok(verify_page(raw), "verify real mainnet fixture")
}

fn sample_anchor() -> CheckpointAnchor {
    let fa = ok(
        FilterAnchor::new(40_960, FilterHeader([0x42; 32])),
        "valid filter anchor",
    );
    ok(
        CheckpointAnchor::new(
            Network::Mainnet,
            40_961,
            digest(100),
            digest(200),
            170_141_183_460_469_231,
            42,
            target(&[0xff, 0x0f]),
            work(&[0x01, 0x02, 0x03]),
            Some(fa),
        ),
        "valid sample anchor",
    )
}

#[test]
fn t1_canonical_nkc1_roundtrip_and_domain_separated_checkpoint_id() {
    let h_291 = verify_fixture_header(MAINNET_206291);
    let h_292 = verify_fixture_header(MAINNET_206292);
    let fa_292 = ok(
        FilterAnchor::new(204_800, FilterHeader([0x5a; 32])),
        "filter anchor 204800",
    );

    let anchor_291 = ok(
        CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
        "anchor 206291",
    );
    let anchor_292 = ok(
        CheckpointAnchor::from_header(Network::Mainnet, &h_292, Some(fa_292)),
        "anchor 206292",
    );

    for anchor in [&anchor_291, &anchor_292] {
        let cp = Checkpoint::new(anchor.clone(), CheckpointProof::Pinned);
        let encoded = cp.encode_nkc1();
        assert!(encoded.len() <= MAX_CHECKPOINT_BYTES);
        assert_eq!(&encoded[..4], NKC1_MAGIC);

        let decoded = ok(Checkpoint::decode_nkc1(&encoded), "decode NKC1");
        assert_eq!(decoded, cp);

        // Verify checkpoint_id independently against BLAKE3(CHECKPOINT_ID_DOMAIN || body).
        let anchor_end = encoded.len() - 1; // Pinned proof is 1 trailing tag byte
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHECKPOINT_ID_DOMAIN);
        hasher.update(&encoded[4..anchor_end]);
        let expected_id = *hasher.finalize().as_bytes();
        assert_eq!(cp.checkpoint_id().as_bytes(), &expected_id);

        // Verify Pinned and StarkV1 share the exact same proof-agnostic checkpoint_id.
        let stark_proof = ok(StarkV1Proof::new(vec![0x77; 16]), "stark proof");
        let cp_stark = Checkpoint::new(anchor.clone(), CheckpointProof::StarkV1(stark_proof));
        assert_eq!(cp_stark.checkpoint_id(), cp.checkpoint_id());

        // CheckpointId hex round-trip + strict lowercase refusal.
        let hex = cp.checkpoint_id().to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(
            ok(CheckpointId::from_hex(&hex), "from_hex"),
            cp.checkpoint_id()
        );
        assert_eq!(
            CheckpointId::from_hex(&hex.to_uppercase()),
            Err(CheckpointError::InvalidCheckpointIdHex)
        );
        assert_eq!(
            CheckpointId::from_hex(&hex[..63]),
            Err(CheckpointError::InvalidCheckpointIdHex)
        );
    }

    // Flipping any single field changes checkpoint_id.
    let base = sample_anchor();
    let base_id = base.checkpoint_id();

    let mut variants = Vec::new();
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height() + 1,
            base.block_id(),
            base.parent(),
            base.timestamp(),
            base.epoch_counter(),
            base.target().clone(),
            base.accumulated_work().clone(),
            base.filter_anchor(),
        ),
        "height flip",
    ));
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height(),
            digest(999),
            base.parent(),
            base.timestamp(),
            base.epoch_counter(),
            base.target().clone(),
            base.accumulated_work().clone(),
            base.filter_anchor(),
        ),
        "block_id flip",
    ));
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height(),
            base.block_id(),
            digest(888),
            base.timestamp(),
            base.epoch_counter(),
            base.target().clone(),
            base.accumulated_work().clone(),
            base.filter_anchor(),
        ),
        "parent flip",
    ));
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height(),
            base.block_id(),
            base.parent(),
            base.timestamp() + 1,
            base.epoch_counter(),
            base.target().clone(),
            base.accumulated_work().clone(),
            base.filter_anchor(),
        ),
        "timestamp flip",
    ));
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height(),
            base.block_id(),
            base.parent(),
            base.timestamp(),
            base.epoch_counter() + 1,
            base.target().clone(),
            base.accumulated_work().clone(),
            base.filter_anchor(),
        ),
        "epoch_counter flip",
    ));
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height(),
            base.block_id(),
            base.parent(),
            base.timestamp(),
            base.epoch_counter(),
            target(&[0xfe, 0x0f]),
            base.accumulated_work().clone(),
            base.filter_anchor(),
        ),
        "target flip",
    ));
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height(),
            base.block_id(),
            base.parent(),
            base.timestamp(),
            base.epoch_counter(),
            base.target().clone(),
            work(&[0x02, 0x02, 0x03]),
            base.filter_anchor(),
        ),
        "work flip",
    ));
    variants.push(ok(
        CheckpointAnchor::new(
            base.network(),
            base.height(),
            base.block_id(),
            base.parent(),
            base.timestamp(),
            base.epoch_counter(),
            base.target().clone(),
            base.accumulated_work().clone(),
            None,
        ),
        "filter_anchor flip",
    ));

    for (idx, mutated) in variants.iter().enumerate() {
        assert_ne!(
            mutated.checkpoint_id(),
            base_id,
            "mutated field #{idx} must change checkpoint_id"
        );
    }
}

#[test]
fn t2_nkc1_wire_mold_bignum_ceiling_and_malleability_refusals() {
    // Pin nocket-pow private MAX_BIGNUM_BYTES == 64 invariant relied on by MAX_CHECKPOINT_ANCHOR_BYTES.
    assert!(BigNum::from_le_bytes(&[0xff; 64]).is_ok());
    assert_eq!(
        BigNum::from_le_bytes(&[0xff; 65]),
        Err(VerifyError::NonCanonicalBigNum)
    );
    assert_eq!(MAX_CHECKPOINT_ANCHOR_BYTES, 256);

    // PayloadTooLarge (> MAX_CHECKPOINT_BYTES).
    let oversized = vec![0u8; MAX_CHECKPOINT_BYTES + 1];
    assert_eq!(
        Checkpoint::decode_nkc1(&oversized),
        Err(CheckpointError::PayloadTooLarge)
    );

    let base_anchor = sample_anchor();
    let pinned_bytes = Checkpoint::new(base_anchor.clone(), CheckpointProof::Pinned).encode_nkc1();

    // Truncated at every prefix length.
    for cut in 0..pinned_bytes.len() {
        assert_eq!(
            Checkpoint::decode_nkc1(&pinned_bytes[..cut]),
            Err(CheckpointError::Truncated),
            "truncated prefix {cut} must return Truncated"
        );
    }

    // Bad magic.
    let mut bad_magic = pinned_bytes.clone();
    bad_magic[3] = b'2';
    assert_eq!(
        Checkpoint::decode_nkc1(&bad_magic),
        Err(CheckpointError::BadMagic)
    );

    // Unsupported schema_version (0 and 2).
    for bad_v in [0u16, 2u16] {
        let mut buf = pinned_bytes.clone();
        buf[4..6].copy_from_slice(&bad_v.to_le_bytes());
        assert_eq!(
            Checkpoint::decode_nkc1(&buf),
            Err(CheckpointError::UnsupportedSchemaVersion(bad_v))
        );
    }

    // Unsupported network tag (0 and 2).
    for bad_net in [0u8, 2u8] {
        let mut buf = pinned_bytes.clone();
        buf[6] = bad_net;
        assert_eq!(
            Checkpoint::decode_nkc1(&buf),
            Err(CheckpointError::UnsupportedNetwork(bad_net))
        );
    }

    // Non-canonical Goldilocks belt == GOLDILOCKS_P in block_id (offset 15) and parent (offset 55).
    for belt_off in [15usize, 55usize] {
        let mut buf = pinned_bytes.clone();
        buf[belt_off..belt_off + 8].copy_from_slice(&GOLDILOCKS_P.to_le_bytes());
        assert!(matches!(
            Checkpoint::decode_nkc1(&buf),
            Err(CheckpointError::InvalidDigest(_))
        ));
    }

    // Target offset: 4 (magic) + 2 + 1 + 8 + 40 + 40 + 8 + 8 = 111.
    let target_off = 111usize;
    // Empty target BigNum (len = 0).
    let mut empty_target = pinned_bytes[..target_off].to_vec();
    empty_target.extend_from_slice(&0u16.to_le_bytes());
    empty_target.extend_from_slice(&pinned_bytes[target_off + 4..]);
    assert_eq!(
        Checkpoint::decode_nkc1(&empty_target),
        Err(CheckpointError::InvalidBigNum(
            VerifyError::NonCanonicalBigNum
        ))
    );

    // Non-canonical trailing-zero target BigNum ([0x01, 0x00]).
    let mut trailing_zero_target = pinned_bytes.clone();
    trailing_zero_target[target_off..target_off + 2].copy_from_slice(&2u16.to_le_bytes());
    trailing_zero_target[target_off + 2] = 0x01;
    trailing_zero_target[target_off + 3] = 0x00;
    assert_eq!(
        Checkpoint::decode_nkc1(&trailing_zero_target),
        Err(CheckpointError::InvalidBigNum(
            VerifyError::NonCanonicalBigNum
        ))
    );

    // 65-byte BigNum len in target.
    let mut huge_bn = pinned_bytes[..target_off].to_vec();
    huge_bn.extend_from_slice(&65u16.to_le_bytes());
    huge_bn.extend_from_slice(&[0xff; 65]);
    assert_eq!(
        Checkpoint::decode_nkc1(&huge_bn),
        Err(CheckpointError::InvalidBigNum(
            VerifyError::NonCanonicalBigNum
        ))
    );

    // Zero target (canonical [0x00]).
    let mut zero_target = pinned_bytes[..target_off].to_vec();
    zero_target.extend_from_slice(&1u16.to_le_bytes());
    zero_target.push(0x00);
    zero_target.extend_from_slice(&pinned_bytes[target_off + 4..]);
    assert_eq!(
        Checkpoint::decode_nkc1(&zero_target),
        Err(CheckpointError::ZeroTarget)
    );

    // Target == MAX_TIP5_ATOM + 1 (exact boundary above MAX_TIP5_ATOM).
    let mut above_max_le = MAX_TIP5_ATOM;
    let mut carry = 1u16;
    for b in &mut above_max_le {
        let sum = u16::from(*b) + carry;
        *b = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        CheckpointAnchor::new(
            Network::Mainnet,
            10,
            digest(1),
            digest(2),
            100,
            0,
            target(&above_max_le),
            work(&[1]),
            None,
        ),
        Err(CheckpointError::TargetAboveMax)
    );
    // Also confirm wire decode hits TargetAboveMax via CheckpointAnchor::new.
    let mut above_max_wire = pinned_bytes[..target_off].to_vec();
    above_max_wire.extend_from_slice(&(above_max_le.len() as u16).to_le_bytes());
    above_max_wire.extend_from_slice(&above_max_le);
    above_max_wire.extend_from_slice(&pinned_bytes[target_off + 4..]);
    assert_eq!(
        Checkpoint::decode_nkc1(&above_max_wire),
        Err(CheckpointError::TargetAboveMax)
    );

    // Zero accumulated_work.
    assert_eq!(
        CheckpointAnchor::new(
            Network::Mainnet,
            10,
            digest(1),
            digest(2),
            100,
            0,
            target(&[1]),
            work(&[0]),
            None,
        ),
        Err(CheckpointError::ZeroAccumulatedWork)
    );

    // Self-parent cycle at BOTH height == 0 and height > 0.
    for h in [0u64, 42u64] {
        assert_eq!(
            CheckpointAnchor::new(
                Network::Mainnet,
                h,
                digest(7),
                digest(7),
                100,
                0,
                target(&[1]),
                work(&[1]),
                None,
            ),
            Err(CheckpointError::SelfParentCycle)
        );
    }

    // FilterAnchor refusals: unaligned first_height, all-zero filter_header, first_height > height.
    assert_eq!(
        FilterAnchor::new(40_961, FilterHeader([0x11; 32])),
        Err(CheckpointError::UnalignedFilterFirstHeight {
            first_height: 40_961
        })
    );
    assert_eq!(
        FilterAnchor::new(40_960, FilterHeader::GENESIS_PREV),
        Err(CheckpointError::ZeroFilterHeader)
    );
    let fa_high = ok(
        FilterAnchor::new(43_008, FilterHeader([0x11; 32])),
        "aligned fa",
    );
    assert_eq!(
        CheckpointAnchor::new(
            Network::Mainnet,
            40_961,
            digest(1),
            digest(2),
            100,
            0,
            target(&[1]),
            work(&[1]),
            Some(fa_high),
        ),
        Err(CheckpointError::FilterAnchorAfterCheckpoint {
            first_height: 43_008,
            checkpoint_height: 40_961,
        })
    );

    // Invalid filter_anchor tag (0x02).
    // target is 2+2=4 bytes at 111..115, work is 2+3=5 bytes at 115..120 -> filter_anchor tag at 120.
    let fa_tag_off = 120usize;
    assert_eq!(pinned_bytes[fa_tag_off], 0x01);
    let mut bad_fa_tag = pinned_bytes.clone();
    bad_fa_tag[fa_tag_off] = 0x02;
    assert_eq!(
        Checkpoint::decode_nkc1(&bad_fa_tag),
        Err(CheckpointError::InvalidFilterAnchorTag(0x02))
    );

    // Unknown proof tags (0x00 and 0x03).
    let proof_tag_off = pinned_bytes.len() - 1;
    for bad_tag in [0x00u8, 0x03u8] {
        let mut buf = pinned_bytes.clone();
        buf[proof_tag_off] = bad_tag;
        assert_eq!(
            Checkpoint::decode_nkc1(&buf),
            Err(CheckpointError::UnknownProofTag(bad_tag))
        );
    }

    // StarkV1 empty payload (len = 0) and ProofTooLarge (MAX + 1 even on short buffer).
    assert_eq!(
        StarkV1Proof::new(Vec::new()),
        Err(CheckpointError::EmptyProofPayload)
    );
    assert_eq!(
        StarkV1Proof::new(vec![0xaa; MAX_STARK_V1_PROOF_BYTES + 1]),
        Err(CheckpointError::ProofTooLarge)
    );

    let mut stark_zero_wire = pinned_bytes[..proof_tag_off].to_vec();
    stark_zero_wire.push(0x02);
    stark_zero_wire.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        Checkpoint::decode_nkc1(&stark_zero_wire),
        Err(CheckpointError::EmptyProofPayload)
    );

    let mut stark_too_large_short_wire = pinned_bytes[..proof_tag_off].to_vec();
    stark_too_large_short_wire.push(0x02);
    stark_too_large_short_wire
        .extend_from_slice(&((MAX_STARK_V1_PROOF_BYTES as u32) + 1).to_le_bytes());
    assert_eq!(
        Checkpoint::decode_nkc1(&stark_too_large_short_wire),
        Err(CheckpointError::ProofTooLarge)
    );

    // Truncated StarkV1 proof body (declares 16 bytes, supplies only 8).
    let mut stark_truncated_wire = pinned_bytes[..proof_tag_off].to_vec();
    stark_truncated_wire.push(0x02);
    stark_truncated_wire.extend_from_slice(&16u32.to_le_bytes());
    stark_truncated_wire.extend_from_slice(&[0xab; 8]);
    assert_eq!(
        Checkpoint::decode_nkc1(&stark_truncated_wire),
        Err(CheckpointError::Truncated)
    );

    // 1 trailing byte after Pinned AND after StarkV1.
    let mut pinned_trailing = pinned_bytes.clone();
    pinned_trailing.push(0x00);
    assert_eq!(
        Checkpoint::decode_nkc1(&pinned_trailing),
        Err(CheckpointError::TrailingBytes)
    );

    let stark_cp = Checkpoint::new(
        base_anchor,
        CheckpointProof::StarkV1(ok(StarkV1Proof::new(vec![0xab; 16]), "stark")),
    );
    let mut stark_trailing = stark_cp.encode_nkc1();
    stark_trailing.push(0x00);
    assert_eq!(
        Checkpoint::decode_nkc1(&stark_trailing),
        Err(CheckpointError::TrailingBytes)
    );
}

#[test]
fn t3_stark_v1_max_fill_bound_exact_json_and_proof_gate_ordering() {
    // (a) Max-fill fixture: target = MAX_TIP5_ATOM (40 B), work = [0xff; 64] (64 B),
    // Some(FilterAnchor), StarkV1 of exact MAX_STARK_V1_PROOF_BYTES (524_288 B).
    let fa = ok(
        FilterAnchor::new(204_800, FilterHeader([0x3c; 32])),
        "max-fill fa",
    );
    let anchor = ok(
        CheckpointAnchor::new(
            Network::Mainnet,
            206_292,
            digest(11),
            digest(22),
            170_141_183_460_469_231,
            7,
            target(&MAX_TIP5_ATOM),
            work(&[0xff; 64]),
            Some(fa),
        ),
        "max-fill anchor",
    );
    let proof_bytes = vec![0xab; MAX_STARK_V1_PROOF_BYTES];
    let stark_proof = ok(StarkV1Proof::new(proof_bytes.clone()), "max-fill stark");
    let stark_cp = Checkpoint::new(anchor.clone(), CheckpointProof::StarkV1(stark_proof));

    let encoded = stark_cp.encode_nkc1();
    assert_eq!(encoded.len(), MAX_CHECKPOINT_BYTES);
    assert_eq!(
        ok(Checkpoint::decode_nkc1(&encoded), "decode max-fill"),
        stark_cp
    );

    // (b) Proof-gate-first ordering: verify_proof() runs BEFORE pack/header/filter validation.
    assert_eq!(
        stark_cp.verify_proof(),
        Err(CheckpointError::UnsupportedProofKind)
    );
    assert_eq!(
        verify_pack_against_checkpoint(&[0xff; 8], &stark_cp),
        Err(CheckpointError::UnsupportedProofKind)
    );
    assert_eq!(
        verify_headers_against_checkpoint(&[], &stark_cp),
        Err(CheckpointError::UnsupportedProofKind)
    );
    assert_eq!(
        verify_filter_header_against_checkpoint(&stark_cp, None, &[]),
        Err(CheckpointError::UnsupportedProofKind)
    );

    // (c) Exact full-string to_json() on the max-fill StarkV1 noun with independently computed digest.
    let mut digest_hasher = blake3::Hasher::new();
    digest_hasher.update(CHECKPOINT_STARK_V1_DIGEST_DOMAIN);
    digest_hasher.update(&proof_bytes);
    let expected_digest_hex = hex_32(digest_hasher.finalize().as_bytes());

    let expected_json = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"checkpoint_id\":\"{}\",\"height\":\"206292\",\"block_id\":\"{}\",\"parent\":\"{}\",\"timestamp\":\"170141183460469231\",\"epoch_counter\":\"7\",\"target_hex\":\"{}\",\"accumulated_work_hex\":\"{}\",\"filter_anchor\":{{\"first_height\":\"204800\",\"filter_header\":\"{}\"}},\"proof\":{{\"tag\":\"stark_v1\",\"byte_len\":524288,\"digest\":\"{}\"}}}}",
        anchor.checkpoint_id().to_hex(),
        anchor.block_id().to_base58(),
        anchor.parent().to_base58(),
        format_bignum_be_hex(anchor.target().as_bignum()),
        format_bignum_be_hex(anchor.accumulated_work().as_bignum()),
        fa.filter_header().to_hex(),
        expected_digest_hex,
    );
    assert_eq!(stark_cp.to_json(), expected_json);
}

#[test]
fn t4_real_mainnet_mixed_aipow_zkpow_inclusion_and_extension() {
    let h_291 = verify_fixture_header(MAINNET_206291);
    let h_292 = verify_fixture_header(MAINNET_206292);
    let h_293 = verify_fixture_header(MAINNET_206293);

    let pack_all = ok(
        pack_verified_pages(&[MAINNET_206291, MAINNET_206292, MAINNET_206293]),
        "pack 206291..=206293",
    );
    let pack_292_293 = ok(
        pack_verified_pages(&[MAINNET_206292, MAINNET_206293]),
        "pack 206292..=206293",
    );
    let pack_293 = ok(pack_verified_pages(&[MAINNET_206293]), "pack 206293");

    let cp_291 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
            "anchor 291",
        ),
        CheckpointProof::Pinned,
    );
    let cp_292 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_292, None),
            "anchor 292",
        ),
        CheckpointProof::Pinned,
    );
    let cp_293 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_293, None),
            "anchor 293",
        ),
        CheckpointProof::Pinned,
    );

    // (a) Checkpoint #206,291 included at start of [206291..=206293].
    let (hdrs_a, bind_a) = ok(
        verify_pack_against_checkpoint(&pack_all.bytes, &cp_291),
        "included at start",
    );
    assert_eq!(hdrs_a.len(), 3);
    assert_eq!(bind_a.kind(), CheckpointBindingKind::Included);
    assert_eq!(bind_a.first_height(), 206_291);
    assert_eq!(bind_a.last_height(), 206_293);
    assert_eq!(bind_a.tip_block_id(), h_293.block_id());
    assert_eq!(bind_a.tip_accumulated_work(), h_293.accumulated_work());

    // (b) Checkpoint #206,291 (AiPow) extended by [206292..=206293] (starts with ZkPow V5).
    let (hdrs_b, bind_b) = ok(
        verify_pack_against_checkpoint(&pack_292_293.bytes, &cp_291),
        "extended AiPow -> ZkPow V5",
    );
    assert_eq!(hdrs_b.len(), 2);
    assert_eq!(bind_b.kind(), CheckpointBindingKind::Extended);
    assert_eq!(bind_b.first_height(), 206_292);
    assert_eq!(bind_b.last_height(), 206_293);
    assert_eq!(bind_b.tip_block_id(), h_293.block_id());
    assert_eq!(bind_b.tip_accumulated_work(), h_293.accumulated_work());

    // (c) Checkpoint #206,292 (ZkPow V5) extended by [206293] (AiPow).
    let (hdrs_c, bind_c) = ok(
        verify_pack_against_checkpoint(&pack_293.bytes, &cp_292),
        "extended ZkPow V5 -> AiPow",
    );
    assert_eq!(hdrs_c.len(), 1);
    assert_eq!(bind_c.kind(), CheckpointBindingKind::Extended);
    assert_eq!(bind_c.first_height(), 206_293);
    assert_eq!(bind_c.last_height(), 206_293);
    assert_eq!(bind_c.tip_block_id(), h_293.block_id());
    assert_eq!(bind_c.tip_accumulated_work(), h_293.accumulated_work());

    // (d) Checkpoint #206,293 included at tail of [206291..=206293].
    let (hdrs_d, bind_d) = ok(
        verify_pack_against_checkpoint(&pack_all.bytes, &cp_293),
        "included at tail",
    );
    assert_eq!(hdrs_d.len(), 3);
    assert_eq!(bind_d.kind(), CheckpointBindingKind::Included);
    assert_eq!(bind_d.first_height(), 206_291);
    assert_eq!(bind_d.last_height(), 206_293);
    assert_eq!(bind_d.tip_block_id(), h_293.block_id());
    assert_eq!(bind_d.tip_accumulated_work(), h_293.accumulated_work());
}

#[test]
fn t5_continuity_and_pre_stark_negative_matrix() {
    let h_500 = verify_fixture_header(MAINNET_205500);
    let h_501 = verify_fixture_header(MAINNET_205501);
    let h_291 = verify_fixture_header(MAINNET_206291);
    let h_292 = verify_fixture_header(MAINNET_206292);
    let h_293 = verify_fixture_header(MAINNET_206293);

    let pack_291_292 = ok(
        pack_verified_pages(&[MAINNET_206291, MAINNET_206292]),
        "pack 291..=292",
    );
    let pack_293 = ok(pack_verified_pages(&[MAINNET_206293]), "pack 293");
    let pack_500_501 = ok(
        pack_verified_pages(&[MAINNET_205500, MAINNET_205501]),
        "pack 500..=501",
    );

    let cp_291 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
            "cp 291",
        ),
        CheckpointProof::Pinned,
    );
    let cp_293 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_293, None),
            "cp 293",
        ),
        CheckpointProof::Pinned,
    );

    // Gap above checkpoint (#206,291 vs [206293]).
    assert_eq!(
        verify_pack_against_checkpoint(&pack_293.bytes, &cp_291),
        Err(CheckpointError::DiscontinuousRange {
            checkpoint_height: 206_291,
            first_height: 206_293,
            last_height: 206_293,
        })
    );

    // Pack ending before checkpoint (#206,293 vs [206291..=206292]).
    assert_eq!(
        verify_pack_against_checkpoint(&pack_291_292.bytes, &cp_293),
        Err(CheckpointError::DiscontinuousRange {
            checkpoint_height: 206_293,
            first_height: 206_291,
            last_height: 206_292,
        })
    );

    // Empty headers & non-contiguous headers slice.
    assert_eq!(
        verify_headers_against_checkpoint(&[], &cp_291),
        Err(CheckpointError::EmptyHeaders)
    );
    assert_eq!(
        verify_headers_against_checkpoint(&[h_291.clone(), h_293.clone()], &cp_291),
        Err(CheckpointError::NonContiguousHeaders {
            prev: 206_291,
            next: 206_293,
        })
    );

    // O(1) pre-parse NPK1 header count guards (count == 0 -> EmptyHeaders, count > MAX -> TooManyHeaders,
    // PackTooLarge -> PackTooLarge).
    let mut zero_count_pack = Vec::from(&b"NPK1"[..]);
    zero_count_pack.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        verify_pack_against_checkpoint(&zero_count_pack, &cp_291),
        Err(CheckpointError::EmptyHeaders)
    );

    let mut huge_count_pack = Vec::from(&b"NPK1"[..]);
    huge_count_pack.extend_from_slice(&((MAX_HEADERS_PER_PACK as u32) + 1).to_le_bytes());
    assert_eq!(
        verify_pack_against_checkpoint(&huge_count_pack, &cp_291),
        Err(CheckpointError::TooManyHeaders)
    );

    let huge_pack = vec![0u8; MAX_PROOF_PACK_BYTES + 1];
    assert_eq!(
        verify_pack_against_checkpoint(&huge_pack, &cp_291),
        Err(CheckpointError::PackTooLarge)
    );

    // Forged accumulated_work (+1) on checkpoint refuses BOTH Included and Extended.
    let work_plus_one = ok(h_500.accumulated_work().checked_add(&work(&[1])), "+1 work");
    let cp_bad_work = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                h_500.height(),
                h_500.block_id(),
                h_500.parent(),
                h_500.timestamp(),
                h_500.epoch_counter(),
                h_500.target().clone(),
                work_plus_one,
                None,
            ),
            "bad work anchor",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        verify_pack_against_checkpoint(&pack_500_501.bytes, &cp_bad_work),
        Err(CheckpointError::WorkMismatch)
    );
    assert_eq!(
        verify_headers_against_checkpoint(core::slice::from_ref(&h_501), &cp_bad_work),
        Err(CheckpointError::WorkMismatch)
    );

    // Forged block_id, parent, target, timestamp, epoch_counter on checkpoint (Included).
    let cp_bad_block_id = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                h_500.height(),
                digest(999),
                h_500.parent(),
                h_500.timestamp(),
                h_500.epoch_counter(),
                h_500.target().clone(),
                h_500.accumulated_work().clone(),
                None,
            ),
            "bad block_id",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        verify_headers_against_checkpoint(&[h_500.clone(), h_501.clone()], &cp_bad_block_id),
        Err(CheckpointError::BlockIdMismatch)
    );
    // Extended with wrong checkpoint block_id hits ParentMismatch.
    assert_eq!(
        verify_headers_against_checkpoint(core::slice::from_ref(&h_501), &cp_bad_block_id),
        Err(CheckpointError::ParentMismatch)
    );

    let cp_bad_parent = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                h_500.height(),
                h_500.block_id(),
                digest(888),
                h_500.timestamp(),
                h_500.epoch_counter(),
                h_500.target().clone(),
                h_500.accumulated_work().clone(),
                None,
            ),
            "bad parent",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        verify_headers_against_checkpoint(core::slice::from_ref(&h_500), &cp_bad_parent),
        Err(CheckpointError::ParentMismatch)
    );

    let cp_bad_target = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                h_500.height(),
                h_500.block_id(),
                h_500.parent(),
                h_500.timestamp(),
                h_500.epoch_counter(),
                target(&[0x01]),
                h_500.accumulated_work().clone(),
                None,
            ),
            "bad target",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        verify_headers_against_checkpoint(core::slice::from_ref(&h_500), &cp_bad_target),
        Err(CheckpointError::TargetMismatch)
    );

    let cp_bad_ts = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                h_500.height(),
                h_500.block_id(),
                h_500.parent(),
                h_500.timestamp() + 1,
                h_500.epoch_counter(),
                h_500.target().clone(),
                h_500.accumulated_work().clone(),
                None,
            ),
            "bad ts",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        verify_pack_against_checkpoint(&pack_500_501.bytes, &cp_bad_ts),
        Err(CheckpointError::TimestampMismatch)
    );

    let cp_bad_epoch = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                h_500.height(),
                h_500.block_id(),
                h_500.parent(),
                h_500.timestamp(),
                h_500.epoch_counter() + 1,
                h_500.target().clone(),
                h_500.accumulated_work().clone(),
                None,
            ),
            "bad epoch",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        verify_pack_against_checkpoint(&pack_500_501.bytes, &cp_bad_epoch),
        Err(CheckpointError::EpochCounterMismatch)
    );

    // Pre-STARK gate proof: corrupt a byte inside #206,293's jammed STARK proof payload so
    // split_header_pack accepts it while verify_header_pack rejects it, then prove
    // verify_pack_against_checkpoint rejects with DiscontinuousRange BEFORE running STARK!
    let mut corrupted_293 = pack_293.bytes.clone();
    let last_idx = corrupted_293.len() - 1;
    corrupted_293[last_idx] ^= 0xff;
    assert!(
        split_header_pack(&corrupted_293, MAX_PROOF_PACK_BYTES, MAX_HEADERS_PER_PACK).is_ok(),
        "precondition: split_header_pack must accept corrupted proof payload"
    );
    assert!(
        verify_header_pack(&corrupted_293, None).is_err(),
        "precondition: verify_header_pack must reject corrupted proof payload"
    );
    assert_eq!(
        verify_pack_against_checkpoint(&corrupted_293, &cp_291),
        Err(CheckpointError::DiscontinuousRange {
            checkpoint_height: 206_291,
            first_height: 206_293,
            last_height: 206_293,
        })
    );
    // And on an aligned checkpoint (#206,292), the same corrupted pack passes the pre-STARK gate
    // and fails STARK verification with Verify(_).
    let cp_292 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_292, None),
            "cp 292",
        ),
        CheckpointProof::Pinned,
    );
    assert!(matches!(
        verify_pack_against_checkpoint(&corrupted_293, &cp_292),
        Err(CheckpointError::Verify(_))
    ));
}

#[test]
fn t6_filter_anchor_chain_binding_and_tamper_refusals() {
    // Separate fa.first_height (40_960, aligned to 2048) from checkpoint.height (40_961).
    let b_40960 = digest(10);
    let b_40961 = digest(20);
    let b_40962 = digest(30);
    let b_40963 = digest(40);

    let f_40960 = ok(
        BlockFilter::encode(40_960, b_40960, &[Identity::FirstName(digest(101))]),
        "f_40960",
    );
    let f_40961 = ok(
        BlockFilter::encode(40_961, b_40961, &[Identity::FirstName(digest(102))]),
        "f_40961",
    );
    let f_40962 = ok(
        BlockFilter::encode(40_962, b_40962, &[Identity::FirstName(digest(103))]),
        "f_40962",
    );
    let f_40963 = ok(
        BlockFilter::encode(40_963, b_40963, &[Identity::FirstName(digest(104))]),
        "f_40963",
    );

    // Independently compute expected FilterHeaders via direct blake3 (never compute_filter_header_chain).
    let fh_40960 = independent_filter_header(FilterHeader::GENESIS_PREV, &f_40960);
    let fh_40961 = independent_filter_header(fh_40960, &f_40961);
    let fh_40962 = independent_filter_header(fh_40961, &f_40962);

    let fa = ok(FilterAnchor::new(40_960, fh_40961), "fa 40960");
    let cp = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                40_961,
                b_40961,
                b_40960,
                170_141_183_460_469_231,
                1,
                target(&[0xff]),
                work(&[0x01, 0x02]),
                Some(fa),
            ),
            "cp with fa",
        ),
        CheckpointProof::Pinned,
    );

    // (a) Spanning [40960..=40962] with prev = None returns pinned fh_40962.
    assert_eq!(
        ok(
            verify_filter_header_against_checkpoint(
                &cp,
                None,
                &[f_40960.clone(), f_40961.clone(), f_40962.clone()],
            ),
            "spanning from first_height"
        ),
        fh_40962
    );

    // (a2) Ending exactly at checkpoint height [40960..=40961] returns pinned fh_40961 (no suffix).
    assert_eq!(
        ok(
            verify_filter_header_against_checkpoint(&cp, None, &[f_40960.clone(), f_40961.clone()],),
            "ending at checkpoint height"
        ),
        fh_40961
    );

    // Empty filter batch with Pinned checkpoint + FilterAnchor -> Filter(EmptyBatch).
    assert_eq!(
        verify_filter_header_against_checkpoint(&cp, None, &[]),
        Err(CheckpointError::Filter(FilterError::EmptyBatch))
    );

    // (b) Spanning [40961..=40962] with prev = Some(fh_40960) returns pinned fh_40962.
    assert_eq!(
        ok(
            verify_filter_header_against_checkpoint(
                &cp,
                Some(fh_40960),
                &[f_40961.clone(), f_40962.clone()],
            ),
            "spanning mid-epoch"
        ),
        fh_40962
    );

    // (c) Immediate extension [40962] with prev = None returns pinned fh_40962.
    assert_eq!(
        ok(
            verify_filter_header_against_checkpoint(&cp, None, core::slice::from_ref(&f_40962)),
            "immediate extension"
        ),
        fh_40962
    );

    // (d) Some(GENESIS_PREV) at first_h == fa.first_height -> InvalidFilterGenesisPrev.
    assert_eq!(
        verify_filter_header_against_checkpoint(
            &cp,
            Some(FilterHeader::GENESIS_PREV),
            &[f_40960.clone(), f_40961.clone()],
        ),
        Err(CheckpointError::InvalidFilterGenesisPrev)
    );

    // (e) Some(fh_40961) at Extended [40962] -> UnexpectedPrevFilterHeader.
    assert_eq!(
        verify_filter_header_against_checkpoint(
            &cp,
            Some(fh_40961),
            core::slice::from_ref(&f_40962),
        ),
        Err(CheckpointError::UnexpectedPrevFilterHeader)
    );

    // (f) Checkpoint without FilterAnchor -> MissingFilterAnchor.
    let cp_no_fa = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                40_961,
                b_40961,
                b_40960,
                170_141_183_460_469_231,
                1,
                target(&[0xff]),
                work(&[0x01, 0x02]),
                None,
            ),
            "cp without fa",
        ),
        CheckpointProof::Pinned,
    );
    assert_eq!(
        verify_filter_header_against_checkpoint(
            &cp_no_fa,
            None,
            &[f_40960.clone(), f_40961.clone()]
        ),
        Err(CheckpointError::MissingFilterAnchor)
    );

    // (g) Missing prev when first_h > fa.first_height -> MissingPrevFilterHeader.
    assert_eq!(
        verify_filter_header_against_checkpoint(&cp, None, &[f_40961.clone(), f_40962.clone()]),
        Err(CheckpointError::MissingPrevFilterHeader)
    );

    // (h) Non-contiguous [40960, 40962] -> Filter(NonContiguousHeights) BEFORE branching.
    assert_eq!(
        verify_filter_header_against_checkpoint(&cp, None, &[f_40960.clone(), f_40962.clone()]),
        Err(CheckpointError::Filter(FilterError::NonContiguousHeights {
            prev: 40_960,
            next: 40_962,
        }))
    );

    // (i) Wrong block_id at checkpoint height 40961 -> FilterBlockIdMismatch.
    let f_40961_wrong_id = ok(
        BlockFilter::encode(40_961, digest(999), &[Identity::FirstName(digest(102))]),
        "wrong block_id filter",
    );
    assert_eq!(
        verify_filter_header_against_checkpoint(&cp, None, &[f_40960.clone(), f_40961_wrong_id]),
        Err(CheckpointError::FilterBlockIdMismatch { height: 40_961 })
    );

    // (j) Tampered filter content at 40960 -> FilterHeaderMismatch.
    let f_40960_tampered = ok(
        BlockFilter::encode(40_960, b_40960, &[Identity::FirstName(digest(999))]),
        "tampered filter",
    );
    let tampered_fh_40960 =
        independent_filter_header(FilterHeader::GENESIS_PREV, &f_40960_tampered);
    let tampered_fh_40961 = independent_filter_header(tampered_fh_40960, &f_40961);
    assert_eq!(
        verify_filter_header_against_checkpoint(&cp, None, &[f_40960_tampered, f_40961.clone()]),
        Err(CheckpointError::FilterHeaderMismatch {
            expected: fh_40961,
            observed: tampered_fh_40961,
        })
    );

    // (k) Gap [40963] -> DiscontinuousFilterRange.
    assert_eq!(
        verify_filter_header_against_checkpoint(&cp, None, core::slice::from_ref(&f_40963)),
        Err(CheckpointError::DiscontinuousFilterRange {
            checkpoint_height: 40_961,
            first_height: 40_963,
            last_height: 40_963,
        })
    );

    // (l) Batch starting before fa.first_height (40_959 < 40_960) -> FilterAnchorFirstHeightMismatch.
    let f_40959 = ok(
        BlockFilter::encode(40_959, digest(9), &[Identity::FirstName(digest(100))]),
        "f_40959",
    );
    assert_eq!(
        verify_filter_header_against_checkpoint(&cp, None, &[f_40959, f_40960, f_40961]),
        Err(CheckpointError::FilterAnchorFirstHeightMismatch {
            anchor_first_height: 40_960,
            batch_first_height: 40_959,
        })
    );
}

#[test]
fn t7_exact_canonical_json_projection_and_bignum_be_hex() {
    // Unit-test format_bignum_be_hex directly on edge values + MAX_TIP5_ATOM.
    assert_eq!(format_bignum_be_hex(&bignum(&[0x00])), "0x0");
    assert_eq!(format_bignum_be_hex(&bignum(&[0x0f])), "0xf");
    assert_eq!(format_bignum_be_hex(&bignum(&[0x10])), "0x10");
    assert_eq!(format_bignum_be_hex(&bignum(&[0xff])), "0xff");
    assert_eq!(format_bignum_be_hex(&bignum(&[0x00, 0x01])), "0x100");
    let mut expected_max_tip5_hex = String::from("0x");
    for &b in MAX_TIP5_ATOM.iter().rev() {
        expected_max_tip5_hex.push_str(&format!("{b:02x}"));
    }
    assert_eq!(
        format_bignum_be_hex(&bignum(&MAX_TIP5_ATOM)),
        expected_max_tip5_hex
    );

    // Real mainnet #206,291 (AiPow, no filter anchor) and #206,292 (ZkPow V5, with filter anchor).
    let h_291 = verify_fixture_header(MAINNET_206291);
    let h_292 = verify_fixture_header(MAINNET_206292);
    // Prove the real fixtures carry the > 2^53 @da timestamp hazard.
    assert!(h_291.timestamp() > (1u64 << 53));
    assert!(h_292.timestamp() > (1u64 << 53));

    let a_291 = ok(
        CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
        "anchor 291",
    );
    let cp_291 = Checkpoint::new(a_291.clone(), CheckpointProof::Pinned);
    let expected_291 = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"checkpoint_id\":\"{}\",\"height\":\"{}\",\"block_id\":\"{}\",\"parent\":\"{}\",\"timestamp\":\"{}\",\"epoch_counter\":\"{}\",\"target_hex\":\"{}\",\"accumulated_work_hex\":\"{}\",\"filter_anchor\":null,\"proof\":{{\"tag\":\"pinned\"}}}}",
        a_291.checkpoint_id().to_hex(),
        h_291.height(),
        h_291.block_id().to_base58(),
        h_291.parent().to_base58(),
        h_291.timestamp(),
        h_291.epoch_counter(),
        format_bignum_be_hex(h_291.target().as_bignum()),
        format_bignum_be_hex(h_291.accumulated_work().as_bignum()),
    );
    assert_eq!(cp_291.to_json(), expected_291);

    let fa_292 = ok(
        FilterAnchor::new(204_800, FilterHeader([0x7b; 32])),
        "fa 292",
    );
    let a_292 = ok(
        CheckpointAnchor::from_header(Network::Mainnet, &h_292, Some(fa_292)),
        "anchor 292",
    );
    let cp_292 = Checkpoint::new(a_292.clone(), CheckpointProof::Pinned);
    let expected_292 = format!(
        "{{\"schema_version\":1,\"network\":\"mainnet\",\"checkpoint_id\":\"{}\",\"height\":\"{}\",\"block_id\":\"{}\",\"parent\":\"{}\",\"timestamp\":\"{}\",\"epoch_counter\":\"{}\",\"target_hex\":\"{}\",\"accumulated_work_hex\":\"{}\",\"filter_anchor\":{{\"first_height\":\"204800\",\"filter_header\":\"{}\"}},\"proof\":{{\"tag\":\"pinned\"}}}}",
        a_292.checkpoint_id().to_hex(),
        h_292.height(),
        h_292.block_id().to_base58(),
        h_292.parent().to_base58(),
        h_292.timestamp(),
        h_292.epoch_counter(),
        format_bignum_be_hex(h_292.target().as_bignum()),
        format_bignum_be_hex(h_292.accumulated_work().as_bignum()),
        fa_292.filter_header().to_hex(),
    );
    assert_eq!(cp_292.to_json(), expected_292);
}

#[test]
fn t8_kernel_state_pinning_retroactive_checks_and_nks1_anti_downgrade() {
    let h_291 = verify_fixture_header(MAINNET_206291);
    let h_292 = verify_fixture_header(MAINNET_206292);
    let cp_291 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
            "anchor 291",
        ),
        CheckpointProof::Pinned,
    );
    let cp_292 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_292, None),
            "anchor 292",
        ),
        CheckpointProof::Pinned,
    );
    let stark_cp_291 = Checkpoint::new(
        cp_291.anchor().clone(),
        CheckpointProof::StarkV1(ok(StarkV1Proof::new(vec![0xab; 16]), "stark proof")),
    );

    let kofn = ok(KofN::new(1, vec![UpstreamId(0)]), "kofn");
    let skew = SkewPolicy::default_policy();

    // (a) StarkV1 fails closed in init_with_checkpoint, Event::PinCheckpoint, and on_load_with_checkpoint.
    assert_eq!(
        KernelState::init_with_checkpoint(kofn.clone(), skew, stark_cp_291.clone()),
        Err(CheckpointError::UnsupportedProofKind)
    );
    let unpinned = KernelState::init(kofn.clone(), skew);
    let (after_stark, cards) = reduce(
        unpinned.clone(),
        Event::PinCheckpoint {
            bytes: stark_cp_291.encode_nkc1(),
        },
    );
    assert_eq!(after_stark.checkpoint(), None);
    assert_eq!(
        cards,
        vec![Card::EventRejected {
            request_id: None,
            reason: ReducerError::InvalidCheckpoint(CheckpointError::UnsupportedProofKind),
        }]
    );

    // (b) Pinning cp_291 succeeds; identical re-pin is idempotent; different re-pin fails closed.
    let (pinned, cards) = reduce(
        unpinned.clone(),
        Event::PinCheckpoint {
            bytes: cp_291.encode_nkc1(),
        },
    );
    assert!(cards.is_empty());
    assert_eq!(pinned.checkpoint(), Some(&cp_291));

    let (re_pinned, cards) = reduce(
        pinned.clone(),
        Event::PinCheckpoint {
            bytes: cp_291.encode_nkc1(),
        },
    );
    assert!(cards.is_empty());
    assert_eq!(re_pinned, pinned);

    let (after_conflict_pin, cards) = reduce(
        pinned.clone(),
        Event::PinCheckpoint {
            bytes: cp_292.encode_nkc1(),
        },
    );
    assert_eq!(after_conflict_pin.checkpoint(), Some(&cp_291));
    assert_eq!(
        cards,
        vec![Card::EventRejected {
            request_id: None,
            reason: ReducerError::CheckpointAlreadyPinned {
                existing: cp_291.checkpoint_id(),
                incoming: cp_292.checkpoint_id(),
            },
        }]
    );

    // (c) Retroactive pin succeeds when verified_headers AND anchor_proof bind to cp_291;
    //     refuses when verified_headers has [206291, 206292, 206293] but anchor_proof is only Page(206293).
    let pack_291_292 = ok(
        pack_verified_pages(&[MAINNET_206291, MAINNET_206292]),
        "pack 291..=292",
    );
    let (state_with_pack, _) = reduce(
        unpinned.clone(),
        Event::ProofPack {
            request_id: RequestId(1),
            bytes: pack_291_292.bytes.clone(),
        },
    );
    let (retro_ok, cards) = reduce(
        state_with_pack.clone(),
        Event::PinCheckpoint {
            bytes: cp_291.encode_nkc1(),
        },
    );
    assert!(cards.is_empty());
    assert_eq!(retro_ok.checkpoint(), Some(&cp_291));

    // Advance unpinned state via HeaderTip(Page 206293) so verified_headers is [206291..=206293]
    // while anchor_proof was overwritten with TipProofBytes::Page(206293).
    let (state_page_293, _) = reduce(
        state_with_pack,
        Event::StartHeaderTip {
            request_id: RequestId(2),
        },
    );
    let (state_page_293, _) = reduce(
        state_page_293,
        Event::VerifiedPage {
            request_id: RequestId(2),
            upstream: UpstreamId(0),
            bytes: MAINNET_206293.to_vec(),
        },
    );
    assert_eq!(state_page_293.verified_header_count(), 3);
    let (after_bad_retro, cards) = reduce(
        state_page_293.clone(),
        Event::PinCheckpoint {
            bytes: cp_291.encode_nkc1(),
        },
    );
    assert_eq!(after_bad_retro, state_page_293);
    assert_eq!(
        cards,
        vec![Card::EventRejected {
            request_id: None,
            reason: ReducerError::CheckpointConflict(CheckpointError::DiscontinuousRange {
                checkpoint_height: 206_291,
                first_height: 206_293,
                last_height: 206_293,
            }),
        }]
    );

    // (d) on_save -> on_load and on_load_with_checkpoint preserve exact checkpoint + headers via 0x03.
    let saved_pinned = ok(retro_ok.on_save(), "save pinned");
    let loaded_unconstrained = ok(KernelState::on_load(&saved_pinned), "on_load pinned");
    assert_eq!(loaded_unconstrained.checkpoint(), Some(&cp_291));
    assert_eq!(loaded_unconstrained.verified_header_count(), 2);
    assert_eq!(
        loaded_unconstrained.verified_tip().map(Header::height),
        Some(206_292)
    );

    let loaded_pinned = ok(
        KernelState::on_load_with_checkpoint(&saved_pinned, &cp_291),
        "on_load_with_checkpoint",
    );
    assert_eq!(loaded_pinned, retro_ok);

    // (e) 0-STARK anti-downgrade (0x00, 0x01, 0x02) and anti-swap (CheckpointMismatch even with corrupted inner pack).
    let saved_none = ok(unpinned.on_save(), "save unpinned none");
    assert_eq!(
        KernelState::on_load_with_checkpoint(&saved_none, &cp_291),
        Err(SaveError::CheckpointDowngrade)
    );
    let (unpinned_page, _) = reduce(
        unpinned.clone(),
        Event::StartHeaderTip {
            request_id: RequestId(10),
        },
    );
    let (unpinned_page, _) = reduce(
        unpinned_page,
        Event::VerifiedPage {
            request_id: RequestId(10),
            upstream: UpstreamId(0),
            bytes: MAINNET_206291.to_vec(),
        },
    );
    let saved_page = ok(unpinned_page.on_save(), "save unpinned page");
    assert_eq!(
        KernelState::on_load_with_checkpoint(&saved_page, &cp_291),
        Err(SaveError::CheckpointDowngrade)
    );
    let (unpinned_pack, _) = reduce(
        unpinned,
        Event::ProofPack {
            request_id: RequestId(11),
            bytes: pack_291_292.bytes.clone(),
        },
    );
    let saved_pack = ok(unpinned_pack.on_save(), "save unpinned pack");
    assert_eq!(
        KernelState::on_load_with_checkpoint(&saved_pack, &cp_291),
        Err(SaveError::CheckpointDowngrade)
    );

    // Corrupt inner pack bytes inside saved_pinned so STARK verification would fail if reached;
    // on_load_with_checkpoint(&corrupted, &cp_292) MUST fail with CheckpointMismatch in 0 STARKs.
    let mut corrupted_inner_pack = saved_pinned.clone();
    let tail_idx = corrupted_inner_pack.len() - 1;
    corrupted_inner_pack[tail_idx] ^= 0xff;
    assert_eq!(
        KernelState::on_load_with_checkpoint(&corrupted_inner_pack, &cp_292),
        Err(SaveError::CheckpointMismatch {
            expected: cp_292.checkpoint_id(),
            observed: cp_291.checkpoint_id(),
        })
    );

    // Unknown outer anchor tag 0x99 preserves UnknownAnchorTag(0x99) even when expected_checkpoint is Some.
    let anchor_tag_off = saved_none.len() - 1;
    let mut unknown_outer = saved_none.clone();
    unknown_outer[anchor_tag_off] = 0x99;
    assert_eq!(
        KernelState::on_load_with_checkpoint(&unknown_outer, &cp_291),
        Err(SaveError::UnknownAnchorTag(0x99))
    );

    // (f) Framing negatives inside 0x03: nested 0x03, nkc1_len == 0, 1-bit NKC1 tamper, disconnected inner pack.
    let header_prefix = &saved_none[..anchor_tag_off];
    let nkc1_291 = cp_291.encode_nkc1();

    let mut nested_03 = header_prefix.to_vec();
    nested_03.push(0x03);
    nested_03.extend_from_slice(&(nkc1_291.len() as u32).to_le_bytes());
    nested_03.extend_from_slice(&nkc1_291);
    nested_03.push(0x03);
    assert_eq!(
        KernelState::on_load(&nested_03),
        Err(SaveError::UnknownAnchorTag(0x03))
    );

    let mut zero_nkc1 = header_prefix.to_vec();
    zero_nkc1.push(0x03);
    zero_nkc1.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        KernelState::on_load(&zero_nkc1),
        Err(SaveError::EmptyAnchorPayload)
    );

    let mut tampered_nkc1 = saved_pinned;
    // Flip a byte inside the embedded NKC1 block_id (header_prefix + 1 tag + 4 len + 10 offset).
    tampered_nkc1[anchor_tag_off + 1 + 4 + 10] ^= 0x01;
    assert!(matches!(
        KernelState::on_load(&tampered_nkc1),
        Err(SaveError::Checkpoint(_))
    ));

    let pack_147499 = ok(pack_verified_pages(&[MAINNET_147499]), "pack 147499");
    let mut disconnected_inner = header_prefix.to_vec();
    disconnected_inner.push(0x03);
    disconnected_inner.extend_from_slice(&(nkc1_291.len() as u32).to_le_bytes());
    disconnected_inner.extend_from_slice(&nkc1_291);
    disconnected_inner.push(0x02);
    disconnected_inner.extend_from_slice(&(pack_147499.bytes.len() as u32).to_le_bytes());
    disconnected_inner.extend_from_slice(&pack_147499.bytes);
    assert_eq!(
        KernelState::on_load_with_checkpoint(&disconnected_inner, &cp_291),
        Err(SaveError::Checkpoint(CheckpointError::DiscontinuousRange {
            checkpoint_height: 206_291,
            first_height: 147_499,
            last_height: 147_499,
        }))
    );
}

#[test]
fn t9_reducer_proof_pack_header_tip_sec01_plan_and_splicing() {
    let h_291 = verify_fixture_header(MAINNET_206291);
    let cp_291 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
            "anchor 291",
        ),
        CheckpointProof::Pinned,
    );

    let pack_147499 = ok(pack_verified_pages(&[MAINNET_147499]), "pack 147499");
    let pack_291_292 = ok(
        pack_verified_pages(&[MAINNET_206291, MAINNET_206292]),
        "pack 291..=292",
    );
    let pack_292_293 = ok(
        pack_verified_pages(&[MAINNET_206292, MAINNET_206293]),
        "pack 292..=293",
    );
    let pack_293 = ok(pack_verified_pages(&[MAINNET_206293]), "pack 293");

    let kofn = ok(KofN::new(1, vec![UpstreamId(0)]), "kofn");
    let skew = SkewPolicy::default_policy();
    let pinned = ok(
        KernelState::init_with_checkpoint(kofn, skew, cp_291.clone()),
        "init pinned",
    );

    // (a) plan_pack_verification rejects #147,499 and gapped #206,293 before STARKs.
    assert_eq!(
        pinned.plan_pack_verification(RequestId(1), pack_147499.bytes.clone()),
        Err(PackPlanError::Reducer(ReducerError::CheckpointConflict(
            CheckpointError::DiscontinuousRange {
                checkpoint_height: 206_291,
                first_height: 147_499,
                last_height: 147_499,
            }
        )))
    );
    assert_eq!(
        pinned.plan_pack_verification(RequestId(2), pack_293.bytes.clone()),
        Err(PackPlanError::Reducer(ReducerError::CheckpointConflict(
            CheckpointError::DiscontinuousRange {
                checkpoint_height: 206_291,
                first_height: 206_293,
                last_height: 206_293,
            }
        )))
    );

    // (b) [206291, 206292] then [206293] splices anchor_proof into [206291..=206293];
    //     on_save -> on_load_with_checkpoint restores all 3 headers; replaying [206291, 206292]
    //     does NOT regress anchor_proof!
    let (s1, cards1) = reduce(
        pinned.clone(),
        Event::ProofPack {
            request_id: RequestId(3),
            bytes: pack_291_292.bytes.clone(),
        },
    );
    assert!(matches!(
        cards1.as_slice(),
        [Card::ProofPackVerified {
            first_height: 206_291,
            last_height: 206_292,
            ..
        }]
    ));
    let (s2, cards2) = reduce(
        s1,
        Event::ProofPack {
            request_id: RequestId(4),
            bytes: pack_293.bytes.clone(),
        },
    );
    assert!(matches!(
        cards2.as_slice(),
        [Card::ProofPackVerified {
            first_height: 206_293,
            last_height: 206_293,
            ..
        }]
    ));
    assert_eq!(s2.verified_header_count(), 3);

    // Replay shorter earlier pack [206291, 206292] and ensure anchor_proof did not regress.
    let (s2_replayed, cards_replay) = reduce(
        s2.clone(),
        Event::ProofPack {
            request_id: RequestId(5),
            bytes: pack_291_292.bytes,
        },
    );
    assert!(matches!(
        cards_replay.as_slice(),
        [Card::ProofPackVerified {
            first_height: 206_291,
            last_height: 206_292,
            ..
        }]
    ));
    let saved_3 = ok(s2_replayed.on_save(), "save spliced 3-header pack");
    let reloaded_3 = ok(
        KernelState::on_load_with_checkpoint(&saved_3, &cp_291),
        "reload spliced 3-header pack",
    );
    assert_eq!(reloaded_3.verified_header_count(), 3);
    assert_eq!(reloaded_3.verified_tip().map(Header::height), Some(206_293));

    // (c) HeaderTip(Page #206,291) -> ProofPack([206292, 206293]) AND HeaderTip(Page #206,292) -> ProofPack([206293])
    //     upgrade Page and splice cleanly so reload restores the full chain.
    let (ht1, _) = reduce(
        pinned.clone(),
        Event::StartHeaderTip {
            request_id: RequestId(10),
        },
    );
    let (ht1, cards) = reduce(
        ht1,
        Event::VerifiedPage {
            request_id: RequestId(10),
            upstream: UpstreamId(0),
            bytes: MAINNET_206291.to_vec(),
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::HeaderTipResolved {
            outcome: QuorumOutcome::Quorum(_),
            ..
        }]
    ));
    let (ht1_ext, _) = reduce(
        ht1.clone(),
        Event::ProofPack {
            request_id: RequestId(11),
            bytes: pack_292_293.bytes,
        },
    );
    let reloaded_ext = ok(
        KernelState::on_load_with_checkpoint(&ok(ht1_ext.on_save(), "save ext"), &cp_291),
        "reload ext",
    );
    assert_eq!(
        reloaded_ext.verified_tip().map(Header::height),
        Some(206_293)
    );

    // Specifically exercise Page -> Pack upgrade inside splice_pack_onto_checkpoint_anchor:
    // HeaderTip(Page #206,292) extends cp_291 directly, then ProofPack([206293]) must upgrade Page(206292) -> [206292, 206293].
    let (ht2, _) = reduce(
        pinned,
        Event::StartHeaderTip {
            request_id: RequestId(12),
        },
    );
    let (ht2, _) = reduce(
        ht2,
        Event::VerifiedPage {
            request_id: RequestId(12),
            upstream: UpstreamId(0),
            bytes: MAINNET_206292.to_vec(),
        },
    );
    let (ht2_spliced, _) = reduce(
        ht2,
        Event::ProofPack {
            request_id: RequestId(13),
            bytes: pack_293.bytes,
        },
    );
    let reloaded_page_splice = ok(
        KernelState::on_load_with_checkpoint(
            &ok(ht2_spliced.on_save(), "save page splice"),
            &cp_291,
        ),
        "reload page splice",
    );
    assert_eq!(reloaded_page_splice.verified_header_count(), 2);
    assert_eq!(
        reloaded_page_splice.verified_tip().map(Header::height),
        Some(206_293)
    );

    // (d) SEC-01 shadow-fork regression: pinned at #206,291 with #206,291 cached,
    //     HeaderTip resolving #206,293 MUST fail closed with DisconnectedProofPack!
    let (ht_gap, _) = reduce(
        ht1,
        Event::StartHeaderTip {
            request_id: RequestId(20),
        },
    );
    let (ht_gap_after, cards_gap) = reduce(
        ht_gap,
        Event::VerifiedPage {
            request_id: RequestId(20),
            upstream: UpstreamId(0),
            bytes: MAINNET_206293.to_vec(),
        },
    );
    assert_eq!(
        cards_gap,
        vec![Card::EventRejected {
            request_id: Some(RequestId(20)),
            reason: ReducerError::DisconnectedProofPack,
        }]
    );
    assert_eq!(ht_gap_after.verified_header(206_293), None);
    assert_eq!(
        ht_gap_after.verified_tip().map(Header::height),
        Some(206_291)
    );
}

#[test]
fn t10_single_owner_filter_batch_binding_and_reducer_filter_sync() {
    // 1. Direct verify_filter_batch_for_checkpoint matrix (including TC-11 Part 2 UncheckedWithoutPrev
    //    and exact Extended { end } assertions).
    let b_40960 = digest(10);
    let b_40961 = digest(11);
    let b_40962 = digest(12);
    let f_40959 = ok(
        BlockFilter::encode(40_959, digest(9), &[Identity::FirstName(digest(100))]),
        "f_40959",
    );
    let f_40960 = ok(
        BlockFilter::encode(40_960, b_40960, &[Identity::FirstName(digest(101))]),
        "f_40960",
    );
    let f_40961 = ok(
        BlockFilter::encode(40_961, b_40961, &[Identity::FirstName(digest(102))]),
        "f_40961",
    );
    let f_40962 = ok(
        BlockFilter::encode(40_962, b_40962, &[Identity::FirstName(digest(103))]),
        "f_40962",
    );
    let f_40963 = ok(
        BlockFilter::encode(40_963, digest(13), &[Identity::FirstName(digest(104))]),
        "f_40963",
    );

    let fh_40960 = independent_filter_header(FilterHeader::GENESIS_PREV, &f_40960);
    let fh_40961 = independent_filter_header(fh_40960, &f_40961);
    let fh_40962 = independent_filter_header(fh_40961, &f_40962);

    let fa = ok(FilterAnchor::new(40_960, fh_40961), "fa 40961");
    let cp_40961 = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                40_961,
                b_40961,
                b_40960,
                170_141_183_460_469_231,
                1,
                target(&[0xff]),
                work(&[0x01, 0x02]),
                Some(fa),
            ),
            "cp 40961",
        ),
        CheckpointProof::Pinned,
    );

    // Included at fa.first_height with prev = None AND prev = Some(GENESIS_PREV).
    assert_eq!(
        verify_filter_batch_for_checkpoint(
            &cp_40961,
            None,
            &[f_40960.clone(), f_40961.clone(), f_40962.clone()]
        ),
        Ok(FilterBatchBinding::Included { end: fh_40962 })
    );
    assert_eq!(
        verify_filter_batch_for_checkpoint(
            &cp_40961,
            Some(FilterHeader::GENESIS_PREV),
            &[f_40960.clone(), f_40961.clone()]
        ),
        Ok(FilterBatchBinding::Included { end: fh_40961 })
    );
    // Mid-epoch Included with prev = Some(fh_40960) verifies; with prev = None returns UncheckedWithoutPrev!
    assert_eq!(
        verify_filter_batch_for_checkpoint(
            &cp_40961,
            Some(fh_40960),
            &[f_40961.clone(), f_40962.clone()]
        ),
        Ok(FilterBatchBinding::Included { end: fh_40962 })
    );
    assert_eq!(
        verify_filter_batch_for_checkpoint(&cp_40961, None, &[f_40961.clone(), f_40962.clone()]),
        Ok(FilterBatchBinding::UncheckedWithoutPrev)
    );
    // Extended [40962] with prev = None AND prev = Some(fh_40961) returns exact Extended { end: fh_40962 }.
    assert_eq!(
        verify_filter_batch_for_checkpoint(&cp_40961, None, core::slice::from_ref(&f_40962)),
        Ok(FilterBatchBinding::Extended { end: fh_40962 })
    );
    assert_eq!(
        verify_filter_batch_for_checkpoint(
            &cp_40961,
            Some(fh_40961),
            core::slice::from_ref(&f_40962)
        ),
        Ok(FilterBatchBinding::Extended { end: fh_40962 })
    );
    // Extended with wrong prev fails closed.
    assert_eq!(
        verify_filter_batch_for_checkpoint(
            &cp_40961,
            Some(fh_40960),
            core::slice::from_ref(&f_40962)
        ),
        Err(CheckpointError::FilterHeaderMismatch {
            expected: fh_40961,
            observed: fh_40960,
        })
    );
    // Out-of-range [40963] returns OutOfRange.
    assert_eq!(
        verify_filter_batch_for_checkpoint(&cp_40961, None, core::slice::from_ref(&f_40963)),
        Ok(FilterBatchBinding::OutOfRange)
    );
    // first_h < fa.first_height fails with FilterAnchorFirstHeightMismatch.
    assert_eq!(
        verify_filter_batch_for_checkpoint(
            &cp_40961,
            None,
            &[f_40959, f_40960.clone(), f_40961.clone()]
        ),
        Err(CheckpointError::FilterAnchorFirstHeightMismatch {
            anchor_first_height: 40_960,
            batch_first_height: 40_959,
        })
    );

    // 2. Real mainnet Event::FilterBatch end-to-end through reducer (pinned at #206,292 with
    //    FilterAnchor { first_height: 204_800 } tested via real headers #206,291..=#206,293;
    //    use a synthetic FilterAnchor at #206,291 with first_height 204_800 only for epoch-alignment
    //    or test direct Event::FilterBatch on a real #206,291..=#206,293 pack).
    //    Note: FilterAnchor requires first_height % 2048 == 0, so #206,291's epoch starts at 204_800
    //    (1491 blocks before 206_291). For Event::FilterBatch with prev = None, we test:
    //    - Extended [206292, 206293] against cp_291 (enters verify_filter_batch_for_checkpoint -> Extended)
    //    - Included [206291, 206292] against cp_291 (mid-epoch with prev = None -> UncheckedWithoutPrev)
    let h_291 = verify_fixture_header(MAINNET_206291);
    let h_292 = verify_fixture_header(MAINNET_206292);
    let h_293 = verify_fixture_header(MAINNET_206293);
    let watch_id = Identity::FirstName(digest(777));
    let f_291 = ok(
        BlockFilter::encode(206_291, h_291.block_id(), &[watch_id]),
        "f_291",
    );
    let f_292 = ok(
        BlockFilter::encode(206_292, h_292.block_id(), &[watch_id]),
        "f_292",
    );
    let f_293 = ok(BlockFilter::encode(206_293, h_293.block_id(), &[]), "f_293");
    let fa_291 = ok(
        FilterAnchor::new(204_800, FilterHeader([0x5a; 32])),
        "fa 291",
    );
    let cp_291_fa = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_291, Some(fa_291)),
            "cp 291 fa",
        ),
        CheckpointProof::Pinned,
    );
    let pack_all = ok(
        pack_verified_pages(&[MAINNET_206291, MAINNET_206292, MAINNET_206293]),
        "pack all",
    );
    let kofn = ok(KofN::new(1, vec![UpstreamId(0)]), "kofn");
    let state = ok(
        KernelState::init_with_checkpoint(kofn, SkewPolicy::default_policy(), cp_291_fa),
        "init cp_291_fa",
    );
    let (state, _) = reduce(
        state,
        Event::SetWatchlist {
            entries: vec![watch_id],
        },
    );
    let (state, _) = reduce(
        state,
        Event::ProofPack {
            request_id: RequestId(1),
            bytes: pack_all.bytes,
        },
    );

    // Extended batch [206292, 206293] enters verify_filter_batch_for_checkpoint -> Extended and resolves hit at 206292.
    let (state, _) = reduce(
        state,
        Event::StartFilterSync {
            request_id: RequestId(2),
            from_height: 206_292,
            to_height: 206_293,
        },
    );
    let batch_ext = ok(encode_filter_batch(&[f_292.clone(), f_293]), "encode ext");
    let (state, cards) = reduce(
        state,
        Event::FilterBatch {
            request_id: RequestId(2),
            upstream: UpstreamId(0),
            bytes: batch_ext,
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::FilterScanResolved {
            from_height: 206_292,
            to_height: 206_293,
            outcome: QuorumOutcome::Quorum(ref qv),
            ..
        }] if qv.value == vec![206_292]
    ));

    // Tampered filter inside Included [206291, 206292] with wrong block_id at 206291 fails with BlockIdMismatch.
    let (state, _) = reduce(
        state,
        Event::StartFilterSync {
            request_id: RequestId(3),
            from_height: 206_291,
            to_height: 206_292,
        },
    );
    let bad_f_291 = ok(
        BlockFilter::encode(206_291, digest(999), &[watch_id]),
        "bad f_291",
    );
    let bad_batch = ok(encode_filter_batch(&[bad_f_291, f_292]), "encode bad");
    let (_, cards_bad) = reduce(
        state,
        Event::FilterBatch {
            request_id: RequestId(3),
            upstream: UpstreamId(0),
            bytes: bad_batch,
        },
    );
    assert!(matches!(
        cards_bad.as_slice(),
        [Card::FilterScanResolved {
            outcome: QuorumOutcome::QuorumNotMet(ref nm),
            ..
        }] if matches!(
            nm.failures.as_slice(),
            [(UpstreamId(0), UpstreamFailure::Filter(FilterError::BlockIdMismatch { height: 206_291, .. }))]
        )
    ));
    let _ = f_291;
}

#[test]
fn t11_plan_pack_unverified_suffix_skips_pre_checkpoint_and_cached_headers_with_exact_parity() {
    let pack_291 = ok(pack_verified_pages(&[MAINNET_206291]), "pack 291");
    let pack_291_292 = ok(
        pack_verified_pages(&[MAINNET_206291, MAINNET_206292]),
        "pack 291..292",
    );
    let pack_292_293 = ok(
        pack_verified_pages(&[MAINNET_206292, MAINNET_206293]),
        "pack 292..293",
    );
    let pack_293 = ok(pack_verified_pages(&[MAINNET_206293]), "pack 293");
    let pack_all = ok(
        pack_verified_pages(&[MAINNET_206291, MAINNET_206292, MAINNET_206293]),
        "pack all",
    );

    let kofn = ok(KofN::new(1, vec![UpstreamId(0)]), "kofn");
    let skew = SkewPolicy::default_policy();
    let h_291 = verify_fixture_header(MAINNET_206291);
    let h_292 = verify_fixture_header(MAINNET_206292);
    let cp_291 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_291, None),
            "anchor 291",
        ),
        CheckpointProof::Pinned,
    );
    let cp_292 = Checkpoint::new(
        ok(
            CheckpointAnchor::from_header(Network::Mainnet, &h_292, None),
            "anchor 292",
        ),
        CheckpointProof::Pinned,
    );

    // (a) Cold start pinned mid-pack (#206,292 inside [206291..=206293]):
    //     plan skips pre-checkpoint #206,291 (verify_from_index == 1) and slices exact [206292, 206293].
    let cold_292 = ok(
        KernelState::init_with_checkpoint(kofn.clone(), skew, cp_292.clone()),
        "init cp 292",
    );
    let Ok(plan_cold) = cold_292.plan_pack_verification(RequestId(2), pack_all.bytes.clone())
    else {
        panic!("plan cold cp 292 failed");
    };
    assert_eq!(plan_cold.verify_from_index(), 1);
    let suffix_cold = ok(plan_cold.unverified_suffix_pack(), "suffix cold cp 292");
    assert_eq!(suffix_cold, pack_292_293.bytes);

    let (cold_292, cards) = reduce(
        cold_292,
        Event::ProofPack {
            request_id: RequestId(2),
            bytes: suffix_cold,
        },
    );
    assert!(matches!(
        cards.as_slice(),
        [Card::ProofPackVerified {
            first_height: 206_292,
            last_height: 206_293,
            ..
        }]
    ));
    assert_eq!(cold_292.verified_header_count(), 2);
    assert!(cold_292.verified_header(206_291).is_none());
    let saved_cold = ok(cold_292.on_save(), "save cold cp 292");
    let reloaded_cold = ok(
        KernelState::on_load_with_checkpoint(&saved_cold, &cp_292),
        "reload cold cp 292",
    );
    assert_eq!(reloaded_cold.verified_header_count(), 2);
    assert_eq!(reloaded_cold.verified_tip(), cold_292.verified_tip());

    // Stale pinned replay of [206291..=206293] when tip is already #206,293 under cp_292
    // clamps verify_from_index to cp_292 (index 1), never falling back to 0 (#206,291).
    let Ok(plan_stale_replay) =
        cold_292.plan_pack_verification(RequestId(20), pack_all.bytes.clone())
    else {
        panic!("plan stale pinned replay failed");
    };
    assert_eq!(plan_stale_replay.verify_from_index(), 1);
    assert_eq!(
        ok(
            plan_stale_replay.unverified_suffix_pack(),
            "stale pinned replay suffix"
        ),
        pack_292_293.bytes
    );

    // (b) Warm multi-block catch-up pinned at #206,291:
    //     [#206,291] cached -> overlapping [206291..=206293] skips #206,291 (suffix = [206292, 206293]),
    //     splices onto anchor_proof, and yields bit-for-bit identical tip + NKS1 to full-pack verification.
    let warm_291 = ok(
        KernelState::init_with_checkpoint(kofn.clone(), skew, cp_291.clone()),
        "init cp 291",
    );
    let (warm_291, _) = reduce(
        warm_291,
        Event::ProofPack {
            request_id: RequestId(3),
            bytes: pack_291.bytes,
        },
    );
    let Ok(plan_warm) = warm_291.plan_pack_verification(RequestId(4), pack_all.bytes.clone())
    else {
        panic!("plan warm cp 291 failed");
    };
    assert_eq!(plan_warm.verify_from_index(), 1);
    let suffix_warm = ok(plan_warm.unverified_suffix_pack(), "suffix warm cp 291");
    assert_eq!(suffix_warm, pack_292_293.bytes);

    let (warm_291, _) = reduce(
        warm_291,
        Event::ProofPack {
            request_id: RequestId(4),
            bytes: suffix_warm,
        },
    );
    assert_eq!(warm_291.verified_header_count(), 3);
    let saved_warm = ok(warm_291.on_save(), "save warm cp 291");

    // Single-entry suffix splice path ([206291, 206292] cached -> [206291..=206293] yields exact
    // pack_293, splices onto [206291, 206292], and matches baseline NKS1 bit-for-bit!).
    let single_suffix_state = ok(
        KernelState::init_with_checkpoint(kofn.clone(), skew, cp_291.clone()),
        "init single suffix",
    );
    let (single_suffix_state, _) = reduce(
        single_suffix_state,
        Event::ProofPack {
            request_id: RequestId(5),
            bytes: pack_291_292.bytes,
        },
    );
    let Ok(plan_one) =
        single_suffix_state.plan_pack_verification(RequestId(6), pack_all.bytes.clone())
    else {
        panic!("plan 1-block suffix failed");
    };
    assert_eq!(plan_one.verify_from_index(), 2);
    let suffix_one = ok(plan_one.unverified_suffix_pack(), "1-block suffix");
    assert_eq!(suffix_one, pack_293.bytes);
    let (single_suffix_state, _) = reduce(
        single_suffix_state,
        Event::ProofPack {
            request_id: RequestId(6),
            bytes: suffix_one,
        },
    );
    let saved_spliced = ok(single_suffix_state.on_save(), "save spliced");

    // Exact NKS1 byte parity on splice + minimal Extended reload parity on direct extension!
    let baseline = ok(
        KernelState::init_with_checkpoint(kofn, skew, cp_291.clone()),
        "init baseline",
    );
    let (baseline, _) = reduce(
        baseline,
        Event::ProofPack {
            request_id: RequestId(7),
            bytes: pack_all.bytes,
        },
    );
    let saved_baseline = ok(baseline.on_save(), "save baseline");
    assert_eq!(saved_spliced, saved_baseline);
    assert!(saved_warm.len() < saved_baseline.len());
    let reloaded_warm = ok(
        KernelState::on_load_with_checkpoint(&saved_warm, &cp_291),
        "reload warm cp 291",
    );
    assert_eq!(reloaded_warm.verified_header_count(), 2);
    assert_eq!(reloaded_warm.verified_tip(), baseline.verified_tip());
}

#[test]
fn t12_header_only_filter_batch_and_block_details_checkpoint_checks() {
    use nocket_core::checkpoint::{
        verify_block_details_against_checkpoint, verify_filter_batch_for_checkpoint,
        FilterBatchBinding,
    };
    use nocket_core::rpc::{BlockDetails, CoinbaseSplit};

    let b_99 = digest(99);
    let b_100 = digest(100);
    let b_101 = digest(101);
    let cp = Checkpoint::new(
        ok(
            CheckpointAnchor::new(
                Network::Mainnet,
                40_100,
                b_100,
                b_99,
                170_141_183_460_469_231,
                12,
                target(&[0x42]),
                work(&[0x99, 0x01]),
                None,
            ),
            "header-only anchor",
        ),
        CheckpointProof::Pinned,
    );
    let stark_cp = Checkpoint::new(
        cp.anchor().clone(),
        CheckpointProof::StarkV1(ok(StarkV1Proof::new(vec![0xab; 16]), "stark")),
    );

    let f_99 = ok(BlockFilter::encode(40_099, b_99, &[]), "f_99");
    let f_100 = ok(BlockFilter::encode(40_100, b_100, &[]), "f_100");
    let f_101 = ok(BlockFilter::encode(40_101, b_101, &[]), "f_101");
    let f_99_bad = ok(BlockFilter::encode(40_099, digest(777), &[]), "f_99_bad");
    let f_100_bad = ok(BlockFilter::encode(40_100, digest(888), &[]), "f_100_bad");

    assert_eq!(
        verify_filter_batch_for_checkpoint(
            &cp,
            None,
            &[f_99.clone(), f_100.clone(), f_101.clone()]
        ),
        Ok(FilterBatchBinding::HeaderOnlyIncluded)
    );
    assert_eq!(
        verify_filter_batch_for_checkpoint(&cp, None, core::slice::from_ref(&f_101)),
        Ok(FilterBatchBinding::NoFilterAnchor)
    );
    assert_eq!(
        verify_filter_batch_for_checkpoint(&cp, None, &[f_99_bad, f_100.clone()]),
        Err(CheckpointError::FilterBlockIdMismatch { height: 40_099 })
    );
    assert_eq!(
        verify_filter_batch_for_checkpoint(&cp, None, &[f_99, f_100_bad]),
        Err(CheckpointError::FilterBlockIdMismatch { height: 40_100 })
    );

    let exact = BlockDetails {
        block_id: b_100,
        height: 40_100,
        parent: b_99,
        pow_present: true,
        timestamp: cp.anchor().timestamp(),
        epoch_counter: cp.anchor().epoch_counter(),
        target: cp.anchor().target().clone(),
        accumulated_work: cp.anchor().accumulated_work().clone(),
        tx_ids: Vec::new(),
        coinbase: CoinbaseSplit::V1(Vec::new()),
        msg_raw: Vec::new(),
        version: 1,
    };
    // StarkV1 proof-gate-first on verify_block_details_against_checkpoint.
    assert_eq!(
        verify_block_details_against_checkpoint(&stark_cp, &exact),
        Err(CheckpointError::UnsupportedProofKind)
    );
    assert_eq!(verify_block_details_against_checkpoint(&cp, &exact), Ok(()));
    let mut bad_ts = exact.clone();
    bad_ts.timestamp += 1;
    assert_eq!(
        verify_block_details_against_checkpoint(&cp, &bad_ts),
        Err(CheckpointError::HitBlockMismatch { height: 40_100 })
    );
    let mut bad_prev = exact.clone();
    bad_prev.height = 40_099;
    bad_prev.block_id = digest(999);
    assert_eq!(
        verify_block_details_against_checkpoint(&cp, &bad_prev),
        Err(CheckpointError::HitBlockMismatch { height: 40_099 })
    );
    let mut bad_next = exact;
    bad_next.height = 40_101;
    bad_next.parent = digest(999);
    assert_eq!(
        verify_block_details_against_checkpoint(&cp, &bad_next),
        Err(CheckpointError::HitBlockMismatch { height: 40_101 })
    );
}
