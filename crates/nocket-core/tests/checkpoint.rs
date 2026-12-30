//! Non-vacuous tests for `nocket_core::checkpoint` (`NKC1` wire mold, domain-separated
//! `checkpoint_id`, reserved `StarkV1` max-fill bound & fail-closed gate ordering, real mainnet
//! AiPow/ZkPow inclusion & immediate extension, pre-STARK DoS gate, `FilterAnchor` chain binding,
//! and exact canonical JSON projection).

use nocket_core::checkpoint::{
    format_bignum_be_hex, verify_filter_header_against_checkpoint,
    verify_headers_against_checkpoint, verify_pack_against_checkpoint, Checkpoint,
    CheckpointAnchor, CheckpointBindingKind, CheckpointError, CheckpointId, CheckpointProof,
    FilterAnchor, Network, StarkV1Proof, CHECKPOINT_ID_DOMAIN, CHECKPOINT_STARK_V1_DIGEST_DOMAIN,
    MAX_CHECKPOINT_ANCHOR_BYTES, MAX_CHECKPOINT_BYTES, MAX_STARK_V1_PROOF_BYTES, NKC1_MAGIC,
};
use nocket_core::filter::{BlockFilter, FilterError, FilterHeader};
use nocket_core::reducer::{pack_verified_pages, MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES};
use nocket_core::rpc::Identity;
use nocket_core::{BigNum, Digest, Header, Target, VerifyError, Work};
use nocket_pow::work::MAX_TIP5_ATOM;
use nocket_pow::{split_header_pack, verify_header_pack, verify_page};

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
