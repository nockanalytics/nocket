use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;

use crate::bignum::{block_work, BigNum, Target, MAX_TIP5_ATOM};
use crate::epoch::{
    ProofVersion, CANONICAL_POW_POLYNOMIAL_HEIGHT, POW_ITEMS, POW_LEN, PROOF_VERSION_1_START,
    PROOF_VERSION_2_START, PROOF_VERSION_3_START, ZK_POW_V5_PHASE,
};
use crate::error::VerifyError;
use crate::header::{compute_block_commitment, Digest, ProofKind};
use crate::jam::Noun;
use crate::pack::{parse_v1_page, verify_page, ParsedPage};
use crate::tip5::GOLDILOCKS_P;
use crate::zkpow::field::Belt;
use crate::zkpow::identity::{
    check_zk_target, compute_zk_pow_block_id, hash_proof_for_block, hash_proof_objects, pow_prefix,
    proof_to_pow,
};
use crate::zkpow::merk::MAX_MERK_PATH_LEN;
use crate::zkpow::proof::{
    Proof, ProofData, MAX_HEIGHTS_LEN, MAX_POLY_WORDS, MAX_PROOF_OBJECTS, SHAPE_WALK_MAX_NODES,
};

const MAINNET_ZKPOW_147499: &[u8] = include_bytes!("../../tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_AIPOW_206291: &[u8] = include_bytes!("../../tests/fixtures/mainnet_aipow_206291.jam");
const MAINNET_ZKPOW_206292: &[u8] = include_bytes!("../../tests/fixtures/mainnet_zkpow_206292.jam");
const MAINNET_AIPOW_206293: &[u8] = include_bytes!("../../tests/fixtures/mainnet_aipow_206293.jam");

fn ok_or_panic<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn commitment_for(page: &ParsedPage) -> Digest {
    ok_or_panic(
        compute_block_commitment(
            page.parent,
            page.tx_ids_root,
            page.coinbase_root,
            page.timestamp,
            page.epoch_counter,
            &page.target,
            &page.accumulated_work,
            page.height,
            &page.msg,
        ),
        "compute_block_commitment",
    )
}

fn hoon_list(items: &[Rc<Noun>]) -> Rc<Noun> {
    let mut acc = Noun::zero();
    for item in items.iter().rev() {
        acc = Noun::cell(Rc::clone(item), acc);
    }
    acc
}

fn digest_noun(belts: [u64; 5]) -> Rc<Noun> {
    Noun::cell(
        Noun::from_u64(belts[0]),
        Noun::cell(
            Noun::from_u64(belts[1]),
            Noun::cell(
                Noun::from_u64(belts[2]),
                Noun::cell(Noun::from_u64(belts[3]), Noun::from_u64(belts[4])),
            ),
        ),
    )
}

/// Build canonical exact-shape bpoly atom `[len dat]` where `dat` has terminal bit `1` at `len*64`.
fn exact_bpoly_noun(words: &[u64]) -> Rc<Noun> {
    let mut bytes = Vec::with_capacity(words.len() * 8 + 1);
    for &w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes.push(1);
    Noun::cell(
        Noun::from_u64(words.len() as u64),
        Noun::from_atom_bytes_trimmed(&bytes),
    )
}

/// Build canonical exact-shape fpoly atom `[len dat]` where `dat` has terminal bit `1` at `len*3*64`.
fn exact_fpoly_noun(felts: &[[u64; 3]]) -> Rc<Noun> {
    let mut bytes = Vec::with_capacity(felts.len() * 24 + 1);
    for f in felts {
        for &w in f {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
    }
    bytes.push(1);
    Noun::cell(
        Noun::from_u64(felts.len() as u64),
        Noun::from_atom_bytes_trimmed(&bytes),
    )
}

fn tagged(tag: &[u8], body: Rc<Noun>) -> Rc<Noun> {
    Noun::cell(Noun::from_atom_bytes_trimmed(tag), body)
}

fn puzzle_noun(com: [u64; 5], nonce: [u64; 5], len: u64, p: Rc<Noun>) -> Rc<Noun> {
    tagged(
        b"puzzle",
        Noun::cell(
            digest_noun(com),
            Noun::cell(digest_noun(nonce), Noun::cell(Noun::from_u64(len), p)),
        ),
    )
}

fn proof_noun(ver: u64, objects: &[Rc<Noun>], hashes: &[Rc<Noun>], read_index: u64) -> Rc<Noun> {
    Noun::cell(
        Noun::from_u64(ver),
        Noun::cell(
            hoon_list(objects),
            Noun::cell(hoon_list(hashes), Noun::from_u64(read_index)),
        ),
    )
}

// ---------------------------------------------------------------------------
// 1. Real Live Mainnet Fixtures & Mixed-Puzzle Continuity
// ---------------------------------------------------------------------------

#[test]
fn mainnet_zkpow_v3_147499_molds_and_recomputes_exact_block_id() {
    let page = ok_or_panic(parse_v1_page(MAINNET_ZKPOW_147499), "parse 147499");
    assert_eq!(page.height, 147_499);
    assert_eq!(page.pow_kind, ProofKind::ZkPow);
    assert_eq!(
        page.declared_block_id.to_base58(),
        "9vKX1PJTgBe1fpfiCdCrr7om1GCYomqccFcv4mqqiEFLoXzmmCaDC5D"
    );

    let commitment = commitment_for(&page);
    let proof = ok_or_panic(
        Proof::from_noun(page.pow_artifact.as_ref(), page.height),
        "mold V3 proof",
    );
    assert_eq!(proof.version, ProofVersion::V3);
    assert_eq!(proof.objects.len(), 71);

    assert_eq!(proof.check_puzzle(commitment), Ok(()));
    assert_eq!(proof.check_canonical_polynomials(page.height), Ok(()));
    assert_eq!(proof.check_fresh_stream(), Ok(()));
    assert_eq!(check_zk_target(&proof, &page.target), Ok(()));

    let proof_for_block = ok_or_panic(hash_proof_for_block(&proof), "hash_proof_for_block V3");
    let computed_id = ok_or_panic(
        compute_zk_pow_block_id(proof_for_block, commitment),
        "compute_zk_pow_block_id V3",
    );
    assert_eq!(computed_id, page.declared_block_id);
}

#[test]
fn mainnet_zkpow_v5_206292_molds_and_recomputes_exact_block_id() {
    let page = ok_or_panic(parse_v1_page(MAINNET_ZKPOW_206292), "parse 206292");
    assert_eq!(page.height, 206_292);
    assert_eq!(page.pow_kind, ProofKind::ZkPow);
    assert_eq!(
        page.declared_block_id.to_base58(),
        "7jHmxzZXqSuqZjNJcKDAH1vAYVvt17UJ1XkSENj28zDwyYRA1eyDLXj"
    );

    let commitment = commitment_for(&page);
    let proof = ok_or_panic(
        Proof::from_noun(page.pow_artifact.as_ref(), page.height),
        "mold V5 proof",
    );
    assert_eq!(proof.version, ProofVersion::V5);
    assert_eq!(proof.objects.len(), 71);

    assert_eq!(proof.check_puzzle(commitment), Ok(()));
    assert_eq!(proof.check_canonical_polynomials(page.height), Ok(()));
    assert_eq!(proof.check_fresh_stream(), Ok(()));
    assert_eq!(check_zk_target(&proof, &page.target), Ok(()));

    let proof_for_block = ok_or_panic(hash_proof_for_block(&proof), "hash_proof_for_block V5");
    let computed_id = ok_or_panic(
        compute_zk_pow_block_id(proof_for_block, commitment),
        "compute_zk_pow_block_id V5",
    );
    assert_eq!(computed_id, page.declared_block_id);
}

#[test]
fn mainnet_mixed_puzzle_chain_206291_206292_206293_continuity_and_fail_closed_boundary() {
    let p206291 = ok_or_panic(parse_v1_page(MAINNET_AIPOW_206291), "parse 206291");
    let p206292 = ok_or_panic(parse_v1_page(MAINNET_ZKPOW_206292), "parse 206292");
    let p206293 = ok_or_panic(parse_v1_page(MAINNET_AIPOW_206293), "parse 206293");

    assert_eq!(p206291.height, 206_291);
    assert_eq!(p206292.height, 206_292);
    assert_eq!(p206293.height, 206_293);
    assert_eq!(p206291.pow_kind, ProofKind::AiPow);
    assert_eq!(p206292.pow_kind, ProofKind::ZkPow);
    assert_eq!(p206293.pow_kind, ProofKind::AiPow);

    assert_eq!(p206292.parent, p206291.declared_block_id);
    assert_eq!(p206293.parent, p206292.declared_block_id);

    let w206292 = ok_or_panic(
        block_work(p206292.height, p206292.pow_kind, &p206292.target),
        "block_work 206292",
    );
    assert_eq!(
        p206291.accumulated_work.checked_add(&w206292),
        Ok(p206292.accumulated_work.clone())
    );

    let w206293 = ok_or_panic(
        block_work(p206293.height, p206293.pow_kind, &p206293.target),
        "block_work 206293",
    );
    assert_eq!(
        p206292.accumulated_work.checked_add(&w206293),
        Ok(p206293.accumulated_work.clone())
    );

    // Public Header constructor now verifies both AiPow and hardened ZkPow pages end-to-end.
    let h206291 = ok_or_panic(verify_page(MAINNET_AIPOW_206291), "verify_page 206291");
    let h206292 = ok_or_panic(verify_page(MAINNET_ZKPOW_206292), "verify_page 206292");
    let h206293 = ok_or_panic(verify_page(MAINNET_AIPOW_206293), "verify_page 206293");
    let h147499 = ok_or_panic(verify_page(MAINNET_ZKPOW_147499), "verify_page 147499");
    assert_eq!(h206291.block_id(), p206291.declared_block_id);
    assert_eq!(h206292.block_id(), p206292.declared_block_id);
    assert_eq!(h206292.pow_kind(), ProofKind::ZkPow);
    assert_eq!(h206293.block_id(), p206293.declared_block_id);
    assert_eq!(h147499.pow_kind(), ProofKind::ZkPow);
    assert_eq!(h147499.height(), 147_499);
}

// ---------------------------------------------------------------------------
// 2. Version Schedule, V0/V1/V2 Coverage, Prefix Rules & V3 vs V5 Sensitivity
// ---------------------------------------------------------------------------

#[test]
fn proof_version_mold_refuses_unknown_versions_and_height_mismatches() {
    // Unknown version 4, 6, and non-atom cell.
    assert_eq!(
        Proof::from_noun(proof_noun(4, &[], &[], 0).as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::InvalidZkProofVersion(4))
    );
    assert_eq!(
        Proof::from_noun(proof_noun(6, &[], &[], 0).as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::InvalidZkProofVersion(6))
    );
    let cell_ver = Noun::cell(
        Noun::cell(Noun::from_u64(3), Noun::from_u64(0)),
        Noun::cell(Noun::zero(), Noun::cell(Noun::zero(), Noun::zero())),
    );
    assert_eq!(
        Proof::from_noun(cell_ver.as_ref(), PROOF_VERSION_3_START),
        Err(VerifyError::InvalidZkProofStructure)
    );

    // Height mismatches across V3 / V5 boundary.
    assert_eq!(
        Proof::from_noun(proof_noun(3, &[], &[], 0).as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::InvalidProofVersionForHeight {
            version: ProofVersion::V3,
            height: ZK_POW_V5_PHASE,
        })
    );
    assert_eq!(
        Proof::from_noun(proof_noun(5, &[], &[], 0).as_ref(), ZK_POW_V5_PHASE - 1),
        Err(VerifyError::InvalidProofVersionForHeight {
            version: ProofVersion::V5,
            height: ZK_POW_V5_PHASE - 1,
        })
    );

    // TC-05: A V2-tagged proof containing a legacy non-exact poly MUST fail at height 147_500
    // with InvalidProofVersionForHeight right at the mold edge before touching objects.
    let mut legacy_dat = Vec::new();
    legacy_dat.extend_from_slice(&7u64.to_le_bytes());
    legacy_dat.push(2); // bit_len = 66 (legacy-valid, hardened-invalid)
    let legacy_poly = tagged(
        b"poly",
        Noun::cell(
            Noun::from_u64(1),
            Noun::from_atom_bytes_trimmed(&legacy_dat),
        ),
    );
    assert_eq!(
        Proof::from_noun(
            proof_noun(2, &[legacy_poly], &[], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::InvalidProofVersionForHeight {
            version: ProofVersion::V2,
            height: ZK_POW_V5_PHASE,
        })
    );
}

#[test]
fn legacy_v0_v1_v2_proof_to_pow_and_hash_proof_for_block() {
    let mut objs = Vec::with_capacity(POW_ITEMS + 1);
    for i in 0..(POW_ITEMS + 1) as u64 {
        objs.push(tagged(b"m-root", digest_noun([i + 1, 2, 3, 4, 5])));
    }

    let v3_proof = ok_or_panic(
        Proof::from_noun(proof_noun(3, &objs, &[], 0).as_ref(), PROOF_VERSION_3_START),
        "mold V3 8-obj",
    );
    let v3_pow = ok_or_panic(proof_to_pow(&v3_proof), "v3 proof_to_pow");

    for (ver_u64, height, expected_ver) in [
        (0u64, 0u64, ProofVersion::V0),
        (1, PROOF_VERSION_1_START, ProofVersion::V1),
        (2, PROOF_VERSION_2_START, ProofVersion::V2),
    ] {
        let proof = ok_or_panic(
            Proof::from_noun(proof_noun(ver_u64, &objs, &[], 0).as_ref(), height),
            "mold legacy proof",
        );
        assert_eq!(proof.version, expected_ver);

        // Untagged proof_to_pow equals hash_proof_objects(&objects[..POW_ITEMS]).to_bignum()
        // and differs from the %zkpow-v3 wrapped digest on identical objects.
        let expected_pow = ok_or_panic(
            hash_proof_objects(&proof.objects[..POW_ITEMS]),
            "hash_proof_objects prefix",
        )
        .to_bignum();
        let actual_pow = ok_or_panic(proof_to_pow(&proof), "legacy proof_to_pow");
        assert_eq!(actual_pow, expected_pow);
        assert_ne!(actual_pow, v3_pow);

        // hash_proof_for_block equals full hash_proof_objects(&objects) and moves when obj 7 mutates.
        let full_hash = ok_or_panic(hash_proof_objects(&proof.objects), "full hash");
        let blk_hash = ok_or_panic(hash_proof_for_block(&proof), "legacy blk hash");
        assert_eq!(blk_hash, full_hash);

        let mut mutated = proof.clone();
        mutated.objects[POW_ITEMS] = ProofData::MRoot {
            p: [999, 2, 3, 4, 5],
        };
        let mutated_blk = ok_or_panic(hash_proof_for_block(&mutated), "mutated legacy blk");
        assert_ne!(mutated_blk, blk_hash);
    }
}

#[test]
fn pow_prefix_fails_closed_on_short_proofs_and_v3_vs_v5_sensitivity() {
    let six_objs: Vec<Rc<Noun>> = (0..6u64)
        .map(|i| tagged(b"m-root", digest_noun([i + 1, 0, 0, 0, 0])))
        .collect();
    let v3_short = ok_or_panic(
        Proof::from_noun(
            proof_noun(3, &six_objs, &[], 0).as_ref(),
            PROOF_VERSION_3_START,
        ),
        "mold V3 6-obj",
    );
    assert_eq!(
        pow_prefix(&v3_short),
        Err(VerifyError::ZkProofPrefixTooShort)
    );
    assert_eq!(
        proof_to_pow(&v3_short),
        Err(VerifyError::ZkProofPrefixTooShort)
    );

    let v5_empty = ok_or_panic(
        Proof::from_noun(proof_noun(5, &[], &[], 0).as_ref(), ZK_POW_V5_PHASE),
        "mold V5 0-obj",
    );
    assert_eq!(
        pow_prefix(&v5_empty),
        Err(VerifyError::ZkProofPrefixTooShort)
    );
    assert_eq!(
        proof_to_pow(&v5_empty),
        Err(VerifyError::ZkProofPrefixTooShort)
    );
    assert_eq!(
        hash_proof_for_block(&v5_empty),
        Err(VerifyError::ZkProofPrefixTooShort)
    );

    let mut seven_objs = six_objs;
    seven_objs.push(tagged(b"m-root", digest_noun([7, 0, 0, 0, 0])));
    let v3_exact = ok_or_panic(
        Proof::from_noun(
            proof_noun(3, &seven_objs, &[], 0).as_ref(),
            PROOF_VERSION_3_START,
        ),
        "mold V3 7-obj",
    );
    let prefix = ok_or_panic(pow_prefix(&v3_exact), "v3 7-obj prefix");
    assert_eq!(prefix.len(), POW_ITEMS);

    // Real mainnet V3 & V5 sensitivity checks.
    let p_v3 = ok_or_panic(parse_v1_page(MAINNET_ZKPOW_147499), "parse v3");
    let proof_v3 = ok_or_panic(
        Proof::from_noun(p_v3.pow_artifact.as_ref(), p_v3.height),
        "mold v3",
    );
    let p_v5 = ok_or_panic(parse_v1_page(MAINNET_ZKPOW_206292), "parse v5");
    let proof_v5 = ok_or_panic(
        Proof::from_noun(p_v5.pow_artifact.as_ref(), p_v5.height),
        "mold v5",
    );

    let v3_blk = ok_or_panic(hash_proof_for_block(&proof_v3), "v3 blk");
    let v3_pow = ok_or_panic(proof_to_pow(&proof_v3), "v3 pow");
    let v5_blk = ok_or_panic(hash_proof_for_block(&proof_v5), "v5 blk");
    let v5_pow = ok_or_panic(proof_to_pow(&proof_v5), "v5 pow");

    // Mutating object 1 changes V3 hash_proof_for_block, leaves V5 hash_proof_for_block unchanged.
    let mut v3_mut1 = proof_v3.clone();
    v3_mut1.objects[1] = ProofData::MRoot { p: [1, 2, 3, 4, 5] };
    assert_ne!(
        ok_or_panic(hash_proof_for_block(&v3_mut1), "v3 mut1"),
        v3_blk
    );
    let mut v5_mut1 = proof_v5.clone();
    v5_mut1.objects[1] = ProofData::MRoot { p: [1, 2, 3, 4, 5] };
    assert_eq!(
        ok_or_panic(hash_proof_for_block(&v5_mut1), "v5 mut1"),
        v5_blk
    );

    // Mutating hashes or read_index changes V3 hash_proof_for_block.
    let mut v3_mut_h = proof_v3.clone();
    v3_mut_h.hashes.push([1, 2, 3, 4, 5]);
    assert_ne!(
        ok_or_panic(hash_proof_for_block(&v3_mut_h), "v3 mut hashes"),
        v3_blk
    );
    let mut v3_mut_ri = proof_v3.clone();
    v3_mut_ri.read_index = 1;
    assert_ne!(
        ok_or_panic(hash_proof_for_block(&v3_mut_ri), "v3 mut read_index"),
        v3_blk
    );

    // Mutating object 0 nonce changes BOTH proof_to_pow and hash_proof_for_block on V3 and V5.
    let mut v3_mut_nonce = proof_v3.clone();
    if let ProofData::Puzzle { ref mut nonce, .. } = v3_mut_nonce.objects[0] {
        nonce[0] ^= 1;
    } else {
        panic!("expected Puzzle at obj 0 for V3");
    }
    assert_ne!(
        ok_or_panic(proof_to_pow(&v3_mut_nonce), "v3 mut nonce pow"),
        v3_pow
    );
    assert_ne!(
        ok_or_panic(hash_proof_for_block(&v3_mut_nonce), "v3 mut nonce blk"),
        v3_blk
    );

    let mut v5_mut_nonce = proof_v5.clone();
    if let ProofData::Puzzle { ref mut nonce, .. } = v5_mut_nonce.objects[0] {
        nonce[0] ^= 1;
    } else {
        panic!("expected Puzzle at obj 0 for V5");
    }
    assert_ne!(
        ok_or_panic(proof_to_pow(&v5_mut_nonce), "v5 mut nonce pow"),
        v5_pow
    );
    assert_ne!(
        ok_or_panic(hash_proof_for_block(&v5_mut_nonce), "v5 mut nonce blk"),
        v5_blk
    );
}

// ---------------------------------------------------------------------------
// 3. Hardened vs Legacy Poly Shapes, Canonical Poly Gate, Non-Based & List Tails
// ---------------------------------------------------------------------------

#[test]
fn poly_array_shape_rules_hardened_and_legacy_plus_canonical_gate() {
    // Hardened (V3/V5) refuses:
    // (a) missing sentinel bit ([1, 7]), (b) extra high bit ([1, [7, 2]]),
    // (c) trailing extra word ([1, [7, 1, 5]]), (d) len==0 direct atom ([0, 1]).
    let missing_sentinel = tagged(b"terms", Noun::cell(Noun::from_u64(1), Noun::from_u64(7)));

    let mut extra_high_bytes = Vec::new();
    extra_high_bytes.extend_from_slice(&7u64.to_le_bytes());
    extra_high_bytes.push(2);
    let extra_high_body = Noun::cell(
        Noun::from_u64(1),
        Noun::from_atom_bytes_trimmed(&extra_high_bytes),
    );
    let extra_high = tagged(b"poly", Rc::clone(&extra_high_body));

    let mut trailing_word_bytes = Vec::new();
    trailing_word_bytes.extend_from_slice(&7u64.to_le_bytes());
    trailing_word_bytes.extend_from_slice(&1u64.to_le_bytes());
    trailing_word_bytes.push(5);
    let trailing_word_body = Noun::cell(
        Noun::from_u64(1),
        Noun::from_atom_bytes_trimmed(&trailing_word_bytes),
    );
    let trailing_word = tagged(b"terms", Rc::clone(&trailing_word_body));

    let zero_len_direct = tagged(b"terms", Noun::cell(Noun::from_u64(0), Noun::from_u64(1)));

    for bad in [
        &missing_sentinel,
        &extra_high,
        &trailing_word,
        &zero_len_direct,
    ] {
        assert_eq!(
            Proof::from_noun(
                proof_noun(3, &[Rc::clone(bad)], &[], 0).as_ref(),
                PROOF_VERSION_3_START
            ),
            Err(VerifyError::NoncanonicalPolyArrayShape)
        );
    }

    // Legacy (V2) accepts [1, [7, 2]] and [1, [7, 1, 5]] decoding exact [Belt(7)],
    // while refusing direct atoms (bit_len < 64) and underlength backing atoms.
    let v2_extra_high = ok_or_panic(
        Proof::from_noun(
            proof_noun(2, &[Rc::clone(&extra_high)], &[], 0).as_ref(),
            PROOF_VERSION_2_START,
        ),
        "V2 extra_high",
    );
    assert_eq!(
        v2_extra_high.objects[0],
        ProofData::Poly {
            coeffs: vec![Belt::from_based(7)],
            exact_shape: false,
        }
    );
    let v2_trailing = ok_or_panic(
        Proof::from_noun(
            proof_noun(2, &[Rc::clone(&trailing_word)], &[], 0).as_ref(),
            PROOF_VERSION_2_START,
        ),
        "V2 trailing_word",
    );
    assert_eq!(
        v2_trailing.objects[0],
        ProofData::Terms(vec![Belt::from_based(7)])
    );

    // Direct atom (bit_len = 3 < 64) refused even in legacy mode.
    assert_eq!(
        Proof::from_noun(
            proof_noun(2, &[missing_sentinel], &[], 0).as_ref(),
            PROOF_VERSION_2_START
        ),
        Err(VerifyError::NoncanonicalPolyArrayShape)
    );
    // Underlength backing atom: len=2, dat = 1 << 63 (bit_len=64, ceil(64/64)=1 < 2) refused in legacy mode.
    let underlength = tagged(
        b"terms",
        Noun::cell(Noun::from_u64(2), Noun::from_u64(1u64 << 63)),
    );
    assert_eq!(
        Proof::from_noun(
            proof_noun(2, &[underlength], &[], 0).as_ref(),
            PROOF_VERSION_2_START
        ),
        Err(VerifyError::NoncanonicalPolyArrayShape)
    );

    // SEC-02 / TC-12: check_canonical_polynomials at 112_499 vs 112_500.
    // (a) trailing zero [5, 0], (b) empty [] (legacy indirect [0, 1 << 63]), (c) legacy V2 [1, [7, 2]].
    let trailing_zero_poly = ok_or_panic(
        Proof::from_noun(
            proof_noun(2, &[tagged(b"poly", exact_bpoly_noun(&[5, 0]))], &[], 0).as_ref(),
            CANONICAL_POW_POLYNOMIAL_HEIGHT,
        ),
        "mold V2 trailing-zero poly",
    );
    let empty_poly = ok_or_panic(
        Proof::from_noun(
            proof_noun(
                2,
                &[tagged(
                    b"poly",
                    Noun::cell(Noun::from_u64(0), Noun::from_u64(1u64 << 63)),
                )],
                &[],
                0,
            )
            .as_ref(),
            CANONICAL_POW_POLYNOMIAL_HEIGHT,
        ),
        "mold V2 empty poly",
    );
    let non_exact_poly = ok_or_panic(
        Proof::from_noun(
            proof_noun(2, &[extra_high], &[], 0).as_ref(),
            CANONICAL_POW_POLYNOMIAL_HEIGHT,
        ),
        "mold V2 non-exact poly",
    );
    let canonical_zero_poly = ok_or_panic(
        Proof::from_noun(
            proof_noun(2, &[tagged(b"poly", exact_bpoly_noun(&[0]))], &[], 0).as_ref(),
            CANONICAL_POW_POLYNOMIAL_HEIGHT,
        ),
        "mold V2 canonical zero poly",
    );

    for bad_p in [&trailing_zero_poly, &empty_poly, &non_exact_poly] {
        assert_eq!(
            bad_p.check_canonical_polynomials(CANONICAL_POW_POLYNOMIAL_HEIGHT - 1),
            Ok(())
        );
        assert_eq!(
            bad_p.check_canonical_polynomials(CANONICAL_POW_POLYNOMIAL_HEIGHT),
            Err(VerifyError::NoncanonicalPolyInProof)
        );
    }
    assert_eq!(
        canonical_zero_poly.check_canonical_polynomials(CANONICAL_POW_POLYNOMIAL_HEIGHT),
        Ok(())
    );
}

#[test]
fn non_based_elements_unknown_tags_and_nonzero_list_terminators_fail_closed() {
    // Unknown ProofData tag.
    assert_eq!(
        Proof::from_noun(
            proof_noun(5, &[tagged(b"bogus", Noun::zero())], &[], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::UnknownProofDataTag)
    );

    // Non-based elements >= GOLDILOCKS_P across variants.
    let bad_poly = tagged(b"terms", exact_bpoly_noun(&[GOLDILOCKS_P]));
    let bad_mroot = tagged(b"m-root", digest_noun([GOLDILOCKS_P, 0, 0, 0, 0]));
    let bad_compm = tagged(
        b"comp-m",
        Noun::cell(digest_noun([0; 5]), Noun::from_u64(GOLDILOCKS_P)),
    );
    let bad_puzzle = puzzle_noun([0; 5], [0; 5], POW_LEN, Noun::from_u64(GOLDILOCKS_P));
    let bad_mpath = tagged(
        b"m-path",
        Noun::cell(
            exact_fpoly_noun(&[[1, 2, 3]]),
            hoon_list(&[digest_noun([0, 0, 0, 0, GOLDILOCKS_P])]),
        ),
    );
    let bad_mpath_leaf = tagged(
        b"m-path",
        Noun::cell(exact_fpoly_noun(&[[1, GOLDILOCKS_P, 3]]), Noun::zero()),
    );
    for obj in [
        bad_poly,
        bad_mroot,
        bad_compm,
        bad_puzzle,
        bad_mpath,
        bad_mpath_leaf,
    ] {
        assert_eq!(
            Proof::from_noun(proof_noun(5, &[obj], &[], 0).as_ref(), ZK_POW_V5_PHASE),
            Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
        );
    }
    // Non-based in cached hashes list.
    assert_eq!(
        Proof::from_noun(
            proof_noun(5, &[], &[digest_noun([0, GOLDILOCKS_P, 0, 0, 0])], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
    );

    // Non-zero Hoon list terminators `[item 1]` on objects, hashes, heights, path.
    let bad_objs_tail = Noun::cell(
        Noun::from_u64(5),
        Noun::cell(
            Noun::cell(tagged(b"m-root", digest_noun([1; 5])), Noun::from_u64(1)),
            Noun::cell(Noun::zero(), Noun::zero()),
        ),
    );
    assert_eq!(
        Proof::from_noun(bad_objs_tail.as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::InvalidZkProofStructure)
    );

    let bad_hashes_tail = Noun::cell(
        Noun::from_u64(5),
        Noun::cell(
            Noun::zero(),
            Noun::cell(
                Noun::cell(digest_noun([1; 5]), Noun::from_u64(1)),
                Noun::zero(),
            ),
        ),
    );
    assert_eq!(
        Proof::from_noun(bad_hashes_tail.as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::InvalidZkProofStructure)
    );

    let bad_heights_tail = tagged(b"heights", Noun::cell(Noun::from_u64(8), Noun::from_u64(1)));
    assert_eq!(
        Proof::from_noun(
            proof_noun(5, &[bad_heights_tail], &[], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::InvalidZkProofStructure)
    );

    let bad_path_tail = tagged(
        b"m-pathbf",
        Noun::cell(
            exact_bpoly_noun(&[1]),
            Noun::cell(digest_noun([1; 5]), Noun::from_u64(1)),
        ),
    );
    assert_eq!(
        Proof::from_noun(
            proof_noun(5, &[bad_path_tail], &[], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::InvalidZkProofStructure)
    );
}

#[test]
fn puzzle_fresh_stream_and_target_gates_reject_invalid_proofs() {
    let page = ok_or_panic(parse_v1_page(MAINNET_ZKPOW_206292), "parse 206292");
    let commitment = commitment_for(&page);
    let proof = ok_or_panic(
        Proof::from_noun(page.pow_artifact.as_ref(), page.height),
        "mold 206292",
    );

    // check_puzzle negatives: wrong len (63 / 65), mismatched com, non-Puzzle obj 0.
    for bad_len in [POW_LEN - 1, POW_LEN + 1] {
        let mut bad = proof.clone();
        if let ProofData::Puzzle { ref mut len, .. } = bad.objects[0] {
            *len = bad_len;
        }
        assert_eq!(
            bad.check_puzzle(commitment),
            Err(VerifyError::PuzzleMismatch)
        );
    }
    let wrong_com = ok_or_panic(
        Digest::from_belts([
            commitment.belts()[0] ^ 1,
            commitment.belts()[1],
            commitment.belts()[2],
            commitment.belts()[3],
            commitment.belts()[4],
        ]),
        "wrong_com",
    );
    assert_eq!(
        proof.check_puzzle(wrong_com),
        Err(VerifyError::PuzzleMismatch)
    );
    let mut non_puzzle = proof.clone();
    non_puzzle.objects[0] = ProofData::MRoot { p: [0; 5] };
    assert_eq!(
        non_puzzle.check_puzzle(commitment),
        Err(VerifyError::PuzzleMismatch)
    );

    // check_fresh_stream negatives.
    let mut non_empty_hashes = proof.clone();
    non_empty_hashes.hashes.push([0; 5]);
    assert_eq!(
        non_empty_hashes.check_fresh_stream(),
        Err(VerifyError::FreshStreamRequired)
    );
    let mut non_zero_ri = proof.clone();
    non_zero_ri.read_index = 1;
    assert_eq!(
        non_zero_ri.check_fresh_stream(),
        Err(VerifyError::FreshStreamRequired)
    );

    // check_zk_target negatives: target below proof_to_pow, and target > MAX_TIP5_ATOM.
    let too_tight = Target::new(BigNum::from_u128(0));
    assert_eq!(
        check_zk_target(&proof, &too_tight),
        Err(VerifyError::ZkPowTargetNotMet)
    );
    let mut above_max_bytes = [0u8; 41];
    above_max_bytes[..40].copy_from_slice(&MAX_TIP5_ATOM);
    above_max_bytes[40] = 1;
    let above_max = Target::new(ok_or_panic(
        BigNum::from_le_bytes(&above_max_bytes),
        "above max tip5",
    ));
    assert_eq!(
        check_zk_target(&proof, &above_max),
        Err(VerifyError::TargetAboveMax)
    );
}

// ---------------------------------------------------------------------------
// 4. Anti-DoS Ceilings — Every Limit Independently Falsified (TC-07, TC-13)
// ---------------------------------------------------------------------------

#[test]
fn anti_dos_limits_objects_path_heights_poly_total_words_and_shape_walk() {
    // 1. objects.len() == MAX_PROOF_OBJECTS + 1 -> ZkProofLimitExceeded.
    let one_mroot = tagged(b"m-root", digest_noun([1; 5]));
    let mut too_many_objs = Noun::zero();
    for _ in 0..=MAX_PROOF_OBJECTS {
        too_many_objs = Noun::cell(Rc::clone(&one_mroot), too_many_objs);
    }
    let p_objs = Noun::cell(
        Noun::from_u64(5),
        Noun::cell(too_many_objs, Noun::cell(Noun::zero(), Noun::zero())),
    );
    assert_eq!(
        Proof::from_noun(p_objs.as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::ZkProofLimitExceeded)
    );

    // 2. path.len() == MAX_MERK_PATH_LEN + 1 -> ZkProofLimitExceeded.
    let d_node = digest_noun([1; 5]);
    let mut too_long_path = Noun::zero();
    for _ in 0..=MAX_MERK_PATH_LEN {
        too_long_path = Noun::cell(Rc::clone(&d_node), too_long_path);
    }
    let obj_path = tagged(
        b"m-pathbf",
        Noun::cell(exact_bpoly_noun(&[1]), too_long_path),
    );
    assert_eq!(
        Proof::from_noun(proof_noun(5, &[obj_path], &[], 0).as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::ZkProofLimitExceeded)
    );

    // 3. heights.len() == MAX_HEIGHTS_LEN + 1 -> ZkProofLimitExceeded.
    let mut too_many_heights = Noun::zero();
    for _ in 0..=MAX_HEIGHTS_LEN {
        too_many_heights = Noun::cell(Noun::from_u64(8), too_many_heights);
    }
    let obj_heights = tagged(b"heights", too_many_heights);
    assert_eq!(
        Proof::from_noun(
            proof_noun(5, &[obj_heights], &[], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::ZkProofLimitExceeded)
    );

    // 4. bpoly len == MAX_POLY_WORDS + 1 -> ZkProofLimitExceeded (checked before allocation).
    let oversized_poly = tagged(
        b"terms",
        Noun::cell(
            Noun::from_u64((MAX_POLY_WORDS + 1) as u64),
            Noun::from_u64(1),
        ),
    );
    assert_eq!(
        Proof::from_noun(
            proof_noun(5, &[oversized_poly], &[], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::ZkProofLimitExceeded)
    );

    // 5. Rc-shared poly amplification bomb (65,536-word Terms shared 33 times = 2,162,688 > MAX_PROOF_TOTAL_WORDS).
    let shared_words = vec![1u64; 65_536];
    let shared_terms = tagged(b"terms", exact_bpoly_noun(&shared_words));
    let repeated: Vec<Rc<Noun>> = (0..33).map(|_| Rc::clone(&shared_terms)).collect();
    assert_eq!(
        Proof::from_noun(proof_noun(5, &repeated, &[], 0).as_ref(), ZK_POW_V5_PHASE),
        Err(VerifyError::ZkProofLimitExceeded)
    );

    // 6. TC-13 isolated SHAPE_WALK_MAX_NODES pin:
    //    wrap19 = 19 nested Cell(cur, cur): L = 524,288, C = 524,287 -> 1,048,575 = SHAPE_WALK_MAX_NODES - 1 visits,
    //    emitted leaf+dyck words = 1,572,862 < MAX_PROOF_TOTAL_WORDS (2,097,152) -> SUCCEEDS.
    //    Cell(wrap19, Atom(0)): L = 524,289, C = 524,288 -> 1,048,577 = SHAPE_WALK_MAX_NODES + 1 visits,
    //    emitted leaf+dyck words = 1,572,865 < MAX_PROOF_TOTAL_WORDS -> FAILS on SHAPE_WALK_MAX_NODES.
    let mut wrap19 = Noun::zero();
    for _ in 0..19 {
        wrap19 = Noun::cell(Rc::clone(&wrap19), Rc::clone(&wrap19));
    }
    let ok_puzzle = puzzle_noun([0; 5], [0; 5], POW_LEN, Rc::clone(&wrap19));
    let molded_ok = ok_or_panic(
        Proof::from_noun(
            proof_noun(5, &[ok_puzzle], &[], 0).as_ref(),
            ZK_POW_V5_PHASE,
        ),
        "wrap19 at SHAPE_WALK_MAX_NODES - 1 must succeed",
    );
    if let ProofData::Puzzle { leaf, dyck, .. } = &molded_ok.objects[0] {
        assert_eq!(leaf.len() + dyck.len() / 2, SHAPE_WALK_MAX_NODES - 1);
    } else {
        panic!("expected Puzzle");
    }

    let over_walk = Noun::cell(wrap19, Noun::zero());
    let over_puzzle = puzzle_noun([0; 5], [0; 5], POW_LEN, over_walk);
    assert_eq!(
        Proof::from_noun(
            proof_noun(5, &[over_puzzle], &[], 0).as_ref(),
            ZK_POW_V5_PHASE
        ),
        Err(VerifyError::ZkProofLimitExceeded)
    );
}
