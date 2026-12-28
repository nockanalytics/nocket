extern crate std;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::epoch::ProofVersion;
use crate::error::VerifyError;
use crate::jam::{cue_bounded, JamLimits, Noun};
use crate::pack::parse_v1_page;
use crate::tip5::GOLDILOCKS_P;
use crate::zkpow::constraints::test_encoder::{
    encode_zkc1, put_uleb128, EncodeConstraint, EncodeMega, EncodeTable, EncodeUltra,
};
use crate::zkpow::constraints::{
    verify_embedded_zk_constraints, ConstraintSchema, TableCounts, UltraConstraint,
    ZkConstraintTable, MAX_ZKC_BYTES, MAX_ZKC_COMP_POLYS, MAX_ZKC_DEGS_PER_CONSTRAINT,
    MAX_ZKC_GROUP_CONSTRAINTS, MAX_ZKC_MONOMIALS, MAX_ZKC_MONOMIAL_LEN, MAX_ZKC_PALETTE,
    MAX_ZKC_TABLES, MAX_ZKC_TOTAL_FACTORS, MAX_ZKC_TOTAL_TERMS, ZKPOW_CONSTRAINTS_V2_BLAKE3,
};
use crate::zkpow::field::Belt;
use crate::zkpow::proof::{Proof, ProofData};
use crate::zkpow::stark::{
    degree_processing, tables_for_version, MegaFactor, MegaTyp, StarkCalc, MAX_TRACE_HEIGHT,
};

const MAINNET_ZKPOW_147499: &[u8] = include_bytes!("../../tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_ZKPOW_206292: &[u8] = include_bytes!("../../tests/fixtures/mainnet_zkpow_206292.jam");
const EMBEDDED_ZKC1_V2: &[u8] = include_bytes!("../../data/constraints-2.zkc1");

fn ok_or_panic<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn decode_with_matching_hash(bytes: &[u8]) -> Result<ZkConstraintTable, VerifyError> {
    let digest = *blake3::hash(bytes).as_bytes();
    ZkConstraintTable::from_zkc1_bytes(bytes, &digest)
}

const fn pack_mega(typ: u64, idx: u64, exp: u64) -> u64 {
    typ | (idx << 3) | (exp << 13)
}

fn minimal_valid_zkc1() -> Vec<u8> {
    let mut m = EncodeMega::new();
    m.insert(vec![pack_mega(1, 0, 1)], 1);
    let tbl = EncodeTable {
        boundary: vec![EncodeConstraint {
            degs: vec![1],
            ultra: EncodeUltra::Mega(m),
        }],
        row: Vec::new(),
        transition: Vec::new(),
        terminal: Vec::new(),
        extra: Vec::new(),
    };
    encode_zkc1(ConstraintSchema::V2, &[tbl])
}

/// Build raw `ZKC1` bytes from custom header/palette/monomial/table sections for adversarial codec tests.
fn raw_zkc1_prefix(
    schema: u8,
    mega_palette: &[u64],
    coeff_palette: &[u64],
    monomial_count: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"ZKC1");
    out.push(schema);
    put_uleb128(&mut out, mega_palette.len() as u64);
    for &w in mega_palette {
        out.extend_from_slice(&w.to_le_bytes());
    }
    put_uleb128(&mut out, coeff_palette.len() as u64);
    for &c in coeff_palette {
        out.extend_from_slice(&c.to_le_bytes());
    }
    put_uleb128(&mut out, monomial_count);
    out
}

// ---------------------------------------------------------------------------
// 1. Embedded constraints-2.zkc1 Verification & Upstream Equivalence Pins
// ---------------------------------------------------------------------------

#[test]
fn embedded_v2_constraint_table_matches_pinned_blake3_counts_and_tamper_refusals() {
    assert_eq!(verify_embedded_zk_constraints(), Ok(()));
    assert_eq!(
        *blake3::hash(EMBEDDED_ZKC1_V2).as_bytes(),
        ZKPOW_CONSTRAINTS_V2_BLAKE3
    );

    let table = ok_or_panic(ZkConstraintTable::load_v2(), "load_v2");
    assert_eq!(table.schema(), ConstraintSchema::V2);
    assert_eq!(table.tables().len(), 2);

    assert_eq!(
        table.tables()[0].counts(),
        TableCounts {
            boundary: 15,
            row: 90,
            transition: 17,
            terminal: 9,
            extra: 3,
        }
    );
    assert_eq!(
        table.tables()[1].counts(),
        TableCounts {
            boundary: 43,
            row: 748,
            transition: 34,
            terminal: 9,
            extra: 0,
        }
    );
    assert_eq!(table.expected_composition_piece_count(), 4);
    assert_eq!(table.total_constraint_slots(false), Ok(965));
    assert_eq!(table.total_constraint_slots(true), Ok(968));
    assert_eq!(table.monomial_count(), 113_978);
    assert_eq!(table.total_factors(), 670_835);
    assert_eq!(table.total_terms(), 334_352);

    // 1-bit flip at start, middle, and end fails closed on BLAKE3 digest before parsing.
    for idx in [
        0usize,
        EMBEDDED_ZKC1_V2.len() / 2,
        EMBEDDED_ZKC1_V2.len() - 1,
    ] {
        let mut tampered = EMBEDDED_ZKC1_V2.to_vec();
        tampered[idx] ^= 1;
        assert_eq!(
            ZkConstraintTable::from_zkc1_bytes(&tampered, &ZKPOW_CONSTRAINTS_V2_BLAKE3),
            Err(VerifyError::ZkConstraintTableDigestMismatch),
            "1-bit flip at byte {idx} must fail BLAKE3 check"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Real Live Mainnet Fixtures (#147,499 V3 & #206,292 V5) — Pinned Literals
// ---------------------------------------------------------------------------

#[test]
fn mainnet_v3_147499_and_v5_206292_match_pinned_stark_calc_and_degree_bounds() {
    let table = ok_or_panic(ZkConstraintTable::load_v2(), "load_v2");

    for (label, raw) in [
        ("mainnet_147499_v3", MAINNET_ZKPOW_147499),
        ("mainnet_206292_v5", MAINNET_ZKPOW_206292),
    ] {
        let page = ok_or_panic(parse_v1_page(raw), label);
        let proof = ok_or_panic(
            Proof::from_noun(page.pow_artifact.as_ref(), page.height),
            label,
        );
        let heights = match proof.objects.get(1) {
            Some(ProofData::Heights(h)) => h.as_slice(),
            other => panic!("{label}: expected Heights at obj[1], got {other:?}"),
        };
        assert_eq!(heights, &[1024, 512], "{label}: heights");

        let calc = ok_or_panic(StarkCalc::new(heights), label);
        assert_eq!(calc.fri.init_domain_len, 65_536, "{label}: init_domain_len");
        assert_eq!(calc.fri.num_rounds(), 3, "{label}: num_rounds");
        assert_eq!(calc.fri.last_codeword_len(), Ok(128), "{label}: last_cw");
        assert_eq!(
            calc.expected_num_proof_items(),
            Ok(71),
            "{label}: expected_num_proof_items"
        );
        assert_eq!(proof.objects.len(), 71, "{label}: proof.objects.len");

        let base = ok_or_panic(degree_processing(heights, false, &table), label);
        let extra = ok_or_panic(degree_processing(heights, true, &table), label);
        assert_eq!(base.fri_degree_bound, 4095, "{label}: base bound");
        assert_eq!(extra.fri_degree_bound, 4095, "{label}: extra bound");
        assert_eq!(base.tables.len(), 2);
        assert!(base.tables[0].extra.is_empty());
        assert_eq!(extra.tables[0].extra.len(), 3);
    }
}

// ---------------------------------------------------------------------------
// 3. Hand-Computed Lowest-Seam degree_processing, StarkCalc & TableMeta Tests
// ---------------------------------------------------------------------------

#[test]
fn hand_computed_degree_processing_and_stark_calc_boundaries() {
    // 1-table synthetic ZKC1 with distinct non-zero degrees at height = 8:
    //   Boundary(deg=3)   -> 3*(8-1) - 1 = 20
    //   Row(deg=3)        -> 3*(8-1) - 8 = 13
    //   Transition(deg=3) -> (3-1)*(8-1) = 14
    //   Terminal(deg=3)   -> 3*(8-1) - 1 = 20
    //   Extra(deg=6)      -> 6*(8-1) - 8 = 34
    // is_extra=false: max=20 -> fri_degree_bound = 31
    // is_extra=true:  max=34 -> fri_degree_bound = 63
    let mut poly = EncodeMega::new();
    poly.insert(vec![pack_mega(1, 0, 1)], 1);
    let make = |d: u64| EncodeConstraint {
        degs: vec![d],
        ultra: EncodeUltra::Mega(poly.clone()),
    };
    let bytes = encode_zkc1(
        ConstraintSchema::V2,
        &[EncodeTable {
            boundary: vec![make(3)],
            row: vec![make(3)],
            transition: vec![make(3)],
            terminal: vec![make(3)],
            extra: vec![make(6)],
        }],
    );
    let table = ok_or_panic(decode_with_matching_hash(&bytes), "synthetic table");

    let base = ok_or_panic(degree_processing(&[8], false, &table), "h=8 base");
    assert_eq!(base.tables[0].boundary, vec![vec![20]]);
    assert_eq!(base.tables[0].row, vec![vec![13]]);
    assert_eq!(base.tables[0].transition, vec![vec![14]]);
    assert_eq!(base.tables[0].terminal, vec![vec![20]]);
    assert!(base.tables[0].extra.is_empty());
    assert_eq!(base.fri_degree_bound, 31);

    let extra = ok_or_panic(degree_processing(&[8], true, &table), "h=8 extra");
    assert_eq!(extra.tables[0].extra, vec![vec![34]]);
    assert_eq!(extra.fri_degree_bound, 63);

    // height == 2 with deg == 3 -> Boundary=2, Row=1, Transition=2, Terminal=2 -> max=2 -> bound=1
    let h2 = ok_or_panic(degree_processing(&[2], false, &table), "h=2 base");
    assert_eq!(h2.tables[0].boundary, vec![vec![2]]);
    assert_eq!(h2.tables[0].row, vec![vec![1]]);
    assert_eq!(h2.tables[0].transition, vec![vec![2]]);
    assert_eq!(h2.tables[0].terminal, vec![vec![2]]);
    assert_eq!(h2.fri_degree_bound, 1);

    // height == 1 -> all degrees 0 -> max_degree == 0 -> InvalidStarkParams
    assert_eq!(
        degree_processing(&[1], false, &table),
        Err(VerifyError::InvalidStarkParams)
    );

    // MAX_TRACE_HEIGHT = 1 << 26 -> init_domain_len = 1u64 << 32 (u64-safe on wasm32!).
    let max_calc = ok_or_panic(StarkCalc::new(&[MAX_TRACE_HEIGHT]), "max trace height");
    assert_eq!(max_calc.fri.init_domain_len, 1u64 << 32);
    assert_eq!(max_calc.fri.num_rounds(), 8);
    assert_eq!(max_calc.fri.last_codeword_len(), Ok(256));
    assert_eq!(
        max_calc.fri.omega,
        ok_or_panic(Belt::ordered_root(1u64 << 32), "ordered_root 2^32")
    );

    // StarkCalc & degree_processing invalid inputs.
    for bad_heights in [&[][..], &[0], &[3], &[6], &[MAX_TRACE_HEIGHT * 2]] {
        assert_eq!(
            StarkCalc::new(bad_heights),
            Err(VerifyError::InvalidStarkParams),
            "StarkCalc must refuse {bad_heights:?}"
        );
    }
    assert_eq!(
        degree_processing(&[8, 8], false, &table),
        Err(VerifyError::InvalidStarkParams)
    );

    // TableMeta V0/V1 vs V2/V3/V5 in canonical t-order ([memory, compute]).
    let v0 = tables_for_version(ProofVersion::V0);
    let v1 = tables_for_version(ProofVersion::V1);
    let v2 = tables_for_version(ProofVersion::V2);
    let v5 = tables_for_version(ProofVersion::V5);
    assert_eq!(v0, v1);
    assert_eq!(v2, v5);
    assert_eq!(v0[0].ext_width, 33);
    assert_eq!(v0[0].full_width(), 71);
    assert_eq!(v0[0].terminal_felts, 4);
    assert_eq!(v0[1].full_width(), 194);
    assert_eq!(v0[1].terminal_felts, 11);
    assert_eq!(v2[0].ext_width, 30);
    assert_eq!(v2[0].full_width(), 68);
    assert_eq!(v2[0].terminal_felts, 4);
    assert_eq!(v2[1].full_width(), 194);
    assert_eq!(v2[1].terminal_felts, 11);
}

// ---------------------------------------------------------------------------
// 4. Adversarial ZKC1 Codec, Canonical Varints, MegaFactor & Isolated Ceilings
// ---------------------------------------------------------------------------

#[test]
fn mega_factor_and_zkc1_malformed_encodings_fail_closed() {
    // Valid MegaFactor roundtrip across all 5 MegaTyp values.
    for (raw_typ, expected) in [
        (0u64, MegaTyp::Con),
        (1, MegaTyp::Var),
        (2, MegaTyp::Rnd),
        (3, MegaTyp::Dyn),
        (4, MegaTyp::Com),
    ] {
        let word = pack_mega(raw_typ, 17, 5);
        assert_eq!(
            MegaFactor::decode(word),
            Ok(MegaFactor {
                typ: expected,
                idx: 17,
                exp: 5,
            })
        );
    }

    // Invalid MegaFactor: typ 5/7, non-zero bit 43, >= GOLDILOCKS_P.
    for bad in [
        pack_mega(5, 0, 1),
        pack_mega(7, 1, 2),
        1u64 << 43,
        GOLDILOCKS_P,
    ] {
        assert_eq!(
            MegaFactor::decode(bad),
            Err(VerifyError::InvalidMegaFactor(bad))
        );
    }

    let valid = minimal_valid_zkc1();
    assert!(decode_with_matching_hash(&valid).is_ok());

    // Bad magic.
    let mut bad_magic = valid.clone();
    bad_magic[3] = b'2';
    assert_eq!(
        decode_with_matching_hash(&bad_magic),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // Unknown schema versions (0, 1, 3).
    for bad_schema in [0u8, 1, 3] {
        let mut buf = valid.clone();
        buf[4] = bad_schema;
        assert_eq!(
            decode_with_matching_hash(&buf),
            Err(VerifyError::InvalidZkConstraintTable)
        );
    }

    // Truncated & trailing byte.
    assert_eq!(
        decode_with_matching_hash(&valid[..valid.len() - 1]),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert_eq!(
        decode_with_matching_hash(&trailing),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // Canonical ULEB128 negatives: overlong [0x81, 0x00], 10th-byte bit-64 overflow [0x80;9, 0x02], 11-byte varint.
    for bad_varint in [
        vec![0x81, 0x00],
        vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
        vec![
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ],
    ] {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"ZKC1");
        buf.push(2);
        buf.extend_from_slice(&bad_varint);
        assert_eq!(
            decode_with_matching_hash(&buf),
            Err(VerifyError::InvalidZkConstraintTable)
        );
    }

    // u8 wrap negative: (shared = 1, suffix_len = 255) on monomial 1 after 1-factor monomial 0.
    let mut wrap_buf = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 2);
    wrap_buf.extend_from_slice(&[0, 1, 0]); // mono 0: [mega[0]]
    wrap_buf.extend_from_slice(&[1, 255]); // mono 1: shared=1, suffix_len=255 -> must refuse (u8 wrap guard)
    assert_eq!(
        decode_with_matching_hash(&wrap_buf),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // Non-ascending / duplicate mega_palette, coeff_palette, and monomial_dict.
    let dup_mega = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1), pack_mega(1, 0, 1)], &[1], 0);
    assert_eq!(
        decode_with_matching_hash(&dup_mega),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let desc_coeff = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[5, 3], 0);
    assert_eq!(
        decode_with_matching_hash(&desc_coeff),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let mut non_asc_mono = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1), pack_mega(1, 1, 1)], &[1], 2);
    non_asc_mono.extend_from_slice(&[0, 1, 1]); // [mega[1]]
    non_asc_mono.extend_from_slice(&[0, 1, 0]); // [mega[0]] < [mega[1]]
    assert_eq!(
        decode_with_matching_hash(&non_asc_mono),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // Out-of-field coeff == GOLDILOCKS_P -> strictly BeltOutOfField(GOLDILOCKS_P).
    let bad_coeff = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[GOLDILOCKS_P], 0);
    assert_eq!(
        decode_with_matching_hash(&bad_coeff),
        Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
    );
    // Invalid mega word in palette -> InvalidMegaFactor.
    let bad_mega_word = pack_mega(6, 0, 1);
    let bad_mega = raw_zkc1_prefix(2, &[bad_mega_word], &[1], 0);
    assert_eq!(
        decode_with_matching_hash(&bad_mega),
        Err(VerifyError::InvalidMegaFactor(bad_mega_word))
    );

    // shared > prev.len(), mega_idx out of bounds, coeff_idx out of bounds, mono_id out of bounds & overflow.
    let mut bad_shared = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    bad_shared.extend_from_slice(&[1, 0]); // shared=1 > prev_len=0
    assert_eq!(
        decode_with_matching_hash(&bad_shared),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let mut bad_midx = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    bad_midx.extend_from_slice(&[0, 1, 1]); // mega_idx=1 >= 1
    assert_eq!(
        decode_with_matching_hash(&bad_midx),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let mut bad_cidx = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    bad_cidx.extend_from_slice(&[0, 1, 0]);
    bad_cidx.extend_from_slice(&[1, 1, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0]); // coeff_idx=1 >= 1
    assert_eq!(
        decode_with_matching_hash(&bad_cidx),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let mut bad_mono_id = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    bad_mono_id.extend_from_slice(&[0, 1, 0]);
    bad_mono_id.extend_from_slice(&[1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0]); // mono_id=1 >= 1
    assert_eq!(
        decode_with_matching_hash(&bad_mono_id),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let mut mono_overflow = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    mono_overflow.extend_from_slice(&[0, 1, 0]);
    mono_overflow.extend_from_slice(&[1, 1, 1, 1, 0, 2, 0, 0]);
    put_uleb128(&mut mono_overflow, u64::MAX);
    mono_overflow.push(0);
    assert_eq!(
        decode_with_matching_hash(&mono_overflow),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // deg == 0, degs.is_empty(), Mega with degs.len()==2, Comp with com.len() != degs.len(),
    // Comp with com.is_empty(), standalone Mega with Com, Comp.dep with Com, Comp.com with Com.idx == dep.len().
    let mut deg0 = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    deg0.extend_from_slice(&[0, 1, 0, 1, 1, 1, 0]); // deg=0
    assert_eq!(
        decode_with_matching_hash(&deg0),
        Err(VerifyError::InvalidZkConstraintTable)
    );
    let mut empty_degs = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    empty_degs.extend_from_slice(&[0, 1, 0, 1, 1, 0]); // deg_count=0
    assert_eq!(
        decode_with_matching_hash(&empty_degs),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    let mut m_var = EncodeMega::new();
    m_var.insert(vec![pack_mega(1, 0, 1)], 1);
    let mut m_com0 = EncodeMega::new();
    m_com0.insert(vec![pack_mega(4, 0, 1)], 1);
    let mut m_com1 = EncodeMega::new();
    m_com1.insert(vec![pack_mega(4, 1, 1)], 1);

    for bad_constraint in [
        // Mega with 2 degs
        EncodeConstraint {
            degs: vec![1, 1],
            ultra: EncodeUltra::Mega(m_var.clone()),
        },
        // Comp with com.len() != degs.len()
        EncodeConstraint {
            degs: vec![1, 1],
            ultra: EncodeUltra::Comp {
                dep: vec![m_var.clone()],
                com: vec![m_com0.clone()],
            },
        },
        // Comp with empty com
        EncodeConstraint {
            degs: vec![1],
            ultra: EncodeUltra::Comp {
                dep: vec![m_var.clone()],
                com: Vec::new(),
            },
        },
        // Standalone Mega referencing Com
        EncodeConstraint {
            degs: vec![1],
            ultra: EncodeUltra::Mega(m_com0.clone()),
        },
        // Comp.dep referencing Com
        EncodeConstraint {
            degs: vec![1],
            ultra: EncodeUltra::Comp {
                dep: vec![m_com0.clone()],
                com: vec![m_var.clone()],
            },
        },
        // Comp.com referencing Com.idx == dep.len() (1 >= 1)
        EncodeConstraint {
            degs: vec![1],
            ultra: EncodeUltra::Comp {
                dep: vec![m_var.clone()],
                com: vec![m_com1],
            },
        },
    ] {
        let bytes = encode_zkc1(
            ConstraintSchema::V2,
            &[EncodeTable {
                boundary: vec![bad_constraint],
                row: Vec::new(),
                transition: Vec::new(),
                terminal: Vec::new(),
                extra: Vec::new(),
            }],
        );
        assert_eq!(
            decode_with_matching_hash(&bytes),
            Err(VerifyError::InvalidZkConstraintTable)
        );
    }

    // Valid Comp referencing Com.idx == 0 < dep.len() == 1 succeeds.
    let ok_comp = encode_zkc1(
        ConstraintSchema::V2,
        &[EncodeTable {
            boundary: vec![EncodeConstraint {
                degs: vec![2],
                ultra: EncodeUltra::Comp {
                    dep: vec![m_var],
                    com: vec![m_com0],
                },
            }],
            row: Vec::new(),
            transition: Vec::new(),
            terminal: Vec::new(),
            extra: Vec::new(),
        }],
    );
    let parsed_comp = ok_or_panic(decode_with_matching_hash(&ok_comp), "valid comp");
    assert!(matches!(
        parsed_comp.tables()[0].boundary[0].ultra,
        UltraConstraint::Comp { .. }
    ));
}

#[test]
fn all_ten_anti_dos_ceilings_are_independently_falsified_under_max_bytes() {
    // 1. MAX_ZKC_BYTES + 1
    let oversized_bytes = vec![0u8; MAX_ZKC_BYTES + 1];
    assert_eq!(
        decode_with_matching_hash(&oversized_bytes),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 2. MAX_ZKC_PALETTE + 1 (header fails before loop/EOF, < 32 bytes)
    let mut over_pal = Vec::from(*b"ZKC1");
    over_pal.push(2);
    put_uleb128(&mut over_pal, (MAX_ZKC_PALETTE + 1) as u64);
    assert!(over_pal.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_pal),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 3. MAX_ZKC_MONOMIALS + 1
    let over_monos = raw_zkc1_prefix(
        2,
        &[pack_mega(1, 0, 1)],
        &[1],
        (MAX_ZKC_MONOMIALS + 1) as u64,
    );
    assert!(over_monos.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_monos),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 4. MAX_ZKC_MONOMIAL_LEN + 1
    let mut over_mlen = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    over_mlen.push(0);
    over_mlen.push((MAX_ZKC_MONOMIAL_LEN + 1) as u8);
    assert!(over_mlen.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_mlen),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 5. MAX_ZKC_TOTAL_FACTORS + 1 using prefix-compressed 64-factor monomials (~49 KB << 4 MiB):
    //    16,384 monomials * 64 factors == 1,048,576 == MAX_ZKC_TOTAL_FACTORS; 16,385th exceeds it!
    //    Use 256-entry mega palette so last two factors vary strictly ascending across 16,385 entries.
    let pal256: Vec<u64> = (0..256u64).map(|i| pack_mega(1, i, 1)).collect();
    let count_over = (MAX_ZKC_TOTAL_FACTORS / MAX_ZKC_MONOMIAL_LEN) + 1; // 16,385
    let mut over_factors = raw_zkc1_prefix(2, &pal256, &[1], count_over as u64);
    // Entry 0: 64 zeros
    over_factors.push(0);
    over_factors.push(MAX_ZKC_MONOMIAL_LEN as u8);
    over_factors.extend(core::iter::repeat_n(0u8, MAX_ZKC_MONOMIAL_LEN));
    for n in 1..count_over {
        let hi = (n >> 8) as u64;
        let lo = (n & 0xff) as u64;
        over_factors.push((MAX_ZKC_MONOMIAL_LEN - 2) as u8);
        over_factors.push(2);
        put_uleb128(&mut over_factors, hi);
        put_uleb128(&mut over_factors, lo);
    }
    assert!(over_factors.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_factors),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 6. MAX_ZKC_TABLES + 1
    let mut over_tables = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    over_tables.extend_from_slice(&[0, 1, 0]);
    put_uleb128(&mut over_tables, (MAX_ZKC_TABLES + 1) as u64);
    assert!(over_tables.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_tables),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 7. MAX_ZKC_GROUP_CONSTRAINTS + 1
    let mut over_grp = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    over_grp.extend_from_slice(&[0, 1, 0, 1]); // 1 table
    put_uleb128(&mut over_grp, (MAX_ZKC_GROUP_CONSTRAINTS + 1) as u64);
    assert!(over_grp.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_grp),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 8. MAX_ZKC_DEGS_PER_CONSTRAINT + 1
    let mut over_degs = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    over_degs.extend_from_slice(&[0, 1, 0, 1, 1]); // 1 table, 1 constraint
    put_uleb128(&mut over_degs, (MAX_ZKC_DEGS_PER_CONSTRAINT + 1) as u64);
    assert!(over_degs.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_degs),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 9. MAX_ZKC_COMP_POLYS + 1
    let mut over_comp = raw_zkc1_prefix(2, &[pack_mega(1, 0, 1)], &[1], 1);
    over_comp.extend_from_slice(&[0, 1, 0, 1, 1, 1, 1, 1]); // 1 table, 1 constraint, 1 deg=1, kind=1(Comp)
    put_uleb128(&mut over_comp, (MAX_ZKC_COMP_POLYS + 1) as u64);
    assert!(over_comp.len() < MAX_ZKC_BYTES);
    assert_eq!(
        decode_with_matching_hash(&over_comp),
        Err(VerifyError::InvalidZkConstraintTable)
    );

    // 10. MAX_ZKC_TOTAL_TERMS + 1 (valid 209,716-monomial dict + 5 valid polys = 1,048,580 terms, ~2.8 MB < 4 MiB).
    let pal512: Vec<u64> = (0..512u64).map(|i| pack_mega(1, i, 1)).collect();
    let per_poly = (MAX_ZKC_TOTAL_TERMS / 5) + 1; // 209,716 -> 5 * 209,716 = 1,048,580 > 1,048,576
    let mut over_terms = raw_zkc1_prefix(2, &pal512, &[1], per_poly as u64);
    over_terms.extend_from_slice(&[0, 2, 0, 0]);
    for n in 1..per_poly {
        let hi = (n >> 9) as u64;
        let lo = (n & 0x1ff) as u64;
        if lo == 0 {
            over_terms.push(0);
            over_terms.push(2);
            put_uleb128(&mut over_terms, hi);
            put_uleb128(&mut over_terms, lo);
        } else {
            over_terms.push(1);
            over_terms.push(1);
            put_uleb128(&mut over_terms, lo);
        }
    }
    over_terms.push(1); // 1 table
    over_terms.push(5); // 5 constraints in boundary
    for _ in 0..5 {
        over_terms.extend_from_slice(&[1, 1, 0]); // 1 deg=1, kind=Mega
        put_uleb128(&mut over_terms, per_poly as u64);
        for _ in 0..per_poly {
            over_terms.push(0); // delta=0
            over_terms.push(0); // coeff_idx=0
        }
    }
    over_terms.extend_from_slice(&[0, 0, 0, 0]); // remaining 4 empty groups
    assert!(
        over_terms.len() < MAX_ZKC_BYTES,
        "buffer {} must stay under MAX_ZKC_BYTES {}",
        over_terms.len(),
        MAX_ZKC_BYTES
    );
    assert_eq!(
        decode_with_matching_hash(&over_terms),
        Err(VerifyError::InvalidZkConstraintTable)
    );
}

// ---------------------------------------------------------------------------
// 5. Offline Deterministic Generator & Term-for-Term Upstream Equivalence Check
// ---------------------------------------------------------------------------

#[test]
#[ignore = "offline deterministic ZKC1 generator from local upstream constraints-2.jam"]
fn generate_and_verify_constraints_v2_zkc1() {
    let jam_path = ok_or_panic(
        std::env::var("NOCK_CONSTRAINTS_JAM_PATH"),
        "set NOCK_CONSTRAINTS_JAM_PATH to upstream constraints-2.jam",
    );
    let out_path = concat!(env!("CARGO_MANIFEST_DIR"), "/data/constraints-2.zkc1");

    let jam_bytes = ok_or_panic(std::fs::read(jam_path), "read constraints-2.jam");
    let root = ok_or_panic(
        cue_bounded(
            &jam_bytes,
            JamLimits {
                max_depth: 4_096,
                max_total_nodes: 20_000_000,
                max_atom_bytes: 16_777_216,
                max_jam_bytes: 16_777_216,
                max_total_atom_bytes: 134_217_728,
            },
        ),
        "cue constraints-2.jam",
    );

    fn hoon_list(mut n: &Noun) -> Vec<&Noun> {
        let mut out = Vec::new();
        while !n.is_zero() {
            let Some((h, t)) = n.as_cell() else {
                panic!("expected list cell");
            };
            out.push(h.as_ref());
            n = t.as_ref();
        }
        out
    }

    fn hoon_map_entries(root: &Noun) -> Vec<(&Noun, &Noun)> {
        let mut out = Vec::new();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.is_zero() {
                continue;
            }
            let Some((kv, lr)) = n.as_cell() else {
                panic!("map node");
            };
            let Some((k, v)) = kv.as_cell() else {
                panic!("map kv");
            };
            let Some((l, r)) = lr.as_cell() else {
                panic!("map lr");
            };
            out.push((k.as_ref(), v.as_ref()));
            stack.push(r.as_ref());
            stack.push(l.as_ref());
        }
        out
    }

    fn decode_bpoly(n: &Noun) -> Vec<u64> {
        let Some((len_n, dat_n)) = n.as_cell() else {
            panic!("bpoly cell");
        };
        let len = len_n.as_u64().unwrap_or_else(|| panic!("bpoly len")) as usize;
        let bytes = dat_n.as_atom_bytes().unwrap_or_else(|| panic!("bpoly dat"));
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let mut buf = [0u8; 8];
            if let Some(s) = bytes.get(i * 8..) {
                let take = s.len().min(8);
                buf[..take].copy_from_slice(&s[..take]);
            }
            out.push(u64::from_le_bytes(buf));
        }
        out
    }

    fn decode_mega(n: &Noun) -> EncodeMega {
        let mut m = EncodeMega::new();
        for (k, v) in hoon_map_entries(n) {
            let key = decode_bpoly(k);
            let coeff = v.as_u64().unwrap_or_else(|| panic!("coeff u64"));
            m.insert(key, coeff);
        }
        m
    }

    let Some((ver_n, data_n)) = root.as_cell() else {
        panic!("root cell");
    };
    assert_eq!(ver_n.as_u64(), Some(2));
    let Some((_, r1)) = data_n.as_cell() else {
        panic!("data cell");
    };
    let Some((cmap_n, count_map_n)) = r1.as_cell() else {
        panic!("cmap cell");
    };

    let mut expected_counts: BTreeMap<usize, TableCounts> = BTreeMap::new();
    for (k, v) in hoon_map_entries(count_map_n) {
        let tid = k.as_u64().unwrap_or_else(|| panic!("tid")) as usize;
        let Some((b, r1)) = v.as_cell() else { panic!() };
        let Some((row, r2)) = r1.as_cell() else {
            panic!()
        };
        let Some((tr, r3)) = r2.as_cell() else {
            panic!()
        };
        let Some((tm, ex)) = r3.as_cell() else {
            panic!()
        };
        expected_counts.insert(
            tid,
            TableCounts {
                boundary: b.as_u64().unwrap_or(0) as usize,
                row: row.as_u64().unwrap_or(0) as usize,
                transition: tr.as_u64().unwrap_or(0) as usize,
                terminal: tm.as_u64().unwrap_or(0) as usize,
                extra: ex.as_u64().unwrap_or(0) as usize,
            },
        );
    }

    let mut cmap_sorted: BTreeMap<usize, &Noun> = BTreeMap::new();
    for (k, v) in hoon_map_entries(cmap_n) {
        cmap_sorted.insert(k.as_u64().unwrap_or_else(|| panic!("tid")) as usize, v);
    }

    let mut encode_tables = Vec::new();
    for (&tid, &v) in &cmap_sorted {
        assert_eq!(tid, encode_tables.len());
        let Some((b, r1)) = v.as_cell() else { panic!() };
        let Some((row, r2)) = r1.as_cell() else {
            panic!()
        };
        let Some((tr, r3)) = r2.as_cell() else {
            panic!()
        };
        let Some((tm, ex)) = r3.as_cell() else {
            panic!()
        };

        let decode_grp = |grp: &Noun| -> Vec<EncodeConstraint> {
            hoon_list(grp)
                .into_iter()
                .map(|item| {
                    let Some((ultra, degs_n)) = item.as_cell() else {
                        panic!()
                    };
                    let degs: Vec<u64> = hoon_list(degs_n)
                        .into_iter()
                        .map(|d| d.as_u64().unwrap_or_else(|| panic!("deg")))
                        .collect();
                    let Some((tag_n, body)) = ultra.as_cell() else {
                        panic!()
                    };
                    let ultra = match tag_n.as_atom_bytes() {
                        Some(b"mega") => EncodeUltra::Mega(decode_mega(body)),
                        Some(b"comp") => {
                            let Some((dep_n, com_n)) = body.as_cell() else {
                                panic!()
                            };
                            let dep = hoon_list(dep_n).into_iter().map(decode_mega).collect();
                            let com = hoon_list(com_n).into_iter().map(decode_mega).collect();
                            EncodeUltra::Comp { dep, com }
                        }
                        other => panic!("unknown tag {other:?}"),
                    };
                    EncodeConstraint { degs, ultra }
                })
                .collect()
        };

        encode_tables.push(EncodeTable {
            boundary: decode_grp(b),
            row: decode_grp(row),
            transition: decode_grp(tr),
            terminal: decode_grp(tm),
            extra: decode_grp(ex),
        });
    }

    // Encode via the SINGLE canonical encode_zkc1 and write data/constraints-2.zkc1.
    let zkc1 = encode_zkc1(ConstraintSchema::V2, &encode_tables);
    let digest = *blake3::hash(&zkc1).as_bytes();
    ok_or_panic(std::fs::write(out_path, &zkc1), "write constraints-2.zkc1");

    std::eprintln!(
        "Generated {} ({} bytes), BLAKE3 = {:02x?}",
        out_path,
        zkc1.len(),
        digest
    );

    // Decode back via production ZkConstraintTable::from_zkc1_bytes and verify 100% term-for-term equality.
    let decoded = ok_or_panic(
        ZkConstraintTable::from_zkc1_bytes(&zkc1, &digest),
        "decode generated zkc1",
    );
    assert_eq!(decoded.tables().len(), encode_tables.len());

    let verify_poly = |span, expected: &EncodeMega| {
        let terms = decoded.poly_terms(span);
        assert_eq!(terms.len(), expected.len());
        for (term, (exp_mono, &exp_coeff)) in terms.iter().zip(expected.iter()) {
            let got_mono: Vec<u64> = decoded
                .monomial(term.monomial_id)
                .iter()
                .map(|b| b.value())
                .collect();
            assert_eq!(&got_mono, exp_mono);
            assert_eq!(decoded.coeff(term.coeff_idx).value(), exp_coeff);
        }
    };

    for (tid, (dec_t, exp_t)) in decoded.tables().iter().zip(&encode_tables).enumerate() {
        assert_eq!(dec_t.counts(), expected_counts[&tid]);
        for (dec_g, exp_g) in [
            (&dec_t.boundary, &exp_t.boundary),
            (&dec_t.row, &exp_t.row),
            (&dec_t.transition, &exp_t.transition),
            (&dec_t.terminal, &exp_t.terminal),
            (&dec_t.extra, &exp_t.extra),
        ] {
            assert_eq!(dec_g.len(), exp_g.len());
            for (dc, ec) in dec_g.iter().zip(exp_g.iter()) {
                let got_degs: Vec<u64> = dc.degs.iter().map(|d| d.get()).collect();
                assert_eq!(got_degs, ec.degs);
                match (&dc.ultra, &ec.ultra) {
                    (UltraConstraint::Mega(span), EncodeUltra::Mega(em)) => verify_poly(*span, em),
                    (
                        UltraConstraint::Comp { dep, com },
                        EncodeUltra::Comp {
                            dep: edep,
                            com: ecom,
                        },
                    ) => {
                        assert_eq!(dep.len(), edep.len());
                        assert_eq!(com.len(), ecom.len());
                        for (&s, m) in dep.iter().zip(edep.iter()) {
                            verify_poly(s, m);
                        }
                        for (&s, m) in com.iter().zip(ecom.iter()) {
                            verify_poly(s, m);
                        }
                    }
                    _ => panic!("ultra variant mismatch"),
                }
            }
        }
    }
    std::eprintln!("100% term-for-term, degree-for-degree, and CountMap equivalence VERIFIED!");
}
