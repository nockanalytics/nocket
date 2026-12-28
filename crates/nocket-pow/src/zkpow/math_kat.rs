//! Upstream-pinned golden KATs and adversarial boundary tests for `zkpow` math primitives.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::VerifyError;
use crate::tip5::{DIGEST_LENGTH, GOLDILOCKS_P, RATE};
use crate::zkpow::field::{Belt, Felt};
use crate::zkpow::merk::{depth_for_len, index_to_axis, verify_merk_proof};
use crate::zkpow::poly::{
    bpeval_lift, checked_ntt_len, fp_ifft, fp_ntt, fpeval, fpoly_degree, fpscal,
    is_canonical_bpoly, MAX_NTT_LEN,
};
use crate::zkpow::tog::{
    checked_mary_len, hash_bpoly_leaf, hash_fpoly_leaf, hash_mary, Tog, MAX_TOG_SQUEEZE_BELTS,
};

const GOLDEN_KAT: &str = include_str!("../../tests/fixtures/zkpow_math_golden_kat.txt");

fn must<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn parse_u64(tok: &str) -> u64 {
    must(tok.parse::<u64>(), "invalid u64 token")
}

fn parse_u64s(s: &str) -> Vec<u64> {
    s.split_whitespace().map(parse_u64).collect()
}

fn parse_digest(s: &str) -> [u64; DIGEST_LENGTH] {
    let vals = parse_u64s(s);
    assert_eq!(vals.len(), DIGEST_LENGTH);
    [vals[0], vals[1], vals[2], vals[3], vals[4]]
}

fn parse_felt(s: &str) -> Felt {
    let vals = parse_u64s(s);
    assert_eq!(vals.len(), 3);
    must(
        Felt::from_u64s([vals[0], vals[1], vals[2]]),
        "valid felt triple",
    )
}

fn parse_felts(s: &str) -> Vec<Felt> {
    let vals = parse_u64s(s);
    assert_eq!(vals.len() % 3, 0);
    vals.chunks_exact(3)
        .map(|c| must(Felt::from_u64s([c[0], c[1], c[2]]), "valid felt chunk"))
        .collect()
}

fn parse_belts(s: &str) -> Vec<Belt> {
    parse_u64s(s)
        .into_iter()
        .map(|v| must(Belt::new(v), "valid belt"))
        .collect()
}

#[test]
fn zkpow_math_matches_all_upstream_golden_kats() {
    let mut root_count = 0usize;
    let mut belt_count = 0usize;
    let mut felt_count = 0usize;
    let mut bpeval_count = 0usize;
    let mut fpeval_count = 0usize;
    let mut fpscal_count = 0usize;
    let mut ntt_count = 0usize;
    let mut ifft_count = 0usize;
    let mut tog_count = 0usize;
    let mut hash_bpoly_count = 0usize;
    let mut hash_fpoly_count = 0usize;
    let mut merk_fpoly_count = 0usize;
    let mut merk_bpoly_count = 0usize;

    for raw_line in GOLDEN_KAT.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("ROOT ") {
            let vals = parse_u64s(rest);
            assert_eq!(vals.len(), 2);
            let k = vals[0] as u32;
            let expected = must(Belt::new(vals[1]), "expected root");
            let order = 1u64 << k;
            let actual = must(Belt::ordered_root(order), "ordered_root");
            assert_eq!(actual, expected, "ROOT mismatch at k={k}");
            assert_eq!(actual.pow(order), Belt::ONE, "root^(2^k) != 1 at k={k}");
            if k >= 1 {
                assert_eq!(
                    actual.pow(1u64 << (k - 1)),
                    Belt::from_based(GOLDILOCKS_P - 1),
                    "root^(2^(k-1)) != -1 at k={k}"
                );
            }
            root_count += 1;
        } else if let Some(rest) = line.strip_prefix("BELT ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed BELT line");
            };
            let inp = parse_u64s(lhs);
            let exp = parse_u64s(rhs);
            assert_eq!(inp.len(), 2);
            assert_eq!(exp.len(), 7);
            let a = must(Belt::new(inp[0]), "belt a");
            let b = must(Belt::new(inp[1]), "belt b");
            assert_eq!((a + b).value(), exp[0]);
            assert_eq!((a - b).value(), exp[1]);
            assert_eq!((-a).value(), exp[2]);
            assert_eq!((a * b).value(), exp[3]);
            if a.is_zero() {
                assert_eq!(a.inv(), Err(VerifyError::DivisionByZero));
            } else {
                let inv = must(a.inv(), "nonzero belt inv");
                assert_eq!(inv.value(), exp[4]);
                assert_eq!(a * inv, Belt::ONE);
                assert_eq!(must(b.div(a), "belt div"), b * inv);
            }
            assert_eq!(a.pow(17).value(), exp[5]);
            assert_eq!(a.pow(GOLDILOCKS_P - 3).value(), exp[6]);
            belt_count += 1;
        } else if let Some(rest) = line.strip_prefix("FELT ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed FELT line");
            };
            let lhs_parts: Vec<&str> = lhs.split('|').collect();
            let rhs_parts: Vec<&str> = rhs.split('|').collect();
            assert_eq!(lhs_parts.len(), 3);
            assert_eq!(rhs_parts.len(), 8);
            let a = parse_felt(lhs_parts[0]);
            let b = parse_felt(lhs_parts[1]);
            let se = parse_u64s(lhs_parts[2]);
            assert_eq!(se.len(), 2);
            let s = must(Belt::new(se[0]), "felt scale");
            let exp = se[1];

            assert_eq!(a + b, parse_felt(rhs_parts[0]));
            assert_eq!(a - b, parse_felt(rhs_parts[1]));
            assert_eq!(-a, parse_felt(rhs_parts[2]));
            assert_eq!(a * b, parse_felt(rhs_parts[3]));
            assert_eq!(a.scale(s), parse_felt(rhs_parts[4]));
            let inv = must(a.inv(), "nonzero felt inv");
            assert_eq!(inv, parse_felt(rhs_parts[5]));
            assert_eq!(a * inv, Felt::ONE);
            assert_eq!(must(a.div(b), "felt div"), parse_felt(rhs_parts[6]));
            assert_eq!(a.pow(exp), parse_felt(rhs_parts[7]));
            felt_count += 1;
        } else if let Some(rest) = line.strip_prefix("BPEVAL_LIFT ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed BPEVAL_LIFT line");
            };
            let Some((x_s, c_s)) = lhs.split_once('|') else {
                panic!("malformed BPEVAL_LIFT lhs");
            };
            let x = parse_felt(x_s);
            let coeffs = parse_belts(c_s);
            assert_eq!(bpeval_lift(&coeffs, x), parse_felt(rhs));
            bpeval_count += 1;
        } else if let Some(rest) = line.strip_prefix("FPEVAL ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed FPEVAL line");
            };
            let Some((x_s, c_s)) = lhs.split_once('|') else {
                panic!("malformed FPEVAL lhs");
            };
            let x = parse_felt(x_s);
            let coeffs = parse_felts(c_s);
            assert_eq!(fpeval(&coeffs, x), parse_felt(rhs));
            fpeval_count += 1;
        } else if let Some(rest) = line.strip_prefix("FPSCAL ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed FPSCAL line");
            };
            let Some((c_s, a_s)) = lhs.split_once('|') else {
                panic!("malformed FPSCAL lhs");
            };
            let c = parse_felt(c_s);
            let coeffs = parse_felts(a_s);
            let expected = parse_felts(rhs);
            let actual = fpscal(c, &coeffs);
            assert_eq!(actual, expected);
            // Non-vacuous check: distinct scalar transforms every element distinctively.
            for (i, (&orig, &out)) in coeffs.iter().zip(actual.iter()).enumerate() {
                assert_ne!(out, orig);
                if i > 0 {
                    assert_ne!(out, actual[0]);
                }
            }
            fpscal_count += 1;
        } else if let Some(rest) = line.strip_prefix("FP_NTT ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed FP_NTT line");
            };
            let Some((hdr, inp_s)) = lhs.split_once('|') else {
                panic!("malformed FP_NTT lhs");
            };
            let hdr_vals = parse_u64s(hdr);
            assert_eq!(hdr_vals.len(), 2);
            let n = hdr_vals[0] as usize;
            let root = Felt::lift(must(Belt::new(hdr_vals[1]), "ntt root"));
            let inp = parse_felts(inp_s);
            assert_eq!(inp.len(), n);
            let expected = parse_felts(rhs);
            let actual = must(fp_ntt(&inp, root), "fp_ntt");
            assert_eq!(actual, expected);
            ntt_count += 1;
        } else if let Some(rest) = line.strip_prefix("FP_IFFT ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed FP_IFFT line");
            };
            let Some((n_s, inp_s)) = lhs.split_once('|') else {
                panic!("malformed FP_IFFT lhs");
            };
            let n = parse_u64(n_s.trim()) as usize;
            let inp = parse_felts(inp_s);
            assert_eq!(inp.len(), n);
            let expected = parse_felts(rhs);
            let actual = must(fp_ifft(&inp), "fp_ifft");
            assert_eq!(actual, expected);
            let root = Felt::lift(must(Belt::ordered_root(n as u64), "roundtrip root"));
            assert_eq!(must(fp_ntt(&actual, root), "roundtrip ntt"), inp);
            ifft_count += 1;
        } else if let Some(rest) = line.strip_prefix("TOG ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed TOG line");
            };
            let parts: Vec<&str> = lhs.split('|').collect();
            assert_eq!(parts.len(), 3);
            let mut tog = Tog::new();
            for abs_part in parts[1].split(';') {
                let trimmed = abs_part.trim();
                let words = if trimmed == "-" {
                    Vec::new()
                } else {
                    parse_u64s(trimmed)
                };
                must(tog.absorb(&words), "tog absorb");
            }
            let mut actual = Vec::new();
            for req in parts[2].trim().split(',') {
                let Some((kind, count_s)) = req.trim().split_once(':') else {
                    panic!("malformed TOG req: {req}");
                };
                let count = parse_u64(count_s) as u32;
                match kind {
                    "belts" => {
                        let bs = must(tog.belts(count), "tog belts");
                        actual.extend(bs.into_iter().map(Belt::value));
                    }
                    "felts" => {
                        let fs = must(tog.felts(count), "tog felts");
                        for f in fs {
                            actual.extend(f.belts().into_iter().map(Belt::value));
                        }
                    }
                    "felt" => {
                        assert_eq!(count, 1);
                        let f = tog.felt();
                        actual.extend(f.belts().into_iter().map(Belt::value));
                    }
                    other => panic!("unexpected TOG req kind: {other}"),
                }
            }
            assert_eq!(
                actual,
                parse_u64s(rhs),
                "TOG mismatch on {}",
                parts[0].trim()
            );
            tog_count += 1;
        } else if let Some(rest) = line.strip_prefix("HASH_BPOLY ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed HASH_BPOLY line");
            };
            let bpoly = parse_belts(lhs);
            assert_eq!(
                must(hash_bpoly_leaf(&bpoly), "hash_bpoly"),
                parse_digest(rhs)
            );
            hash_bpoly_count += 1;
        } else if let Some(rest) = line.strip_prefix("HASH_FPOLY ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed HASH_FPOLY line");
            };
            let fpoly = parse_felts(lhs);
            assert_eq!(
                must(hash_fpoly_leaf(&fpoly), "hash_fpoly"),
                parse_digest(rhs)
            );
            hash_fpoly_count += 1;
        } else if let Some(rest) = line.strip_prefix("MERK_FPOLY ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed MERK_FPOLY line");
            };
            let parts: Vec<&str> = lhs.split('|').collect();
            assert_eq!(parts.len(), 3);
            let hdr = parse_u64s(parts[0]);
            assert_eq!(hdr.len(), 1 + DIGEST_LENGTH);
            let leaf_idx = hdr[0];
            let root: [u64; DIGEST_LENGTH] = [hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]];
            let leaf_felts = parse_felts(parts[1]);
            let expected_leaf = parse_digest(parts[2]);
            let leaf_hash = must(hash_fpoly_leaf(&leaf_felts), "merk fpoly leaf");
            assert_eq!(leaf_hash, expected_leaf);
            let path: Vec<[u64; DIGEST_LENGTH]> = rhs.split(';').map(parse_digest).collect();
            let depth = depth_for_len(8);
            assert_eq!(depth, 4);
            let axis = must(index_to_axis(depth, leaf_idx), "merk axis");
            assert_eq!(axis, 8 + leaf_idx);
            assert_eq!(verify_merk_proof(leaf_hash, axis, root, &path), Ok(()));
            merk_fpoly_count += 1;
        } else if let Some(rest) = line.strip_prefix("MERK_BPOLY ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed MERK_BPOLY line");
            };
            let parts: Vec<&str> = lhs.split('|').collect();
            assert_eq!(parts.len(), 3);
            let hdr = parse_u64s(parts[0]);
            assert_eq!(hdr.len(), 1 + DIGEST_LENGTH);
            let leaf_idx = hdr[0];
            let root: [u64; DIGEST_LENGTH] = [hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]];
            let leaf_belts = parse_belts(parts[1]);
            let expected_leaf = parse_digest(parts[2]);
            let leaf_hash = must(hash_bpoly_leaf(&leaf_belts), "merk bpoly leaf");
            assert_eq!(leaf_hash, expected_leaf);
            let path: Vec<[u64; DIGEST_LENGTH]> = rhs.split(';').map(parse_digest).collect();
            let depth = depth_for_len(8);
            let axis = must(index_to_axis(depth, leaf_idx), "merk bpoly axis");
            assert_eq!(verify_merk_proof(leaf_hash, axis, root, &path), Ok(()));
            merk_bpoly_count += 1;
        } else {
            panic!("unrecognized KAT line: {line}");
        }
    }

    assert_eq!(root_count, 33);
    assert_eq!(belt_count, 64);
    assert_eq!(felt_count, 8);
    assert_eq!(bpeval_count, 3);
    assert_eq!(fpeval_count, 1);
    assert_eq!(fpscal_count, 1);
    assert_eq!(ntt_count, 5);
    assert_eq!(ifft_count, 5);
    assert_eq!(tog_count, 3);
    assert_eq!(hash_bpoly_count, 1);
    assert_eq!(hash_fpoly_count, 1);
    assert_eq!(merk_fpoly_count, 8);
    assert_eq!(merk_bpoly_count, 8);
}

#[test]
fn zkpow_field_poly_and_domain_negatives_fail_closed() {
    // Non-based inputs rejected
    assert_eq!(
        Belt::new(GOLDILOCKS_P),
        Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
    );
    assert_eq!(
        Belt::new(u64::MAX),
        Err(VerifyError::BeltOutOfField(u64::MAX))
    );
    assert_eq!(
        Felt::from_u64s([0, GOLDILOCKS_P, 0]),
        Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
    );

    // Division by zero rejected
    assert_eq!(Belt::ZERO.inv(), Err(VerifyError::DivisionByZero));
    assert_eq!(Belt::ONE.div(Belt::ZERO), Err(VerifyError::DivisionByZero));
    assert_eq!(Felt::ZERO.inv(), Err(VerifyError::DivisionByZero));
    assert_eq!(Felt::ONE.div(Felt::ZERO), Err(VerifyError::DivisionByZero));

    // Irreducible polynomial x^3 - x + 1 check: x^3 == x - 1
    let x = Felt::from_belts([Belt::ZERO, Belt::ONE, Belt::ZERO]);
    assert_eq!(x.pow(3), x - Felt::ONE);

    // Invalid ordered_root orders
    assert_eq!(
        Belt::ordered_root(0),
        Err(VerifyError::InvalidDomainOrder(0))
    );
    assert_eq!(
        Belt::ordered_root(3),
        Err(VerifyError::InvalidDomainOrder(3))
    );
    assert_eq!(
        Belt::ordered_root(1u64 << 33),
        Err(VerifyError::InvalidDomainOrder(1u64 << 33))
    );

    // checked_ntt_len ceiling boundary pin (TC-08: distinguishes MAX_NTT_LEN from ordered_root)
    assert_eq!(checked_ntt_len(MAX_NTT_LEN), Ok(MAX_NTT_LEN as u64));
    assert_eq!(
        checked_ntt_len(MAX_NTT_LEN + 1),
        Err(VerifyError::InvalidDomainOrder((MAX_NTT_LEN + 1) as u64))
    );
    assert_eq!(
        checked_ntt_len(MAX_NTT_LEN << 1),
        Err(VerifyError::InvalidDomainOrder((MAX_NTT_LEN << 1) as u64))
    );

    // fp_ntt / fp_ifft invalid lengths
    let three = [Felt::ONE, x, x * x];
    assert_eq!(
        fp_ntt(&[], Felt::ONE),
        Err(VerifyError::InvalidDomainOrder(0))
    );
    assert_eq!(
        fp_ntt(&three, Felt::ONE),
        Err(VerifyError::InvalidDomainOrder(3))
    );
    assert_eq!(fp_ifft(&[]), Err(VerifyError::InvalidDomainOrder(0)));
    assert_eq!(fp_ifft(&three), Err(VerifyError::InvalidDomainOrder(3)));

    // fpoly_degree & is_canonical_bpoly
    assert_eq!(fpoly_degree(&[]), 0);
    assert_eq!(fpoly_degree(&[Felt::ZERO]), 0);
    assert_eq!(fpoly_degree(&[Felt::ZERO, x, Felt::ZERO]), 1);
    assert_eq!(fpoly_degree(&[Felt::ZERO, Felt::ZERO, x]), 2);

    let b5 = must(Belt::new(5), "belt 5");
    assert!(!is_canonical_bpoly(&[]));
    assert!(is_canonical_bpoly(&[Belt::ZERO]));
    assert!(!is_canonical_bpoly(&[Belt::ZERO, Belt::ZERO]));
    assert!(!is_canonical_bpoly(&[b5, Belt::ZERO]));
    assert!(is_canonical_bpoly(&[Belt::ZERO, b5]));

    // Empty poly evaluations return zero without panicking
    assert_eq!(bpeval_lift(&[], x), Felt::ZERO);
    assert_eq!(fpeval(&[], x), Felt::ZERO);
}

#[test]
fn zkpow_tog_mary_and_merkle_negatives_fail_closed() {
    // Tog::absorb rejects non-based input with zero mutation to sponge state
    let mut tog = Tog::new();
    must(tog.absorb(&[1, 2, 3]), "seed absorb");
    let mut untouched = tog.clone();
    assert_eq!(
        tog.absorb(&[4, GOLDILOCKS_P, 5]),
        Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
    );
    assert_eq!(tog.felt(), untouched.felt());

    // Tog exact RATE=10 squeeze advances sponge by 2 permutations (differs from 1)
    let mut tog_a = Tog::new();
    must(tog_a.absorb(&[7, 8, 9]), "seed a");
    let mut tog_b = tog_a.clone();
    let ten = must(tog_a.belts(RATE as u32), "belts(RATE)");
    assert_eq!(ten.len(), RATE);
    let _nine = must(tog_b.belts((RATE - 1) as u32), "belts(RATE - 1)");
    // belts(RATE) squeezed twice; belts(RATE - 1) squeezed once -> next felt must differ.
    assert_ne!(tog_a.felt(), tog_b.felt());

    // Tog squeeze ceiling & felt overflow
    assert_eq!(
        tog.belts(MAX_TOG_SQUEEZE_BELTS + 1),
        Err(VerifyError::InvalidZkMathInput(
            "tog squeeze exceeds ceiling"
        ))
    );
    assert_eq!(
        tog.felts(u32::MAX),
        Err(VerifyError::InvalidZkMathInput("tog felt count overflow"))
    );

    // Mary step == 0, length mismatch, and checked_mary_len overflow
    assert_eq!(
        hash_mary(0, 1, &[]),
        Err(VerifyError::InvalidZkMathInput(
            "mary step must be non-zero"
        ))
    );
    assert_eq!(
        hash_mary(1, 2, &[0]),
        Err(VerifyError::InvalidZkMathInput("mary data length mismatch"))
    );
    assert_eq!(
        hash_mary(3, 1, &[0, 1]),
        Err(VerifyError::InvalidZkMathInput("mary data length mismatch"))
    );
    #[cfg(target_pointer_width = "64")]
    assert_eq!(
        checked_mary_len((u32::MAX as usize) + 1),
        Err(VerifyError::InvalidZkMathInput(
            "mary leaf length exceeds u32"
        ))
    );

    // depth_for_len & index_to_axis bounds
    assert_eq!(depth_for_len(0), 0);
    assert_eq!(depth_for_len(8), 4);
    assert_eq!(
        index_to_axis(0, 0),
        Err(VerifyError::InvalidZkMathInput("invalid merkle depth"))
    );
    assert_eq!(
        index_to_axis(65, 0),
        Err(VerifyError::InvalidZkMathInput("invalid merkle depth"))
    );
    assert_eq!(
        index_to_axis(4, 8),
        Err(VerifyError::InvalidZkMathInput("merkle index out of range"))
    );
    assert_eq!(index_to_axis(64, (1u64 << 63) - 1), Ok(u64::MAX));

    // Merkle tamper negatives against the first MERK_FPOLY golden vector
    struct MerkSample {
        leaf: [u64; DIGEST_LENGTH],
        axis: u64,
        root: [u64; DIGEST_LENGTH],
        path: Vec<[u64; DIGEST_LENGTH]>,
    }
    let mut sample: Option<MerkSample> = None;
    for raw_line in GOLDEN_KAT.lines() {
        if let Some(rest) = raw_line.trim().strip_prefix("MERK_FPOLY ") {
            let Some((lhs, rhs)) = rest.split_once("=>") else {
                panic!("malformed MERK_FPOLY");
            };
            let parts: Vec<&str> = lhs.split('|').collect();
            let hdr = parse_u64s(parts[0]);
            let leaf_idx = hdr[0];
            let root = [hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]];
            let leaf = parse_digest(parts[2]);
            let path: Vec<[u64; DIGEST_LENGTH]> = rhs.split(';').map(parse_digest).collect();
            let axis = must(index_to_axis(depth_for_len(8), leaf_idx), "sample axis");
            sample = Some(MerkSample {
                leaf,
                axis,
                root,
                path,
            });
            break;
        }
    }
    let Some(MerkSample {
        leaf,
        axis,
        root,
        path,
    }) = sample
    else {
        panic!("missing MERK_FPOLY sample");
    };
    assert_eq!(verify_merk_proof(leaf, axis, root, &path), Ok(()));

    // axis == 0
    assert_eq!(
        verify_merk_proof(leaf, 0, root, &path),
        Err(VerifyError::MerkleVerificationFailed)
    );
    // path.len() == 64 (> 63 cap)
    let too_long = vec![[0u64; DIGEST_LENGTH]; 64];
    assert_eq!(
        verify_merk_proof(leaf, axis, root, &too_long),
        Err(VerifyError::MerkleVerificationFailed)
    );
    // 1-bit flip in leaf
    let mut bad_leaf = leaf;
    bad_leaf[0] ^= 1;
    assert_eq!(
        verify_merk_proof(bad_leaf, axis, root, &path),
        Err(VerifyError::MerkleVerificationFailed)
    );
    // 1-bit flip in every path sibling
    for i in 0..path.len() {
        let mut bad_path = path.clone();
        bad_path[i][0] ^= 1;
        assert_eq!(
            verify_merk_proof(leaf, axis, root, &bad_path),
            Err(VerifyError::MerkleVerificationFailed)
        );
    }
    // 1-bit flip in root
    let mut bad_root = root;
    bad_root[0] ^= 1;
    assert_eq!(
        verify_merk_proof(leaf, axis, bad_root, &path),
        Err(VerifyError::MerkleVerificationFailed)
    );
    // swapped left/right sibling axis
    assert_eq!(
        verify_merk_proof(leaf, axis ^ 1, root, &path),
        Err(VerifyError::MerkleVerificationFailed)
    );
    // truncated path
    assert_eq!(
        verify_merk_proof(leaf, axis, root, &path[..path.len() - 1]),
        Err(VerifyError::MerkleVerificationFailed)
    );
    // extra trailing sibling
    let mut extra_path = path.clone();
    extra_path.push([0u64; DIGEST_LENGTH]);
    assert_eq!(
        verify_merk_proof(leaf, axis, root, &extra_path),
        Err(VerifyError::MerkleVerificationFailed)
    );
    // non-based leaf/root at axis == 1 (zero-step bypass closed)
    let non_based = [GOLDILOCKS_P, 0, 0, 0, 0];
    assert_eq!(
        verify_merk_proof(non_based, 1, non_based, &[]),
        Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
    );
    // non-based sibling in path
    let mut nb_path = path;
    nb_path[0][2] = GOLDILOCKS_P;
    assert_eq!(
        verify_merk_proof(leaf, axis, root, &nb_path),
        Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
    );
}
