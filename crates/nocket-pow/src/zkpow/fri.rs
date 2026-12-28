//! Pure-Rust `u64`-domain FRI verifier (`zkvm-jetpack/src/form/math/fri.rs:48-269`).
//!
//! Reads all domain, folding, expansion, and spot-check parameters directly from `calc.fri`
//! and `MAX_SAMPLE_ITERS` from `stark.rs`. Shares a single `pull_fri_opening` helper across
//! top-level and next-round FRI Merkle openings (`SEC-02`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::error::VerifyError;
use crate::tip5::DIGEST_LENGTH;
use crate::zkpow::field::Felt;
use crate::zkpow::merk::{depth_for_len, index_to_axis};
use crate::zkpow::poly::{fp_ifft, fpeval, fpoly_degree};
use crate::zkpow::proof::ProofData;
use crate::zkpow::stark::{StarkCalc, MAX_SAMPLE_ITERS};
use crate::zkpow::tog::{hash_fpoly_leaf, Tog};
use crate::zkpow::verify::{MerkCheck, ProofStream};

/// Verified FRI spot-check indices, pending Merkle checks, and top-level DEEP cosets.
pub(crate) struct FriVerifyOutput<'a> {
    pub indices: Vec<u64>,
    pub merks: Vec<MerkCheck<'a>>,
    pub deep_cosets: BTreeMap<u64, &'a [Felt]>,
}

/// Pull one `ProofData::MPath` FRI coset opening, enforce exact `folding_deg` leaf width,
/// record its `MerkCheck`, and insert the coset slice into `cosets` (`SEC-02`).
fn pull_fri_opening<'a>(
    stream: &mut ProofStream<'a>,
    root: [u64; DIGEST_LENGTH],
    depth: u64,
    coset_idx: u64,
    folding_deg_usize: usize,
    cosets: &mut BTreeMap<u64, &'a [Felt]>,
    merks: &mut Vec<MerkCheck<'a>>,
) -> Result<(), VerifyError> {
    let opening = match stream.pull()? {
        ProofData::MPath(path) => path,
        _ => return Err(VerifyError::InvalidZkProofStream),
    };
    if opening.leaf.len() != folding_deg_usize {
        return Err(VerifyError::ZkFriVerificationFailed);
    }
    let axis = index_to_axis(depth, coset_idx)?;
    let leaf_hash = hash_fpoly_leaf(&opening.leaf)?;
    cosets.insert(coset_idx, opening.leaf.as_slice());
    merks.push(MerkCheck {
        leaf: leaf_hash,
        axis,
        root,
        path: opening.path.as_slice(),
    });
    Ok(())
}

/// Sample `n` indices in `[0, size)` with distinct `idx % reduced_size` residues (`u64`-wide).
fn sample_indices(
    rng: &mut Tog,
    n: u64,
    size: u64,
    reduced_size: u64,
) -> Result<Vec<u64>, VerifyError> {
    if size == 0 || reduced_size == 0 || size < reduced_size || n > reduced_size {
        return Err(VerifyError::ZkFriVerificationFailed);
    }
    let n_usize = usize::try_from(n).map_err(|_| VerifyError::ZkFriVerificationFailed)?;
    let mut indices = Vec::with_capacity(n_usize);
    let mut seen = BTreeSet::new();
    let mut iters = 0usize;

    while indices.len() < n_usize {
        if iters >= MAX_SAMPLE_ITERS {
            return Err(VerifyError::ZkFriVerificationFailed);
        }
        iters += 1;
        let squeezed = rng.belts(1)?;
        let raw = squeezed
            .first()
            .ok_or(VerifyError::ZkFriVerificationFailed)?
            .value();
        let idx = raw % size;
        let reduced = idx % reduced_size;
        if seen.insert(reduced) {
            indices.push(idx);
        }
    }
    Ok(indices)
}

/// Verify the FRI low-degree proof and folding consistency across all rounds, returning the
/// sampled top-level indices, pending Merkle checks, and top-level DEEP cosets.
pub(crate) fn fri_verify<'a>(
    calc: &StarkCalc,
    stream: &mut ProofStream<'a>,
    root: [u64; DIGEST_LENGTH],
) -> Result<FriVerifyOutput<'a>, VerifyError> {
    let folding_deg = calc.fri.folding_deg;
    let expand_factor = calc.fri.expand_factor;
    let init_domain_len = calc.fri.init_domain_len;
    let num_rounds_u64 = calc.fri.num_rounds();
    let num_rounds =
        usize::try_from(num_rounds_u64).map_err(|_| VerifyError::ZkFriVerificationFailed)?;
    let folding_deg_usize =
        usize::try_from(folding_deg).map_err(|_| VerifyError::ZkFriVerificationFailed)?;
    if num_rounds == 0 || folding_deg == 0 || expand_factor == 0 {
        return Err(VerifyError::ZkFriVerificationFailed);
    }

    let mut roots = Vec::with_capacity(num_rounds);
    let mut alphas = Vec::with_capacity(num_rounds);
    roots.push(root);

    let mut rng = stream.transcript_rng()?;
    alphas.push(rng.felt());

    for _ in 1..num_rounds {
        let next_root = match stream.pull()? {
            ProofData::MRoot { p } => *p,
            _ => return Err(VerifyError::InvalidZkProofStream),
        };
        roots.push(next_root);
        let mut rng = stream.transcript_rng()?;
        alphas.push(rng.felt());
    }

    let last_codeword = match stream.pull()? {
        ProofData::Codeword(codeword) => codeword.as_slice(),
        _ => return Err(VerifyError::InvalidZkProofStream),
    };

    let expected_len = calc.fri.last_codeword_len()?;
    let expected_len_usize =
        usize::try_from(expected_len).map_err(|_| VerifyError::ZkFriVerificationFailed)?;
    if last_codeword.len() != expected_len_usize {
        return Err(VerifyError::ZkFriVerificationFailed);
    }

    let poly = fp_ifft(last_codeword)?;
    let degree =
        u64::try_from(fpoly_degree(&poly)).map_err(|_| VerifyError::ZkFriVerificationFailed)?;
    if !expected_len.is_multiple_of(expand_factor) {
        return Err(VerifyError::ZkFriVerificationFailed);
    }
    let degree_bound = expected_len / expand_factor;
    if degree_bound == 0 || degree >= degree_bound {
        return Err(VerifyError::ZkFriVerificationFailed);
    }

    let mut rng = stream.transcript_rng()?;
    let indices = sample_indices(
        &mut rng,
        calc.fri.num_spot_checks,
        init_domain_len,
        expected_len,
    )?;

    if !init_domain_len.is_multiple_of(folding_deg) {
        return Err(VerifyError::ZkFriVerificationFailed);
    }
    let coset_span = init_domain_len / folding_deg;
    let top_depth = depth_for_len(coset_span);

    let mut deep_cosets: BTreeMap<u64, &'a [Felt]> = BTreeMap::new();
    let mut merks: Vec<MerkCheck<'a>> = Vec::new();
    for &idx in &indices {
        let coset_idx = idx % coset_span;
        pull_fri_opening(
            stream,
            root,
            top_depth,
            coset_idx,
            folding_deg_usize,
            &mut deep_cosets,
            &mut merks,
        )?;
    }

    let mut prev_indices = indices.clone();
    let mut prev_cosets = deep_cosets.clone();
    let mut prev_len = init_domain_len;
    let mut omega = Felt::lift(calc.fri.omega);
    let mut round_offset = Felt::lift(calc.fri.generator);

    for round in 0..num_rounds {
        if !prev_len.is_multiple_of(folding_deg) {
            return Err(VerifyError::ZkFriVerificationFailed);
        }
        let new_len = prev_len / folding_deg;
        let mut next_cosets: BTreeMap<u64, &'a [Felt]> = BTreeMap::new();
        let mut next_indices = Vec::with_capacity(prev_indices.len());

        if round + 1 < num_rounds {
            if !new_len.is_multiple_of(folding_deg) {
                return Err(VerifyError::ZkFriVerificationFailed);
            }
            let next_span = new_len / folding_deg;
            let next_root = roots[round + 1];
            let next_depth = depth_for_len(next_span);

            for &prev_idx in &prev_indices {
                let new_idx = prev_idx % new_len;
                let coset_idx = new_idx % next_span;
                pull_fri_opening(
                    stream,
                    next_root,
                    next_depth,
                    coset_idx,
                    folding_deg_usize,
                    &mut next_cosets,
                    &mut merks,
                )?;
                next_indices.push(new_idx);
            }
        }

        let alpha = alphas[round];
        for &prev_idx in &prev_indices {
            let prev_coset_idx = prev_idx % new_len;
            let coset = prev_cosets
                .get(&prev_coset_idx)
                .copied()
                .ok_or(VerifyError::ZkFriVerificationFailed)?;
            let coeffs = fp_ifft(coset)?;
            let denom = round_offset * omega.pow(prev_coset_idx);
            let eval_point = alpha.div(denom)?;
            let folded_val = fpeval(&coeffs, eval_point);

            let new_codeword_val = if round + 1 == num_rounds {
                let lc_idx = usize::try_from(prev_coset_idx)
                    .map_err(|_| VerifyError::ZkFriVerificationFailed)?;
                *last_codeword
                    .get(lc_idx)
                    .ok_or(VerifyError::ZkFriVerificationFailed)?
            } else {
                let next_span = new_len / folding_deg;
                let new_coset_idx = prev_coset_idx % next_span;
                let entry = usize::try_from(prev_coset_idx / next_span)
                    .map_err(|_| VerifyError::ZkFriVerificationFailed)?;
                let next_coset = next_cosets
                    .get(&new_coset_idx)
                    .copied()
                    .ok_or(VerifyError::ZkFriVerificationFailed)?;
                *next_coset
                    .get(entry)
                    .ok_or(VerifyError::ZkFriVerificationFailed)?
            };

            if folded_val != new_codeword_val {
                return Err(VerifyError::ZkFriVerificationFailed);
            }
        }

        if round + 1 < num_rounds {
            prev_indices = next_indices;
            prev_cosets = next_cosets;
        }
        prev_len = new_len;
        omega = omega.pow(folding_deg);
        round_offset = round_offset.pow(folding_deg);
    }

    Ok(FriVerifyOutput {
        indices,
        merks,
        deep_cosets,
    })
}
