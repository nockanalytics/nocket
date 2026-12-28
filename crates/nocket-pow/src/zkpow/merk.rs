//! `ZkPow` Tip5 Merkle inclusion proof verification (`zkvm-jetpack/src/form/merk.rs:261-298`,
//! `verify.rs:1387-1396`).

use crate::error::VerifyError;
use crate::tip5::{ensure_based, hash_pair, DIGEST_LENGTH};

/// Maximum Merkle path length reachable by a `u64` axis (`u64::MAX.ilog2() == 63`).
pub(crate) const MAX_MERK_PATH_LEN: usize = 63;

/// Merkle heap depth for a leaf count `len` (`verify.rs:1387-1392`).
#[inline(always)]
pub(crate) const fn depth_for_len(len: u64) -> u64 {
    if len == 0 {
        0
    } else {
        len.ilog2() as u64 + 1
    }
}

/// Map `(depth, index)` to a level-`depth` binary-heap axis `[2^(depth - 1), 2^depth - 1]`.
#[inline(always)]
pub(crate) fn index_to_axis(depth: u64, index: u64) -> Result<u64, VerifyError> {
    if depth == 0 || depth > 64 {
        return Err(VerifyError::InvalidZkMathInput("invalid merkle depth"));
    }
    let base = 1u64 << (depth - 1);
    if index >= base {
        return Err(VerifyError::InvalidZkMathInput("merkle index out of range"));
    }
    Ok(base + index)
}

/// Verify a Tip5 Merkle opening `(leaf, axis, path)` against `root`.
///
/// Validates all digest limbs are `< GOLDILOCKS_P` (including when `axis == 1`), caps
/// `path.len() <= 63`, refuses `axis == 0`, and rejects truncated or overlong paths.
pub(crate) fn verify_merk_proof(
    leaf: [u64; DIGEST_LENGTH],
    mut axis: u64,
    root: [u64; DIGEST_LENGTH],
    path: &[[u64; DIGEST_LENGTH]],
) -> Result<(), VerifyError> {
    if axis == 0 || path.len() > MAX_MERK_PATH_LEN {
        return Err(VerifyError::MerkleVerificationFailed);
    }
    for &v in leaf.iter().chain(root.iter()).chain(path.iter().flatten()) {
        ensure_based(v)?;
    }

    let mut current = leaf;
    let mut iter = path.iter();
    while axis != 1 {
        let Some(&sibling) = iter.next() else {
            return Err(VerifyError::MerkleVerificationFailed);
        };
        if axis.is_multiple_of(2) {
            current = hash_pair(current, sibling)?;
            axis /= 2;
        } else {
            current = hash_pair(sibling, current)?;
            axis = (axis - 1) / 2;
        }
    }

    if iter.next().is_some() || current != root {
        return Err(VerifyError::MerkleVerificationFailed);
    }
    Ok(())
}
