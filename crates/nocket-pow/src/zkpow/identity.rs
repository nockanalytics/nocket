//! `ZkPow` transcript hashing, PoW target check, and consensus block-ID derivation
//! (`hoon/common/ztd/four.hoon:105-223`, `zkvm-jetpack/src/form/tog.rs:208-426`,
//! `hoon/common/pow.hoon:28-33`, `hoon/common/tx-engine-1.hoon:300-312`).

use alloc::vec::Vec;

use crate::bignum::{BigNum, Target, MAX_TIP5_ATOM};
use crate::epoch::ProofVersion;
use crate::error::VerifyError;
use crate::header::Digest;
use crate::jam::Noun;
use crate::tip5::{ensure_based, hash_belts_slice, hash_noun_varlen, hash_pair, DIGEST_LENGTH};
use crate::zkpow::proof::{Proof, ProofData};
use crate::zkpow::tog::{hash_bpoly_leaf, hash_fpoly_leaf, Tog};

/// Pack a short ASCII Hoon term (`<= 8` bytes, LE) into a base-field belt and hash as `leaf+%term`.
pub(crate) fn hash_term(bytes: &[u8]) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    if bytes.len() > 8 {
        return Err(VerifyError::InvalidZkMathInput("term exceeds 8 bytes"));
    }
    let mut val = 0u64;
    for &b in bytes.iter().rev() {
        val = (val << 8) | u64::from(b);
    }
    hash_belt(val)
}

/// Canonical Tip5 leaf hash of a single belt (`hash-noun-varlen` of an atom: `[1, v]`).
pub(crate) fn hash_belt(v: u64) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    hash_belts_slice(&[1, v])
}

/// Canonical Tip5 hash of a Hoon `(list belt)` (`tog.rs:233-243`):
/// `[n + 1, list..., 0, (0, 1) * n]`.
pub(crate) fn hash_hoon_list(list: &[u64]) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let total = list
        .len()
        .checked_mul(3)
        .and_then(|n| n.checked_add(2))
        .ok_or(VerifyError::ZkProofLimitExceeded)?;
    let size = u64::try_from(list.len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or(VerifyError::ZkProofLimitExceeded)?;
    ensure_based(size)?;

    let mut dat = Vec::with_capacity(total);
    dat.push(size);
    dat.extend_from_slice(list);
    dat.push(0);
    for _ in 0..list.len() {
        dat.push(0);
        dat.push(1);
    }
    hash_belts_slice(&dat)
}

/// Canonical Tip5 hash of a Hoon `(list noun-digest)` (`tog.rs:245-261`, `ztd/three.hoon:395-398`):
/// `[5*n + 1, flattened digests..., 0, [0, 0, 1, 0, 1, 0, 1, 0, 1, 1] * n]`.
pub(crate) fn hash_noun_digests(
    digests: &[[u64; DIGEST_LENGTH]],
) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    const DIGEST_DYCK: [u64; 10] = [0, 0, 1, 0, 1, 0, 1, 0, 1, 1];

    let flat_len = digests
        .len()
        .checked_mul(DIGEST_LENGTH)
        .ok_or(VerifyError::ZkProofLimitExceeded)?;
    let dyck_len = digests
        .len()
        .checked_mul(DIGEST_DYCK.len())
        .ok_or(VerifyError::ZkProofLimitExceeded)?;
    let total = 2usize
        .checked_add(flat_len)
        .and_then(|n| n.checked_add(dyck_len))
        .ok_or(VerifyError::ZkProofLimitExceeded)?;
    let size = u64::try_from(flat_len)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or(VerifyError::ZkProofLimitExceeded)?;
    ensure_based(size)?;

    let mut dat = Vec::with_capacity(total);
    dat.push(size);
    for d in digests {
        dat.extend_from_slice(d);
    }
    dat.push(0);
    for _ in 0..digests.len() {
        dat.extend_from_slice(&DIGEST_DYCK);
    }
    hash_belts_slice(&dat)
}

/// Canonical Tip5 hash of a single `ProofData` object (`ztd/four.hoon:193-222`, `tog.rs:263-426`).
pub(crate) fn hash_proof_data(data: &ProofData) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let term_hash = hash_term(data.hash_tag())?;
    match data {
        ProofData::MRoot { p } => hash_pair(term_hash, *p),
        ProofData::Puzzle {
            com,
            nonce,
            len,
            leaf,
            dyck,
        } => {
            let total = 1usize
                .checked_add(leaf.len())
                .and_then(|n| n.checked_add(dyck.len()))
                .ok_or(VerifyError::ZkProofLimitExceeded)?;
            let leaf_size =
                u64::try_from(leaf.len()).map_err(|_| VerifyError::ZkProofLimitExceeded)?;
            ensure_based(leaf_size).map_err(|_| VerifyError::ZkProofLimitExceeded)?;

            let mut dat = Vec::with_capacity(total);
            dat.push(leaf_size);
            dat.extend_from_slice(leaf);
            dat.extend_from_slice(dyck);
            let p_hash = hash_belts_slice(&dat)?;

            let len_hash = hash_belt(*len)?;
            let h3 = hash_pair(len_hash, p_hash)?;
            let h2 = hash_pair(*nonce, h3)?;
            let h1 = hash_pair(*com, h2)?;
            hash_pair(term_hash, h1)
        }
        ProofData::CompM { p, num } => {
            let num_hash = hash_belt(*num)?;
            let inner = hash_pair(*p, num_hash)?;
            hash_pair(term_hash, inner)
        }
        ProofData::Heights(heights) => {
            let list_hash = hash_hoon_list(heights)?;
            hash_pair(term_hash, list_hash)
        }
        ProofData::Codeword(fpoly) | ProofData::Evals(fpoly) => {
            let mary_hash = hash_fpoly_leaf(fpoly)?;
            hash_pair(term_hash, mary_hash)
        }
        ProofData::Terms(bpoly) | ProofData::Poly { coeffs: bpoly, .. } => {
            let mary_hash = hash_bpoly_leaf(bpoly)?;
            hash_pair(term_hash, mary_hash)
        }
        ProofData::MPathBf(mpath) => {
            let leaf_hash = hash_bpoly_leaf(&mpath.leaf)?;
            let path_hash = hash_noun_digests(&mpath.path)?;
            let inner = hash_pair(leaf_hash, path_hash)?;
            hash_pair(term_hash, inner)
        }
        ProofData::MPath(mpath) => {
            let leaf_hash = hash_fpoly_leaf(&mpath.leaf)?;
            let path_hash = hash_noun_digests(&mpath.path)?;
            let inner = hash_pair(leaf_hash, path_hash)?;
            hash_pair(term_hash, inner)
        }
    }
}

/// Absorb a slice of `ProofData` objects into a fresh `Tog` sponge and squeeze a 5-belt `Digest`
/// (`ztd/four.hoon:135-142, 169-190`).
pub(crate) fn hash_proof_objects(objs: &[ProofData]) -> Result<Digest, VerifyError> {
    let mut tog = Tog::new();
    for obj in objs {
        let h = hash_proof_data(obj)?;
        tog.absorb(&h)?;
    }
    let squeezed = tog.belts(DIGEST_LENGTH as u32)?;
    Digest::from_belts([
        squeezed[0].value(),
        squeezed[1].value(),
        squeezed[2].value(),
        squeezed[3].value(),
        squeezed[4].value(),
    ])
}

/// Strict fail-closed extraction of the PoW-committed leading proof prefix (`ztd/four.hoon:109-114`).
pub(crate) fn pow_prefix(proof: &Proof) -> Result<&[ProofData], VerifyError> {
    let need = proof.version.pow_prefix_len();
    proof
        .objects
        .get(..need)
        .ok_or(VerifyError::ZkProofPrefixTooShort)
}

/// Canonical `proof-to-pow` hash atom (`ztd/four.hoon:116-127`).
pub(crate) fn proof_to_pow(proof: &Proof) -> Result<BigNum, VerifyError> {
    let mut d = hash_proof_objects(pow_prefix(proof)?)?.belts();
    match proof.version {
        ProofVersion::V3 => {
            d = hash_pair(hash_term(b"zkpow-v3")?, d)?;
        }
        ProofVersion::V5 => {
            d = hash_pair(hash_term(b"zkpow-v5")?, d)?;
        }
        ProofVersion::V0 | ProofVersion::V1 | ProofVersion::V2 => {}
    }
    Ok(Digest::from_belts(d)?.to_bignum())
}

/// Consensus ZkPow difficulty target check (`hoon/common/pow.hoon:28-33`).
pub(crate) fn check_zk_target(proof: &Proof, target: &Target) -> Result<(), VerifyError> {
    let max_bn = BigNum::from_u320_le_trimmed(&MAX_TIP5_ATOM);
    if target.as_bignum() > &max_bn {
        return Err(VerifyError::TargetAboveMax);
    }
    let pow_atom = proof_to_pow(proof)?;
    if pow_atom > *target.as_bignum() {
        return Err(VerifyError::ZkPowTargetNotMet);
    }
    Ok(())
}

/// Canonical `hash-proof-for-block` identity (`ztd/four.hoon:148-167`).
pub(crate) fn hash_proof_for_block(proof: &Proof) -> Result<Digest, VerifyError> {
    match proof.version {
        ProofVersion::V5 => {
            let pow_digest = hash_proof_objects(pow_prefix(proof)?)?;
            let h1 = hash_pair(hash_belt(proof.version.as_u64())?, pow_digest.belts())?;
            let root = hash_pair(hash_term(b"zkblk-v5")?, h1)?;
            Digest::from_belts(root)
        }
        ProofVersion::V0 | ProofVersion::V1 | ProofVersion::V2 => {
            hash_proof_objects(&proof.objects)
        }
        ProofVersion::V3 => {
            let proof_digest = hash_proof_objects(&proof.objects)?;
            let hashes_digest = hash_noun_digests(&proof.hashes)?;
            let read_idx_digest = hash_belt(u64::from(proof.read_index))?;
            let h3 = hash_pair(hashes_digest, read_idx_digest)?;
            let h2 = hash_pair(proof_digest.belts(), h3)?;
            let h1 = hash_pair(hash_belt(proof.version.as_u64())?, h2)?;
            let root = hash_pair(hash_term(b"zkblk-v3")?, h1)?;
            Digest::from_belts(root)
        }
    }
}

/// Canonical ZkPow v1 block ID (`hoon/common/tx-engine-1.hoon:311`):
/// `hash_pair(hash_pair(hash_noun_varlen(~), proof_for_block), block_commitment)`.
pub(crate) fn compute_zk_pow_block_id(
    proof_for_block: Digest,
    block_commitment: Digest,
) -> Result<Digest, VerifyError> {
    let nil_digest = hash_noun_varlen(&Noun::zero())?;
    let pow_cell = hash_pair(nil_digest, proof_for_block.belts())?;
    let root = hash_pair(pow_cell, block_commitment.belts())?;
    Digest::from_belts(root)
}
