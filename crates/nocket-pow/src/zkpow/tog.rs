//! `ZkPow` Fiat-Shamir Tip5 `Tog` sponge and Mary leaf hashers
//! (`zkvm-jetpack/src/form/tog.rs`, `merk.rs:55-69, 241-259`).

use alloc::vec::Vec;

use crate::error::VerifyError;
use crate::tip5::{
    hash_belts_slice, hash_pair, sponge_absorb, sponge_squeeze, DIGEST_LENGTH, RATE, STATE_SIZE,
};
use crate::zkpow::field::{Belt, Felt};

/// Maximum number of base-field belts a single `Tog::belts` call may squeeze.
pub(crate) const MAX_TOG_SQUEEZE_BELTS: u32 = 1 << 20;

/// Variable-length Tip5 Fiat-Shamir transcript sponge (`zkvm-jetpack/src/form/tog.rs`).
#[derive(Clone, Debug)]
pub(crate) struct Tog {
    sponge: [u64; STATE_SIZE],
}

impl Tog {
    pub(crate) const fn new() -> Self {
        Self {
            sponge: [0u64; STATE_SIZE],
        }
    }

    /// Absorb raw base-field elements, failing closed with zero mutation if any element `>= P`.
    pub(crate) fn absorb(&mut self, input: &[u64]) -> Result<(), VerifyError> {
        sponge_absorb(&mut self.sponge, input)
    }

    /// Squeeze `n` base-field challenges with exact upstream trailing-squeeze semantics
    /// (`tog.rs:428-439`: always runs `n / RATE + 1` squeezes, even when `n % RATE == 0`).
    pub(crate) fn belts(&mut self, n: u32) -> Result<Vec<Belt>, VerifyError> {
        if n > MAX_TOG_SQUEEZE_BELTS {
            return Err(VerifyError::InvalidZkMathInput(
                "tog squeeze exceeds ceiling",
            ));
        }
        let rate = RATE as u32;
        let q = n / rate;
        let r = (n % rate) as usize;
        let mut out = Vec::with_capacity(n as usize);
        for _ in 0..q {
            let block = sponge_squeeze(&mut self.sponge);
            out.extend_from_slice(&block);
        }
        let tail = sponge_squeeze(&mut self.sponge);
        out.extend_from_slice(&tail[..r]);
        Ok(out)
    }

    /// Squeeze `n` cubic-extension challenges.
    pub(crate) fn felts(&mut self, n: u32) -> Result<Vec<Felt>, VerifyError> {
        let count = n
            .checked_mul(3)
            .ok_or(VerifyError::InvalidZkMathInput("tog felt count overflow"))?;
        let raw = self.belts(count)?;
        Ok(raw
            .chunks_exact(3)
            .map(|c| Felt::from_belts([c[0], c[1], c[2]]))
            .collect())
    }

    /// Squeeze a single cubic-extension challenge (one sponge permutation, zero allocation).
    pub(crate) fn felt(&mut self) -> Felt {
        let block = sponge_squeeze(&mut self.sponge);
        Felt::from_belts([block[0], block[1], block[2]])
    }
}

/// Checked conversion of a Mary leaf slice length into its wire `u32` count.
#[inline(always)]
pub(crate) fn checked_mary_len(len: usize) -> Result<u32, VerifyError> {
    u32::try_from(len).map_err(|_| VerifyError::InvalidZkMathInput("mary leaf length exceeds u32"))
}

/// Canonical Tip5 hash of a Mary array `(step, len, dat)` (`merk.rs:55-69`).
pub(crate) fn hash_mary(
    step: u32,
    len: u32,
    dat: &[u64],
) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    if step == 0 {
        return Err(VerifyError::InvalidZkMathInput(
            "mary step must be non-zero",
        ));
    }
    let expected_len = usize::try_from(step)
        .ok()
        .and_then(|s| usize::try_from(len).ok().and_then(|l| s.checked_mul(l)));
    if expected_len != Some(dat.len()) {
        return Err(VerifyError::InvalidZkMathInput("mary data length mismatch"));
    }

    let step_hash = hash_belts_slice(&[1, u64::from(step)])?;
    let len_hash = hash_belts_slice(&[1, u64::from(len)])?;
    let dat_hash = hash_belts_slice(dat)?;
    let len_dat_hash = hash_pair(len_hash, dat_hash)?;
    hash_pair(step_hash, len_dat_hash)
}

/// Hash a `BPoly` Merkle leaf (`step = 1`).
pub(crate) fn hash_bpoly_leaf(bpoly: &[Belt]) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let len = checked_mary_len(bpoly.len())?;
    let dat: Vec<u64> = bpoly.iter().map(|b| b.value()).collect();
    hash_mary(1, len, &dat)
}

/// Hash an `FPoly` Merkle leaf (`step = 3`).
pub(crate) fn hash_fpoly_leaf(fpoly: &[Felt]) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let len = checked_mary_len(fpoly.len())?;
    let mut dat = Vec::with_capacity(fpoly.len().saturating_mul(3));
    for f in fpoly {
        let [b0, b1, b2] = f.belts();
        dat.push(b0.value());
        dat.push(b1.value());
        dat.push(b2.value());
    }
    hash_mary(3, len, &dat)
}
