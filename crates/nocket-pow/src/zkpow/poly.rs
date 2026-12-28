//! Verifier polynomial helpers and radix-2 `Felt` NTT/IFFT (`nockchain-math/src/fpoly.rs`,
//! `zkvm-jetpack/src/form/verifier_math.rs`, `math/fri.rs`).

use alloc::vec;
use alloc::vec::Vec;

use crate::error::VerifyError;
use crate::zkpow::field::{Belt, Felt};

/// Maximum NTT/IFFT domain length admitted by the verifier (bounds untrusted allocations).
pub(crate) const MAX_NTT_LEN: usize = 1 << 24;

/// Single domain-length gate shared by `fp_ntt` and `fp_ifft`.
///
/// Guarantees `1 <= order <= MAX_NTT_LEN < GOLDILOCKS_P` and `order.is_power_of_two()`.
#[inline(always)]
pub(crate) fn checked_ntt_len(len: usize) -> Result<u64, VerifyError> {
    let order = len as u64;
    if len == 0 || !len.is_power_of_two() || len > MAX_NTT_LEN {
        return Err(VerifyError::InvalidDomainOrder(order));
    }
    Ok(order)
}

/// Canonical base-field polynomial check (`hoon/common/ztd/one.hoon:1023-1033`, `verify.rs:500-501`).
#[inline(always)]
pub(crate) fn is_canonical_bpoly(coeffs: &[Belt]) -> bool {
    !coeffs.is_empty() && (coeffs.len() == 1 || !coeffs[coeffs.len() - 1].is_zero())
}

/// Degree of a `Felt` polynomial (`0` for empty or zero polynomial; `nockchain-math/src/poly.rs:78-83`).
#[inline(always)]
pub(crate) fn fpoly_degree(coeffs: &[Felt]) -> usize {
    coeffs.iter().rposition(|x| !x.is_zero()).unwrap_or(0)
}

/// Evaluate a base-field polynomial at a `Felt` point (`verifier_math.rs:12-18`).
#[inline(always)]
pub(crate) fn bpeval_lift(coeffs: &[Belt], x: Felt) -> Felt {
    let mut acc = Felt::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + Felt::lift(c);
    }
    acc
}

/// Evaluate a `Felt` polynomial at a `Felt` point via Horner's rule (`0` on empty slice).
#[inline(always)]
pub(crate) fn fpeval(coeffs: &[Felt], x: Felt) -> Felt {
    let mut acc = Felt::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// Scale every coefficient of a `Felt` polynomial by `c`.
#[inline(always)]
pub(crate) fn fpscal(c: Felt, coeffs: &[Felt]) -> Vec<Felt> {
    coeffs.iter().map(|&a| c * a).collect()
}

/// Iterative radix-2 Cooley-Tukey NTT over `Felt` (`nockchain-math/src/fpoly.rs:221-263`).
pub(crate) fn fp_ntt(fp: &[Felt], root: Felt) -> Result<Vec<Felt>, VerifyError> {
    let _ = checked_ntt_len(fp.len())?;
    let n = fp.len();
    if n == 1 {
        return Ok(vec![fp[0]]);
    }

    let log_2_of_n = n.ilog2();
    let mut x = fp.to_vec();

    for k in 0..n {
        let rk = k.reverse_bits() >> (usize::BITS - log_2_of_n);
        if k < rk {
            x.swap(rk, k);
        }
    }

    let mut m = 1usize;
    for _ in 0..log_2_of_n {
        let w_m = root.pow((n / (2 * m)) as u64);
        let mut k = 0usize;
        while k < n {
            let mut w = Felt::ONE;
            for j in 0..m {
                let u = x[k + j];
                let v = x[k + j + m] * w;
                x[k + j] = u + v;
                x[k + j + m] = u - v;
                w = w * w_m;
            }
            k += 2 * m;
        }
        m *= 2;
    }

    Ok(x)
}

/// Inverse radix-2 NTT over `Felt` using the canonical `Belt::ordered_root` (`math/fri.rs:206-215`).
pub(crate) fn fp_ifft(fp: &[Felt]) -> Result<Vec<Felt>, VerifyError> {
    let order = checked_ntt_len(fp.len())?;
    let root = Felt::lift(Belt::ordered_root(order)?.inv()?);
    let scale = Felt::lift(Belt::from_based(order).inv()?);
    let ntt_result = fp_ntt(fp, root)?;
    Ok(fpscal(scale, &ntt_result))
}
