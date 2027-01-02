use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::epoch::{epoch_for_height, AI_POW_ACTIVATION_HEIGHT};
use crate::error::VerifyError;
use crate::header::ProofKind;
use crate::tip5::{DIGEST_LENGTH, GOLDILOCKS_P};

/// Maximum canonical byte length accepted for a `BigNum` wire mold (512 bits).
pub const MAX_BIGNUM_BYTES: usize = 64;

/// Largest consensus target `T` admissible for `%ai-pow`: `2^232 - 1` (29 bytes of `0xff` LE).
pub const AI_POW_MAX_CONSENSUS_TARGET: [u8; 32] = {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 29 {
        out[i] = 0xff;
        i += 1;
    }
    out
};

/// Single owner of `digest-to-atom:tip5` (`hoon/common/ztd/three.hoon:523-536`):
/// exact base-`GOLDILOCKS_P` Horner evaluation `b0 + b1*P + b2*P^2 + b3*P^3 + b4*P^4`
/// into 40 little-endian bytes (`P^5 - 1 < 2^320`).
pub(crate) const fn digest_belts_to_u320_le(belts: [u64; DIGEST_LENGTH]) -> [u8; 40] {
    let p_lo = (GOLDILOCKS_P & 0xffff_ffff) as u128;
    let p_hi = (GOLDILOCKS_P >> 32) as u128;
    let mut limbs = [0u32; 10];
    let mut idx = DIGEST_LENGTH;
    while idx > 0 {
        idx -= 1;
        let belt = belts[idx];
        assert!(belt < GOLDILOCKS_P, "digest belt must be < GOLDILOCKS_P");
        let mut next = [0u128; 11];
        let mut i = 0;
        while i < 10 {
            let lu = limbs[i] as u128;
            next[i] += lu * p_lo;
            next[i + 1] += lu * p_hi;
            i += 1;
        }
        next[0] += (belt & 0xffff_ffff) as u128;
        next[1] += (belt >> 32) as u128;
        let mut carry = 0u128;
        let mut j = 0;
        while j < 10 {
            let total = next[j] + carry;
            limbs[j] = (total & 0xffff_ffff) as u32;
            carry = total >> 32;
            j += 1;
        }
    }
    let mut out = [0u8; 40];
    let mut k = 0;
    while k < 10 {
        let le = limbs[k].to_le_bytes();
        out[k * 4] = le[0];
        out[k * 4 + 1] = le[1];
        out[k * 4 + 2] = le[2];
        out[k * 4 + 3] = le[3];
        k += 1;
    }
    out
}

/// Largest Tip5 digest atom `P^5 - 1` (`hoon/common/ztd/three.hoon:550`, `tx-engine-0.hoon:66`),
/// derived directly from `GOLDILOCKS_P` via [`digest_belts_to_u320_le`].
pub const MAX_TIP5_ATOM: [u8; 40] = digest_belts_to_u320_le([GOLDILOCKS_P - 1; DIGEST_LENGTH]);

/// Unsigned arbitrary-precision integer stored as canonical trimmed little-endian bytes.
///
/// Invariant: `1 <= bytes.len() <= MAX_BIGNUM_BYTES`, and if `bytes.len() > 1`, the final
/// (most-significant) byte is strictly non-zero. Zero is uniquely `[0x00]`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct BigNum(Vec<u8>);

impl BigNum {
    /// Strict wire mold: refuses empty slices, slices `> MAX_BIGNUM_BYTES`, and non-canonical
    /// trailing zero bytes (most-significant zeros in little-endian, except `[0x00]`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.is_empty() || bytes.len() > MAX_BIGNUM_BYTES {
            return Err(VerifyError::NonCanonicalBigNum);
        }
        if bytes.len() > 1 && bytes.last() == Some(&0) {
            return Err(VerifyError::NonCanonicalBigNum);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Construct a canonical `BigNum` from an untrimmed little-endian byte buffer (internal math).
    pub(crate) fn from_le_bytes_trimmed(bytes: &[u8]) -> Result<Self, VerifyError> {
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Ok(Self(vec![0]));
        }
        Self::from_le_bytes(&bytes[..end])
    }

    /// Infallible canonical `BigNum` from 40 little-endian bytes (`40 <= MAX_BIGNUM_BYTES`).
    pub(crate) fn from_u320_le_trimmed(bytes: &[u8; 40]) -> Self {
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == 0 {
            end -= 1;
        }
        Self(bytes[..end].to_vec())
    }

    /// Construct a canonical `BigNum` from a `u128`.
    pub(crate) fn from_u128(value: u128) -> Self {
        let raw = value.to_le_bytes();
        let mut end = raw.len();
        while end > 1 && raw[end - 1] == 0 {
            end -= 1;
        }
        Self(raw[..end].to_vec())
    }

    /// Whether this canonical `BigNum` equals zero (`[0x00]`).
    pub fn is_zero(&self) -> bool {
        self.0.len() == 1 && self.0[0] == 0
    }

    /// Zero-alloc exact unsigned comparison of `lhs * lhs_mul` vs `rhs * rhs_mul` using fixed
    /// stack buffers (`MAX_BIGNUM_BYTES + 8 = 72` bytes — immune to `MAX_BIGNUM_BYTES` overflow).
    pub(crate) fn cmp_scaled_u64(lhs: &Self, lhs_mul: u64, rhs: &Self, rhs_mul: u64) -> Ordering {
        let a = mul_bytes_u64_stack(&lhs.0, lhs_mul);
        let b = mul_bytes_u64_stack(&rhs.0, rhs_mul);
        let mut i = a.len();
        while i > 0 {
            i -= 1;
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        Ordering::Equal
    }

    /// Canonical trimmed little-endian bytes.
    pub fn as_le_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Convert to fixed 32-byte little-endian `[u8; 32]`, refusing values `>= 2^256`.
    pub fn to_u256_le(&self) -> Result<[u8; 32], VerifyError> {
        if self.0.len() > 32 {
            return Err(VerifyError::TargetAboveMax);
        }
        let mut out = [0u8; 32];
        out[..self.0.len()].copy_from_slice(&self.0);
        Ok(out)
    }

    /// Exact arbitrary-precision addition, failing closed if the sum exceeds `MAX_BIGNUM_BYTES`.
    pub fn checked_add(&self, rhs: &Self) -> Result<Self, VerifyError> {
        let max_len = self.0.len().max(rhs.0.len());
        let mut out = Vec::with_capacity(max_len + 1);
        let mut carry: u16 = 0;
        for i in 0..max_len {
            let a = u16::from(self.0.get(i).copied().unwrap_or(0));
            let b = u16::from(rhs.0.get(i).copied().unwrap_or(0));
            let sum = a + b + carry;
            out.push((sum & 0xff) as u8);
            carry = sum >> 8;
        }
        if carry != 0 {
            out.push(carry as u8);
        }
        Self::from_le_bytes_trimmed(&out)
    }

    /// Convert to Hoon `bignum` 32-bit LE limbs (`[%bn (list u32)]`).
    pub(crate) fn to_u32_limbs(&self) -> Vec<u32> {
        if self.0.len() == 1 && self.0[0] == 0 {
            return Vec::new();
        }
        let mut limbs = Vec::with_capacity(self.0.len().div_ceil(4));
        for chunk in self.0.chunks(4) {
            let mut buf = [0u8; 4];
            buf[..chunk.len()].copy_from_slice(chunk);
            limbs.push(u32::from_le_bytes(buf));
        }
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        limbs
    }
}

impl Ord for BigNum {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.0.len().cmp(&other.0.len()) {
            Ordering::Equal => {
                for (a, b) in self.0.iter().rev().zip(other.0.iter().rev()) {
                    match a.cmp(b) {
                        Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                Ordering::Equal
            }
            ord => ord,
        }
    }
}

impl PartialOrd for BigNum {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Accumulated chain work noun.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Work(BigNum);

impl Work {
    /// Construct from a validated canonical `BigNum`.
    pub const fn new(inner: BigNum) -> Self {
        Self(inner)
    }

    /// Peek the underlying canonical `BigNum`.
    pub const fn as_bignum(&self) -> &BigNum {
        &self.0
    }

    /// Checked addition of block work onto accumulated work.
    pub fn checked_add(&self, delta: &Self) -> Result<Self, VerifyError> {
        Ok(Self(self.0.checked_add(&delta.0)?))
    }
}

/// Consensus difficulty target noun.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Target(BigNum);

impl Target {
    /// Construct from a validated canonical `BigNum`.
    pub const fn new(inner: BigNum) -> Self {
        Self(inner)
    }

    /// Peek the underlying canonical `BigNum`.
    pub const fn as_bignum(&self) -> &BigNum {
        &self.0
    }

    /// Convert to fixed 256-bit LE target for `%ai-pow`, refusing any target above
    /// `AI_POW_MAX_CONSENSUS_TARGET` (`2^232 - 1`).
    pub fn to_ai_pow_u256_le(&self) -> Result<[u8; 32], VerifyError> {
        let le = self.0.to_u256_le()?;
        if !hash_le_target(&le, &AI_POW_MAX_CONSENSUS_TARGET) {
            return Err(VerifyError::TargetAboveMax);
        }
        Ok(le)
    }
}

/// Unsigned 256-bit little-endian comparison: `hash <= target`.
pub fn hash_le_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    let mut i = 32;
    while i > 0 {
        i -= 1;
        if hash[i] < target[i] {
            return true;
        }
        if hash[i] > target[i] {
            return false;
        }
    }
    true
}

/// Exact 256-bit little-endian `T * F`, failing closed with `ThresholdOverflow` if `>= 2^256`.
pub fn effective_jackpot_threshold(
    consensus_target: &[u8; 32],
    shape_work_factor: u128,
) -> Result<[u8; 32], VerifyError> {
    if shape_work_factor == 0 || consensus_target.iter().all(|&b| b == 0) {
        return Ok([0u8; 32]);
    }

    let mut value_limbs = [0u32; 8];
    for (i, limb) in value_limbs.iter_mut().enumerate() {
        *limb = u32::from_le_bytes([
            consensus_target[i * 4],
            consensus_target[i * 4 + 1],
            consensus_target[i * 4 + 2],
            consensus_target[i * 4 + 3],
        ]);
    }
    let factor_bytes = shape_work_factor.to_le_bytes();
    let mut factor_limbs = [0u32; 4];
    for (i, limb) in factor_limbs.iter_mut().enumerate() {
        *limb = u32::from_le_bytes([
            factor_bytes[i * 4],
            factor_bytes[i * 4 + 1],
            factor_bytes[i * 4 + 2],
            factor_bytes[i * 4 + 3],
        ]);
    }

    let mut acc = [0u128; 12];
    for (i, &vl) in value_limbs.iter().enumerate() {
        for (j, &fl) in factor_limbs.iter().enumerate() {
            acc[i + j] += u128::from(vl) * u128::from(fl);
        }
    }

    let mut out_limbs = [0u32; 8];
    let mut carry = 0u128;
    for (i, &a) in acc.iter().enumerate() {
        let total = a + carry;
        if i < 8 {
            out_limbs[i] = (total & 0xffff_ffff) as u32;
            carry = total >> 32;
        } else if total != 0 {
            return Err(VerifyError::ThresholdOverflow);
        }
    }
    if carry != 0 {
        return Err(VerifyError::ThresholdOverflow);
    }

    let mut out = [0u8; 32];
    for (i, &limb) in out_limbs.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&limb.to_le_bytes());
    }
    Ok(out)
}

/// Pearl shape work factor `F = h * w * (k - (k % r))`.
pub(crate) fn shape_work_factor_for(
    h: u32,
    w: u32,
    common_dim: u32,
    rank: u32,
) -> Result<u128, VerifyError> {
    if rank == 0 || h == 0 || w == 0 {
        return Err(VerifyError::InvalidShape);
    }
    let k = u64::from(common_dim);
    let r = u64::from(rank);
    let dot = k - (k % r);
    if dot == 0 {
        return Err(VerifyError::InvalidShape);
    }
    u128::from(h)
        .checked_mul(u128::from(w))
        .and_then(|hw| hw.checked_mul(u128::from(dot)))
        .ok_or(VerifyError::InvalidShape)
}

/// Canonical `%ai-pow` block work credit (`hoon/common/tx-engine.hoon:402-449`):
/// `max(1, floor(2^256 / (exchange_rate(height) * (target + 1))))`.
fn ai_pow_block_work(height: u64, target: &Target) -> Result<Work, VerifyError> {
    if target.as_bignum().is_zero() {
        return Err(VerifyError::TargetIsZero);
    }
    let target_le = target.to_ai_pow_u256_le()?;
    let exchange_rate = epoch_for_height(height).rules.exchange_rate;

    // denom = (target + 1) * exchange_rate, fits comfortably in 320 bits (10 u32 limbs).
    let mut t_plus_1 = [0u32; 9];
    let mut carry = 1u64;
    for (i, slot) in t_plus_1.iter_mut().take(8).enumerate() {
        let limb = u32::from_le_bytes([
            target_le[i * 4],
            target_le[i * 4 + 1],
            target_le[i * 4 + 2],
            target_le[i * 4 + 3],
        ]);
        let sum = u64::from(limb) + carry;
        *slot = (sum & 0xffff_ffff) as u32;
        carry = sum >> 32;
    }
    t_plus_1[8] = carry as u32;

    let mut denom = [0u32; 11];
    let er_lo = exchange_rate & 0xffff_ffff;
    let er_hi = exchange_rate >> 32;
    let mut mul_acc = [0u128; 11];
    for (i, &limb) in t_plus_1.iter().enumerate() {
        mul_acc[i] += u128::from(limb) * u128::from(er_lo);
        mul_acc[i + 1] += u128::from(limb) * u128::from(er_hi);
    }
    let mut m_carry = 0u128;
    for i in 0..11 {
        let total = mul_acc[i] + m_carry;
        denom[i] = (total & 0xffff_ffff) as u32;
        m_carry = total >> 32;
    }

    // Binary long division: quotient = floor(2^256 / denom).
    // Dividend has bit 256 set and all lower bits 0.
    let mut rem = [0u32; 12];
    let mut quot = [0u32; 9];
    for bit in (0..=256usize).rev() {
        // rem = (rem << 1) | dividend_bit
        let mut sh_carry = u32::from(bit == 256);
        for word in &mut rem {
            let next_carry = *word >> 31;
            *word = (*word << 1) | sh_carry;
            sh_carry = next_carry;
        }
        if ge_limbs(&rem, &denom) {
            sub_limbs_in_place(&mut rem, &denom);
            quot[bit / 32] |= 1u32 << (bit % 32);
        }
    }

    let mut q_bytes = [0u8; 36];
    for (i, &w) in quot.iter().enumerate() {
        q_bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    let bn = BigNum::from_le_bytes_trimmed(&q_bytes)?;
    let one = BigNum::from_u128(1);
    if bn < one {
        Ok(Work::new(one))
    } else {
        Ok(Work::new(bn))
    }
}

/// Canonical ZkPow block work credit (`hoon/common/tx-engine-0.hoon:765-770`):
/// `max(1, floor(MAX_TIP5_ATOM / (target + 1)))`, refusing `target > MAX_TIP5_ATOM`.
fn zk_block_work(target: &Target) -> Result<Work, VerifyError> {
    if target.as_bignum().is_zero() {
        return Err(VerifyError::TargetIsZero);
    }
    let max_bn = BigNum::from_u320_le_trimmed(&MAX_TIP5_ATOM);
    if target.as_bignum() > &max_bn {
        return Err(VerifyError::TargetAboveMax);
    }

    let mut target_le = [0u8; 40];
    let raw = target.as_bignum().as_le_bytes();
    target_le[..raw.len()].copy_from_slice(raw);

    // denom = target + 1 in 11 u32 LE limbs (<= P^5 < 2^320).
    let mut denom = [0u32; 11];
    let mut carry = 1u64;
    for (i, slot) in denom.iter_mut().take(10).enumerate() {
        let limb = u32::from_le_bytes([
            target_le[i * 4],
            target_le[i * 4 + 1],
            target_le[i * 4 + 2],
            target_le[i * 4 + 3],
        ]);
        let sum = u64::from(limb) + carry;
        *slot = (sum & 0xffff_ffff) as u32;
        carry = sum >> 32;
    }
    denom[10] = carry as u32;

    // Exact 320-bit binary long division: quot = floor(MAX_TIP5_ATOM / denom).
    let mut rem = [0u32; 12];
    let mut quot = [0u32; 10];
    for bit in (0..320usize).rev() {
        let mut sh_carry = u32::from((MAX_TIP5_ATOM[bit / 8] >> (bit % 8)) & 1);
        for word in &mut rem {
            let next_carry = *word >> 31;
            *word = (*word << 1) | sh_carry;
            sh_carry = next_carry;
        }
        if ge_limbs(&rem, &denom) {
            sub_limbs_in_place(&mut rem, &denom);
            quot[bit / 32] |= 1u32 << (bit % 32);
        }
    }

    let mut q_bytes = [0u8; 40];
    for (i, &w) in quot.iter().enumerate() {
        q_bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    let bn = BigNum::from_u320_le_trimmed(&q_bytes);
    let one = BigNum::from_u128(1);
    if bn < one {
        Ok(Work::new(one))
    } else {
        Ok(Work::new(bn))
    }
}

/// Unified dual-puzzle consensus block work credit (`hoon/common/tx-engine.hoon:402-410`).
pub fn block_work(height: u64, pow_kind: ProofKind, target: &Target) -> Result<Work, VerifyError> {
    if height < AI_POW_ACTIVATION_HEIGHT || pow_kind == ProofKind::ZkPow {
        zk_block_work(target)
    } else {
        ai_pow_block_work(height, target)
    }
}

fn mul_bytes_u64_stack(bytes: &[u8], factor: u64) -> [u8; MAX_BIGNUM_BYTES + 8] {
    let mut out = [0u8; MAX_BIGNUM_BYTES + 8];
    if factor == 0 {
        return out;
    }
    let mut carry: u128 = 0;
    let f = u128::from(factor);
    let len = bytes.len().min(MAX_BIGNUM_BYTES);
    for (i, &b) in bytes[..len].iter().enumerate() {
        let prod = u128::from(b) * f + carry;
        out[i] = (prod & 0xff) as u8;
        carry = prod >> 8;
    }
    let mut idx = len;
    while carry != 0 && idx < out.len() {
        out[idx] = (carry & 0xff) as u8;
        carry >>= 8;
        idx += 1;
    }
    out
}

fn ge_limbs(rem: &[u32; 12], denom: &[u32; 11]) -> bool {
    if rem[11] != 0 {
        return true;
    }
    let mut i = 11;
    while i > 0 {
        i -= 1;
        if rem[i] > denom[i] {
            return true;
        }
        if rem[i] < denom[i] {
            return false;
        }
    }
    true
}

fn sub_limbs_in_place(rem: &mut [u32; 12], denom: &[u32; 11]) {
    let mut borrow: u64 = 0;
    for i in 0..11 {
        let lhs = u64::from(rem[i]);
        let rhs = u64::from(denom[i]) + borrow;
        if lhs >= rhs {
            rem[i] = (lhs - rhs) as u32;
            borrow = 0;
        } else {
            rem[i] = ((1u64 << 32) + lhs - rhs) as u32;
            borrow = 1;
        }
    }
    if borrow != 0 {
        rem[11] = rem[11].wrapping_sub(1);
    }
}
