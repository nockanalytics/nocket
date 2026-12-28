//! Pure `#![no_std]` Goldilocks base field (`Belt`) and cubic extension field (`Felt`)
//! over `x^3 - x + 1` (`IRD = [1, P - 1, 0, 1]`), bit-exact with `nockchain-math`.

use core::ops::{Add, Mul, Neg, Sub};

use crate::error::VerifyError;
use crate::tip5::{badd, bsub, ensure_based, mont_reduction, montify, GOLDILOCKS_P};

/// Canonical primitive `2^k`-th roots of unity in Goldilocks (`nockchain-math/src/belt.rs:121-131`),
/// pinned to `H = 20033703337`, `ORDER = 2^32`.
const ROOTS: [Belt; 33] = [
    Belt::from_based_const(0x0000_0000_0000_0001),
    Belt::from_based_const(0xffff_ffff_0000_0000),
    Belt::from_based_const(0x0001_0000_0000_0000),
    Belt::from_based_const(0xffff_fffe_ff00_0001),
    Belt::from_based_const(0xefff_ffff_0000_0001),
    Belt::from_based_const(0x0000_3fff_ffff_c000),
    Belt::from_based_const(0x0000_0080_0000_0000),
    Belt::from_based_const(0xf800_07ff_0800_0001),
    Belt::from_based_const(0xbf79_143c_e60c_a966),
    Belt::from_based_const(0x1905_d02a_5c41_1f4e),
    Belt::from_based_const(0x9d8f_2ad7_8bfe_d972),
    Belt::from_based_const(0x0653_b480_1da1_c8cf),
    Belt::from_based_const(0xf2c3_5199_959d_fcb6),
    Belt::from_based_const(0x1544_ef23_35d1_7997),
    Belt::from_based_const(0xe0ee_0993_10bb_a1e2),
    Belt::from_based_const(0xf6b2_cffe_2306_baac),
    Belt::from_based_const(0x54df_9630_bf79_450e),
    Belt::from_based_const(0xabd0_a6e8_aa3d_8a0e),
    Belt::from_based_const(0x8128_1a7b_05f9_beac),
    Belt::from_based_const(0xfbd4_1c6b_8caa_3302),
    Belt::from_based_const(0x30ba_2ecd_5e93_e76d),
    Belt::from_based_const(0xf502_aef5_3232_2654),
    Belt::from_based_const(0x4b2a_18ad_e672_46b5),
    Belt::from_based_const(0xea9d_5a13_36fb_c98b),
    Belt::from_based_const(0x86cd_cc31_c307_e171),
    Belt::from_based_const(0x4bba_f597_6ecf_efd8),
    Belt::from_based_const(0xed41_d05b_78d6_e286),
    Belt::from_based_const(0x10d7_8dd8_915a_171d),
    Belt::from_based_const(0x5904_9500_004a_4485),
    Belt::from_based_const(0xdfa8_c93b_a46d_2666),
    Belt::from_based_const(0x7e9b_d009_b86a_0845),
    Belt::from_based_const(0x400a_7f75_5588_e659),
    Belt::from_based_const(0x1856_29dc_da58_878c),
];

/// Goldilocks prime-field element (`0 <= value < GOLDILOCKS_P`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct Belt(u64);

impl Belt {
    pub(crate) const ZERO: Self = Self(0);
    pub(crate) const ONE: Self = Self(1);

    /// Untrusted-edge mold: refuses any `v >= GOLDILOCKS_P`.
    #[inline(always)]
    pub(crate) fn new(v: u64) -> Result<Self, VerifyError> {
        ensure_based(v)?;
        Ok(Self(v))
    }

    /// Trusted kernel constructor for values already proven `< GOLDILOCKS_P` by type or gate.
    #[inline(always)]
    pub(crate) const fn from_based(v: u64) -> Self {
        Self(v)
    }

    /// Private compile-time checked constructor for constant tables in this module.
    const fn from_based_const(v: u64) -> Self {
        assert!(v < GOLDILOCKS_P, "Belt constant must be < GOLDILOCKS_P");
        Self(v)
    }

    #[inline(always)]
    pub(crate) const fn value(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub(crate) const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Binary square-and-multiply exponentiation (`0^0 == 1`).
    #[inline(always)]
    pub(crate) fn pow(self, mut exp: u64) -> Self {
        if exp == 0 {
            return Self::ONE;
        }
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 1 {
            if (exp & 1) != 0 {
                acc = acc * base;
            }
            base = base * base;
            exp >>= 1;
        }
        acc * base
    }

    /// Multiplicative inverse in Goldilocks (`a^(P - 2) mod P`), refusing zero.
    #[inline(always)]
    pub(crate) fn inv(self) -> Result<Self, VerifyError> {
        if self.0 == 0 {
            return Err(VerifyError::DivisionByZero);
        }
        let y = montify(self.0);
        let y2 = montiply(y, montiply(y, y));
        let y3 = montiply(y, montiply(y2, y2));
        let y5 = montiply(y2, montwopow(y3, 2));
        let y10 = montiply(y5, montwopow(y5, 5));
        let y20 = montiply(y10, montwopow(y10, 10));
        let y30 = montiply(y10, montwopow(y20, 10));
        let y31 = montiply(y, montiply(y30, y30));
        let dup = montiply(montwopow(y31, 32), y31);
        Ok(Self(mont_reduction(u128::from(montiply(
            y,
            montiply(dup, dup),
        )))))
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn div(self, rhs: Self) -> Result<Self, VerifyError> {
        Ok(self * rhs.inv()?)
    }

    /// Canonical primitive `order`-th root of unity for `order = 2^k` (`0 <= k <= 32`).
    #[inline(always)]
    pub(crate) fn ordered_root(order: u64) -> Result<Self, VerifyError> {
        if order == 0 || !order.is_power_of_two() {
            return Err(VerifyError::InvalidDomainOrder(order));
        }
        let log_order = order.ilog2() as usize;
        ROOTS
            .get(log_order)
            .copied()
            .ok_or(VerifyError::InvalidDomainOrder(order))
    }
}

impl Add for Belt {
    type Output = Self;

    #[inline(always)]
    fn add(self, rhs: Self) -> Self::Output {
        Self(badd(self.0, rhs.0))
    }
}

impl Sub for Belt {
    type Output = Self;

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self::Output {
        Self(bsub(self.0, rhs.0))
    }
}

impl Neg for Belt {
    type Output = Self;

    #[inline(always)]
    fn neg(self) -> Self::Output {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_P - self.0)
        }
    }
}

impl Mul for Belt {
    type Output = Self;

    #[inline(always)]
    fn mul(self, rhs: Self) -> Self::Output {
        Self(reduce_u128(u128::from(self.0) * u128::from(rhs.0)))
    }
}

#[inline(always)]
fn montiply(a: u64, b: u64) -> u64 {
    mont_reduction(u128::from(a) * u128::from(b))
}

#[inline(always)]
fn montwopow(mut res: u64, squarings: u32) -> u64 {
    for _ in 0..squarings {
        res = montiply(res, res);
    }
    res
}

/// Goldilocks 128-bit reduction (`nockchain-math/src/belt.rs:387-428`).
#[inline(always)]
fn reduce_u128(n: u128) -> u64 {
    let low = n as u64;
    let mid = (n >> 64) as u32;
    let high = (n >> 96) as u64;

    let (mut low2, carry) = low.overflowing_sub(high);
    if carry {
        low2 = low2.wrapping_add(GOLDILOCKS_P);
    }

    let mut product = u64::from(mid) << 32;
    product -= product >> 32;

    let (mut result, carry) = product.overflowing_add(low2);
    if carry {
        result = result.wrapping_sub(GOLDILOCKS_P);
    }
    if result >= GOLDILOCKS_P {
        result -= GOLDILOCKS_P;
    }
    result
}

/// Cubic extension field element `a0 + a1*x + a2*x^2` in `GF(P)[x] / (x^3 - x + 1)`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct Felt([Belt; 3]);

impl Felt {
    pub(crate) const ZERO: Self = Self([Belt::ZERO, Belt::ZERO, Belt::ZERO]);
    pub(crate) const ONE: Self = Self([Belt::ONE, Belt::ZERO, Belt::ZERO]);

    #[inline(always)]
    pub(crate) const fn lift(a: Belt) -> Self {
        Self([a, Belt::ZERO, Belt::ZERO])
    }

    #[inline(always)]
    pub(crate) const fn from_belts(belts: [Belt; 3]) -> Self {
        Self(belts)
    }

    /// Untrusted-edge mold: refuses any component `>= GOLDILOCKS_P`.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn from_u64s(raw: [u64; 3]) -> Result<Self, VerifyError> {
        Ok(Self([
            Belt::new(raw[0])?,
            Belt::new(raw[1])?,
            Belt::new(raw[2])?,
        ]))
    }

    #[inline(always)]
    pub(crate) const fn belts(self) -> [Belt; 3] {
        self.0
    }

    #[inline(always)]
    pub(crate) const fn is_zero(self) -> bool {
        self.0[0].is_zero() && self.0[1].is_zero() && self.0[2].is_zero()
    }

    #[inline(always)]
    pub(crate) fn scale(self, s: Belt) -> Self {
        Self([self.0[0] * s, self.0[1] * s, self.0[2] * s])
    }

    /// Binary square-and-multiply exponentiation (`0^0 == Felt::ONE`).
    #[inline(always)]
    pub(crate) fn pow(self, mut exp: u64) -> Self {
        if exp == 0 {
            return Self::ONE;
        }
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 1 {
            if (exp & 1) != 0 {
                acc = acc * base;
            }
            base = base * base;
            exp >>= 1;
        }
        acc * base
    }

    /// Zero-allocation closed-form multiplicative inverse in `GF(P)[x] / (x^3 - x + 1)`.
    #[inline(always)]
    pub(crate) fn inv(self) -> Result<Self, VerifyError> {
        let [a0, a1, a2] = self.0;
        let t = a0 + a2;
        let c0 = t * t - a1 * (a1 - a2);
        let c1 = -(a0 * a1 + a2 * a2);
        let c2 = a1 * a1 - a2 * t;
        let det = a0 * c0 - a2 * c1 - a1 * c2;
        if det.is_zero() {
            return Err(VerifyError::DivisionByZero);
        }
        let d_inv = det.inv()?;
        Ok(Self([c0 * d_inv, c1 * d_inv, c2 * d_inv]))
    }

    #[inline(always)]
    pub(crate) fn div(self, rhs: Self) -> Result<Self, VerifyError> {
        Ok(self * rhs.inv()?)
    }
}

impl Add for Felt {
    type Output = Self;

    #[inline(always)]
    fn add(self, rhs: Self) -> Self::Output {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
        ])
    }
}

impl Sub for Felt {
    type Output = Self;

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self::Output {
        Self([
            self.0[0] - rhs.0[0],
            self.0[1] - rhs.0[1],
            self.0[2] - rhs.0[2],
        ])
    }
}

impl Neg for Felt {
    type Output = Self;

    #[inline(always)]
    fn neg(self) -> Self::Output {
        Self([-self.0[0], -self.0[1], -self.0[2]])
    }
}

impl Mul for Felt {
    type Output = Self;

    /// Karatsuba multiplication modulo `x^3 - x + 1` (`nockchain-math/src/felt.rs:304-325`).
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self::Output {
        let [a0, a1, a2] = self.0;
        let [b0, b1, b2] = rhs.0;

        let a0b0 = a0 * b0;
        let a1b1 = a1 * b1;
        let a2b2 = a2 * b2;
        let a0b1_a1b0 = (a0 + a1) * (b0 + b1) - a0b0 - a1b1;
        let a1b2_a2b1 = (a1 + a2) * (b1 + b2) - a1b1 - a2b2;
        let a0b2_a2b0 = (a0 + a2) * (b0 + b2) - a0b0 - a2b2;

        Self([
            a0b0 - a1b2_a2b1,
            (a0b1_a1b0 + a1b2_a2b1) - a2b2,
            a0b2_a2b0 + a1b1 + a2b2,
        ])
    }
}
