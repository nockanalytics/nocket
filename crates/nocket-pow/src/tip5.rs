//! Pure `#![no_std]` Goldilocks Tip5 permutation and sponge (`7`-round canonical Nockchain
//! + `5`-round AI-PoW-ZK recursion variant).
//!
//! Bit-exact port of `nockchain-math::tip5` without `nockvm` or `std`.

use alloc::vec;
use alloc::vec::Vec;

#[cfg(not(target_arch = "wasm32"))]
use p3_field::{Field, PackedValue, PrimeCharacteristicRing, PrimeField64};
#[cfg(not(target_arch = "wasm32"))]
use p3_goldilocks::Goldilocks;

use crate::error::VerifyError;
use crate::jam::Noun;

#[cfg(not(target_arch = "wasm32"))]
type PackedVal = <Goldilocks as Field>::Packing;

/// Goldilocks prime `P = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;
const PRIME_128: u128 = GOLDILOCKS_P as u128;
const R2: u128 = 0xffff_fffe_0000_0001;
const R_MOD_P: u64 = 0xffff_ffff;
const MONT_ONE: u64 = R_MOD_P;

pub(crate) const DIGEST_LENGTH: usize = 5;
pub(crate) const STATE_SIZE: usize = 16;
const NUM_SPLIT_AND_LOOKUP: usize = 4;
pub(crate) const RATE: usize = 10;
const NUM_ROUNDS_7: usize = 7;
const NUM_ROUNDS_5: usize = 5;

const LOOKUP_TABLE: [u8; 256] = [
    0, 7, 26, 63, 124, 215, 85, 254, 214, 228, 45, 185, 140, 173, 33, 240, 29, 177, 176, 32, 8,
    110, 87, 202, 204, 99, 150, 106, 230, 14, 235, 128, 213, 239, 212, 138, 23, 130, 208, 6, 44,
    71, 93, 116, 146, 189, 251, 81, 199, 97, 38, 28, 73, 179, 95, 84, 152, 48, 35, 119, 49, 88,
    242, 3, 148, 169, 72, 120, 62, 161, 166, 83, 175, 191, 137, 19, 100, 129, 112, 55, 221, 102,
    218, 61, 151, 237, 68, 164, 17, 147, 46, 234, 203, 216, 22, 141, 65, 57, 123, 12, 244, 54, 219,
    231, 96, 77, 180, 154, 5, 253, 133, 165, 98, 195, 205, 134, 245, 30, 9, 188, 59, 142, 186, 197,
    181, 144, 92, 31, 224, 163, 111, 74, 58, 69, 113, 196, 67, 246, 225, 10, 121, 50, 60, 157, 90,
    122, 2, 250, 101, 75, 178, 159, 24, 36, 201, 11, 243, 132, 198, 190, 114, 233, 39, 52, 21, 209,
    108, 238, 91, 187, 18, 104, 194, 37, 153, 34, 200, 143, 126, 155, 236, 118, 64, 80, 172, 89,
    94, 193, 135, 183, 86, 107, 252, 13, 167, 206, 136, 220, 207, 103, 171, 160, 76, 182, 227, 217,
    158, 56, 174, 4, 66, 109, 139, 162, 184, 211, 249, 47, 125, 232, 117, 43, 16, 42, 127, 20, 241,
    25, 149, 105, 156, 51, 53, 168, 145, 247, 223, 79, 78, 226, 15, 222, 82, 115, 70, 210, 27, 41,
    1, 170, 40, 131, 192, 229, 248, 255,
];

const ROUND_CONSTANTS_MONT_7: [[u64; STATE_SIZE]; NUM_ROUNDS_7] = [
    [
        6813007285744613222,
        9538108458283805344,
        8266796718228611711,
        10279833152781686635,
        16136178252164695712,
        11678500968092896548,
        18177224533631314584,
        8519208882353197867,
        15278933395031186751,
        5605030382266121712,
        3266079902019342405,
        16977155338689078860,
        575533378161618286,
        14008024146379968822,
        16952256074650551489,
        10699818153468018415,
    ],
    [
        16274322239097854776,
        16277174423203830480,
        15551543598572731978,
        17734447432847017984,
        10634644696612177250,
        14223629804877666866,
        9951585614956111842,
        13410522825507264153,
        15504271780310363158,
        15788426030062030790,
        7247426745733321025,
        15545848059337170693,
        7257327654080199927,
        2632620606461733813,
        5468949404670321892,
        3408181798280532022,
    ],
    [
        6407521478186447124,
        10532483258532500040,
        9962573180077511189,
        14997058441937336819,
        8347291381276979462,
        1834710304424753372,
        8919127106750279878,
        17952692726686580444,
        10425759383842794244,
        3571063091305112274,
        11196674225031209104,
        17831978239644188755,
        7386054759687923415,
        49233562557975441,
        15763370708992892484,
        7042466268943341941,
    ],
    [
        14925546578125121441,
        5737865664192390903,
        6112071640890712275,
        7093386846491465789,
        12933769084390453308,
        840431699266909703,
        2593502341286518015,
        805532971224672190,
        662776811092263083,
        1082592850076858062,
        2260713232066289719,
        18161814497919979745,
        11436170062534698819,
        9156670326168191466,
        13690674722453603930,
        16450526946025880915,
    ],
    [
        3443037901035637703,
        13512956751884108002,
        12765464435334038877,
        16857582347068713433,
        4403818324750733470,
        16327824648413653612,
        9624633671524957693,
        11798148227002487001,
        4806282851616964758,
        13789375745913111929,
        8048230392833675591,
        15394445679479006170,
        5381819560221452561,
        4546720664034456941,
        17286163612312122987,
        16936562784938244714,
    ],
    [
        11067749825657848638,
        5556080822347806028,
        3866118074743041663,
        2201009632364155631,
        10808969316669713964,
        9312983943061336112,
        17369380183573126906,
        12953586427039891533,
        16564382082196301935,
        6117018641086235131,
        2379948990303454544,
        9900641007991965131,
        14289331750432136160,
        12105488135916678431,
        14113550218116986428,
        13441194625000926086,
    ],
    [
        8346758232352358445,
        13109503806329090541,
        16233458644157342064,
        3717000905522992223,
        4028024080310608291,
        16928904978228437531,
        486523272751840851,
        17746229827600458028,
        4231774801891550196,
        11401341037617516726,
        12004481761165906799,
        1880237553532135241,
        7506757868197934780,
        1656439004520781315,
        7739084580576441604,
        17945328382079677663,
    ],
];

const MDS_MATRIX_FIRST_COLUMN_I64: [i64; STATE_SIZE] = [
    61402, 1108, 28750, 33823, 7454, 43244, 53865, 12034, 56951, 27521, 41351, 40901, 12021, 59689,
    26798, 17845,
];

#[inline(always)]
pub(crate) fn ensure_based(v: u64) -> Result<u64, VerifyError> {
    if v < GOLDILOCKS_P {
        Ok(v)
    } else {
        Err(VerifyError::BeltOutOfField(v))
    }
}

#[inline(always)]
pub(crate) fn badd(a: u64, b: u64) -> u64 {
    let b_neg = GOLDILOCKS_P.wrapping_sub(b);
    let (r, c) = a.overflowing_sub(b_neg);
    let adj = 0u32.wrapping_sub(u32::from(c));
    r.wrapping_sub(u64::from(adj))
}

#[inline(always)]
pub(crate) fn bsub(a: u64, b: u64) -> u64 {
    let (r, c) = a.overflowing_sub(b);
    let adj = 0u32.wrapping_sub(u32::from(c));
    r.wrapping_sub(u64::from(adj))
}

#[inline(always)]
pub(crate) fn mont_reduction(a: u128) -> u64 {
    let x1 = (a >> 32) & 0xffff_ffff;
    let x2 = a >> 64;
    let x0 = a & 0xffff_ffff;
    let c = (x0 + x1) << 32;
    let f = c >> 64;
    let d = c - (x1 + (f * PRIME_128));
    if x2 >= d {
        (x2 - d) as u64
    } else {
        (x2 + PRIME_128 - d) as u64
    }
}

#[inline(always)]
pub(crate) fn montify(a: u64) -> u64 {
    mont_reduction(u128::from(a) * R2)
}

#[cfg(any(test, target_arch = "wasm32"))]
#[inline(always)]
fn sbox_montiply_parts(lo: u64, hi: u64) -> u64 {
    let (t, carry) = lo.overflowing_add(lo << 32);
    let correction = t - ((t >> 32) + u64::from(carry));
    bsub(hi, correction)
}

#[cfg(any(test, target_arch = "wasm32"))]
#[inline(always)]
fn sbox_montiply(a: u64, b: u64) -> u64 {
    let a0 = a & 0xffff_ffff;
    let a1 = a >> 32;
    let b0 = b & 0xffff_ffff;
    let b1 = b >> 32;
    let ll = a0 * b0;
    let lh = a0 * b1;
    let hl = a1 * b0;
    let hh = a1 * b1;
    let (mid, c_mid) = lh.overflowing_add(hl);
    let (lo, c_lo) = ll.overflowing_add(mid << 32);
    let hi = hh + (mid >> 32) + (u64::from(c_mid) << 32) + u64::from(c_lo);
    sbox_montiply_parts(lo, hi)
}

#[cfg(any(test, target_arch = "wasm32"))]
#[inline(always)]
fn sbox_mont_square(a: u64) -> u64 {
    let a0 = a & 0xffff_ffff;
    let a1 = a >> 32;
    let ll = a0 * a0;
    let lh = a0 * a1;
    let hh = a1 * a1;
    let (lo, c0) = ll.overflowing_add(lh << 33);
    let hi = hh + (lh >> 31) + u64::from(c0);
    sbox_montiply_parts(lo, hi)
}

#[inline(always)]
fn sbox_layer(state: &[u64; STATE_SIZE]) -> [u64; STATE_SIZE] {
    let mut res = [0u64; STATE_SIZE];
    for i in 0..NUM_SPLIT_AND_LOOKUP {
        let mut bytes = state[i].to_le_bytes();
        for b in &mut bytes {
            *b = LOOKUP_TABLE[*b as usize];
        }
        res[i] = u64::from_le_bytes(bytes);
    }
    // On wasm32 (no native 64x64->128 mul and no PackedGoldilocks SIMD), branchless Montgomery
    // x^7 using 3-mul squaring (`sbox_mont_square`) avoids Goldilocks::mul's extra mul + branches.
    #[cfg(target_arch = "wasm32")]
    {
        for j in NUM_SPLIT_AND_LOOKUP..STATE_SIZE {
            let x = state[j];
            let x2 = sbox_mont_square(x);
            let x4 = sbox_mont_square(x2);
            let x3 = sbox_montiply(x, x2);
            res[j] = sbox_montiply(x3, x4);
        }
    }
    // On native targets, since R = 2^64 satisfies R^3 = 2^192 = 1 (mod P), Montgomery x^7 equals
    // standard field x^7 (mod P), letting `Goldilocks::Packing` execute NEON / AVX2 / AVX-512 SIMD.
    #[cfg(not(target_arch = "wasm32"))]
    {
        let w = PackedVal::WIDTH;
        let mut j = NUM_SPLIT_AND_LOOKUP;
        while j + w <= STATE_SIZE {
            let x = PackedVal::from_fn(|k| Goldilocks::new(state[j + k]));
            let x2 = x.square();
            let x4 = x2.square();
            let x3 = x * x2;
            let x7 = x3 * x4;
            let slice = x7.as_slice();
            for k in 0..w {
                res[j + k] = slice[k].as_canonical_u64();
            }
            j += w;
        }
        while j < STATE_SIZE {
            let x = Goldilocks::new(state[j]);
            let x2 = x.square();
            let x4 = x2.square();
            let x3 = x * x2;
            res[j] = (x3 * x4).as_canonical_u64();
            j += 1;
        }
    }
    res
}

// Each MDS limb is a dot product of nonnegative coefficients and u32s, even when a
// lookup lane is >= P. Verify at compile time that every round constant leaves room
// for the low limb and the folded top bits of the high limb so one `badd` canonicalizes.
const _: () = {
    let mut sum = 0u64;
    let mut i = 0;
    while i < STATE_SIZE {
        assert!(MDS_MATRIX_FIRST_COLUMN_I64[i] >= 0);
        sum += MDS_MATRIX_FIRST_COLUMN_I64[i] as u64;
        i += 1;
    }
    let limb_max = sum * u32::MAX as u64;
    let folded_max = limb_max + (limb_max >> 32) * R_MOD_P;
    let mut r = 0;
    while r < NUM_ROUNDS_7 {
        let mut c = 0;
        while c < STATE_SIZE {
            assert!(ROUND_CONSTANTS_MONT_7[r][c] < GOLDILOCKS_P - folded_max);
            c += 1;
        }
        r += 1;
    }
};

// Compile-time pre-transformed Karatsuba factors of `MDS_MATRIX_FIRST_COLUMN_I64` for
// cyclic convolution mod (x^16 - 1) = (x^8 - 1)(x^8 + 1).
const MDS_ADD8: [i64; 8] = [
    MDS_MATRIX_FIRST_COLUMN_I64[0] + MDS_MATRIX_FIRST_COLUMN_I64[8],
    MDS_MATRIX_FIRST_COLUMN_I64[1] + MDS_MATRIX_FIRST_COLUMN_I64[9],
    MDS_MATRIX_FIRST_COLUMN_I64[2] + MDS_MATRIX_FIRST_COLUMN_I64[10],
    MDS_MATRIX_FIRST_COLUMN_I64[3] + MDS_MATRIX_FIRST_COLUMN_I64[11],
    MDS_MATRIX_FIRST_COLUMN_I64[4] + MDS_MATRIX_FIRST_COLUMN_I64[12],
    MDS_MATRIX_FIRST_COLUMN_I64[5] + MDS_MATRIX_FIRST_COLUMN_I64[13],
    MDS_MATRIX_FIRST_COLUMN_I64[6] + MDS_MATRIX_FIRST_COLUMN_I64[14],
    MDS_MATRIX_FIRST_COLUMN_I64[7] + MDS_MATRIX_FIRST_COLUMN_I64[15],
];

const MDS_SUB8: [i64; 8] = [
    MDS_MATRIX_FIRST_COLUMN_I64[0] - MDS_MATRIX_FIRST_COLUMN_I64[8],
    MDS_MATRIX_FIRST_COLUMN_I64[1] - MDS_MATRIX_FIRST_COLUMN_I64[9],
    MDS_MATRIX_FIRST_COLUMN_I64[2] - MDS_MATRIX_FIRST_COLUMN_I64[10],
    MDS_MATRIX_FIRST_COLUMN_I64[3] - MDS_MATRIX_FIRST_COLUMN_I64[11],
    MDS_MATRIX_FIRST_COLUMN_I64[4] - MDS_MATRIX_FIRST_COLUMN_I64[12],
    MDS_MATRIX_FIRST_COLUMN_I64[5] - MDS_MATRIX_FIRST_COLUMN_I64[13],
    MDS_MATRIX_FIRST_COLUMN_I64[6] - MDS_MATRIX_FIRST_COLUMN_I64[14],
    MDS_MATRIX_FIRST_COLUMN_I64[7] - MDS_MATRIX_FIRST_COLUMN_I64[15],
];

const MDS_X4_PLUS: [i64; 4] = [
    MDS_ADD8[0] - MDS_ADD8[4],
    MDS_ADD8[1] - MDS_ADD8[5],
    MDS_ADD8[2] - MDS_ADD8[6],
    MDS_ADD8[3] - MDS_ADD8[7],
];

const MDS_X4_MINUS: [i64; 4] = [
    MDS_ADD8[0] + MDS_ADD8[4],
    MDS_ADD8[1] + MDS_ADD8[5],
    MDS_ADD8[2] + MDS_ADD8[6],
    MDS_ADD8[3] + MDS_ADD8[7],
];

const MDS_CX: [[i64; 2]; 4] = [
    [MDS_SUB8[0], -MDS_SUB8[4]],
    [MDS_SUB8[1], -MDS_SUB8[5]],
    [MDS_SUB8[2], -MDS_SUB8[6]],
    [MDS_SUB8[3], -MDS_SUB8[7]],
];

/// 2-wide `[hi, lo]` limb pair for Karatsuba MDS cyclotomic convolution (fits cleanly in one
/// 128-bit SIMD register on NEON / WASM `simd128` with zero stack spills).
#[derive(Clone, Copy)]
struct LimbPair([i64; 2]);

impl LimbPair {
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([self.0[0] + rhs.0[0], self.0[1] + rhs.0[1]])
    }
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self([self.0[0] - rhs.0[0], self.0[1] - rhs.0[1]])
    }
    #[inline(always)]
    fn sub3(self, b: Self, c: Self) -> Self {
        Self([self.0[0] - b.0[0] - c.0[0], self.0[1] - b.0[1] - c.0[1]])
    }
    #[inline(always)]
    fn neg(self) -> Self {
        Self([-self.0[0], -self.0[1]])
    }
    #[inline(always)]
    fn mul_c(self, c: i64) -> Self {
        Self([self.0[0] * c, self.0[1] * c])
    }
    #[inline(always)]
    fn shr1(self) -> Self {
        Self([self.0[0] >> 1, self.0[1] >> 1])
    }
}

#[derive(Clone, Copy)]
struct ComplexPair([LimbPair; 2]);

impl ComplexPair {
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([self.0[0].add(rhs.0[0]), self.0[1].add(rhs.0[1])])
    }
    #[inline(always)]
    fn sub3(self, b: Self, c: Self) -> Self {
        Self([
            self.0[0].sub3(b.0[0], c.0[0]),
            self.0[1].sub3(b.0[1], c.0[1]),
        ])
    }
    #[inline(always)]
    fn mul_c(self, c: [i64; 2]) -> Self {
        let a = self.0[0].mul_c(c[0]);
        let b = self.0[1].mul_c(c[1]);
        let d = self.0[0].add(self.0[1]).mul_c(c[0] + c[1]);
        Self([a.sub(b), d.sub3(a, b)])
    }
}

#[inline(always)]
fn karatsuba_1_const(f: [i64; 2], g: [LimbPair; 2]) -> [LimbPair; 3] {
    let a = g[0].mul_c(f[0]);
    let c = g[1].mul_c(f[1]);
    let b = g[0].add(g[1]).mul_c(f[0] + f[1]).sub3(a, c);
    [a, b, c]
}

#[inline(always)]
fn karatsuba_3_const(f: [i64; 4], g: [LimbPair; 4]) -> [LimbPair; 7] {
    let a0 = [f[2], f[3]];
    let a1 = [f[0], f[1]];
    let b0 = [g[2], g[3]];
    let b1 = [g[0], g[1]];
    let m0 = karatsuba_1_const(a0, b0);
    let m2 = karatsuba_1_const(a1, b1);
    let mid = karatsuba_1_const(
        [a0[0] + a1[0], a0[1] + a1[1]],
        [b0[0].add(b1[0]), b0[1].add(b1[1])],
    );
    let m1 = [
        mid[0].sub3(m0[0], m2[0]),
        mid[1].sub3(m0[1], m2[1]),
        mid[2].sub3(m0[2], m2[2]),
    ];
    [
        m2[0],
        m2[1],
        m2[2].add(m1[0]),
        m1[1],
        m1[2].add(m0[0]),
        m0[1],
        m0[2],
    ]
}

#[inline(always)]
fn complex_karatsuba_1_const(f: [[i64; 2]; 2], g: [ComplexPair; 2]) -> [ComplexPair; 3] {
    let a = g[0].mul_c(f[0]);
    let c = g[1].mul_c(f[1]);
    let fsum = [f[0][0] + f[1][0], f[0][1] + f[1][1]];
    let b = g[0].add(g[1]).mul_c(fsum).sub3(a, c);
    [a, b, c]
}

#[inline(always)]
fn complex_karatsuba_3_const(f: [[i64; 2]; 4], g: [ComplexPair; 4]) -> [ComplexPair; 7] {
    let a0 = [f[2], f[3]];
    let a1 = [f[0], f[1]];
    let b0 = [g[2], g[3]];
    let b1 = [g[0], g[1]];
    let m0 = complex_karatsuba_1_const(a0, b0);
    let m2 = complex_karatsuba_1_const(a1, b1);
    let asum = [
        [a0[0][0] + a1[0][0], a0[0][1] + a1[0][1]],
        [a0[1][0] + a1[1][0], a0[1][1] + a1[1][1]],
    ];
    let mid = complex_karatsuba_1_const(asum, [b0[0].add(b1[0]), b0[1].add(b1[1])]);
    let m1 = [
        mid[0].sub3(m0[0], m2[0]),
        mid[1].sub3(m0[1], m2[1]),
        mid[2].sub3(m0[2], m2[2]),
    ];
    [
        m2[0],
        m2[1],
        m2[2].add(m1[0]),
        m1[1],
        m1[2].add(m0[0]),
        m0[1],
        m0[2],
    ]
}

#[inline(always)]
fn poly_mul_mod_x16_minus_1_mds(g: [LimbPair; 16]) -> [LimbPair; 16] {
    // mod (x^8 - 1) branch
    let g_add8 = [
        g[0].add(g[8]),
        g[1].add(g[9]),
        g[2].add(g[10]),
        g[3].add(g[11]),
        g[4].add(g[12]),
        g[5].add(g[13]),
        g[6].add(g[14]),
        g[7].add(g[15]),
    ];
    let prod_p = karatsuba_3_const(
        MDS_X4_PLUS,
        [
            g_add8[0].sub(g_add8[4]),
            g_add8[1].sub(g_add8[5]),
            g_add8[2].sub(g_add8[6]),
            g_add8[3].sub(g_add8[7]),
        ],
    );
    let q0 = [
        prod_p[0].sub(prod_p[4]),
        prod_p[1].sub(prod_p[5]),
        prod_p[2].sub(prod_p[6]),
        prod_p[3],
    ];
    let prod_m = karatsuba_3_const(
        MDS_X4_MINUS,
        [
            g_add8[0].add(g_add8[4]),
            g_add8[1].add(g_add8[5]),
            g_add8[2].add(g_add8[6]),
            g_add8[3].add(g_add8[7]),
        ],
    );
    let q1 = [
        prod_m[0].add(prod_m[4]),
        prod_m[1].add(prod_m[5]),
        prod_m[2].add(prod_m[6]),
        prod_m[3],
    ];
    let p0 = [
        q0[0].add(q1[0]).shr1(),
        q0[1].add(q1[1]).shr1(),
        q0[2].add(q1[2]).shr1(),
        q0[3].add(q1[3]).shr1(),
        q1[0].sub(q0[0]).shr1(),
        q1[1].sub(q0[1]).shr1(),
        q1[2].sub(q0[2]).shr1(),
        q1[3].sub(q0[3]).shr1(),
    ];

    // mod (x^8 + 1) branch
    let g_sub8 = [
        g[0].sub(g[8]),
        g[1].sub(g[9]),
        g[2].sub(g[10]),
        g[3].sub(g[11]),
        g[4].sub(g[12]),
        g[5].sub(g[13]),
        g[6].sub(g[14]),
        g[7].sub(g[15]),
    ];
    let cg = [
        ComplexPair([g_sub8[0], g_sub8[4].neg()]),
        ComplexPair([g_sub8[1], g_sub8[5].neg()]),
        ComplexPair([g_sub8[2], g_sub8[6].neg()]),
        ComplexPair([g_sub8[3], g_sub8[7].neg()]),
    ];
    let cp = complex_karatsuba_3_const(MDS_CX, cg);
    let p1 = [
        cp[0].0[0].add(cp[4].0[1]),
        cp[1].0[0].add(cp[5].0[1]),
        cp[2].0[0].add(cp[6].0[1]),
        cp[3].0[0],
        cp[4].0[0].sub(cp[0].0[1]),
        cp[5].0[0].sub(cp[1].0[1]),
        cp[6].0[0].sub(cp[2].0[1]),
        cp[3].0[1].neg(),
    ];

    [
        p0[0].add(p1[0]).shr1(),
        p0[1].add(p1[1]).shr1(),
        p0[2].add(p1[2]).shr1(),
        p0[3].add(p1[3]).shr1(),
        p0[4].add(p1[4]).shr1(),
        p0[5].add(p1[5]).shr1(),
        p0[6].add(p1[6]).shr1(),
        p0[7].add(p1[7]).shr1(),
        p0[0].sub(p1[0]).shr1(),
        p0[1].sub(p1[1]).shr1(),
        p0[2].sub(p1[2]).shr1(),
        p0[3].sub(p1[3]).shr1(),
        p0[4].sub(p1[4]).shr1(),
        p0[5].sub(p1[5]).shr1(),
        p0[6].sub(p1[6]).shr1(),
        p0[7].sub(p1[7]).shr1(),
    ]
}

#[inline(always)]
fn mds_cyclomul_add(state: &[u64; STATE_SIZE], rc: &[u64; STATE_SIZE]) -> [u64; STATE_SIZE] {
    let limbs: [LimbPair; STATE_SIZE] = core::array::from_fn(|i| {
        LimbPair([(state[i] >> 32) as i64, (state[i] & 0xffff_ffff) as i64])
    });
    let res = poly_mul_mod_x16_minus_1_mds(limbs);
    core::array::from_fn(|i| {
        let h = res[i].0[0] as u64;
        let l = res[i].0[1] as u64;
        badd(rc[i] + l + (h >> 32) * R_MOD_P, h << 32)
    })
}

fn permute_rounds(sponge: &mut [u64; STATE_SIZE], rounds: usize) {
    for rc in &ROUND_CONSTANTS_MONT_7[..rounds] {
        *sponge = mds_cyclomul_add(&sbox_layer(sponge), rc);
    }
}

/// Canonical 7-round Nockchain Tip5 permutation (operates in Montgomery space).
pub(crate) fn permute_7round(sponge: &mut [u64; STATE_SIZE]) {
    permute_rounds(sponge, NUM_ROUNDS_7);
}

/// 5-round Tip5 permutation used exclusively by the AI-PoW-ZK recursion stack.
pub(crate) fn permute_5round(sponge: &mut [u64; STATE_SIZE]) {
    permute_rounds(sponge, NUM_ROUNDS_5);
}

/// Canonical 7-round Tip5 sponge absorption (`nockchain-math/src/tip5/hash.rs:155-171`).
///
/// Validates all input elements before mutating `sponge` and streams fixed `RATE` blocks
/// on the stack (zero heap allocation, exact `10*` padding).
pub(crate) fn sponge_absorb(
    sponge: &mut [u64; STATE_SIZE],
    input: &[u64],
) -> Result<(), VerifyError> {
    for &v in input {
        ensure_based(v)?;
    }

    let mut chunks = input.chunks_exact(RATE);
    for chunk in &mut chunks {
        for (dst, &v) in sponge[..RATE].iter_mut().zip(chunk.iter()) {
            *dst = montify(v);
        }
        permute_7round(sponge);
    }

    let rem = chunks.remainder();
    let mut block = [0u64; RATE];
    for (dst, &v) in block[..rem.len()].iter_mut().zip(rem.iter()) {
        *dst = montify(v);
    }
    block[rem.len()] = MONT_ONE;
    sponge[..RATE].copy_from_slice(&block);
    permute_7round(sponge);
    Ok(())
}

/// Canonical 7-round Tip5 sponge squeeze (`nockchain-math/src/tip5/hash.rs:179-186`).
///
/// Extracts `RATE` reduced base-field elements first, then permutes `sponge`.
pub(crate) fn sponge_squeeze(sponge: &mut [u64; STATE_SIZE]) -> [crate::zkpow::field::Belt; RATE] {
    let out = core::array::from_fn(|i| {
        crate::zkpow::field::Belt::from_based(mont_reduction(u128::from(sponge[i])))
    });
    permute_7round(sponge);
    out
}

/// Canonical 7-round variable-length Tip5 sponge (`hash-belts-list`).
pub(crate) fn hash_belts_slice(input: &[u64]) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let r = input.len() % RATE;
    let total = input.len() + RATE - r;
    let mut padded = vec![0u64; total];
    for (dst, &v) in padded.iter_mut().zip(input.iter()) {
        *dst = montify(ensure_based(v)?);
    }
    padded[input.len()] = MONT_ONE;

    let mut sponge = [0u64; STATE_SIZE];
    for chunk in padded.chunks_exact(RATE) {
        sponge[..RATE].copy_from_slice(chunk);
        permute_7round(&mut sponge);
    }

    let mut digest = [0u64; DIGEST_LENGTH];
    for (dst, &src) in digest.iter_mut().zip(sponge.iter()) {
        *dst = mont_reduction(u128::from(src));
    }
    Ok(digest)
}

/// Canonical 7-round fixed-length 10-to-5 Tip5 compression (`hash-ten-cell`).
pub(crate) fn hash_ten_cell(input: [u64; RATE]) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let mut sponge = [0u64; STATE_SIZE];
    for (dst, v) in sponge[..RATE].iter_mut().zip(input) {
        *dst = montify(ensure_based(v)?);
    }
    for cap in &mut sponge[RATE..] {
        *cap = MONT_ONE;
    }
    permute_7round(&mut sponge);

    let mut digest = [0u64; DIGEST_LENGTH];
    for (dst, &src) in digest.iter_mut().zip(sponge.iter()) {
        *dst = mont_reduction(u128::from(src));
    }
    Ok(digest)
}

/// Hash two 5-belt digests into one (`hash_ten_cell([left, right])`).
pub(crate) fn hash_pair(
    left: [u64; DIGEST_LENGTH],
    right: [u64; DIGEST_LENGTH],
) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let mut input = [0u64; RATE];
    input[..DIGEST_LENGTH].copy_from_slice(&left);
    input[DIGEST_LENGTH..].copy_from_slice(&right);
    hash_ten_cell(input)
}

/// Iterative DFS leaf/dyck flattening matching `nockchain-math::tip5::hash::hash_noun_varlen_digest`
/// and `hoon/common/ztd/three.hoon:421-428` (`++hash-noun-varlen`).
pub(crate) fn hash_noun_varlen(noun: &Noun) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    enum Step<'a> {
        Visit(&'a Noun),
        CloseParen,
    }
    let mut stack = vec![Step::Visit(noun)];
    let mut leaves = Vec::new();
    let mut dyck = Vec::new();
    while let Some(step) = stack.pop() {
        match step {
            Step::Visit(n) => match n {
                Noun::Atom(bytes) => {
                    let v = atom_bytes_as_u64_belt(bytes)?;
                    leaves.push(v);
                }
                Noun::Cell(head, tail) => {
                    dyck.push(0u64);
                    stack.push(Step::Visit(tail));
                    stack.push(Step::CloseParen);
                    stack.push(Step::Visit(head));
                }
            },
            Step::CloseParen => dyck.push(1u64),
        }
    }
    let mut input = Vec::with_capacity(1 + leaves.len() + dyck.len());
    input.push(leaves.len() as u64);
    input.extend_from_slice(&leaves);
    input.extend_from_slice(&dyck);
    hash_belts_slice(&input)
}

fn atom_bytes_as_u64_belt(bytes: &[u8]) -> Result<u64, VerifyError> {
    if bytes.len() > 8 {
        return Err(VerifyError::BeltOutOfField(u64::MAX));
    }
    let mut buf = [0u8; 8];
    buf[..bytes.len()].copy_from_slice(bytes);
    let v = u64::from_le_bytes(buf);
    ensure_based(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Digest;

    #[test]
    fn tip5_5round_matches_all_315_frozen_golden_kats() {
        let text = include_str!("../tests/fixtures/tip5_5round_golden_kat.txt");
        let mut count = 0usize;
        let mut current_in: Option<[u64; STATE_SIZE]> = None;

        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("IN ") {
                let vals: Vec<u64> = rest
                    .split_whitespace()
                    .map(|t| {
                        t.parse::<u64>()
                            .ok()
                            .unwrap_or_else(|| panic!("invalid KAT u64 token: {t}"))
                    })
                    .collect();
                let Ok(arr): Result<[u64; STATE_SIZE], _> = vals.try_into() else {
                    panic!("expected {STATE_SIZE} limbs in IN vector");
                };
                current_in = Some(arr);
            } else if let Some(rest) = line.strip_prefix("OUT ") {
                let vals: Vec<u64> = rest
                    .split_whitespace()
                    .map(|t| {
                        t.parse::<u64>()
                            .ok()
                            .unwrap_or_else(|| panic!("invalid KAT u64 token: {t}"))
                    })
                    .collect();
                let Ok(expected): Result<[u64; STATE_SIZE], _> = vals.try_into() else {
                    panic!("expected {STATE_SIZE} limbs in OUT vector");
                };
                let Some(mut state) = current_in.take() else {
                    panic!("OUT without preceding IN");
                };
                permute_5round(&mut state);
                assert_eq!(state, expected, "5-round KAT mismatch at vector {count}");
                count += 1;
            }
        }
        assert_eq!(count, 315, "expected all 315 golden 5-round KAT vectors");
    }

    #[test]
    fn tip5_7round_matches_frozen_golden_kats_and_raw_lookup() {
        // Raw non-reduced Montgomery lookup KAT pinned to nockchain-math/src/tip5/mod.rs:530-548.
        let mut state = core::array::from_fn(|i| i as u64);
        state[..4].copy_from_slice(&[
            GOLDILOCKS_P,
            GOLDILOCKS_P + 1,
            u64::MAX,
            0x0706_0504_0302_0100,
        ]);
        permute_7round(&mut state);
        assert_eq!(
            state,
            [
                6479757560410709830,
                15014707732117253798,
                7745920891477761900,
                1235330665315926560,
                5440260108371643054,
                12040119332178839462,
                1317268303966737285,
                8909948365373473373,
                17568440578957122315,
                3384640917628247123,
                10436803762416602662,
                18423057934149180087,
                4373656142590547858,
                18167450412964858970,
                2946234174426464578,
                5611349939426490604,
            ]
        );

        let text = include_str!("../tests/fixtures/tip5_7round_golden_kat.txt");
        let mut belts_count = 0usize;
        let mut ten_count = 0usize;

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("P ") {
                continue;
            }
            let Some((lhs, rhs)) = line.split_once("=>") else {
                panic!("malformed KAT line: {line}");
            };
            let Some((expected_belts_str, expected_b58)) = rhs.split_once('|') else {
                panic!("missing base58 in KAT line: {line}");
            };
            let expected_belts: Vec<u64> = expected_belts_str
                .split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            assert_eq!(expected_belts.len(), 5);
            let expected: [u64; 5] = [
                expected_belts[0],
                expected_belts[1],
                expected_belts[2],
                expected_belts[3],
                expected_belts[4],
            ];
            let expected_b58 = expected_b58.trim();

            let mut tokens = lhs.split_whitespace();
            let kind = tokens.next();
            let _name = tokens.next();
            let input: Vec<u64> = tokens.filter_map(|t| t.parse::<u64>().ok()).collect();

            match kind {
                Some("HASH_BELTS") => {
                    let actual = hash_belts_slice(&input);
                    assert_eq!(actual, Ok(expected));
                    let digest = Digest::from_belts(expected);
                    assert_eq!(
                        digest.map(|d| d.to_base58()),
                        Ok(alloc::string::String::from(expected_b58))
                    );
                    belts_count += 1;
                }
                Some("HASH_TEN") => {
                    assert_eq!(input.len(), 10);
                    let arr: [u64; 10] = [
                        input[0], input[1], input[2], input[3], input[4], input[5], input[6],
                        input[7], input[8], input[9],
                    ];
                    let actual = hash_ten_cell(arr);
                    assert_eq!(actual, Ok(expected));
                    let digest = Digest::from_belts(expected);
                    assert_eq!(
                        digest.map(|d| d.to_base58()),
                        Ok(alloc::string::String::from(expected_b58))
                    );
                    ten_count += 1;
                }
                other => panic!("unexpected KAT kind: {other:?}"),
            }
        }
        assert_eq!(belts_count, 7);
        assert_eq!(ten_count, 3);

        // Belt == P must be refused fail-closed on both hash_belts_slice and hash_ten_cell.
        assert_eq!(
            hash_belts_slice(&[GOLDILOCKS_P]),
            Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
        );
        assert_eq!(
            hash_ten_cell([GOLDILOCKS_P, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
        );
    }

    fn dense_mds_reference(state: &[u64; STATE_SIZE], rc: &[u64; STATE_SIZE]) -> [u64; STATE_SIZE] {
        let mut hi_res = [0u64; STATE_SIZE];
        let mut lo_res = [0u64; STATE_SIZE];
        for i in 0..STATE_SIZE {
            let mut hi_sum = 0u64;
            let mut lo_sum = 0u64;
            for (j, &s) in state.iter().enumerate() {
                let coeff = MDS_MATRIX_FIRST_COLUMN_I64[(i + STATE_SIZE - j) % STATE_SIZE] as u64;
                hi_sum += coeff * (s >> 32);
                lo_sum += coeff * (s & 0xffff_ffff);
            }
            hi_res[i] = hi_sum;
            lo_res[i] = lo_sum;
        }
        core::array::from_fn(|i| {
            let h = hi_res[i];
            badd(rc[i] + lo_res[i] + (h >> 32) * R_MOD_P, h << 32)
        })
    }

    #[test]
    fn mds_karatsuba_and_simd_sbox_match_dense_scalar_reference() {
        // Test edge values including u64::MAX (possible on post-lookup lanes 0..4), P-1, 0, 1.
        let mut states = [[0u64; STATE_SIZE]; 4];
        states[0] = core::array::from_fn(|i| {
            if i < 4 {
                u64::MAX.wrapping_sub(i as u64)
            } else {
                GOLDILOCKS_P - 1 - (i as u64)
            }
        });
        states[1] = core::array::from_fn(|i| montify(((i as u64 + 1) * 0x1_0001) % GOLDILOCKS_P));
        states[2] = [0u64; STATE_SIZE];
        states[3] = core::array::from_fn(|i| {
            ((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) % GOLDILOCKS_P
        });

        for state in &states {
            // Verify PackedVal x^7 == Montgomery sbox_mont_square/sbox_montiply x^7 bit-for-bit.
            let sboxed = sbox_layer(state);
            for j in NUM_SPLIT_AND_LOOKUP..STATE_SIZE {
                let x = state[j];
                let x2 = sbox_mont_square(x);
                assert_eq!(x2, sbox_montiply(x, x), "square mismatch on lane {j}");
                let x4 = sbox_mont_square(x2);
                let x3 = sbox_montiply(x, x2);
                let ref_x7 = {
                    let p2 = u128::from(x) * u128::from(x);
                    let r2 = sbox_montiply_parts(p2 as u64, (p2 >> 64) as u64);
                    let p4 = u128::from(r2) * u128::from(r2);
                    let r4 = sbox_montiply_parts(p4 as u64, (p4 >> 64) as u64);
                    let p3 = u128::from(x) * u128::from(r2);
                    let r3 = sbox_montiply_parts(p3 as u64, (p3 >> 64) as u64);
                    let p7 = u128::from(r3) * u128::from(r4);
                    sbox_montiply_parts(p7 as u64, (p7 >> 64) as u64)
                };
                assert_eq!(sbox_montiply(x3, x4), ref_x7, "montiply lane {j} mismatch");
                assert_eq!(sboxed[j], ref_x7, "sbox lane {j} mismatch");
            }
            for rc in &ROUND_CONSTANTS_MONT_7 {
                assert_eq!(mds_cyclomul_add(state, rc), dense_mds_reference(state, rc));
            }
            let mut perm = *state;
            permute_5round(&mut perm);
            for &v in &perm {
                assert!(v < GOLDILOCKS_P, "output must be canonical < P");
            }
        }
    }
}
