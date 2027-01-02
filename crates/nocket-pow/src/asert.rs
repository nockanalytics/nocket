//! Single-owner Nockchain consensus difficulty (`aserti3-2d`), epoch-counter, `MTP_11`
//! timestamp-window, exact regime activation anchors, and cross-lane work-collapse rules.
//!
//! Ground truth:
//! - `hoon/apps/dumbnet/lib/asert.hoon`
//! - `hoon/apps/dumbnet/lib/consensus.hoon:402-553, 829-868, 1115-1139`
//! - `hoon/common/tx-engine.hoon:450-549`
//! - `hoon/common/tx-engine-0.hoon:53, 59, 62, 507-510, 536, 712-721`
//! - `hoon/common/tx-engine-1.hoon:440-499`

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::bignum::{block_work, BigNum, Target, Work, AI_POW_MAX_CONSENSUS_TARGET, MAX_TIP5_ATOM};
use crate::epoch::{
    AI_POW_ACTIVATION_HEIGHT, CANONICAL_POW_POLYNOMIAL_HEIGHT, CONSENSUS_BATCH_PHASE, HARDEN_PHASE,
    PROOF_VERSION_3_START, ZK_ASERT_ACTIVATION_HEIGHT, ZK_POW_V5_PHASE,
};
use crate::error::VerifyError;
use crate::header::ProofKind;

/// Number of blocks per Nockchain difficulty epoch (`tx-engine-0.hoon:53`).
pub const BLOCKS_PER_EPOCH: u64 = 2_016;
/// Number of blocks in the consensus median-time-past (`MTP_11`) window (`tx-engine-0.hoon:59`).
pub const MIN_PAST_BLOCKS: usize = 11;
/// Maximum seconds ahead of wall clock accepted for a block timestamp (`tx-engine-0.hoon:62`).
pub const MAX_FUTURE_TIMESTAMP_SECS: u64 = 7_200;
/// Urbit `@da` integer seconds corresponding to Unix epoch `1970-01-01T00:00:00Z`.
pub const URBIT_DA_UNIX_EPOCH_SECONDS: u64 = 0x8000_000c_ce9e_0d80;

/// Fixed-point fractional bits in `aserti3-2d` (`asert.hoon:14`).
pub const ASERT_RBITS: u32 = 16;
/// Fixed-point radix `2^16 = 65_536` (`asert.hoon:15`).
pub const ASERT_RADIX: u64 = 1 << ASERT_RBITS;
/// ASERT half-life in seconds: 12 hours (`tx-engine-1.hoon:421, 448, 488`).
pub const ASERT_HALF_LIFE_SECS: u64 = 43_200;
/// Relative tolerance in basis points (`±0.5%`) for 1-step relative ASERT validation.
pub const ASERT_RELATIVE_TOLERANCE_BPS: u64 = 50;
/// Maximum single-step target expansion factor when full 11-block MTP windows are unavailable (24h halt).
pub const MAX_UNWINDOWED_STEP_EXPANSION: u64 = 4;
/// Maximum cumulative target expansion factor across an unwindowed prefix (48h halt, anti-compounding).
pub const MAX_UNWINDOWED_CUMULATIVE_EXPANSION: u64 = 16;
/// Maximum cross-lane work drop factor relative to the trailing 12-block same-regime maximum.
pub const MAX_CROSS_LANE_WORK_DROP: u64 = 1_024;
/// Trailing same-regime window length for anti-compounding work-collapse and unwindowed caps.
pub const ANTI_COMPOUND_WINDOW: usize = 12;

/// Closed Nockchain ASERT consensus regime enum (`consensus.hoon:402-419`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AsertRegime {
    PreAsert,
    ZkAsert1,
    ZkAsert2,
    ZkAsert3,
    DualInitial,
    ZkPowV5,
    Harden,
    ConsensusBatch,
}

impl AsertRegime {
    /// Classify a block `height` into its exact Nockchain ASERT regime.
    pub const fn for_height(height: u64) -> Self {
        if height < ZK_ASERT_ACTIVATION_HEIGHT {
            Self::PreAsert
        } else if height < CANONICAL_POW_POLYNOMIAL_HEIGHT {
            Self::ZkAsert1
        } else if height < PROOF_VERSION_3_START {
            Self::ZkAsert2
        } else if height < AI_POW_ACTIVATION_HEIGHT {
            Self::ZkAsert3
        } else if height < ZK_POW_V5_PHASE {
            Self::DualInitial
        } else if height < HARDEN_PHASE {
            Self::ZkPowV5
        } else if height < CONSENSUS_BATCH_PHASE {
            Self::Harden
        } else {
            Self::ConsensusBatch
        }
    }

    /// Exact activation height at which this ASERT regime begins (and resets per-puzzle state).
    pub const fn activation_height(self) -> Option<u64> {
        match self {
            Self::PreAsert => None,
            Self::ZkAsert1 => Some(ZK_ASERT_ACTIVATION_HEIGHT),
            Self::ZkAsert2 => Some(CANONICAL_POW_POLYNOMIAL_HEIGHT),
            Self::ZkAsert3 => Some(PROOF_VERSION_3_START),
            Self::DualInitial => Some(AI_POW_ACTIVATION_HEIGHT),
            Self::ZkPowV5 => Some(ZK_POW_V5_PHASE),
            Self::Harden => Some(HARDEN_PHASE),
            Self::ConsensusBatch => Some(CONSENSUS_BATCH_PHASE),
        }
    }

    /// Ideal per-puzzle block spacing in seconds for `(self, pow_kind)`.
    pub const fn ideal_block_time_secs(self, pow_kind: ProofKind) -> Option<u64> {
        match (self, pow_kind) {
            (Self::PreAsert, _) => None,
            (Self::ZkAsert1 | Self::ZkAsert2 | Self::ZkAsert3, ProofKind::ZkPow) => Some(150),
            (Self::ZkAsert1 | Self::ZkAsert2 | Self::ZkAsert3, ProofKind::AiPow) => None,
            (Self::DualInitial, ProofKind::ZkPow) => Some(214),
            (Self::DualInitial, ProofKind::AiPow) => Some(500),
            (Self::ZkPowV5 | Self::Harden | Self::ConsensusBatch, ProofKind::ZkPow) => Some(500),
            (Self::ZkPowV5 | Self::Harden | Self::ConsensusBatch, ProofKind::AiPow) => Some(214),
        }
    }
}

/// Exact little-endian division `dividend / divisor` over a 40-byte (320-bit) unsigned integer.
const fn div_u320_le_by_u128(dividend: &[u8; 40], divisor: u128) -> [u8; 40] {
    assert!(divisor > 0, "divisor must be non-zero");
    let mut quot = [0u8; 40];
    let mut rem: u128 = 0;
    let mut i = 40usize;
    while i > 0 {
        i -= 1;
        let cur = (rem << 8) | (dividend[i] as u128);
        quot[i] = (cur / divisor) as u8;
        rem = cur % divisor;
    }
    quot
}

/// Exact little-endian division `2^256 / divisor` into 32 bytes (used for AI-PoW ASERT anchors).
const fn div_2_pow_256_by_u128(divisor: u128) -> [u8; 32] {
    assert!(
        divisor > 1,
        "divisor must exceed 1 so 2^256 / divisor < 2^256"
    );
    let mut quot = [0u8; 32];
    // Start with bit 256 set: after first byte step (byte 32 = 1), rem = 1.
    let mut rem: u128 = 1;
    let mut i = 32usize;
    while i > 0 {
        i -= 1;
        let cur = rem << 8;
        quot[i] = (cur / divisor) as u8;
        rem = cur % divisor;
    }
    quot
}

/// Exact `2^291` (`tx-engine-1.hoon:419`) as 40-byte little-endian integer.
const fn zk_65500_anchor_le() -> [u8; 40] {
    // 2^291 = 2^3 * 2^(36 * 8) -> byte 36 = 0x08.
    let mut out = [0u8; 40];
    out[36] = 0x08;
    out
}

/// Exact `(375 * 2^291) / 214` (`tx-engine-1.hoon:445`) as 40-byte little-endian integer.
const fn zk_post_ai_126k_anchor_le() -> [u8; 40] {
    // 375 * 2^291 = (375 << 3) * 2^288 = 3000 * 2^(36 * 8).
    // Bytes 0..36 are 0; bytes 36..38 hold 3000u16 LE (0xb8, 0x0b).
    let mut num = [0u8; 40];
    let scaled: u16 = 375u16 * 8;
    let le = scaled.to_le_bytes();
    num[36] = le[0];
    num[37] = le[1];
    div_u320_le_by_u128(&num, 214)
}

/// Exact `2^192` (`tx-engine-1.hoon:485`) as 32-byte little-endian integer.
const fn ai_126k_anchor_le() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24] = 1;
    out
}

const ANCHOR_65500_ZK_LE: [u8; 40] = zk_65500_anchor_le();
const ANCHOR_119400_ZK_LE: [u8; 40] = div_u320_le_by_u128(&MAX_TIP5_ATOM, 3_000_000u128 * 150);
const ANCHOR_126000_ZK_LE: [u8; 40] = zk_post_ai_126k_anchor_le();
const ANCHOR_126000_AI_LE: [u8; 32] = ai_126k_anchor_le();
const ANCHOR_147500_ZK_LE: [u8; 40] =
    div_u320_le_by_u128(&MAX_TIP5_ATOM, 2_000u128 * 388_800_000 * 500);
const ANCHOR_147500_AI_LE: [u8; 32] = div_2_pow_256_by_u128(10_000_000_000_000_000_000u128 * 214);
const ANCHOR_154500_ZK_LE: [u8; 40] =
    div_u320_le_by_u128(&MAX_TIP5_ATOM, 2_000u128 * 28_000_000 * 500);
const ANCHOR_154500_AI_LE: [u8; 32] = ANCHOR_147500_AI_LE;
const ANCHOR_170000_ZK_LE: [u8; 40] =
    div_u320_le_by_u128(&MAX_TIP5_ATOM, 100_000_000_000u128 * 500);
const ANCHOR_170000_AI_LE: [u8; 32] = div_2_pow_256_by_u128(20_000_000_000_000_000_000u128 * 214);

fn target_from_u32_buf(bytes: &[u8; 32]) -> Target {
    let mut padded = [0u8; 40];
    padded[..32].copy_from_slice(bytes);
    Target::new(BigNum::from_u320_le_trimmed(&padded))
}

/// Exact stateless consensus anchor target for the debut block of `pow_kind` in `regime`
/// (`consensus.hoon:402-419, 491-553`, `tx-engine.hoon:505-549`, `tx-engine-1.hoon:445, 485`).
///
/// At activation height `R` (and for the second puzzle's first block in a dual-puzzle regime `R`),
/// `virtual_height == 1` and `time_diff == 0`, so `asert::compute-target` yields `anchor_target`
/// identically.
pub fn exact_regime_anchor_target(regime: AsertRegime, pow_kind: ProofKind) -> Option<Target> {
    match (regime, pow_kind) {
        (AsertRegime::ZkAsert1, ProofKind::ZkPow) => Some(Target::new(
            BigNum::from_u320_le_trimmed(&ANCHOR_65500_ZK_LE),
        )),
        (AsertRegime::ZkAsert2 | AsertRegime::ZkAsert3, ProofKind::ZkPow) => Some(Target::new(
            BigNum::from_u320_le_trimmed(&ANCHOR_119400_ZK_LE),
        )),
        (AsertRegime::DualInitial, ProofKind::ZkPow) => Some(Target::new(
            BigNum::from_u320_le_trimmed(&ANCHOR_126000_ZK_LE),
        )),
        (AsertRegime::DualInitial, ProofKind::AiPow) => {
            Some(target_from_u32_buf(&ANCHOR_126000_AI_LE))
        }
        (AsertRegime::ZkPowV5, ProofKind::ZkPow) => Some(Target::new(
            BigNum::from_u320_le_trimmed(&ANCHOR_147500_ZK_LE),
        )),
        (AsertRegime::ZkPowV5, ProofKind::AiPow) => Some(target_from_u32_buf(&ANCHOR_147500_AI_LE)),
        (AsertRegime::Harden, ProofKind::ZkPow) => Some(Target::new(BigNum::from_u320_le_trimmed(
            &ANCHOR_154500_ZK_LE,
        ))),
        (AsertRegime::Harden, ProofKind::AiPow) => Some(target_from_u32_buf(&ANCHOR_154500_AI_LE)),
        (AsertRegime::ConsensusBatch, ProofKind::ZkPow) => Some(Target::new(
            BigNum::from_u320_le_trimmed(&ANCHOR_170000_ZK_LE),
        )),
        (AsertRegime::ConsensusBatch, ProofKind::AiPow) => {
            Some(target_from_u32_buf(&ANCHOR_170000_AI_LE))
        }
        _ => None,
    }
}

/// Maximum admissible consensus target for `pow_kind`.
pub fn max_target_for_kind(pow_kind: ProofKind) -> BigNum {
    match pow_kind {
        ProofKind::ZkPow => BigNum::from_u320_le_trimmed(&MAX_TIP5_ATOM),
        ProofKind::AiPow => {
            let mut padded = [0u8; 40];
            padded[..32].copy_from_slice(&AI_POW_MAX_CONSENSUS_TARGET);
            BigNum::from_u320_le_trimmed(&padded)
        }
    }
}

const fn max_target_bits(pow_kind: ProofKind) -> u32 {
    match pow_kind {
        ProofKind::ZkPow => 320,
        ProofKind::AiPow => 232,
    }
}

/// Enforce `epoch_counter < BLOCKS_PER_EPOCH`.
pub const fn check_epoch_counter_value(epoch_counter: u64) -> Result<(), VerifyError> {
    if epoch_counter >= BLOCKS_PER_EPOCH {
        Err(VerifyError::InvalidEpochCounter(epoch_counter))
    } else {
        Ok(())
    }
}

/// Enforce exact adjacent `epoch_counter` wrap/increment (`(prev + 1) % BLOCKS_PER_EPOCH == cur`).
pub const fn check_epoch_counter_link(
    prev_epoch_counter: u64,
    cur_epoch_counter: u64,
) -> Result<(), VerifyError> {
    if prev_epoch_counter >= BLOCKS_PER_EPOCH {
        return Err(VerifyError::InvalidEpochCounter(prev_epoch_counter));
    }
    if cur_epoch_counter >= BLOCKS_PER_EPOCH {
        return Err(VerifyError::InvalidEpochCounter(cur_epoch_counter));
    }
    let expected = if prev_epoch_counter + 1 == BLOCKS_PER_EPOCH {
        0
    } else {
        prev_epoch_counter + 1
    };
    if cur_epoch_counter != expected {
        return Err(VerifyError::ContinuityEpochCounterMismatch);
    }
    Ok(())
}

/// Enforce wall-clock future timestamp ceiling using overflow-safe `u128` arithmetic:
/// `ts_da_secs <= URBIT_DA_UNIX_EPOCH_SECONDS + now_unix_secs + MAX_FUTURE_TIMESTAMP_SECS`.
pub const fn check_timestamp_not_in_future(
    ts_da_secs: u64,
    now_unix_secs: u64,
) -> Result<(), VerifyError> {
    let max_allowed = (URBIT_DA_UNIX_EPOCH_SECONDS as u128)
        + (now_unix_secs as u128)
        + (MAX_FUTURE_TIMESTAMP_SECS as u128);
    if (ts_da_secs as u128) > max_allowed {
        Err(VerifyError::TimestampTooFarInFuture)
    } else {
        Ok(())
    }
}

/// Single-header stateless consensus gate shared by `verify_candidate`, `check_candidates_pre_stark`,
/// and `pack_verified_pages`:
/// 1. `epoch_counter < BLOCKS_PER_EPOCH`
/// 2. `1 <= target <= max_target(pow_kind)` (via `block_work` bounds)
/// 3. Exact stateless anchor target when `height` equals a regime activation height.
pub fn check_single_header_consensus(
    height: u64,
    epoch_counter: u64,
    pow_kind: ProofKind,
    target: &Target,
) -> Result<(), VerifyError> {
    check_epoch_counter_value(epoch_counter)?;
    let _ = block_work(height, pow_kind, target)?;
    let regime = AsertRegime::for_height(height);
    if regime.activation_height() == Some(height) {
        if let Some(expected) = exact_regime_anchor_target(regime, pow_kind) {
            if target != &expected {
                return Err(VerifyError::TargetOutOfAsertBounds);
            }
        }
    }
    Ok(())
}

/// Single-owner lower bound on single-block work for a `CheckpointAnchor` (whose wire format omits
/// `pow_kind`).
///
/// For `height >= AI_POW_ACTIVATION_HEIGHT` and `target <= AI_POW_MAX_CONSENSUS_TARGET`, returns
/// `min(zk_work, ai_work)` (which equals exact `ai_work` for mainnet AI-PoW checkpoints); otherwise
/// returns exact `zk_work`.
pub fn checkpoint_block_work_lower_bound(
    height: u64,
    target: &Target,
) -> Result<Work, VerifyError> {
    let zk_work = block_work(height, ProofKind::ZkPow, target)?;
    if height >= AI_POW_ACTIVATION_HEIGHT {
        if let Ok(ai_work) = block_work(height, ProofKind::AiPow, target) {
            return Ok(if ai_work < zk_work { ai_work } else { zk_work });
        }
    }
    Ok(zk_work)
}

/// 3rd-order minimax polynomial approximation of `2^(frac / 65536) * 65536` (`asert.hoon:31-42`).
const fn poly_factor(frac: u64) -> u64 {
    let f = frac as u128;
    let f2 = f * f;
    let f3 = f2 * f;
    let num = 195_766_423_245_049u128 * f + 971_821_376u128 * f2 + 5_127u128 * f3;
    ASERT_RADIX + (((num + (1u128 << 47)) >> 48) as u64)
}

fn bit_len_limbs(limbs: &[u32; 12]) -> u32 {
    let mut i = limbs.len();
    while i > 0 {
        i -= 1;
        if limbs[i] != 0 {
            return (i as u32) * 32 + (32 - limbs[i].leading_zeros());
        }
    }
    0
}

fn limbs_to_bignum(limbs: &[u32; 12]) -> Result<BigNum, VerifyError> {
    let mut bytes = [0u8; 48];
    for (i, &w) in limbs.iter().enumerate() {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    BigNum::from_le_bytes_trimmed(&bytes)
}

/// Exact single-step `aserti3-2d` target transition (`asert.hoon:53-148`), immune to Urbit `@da`
/// bit-63 wraparound (`time_diff_secs: i128`) and fixed-buffer left-shift truncation.
pub fn asert_next_target(
    prev_target: &Target,
    time_diff_secs: i128,
    ideal_secs: u64,
    pow_kind: ProofKind,
) -> Result<BigNum, VerifyError> {
    if prev_target.as_bignum().is_zero() {
        return Err(VerifyError::TargetIsZero);
    }
    let max_target = max_target_for_kind(pow_kind);
    if prev_target.as_bignum() > &max_target {
        return Err(VerifyError::TargetAboveMax);
    }

    // Signed exponent matching `asert.hoon:53-90` (1 step => blocks_since - 1 == 1).
    let delta = time_diff_secs.saturating_sub(i128::from(ideal_secs));
    let exp_mag = delta.unsigned_abs().saturating_mul(u128::from(ASERT_RADIX))
        / u128::from(ASERT_HALF_LIFE_SECS);
    let (shifts, frac): (i128, u64) = if delta >= 0 {
        let quo = exp_mag >> ASERT_RBITS;
        let rem = (exp_mag & (u128::from(ASERT_RADIX) - 1)) as u64;
        (quo as i128, rem)
    } else {
        let quo = exp_mag >> ASERT_RBITS;
        let rem = (exp_mag & (u128::from(ASERT_RADIX) - 1)) as u64;
        if rem == 0 {
            (-(quo as i128), 0)
        } else {
            (-((quo + 1) as i128), ASERT_RADIX - rem)
        }
    };

    // Exact unshifted product: prev_target (<= 320 bits) * poly_factor (< 2^17) <= 337 bits (< 384).
    let factor = u128::from(poly_factor(frac));
    let raw = prev_target.as_bignum().as_le_bytes();
    let mut prev_limbs = [0u32; 10];
    for (i, chunk) in raw.chunks(4).take(10).enumerate() {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        prev_limbs[i] = u32::from_le_bytes(buf);
    }
    let mut unshifted = [0u32; 12];
    let mut carry: u128 = 0;
    for i in 0..10 {
        let total = u128::from(prev_limbs[i]) * factor + carry;
        unshifted[i] = (total & 0xffff_ffff) as u32;
        carry = total >> 32;
    }
    unshifted[10] = (carry & 0xffff_ffff) as u32;
    unshifted[11] = (carry >> 32) as u32;

    let unshifted_bits = bit_len_limbs(&unshifted);
    if unshifted_bits == 0 {
        return Ok(BigNum::from_u128(1));
    }

    // Net bit shift is `shifts - ASERT_RBITS` (divide by 2^16 after shifting by `shifts`).
    let net_shift = shifts - i128::from(ASERT_RBITS);
    let max_bits = max_target_bits(pow_kind);

    if net_shift >= 0 {
        // Short-circuit before shifting so high bits can never truncate in the 384-bit buffer.
        if i128::from(unshifted_bits) + net_shift > i128::from(max_bits) + 1 {
            return Ok(max_target);
        }
        let lshift = net_shift as usize;
        let word_shift = lshift / 32;
        let bit_shift = lshift % 32;
        let mut shifted = [0u32; 12];
        for (i, &w) in unshifted.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let dst = i + word_shift;
            if dst >= 12 {
                return Ok(max_target);
            }
            shifted[dst] |= w << bit_shift;
            if bit_shift != 0 {
                let hi = w >> (32 - bit_shift);
                if hi != 0 {
                    if dst + 1 >= 12 {
                        return Ok(max_target);
                    }
                    shifted[dst + 1] |= hi;
                }
            }
        }
        let candidate = limbs_to_bignum(&shifted)?;
        if candidate > max_target {
            Ok(max_target)
        } else if candidate.is_zero() {
            Ok(BigNum::from_u128(1))
        } else {
            Ok(candidate)
        }
    } else {
        let rshift_u128 = (-net_shift) as u128;
        if rshift_u128 >= u128::from(unshifted_bits) {
            return Ok(BigNum::from_u128(1));
        }
        let rshift = rshift_u128 as usize;
        let word_shift = rshift / 32;
        let bit_shift = rshift % 32;
        let mut shifted = [0u32; 12];
        for i in word_shift..12 {
            let mut val = unshifted[i] >> bit_shift;
            if bit_shift != 0 && i + 1 < 12 {
                val |= unshifted[i + 1] << (32 - bit_shift);
            }
            shifted[i - word_shift] = val;
        }
        let candidate = limbs_to_bignum(&shifted)?;
        if candidate.is_zero() {
            Ok(BigNum::from_u128(1))
        } else if candidate > max_target {
            Ok(max_target)
        } else {
            Ok(candidate)
        }
    }
}

/// Borrowed consensus header view passed to [`check_sequence_consensus`].
#[derive(Clone, Copy, Debug)]
pub struct SequenceHeaderRef<'a> {
    pub height: u64,
    pub timestamp: u64,
    pub epoch_counter: u64,
    pub pow_kind: ProofKind,
    pub target: &'a Target,
}

fn exact_mtp11(chain: &[SequenceHeaderRef<'_>], end_idx: usize) -> u64 {
    let start = end_idx + 1 - MIN_PAST_BLOCKS;
    let mut ts = [0u64; MIN_PAST_BLOCKS];
    for (slot, h) in ts.iter_mut().zip(&chain[start..=end_idx]) {
        *slot = h.timestamp;
    }
    ts.sort_unstable();
    ts[MIN_PAST_BLOCKS / 2]
}

/// Single-owner sequence consensus verifier enforcing:
/// 1. Exact regime activation anchor target (including the 2nd puzzle's debut block after reset).
/// 2. `MTP_11` timestamp monotonicity (exact when 11 ancestors exist; exact lower bound
///    `sorted[m - 6]` when `6 <= m < 11` ancestors exist).
/// 3. Dual-puzzle `aserti3-2d` relative target verification (`±50 bps` when full 11-block MTP
///    windows exist in the same regime, with clamp-boundary relaxation at `1` and `max_target`;
///    otherwise anti-compounding `4×` single-step / `16×` cumulative unwindowed bounds).
/// 4. Anti-compounding cross-lane work-collapse guard against the maximum single-block work
///    observed in the trailing 12-block same-regime window (plus optional `anchor_work_floor`).
pub fn check_sequence_consensus(
    ancestors: &[SequenceHeaderRef<'_>],
    entries: &[SequenceHeaderRef<'_>],
    anchor_work_floor: Option<(u64, &Work)>,
) -> Result<(), VerifyError> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut chain: Vec<SequenceHeaderRef<'_>> = Vec::with_capacity(ancestors.len() + entries.len());
    chain.extend_from_slice(ancestors);
    chain.extend_from_slice(entries);

    let mut works: Vec<Work> = Vec::with_capacity(chain.len());
    for h in &chain {
        works.push(block_work(h.height, h.pow_kind, h.target)?);
    }

    let one_bn = BigNum::from_u128(1);
    let max_zk_bn = max_target_for_kind(ProofKind::ZkPow);
    let max_ai_bn = max_target_for_kind(ProofKind::AiPow);

    for pos in ancestors.len()..chain.len() {
        let cur = chain[pos];
        let cur_regime = AsertRegime::for_height(cur.height);

        // 1. Exact stateless regime activation anchor + 2nd puzzle debut block after reset.
        if let Some(act_h) = cur_regime.activation_height() {
            if let Some(expected_anchor) = exact_regime_anchor_target(cur_regime, cur.pow_kind) {
                if cur.height == act_h {
                    if cur.target != &expected_anchor {
                        return Err(VerifyError::TargetOutOfAsertBounds);
                    }
                } else if chain[0].height <= act_h {
                    let has_prior_same_in_regime = chain[..pos]
                        .iter()
                        .any(|h| h.height >= act_h && h.pow_kind == cur.pow_kind);
                    if !has_prior_same_in_regime && cur.target != &expected_anchor {
                        return Err(VerifyError::TargetOutOfAsertBounds);
                    }
                }
            }
        }

        // 2. MTP-11 timestamp monotonicity (`cur.timestamp >= MTP_11(parent)`).
        let avail_ancestors = pos.min(MIN_PAST_BLOCKS);
        if avail_ancestors > MIN_PAST_BLOCKS / 2 {
            let mut ts = [0u64; MIN_PAST_BLOCKS];
            for (slot, h) in ts[..avail_ancestors]
                .iter_mut()
                .zip(&chain[pos - avail_ancestors..pos])
            {
                *slot = h.timestamp;
            }
            ts[..avail_ancestors].sort_unstable();
            let lb_idx = avail_ancestors - ((MIN_PAST_BLOCKS / 2) + 1);
            if cur.timestamp < ts[lb_idx] {
                return Err(VerifyError::TimestampBelowMedian);
            }
        }

        // 3. Same-puzzle ASERT check (strictly within the same non-PreAsert regime).
        if let Some(ideal) = cur_regime.ideal_block_time_secs(cur.pow_kind) {
            let prev_same_pos = (0..pos).rev().find(|&j| {
                chain[j].pow_kind == cur.pow_kind
                    && AsertRegime::for_height(chain[j].height) == cur_regime
            });
            if let Some(p_pos) = prev_same_pos {
                let prev_same = chain[p_pos];
                let prev_prev_same_pos = (0..p_pos).rev().find(|&j| {
                    chain[j].pow_kind == cur.pow_kind
                        && AsertRegime::for_height(chain[j].height) == cur_regime
                });
                let max_bn = match cur.pow_kind {
                    ProofKind::ZkPow => &max_zk_bn,
                    ProofKind::AiPow => &max_ai_bn,
                };
                let prev_at_floor = prev_same.target.as_bignum() == &one_bn;
                let prev_at_ceiling = prev_same.target.as_bignum() == max_bn;

                // When `prev_prev_same_pos` is `None`, `p_pos` may be the 1st block of `cur.pow_kind`
                // in `cur_regime`; upstream computes its 2nd block's target against `MTP_11(act_h - 1)`
                // if `act_h - 1` is present in `chain` with a full MTP-11 window.
                let exact_ref_pos = prev_prev_same_pos.or_else(|| {
                    let act_pred_h = cur_regime.activation_height()?.checked_sub(1)?;
                    (0..p_pos).rev().find(|&j| chain[j].height == act_pred_h)
                });

                if let Some(ref_pos) = exact_ref_pos {
                    if p_pos + 1 >= MIN_PAST_BLOCKS && ref_pos + 1 >= MIN_PAST_BLOCKS {
                        let mtp_p = exact_mtp11(&chain, p_pos);
                        let mtp_ref = exact_mtp11(&chain, ref_pos);
                        let dt = i128::from(mtp_p) - i128::from(mtp_ref);
                        let expected =
                            asert_next_target(prev_same.target, dt, ideal, cur.pow_kind)?;
                        if !prev_at_floor
                            && BigNum::cmp_scaled_u64(
                                cur.target.as_bignum(),
                                10_000,
                                &expected,
                                10_000 - ASERT_RELATIVE_TOLERANCE_BPS,
                            ) == Ordering::Less
                        {
                            return Err(VerifyError::TargetOutOfAsertBounds);
                        }
                        if !prev_at_ceiling
                            && BigNum::cmp_scaled_u64(
                                cur.target.as_bignum(),
                                10_000,
                                &expected,
                                10_000 + ASERT_RELATIVE_TOLERANCE_BPS,
                            ) == Ordering::Greater
                        {
                            return Err(VerifyError::TargetOutOfAsertBounds);
                        }
                    } else {
                        check_unwindowed_same_puzzle_bounds(
                            &chain,
                            pos,
                            p_pos,
                            cur,
                            cur_regime,
                            ideal,
                            prev_at_floor,
                        )?;
                    }
                } else {
                    check_unwindowed_same_puzzle_bounds(
                        &chain,
                        pos,
                        p_pos,
                        cur,
                        cur_regime,
                        ideal,
                        prev_at_floor,
                    )?;
                }
            }
        }

        // 4. Anti-compounding cross-lane work-collapse guard (window max over trailing 12 blocks + anchor).
        if cur_regime != AsertRegime::PreAsert {
            let win_start = pos.saturating_sub(ANTI_COMPOUND_WINDOW);
            let mut max_recent_work: Option<&Work> = None;
            for j in win_start..pos {
                if AsertRegime::for_height(chain[j].height) == cur_regime {
                    max_recent_work = Some(match max_recent_work {
                        None => &works[j],
                        Some(best) => {
                            if &works[j] > best {
                                &works[j]
                            } else {
                                best
                            }
                        }
                    });
                }
            }
            if let Some((anchor_h, anchor_w)) = anchor_work_floor {
                if anchor_h < cur.height
                    && cur.height - anchor_h <= ANTI_COMPOUND_WINDOW as u64
                    && AsertRegime::for_height(anchor_h) == cur_regime
                {
                    max_recent_work = Some(match max_recent_work {
                        None => anchor_w,
                        Some(best) => {
                            if anchor_w > best {
                                anchor_w
                            } else {
                                best
                            }
                        }
                    });
                }
            }
            if let Some(best_w) = max_recent_work {
                if BigNum::cmp_scaled_u64(
                    works[pos].as_bignum(),
                    MAX_CROSS_LANE_WORK_DROP,
                    best_w.as_bignum(),
                    1,
                ) == Ordering::Less
                {
                    return Err(VerifyError::WorkCollapseDetected);
                }
            }
        }
    }

    Ok(())
}

fn check_unwindowed_same_puzzle_bounds(
    chain: &[SequenceHeaderRef<'_>],
    pos: usize,
    p_pos: usize,
    cur: SequenceHeaderRef<'_>,
    cur_regime: AsertRegime,
    ideal: u64,
    prev_at_floor: bool,
) -> Result<(), VerifyError> {
    let prev_same = chain[p_pos];
    if !prev_at_floor {
        let min_expected = asert_next_target(prev_same.target, 0, ideal, cur.pow_kind)?;
        if BigNum::cmp_scaled_u64(
            cur.target.as_bignum(),
            10_000,
            &min_expected,
            10_000 - ASERT_RELATIVE_TOLERANCE_BPS,
        ) == Ordering::Less
        {
            return Err(VerifyError::TargetOutOfAsertBounds);
        }
    }
    if BigNum::cmp_scaled_u64(
        cur.target.as_bignum(),
        1,
        prev_same.target.as_bignum(),
        MAX_UNWINDOWED_STEP_EXPANSION,
    ) == Ordering::Greater
    {
        return Err(VerifyError::TargetOutOfAsertBounds);
    }
    let win_start = pos.saturating_sub(ANTI_COMPOUND_WINDOW);
    if let Some(first_same) = chain[win_start..pos]
        .iter()
        .find(|h| h.pow_kind == cur.pow_kind && AsertRegime::for_height(h.height) == cur_regime)
    {
        if BigNum::cmp_scaled_u64(
            cur.target.as_bignum(),
            1,
            first_same.target.as_bignum(),
            MAX_UNWINDOWED_CUMULATIVE_EXPANSION,
        ) == Ordering::Greater
        {
            return Err(VerifyError::TargetOutOfAsertBounds);
        }
    }
    Ok(())
}
