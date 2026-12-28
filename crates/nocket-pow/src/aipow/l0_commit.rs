//! Witness-free Layer-0 canonical 22-column preprocessed matrix builder and Tip5 5-round
//! `TwoAdicFriPcs` MMCS commitment (`canonical_l0_program_commitment_vals`).
//!
//! Zero Layer-0 AIR constraints (`CompositeFullAirWithLookupsPinned` / `p3-blake3-air` omitted).

use alloc::vec;
use alloc::vec::Vec;

use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::integers::QuotientMap;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64, TwoAdicField};
use p3_matrix::bitrev::BitReversibleMatrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;

use crate::aipow::artifact::STRIPE_MAX;
use crate::aipow::setup::Val;
use crate::aipow::statement::{indexed_strips_chunk_set, left_len, VerifiedStatement};
use crate::epoch::SetupTier;
use crate::error::VerifyError;
use crate::tip5::{permute_5round, DIGEST_LENGTH, STATE_SIZE};

const CHUNK_LEN: u64 = 1024;
const NOISE_PACKING_BASE: i64 = 129;
const NOISED_CHUNK_ID_BASE: u64 = 8;
const BITS_PER_LIMB: usize = 13;
const NUM_SELECTORS: usize = 21;
const MAT_ID_BITS: usize = 2 * BITS_PER_LIMB; // 26
const FOLD_IS_FOLD_BIT: usize = NUM_SELECTORS + MAT_ID_BITS; // 47
const FOLD_SLOT_BIT: usize = FOLD_IS_FOLD_BIT + 1; // 48
const FOLD_STRIPE_BIT: usize = FOLD_SLOT_BIT + 4; // 52
const MSG_PAIR_BIT: usize = FOLD_STRIPE_BIT + 6; // 58
const SEG_RESET_BIT: usize = MSG_PAIR_BIT + 3; // 61

const F_CHUNK_START: u8 = 1 << 0;
const F_CHUNK_END: u8 = 1 << 1;
const F_PARENT: u8 = 1 << 2;
const F_ROOT: u8 = 1 << 3;
const F_KEYED_HASH: u8 = 1 << 4;
const JACKPOT_TWEAK_PACKED: u64 = 0x401B_0000_0000_0000;

const SEED_LABEL_A: [u8; 32] = *b"A_tensor\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const SEED_LABEL_B: [u8; 32] = *b"B_tensor\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

const L0_PREP_WIDTH: usize = 22;
const SUBTREE_LEAVES: usize = 256;

#[inline(always)]
fn reverse_bits_len(x: usize, bits: usize) -> usize {
    if bits == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - bits)
    }
}

/// Hash one 22-column LDE row via `PaddingFreeSponge` (`WIDTH=16, RATE=10, OUT=5`) over 5-round
/// Tip5. Bit-exact with `ValMmcs5` with zero intermediate `Val <-> u64` conversion churn.
#[inline(always)]
fn hash_row_22(row: &[Val]) -> [u64; DIGEST_LENGTH] {
    let mut state = [0u64; STATE_SIZE];
    for i in 0..10 {
        state[i] = row[i].as_canonical_u64();
    }
    permute_5round(&mut state);
    for i in 0..10 {
        state[i] = row[10 + i].as_canonical_u64();
    }
    permute_5round(&mut state);
    // Partial block 2: overwrite state[0..2], leaving state[2..16] intact (PaddingFreeSponge).
    state[0] = row[20].as_canonical_u64();
    state[1] = row[21].as_canonical_u64();
    permute_5round(&mut state);
    [state[0], state[1], state[2], state[3], state[4]]
}

#[inline(always)]
fn compress_2(left: [u64; DIGEST_LENGTH], right: [u64; DIGEST_LENGTH]) -> [u64; DIGEST_LENGTH] {
    let mut state = [0u64; STATE_SIZE];
    state[0..5].copy_from_slice(&left);
    state[5..10].copy_from_slice(&right);
    permute_5round(&mut state);
    [state[0], state[1], state[2], state[3], state[4]]
}

/// Fold a power-of-two slice of digests in-place down to a single Merkle root.
fn fold_digests_in_place(digests: &mut [[u64; DIGEST_LENGTH]]) -> [u64; DIGEST_LENGTH] {
    let mut len = digests.len();
    while len > 1 {
        let next_len = len / 2;
        for i in 0..next_len {
            digests[i] = compress_2(digests[2 * i], digests[2 * i + 1]);
        }
        len = next_len;
    }
    digests[0]
}

/// Hash a 256-row (10 KB L1-cache) leaf chunk into a single Merkle subtree root on the stack.
fn merkle_subtree_256(chunk: &[Val]) -> [u64; DIGEST_LENGTH] {
    let mut buf = [[0u64; DIGEST_LENGTH]; SUBTREE_LEAVES];
    for (dst, row) in buf.iter_mut().zip(chunk.chunks_exact(L0_PREP_WIDTH)) {
        *dst = hash_row_22(row);
    }
    fold_digests_in_place(&mut buf)
}

/// Compute the exact `ValMmcs5` Merkle root of one `h x 22` coset matrix without allocating
/// any full Merkle tree (`O(h / 256)` intermediate roots, parallelized across 256-row subtrees).
fn merkle_root_coset_22(values: &[Val]) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    if !values.len().is_multiple_of(L0_PREP_WIDTH) {
        return Err(VerifyError::InvalidShape);
    }
    let h = values.len() / L0_PREP_WIDTH;
    if h < SUBTREE_LEAVES || !h.is_power_of_two() {
        return Err(VerifyError::InvalidShape);
    }
    let mut subroots: Vec<[u64; DIGEST_LENGTH]> = values
        .par_chunks_exact(SUBTREE_LEAVES * L0_PREP_WIDTH)
        .map(merkle_subtree_256)
        .collect();
    Ok(fold_digests_in_place(&mut subroots))
}

#[derive(Clone, Copy)]
enum BlockSpec {
    Leaf {
        chunk_index: u64,
        b: usize,
        single_chunk_root: bool,
    },
    Parent {
        is_root: bool,
        left_source_back: Option<usize>,
        right_source_back: Option<usize>,
    },
}

fn push_subtree_inside(lo: u64, hi: u64, is_root: bool, out: &mut Vec<BlockSpec>) -> usize {
    if hi - lo == 1 {
        for b in 0..16 {
            out.push(BlockSpec::Leaf {
                chunk_index: lo,
                b,
                single_chunk_root: false,
            });
        }
        return out.len() - 1;
    }
    let mid = lo + left_len(hi - lo);
    let left = push_subtree_inside(lo, mid, false, out);
    let right = push_subtree_inside(mid, hi, false, out);
    let parent = out.len();
    out.push(BlockSpec::Parent {
        is_root,
        left_source_back: Some(parent - left),
        right_source_back: Some(parent - right),
    });
    parent
}

fn fold_strip_blocks(
    lo: u64,
    hi: u64,
    sel: &[u64],
    is_root: bool,
    out: &mut Vec<BlockSpec>,
) -> Option<usize> {
    let cnt = sel.iter().filter(|&&c| c >= lo && c < hi).count();
    if cnt == 0 {
        return None;
    }
    if (cnt as u64) == hi - lo {
        return Some(push_subtree_inside(lo, hi, is_root, out));
    }
    let mid = lo + left_len(hi - lo);
    let left = fold_strip_blocks(lo, mid, sel, false, out);
    let right = fold_strip_blocks(mid, hi, sel, false, out);
    let parent = out.len();
    out.push(BlockSpec::Parent {
        is_root,
        left_source_back: left.map(|s| parent - s),
        right_source_back: right.map(|s| parent - s),
    });
    Some(parent)
}

fn strip_blocks_set(sel: &[u64], num_chunks: u64) -> Vec<BlockSpec> {
    let mut out = Vec::new();
    if num_chunks == 1 {
        for b in 0..16 {
            out.push(BlockSpec::Leaf {
                chunk_index: 0,
                b,
                single_chunk_root: true,
            });
        }
        return out;
    }
    let _ = fold_strip_blocks(0, num_chunks, sel, true, &mut out);
    out
}

#[derive(Clone, Copy)]
struct RowDescriptor {
    selectors: [bool; NUM_SELECTORS],
    mat_id: u32,
    noise_packed: i64,
    noise_packed_hi: [i64; 7],
    cv_or_tweak: u64,
    ab_id: u64,
    a_ids: [u64; 4],
    b_ids: [u64; 4],
    is_fold: bool,
    fold_slot: u8,
    fold_stripe: u8,
    msg_pair: u8,
    seg_reset: bool,
    sx_control: u64,
    rb_control: u64,
}

impl RowDescriptor {
    const fn padding() -> Self {
        Self {
            selectors: [false; NUM_SELECTORS],
            mat_id: 0,
            noise_packed: 0,
            noise_packed_hi: [0; 7],
            cv_or_tweak: 0,
            ab_id: 0,
            a_ids: [0; 4],
            b_ids: [0; 4],
            is_fold: false,
            fold_slot: 0,
            fold_stripe: 0,
            msg_pair: 0,
            seg_reset: false,
            sx_control: 0,
            rb_control: 0,
        }
    }
}

fn pack_control_prep_full(d: &RowDescriptor) -> u64 {
    let mut acc = 0u64;
    for (i, &sel) in d.selectors.iter().enumerate() {
        if sel {
            acc |= 1u64 << i;
        }
    }
    acc |= u64::from(d.mat_id) << NUM_SELECTORS;
    acc |= u64::from(d.is_fold) << FOLD_IS_FOLD_BIT;
    acc |= (u64::from(d.fold_slot) & 0xF) << FOLD_SLOT_BIT;
    acc |= (u64::from(d.fold_stripe) & 0x3F) << FOLD_STRIPE_BIT;
    acc |= (u64::from(d.msg_pair) & 0x7) << MSG_PAIR_BIT;
    acc |= u64::from(d.seg_reset) << SEG_RESET_BIT;
    acc
}

fn pack_tweak(counter_low: u32, counter_high: u16, block_len: u8, flags: u8) -> u64 {
    u64::from(counter_low)
        | (u64::from(counter_high) << 32)
        | (u64::from(flags) << 48)
        | ((u64::from(block_len) & 0x7F) << 56)
}

fn pack_ab_id(a_id: u64, b_id: u64) -> Result<u64, VerifyError> {
    let limit = 1u64 << MAT_ID_BITS;
    if a_id >= limit || b_id >= limit {
        return Err(VerifyError::InvalidShape);
    }
    Ok(a_id | (b_id << MAT_ID_BITS))
}

fn noised_chunk_id(id_base: u64, k: u64, src: &[Option<(u32, u32)>; 8]) -> u64 {
    for item in src {
        if let Some((lane, l)) = *item {
            return id_base + (u64::from(lane) * k + u64::from(l)) / 8;
        }
    }
    0
}

fn try_noised_id_bases(
    max_a_lane: u64,
    max_b_lane: u64,
    k: u64,
    tier: SetupTier,
) -> Result<(u64, u64), VerifyError> {
    let keys_for = |max_lane: u64| -> u64 {
        let bytes = (max_lane + 1) * k;
        match tier {
            SetupTier::Legacy => bytes.div_ceil(8),
            SetupTier::Hardened => bytes.div_ceil(CHUNK_LEN) * 128,
        }
    };
    let a_id_base = NOISED_CHUNK_ID_BASE;
    let b_id_base = a_id_base + keys_for(max_a_lane);
    let max_b_id = b_id_base + keys_for(max_b_lane);
    if max_b_id >= (1u64 << MAT_ID_BITS) {
        return Err(VerifyError::InvalidShape);
    }
    Ok((a_id_base, b_id_base))
}

fn pearl_random_hash(index: u64, seed: &[u8; 32], key: &[u8; 32], prepend: usize) -> [u8; 32] {
    let mut message = [0u8; 64];
    message[prepend * 4..prepend * 4 + 4].copy_from_slice(&((1 + index) as i32).to_le_bytes());
    message[32..64].copy_from_slice(seed);
    *blake3::Hasher::new_keyed(key)
        .update(&message)
        .finalize()
        .as_bytes()
}

fn byte_to_i6(b: u8) -> i8 {
    ((i32::from(b & 0x3F)) - 32) as i8
}

fn fill_uniform_row(seed: &[u8; 32], key: &[u8; 32], row_idx: u32, num_cols: u32) -> Vec<i8> {
    let start = u64::from(row_idx) * u64::from(num_cols);
    let end = start + u64::from(num_cols);
    let mut out = vec![0i8; num_cols as usize];
    for block in (start / 32)..end.div_ceil(32) {
        let hash = pearl_random_hash(block, seed, key, 0);
        let block_start = block * 32;
        let lo = start.saturating_sub(block_start).min(32) as usize;
        let hi = (end - block_start).min(32) as usize;
        for (k, &hbyte) in hash.iter().enumerate().take(hi).skip(lo) {
            out[(block_start + (k as u64) - start) as usize] = byte_to_i6(hbyte);
        }
    }
    out
}

struct NoiseSideCache<'a> {
    seed: &'static [u8; 32],
    key: &'a [u8; 32],
    k: u64,
    r: u32,
    limit: u64,
    row_idx: Option<u32>,
    row: Vec<i8>,
    perm_chunk: Option<u64>,
    perm_hash: [u8; 32],
}

impl<'a> NoiseSideCache<'a> {
    fn new(seed: &'static [u8; 32], key: &'a [u8; 32], k: u64, r: u32, limit: u64) -> Self {
        Self {
            seed,
            key,
            k,
            r,
            limit,
            row_idx: None,
            row: Vec::new(),
            perm_chunk: None,
            perm_hash: [0u8; 32],
        }
    }

    #[inline(always)]
    fn perm_pair(&mut self, j: u32) -> (u32, u32) {
        let chunk_idx = u64::from(j) / 8;
        let slot = (j as usize) % 8;
        if self.perm_chunk != Some(chunk_idx) {
            self.perm_hash = pearl_random_hash(chunk_idx, self.seed, self.key, 1);
            self.perm_chunk = Some(chunk_idx);
        }
        let hash = &self.perm_hash;
        let rnd = u32::from_le_bytes([
            hash[slot * 4],
            hash[slot * 4 + 1],
            hash[slot * 4 + 2],
            hash[slot * 4 + 3],
        ]);
        let mask = self.r - 1;
        let first = rnd & mask;
        let second = first ^ (1 + (((u64::from(mask) * u64::from(rnd)) >> 32) as u32));
        (first, second)
    }

    fn leaf_noise_pins(&mut self, chunk_index: u64, b: usize) -> [i64; 8] {
        let mut pins = [0i64; 8];
        for (s, pin_slot) in pins.iter_mut().enumerate() {
            let mut npp = 0i64;
            let mut pw = 1i64;
            for mm in 0..8u64 {
                let p = chunk_index * CHUNK_LEN + (b as u64) * 64 + (s as u64) * 8 + mm;
                let no: i8 = if p < self.limit {
                    let row_idx = (p / self.k) as u32;
                    let col_idx = (p % self.k) as u32;
                    if self.row_idx != Some(row_idx) {
                        self.row = fill_uniform_row(self.seed, self.key, row_idx, self.r);
                        self.row_idx = Some(row_idx);
                    }
                    let (pp, pm) = self.perm_pair(col_idx);
                    self.row[pp as usize].wrapping_sub(self.row[pm as usize])
                } else {
                    0
                };
                npp += i64::from(no) * pw;
                pw *= NOISE_PACKING_BASE;
            }
            *pin_slot = npp;
        }
        pins
    }
}

struct SegmentLayout {
    sweep_start: usize,
    store_start: usize,
    fold_start: usize,
    fold_end: usize,
}

/// Compute the witness-free 5-limb Goldilocks Layer-0 preprocessed program commitment
/// matching `ai_pow_zk::recursion::canonical_l0_program_commitment_vals` bit-for-bit.
pub(crate) fn canonical_l0_program_commitment(
    stmt: &VerifiedStatement,
    tier: SetupTier,
) -> Result<[Val; DIGEST_LENGTH], VerifyError> {
    let zk = &stmt.zk_params;
    let trace_len = stmt.trace_height;
    let k_u64 = u64::from(zk.k);
    let k = zk.k as usize;
    let r = zk.noise_rank as usize;
    let num_stripes = k / r;
    let h_tile = stmt.a_indices.len();
    let w_tile = stmt.b_indices.len();
    let rb = num_stripes > STRIPE_MAX;

    let (a_chunks, a_nc) =
        indexed_strips_chunk_set(&stmt.a_indices, k_u64, u64::from(zk.m) * k_u64);
    let (b_chunks, b_nc) =
        indexed_strips_chunk_set(&stmt.b_indices, k_u64, u64::from(zk.n) * k_u64);
    let ca0 = *a_chunks.first().ok_or(VerifyError::InvalidShape)?;
    let cb0 = *b_chunks.first().ok_or(VerifyError::InvalidShape)?;
    if !(ca0 * CHUNK_LEN).is_multiple_of(k_u64) || !(cb0 * CHUNK_LEN).is_multiple_of(k_u64) {
        return Err(VerifyError::InvalidShape);
    }
    let a_lane_base = (ca0 * CHUNK_LEN) / k_u64;
    let b_lane_base = (cb0 * CHUNK_LEN) / k_u64;
    let max_a_lane = u64::from(*stmt.a_indices.last().ok_or(VerifyError::InvalidShape)?)
        .checked_sub(a_lane_base)
        .ok_or(VerifyError::InvalidShape)?;
    let max_b_lane = u64::from(*stmt.b_indices.last().ok_or(VerifyError::InvalidShape)?)
        .checked_sub(b_lane_base)
        .ok_or(VerifyError::InvalidShape)?;
    let (a_id_base, b_id_base) = try_noised_id_bases(max_a_lane, max_b_lane, k_u64, tier)?;

    let a_blocks = strip_blocks_set(&a_chunks, a_nc);
    let b_blocks = strip_blocks_set(&b_chunks, b_nc);
    let na = 8 * a_blocks.len();
    let nb = 8 * b_blocks.len();
    let mh_end = na + nb;
    let sweep_start = mh_end + 3;
    let jpot_start = trace_len.checked_sub(8).ok_or(VerifyError::InvalidShape)?;

    let chunks = r.div_ceil(16).max(1);
    let n_sbj = w_tile / 2;
    let n_sb = (h_tile / 2) * n_sbj;
    let rb_per_stripe = n_sb * chunks + 1;
    let rb_region_end = sweep_start + num_stripes * rb_per_stripe;

    let mut segments = Vec::new();
    if !rb {
        let sweep_per_stripe = n_sb * chunks;
        let num_segments = num_stripes.div_ceil(STRIPE_MAX).max(1);
        let mut cursor = sweep_start;
        for g in 0..num_segments {
            let stripes_g = (num_stripes - g * STRIPE_MAX).min(STRIPE_MAX);
            let seg_sweep = cursor;
            let seg_store = seg_sweep + sweep_per_stripe * stripes_g;
            let seg_fold = seg_store + 4;
            let seg_fold_end = seg_fold + stripes_g;
            segments.push(SegmentLayout {
                sweep_start: seg_sweep,
                store_start: seg_store,
                fold_start: seg_fold,
                fold_end: seg_fold_end,
            });
            cursor = seg_fold_end;
        }
        if cursor > jpot_start {
            return Err(VerifyError::InvalidShape);
        }
    } else if rb_region_end > jpot_start {
        return Err(VerifyError::InvalidShape);
    }

    let mut values = Vec::with_capacity(trace_len * L0_PREP_WIDTH);
    let mut noise_cache_a = NoiseSideCache::new(
        &SEED_LABEL_A,
        &stmt.s_a,
        k_u64,
        zk.noise_rank,
        u64::from(zk.m) * k_u64,
    );
    let mut noise_cache_b = NoiseSideCache::new(
        &SEED_LABEL_B,
        &stmt.s_b,
        k_u64,
        zk.noise_rank,
        u64::from(zk.n) * k_u64,
    );

    for row_idx in 0..trace_len {
        let mut d = RowDescriptor::padding();

        if row_idx < mh_end {
            let side_a = row_idx < na;
            let offset = if side_a { row_idx } else { row_idx - na };
            let block = offset / 8;
            let j = offset % 8;
            let selector_idx = if side_a { 4 } else { 5 };
            let spec = if side_a {
                a_blocks[block]
            } else {
                b_blocks[block]
            };

            let (tweak_val, is_root) = match spec {
                BlockSpec::Leaf {
                    chunk_index,
                    b,
                    single_chunk_root,
                } => {
                    let mut flags = F_KEYED_HASH;
                    if b == 0 {
                        flags |= F_CHUNK_START;
                    }
                    if b == 15 {
                        flags |= F_CHUNK_END;
                    }
                    let root = single_chunk_root && b == 15;
                    if root {
                        flags |= F_ROOT;
                    }
                    (
                        pack_tweak(chunk_index as u32, (chunk_index >> 32) as u16, 64, flags),
                        root,
                    )
                }
                BlockSpec::Parent { is_root, .. } => {
                    let mut flags = F_KEYED_HASH | F_PARENT;
                    if is_root {
                        flags |= F_ROOT;
                    }
                    (pack_tweak(0, 0, 64, flags), is_root)
                }
            };
            d.cv_or_tweak = tweak_val;
            if j == 0 {
                d.selectors[8] = true; // IS_NEW_BLAKE
            }
            if j == 7 {
                d.selectors[9] = true; // IS_LAST_ROUND
                if is_root {
                    d.selectors[selector_idx] = true; // IS_HASH_A or IS_HASH_B
                }
            }

            match spec {
                BlockSpec::Leaf { chunk_index, b, .. } => {
                    if b > 0 && j == 1 {
                        d.selectors[7] = true; // IS_CV_IN
                        d.cv_or_tweak = (row_idx - 2) as u64;
                    }
                    if j == 0 && b == 0 {
                        d.selectors[13] = true; // IS_JOB_KEYED
                    }
                    if j == 0 {
                        d.selectors[10] = true; // IS_MSG_MAT
                        let cache = if side_a {
                            &mut noise_cache_a
                        } else {
                            &mut noise_cache_b
                        };
                        let pins = cache.leaf_noise_pins(chunk_index, b);
                        d.noise_packed = pins[0];
                        d.noise_packed_hi.copy_from_slice(&pins[1..8]);
                        let (base, c0) = if side_a {
                            (a_id_base, ca0)
                        } else {
                            (b_id_base, cb0)
                        };
                        d.mat_id = (base + (chunk_index - c0) * 128 + (b as u64) * 8) as u32;
                    }
                }
                BlockSpec::Parent {
                    left_source_back,
                    right_source_back,
                    ..
                } => {
                    if j == 0 {
                        d.selectors[13] = true; // IS_JOB_KEYED
                    }
                    if tier == SetupTier::Hardened {
                        let block_start = row_idx - j;
                        if j == 1 {
                            if let Some(back) = left_source_back {
                                d.selectors[12] = true; // IS_PARENT_CV
                                d.cv_or_tweak = (block_start - back * 8 + 7) as u64;
                            }
                        } else if j == 6 {
                            if let Some(back) = right_source_back {
                                d.selectors[12] = true; // IS_PARENT_CV
                                d.selectors[7] = true; // IS_CV_IN
                                d.cv_or_tweak = (block_start - back * 8 + 7) as u64;
                            }
                        }
                    }
                }
            }
        } else if row_idx == mh_end + 1 {
            d.selectors[2] = true; // IS_USE_JOB_KEY
        } else if row_idx == mh_end + 2 {
            d.selectors[3] = true; // IS_USE_COMMITMENT_HASH
        } else if row_idx >= jpot_start {
            let j = row_idx - jpot_start;
            d.cv_or_tweak = JACKPOT_TWEAK_PACKED;
            if j == 0 {
                d.selectors[8] = true; // IS_NEW_BLAKE
                d.selectors[11] = true; // IS_MSG_JACKPOT
            }
            if j == 7 {
                d.selectors[9] = true; // IS_LAST_ROUND
                d.selectors[6] = true; // IS_HASH_JACKPOT
            }
        } else if rb {
            if row_idx >= sweep_start && row_idx < rb_region_end {
                let local = row_idx - sweep_start;
                let stripe = local / rb_per_stripe;
                let within = local % rb_per_stripe;
                if within < n_sb * chunks {
                    let sb = within / chunks;
                    let chunk = within % chunks;
                    let sbi = sb / n_sbj;
                    let sbj = sb % n_sbj;
                    let is_reset = stripe == 0 && sb == 0 && chunk == 0;
                    fill_sweep_descriptor(
                        &mut d,
                        &stmt.a_indices,
                        &stmt.b_indices,
                        a_lane_base,
                        b_lane_base,
                        a_id_base,
                        b_id_base,
                        k_u64,
                        r,
                        stripe,
                        sbi,
                        sbj,
                        chunk,
                        chunks,
                        sb,
                        is_reset,
                        true,
                    )?;
                } else {
                    d.is_fold = true;
                    d.fold_slot = (stripe % 16) as u8;
                    d.fold_stripe = 0;
                }
            }
        } else if let Some(seg) = segments
            .iter()
            .find(|s| row_idx >= s.sweep_start && row_idx < s.fold_end)
        {
            if row_idx < seg.store_start {
                let per = num_stripes * chunks;
                let sweep_offset = row_idx - sweep_start;
                let subblock = sweep_offset / per;
                let within = sweep_offset % per;
                let step = within / chunks;
                let chunk = within % chunks;
                let sbi = subblock / n_sbj;
                let sbj = subblock % n_sbj;
                let sb = sbi * n_sbj + sbj;
                let is_reset = step == 0 && chunk == 0;
                fill_sweep_descriptor(
                    &mut d,
                    &stmt.a_indices,
                    &stmt.b_indices,
                    a_lane_base,
                    b_lane_base,
                    a_id_base,
                    b_id_base,
                    k_u64,
                    r,
                    step,
                    sbi,
                    sbj,
                    chunk,
                    chunks,
                    sb,
                    is_reset,
                    false,
                )?;
            } else if row_idx >= seg.fold_start {
                let offset = row_idx - seg.fold_start;
                d.is_fold = true;
                d.fold_slot = (offset % 16) as u8;
                d.fold_stripe = offset as u8;
            }
        }

        let control_prep = pack_control_prep_full(&d);
        let q_u64 = <Val as QuotientMap<u64>>::from_int;
        let q_i64 = <Val as QuotientMap<i64>>::from_int;
        values.extend_from_slice(&[
            q_u64(control_prep),
            q_i64(d.noise_packed),
            q_i64(d.noise_packed_hi[0]),
            q_i64(d.noise_packed_hi[1]),
            q_i64(d.noise_packed_hi[2]),
            q_i64(d.noise_packed_hi[3]),
            q_i64(d.noise_packed_hi[4]),
            q_i64(d.noise_packed_hi[5]),
            q_i64(d.noise_packed_hi[6]),
            q_u64(d.cv_or_tweak),
            q_u64(d.ab_id),
            q_u64(d.a_ids[0]),
            q_u64(d.a_ids[1]),
            q_u64(d.a_ids[2]),
            q_u64(d.a_ids[3]),
            q_u64(d.b_ids[0]),
            q_u64(d.b_ids[1]),
            q_u64(d.b_ids[2]),
            q_u64(d.b_ids[3]),
            q_u64(row_idx as u64),
            q_u64(d.sx_control),
            q_u64(d.rb_control),
        ]);
    }

    let degree_bits = trace_len.trailing_zeros() as usize;
    let log_blowup = if degree_bits >= 15 { 2usize } else { 4usize };
    if trace_len < SUBTREE_LEAVES
        || !trace_len.is_power_of_two()
        || degree_bits + log_blowup > Val::TWO_ADICITY
    {
        return Err(VerifyError::InvalidShape);
    }
    let num_cosets = 1usize << log_blowup;

    let matrix = RowMajorMatrix::new(values, L0_PREP_WIDTH);
    let dft = Radix2DitParallel::<Val>::default();
    let mut coeffs = Some(dft.idft_batch(matrix));
    let g_big = Val::two_adic_generator(degree_bits + log_blowup);

    // Stream one `trace_len x 22` coset at a time (reusing a single scratch buffer) into the
    // zero-tree-alloc streaming Merkle root, cutting peak RAM ~3x vs full LDE + MerkleTree.
    let coeffs_len = coeffs
        .as_ref()
        .ok_or(VerifyError::InvalidShape)?
        .values
        .len();
    let mut work = Some(RowMajorMatrix::new(
        vec![Val::ZERO; coeffs_len],
        L0_PREP_WIDTH,
    ));
    let mut coset_roots = Vec::with_capacity(num_cosets);

    for slot in 0..num_cosets {
        let coset_idx = reverse_bits_len(slot, log_blowup);
        let total_shift = g_big.exp_u64(coset_idx as u64) * Val::GENERATOR;
        let is_last = slot + 1 == num_cosets;
        let input = if is_last {
            work = None;
            coeffs.take().ok_or(VerifyError::InvalidShape)?
        } else {
            let mut buf = work.take().ok_or(VerifyError::InvalidShape)?;
            let src = coeffs.as_ref().ok_or(VerifyError::InvalidShape)?;
            buf.values.copy_from_slice(&src.values);
            buf
        };
        let coset_mat = dft.coset_dft_batch(input, total_shift).bit_reverse_rows();
        coset_roots.push(merkle_root_coset_22(&coset_mat.values)?);
        if !is_last {
            work = Some(coset_mat);
        }
    }

    let root_u64 = fold_digests_in_place(&mut coset_roots);
    let root: [Val; DIGEST_LENGTH] =
        core::array::from_fn(|i| <Val as QuotientMap<u64>>::from_int(root_u64[i]));
    Ok(root)
}

#[allow(clippy::too_many_arguments)]
fn fill_sweep_descriptor(
    d: &mut RowDescriptor,
    a_indices: &[u32],
    b_indices: &[u32],
    a_lane_base: u64,
    b_lane_base: u64,
    a_id_base: u64,
    b_id_base: u64,
    k: u64,
    r: usize,
    step: usize,
    sbi: usize,
    sbj: usize,
    chunk: usize,
    chunks: usize,
    sb: usize,
    is_reset: bool,
    rb: bool,
) -> Result<(), VerifyError> {
    let lo = step * r;
    let c0 = chunk * 16;
    let w = (r - c0).min(16);

    for jc in 0..4 {
        let mut src_a = [None; 8];
        let mut src_b = [None; 8];
        for m in 0..8 {
            let f = jc * 8 + m;
            let di = f / 16;
            let col = f % 16;
            if col < w {
                let a_lane = (u64::from(a_indices[sbi * 2 + di]) - a_lane_base) as u32;
                let b_lane = (u64::from(b_indices[sbj * 2 + di]) - b_lane_base) as u32;
                let l = (lo + c0 + col) as u32;
                src_a[m] = Some((a_lane, l));
                src_b[m] = Some((b_lane, l));
            }
        }
        d.a_ids[jc] = noised_chunk_id(a_id_base, k, &src_a);
        d.b_ids[jc] = noised_chunk_id(b_id_base, k, &src_b);
    }

    d.selectors[usize::from(!is_reset)] = true;
    d.ab_id = pack_ab_id(d.a_ids[0], d.b_ids[0])?;

    if rb {
        let ta_reset = step == 0 && chunk == 0;
        let tr_active = chunk == chunks - 1;
        let tr_reset = tr_active && sb == 0;
        d.rb_control = 1
            + if ta_reset { 2 } else { 0 }
            + 4 * sb as u64
            + if tr_active { 256 } else { 0 }
            + if tr_reset { 512 } else { 0 };
    } else if chunk == chunks - 1 {
        d.sx_control = 1 + 2 * step as u64;
    }
    Ok(())
}
