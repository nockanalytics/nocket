//! AI-PoW statement, Pearl aux inclusion (Bitcoin double-SHA256 Merkle proof),
//! difficulty/jackpot binding, MoE routing & multiplicity checks, and `(kappa, s_a, s_b)` derivation.

use alloc::vec;
use alloc::vec::Vec;

use sha2::{Digest as Sha2Digest, Sha256};

use crate::aipow::artifact::{
    bytes_to_u32_words, max_merkle_branch, max_routing_entries, u32_words_to_bytes,
    DecodedAiPowArtifact, PearlAuxInclusionProof, PearlMoeRoutingProof, ZkParams,
    AI_POW_MAX_TRACE_HEIGHT, PEARL_MAX_COINBASE_BYTES, PEARL_MAX_PATTERN_LEN,
    PEARL_MOE_MAX_EXPERTS, PEARL_STRIPE_MAX, PEARL_TRACE_BOUND,
};
use crate::bignum::{effective_jackpot_threshold, hash_le_target, shape_work_factor_for};
use crate::epoch::{ConsensusRules, SetupTier};
use crate::error::VerifyError;

const AUX_COMMITMENT_TAG: &[u8] = b"NOCKCHAIN-AI-POW-AUX";
const PEARL_HW_MIN: u64 = 32;
const PEARL_HW_MAX: u64 = 256;
const PEARL_WORKER_INPUT_MAX: u64 = 1 << 22;
const PEARL_MAX_DIM: u32 = 1 << 24;
const PEARL_MAX_PERIOD: u32 = 1 << 24;
const CHUNK_LEN: u64 = 1024;
const CHUNK_LEN_USIZE: usize = 1024;
const MIN_STARK_LEN: usize = 1 << 13;

const PEARL_V3_SEED_SALT_A: [u8; 32] = [
    0x82, 0x49, 0x40, 0x6c, 0xa0, 0xed, 0x15, 0x16, 0x96, 0x16, 0xf6, 0x92, 0xfc, 0xf0, 0x76, 0xf8,
    0x92, 0xdb, 0xdb, 0x2a, 0x70, 0x23, 0xb8, 0x52, 0xf0, 0xd4, 0x77, 0x19, 0xc3, 0x90, 0x01, 0x7b,
];

const PEARL_V3_SEED_SALT_B: [u8; 32] = [
    0x11, 0x30, 0x06, 0x32, 0xec, 0x63, 0x01, 0xca, 0x2b, 0xe2, 0xaf, 0x71, 0x8b, 0x3f, 0x4d, 0x4f,
    0x1a, 0xe9, 0xc6, 0x39, 0x88, 0xe8, 0xcc, 0x04, 0x48, 0x44, 0x30, 0x1d, 0x71, 0xb8, 0x9a, 0xa9,
];

#[derive(Clone, Copy, Debug)]
struct PearlPeriodicPattern {
    shape: [(u32, u32); 3],
}

impl PearlPeriodicPattern {
    fn decode(bytes: &[u8; 6]) -> Result<Self, VerifyError> {
        let mut min_stride = 1u32;
        let mut done = false;
        let mut shape = [(1u32, 1u32); 3];
        for idx in 0..3 {
            let factor = 1u32 + u32::from(bytes[2 * idx]);
            let length = 1u32 + u32::from(bytes[2 * idx + 1]);
            if length == 1 || done {
                if factor != 1 || length != 1 {
                    return Err(VerifyError::InvalidShape);
                }
                done = true;
                shape[idx] = (min_stride, 1);
            } else {
                if factor <= 1 && min_stride != 1 {
                    return Err(VerifyError::InvalidShape);
                }
                let period = min_stride
                    .checked_mul(factor)
                    .and_then(|v| v.checked_mul(length))
                    .ok_or(VerifyError::InvalidShape)?;
                if period > PEARL_MAX_PERIOD {
                    return Err(VerifyError::InvalidShape);
                }
                let stride = factor
                    .checked_mul(min_stride)
                    .ok_or(VerifyError::InvalidShape)?;
                shape[idx] = (stride, length);
                min_stride = period;
            }
        }
        Ok(Self { shape })
    }

    fn size(&self) -> Result<u32, VerifyError> {
        self.shape[0]
            .1
            .checked_mul(self.shape[1].1)
            .and_then(|v| v.checked_mul(self.shape[2].1))
            .ok_or(VerifyError::InvalidShape)
    }

    fn max_elem(&self) -> Result<u32, VerifyError> {
        let mut acc = 0u32;
        for &(stride, length) in &self.shape {
            let term = stride
                .checked_mul(length - 1)
                .ok_or(VerifyError::InvalidShape)?;
            acc = acc.checked_add(term).ok_or(VerifyError::InvalidShape)?;
        }
        Ok(acc)
    }

    fn offset_is_valid(&self, mut offset: u32) -> bool {
        for &(stride, length) in self.shape.iter().rev() {
            let Some(period) = stride.checked_mul(length) else {
                return false;
            };
            if period == 0 {
                return false;
            }
            offset %= period;
            if offset >= stride {
                return false;
            }
        }
        true
    }

    fn indices_with_offset_bounded(
        &self,
        offset: u32,
        max_len: usize,
    ) -> Result<Vec<u32>, VerifyError> {
        let mut result = vec![0u32];
        for &(stride, length) in &self.shape {
            let next_len = result
                .len()
                .checked_mul(length as usize)
                .ok_or(VerifyError::InvalidShape)?;
            if next_len > max_len {
                return Err(VerifyError::InvalidShape);
            }
            let mut next = Vec::with_capacity(next_len);
            for i in 0..length {
                let delta = i.checked_mul(stride).ok_or(VerifyError::InvalidShape)?;
                for &base in &result {
                    next.push(base.checked_add(delta).ok_or(VerifyError::InvalidShape)?);
                }
            }
            result = next;
        }
        for v in &mut result {
            *v = v.checked_add(offset).ok_or(VerifyError::InvalidShape)?;
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug)]
struct PearlMiningConfig {
    common_dim: u32,
    rank: u16,
    rows_pattern: PearlPeriodicPattern,
    cols_pattern: PearlPeriodicPattern,
    e: u16,
    top_k: u16,
    raw: [u8; 52],
}

impl PearlMiningConfig {
    fn decode(bytes: &[u8; 52]) -> Result<Self, VerifyError> {
        let common_dim = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let rank = u16::from_le_bytes([bytes[4], bytes[5]]);
        let mma_type = u16::from_le_bytes([bytes[6], bytes[7]]);
        if mma_type != 0 {
            return Err(VerifyError::InvalidShape);
        }
        let rows_pattern = PearlPeriodicPattern::decode(&[
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13],
        ])?;
        let cols_pattern = PearlPeriodicPattern::decode(&[
            bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
        ])?;
        let e = u16::from_le_bytes([bytes[20], bytes[21]]);
        let top_k = u16::from_le_bytes([bytes[22], bytes[23]]);
        if e == 0 && top_k != 0 {
            return Err(VerifyError::InvalidShape);
        }
        if bytes[24..52].iter().any(|&b| b != 0) {
            return Err(VerifyError::InvalidShape);
        }
        Ok(Self {
            common_dim,
            rank,
            rows_pattern,
            cols_pattern,
            e,
            top_k,
            raw: *bytes,
        })
    }
}

struct PearlPublicProofParams {
    header_raw: [u8; 76],
    nbits: u32,
    mining_config: PearlMiningConfig,
    hash_a: [u8; 32],
    hash_b: [u8; 32],
    hash_jackpot: [u8; 32],
    m: u32,
    n: u32,
    t_rows: u32,
    t_cols: u32,
}

impl PearlPublicProofParams {
    fn decode(
        header_raw: &[u8; 76],
        public_data: &[u8; 164],
        allow_moe: bool,
    ) -> Result<Self, VerifyError> {
        let nbits = u32::from_le_bytes([
            header_raw[72],
            header_raw[73],
            header_raw[74],
            header_raw[75],
        ]);
        let mut mc_bytes = [0u8; 52];
        mc_bytes.copy_from_slice(&public_data[0..52]);
        let mining_config = PearlMiningConfig::decode(&mc_bytes)?;
        if !allow_moe && mining_config.e != 0 {
            return Err(VerifyError::InvalidMoeRouting(
                "MoE mining_config in dense AIP1 statement",
            ));
        }
        let mut hash_a = [0u8; 32];
        hash_a.copy_from_slice(&public_data[52..84]);
        let mut hash_b = [0u8; 32];
        hash_b.copy_from_slice(&public_data[84..116]);
        let mut hash_jackpot = [0u8; 32];
        hash_jackpot.copy_from_slice(&public_data[116..148]);
        let m = u32::from_le_bytes([
            public_data[148],
            public_data[149],
            public_data[150],
            public_data[151],
        ]);
        let n = u32::from_le_bytes([
            public_data[152],
            public_data[153],
            public_data[154],
            public_data[155],
        ]);
        let t_rows = u32::from_le_bytes([
            public_data[156],
            public_data[157],
            public_data[158],
            public_data[159],
        ]);
        let t_cols = u32::from_le_bytes([
            public_data[160],
            public_data[161],
            public_data[162],
            public_data[163],
        ]);
        if !mining_config.rows_pattern.offset_is_valid(t_rows)
            || !mining_config.cols_pattern.offset_is_valid(t_cols)
        {
            return Err(VerifyError::InvalidShape);
        }
        Ok(Self {
            header_raw: *header_raw,
            nbits,
            mining_config,
            hash_a,
            hash_b,
            hash_jackpot,
            m,
            n,
            t_rows,
            t_cols,
        })
    }

    fn total_b_cols(&self) -> Result<u32, VerifyError> {
        if self.mining_config.e == 0 {
            Ok(self.n)
        } else {
            self.n
                .checked_mul(u32::from(self.mining_config.e))
                .ok_or(VerifyError::InvalidShape)
        }
    }

    fn envelope_check(&self, allow_moe: bool) -> Result<(u32, u32), VerifyError> {
        let mc = &self.mining_config;
        if mc.e != 0
            && (!allow_moe || mc.e > PEARL_MOE_MAX_EXPERTS || mc.top_k == 0 || mc.top_k >= mc.e)
        {
            return Err(VerifyError::InvalidMoeRouting("invalid MoE parameters"));
        }
        let r = u32::from(mc.rank);
        let k = mc.common_dim;
        if !r.is_power_of_two() || !(32..=1024).contains(&r) || !r.is_multiple_of(16) {
            return Err(VerifyError::InvalidShape);
        }
        let r64 = u64::from(r);
        let k64 = u64::from(k);
        if !(1024..=65_536).contains(&k)
            || !k.is_multiple_of(64)
            || k64 < 16 * r64
            || k64 > 4 * r64 * r64
        {
            return Err(VerifyError::InvalidShape);
        }
        let h = mc.rows_pattern.size()?;
        let w = mc.cols_pattern.size()?;
        let hw = u64::from(h) * u64::from(w);
        if h % 2 != 0 || w % 2 != 0 || !(PEARL_HW_MIN..=PEARL_HW_MAX).contains(&hw) {
            return Err(VerifyError::InvalidShape);
        }
        let dot = k64 - (k64 % r64);
        if dot % 8 != 0 {
            return Err(VerifyError::InvalidShape);
        }
        let total_b = self.total_b_cols()?;
        if self.m > PEARL_MAX_DIM || total_b > PEARL_MAX_DIM {
            return Err(VerifyError::InvalidShape);
        }
        if (u64::from(h) + u64::from(w)) * dot > PEARL_WORKER_INPUT_MAX {
            return Err(VerifyError::InvalidShape);
        }
        let max_row = self
            .t_rows
            .checked_add(mc.rows_pattern.max_elem()?)
            .ok_or(VerifyError::InvalidShape)?;
        let max_col = self
            .t_cols
            .checked_add(mc.cols_pattern.max_elem()?)
            .ok_or(VerifyError::InvalidShape)?;
        if max_row >= self.m || max_col >= self.n {
            return Err(VerifyError::InvalidShape);
        }
        Ok((h, w))
    }

    fn kappa(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&self.header_raw);
        h.update(&self.mining_config.raw);
        *h.finalize().as_bytes()
    }
}

/// Verified statement outputs consumed by Layer-0 canonical program construction and L2 verification.
pub(crate) struct VerifiedStatement {
    pub zk_params: ZkParams,
    pub trace_height: usize,
    pub sx_bound: bool,
    pub s_a: [u8; 32],
    pub s_b: [u8; 32],
    pub a_indices: Vec<u32>,
    pub b_indices: Vec<u32>,
}

/// Execute every statement, aux-inclusion, target/jackpot, MoE routing/multiplicity,
/// and certificate metadata cross-check in exact upstream consensus order.
pub(crate) fn verify_statement_and_metadata(
    artifact: &DecodedAiPowArtifact,
    rules: ConsensusRules,
    commit: &[u8; 32],
    target_le: &[u8; 32],
) -> Result<VerifiedStatement, VerifyError> {
    let tier = rules.setup;

    // 1. Admission limits on aux merkle branch and MoE routing length
    if artifact.aux_inclusion.merkle_branch.len() > max_merkle_branch(tier) {
        return Err(VerifyError::InvalidAuxInclusion(
            "merkle branch exceeds tier limit",
        ));
    }
    if let Some(moe) = &artifact.moe {
        if moe.routing_data.len() > max_routing_entries(tier) {
            return Err(VerifyError::InvalidMoeRouting(
                "routing_data exceeds tier limit",
            ));
        }
    }

    // 2. Trace height cap
    if artifact.certificate.trace_height > AI_POW_MAX_TRACE_HEIGHT {
        return Err(VerifyError::StatementBindingMismatch(
            "trace_height exceeds 2^19 consensus cap",
        ));
    }

    // 3. Aux inclusion + commit binding
    verify_pearl_aux_inclusion(
        &artifact.statement.block_header,
        &artifact.statement.expected_aux_commitment,
        &artifact.aux_inclusion,
        tier,
    )?;
    if artifact.statement.aux.commitment() != artifact.statement.expected_aux_commitment {
        return Err(VerifyError::InvalidAuxInclusion(
            "aux.commitment() does not match expected_aux_commitment",
        ));
    }
    if &artifact.statement.aux.nock_block_commitment != commit {
        return Err(VerifyError::CommitMismatch);
    }

    let is_moe = artifact.moe.is_some();
    let public = PearlPublicProofParams::decode(
        &artifact.statement.block_header,
        &artifact.statement.public_data,
        is_moe,
    )?;
    let (h, w) = public.envelope_check(is_moe)?;

    // 4. Difficulty / jackpot target binding
    let work_factor = shape_work_factor_for(
        h,
        w,
        public.mining_config.common_dim,
        u32::from(public.mining_config.rank),
    )?;
    // Upstream checks pearl_adjusted_target() for 256-bit overflow even though Nockchain target governs acceptance.
    let pearl_base_target = pearl_nbits_to_target_le(public.nbits);
    let _pearl_adjusted = effective_jackpot_threshold(&pearl_base_target, work_factor)?;
    let nock_adjusted = effective_jackpot_threshold(target_le, work_factor)?;
    if !hash_le_target(&public.hash_jackpot, &nock_adjusted) {
        return Err(VerifyError::JackpotAboveTarget);
    }

    // 5. Derive kappa, (s_a, s_b), opened indices, and expected found_idx
    let kappa = public.kappa();
    let (s_a, s_b, a_indices, b_indices, expected_zk_n, expected_found_idx) = match &artifact.moe {
        None => {
            let (s_a, s_b) =
                derive_dense_seeds(&kappa, &public.hash_a, &public.hash_b, public.m, public.n);
            let a_rows = public
                .mining_config
                .rows_pattern
                .indices_with_offset_bounded(public.t_rows, PEARL_MAX_PATTERN_LEN)?;
            let b_cols = public
                .mining_config
                .cols_pattern
                .indices_with_offset_bounded(public.t_cols, PEARL_MAX_PATTERN_LEN)?;
            let found_idx =
                if h == w && public.t_rows % h == 0 && public.t_cols % h == 0 && (public.n / h) > 0
                {
                    (public.t_rows / h)
                        .checked_mul(public.n / h)
                        .and_then(|v| v.checked_add(public.t_cols / h))
                        .unwrap_or(0)
                } else {
                    0
                };
            (s_a, s_b, a_rows, b_cols, public.n, found_idx)
        }
        Some(moe) => {
            if public.mining_config.e == 0 {
                return Err(VerifyError::InvalidMoeRouting(
                    "AIM1 artifact has dense mining_config (e == 0)",
                ));
            }
            verify_moe_routing(&public, moe, &kappa, rules)?;
            let b_cols_global = moe_expert_b_cols_global(&public, moe.expert_idx)?;
            let (s_a, s_b) = derive_moe_seeds(
                &kappa,
                &public.hash_a,
                &public.hash_b,
                public.m,
                public.n,
                moe,
            );
            (
                s_a,
                s_b,
                moe.outer_indices.clone(),
                b_cols_global,
                public.total_b_cols()?,
                0,
            )
        }
    };

    // 6. Validate certificate zk_params, found_idx, commitments, public_inputs, and trace_height
    let cert = &artifact.certificate;
    let zk = cert.zk_params;
    if zk.m != public.m
        || zk.k != public.mining_config.common_dim
        || zk.n != expected_zk_n
        || zk.noise_rank != u32::from(public.mining_config.rank)
        || zk.tile != h
        || zk.difficulty_bits != 0
    {
        return Err(VerifyError::StatementBindingMismatch(
            "certificate zk_params disagree with statement",
        ));
    }
    if zk.m == 0
        || zk.n == 0
        || !(1..=65_536).contains(&zk.k)
        || zk.noise_rank < 2
        || zk.noise_rank > zk.k
        || !zk.noise_rank.is_power_of_two()
        || !zk.k.is_multiple_of(zk.noise_rank)
        || (zk.k / zk.noise_rank) > PEARL_STRIPE_MAX
    {
        return Err(VerifyError::InvalidShape);
    }
    if cert.found_idx != expected_found_idx {
        return Err(VerifyError::StatementBindingMismatch(
            "certificate found_idx mismatch",
        ));
    }
    if cert.commitments.h_a_chunk != public.hash_a || cert.commitments.h_b_chunk != public.hash_b {
        return Err(VerifyError::StatementBindingMismatch(
            "certificate commitments disagree with statement hash_a/hash_b",
        ));
    }

    let pis = &cert.public_inputs;
    if pis.hash_a != bytes_to_u32_words(&public.hash_a)
        || pis.hash_b != bytes_to_u32_words(&public.hash_b)
        || pis.job_key != bytes_to_u32_words(&kappa)
        || pis.commitment_hash != bytes_to_u32_words(&s_a)
        || pis.hash_jackpot != bytes_to_u32_words(&public.hash_jackpot)
    {
        return Err(VerifyError::StatementBindingMismatch(
            "CompositePublicInputs disagree with statement commitments",
        ));
    }

    // Native jackpot check under Hardened (including ConsensusBatch)
    if tier == SetupTier::Hardened {
        let recomputed = pearl_jackpot_hash(&pis.jackpot, &s_a);
        if recomputed != u32_words_to_bytes(&pis.hash_jackpot) {
            return Err(VerifyError::StatementBindingMismatch(
                "native pearl_jackpot_hash disagrees with pis.hash_jackpot",
            ));
        }
    }

    validate_strip_indices(&a_indices, zk.m)?;
    validate_strip_indices(&b_indices, zk.n)?;
    let expected_trace_height = compute_expected_trace_height(&zk, &a_indices, &b_indices)?;
    if expected_trace_height > PEARL_TRACE_BOUND || cert.trace_height != expected_trace_height {
        return Err(VerifyError::StatementBindingMismatch(
            "certificate trace_height does not match canonical schedule",
        ));
    }

    let num_stripes = (zk.k / zk.noise_rank) as usize;
    let sx_bound = num_stripes <= crate::aipow::artifact::STRIPE_MAX;

    Ok(VerifiedStatement {
        zk_params: zk,
        trace_height: expected_trace_height,
        sx_bound,
        s_a,
        s_b,
        a_indices,
        b_indices,
    })
}

fn matrix_commitment(bytes: &[u8], kappa: &[u8; 32]) -> [u8; 32] {
    let padded_len = bytes.len().div_ceil(CHUNK_LEN_USIZE) * CHUNK_LEN_USIZE;
    let mut hasher = blake3::Hasher::new_keyed(kappa);
    hasher.update(bytes);
    let rem = padded_len - bytes.len();
    if rem > 0 {
        let zeros = [0u8; CHUNK_LEN_USIZE];
        hasher.update(&zeros[..rem]);
    }
    *hasher.finalize().as_bytes()
}

fn bind_root(salt: &[u8; 32], root: &[u8; 32], dim: u32) -> [u8; 32] {
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(root);
    msg[32..36].copy_from_slice(&dim.to_le_bytes());
    *blake3::Hasher::new_keyed(salt)
        .update(&msg)
        .finalize()
        .as_bytes()
}

fn blake3_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(a);
    h.update(b);
    *h.finalize().as_bytes()
}

fn derive_dense_seeds(
    kappa: &[u8; 32],
    h_a: &[u8; 32],
    h_b: &[u8; 32],
    m: u32,
    n: u32,
) -> ([u8; 32], [u8; 32]) {
    let a_bound = bind_root(&PEARL_V3_SEED_SALT_A, h_a, m);
    let b_bound = bind_root(&PEARL_V3_SEED_SALT_B, h_b, n);
    let s_b = blake3_pair(kappa, &b_bound);
    let s_a = blake3_pair(&s_b, &a_bound);
    (s_a, s_b)
}

fn derive_moe_seeds(
    kappa: &[u8; 32],
    h_a: &[u8; 32],
    h_b: &[u8; 32],
    m: u32,
    n_e: u32,
    moe: &PearlMoeRoutingProof,
) -> ([u8; 32], [u8; 32]) {
    let mut offsets_le = Vec::with_capacity(moe.routing_offsets.len() * 4);
    for &v in &moe.routing_offsets {
        offsets_le.extend_from_slice(&v.to_le_bytes());
    }
    let hash_offsets = matrix_commitment(&offsets_le, kappa);
    let hash_routing_combined = blake3_pair(&moe.hash_routing, &hash_offsets);
    let a_bound = bind_root(&PEARL_V3_SEED_SALT_A, h_a, m);
    let hash_activations = blake3_pair(&a_bound, &hash_routing_combined);
    let b_bound = bind_root(&PEARL_V3_SEED_SALT_B, h_b, n_e);
    let s_b = blake3_pair(kappa, &b_bound);
    let s_a = blake3_pair(&s_b, &hash_activations);
    (s_a, s_b)
}

fn pearl_jackpot_hash(jackpot_words: &[u32; 16], s_a: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    for (i, &w) in jackpot_words.iter().enumerate() {
        buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    *blake3::Hasher::new_keyed(s_a)
        .update(&buf)
        .finalize()
        .as_bytes()
}

fn verify_moe_routing(
    public: &PearlPublicProofParams,
    moe: &PearlMoeRoutingProof,
    kappa: &[u8; 32],
    rules: ConsensusRules,
) -> Result<(), VerifyError> {
    let e = usize::from(public.mining_config.e);
    let top_k = usize::from(public.mining_config.top_k);
    if moe.routing_offsets.len() != e || usize::from(moe.expert_idx) >= e {
        return Err(VerifyError::InvalidMoeRouting(
            "routing_offsets length or expert_idx invalid",
        ));
    }
    let numel = u64::from(public.m)
        .checked_mul(top_k as u64)
        .ok_or(VerifyError::InvalidMoeRouting("numel overflow"))?;
    if numel > max_routing_entries(rules.setup) as u64 || moe.routing_data.len() as u64 != numel {
        return Err(VerifyError::InvalidMoeRouting(
            "routing_data length mismatch",
        ));
    }
    if moe.routing_data.iter().any(|&tok| tok >= public.m) {
        return Err(VerifyError::InvalidMoeRouting("routing token >= m"));
    }
    if moe.routing_offsets.windows(2).any(|w| w[0] > w[1]) {
        return Err(VerifyError::InvalidMoeRouting(
            "routing_offsets not non-decreasing",
        ));
    }
    if moe.routing_offsets.last().copied().map(u64::from) != Some(numel) {
        return Err(VerifyError::InvalidMoeRouting(
            "routing_offsets final entry != numel",
        ));
    }

    let mut prev = 0usize;
    for &end_u32 in &moe.routing_offsets {
        let end = end_u32 as usize;
        if end < prev || end > moe.routing_data.len() {
            return Err(VerifyError::InvalidMoeRouting("routing span out of bounds"));
        }
        let span = end - prev;
        if span > public.m as usize {
            return Err(VerifyError::InvalidMoeRouting("expert span > m"));
        }
        if moe.routing_data[prev..end].windows(2).any(|w| w[0] >= w[1]) {
            return Err(VerifyError::InvalidMoeRouting(
                "expert routing slice not strictly increasing",
            ));
        }
        prev = end;
    }

    let mut routing_le = Vec::with_capacity(moe.routing_data.len() * 4);
    for &v in &moe.routing_data {
        routing_le.extend_from_slice(&v.to_le_bytes());
    }
    if matrix_commitment(&routing_le, kappa) != moe.hash_routing {
        return Err(VerifyError::InvalidMoeRouting(
            "routing_data commitment != hash_routing",
        ));
    }

    let inner = public
        .mining_config
        .rows_pattern
        .indices_with_offset_bounded(public.t_rows, PEARL_MAX_PATTERN_LEN)?;
    if moe.outer_indices.len() != inner.len() {
        return Err(VerifyError::InvalidMoeRouting(
            "outer_indices length != rows_pattern size",
        ));
    }
    if moe.outer_indices.windows(2).any(|w| w[0] >= w[1]) {
        return Err(VerifyError::InvalidMoeRouting(
            "outer_indices not strictly increasing",
        ));
    }
    let expert_start = if moe.expert_idx == 0 {
        0u32
    } else {
        moe.routing_offsets[usize::from(moe.expert_idx) - 1]
    };
    let expert_end = moe.routing_offsets[usize::from(moe.expert_idx)];
    for (&outer, &inner_u) in moe.outer_indices.iter().zip(inner.iter()) {
        let pos = expert_start
            .checked_add(inner_u)
            .ok_or(VerifyError::InvalidMoeRouting(
                "expert_start + inner overflow",
            ))?;
        if pos >= expert_end || moe.routing_data[pos as usize] != outer {
            return Err(VerifyError::InvalidMoeRouting(
                "outer_indices does not match gathered routing_data",
            ));
        }
    }

    if rules.moe_multiplicity {
        let mut counts = vec![0usize; public.m as usize];
        for &tok in &moe.routing_data {
            counts[tok as usize] += 1;
        }
        if counts.into_iter().any(|c| c != top_k) {
            return Err(VerifyError::InvalidMoeRouting(
                "ConsensusBatch token multiplicity != top_k",
            ));
        }
    }

    Ok(())
}

fn moe_expert_b_cols_global(
    public: &PearlPublicProofParams,
    expert_idx: u16,
) -> Result<Vec<u32>, VerifyError> {
    let e = public.mining_config.e;
    if e == 0 || expert_idx >= e {
        return Err(VerifyError::InvalidMoeRouting("invalid expert_idx"));
    }
    let inner_cols = public
        .mining_config
        .cols_pattern
        .indices_with_offset_bounded(public.t_cols, PEARL_MAX_PATTERN_LEN)?;
    let expert_offset = u32::from(expert_idx)
        .checked_mul(public.n)
        .ok_or(VerifyError::InvalidMoeRouting("expert_offset overflow"))?;
    let mut out = Vec::with_capacity(inner_cols.len());
    for local in inner_cols {
        if local >= public.n {
            return Err(VerifyError::InvalidMoeRouting("local B col >= n_e"));
        }
        out.push(
            local
                .checked_add(expert_offset)
                .ok_or(VerifyError::InvalidMoeRouting("global B col overflow"))?,
        );
    }
    Ok(out)
}

fn pearl_nbits_to_target_le(nbits: u32) -> [u8; 32] {
    let exponent = (nbits >> 24) as usize;
    let mantissa = nbits & 0x00ff_ffff;
    if exponent == 0 || mantissa == 0 || (mantissa & 0x0080_0000) != 0 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    if exponent <= 3 {
        let shifted = mantissa >> (8 * (3 - exponent));
        out[0..4].copy_from_slice(&shifted.to_le_bytes());
    } else {
        let offset = exponent - 3;
        let bytes = mantissa.to_le_bytes();
        for (i, &b) in bytes.iter().take(3).enumerate() {
            if offset + i < 32 {
                out[offset + i] = b;
            }
        }
    }
    out
}

fn verify_pearl_aux_inclusion(
    header_raw: &[u8; 76],
    expected_aux_commitment: &[u8; 32],
    proof: &PearlAuxInclusionProof,
    tier: SetupTier,
) -> Result<(), VerifyError> {
    if proof.coinbase_tx.is_empty() || proof.coinbase_tx.len() > PEARL_MAX_COINBASE_BYTES {
        return Err(VerifyError::InvalidAuxInclusion(
            "coinbase_tx length out of bounds",
        ));
    }
    if proof.merkle_branch.len() > max_merkle_branch(tier) {
        return Err(VerifyError::InvalidAuxInclusion(
            "merkle_branch exceeds tier cap",
        ));
    }

    let (txid_committed, coinbase_script) = parse_bitcoin_coinbase(&proof.coinbase_tx)?;
    if tier == SetupTier::Hardened && txid_committed.as_slice() != proof.coinbase_tx.as_slice() {
        return Err(VerifyError::InvalidAuxInclusion(
            "non-canonical SegWit coinbase tx rejected under Hardened",
        ));
    }

    // Unique NOCKCHAIN-AI-POW-AUX marker + 32-byte commitment in coinbase script
    let mut match_pos: Option<usize> = None;
    for (idx, win) in coinbase_script
        .windows(AUX_COMMITMENT_TAG.len())
        .enumerate()
    {
        if win == AUX_COMMITMENT_TAG {
            if match_pos.is_some() {
                return Err(VerifyError::InvalidAuxInclusion(
                    "duplicate NOCKCHAIN-AI-POW-AUX tag in coinbase",
                ));
            }
            match_pos = Some(idx);
        }
    }
    let pos = match_pos.ok_or(VerifyError::InvalidAuxInclusion(
        "missing NOCKCHAIN-AI-POW-AUX tag in coinbase",
    ))?;
    let comm_start = pos + AUX_COMMITMENT_TAG.len();
    let comm_end = comm_start + 32;
    if comm_end > coinbase_script.len()
        || &coinbase_script[comm_start..comm_end] != expected_aux_commitment
    {
        return Err(VerifyError::InvalidAuxInclusion(
            "coinbase aux commitment mismatch",
        ));
    }

    // Double-SHA256 Merkle branch to wire header merkle_root (bytes 36..68, already unreversed)
    let mut root = double_sha256(&txid_committed);
    for sibling in &proof.merkle_branch {
        let mut pair = [0u8; 64];
        pair[0..32].copy_from_slice(&root);
        pair[32..64].copy_from_slice(sibling);
        root = double_sha256(&pair);
    }
    if root != header_raw[36..68] {
        return Err(VerifyError::InvalidAuxInclusion(
            "Merkle branch does not match Pearl block_header merkle_root",
        ));
    }
    Ok(())
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

fn take_tx<'a>(
    tx: &'a [u8],
    off: &mut usize,
    len: usize,
    label: &'static str,
) -> Result<&'a [u8], VerifyError> {
    let end = off
        .checked_add(len)
        .ok_or(VerifyError::InvalidAuxInclusion(label))?;
    if end > tx.len() {
        return Err(VerifyError::InvalidAuxInclusion(label));
    }
    let slice = &tx[*off..end];
    *off = end;
    Ok(slice)
}

fn read_compact_size(tx: &[u8], off: &mut usize) -> Result<u64, VerifyError> {
    let first = take_tx(tx, off, 1, "truncated CompactSize")?[0];
    match first {
        0..=0xfc => Ok(u64::from(first)),
        0xfd => {
            let s = take_tx(tx, off, 2, "truncated CompactSize u16")?;
            let v = u16::from_le_bytes([s[0], s[1]]);
            if v < 0xfd {
                return Err(VerifyError::InvalidAuxInclusion(
                    "non-canonical CompactSize",
                ));
            }
            Ok(u64::from(v))
        }
        0xfe => {
            let s = take_tx(tx, off, 4, "truncated CompactSize u32")?;
            let v = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
            if v <= 0xffff {
                return Err(VerifyError::InvalidAuxInclusion(
                    "non-canonical CompactSize",
                ));
            }
            Ok(u64::from(v))
        }
        0xff => {
            let s = take_tx(tx, off, 8, "truncated CompactSize u64")?;
            let v = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            if v <= 0xffff_ffff {
                return Err(VerifyError::InvalidAuxInclusion(
                    "non-canonical CompactSize",
                ));
            }
            Ok(v)
        }
    }
}

fn parse_bitcoin_coinbase(tx: &[u8]) -> Result<(Vec<u8>, Vec<u8>), VerifyError> {
    let mut off = 0usize;
    let version = take_tx(tx, &mut off, 4, "coinbase tx too short")?;
    let mut committed = Vec::with_capacity(tx.len());
    committed.extend_from_slice(version);

    let segwit = if tx.get(off) == Some(&0x00) {
        if tx.get(off + 1) != Some(&0x01) {
            return Err(VerifyError::InvalidAuxInclusion("invalid SegWit flag"));
        }
        off += 2;
        true
    } else {
        false
    };

    let committed_start = off;
    let input_count = read_compact_size(tx, &mut off)?;
    if input_count != 1 {
        return Err(VerifyError::InvalidAuxInclusion(
            "coinbase tx must have exactly 1 input",
        ));
    }
    let prevout = take_tx(tx, &mut off, 36, "truncated coinbase prevout")?;
    if prevout[..32].iter().any(|&b| b != 0) || prevout[32..36] != [0xff, 0xff, 0xff, 0xff] {
        return Err(VerifyError::InvalidAuxInclusion("non-coinbase prevout"));
    }

    let script_len = usize::try_from(read_compact_size(tx, &mut off)?)
        .map_err(|_| VerifyError::InvalidAuxInclusion("script_len overflow"))?;
    let coinbase_script = take_tx(tx, &mut off, script_len, "truncated coinbase script")?.to_vec();
    let _sequence = take_tx(tx, &mut off, 4, "truncated coinbase sequence")?;

    let output_count = read_compact_size(tx, &mut off)?;
    if output_count == 0 {
        return Err(VerifyError::InvalidAuxInclusion(
            "coinbase tx must have >= 1 output",
        ));
    }
    for _ in 0..output_count {
        let _value = take_tx(tx, &mut off, 8, "truncated output value")?;
        let pk_len = usize::try_from(read_compact_size(tx, &mut off)?)
            .map_err(|_| VerifyError::InvalidAuxInclusion("output script_len overflow"))?;
        let _pk_script = take_tx(tx, &mut off, pk_len, "truncated output script")?;
    }

    committed.extend_from_slice(&tx[committed_start..off]);

    if segwit {
        let item_count = read_compact_size(tx, &mut off)?;
        for _ in 0..item_count {
            let item_len = usize::try_from(read_compact_size(tx, &mut off)?)
                .map_err(|_| VerifyError::InvalidAuxInclusion("witness item_len overflow"))?;
            let _item = take_tx(tx, &mut off, item_len, "truncated witness item")?;
        }
    }

    let locktime = take_tx(tx, &mut off, 4, "coinbase tx locktime/length mismatch")?;
    if off != tx.len() {
        return Err(VerifyError::InvalidAuxInclusion(
            "coinbase tx trailing bytes",
        ));
    }
    committed.extend_from_slice(locktime);
    Ok((committed, coinbase_script))
}

fn validate_strip_indices(indices: &[u32], dim: u32) -> Result<(), VerifyError> {
    let Some(&last) = indices.last() else {
        return Err(VerifyError::InvalidShape);
    };
    if indices.windows(2).any(|w| w[0] >= w[1]) || last >= dim {
        return Err(VerifyError::InvalidShape);
    }
    Ok(())
}

pub(crate) fn left_len(n: u64) -> u64 {
    let mut l = 1u64;
    while (l << 1) < n {
        l <<= 1;
    }
    l
}

pub(crate) fn indexed_strips_chunk_set(
    indices: &[u32],
    k: u64,
    total_bytes: u64,
) -> (Vec<u64>, u64) {
    let padded = (total_bytes.div_ceil(CHUNK_LEN) * CHUNK_LEN).max(CHUNK_LEN);
    let num_chunks = padded / CHUNK_LEN;
    let mut chunks = Vec::new();
    for &idx in indices {
        let lo = u64::from(idx) * k;
        let hi = lo + k;
        let c_lo = lo / CHUNK_LEN;
        let c_hi = hi.div_ceil(CHUNK_LEN).min(num_chunks).max(c_lo + 1);
        for c in c_lo..c_hi {
            chunks.push(c);
        }
    }
    chunks.sort_unstable();
    chunks.dedup();
    (chunks, num_chunks)
}

fn count_strip_blocks(lo: u64, hi: u64, sel: &[u64]) -> usize {
    let cnt = sel.iter().filter(|&&c| c >= lo && c < hi).count();
    if cnt == 0 {
        return 0;
    }
    if (cnt as u64) == hi - lo {
        return 16 * cnt + (cnt - 1);
    }
    let mid = lo + left_len(hi - lo);
    count_strip_blocks(lo, mid, sel) + count_strip_blocks(mid, hi, sel) + 1
}

fn strip_opening_rows_set(sel: &[u64], num_chunks: u64) -> usize {
    let blocks = if num_chunks == 1 {
        16
    } else {
        count_strip_blocks(0, num_chunks, sel)
    };
    8 * blocks
}

fn compute_expected_trace_height(
    zk: &ZkParams,
    a_indices: &[u32],
    b_indices: &[u32],
) -> Result<usize, VerifyError> {
    let m = u64::from(zk.m);
    let n = u64::from(zk.n);
    let k_u64 = u64::from(zk.k);
    let k = zk.k as usize;
    let r = zk.noise_rank as usize;
    let (a_chunks, a_nc) = indexed_strips_chunk_set(a_indices, k_u64, m * k_u64);
    let (b_chunks, b_nc) = indexed_strips_chunk_set(b_indices, k_u64, n * k_u64);
    let mhash_a = strip_opening_rows_set(&a_chunks, a_nc);
    let mhash_b = strip_opening_rows_set(&b_chunks, b_nc);
    let num_stripes = k / r;
    let h = a_indices.len();
    let w = b_indices.len();
    let sweep = (h / 2) * (w / 2) * num_stripes * r.div_ceil(16);
    let store = ((h + w) * k) / 8 + 1;
    let fixed = 27 + num_stripes;
    let total = mhash_a + mhash_b + sweep + store + fixed;
    Ok(total.next_power_of_two().max(MIN_STARK_LEN))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_strips_chunk_set_handles_u64_matrix_offsets_above_u32_max() {
        // Guards against 32-bit `usize` wrap-around on wasm32 when `m * k > u32::MAX`.
        let k = 65_536u64;
        let total_bytes = 131_072u64 * k; // 8 GiB > u32::MAX
        let (chunks, num_chunks) = indexed_strips_chunk_set(&[65_536, 131_071], k, total_bytes);
        assert_eq!(num_chunks, total_bytes / CHUNK_LEN);
        assert_eq!(chunks.first().copied(), Some((65_536u64 * k) / CHUNK_LEN));
        assert_eq!(chunks.last().copied(), Some(num_chunks - 1));
    }

    #[test]
    fn parse_bitcoin_coinbase_rejects_u32_max_script_len_without_overflow() {
        // Guards against 32-bit `usize` addition wrap-around on wasm32 (`off + u32::MAX`).
        let mut tx = Vec::new();
        tx.extend_from_slice(&1u32.to_le_bytes()); // version
        tx.push(1); // input_count = 1
        tx.extend_from_slice(&[0u8; 32]); // coinbase prevout hash
        tx.extend_from_slice(&[0xff; 4]); // coinbase prevout index
        tx.push(0xfe); // CompactSize u32
        tx.extend_from_slice(&u32::MAX.to_le_bytes()); // script_len = 0xffff_ffff
        tx.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            parse_bitcoin_coinbase(&tx),
            Err(VerifyError::InvalidAuxInclusion(_))
        ));
    }
}
