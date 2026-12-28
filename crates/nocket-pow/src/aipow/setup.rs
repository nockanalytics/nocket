//! Static embedded 28-key `ctx-v4` AI-PoW verifier setup table.
//!
//! All 28 unmodified upstream `ctx-v4-*.bin` files (36,796 bytes total) are embedded as a
//! pure static slice (`CTX_V4_TABLE`) with zero lazy global state and zero hashmap.
//! Every decoded context is authenticated by `validate_setup_binding()`, and the complete
//! 28-key table is pinned to both upstream BLAKE3 table fingerprints (`TABLE_DIGEST_DOMAIN_V0`
//! and `TABLE_DIGEST_DOMAIN_V1`).

use alloc::sync::Arc;
use alloc::vec::Vec;

use p3_circuit::ops::NpoTypeId;
use p3_circuit_prover::config::GoldilocksBlake3Config;
use p3_circuit_prover::{
    common_preprocessed_binding_eq, CircuitProverData, GoldilocksBlake3BatchStarkProofMetadata,
    GoldilocksBlake3FriShape, TablePacking,
};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use serde::{Deserialize, Deserializer, Serialize};

use crate::epoch::SetupTier;
use crate::error::VerifyError;
use crate::tip5::{permute_5round, DIGEST_LENGTH, RATE, STATE_SIZE};

pub(crate) type Val = Goldilocks;
pub(crate) type VerifierKeyDigest = [Val; DIGEST_LENGTH];

pub(crate) const COMPACT_BATCH_VERIFIER_KEY_DIGEST_BYTES: usize = DIGEST_LENGTH * 8;
const COMPACT_BATCH_L2_ALU_LANES: usize = 8;
const COMPACT_BATCH_L2_HORNER_PACK_K: usize = 5;
const COMPACT_BATCH_L2_RECOMPOSE_LANES: usize = 2;
const COMPACT_BATCH_L2_LOG_BLOWUP: usize = 5;
const COMPACT_BATCH_L2_NUM_QUERIES: usize = 12;
const COMPACT_BATCH_L2_CAP_HEIGHT: usize = 4;
const COMPACT_BATCH_L2_LOG_FINAL_POLY_LEN: usize = 2;
const COMPACT_BATCH_L2_MAX_LOG_ARITY: usize = 3;

const TABLE_DIGEST_DOMAIN_V0: &[u8] = b"ai-pow-v0-verifier-setup-table-digest\0";
const TABLE_DIGEST_DOMAIN_V1: &[u8] = b"ai-pow-v1-verifier-setup-table-digest\0";
const VERIFIER_KEY_DIGEST_DOMAIN: &[u8] = b"ai-pow-compact-batch-blake3-v1";

/// Upstream committed BLAKE3 digest of the 14 Legacy verifier setup keys (`ai-pow-jets/src/table_digest.rs`).
pub const AI_POW_V0_VERIFIER_SETUP_TABLE_DIGEST: [u8; 32] = [
    0x57, 0xfb, 0x17, 0x3a, 0xd5, 0xc7, 0x0c, 0x63, 0x82, 0xaa, 0xb7, 0xdd, 0x84, 0xdd, 0x0b, 0xf0,
    0xf6, 0x69, 0x12, 0xe8, 0x47, 0x2b, 0xa4, 0x29, 0xb2, 0xd3, 0x24, 0x39, 0x81, 0xce, 0x46, 0xd7,
];

/// Upstream committed BLAKE3 digest of all 28 Legacy+Hardened verifier setup keys.
pub const AI_POW_V1_VERIFIER_SETUP_TABLE_DIGEST: [u8; 32] = [
    0x86, 0xb3, 0x9d, 0x69, 0xb0, 0x36, 0xbe, 0x80, 0xf2, 0x28, 0x32, 0x5b, 0xc0, 0xba, 0x4c, 0xd7,
    0x3e, 0xa3, 0xa3, 0xcc, 0xc6, 0x6e, 0xa8, 0x0f, 0xbc, 0x25, 0x86, 0x14, 0xe1, 0x41, 0xba, 0xb6,
];

/// Pure static table of all 28 unmodified upstream `ctx-v4-*.bin` files (36,796 bytes raw).
const CTX_V4_TABLE: &[(SetupTier, usize, bool, &[u8]); 28] = &[
    (
        SetupTier::Legacy,
        1 << 13,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p13-rb-93761c9101c87b5f.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 13,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p13-sx-93761c9101c87b5f.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 14,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p14-rb-93761c9101c87b5f.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 14,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p14-sx-93761c9101c87b5f.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 15,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p15-rb-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 15,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p15-sx-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 16,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p16-rb-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 16,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p16-sx-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 17,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p17-rb-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 17,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p17-sx-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 18,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p18-rb-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 18,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p18-sx-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 19,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p19-rb-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Legacy,
        1 << 19,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Legacy-2p19-sx-7273b9760a44e1f7.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 13,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p13-rb-b132d793381df664.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 13,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p13-sx-4c8be3f6c443d739.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 14,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p14-rb-6dc4e1f7f04639b1.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 14,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p14-sx-653f2c7a5f32ad8d.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 15,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p15-rb-a235bbf63d180ebc.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 15,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p15-sx-b64adbfdead563a5.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 16,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p16-rb-93ee9c822bad61c8.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 16,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p16-sx-b19c4b842deca16a.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 17,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p17-rb-d901a2c6cdc3ec30.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 17,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p17-sx-f646a35f6666d5e1.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 18,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p18-rb-09bf6f9f8ba58966.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 18,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p18-sx-710f5b573cb91d64.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 19,
        false,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p19-rb-6ee087d5af0df925.bin"),
    ),
    (
        SetupTier::Hardened,
        1 << 19,
        true,
        include_bytes!("../../data/ctx-v4/ctx-v4-Hardened-2p19-sx-8502536d50c82870.bin"),
    ),
];

/// Wire enum matching upstream `ai_pow_zk::proof_rules::ProofRules` (`Legacy = 0`, `Hardened = 1`)
/// solely for decoding the unmodified `ctx-v4-*.bin` bincode files.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
enum WireSetupTier {
    Legacy,
    Hardened,
}

impl From<WireSetupTier> for SetupTier {
    fn from(w: WireSetupTier) -> Self {
        match w {
            WireSetupTier::Legacy => Self::Legacy,
            WireSetupTier::Hardened => Self::Hardened,
        }
    }
}

#[derive(Serialize)]
struct CompactRecursionProfile {
    l1_log_blowup: usize,
    l1_num_queries: usize,
    l1_cap_height: usize,
    l1_log_final_poly_len: usize,
    l1_alu_lanes: usize,
    l1_horner_pack_k: usize,
    l2_log_blowup: usize,
    l2_num_queries: usize,
    l2_cap_height: usize,
    l2_log_final_poly_len: usize,
    l2_max_log_arity: usize,
    l2_alu_lanes: usize,
    l2_horner_pack_k: usize,
    l2_recompose_lanes: usize,
    recursive_layer_count: usize,
}

const COMPACT_BATCH_PROFILE: CompactRecursionProfile = CompactRecursionProfile {
    l1_log_blowup: 3,
    l1_num_queries: 20,
    l1_cap_height: 4,
    l1_log_final_poly_len: 2,
    l1_alu_lanes: 4,
    l1_horner_pack_k: 5,
    l2_log_blowup: COMPACT_BATCH_L2_LOG_BLOWUP,
    l2_num_queries: COMPACT_BATCH_L2_NUM_QUERIES,
    l2_cap_height: COMPACT_BATCH_L2_CAP_HEIGHT,
    l2_log_final_poly_len: COMPACT_BATCH_L2_LOG_FINAL_POLY_LEN,
    l2_max_log_arity: COMPACT_BATCH_L2_MAX_LOG_ARITY,
    l2_alu_lanes: COMPACT_BATCH_L2_ALU_LANES,
    l2_horner_pack_k: COMPACT_BATCH_L2_HORNER_PACK_K,
    l2_recompose_lanes: COMPACT_BATCH_L2_RECOMPOSE_LANES,
    recursive_layer_count: 3,
};

fn deserialize_arc_cpd<'de, D>(
    deserializer: D,
) -> Result<Arc<CircuitProverData<GoldilocksBlake3Config>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Arc::new(
        CircuitProverData::<GoldilocksBlake3Config>::deserialize(deserializer)?,
    ))
}

/// Wire layout matching `ai_pow_zk::recursion::AiPowCompactBatchVerifierContext`.
#[derive(Deserialize)]
pub(crate) struct DecodedVerifierContext {
    rules: WireSetupTier,
    pub(crate) verifier_key_digest: VerifierKeyDigest,
    pub(crate) metadata: GoldilocksBlake3BatchStarkProofMetadata,
    #[serde(deserialize_with = "deserialize_arc_cpd")]
    pub(crate) circuit_prover_data: Arc<CircuitProverData<GoldilocksBlake3Config>>,
    pub(crate) fri_shape: GoldilocksBlake3FriShape,
}

/// Wire layout matching `ai_pow_jets::AiPowVerifierSetup` in `ctx-v4-*.bin`.
#[derive(Deserialize)]
pub(crate) struct DecodedVerifierSetup {
    pub(crate) trace_height: usize,
    pub(crate) sx_bound: bool,
    pub(crate) context: DecodedVerifierContext,
    pub(crate) digest_bytes: Vec<u8>,
}

pub(crate) fn compact_batch_l2_table_packing(public_binding_lanes: usize) -> TablePacking {
    TablePacking::new(public_binding_lanes, COMPACT_BATCH_L2_ALU_LANES)
        .with_public_binding_lanes(public_binding_lanes)
        .with_fri_params(
            COMPACT_BATCH_L2_LOG_FINAL_POLY_LEN,
            COMPACT_BATCH_L2_LOG_BLOWUP,
        )
        .with_horner_pack_k(COMPACT_BATCH_L2_HORNER_PACK_K)
        .with_npo_lanes(NpoTypeId::recompose(), COMPACT_BATCH_L2_RECOMPOSE_LANES)
        .with_npo_lanes(
            NpoTypeId::recompose_with_coeff_lookups(),
            COMPACT_BATCH_L2_RECOMPOSE_LANES,
        )
}

pub(crate) const fn compact_batch_l2_fri_shape() -> GoldilocksBlake3FriShape {
    GoldilocksBlake3FriShape {
        log_blowup: COMPACT_BATCH_L2_LOG_BLOWUP,
        log_final_poly_len: COMPACT_BATCH_L2_LOG_FINAL_POLY_LEN,
        max_log_arity: COMPACT_BATCH_L2_MAX_LOG_ARITY,
        num_queries: COMPACT_BATCH_L2_NUM_QUERIES,
        commit_pow_bits: 0,
        query_pow_bits: 0,
        cap_height: COMPACT_BATCH_L2_CAP_HEIGHT,
    }
}

/// 5-round Tip5 zero-padded-rate sponge used by `verifier_key_digest` and `statement_public_digest`.
/// Matches `ai-pow-zk::recursion` (`RecTip5Perm`): operates directly on canonical `u64` field
/// elements without Montgomery pre/post conversion.
pub(crate) fn tip5_5round_zero_padded_sponge(inputs: &[Val]) -> VerifierKeyDigest {
    let mut state = [0u64; STATE_SIZE];
    for chunk in inputs.chunks(RATE) {
        for (i, slot) in state.iter_mut().enumerate().take(RATE) {
            *slot = chunk.get(i).map_or(0, PrimeField64::as_canonical_u64);
        }
        permute_5round(&mut state);
    }
    core::array::from_fn(|i| Val::from_u64(state[i]))
}

fn append_len_prefixed_bytes_as_fields(out: &mut Vec<Val>, bytes: &[u8]) {
    out.push(Val::from_u64(bytes.len() as u64));
    for chunk in bytes.chunks(7) {
        let mut limb = 0u64;
        for (shift, &byte) in chunk.iter().enumerate() {
            limb |= u64::from(byte) << (8 * shift);
        }
        out.push(Val::from_u64(limb));
    }
}

fn verifier_key_digest_from_parts(
    metadata: &GoldilocksBlake3BatchStarkProofMetadata,
    fri_shape: GoldilocksBlake3FriShape,
) -> Result<VerifierKeyDigest, VerifyError> {
    let route_params = postcard::to_allocvec(&COMPACT_BATCH_PROFILE)
        .map_err(|_| VerifyError::InvalidSetupTable("postcard profile encode failed"))?;
    let metadata_bytes = postcard::to_allocvec(metadata)
        .map_err(|_| VerifyError::InvalidSetupTable("postcard metadata encode failed"))?;
    let fri_shape_bytes = postcard::to_allocvec(&fri_shape)
        .map_err(|_| VerifyError::InvalidSetupTable("postcard fri_shape encode failed"))?;

    let mut inputs = Vec::new();
    append_len_prefixed_bytes_as_fields(&mut inputs, VERIFIER_KEY_DIGEST_DOMAIN);
    append_len_prefixed_bytes_as_fields(&mut inputs, &route_params);
    append_len_prefixed_bytes_as_fields(&mut inputs, &metadata_bytes);
    append_len_prefixed_bytes_as_fields(&mut inputs, &fri_shape_bytes);
    Ok(tip5_5round_zero_padded_sponge(&inputs))
}

pub(crate) fn verifier_key_digest_to_bytes(
    digest: &VerifierKeyDigest,
) -> [u8; COMPACT_BATCH_VERIFIER_KEY_DIGEST_BYTES] {
    let mut out = [0u8; COMPACT_BATCH_VERIFIER_KEY_DIGEST_BYTES];
    for (i, limb) in digest.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&limb.as_canonical_u64().to_le_bytes());
    }
    out
}

impl DecodedVerifierContext {
    pub(crate) fn setup_tier(&self) -> SetupTier {
        SetupTier::from(self.rules)
    }

    pub(crate) fn validate_setup_binding(&self) -> Result<VerifierKeyDigest, VerifyError> {
        self.metadata
            .validate()
            .map_err(|_| VerifyError::InvalidSetupTable("metadata validation failed"))?;
        if !common_preprocessed_binding_eq(
            &self.metadata.stark_common,
            &self.circuit_prover_data.prover_data.common,
        ) {
            return Err(VerifyError::InvalidSetupTable(
                "metadata/common-data preprocessed binding mismatch",
            ));
        }
        let expected_packing = compact_batch_l2_table_packing(self.metadata.public_binding_lanes);
        if self.metadata.table_packing != expected_packing {
            return Err(VerifyError::InvalidSetupTable("table_packing mismatch"));
        }
        if self.fri_shape != compact_batch_l2_fri_shape() {
            return Err(VerifyError::InvalidSetupTable("fri_shape mismatch"));
        }
        let expected_digest = verifier_key_digest_from_parts(&self.metadata, self.fri_shape)?;
        if self.verifier_key_digest != expected_digest {
            return Err(VerifyError::InvalidSetupTable(
                "verifier_key_digest does not match metadata/FRI/common-data",
            ));
        }
        Ok(expected_digest)
    }
}

fn decode_and_validate_row(
    expected_tier: SetupTier,
    expected_trace_height: usize,
    expected_sx_bound: bool,
    raw: &[u8],
) -> Result<DecodedVerifierSetup, VerifyError> {
    let (setup, consumed): (DecodedVerifierSetup, usize) =
        bincode::serde::decode_from_slice(raw, bincode::config::standard())
            .map_err(|_| VerifyError::InvalidSetupTable("bincode decode failed"))?;
    if consumed != raw.len() {
        return Err(VerifyError::InvalidSetupTable("trailing bytes in ctx-v4"));
    }
    if setup.context.setup_tier() != expected_tier
        || setup.trace_height != expected_trace_height
        || setup.sx_bound != expected_sx_bound
    {
        return Err(VerifyError::InvalidSetupTable(
            "ctx-v4 metadata disagrees with table key",
        ));
    }
    let binding = setup.context.validate_setup_binding()?;
    let expected_bytes = verifier_key_digest_to_bytes(&binding);
    if setup.digest_bytes.as_slice() != expected_bytes.as_slice() {
        return Err(VerifyError::InvalidSetupTable(
            "ctx-v4 cached digest_bytes disagrees with recomputed binding",
        ));
    }
    Ok(setup)
}

/// Select and decode the embedded `ctx-v4` verifier context for `(tier, trace_height, sx_bound)`.
/// Pure function over `CTX_V4_TABLE` — zero mutable global state.
pub(crate) fn load_verifier_setup(
    tier: SetupTier,
    trace_height: usize,
    sx_bound: bool,
) -> Result<DecodedVerifierSetup, VerifyError> {
    let row = CTX_V4_TABLE
        .iter()
        .find(|&&(t, th, sx, _)| t == tier && th == trace_height && sx == sx_bound)
        .ok_or(VerifyError::UnknownSetupShape)?;
    decode_and_validate_row(row.0, row.1, row.2, row.3)
}

/// Decode and validate every single one of the 28 embedded `ctx-v4` verifier contexts and
/// assert exact equality against both upstream BLAKE3 table fingerprints (`V0` and `V1`).
pub fn verify_embedded_setup_table() -> Result<(), VerifyError> {
    let mut fps: Vec<(
        (SetupTier, usize, bool),
        [u8; COMPACT_BATCH_VERIFIER_KEY_DIGEST_BYTES],
    )> = Vec::with_capacity(CTX_V4_TABLE.len());

    for &(tier, trace_height, sx_bound, raw) in CTX_V4_TABLE {
        let setup = decode_and_validate_row(tier, trace_height, sx_bound, raw)?;
        let digest: [u8; COMPACT_BATCH_VERIFIER_KEY_DIGEST_BYTES] = setup
            .digest_bytes
            .as_slice()
            .try_into()
            .map_err(|_| VerifyError::InvalidSetupTable("digest_bytes length != 40"))?;
        fps.push(((tier, trace_height, sx_bound), digest));
    }

    if fps.len() != 28 {
        return Err(VerifyError::InvalidSetupTable("expected 28 setup rows"));
    }

    fps.sort_by_key(|&(key, _)| key);

    // V0 Legacy subset digest
    let legacy: Vec<_> = fps
        .iter()
        .filter(|((tier, _, _), _)| *tier == SetupTier::Legacy)
        .collect();
    if legacy.len() != 14 {
        return Err(VerifyError::InvalidSetupTable("expected 14 Legacy rows"));
    }
    let mut h0 = blake3::Hasher::new();
    h0.update(TABLE_DIGEST_DOMAIN_V0);
    h0.update(&(legacy.len() as u64).to_le_bytes());
    for ((_, trace_height, sx_bound), digest) in &legacy {
        h0.update(&(*trace_height as u64).to_le_bytes());
        h0.update(&[u8::from(*sx_bound)]);
        h0.update(digest);
    }
    if *h0.finalize().as_bytes() != AI_POW_V0_VERIFIER_SETUP_TABLE_DIGEST {
        return Err(VerifyError::InvalidSetupTable(
            "V0 Legacy setup table digest mismatch",
        ));
    }

    // V1 complete 28-key digest
    let mut h1 = blake3::Hasher::new();
    h1.update(TABLE_DIGEST_DOMAIN_V1);
    h1.update(&(fps.len() as u64).to_le_bytes());
    for ((tier, trace_height, sx_bound), digest) in &fps {
        h1.update(&[tier.digest_tag()]);
        h1.update(&(*trace_height as u64).to_le_bytes());
        h1.update(&[u8::from(*sx_bound)]);
        h1.update(digest);
    }
    if *h1.finalize().as_bytes() != AI_POW_V1_VERIFIER_SETUP_TABLE_DIGEST {
        return Err(VerifyError::InvalidSetupTable(
            "V1 full setup table digest mismatch",
        ));
    }

    Ok(())
}
