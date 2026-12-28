//! AI-PoW block artifact noun decoder (`[%ai-pow [nonce_len nonce_bytes] certificate]`),
//! `AIP1`/`AIM1`/`PMP1`/`NPA1` binary framing, and canonical `postcard` certificate decoding.

use alloc::vec::Vec;

use p3_circuit_prover::GoldilocksBlake3PathPrunedCompactBatchStarkProofBody;
use p3_field::integers::QuotientMap;
use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};

use crate::aipow::setup::{Val, VerifierKeyDigest};
use crate::epoch::SetupTier;
use crate::error::VerifyError;
use crate::jam::Noun;

pub(crate) const AI_POW_CERT_VERSION: u64 = 1;
pub(crate) const MAX_COMPACT_CERTIFICATE_BYTES: usize = 150_000;
pub(crate) const AI_POW_MAX_TRACE_HEIGHT: usize = 1 << 19;
pub(crate) const PEARL_TRACE_BOUND: usize = 1 << 22;
pub(crate) const PEARL_MAX_PATTERN_LEN: usize = 4096;
pub(crate) const PEARL_MOE_MAX_OUTER_INDICES: usize = 128;
pub(crate) const PEARL_MOE_MAX_EXPERTS: u16 = 1024;
pub(crate) const PEARL_MAX_COINBASE_BYTES: usize = 100_000;
pub(crate) const PEARL_MOE_NONCE_MAX_BYTES: usize = 1_048_575;
pub(crate) const PEARL_STRIPE_MAX: u32 = 512;
pub(crate) const STRIPE_MAX: usize = 64;
pub(crate) const NUM_PUBLIC_VALUES: usize = 60;

const AI_POW_TAG_BYTES: &[u8] = b"ai-pow";
const BYTES_TAG: &[u8] = b"bytes";

pub(crate) fn max_merkle_branch(tier: SetupTier) -> usize {
    match tier {
        SetupTier::Legacy => 0,
        SetupTier::Hardened => 32,
    }
}

pub(crate) fn max_routing_entries(tier: SetupTier) -> usize {
    match tier {
        SetupTier::Legacy => 235_626,
        SetupTier::Hardened => 235_370,
    }
}

pub(crate) fn dense_nonce_max_bytes(tier: SetupTier) -> usize {
    match tier {
        SetupTier::Legacy => 101_424,
        SetupTier::Hardened => 102_448,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ZkParams {
    pub m: u32,
    pub k: u32,
    pub n: u32,
    pub noise_rank: u32,
    pub tile: u32,
    pub difficulty_bits: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ZkPublicCommitments {
    pub h_a_chunk: [u8; 32],
    pub h_b_chunk: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CompositePublicInputs {
    pub cumsum: [i32; 4],
    pub jackpot: [u32; 16],
    pub hash_a: [u32; 8],
    pub hash_b: [u32; 8],
    pub job_key: [u32; 8],
    pub commitment_hash: [u32; 8],
    pub hash_jackpot: [u32; 8],
}

impl CompositePublicInputs {
    pub(crate) fn to_vec(&self) -> Vec<Val> {
        let mut out = Vec::with_capacity(NUM_PUBLIC_VALUES);
        for &v in &self.cumsum {
            out.push(<Val as QuotientMap<i64>>::from_int(i64::from(v)));
        }
        for &v in &self.jackpot {
            out.push(<Val as QuotientMap<u64>>::from_int(u64::from(v)));
        }
        for &v in &self.hash_a {
            out.push(<Val as QuotientMap<u64>>::from_int(u64::from(v)));
        }
        for &v in &self.hash_b {
            out.push(<Val as QuotientMap<u64>>::from_int(u64::from(v)));
        }
        for &v in &self.job_key {
            out.push(<Val as QuotientMap<u64>>::from_int(u64::from(v)));
        }
        for &v in &self.commitment_hash {
            out.push(<Val as QuotientMap<u64>>::from_int(u64::from(v)));
        }
        for &v in &self.hash_jackpot {
            out.push(<Val as QuotientMap<u64>>::from_int(u64::from(v)));
        }
        out
    }
}

/// Wire struct matching `ai_pow_zk::recursion::AiPowCompactBatchRecursiveCertificate`
/// (strictly serialized via canonical `postcard`).
#[derive(Serialize, Deserialize)]
pub(crate) struct CompactRecursiveCertificate {
    pub verifier_key_digest: VerifierKeyDigest,
    pub l2_compact_body: GoldilocksBlake3PathPrunedCompactBatchStarkProofBody,
}

impl CompactRecursiveCertificate {
    pub(crate) fn decode_canonical(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() >= MAX_COMPACT_CERTIFICATE_BYTES {
            return Err(VerifyError::NonCanonicalCertificate);
        }
        let (cert, trailing): (Self, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| VerifyError::NonCanonicalCertificate)?;
        if !trailing.is_empty() {
            return Err(VerifyError::NonCanonicalCertificate);
        }
        let reencoded =
            postcard::to_allocvec(&cert).map_err(|_| VerifyError::NonCanonicalCertificate)?;
        if reencoded.as_slice() != bytes {
            return Err(VerifyError::NonCanonicalCertificate);
        }
        Ok(cert)
    }

    pub(crate) fn has_canonical_pow_witnesses(&self) -> bool {
        let fri = &self.l2_compact_body.proof.opening_proof;
        fri.query_pow_witness == Val::ZERO
            && fri.commit_pow_witnesses.iter().all(|w| *w == Val::ZERO)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PearlNockchainAux {
    pub chain_id: Vec<u8>,
    pub nock_block_commitment: [u8; 32],
    pub target_epoch_or_height: u64,
    pub extra_domain_data: Vec<u8>,
}

impl PearlNockchainAux {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() < 48 || bytes.len() > 1135 {
            return Err(VerifyError::InvalidArtifact("NPA1 length out of bounds"));
        }
        if &bytes[0..4] != b"NPA1" {
            return Err(VerifyError::InvalidArtifact("bad NPA1 magic"));
        }
        let cid_len = bytes[4] as usize;
        if cid_len == 0 || cid_len > 64 {
            return Err(VerifyError::InvalidArtifact("invalid NPA1 chain_id_len"));
        }
        let off = 5 + cid_len;
        if bytes.len() < off + 42 {
            return Err(VerifyError::InvalidArtifact("truncated NPA1 body"));
        }
        let chain_id = bytes[5..off].to_vec();
        let mut nock_block_commitment = [0u8; 32];
        nock_block_commitment.copy_from_slice(&bytes[off..off + 32]);
        let target_epoch_or_height =
            u64::from_le_bytes(read_fixed::<8>(&bytes[off + 32..off + 40])?);
        let extra_len = u16::from_le_bytes(read_fixed::<2>(&bytes[off + 40..off + 42])?) as usize;
        if extra_len > 1024 || off + 42 + extra_len != bytes.len() {
            return Err(VerifyError::InvalidArtifact("invalid NPA1 extra_len"));
        }
        let extra_domain_data = bytes[off + 42..off + 42 + extra_len].to_vec();
        Ok(Self {
            chain_id,
            nock_block_commitment,
            target_epoch_or_height,
            extra_domain_data,
        })
    }

    pub(crate) fn commitment(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"nockchain-ai-pow-aux-v1");
        h.update(&(self.chain_id.len() as u32).to_le_bytes());
        h.update(&self.chain_id);
        h.update(&self.nock_block_commitment);
        h.update(&self.target_epoch_or_height.to_le_bytes());
        h.update(&(self.extra_domain_data.len() as u32).to_le_bytes());
        h.update(&self.extra_domain_data);
        *h.finalize().as_bytes()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PearlMergePublicStatement {
    pub block_header: [u8; 76],
    pub public_data: [u8; 164],
    pub expected_aux_commitment: [u8; 32],
    pub aux: PearlNockchainAux,
}

impl PearlMergePublicStatement {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() < 326 || bytes.len() > 1413 {
            return Err(VerifyError::InvalidArtifact("PMP1 length out of bounds"));
        }
        if &bytes[0..4] != b"PMP1" {
            return Err(VerifyError::InvalidArtifact("bad PMP1 magic"));
        }
        let block_header = read_fixed::<76>(&bytes[4..80])?;
        let public_data = read_fixed::<164>(&bytes[80..244])?;
        let expected_aux_commitment = read_fixed::<32>(&bytes[244..276])?;
        let aux_len = u16::from_le_bytes(read_fixed::<2>(&bytes[276..278])?) as usize;
        if 278 + aux_len != bytes.len() {
            return Err(VerifyError::InvalidArtifact("PMP1 aux_len mismatch"));
        }
        let aux = PearlNockchainAux::decode(&bytes[278..])?;
        Ok(Self {
            block_header,
            public_data,
            expected_aux_commitment,
            aux,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PearlAuxInclusionProof {
    pub coinbase_tx: Vec<u8>,
    pub merkle_branch: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PearlMoeRoutingProof {
    pub expert_idx: u16,
    pub routing_offsets: Vec<u32>,
    pub hash_routing: [u8; 32],
    pub outer_indices: Vec<u32>,
    pub routing_data: Vec<u32>,
}

pub(crate) struct DecodedCertificate {
    pub zk_params: ZkParams,
    pub found_idx: u32,
    pub trace_height: usize,
    pub commitments: ZkPublicCommitments,
    pub public_inputs: CompositePublicInputs,
    pub cert_bytes: Vec<u8>,
}

pub(crate) struct DecodedAiPowArtifact {
    pub statement: PearlMergePublicStatement,
    pub aux_inclusion: PearlAuxInclusionProof,
    pub moe: Option<PearlMoeRoutingProof>,
    pub certificate: DecodedCertificate,
}

/// Decode a jammed `[%ai-pow [nonce_len nonce_bytes] certificate]` artifact under bounded limits.
#[cfg(test)]
pub(crate) fn decode_ai_pow_artifact_jam(
    artifact_jam: &[u8],
    tier: SetupTier,
) -> Result<DecodedAiPowArtifact, VerifyError> {
    let noun = crate::jam::cue_bounded(artifact_jam, crate::jam::JamLimits::CONSENSUS)?;
    decode_ai_pow_artifact_noun(&noun, tier)
}

/// Decode an already-cued `[%ai-pow [nonce_len nonce_bytes] certificate]` noun.
pub(crate) fn decode_ai_pow_artifact_noun(
    noun: &Noun,
    tier: SetupTier,
) -> Result<DecodedAiPowArtifact, VerifyError> {
    let (tag, rest) = noun
        .as_cell()
        .ok_or(VerifyError::InvalidArtifact("artifact is not a cell"))?;
    if tag.as_atom_bytes() != Some(AI_POW_TAG_BYTES) {
        return Err(VerifyError::InvalidArtifact("missing %ai-pow tag"));
    }
    let (nonce_noun, cert_noun) = rest
        .as_cell()
        .ok_or(VerifyError::InvalidArtifact("artifact missing cert"))?;

    let nonce_bytes = expect_declared_bounded_bytes(
        nonce_noun,
        1,
        PEARL_MOE_NONCE_MAX_BYTES,
        VerifyError::InvalidArtifact("nonce declared length out of bounds"),
    )?;
    let (statement, aux_inclusion, moe) = if nonce_bytes.len() >= 4 && &nonce_bytes[0..4] == b"AIM1"
    {
        decode_aim1_nonce(&nonce_bytes, tier)?
    } else {
        let (st, aux) = decode_aip1_nonce(&nonce_bytes, tier)?;
        (st, aux, None)
    };

    let certificate = decode_certificate_noun(cert_noun)?;
    Ok(DecodedAiPowArtifact {
        statement,
        aux_inclusion,
        moe,
        certificate,
    })
}

fn decode_aip1_nonce(
    bytes: &[u8],
    tier: SetupTier,
) -> Result<(PearlMergePublicStatement, PearlAuxInclusionProof), VerifyError> {
    if bytes.len() < 11 || bytes.len() > dense_nonce_max_bytes(tier) {
        return Err(VerifyError::InvalidArtifact(
            "AIP1 nonce length out of bounds",
        ));
    }
    if &bytes[0..4] != b"AIP1" {
        return Err(VerifyError::InvalidArtifact("bad AIP1 magic"));
    }
    let (statement, aux_inclusion, offset) = decode_nonce_prefix(bytes, tier)?;
    if offset != bytes.len() {
        return Err(VerifyError::InvalidArtifact("trailing bytes in AIP1 nonce"));
    }
    Ok((statement, aux_inclusion))
}

fn decode_aim1_nonce(
    bytes: &[u8],
    tier: SetupTier,
) -> Result<
    (
        PearlMergePublicStatement,
        PearlAuxInclusionProof,
        Option<PearlMoeRoutingProof>,
    ),
    VerifyError,
> {
    if bytes.len() < 11 || bytes.len() > PEARL_MOE_NONCE_MAX_BYTES {
        return Err(VerifyError::InvalidArtifact(
            "AIM1 nonce length out of bounds",
        ));
    }
    if &bytes[0..4] != b"AIM1" {
        return Err(VerifyError::InvalidArtifact("bad AIM1 magic"));
    }
    let (statement, aux_inclusion, mut off) = decode_nonce_prefix(bytes, tier)?;

    let e = u16::from_le_bytes(read_fixed::<2>(&statement.public_data[20..22])?);
    if e == 0 || e > PEARL_MOE_MAX_EXPERTS {
        return Err(VerifyError::InvalidMoeRouting("invalid expert count e"));
    }
    let e_usize = usize::from(e);

    let expert_idx = u16::from_le_bytes(read_slice_fixed::<2>(bytes, &mut off)?);
    if expert_idx >= e {
        return Err(VerifyError::InvalidMoeRouting("expert_idx >= e"));
    }

    let mut routing_offsets = Vec::with_capacity(e_usize);
    for _ in 0..e_usize {
        routing_offsets.push(u32::from_le_bytes(read_slice_fixed::<4>(bytes, &mut off)?));
    }

    let hash_routing = read_slice_fixed::<32>(bytes, &mut off)?;

    let outer_count = usize::from(read_slice_fixed::<1>(bytes, &mut off)?[0]);
    if outer_count > PEARL_MOE_MAX_OUTER_INDICES {
        return Err(VerifyError::InvalidMoeRouting("outer_count > 128"));
    }
    let mut outer_indices = Vec::with_capacity(outer_count);
    for _ in 0..outer_count {
        outer_indices.push(u32::from_le_bytes(read_slice_fixed::<4>(bytes, &mut off)?));
    }

    let routing_len = u32::from_le_bytes(read_slice_fixed::<4>(bytes, &mut off)?) as usize;
    if routing_len > max_routing_entries(tier) {
        return Err(VerifyError::InvalidMoeRouting(
            "routing_len exceeds admission limit",
        ));
    }
    let routing_byte_len = routing_len
        .checked_mul(4)
        .ok_or(VerifyError::InvalidMoeRouting("routing_len overflow"))?;
    if off.checked_add(routing_byte_len) != Some(bytes.len()) {
        return Err(VerifyError::InvalidMoeRouting(
            "AIM1 routing_data length mismatch or trailing bytes",
        ));
    }
    let mut routing_data = Vec::with_capacity(routing_len);
    for chunk in bytes[off..].chunks_exact(4) {
        routing_data.push(u32::from_le_bytes(read_fixed::<4>(chunk)?));
    }

    Ok((
        statement,
        aux_inclusion,
        Some(PearlMoeRoutingProof {
            expert_idx,
            routing_offsets,
            hash_routing,
            outer_indices,
            routing_data,
        }),
    ))
}

fn decode_nonce_prefix(
    bytes: &[u8],
    tier: SetupTier,
) -> Result<(PearlMergePublicStatement, PearlAuxInclusionProof, usize), VerifyError> {
    let mut off = 4usize;
    let stmt_len = u16::from_le_bytes(read_slice_fixed::<2>(bytes, &mut off)?) as usize;
    let stmt_slice = read_slice_len(bytes, &mut off, stmt_len)?;
    let statement = PearlMergePublicStatement::decode(stmt_slice)?;

    let cb_len = u32::from_le_bytes(read_slice_fixed::<4>(bytes, &mut off)?) as usize;
    if cb_len == 0 || cb_len > PEARL_MAX_COINBASE_BYTES {
        return Err(VerifyError::InvalidAuxInclusion(
            "coinbase_tx length out of bounds",
        ));
    }
    let coinbase_tx = read_slice_len(bytes, &mut off, cb_len)?.to_vec();

    let branch_len = usize::from(read_slice_fixed::<1>(bytes, &mut off)?[0]);
    if branch_len > max_merkle_branch(tier) {
        return Err(VerifyError::InvalidAuxInclusion(
            "merkle_branch exceeds admission limit",
        ));
    }
    let mut merkle_branch = Vec::with_capacity(branch_len);
    for _ in 0..branch_len {
        merkle_branch.push(read_slice_fixed::<32>(bytes, &mut off)?);
    }
    Ok((
        statement,
        PearlAuxInclusionProof {
            coinbase_tx,
            merkle_branch,
        },
        off,
    ))
}

fn decode_certificate_noun(noun: &Noun) -> Result<DecodedCertificate, VerifyError> {
    let (ver_n, r1) = split_cell(noun, "cert.version")?;
    let (params_n, r2) = split_cell(r1, "cert.params")?;
    let (found_n, r3) = split_cell(r2, "cert.found_idx")?;
    let (th_n, r4) = split_cell(r3, "cert.trace_height")?;
    let (comm_n, r5) = split_cell(r4, "cert.commitments")?;
    let (pis_n, proof_n) = split_cell(r5, "cert.public_inputs")?;

    if ver_n.as_u64() != Some(AI_POW_CERT_VERSION) {
        return Err(VerifyError::InvalidArtifact("unsupported cert version"));
    }
    let zk_params = decode_zk_params(params_n)?;
    let found_idx = expect_u32(found_n, "cert.found_idx")?;
    let trace_height = usize::try_from(
        th_n.as_u64()
            .ok_or(VerifyError::InvalidArtifact("invalid cert.trace_height"))?,
    )
    .map_err(|_| VerifyError::InvalidArtifact("trace_height overflows usize"))?;
    let commitments = decode_commitments(comm_n)?;
    let public_inputs = decode_public_inputs(pis_n)?;

    // Production compact certificate MUST be [%bytes [len bytes_atom]]
    let (ptag, pval) = split_cell(proof_n, "proof_node")?;
    if ptag.as_atom_bytes() != Some(BYTES_TAG) {
        return Err(VerifyError::NonCanonicalCertificate);
    }
    let cert_bytes = expect_declared_bounded_bytes(
        pval,
        1,
        MAX_COMPACT_CERTIFICATE_BYTES - 1,
        VerifyError::NonCanonicalCertificate,
    )?;

    Ok(DecodedCertificate {
        zk_params,
        found_idx,
        trace_height,
        commitments,
        public_inputs,
        cert_bytes,
    })
}

fn decode_zk_params(noun: &Noun) -> Result<ZkParams, VerifyError> {
    let (m_n, r1) = split_cell(noun, "zk.m")?;
    let (k_n, r2) = split_cell(r1, "zk.k")?;
    let (n_n, r3) = split_cell(r2, "zk.n")?;
    let (r_n, r4) = split_cell(r3, "zk.noise_rank")?;
    let (t_n, d_n) = split_cell(r4, "zk.tile")?;
    Ok(ZkParams {
        m: expect_u32(m_n, "zk.m")?,
        k: expect_u32(k_n, "zk.k")?,
        n: expect_u32(n_n, "zk.n")?,
        noise_rank: expect_u32(r_n, "zk.noise_rank")?,
        tile: expect_u32(t_n, "zk.tile")?,
        difficulty_bits: expect_u32(d_n, "zk.difficulty_bits")?,
    })
}

fn decode_commitments(noun: &Noun) -> Result<ZkPublicCommitments, VerifyError> {
    let (ha, hb) = split_cell(noun, "commitments")?;
    Ok(ZkPublicCommitments {
        h_a_chunk: expect_fixed_atom_bytes::<32>(ha, "commitments.h_a_chunk")?,
        h_b_chunk: expect_fixed_atom_bytes::<32>(hb, "commitments.h_b_chunk")?,
    })
}

fn decode_public_inputs(noun: &Noun) -> Result<CompositePublicInputs, VerifyError> {
    let (cs_n, r1) = split_cell(noun, "pis.cumsum")?;
    let (jp_n, r2) = split_cell(r1, "pis.jackpot")?;
    let (ha_n, r3) = split_cell(r2, "pis.hash_a")?;
    let (hb_n, r4) = split_cell(r3, "pis.hash_b")?;
    let (jk_n, r5) = split_cell(r4, "pis.job_key")?;
    let (ch_n, hj_n) = split_cell(r5, "pis.commitment_hash")?;

    // cumsum: 4-tuple of 8-byte LE two's-complement i64 atoms fitting in i32
    let mut cumsum = [0i32; 4];
    let mut cur = cs_n;
    for (i, slot) in cumsum.iter_mut().enumerate() {
        let item = if i < 3 {
            let (h, t) = split_cell(cur, "pis.cumsum")?;
            cur = t;
            h
        } else {
            cur
        };
        let raw = expect_fixed_atom_bytes::<8>(item, "pis.cumsum item")?;
        let signed = i64::from_le_bytes(raw);
        *slot = i32::try_from(signed)
            .map_err(|_| VerifyError::InvalidArtifact("pis.cumsum out of i32 range"))?;
    }

    // jackpot: 16-tuple of u32 atoms
    let mut jackpot = [0u32; 16];
    let mut cur = jp_n;
    for (i, slot) in jackpot.iter_mut().enumerate() {
        let item = if i < 15 {
            let (h, t) = split_cell(cur, "pis.jackpot")?;
            cur = t;
            h
        } else {
            cur
        };
        *slot = expect_u32(item, "pis.jackpot item")?;
    }

    Ok(CompositePublicInputs {
        cumsum,
        jackpot,
        hash_a: bytes_to_u32_words(&expect_fixed_atom_bytes::<32>(ha_n, "pis.hash_a")?),
        hash_b: bytes_to_u32_words(&expect_fixed_atom_bytes::<32>(hb_n, "pis.hash_b")?),
        job_key: bytes_to_u32_words(&expect_fixed_atom_bytes::<32>(jk_n, "pis.job_key")?),
        commitment_hash: bytes_to_u32_words(&expect_fixed_atom_bytes::<32>(
            ch_n,
            "pis.commitment_hash",
        )?),
        hash_jackpot: bytes_to_u32_words(&expect_fixed_atom_bytes::<32>(hj_n, "pis.hash_jackpot")?),
    })
}

pub(crate) fn bytes_to_u32_words(bytes: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|i| {
        u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ])
    })
}

pub(crate) fn u32_words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &w) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn split_cell<'a>(
    noun: &'a Noun,
    label: &'static str,
) -> Result<(&'a Noun, &'a Noun), VerifyError> {
    let (h, t) = noun.as_cell().ok_or(VerifyError::InvalidArtifact(label))?;
    Ok((h.as_ref(), t.as_ref()))
}

fn expect_u32(noun: &Noun, label: &'static str) -> Result<u32, VerifyError> {
    let v = noun.as_u64().ok_or(VerifyError::InvalidArtifact(label))?;
    u32::try_from(v).map_err(|_| VerifyError::InvalidArtifact(label))
}

fn expect_fixed_atom_bytes<const N: usize>(
    noun: &Noun,
    label: &'static str,
) -> Result<[u8; N], VerifyError> {
    let raw = noun
        .as_atom_bytes()
        .ok_or(VerifyError::InvalidArtifact(label))?;
    if raw.len() > N {
        return Err(VerifyError::InvalidArtifact(label));
    }
    let mut out = [0u8; N];
    out[..raw.len()].copy_from_slice(raw);
    Ok(out)
}

fn expect_declared_bounded_bytes(
    noun: &Noun,
    min_len: usize,
    max_len: usize,
    bounds_err: VerifyError,
) -> Result<Vec<u8>, VerifyError> {
    let (len_n, data_n) = split_cell(noun, "declared_bytes")?;
    let declared = usize::try_from(
        len_n
            .as_u64()
            .ok_or(VerifyError::InvalidArtifact("declared_bytes len"))?,
    )
    .map_err(|_| VerifyError::InvalidArtifact("declared_bytes len overflow"))?;
    if declared < min_len || declared > max_len {
        return Err(bounds_err);
    }
    let raw = data_n.as_atom_bytes().ok_or(VerifyError::InvalidArtifact(
        "declared_bytes payload not atom",
    ))?;
    if raw.len() > declared {
        return Err(VerifyError::InvalidArtifact(
            "declared_bytes payload exceeds declared length",
        ));
    }
    let mut out = alloc::vec![0u8; declared];
    out[..raw.len()].copy_from_slice(raw);
    Ok(out)
}

fn read_fixed<const N: usize>(slice: &[u8]) -> Result<[u8; N], VerifyError> {
    slice
        .try_into()
        .map_err(|_| VerifyError::InvalidArtifact("fixed slice length mismatch"))
}

fn read_slice_fixed<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], VerifyError> {
    let end = offset
        .checked_add(N)
        .ok_or(VerifyError::InvalidArtifact("offset overflow"))?;
    if end > bytes.len() {
        return Err(VerifyError::InvalidArtifact("unexpected EOF in nonce"));
    }
    let out = read_fixed::<N>(&bytes[*offset..end])?;
    *offset = end;
    Ok(out)
}

fn read_slice_len<'a>(
    bytes: &'a [u8],
    offset: &mut usize,
    len: usize,
) -> Result<&'a [u8], VerifyError> {
    let end = offset
        .checked_add(len)
        .ok_or(VerifyError::InvalidArtifact("offset overflow"))?;
    if end > bytes.len() {
        return Err(VerifyError::InvalidArtifact("unexpected EOF in nonce"));
    }
    let slice = &bytes[*offset..end];
    *offset = end;
    Ok(slice)
}
