//! Consensus header nouns (`Digest`, `ProofKind`, `Header`) and the single private verification
//! kernel `verify_candidate`.
//!
//! Workspace Law (`TC-01`): `Header` has strictly private fields, read-only getters, no `new`,
//! no `Default`, and no `Deserialize`. Only `verify_page` and `verify_header_pack` (both calling
//! `verify_candidate`) can construct a `Header`.

use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::aipow::verify_ai_pow_artifact_noun;
use crate::asert::check_single_header_consensus;
use crate::bignum::{digest_belts_to_u320_le, BigNum, Target, Work};
use crate::epoch::{epoch_for_height, ProofVersion, AI_POW_ACTIVATION_HEIGHT};
use crate::error::VerifyError;
use crate::jam::{cue_bounded, jam_noun, JamLimits, Noun};
use crate::tip5::{
    ensure_based, hash_belts_slice, hash_noun_varlen, hash_pair, DIGEST_LENGTH, GOLDILOCKS_P,
};
use crate::zkpow::constraints::ZkConstraintTable;
use crate::zkpow::identity::{check_zk_target, compute_zk_pow_block_id, hash_proof_for_block};
use crate::zkpow::proof::Proof;
use crate::zkpow::verify::verify_zk_stark;

/// Maximum canonical base58 length of a 5-belt Tip5 digest (`P^5 - 1 < 2^320 < 58^55`).
pub const MAX_BASE58_LEN: usize = 55;
/// Maximum transaction IDs allowed in a single block (`tx_ids` treap).
pub const MAX_TXS_PER_BLOCK: usize = 10_000;
/// Maximum recipient entries allowed in a single v1 coinbase split (`coinbase` treap).
pub const MAX_COINBASE_ENTRIES: usize = 1_024;
/// Relative timelock minimum (in blocks) placed on every v1 coinbase note (`tx-engine-0.hoon:70`).
const COINBASE_TIMELOCK_MIN: u64 = 100;
/// ASCII Hoon `@tas` atom `%pkh` (`"pkh"` little-endian).
const TAS_PKH: u64 = 0x0068_6b70;
/// ASCII Hoon `@tas` atom `%tim` (`"tim"` little-endian).
const TAS_TIM: u64 = 0x006d_6974;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_digit(ch: u8) -> Option<u8> {
    BASE58_ALPHABET
        .iter()
        .position(|&c| c == ch)
        .map(|idx| idx as u8)
}
const AI_POW_TAG_BYTES: &[u8] = b"ai-pow";
const BN_TAG_BYTES: &[u8] = b"bn";

/// Canonical 5-belt Goldilocks Tip5 digest (every belt verified `< GOLDILOCKS_P`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Digest([u64; DIGEST_LENGTH]);

impl Digest {
    /// Construct a `Digest` from 5 base-field belts, refusing any element `>= GOLDILOCKS_P`.
    pub fn from_belts(belts: [u64; DIGEST_LENGTH]) -> Result<Self, VerifyError> {
        for b in belts {
            ensure_based(b)?;
        }
        Ok(Self(belts))
    }

    /// Peek the 5 canonical Goldilocks belts.
    pub const fn belts(&self) -> [u64; DIGEST_LENGTH] {
        self.0
    }

    /// Canonical 40-byte little-endian encoding (5 × `u64::to_le_bytes`).
    pub fn to_le_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        for (i, &b) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&b.to_le_bytes());
        }
        out
    }

    /// Convert this 5-belt Tip5 digest to its canonical `BigNum` atom
    /// (`digest-to-atom:tip5 = b0 + b1*P + b2*P^2 + b3*P^3 + b4*P^4`).
    pub fn to_bignum(&self) -> BigNum {
        BigNum::from_u320_le_trimmed(&digest_belts_to_u320_le(self.0))
    }

    /// Canonical Nockchain base58 encoding matching `nockchain-types::Hash::to_base58`:
    /// `bs58(to_atom().to_bytes_be())` where `to_atom = b0 + b1*P + b2*P^2 + b3*P^3 + b4*P^4`.
    pub fn to_base58(&self) -> String {
        let bn = self.to_bignum();
        let be_bytes: Vec<u8> = bn.as_le_bytes().iter().copied().rev().collect();

        let leading_zeros = be_bytes.iter().take_while(|&&b| b == 0).count();
        let mut be_bytes = be_bytes[leading_zeros..].to_vec();
        let mut digits = Vec::new();
        while !be_bytes.is_empty() {
            let mut rem = 0u32;
            let mut next = Vec::with_capacity(be_bytes.len());
            for &b in &be_bytes {
                let acc = (rem << 8) | u32::from(b);
                let q = (acc / 58) as u8;
                rem = acc % 58;
                if !next.is_empty() || q != 0 {
                    next.push(q);
                }
            }
            digits.push(BASE58_ALPHABET[rem as usize]);
            be_bytes = next;
        }
        let mut out = String::with_capacity(leading_zeros + digits.len());
        for _ in 0..leading_zeros {
            out.push('1');
        }
        for &ch in digits.iter().rev() {
            out.push(ch as char);
        }
        out
    }

    /// Canonical Nockchain base58 decoder matching `nockchain-types::Hash::from_base58`.
    ///
    /// Exact total inverse of [`Digest::to_base58`]: refuses empty strings, strings longer
    /// than 55 chars (`P^5 - 1 < 58^55`), non-base58 chars, values `>= P^5`, and any
    /// non-canonical spelling (such as leading `'1'` padding on non-zero digests).
    pub fn from_base58(s: &str) -> Result<Self, VerifyError> {
        if s.is_empty() || s.len() > MAX_BASE58_LEN {
            return Err(VerifyError::InvalidBase58Digest);
        }
        if s == "1" {
            return Ok(Self([0; DIGEST_LENGTH]));
        }
        if s.as_bytes()[0] == b'1' {
            return Err(VerifyError::InvalidBase58Digest);
        }

        // Accumulate value A in 352-bit little-endian u32 limbs (P^5 < 2^320 < 2^352).
        let mut limbs = [0u32; 11];
        for &ch in s.as_bytes() {
            let digit = base58_digit(ch).ok_or(VerifyError::InvalidBase58Digest)?;
            let mut carry = u64::from(digit);
            for limb in &mut limbs {
                let acc = u64::from(*limb) * 58 + carry;
                *limb = (acc & 0xffff_ffff) as u32;
                carry = acc >> 32;
            }
            if carry != 0 {
                return Err(VerifyError::InvalidBase58Digest);
            }
        }

        // Extract 5 base-GOLDILOCKS_P belts via exact Euclidean divmod.
        let p = u128::from(GOLDILOCKS_P);
        let mut belts = [0u64; DIGEST_LENGTH];
        for belt in &mut belts {
            let mut rem = 0u64;
            for limb in limbs.iter_mut().rev() {
                let cur = (u128::from(rem) << 32) | u128::from(*limb);
                *limb = (cur / p) as u32;
                rem = (cur % p) as u64;
            }
            *belt = rem;
        }
        if limbs.iter().any(|&w| w != 0) {
            return Err(VerifyError::InvalidBase58Digest);
        }

        let digest = Self::from_belts(belts)?;
        if digest.to_base58() != s {
            return Err(VerifyError::InvalidBase58Digest);
        }
        Ok(digest)
    }

    pub(crate) fn to_noun(self) -> Rc<Noun> {
        Noun::cell(
            Noun::from_u64(self.0[0]),
            Noun::cell(
                Noun::from_u64(self.0[1]),
                Noun::cell(
                    Noun::from_u64(self.0[2]),
                    Noun::cell(Noun::from_u64(self.0[3]), Noun::from_u64(self.0[4])),
                ),
            ),
        )
    }
}

/// Proof-of-work puzzle lane carried by a Nockchain block header.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProofKind {
    /// AI-PoW (`[%ai-pow nonce certificate]`, consensus proof version `%4`).
    AiPow,
    /// Legacy / dual-puzzle ZK-PoW (`%dumb-zkpow`).
    ZkPow,
}

impl ProofKind {
    /// Canonical `NPK1` wire discriminant for this proof lane (single owner, `TC-04`).
    pub const fn npk1_tag(self) -> u8 {
        match self {
            Self::AiPow => 1,
            Self::ZkPow => 2,
        }
    }

    /// Strict edge mold for an `NPK1` `pow_kind` wire byte.
    pub(crate) const fn from_npk1_tag(tag: u8) -> Result<Self, VerifyError> {
        match tag {
            1 => Ok(Self::AiPow),
            2 => Ok(Self::ZkPow),
            other => Err(VerifyError::InvalidProofKind(other)),
        }
    }
}

/// Single-owner O(1) height-activation gate shared by `verify_candidate`, `verify_page`,
/// and `verify_header_pack` (`SEC-02`, `inner.hoon:79-82, 1620`).
pub(crate) const fn check_height_activation(
    height: u64,
    pow_kind: ProofKind,
) -> Result<(), VerifyError> {
    match pow_kind {
        ProofKind::AiPow => {
            if height < AI_POW_ACTIVATION_HEIGHT {
                Err(VerifyError::AiPowBeforeActivation(height))
            } else {
                Ok(())
            }
        }
        ProofKind::ZkPow => {
            let version = ProofVersion::for_height(height);
            if !version.uses_hardened_rules() {
                Err(VerifyError::UnsupportedZkProofVersion(version))
            } else {
                Ok(())
            }
        }
    }
}

/// Cryptographically verified Nockchain block header.
///
/// Strictly private fields; cannot be constructed outside `verify_page` / `verify_header_pack`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Header {
    version: u32,
    block_id: Digest,
    parent: Digest,
    block_commitment: Digest,
    tx_ids_root: Digest,
    coinbase_root: Digest,
    height: u64,
    timestamp: u64,
    epoch_counter: u64,
    target: Target,
    accumulated_work: Work,
    msg: Vec<u8>,
    pow_kind: ProofKind,
}

impl Header {
    pub const fn version(&self) -> u32 {
        self.version
    }

    pub const fn block_id(&self) -> Digest {
        self.block_id
    }

    pub const fn parent(&self) -> Digest {
        self.parent
    }

    pub const fn block_commitment(&self) -> Digest {
        self.block_commitment
    }

    pub const fn tx_ids_root(&self) -> Digest {
        self.tx_ids_root
    }

    pub const fn coinbase_root(&self) -> Digest {
        self.coinbase_root
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub const fn epoch_counter(&self) -> u64 {
        self.epoch_counter
    }

    pub const fn target(&self) -> &Target {
        &self.target
    }

    pub const fn accumulated_work(&self) -> &Work {
        &self.accumulated_work
    }

    pub fn msg(&self) -> &[u8] {
        &self.msg
    }

    pub const fn pow_kind(&self) -> ProofKind {
        self.pow_kind
    }
}

/// Untrusted candidate header fields extracted by either the page adapter or the NPK1 pack adapter.
pub(crate) struct CandidateHeader<'a> {
    pub version: u32,
    pub declared_block_id: Digest,
    pub parent: Digest,
    pub tx_ids_root: Digest,
    pub coinbase_root: Digest,
    pub height: u64,
    pub timestamp: u64,
    pub epoch_counter: u64,
    pub target: Target,
    pub accumulated_work: Work,
    pub msg: &'a [u8],
    pub pow_kind: ProofKind,
    pub pow_payload: PowPayload<'a>,
}

pub(crate) enum PowPayload<'a> {
    /// Jammed `[%ai-pow ...]` artifact bytes (from `NPK1` pack).
    JamBytes(&'a [u8]),
    /// Already-cued `[%ai-pow ...]` noun (from `verify_page`, avoiding a redundant second cue).
    CuedNoun(&'a Rc<Noun>),
}

/// Single pure immutable verification kernel shared by `verify_page` and `verify_header_pack`
/// (`TC-01`, `TC-05`, `SEC-02`).
///
/// The edge caller (`verify_page` / `verify_header_pack`) is responsible for molding
/// `ZkConstraintTable::load_v2()` when `candidate.pow_kind == ProofKind::ZkPow`.
pub(crate) fn verify_candidate(
    candidate: CandidateHeader<'_>,
    zk_table: Option<&ZkConstraintTable>,
) -> Result<Header, VerifyError> {
    if candidate.version != 1 {
        return Err(VerifyError::InvalidPageStructure(
            "blocks require page version 1",
        ));
    }
    check_height_activation(candidate.height, candidate.pow_kind)?;
    check_single_header_consensus(
        candidate.height,
        candidate.epoch_counter,
        candidate.pow_kind,
        &candidate.target,
    )?;

    // 1. Recompute canonical block_commitment via Tip5 hash-hashable (shared by both lanes).
    let block_commitment = compute_block_commitment(
        candidate.parent,
        candidate.tx_ids_root,
        candidate.coinbase_root,
        candidate.timestamp,
        candidate.epoch_counter,
        &candidate.target,
        &candidate.accumulated_work,
        candidate.height,
        candidate.msg,
    )?;

    // 2. Cue pow noun once (shared by both lanes).
    let cued_owned: Rc<Noun>;
    let pow_noun: &Rc<Noun> = match candidate.pow_payload {
        PowPayload::JamBytes(raw) => {
            cued_owned = cue_bounded(raw, JamLimits::CONSENSUS)?;
            &cued_owned
        }
        PowPayload::CuedNoun(noun) => noun,
    };

    // 3. Dispatch cryptographic proof verification strictly by proof lane.
    let computed_block_id = match candidate.pow_kind {
        ProofKind::AiPow => {
            // Re-jamming the cued noun guarantees canonical `block_id` derivation across
            // `verify_page` and `verify_header_pack` (preventing non-canonical jam malleability).
            let pow_jam_trimmed = jam_noun(pow_noun);
            let computed_block_id = compute_ai_pow_block_id(&pow_jam_trimmed, block_commitment)?;
            if computed_block_id != candidate.declared_block_id {
                return Err(VerifyError::BlockIdMismatch);
            }
            let rules = epoch_for_height(candidate.height).rules;
            let target_le = candidate.target.to_ai_pow_u256_le()?;
            let commit_jam = jam_noun(&block_commitment.to_noun());
            let commit_bytes = *blake3::hash(&commit_jam).as_bytes();
            verify_ai_pow_artifact_noun(rules, pow_noun.as_ref(), &commit_bytes, &target_le)?;
            computed_block_id
        }
        ProofKind::ZkPow => {
            let table = zk_table.ok_or(VerifyError::InvalidZkConstraintTable)?;
            let proof = Proof::from_noun(pow_noun.as_ref(), candidate.height)?;
            proof.check_fresh_stream()?;
            let proof_for_block = hash_proof_for_block(&proof)?;
            let computed_block_id = compute_zk_pow_block_id(proof_for_block, block_commitment)?;
            if computed_block_id != candidate.declared_block_id {
                return Err(VerifyError::BlockIdMismatch);
            }
            proof.check_puzzle(block_commitment)?;
            proof.check_canonical_polynomials(candidate.height)?;
            check_zk_target(&proof, &candidate.target)?;
            verify_zk_stark(&proof, table)?;
            computed_block_id
        }
    };

    Ok(Header {
        version: candidate.version,
        block_id: computed_block_id,
        parent: candidate.parent,
        block_commitment,
        tx_ids_root: candidate.tx_ids_root,
        coinbase_root: candidate.coinbase_root,
        height: candidate.height,
        timestamp: candidate.timestamp,
        epoch_counter: candidate.epoch_counter,
        target: candidate.target,
        accumulated_work: candidate.accumulated_work,
        msg: candidate.msg.to_vec(),
        pow_kind: candidate.pow_kind,
    })
}

fn bignum_to_hoon_noun(bn: &BigNum) -> Rc<Noun> {
    let limbs = bn.to_u32_limbs();
    let mut list = Noun::zero();
    for &limb in limbs.iter().rev() {
        list = Noun::cell(Noun::from_u64(u64::from(limb)), list);
    }
    Noun::cell(Noun::from_atom_bytes_trimmed(BN_TAG_BYTES), list)
}

fn msg_bytes_to_hoon_noun(msg: &[u8]) -> Result<Rc<Noun>, VerifyError> {
    if !msg.len().is_multiple_of(4) {
        return Err(VerifyError::InvalidPageStructure(
            "page msg byte length must be a multiple of 4",
        ));
    }
    let mut list = Noun::zero();
    for chunk in msg.chunks_exact(4).rev() {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        list = Noun::cell(Noun::from_u64(u64::from(word)), list);
    }
    Ok(list)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_block_commitment(
    parent: Digest,
    tx_ids_root: Digest,
    coinbase_root: Digest,
    timestamp: u64,
    epoch_counter: u64,
    target: &Target,
    accumulated_work: &Work,
    height: u64,
    msg: &[u8],
) -> Result<Digest, VerifyError> {
    // Right-associated 9-tuple per hoon/common/tx-engine-1.hoon:278-290.
    let msg_noun = msg_bytes_to_hoon_noun(msg)?;
    let target_noun = bignum_to_hoon_noun(target.as_bignum());
    let work_noun = bignum_to_hoon_noun(accumulated_work.as_bignum());

    let h8 = hash_noun_varlen(&msg_noun)?;
    let h7 = hash_pair(hash_noun_varlen(&Noun::from_u64(height))?, h8)?;
    let h6 = hash_pair(hash_noun_varlen(&work_noun)?, h7)?;
    let h5 = hash_pair(hash_noun_varlen(&target_noun)?, h6)?;
    let h4 = hash_pair(hash_noun_varlen(&Noun::from_u64(epoch_counter))?, h5)?;
    let h3 = hash_pair(hash_noun_varlen(&Noun::from_u64(timestamp))?, h4)?;
    let h2 = hash_pair(coinbase_root.belts(), h3)?;
    let h1 = hash_pair(tx_ids_root.belts(), h2)?;
    let root = hash_pair(parent.belts(), h1)?;
    Digest::from_belts(root)
}

fn compute_ai_pow_block_id(
    pow_jam_trimmed: &[u8],
    block_commitment: Digest,
) -> Result<Digest, VerifyError> {
    // rip 5 (jam u.pow): 32-bit LE limbs of jammed artifact atom.
    let mut limbs = Vec::with_capacity(pow_jam_trimmed.len().div_ceil(4));
    for chunk in pow_jam_trimmed.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        limbs.push(u64::from(u32::from_le_bytes(buf)));
    }
    let pow_belts_digest = hash_belts_slice(&limbs)?;
    let tag_digest = hash_noun_varlen(&Noun::from_atom_bytes_trimmed(AI_POW_TAG_BYTES))?;
    let pow_hash = hash_pair(tag_digest, pow_belts_digest)?;
    let digest = hash_pair(pow_hash, block_commitment.belts())?;
    Digest::from_belts(digest)
}

/// Hash a Hoon `(z-set tx-id)` noun matching `hashable-tx-ids` (`tx-engine-1.hoon:292-298`).
pub(crate) fn hash_tx_ids_noun(noun: &Noun) -> Result<Digest, VerifyError> {
    enum Step<'a> {
        Visit(&'a Noun),
        Combine([u64; DIGEST_LENGTH]),
        CombinePair,
    }
    let mut stack = vec![Step::Visit(noun)];
    let mut out: Vec<[u64; DIGEST_LENGTH]> = Vec::new();
    while let Some(step) = stack.pop() {
        match step {
            Step::Visit(n) => {
                if n.is_zero() {
                    out.push(hash_noun_varlen(n)?);
                } else {
                    let (node_val, children) = n
                        .as_cell()
                        .ok_or(VerifyError::InvalidPageStructure("invalid tx_ids node"))?;
                    let (left, right) = children
                        .as_cell()
                        .ok_or(VerifyError::InvalidPageStructure("invalid tx_ids children"))?;
                    let node_digest = decode_digest_noun(node_val)?.belts();
                    stack.push(Step::Combine(node_digest));
                    stack.push(Step::CombinePair);
                    stack.push(Step::Visit(right));
                    stack.push(Step::Visit(left));
                }
            }
            Step::CombinePair => {
                let r = out
                    .pop()
                    .ok_or(VerifyError::InvalidPageStructure("tx_ids stack underflow"))?;
                let l = out
                    .pop()
                    .ok_or(VerifyError::InvalidPageStructure("tx_ids stack underflow"))?;
                out.push(hash_pair(l, r)?);
            }
            Step::Combine(node_digest) => {
                let children_hash = out
                    .pop()
                    .ok_or(VerifyError::InvalidPageStructure("tx_ids stack underflow"))?;
                out.push(hash_pair(node_digest, children_hash)?);
            }
        }
    }
    let root = out
        .pop()
        .ok_or(VerifyError::InvalidPageStructure("empty tx_ids result"))?;
    Digest::from_belts(root)
}

/// Hash a Hoon v1 `coinbase-split` `(z-map hash coins)` noun (`tx-engine-1.hoon:945-956`).
pub(crate) fn hash_coinbase_v1_noun(noun: &Noun) -> Result<Digest, VerifyError> {
    enum Step<'a> {
        Visit(&'a Noun),
        Combine([u64; DIGEST_LENGTH]),
        CombinePair,
    }
    let mut stack = vec![Step::Visit(noun)];
    let mut out: Vec<[u64; DIGEST_LENGTH]> = Vec::new();
    while let Some(step) = stack.pop() {
        match step {
            Step::Visit(n) => {
                if n.is_zero() {
                    out.push(hash_noun_varlen(n)?);
                } else {
                    let (kv, children) = n
                        .as_cell()
                        .ok_or(VerifyError::InvalidPageStructure("invalid coinbase node"))?;
                    let (key_n, coins_n) = kv
                        .as_cell()
                        .ok_or(VerifyError::InvalidPageStructure("invalid coinbase kv"))?;
                    let (left, right) = children.as_cell().ok_or(
                        VerifyError::InvalidPageStructure("invalid coinbase children"),
                    )?;
                    let key_digest = decode_digest_noun(key_n)?.belts();
                    let coins_digest = hash_noun_varlen(coins_n)?;
                    let entry_digest = hash_pair(key_digest, coins_digest)?;
                    stack.push(Step::Combine(entry_digest));
                    stack.push(Step::CombinePair);
                    stack.push(Step::Visit(right));
                    stack.push(Step::Visit(left));
                }
            }
            Step::CombinePair => {
                let r = out.pop().ok_or(VerifyError::InvalidPageStructure(
                    "coinbase stack underflow",
                ))?;
                let l = out.pop().ok_or(VerifyError::InvalidPageStructure(
                    "coinbase stack underflow",
                ))?;
                out.push(hash_pair(l, r)?);
            }
            Step::Combine(entry_digest) => {
                let children_hash = out.pop().ok_or(VerifyError::InvalidPageStructure(
                    "coinbase stack underflow",
                ))?;
                out.push(hash_pair(entry_digest, children_hash)?);
            }
        }
    }
    let root = out
        .pop()
        .ok_or(VerifyError::InvalidPageStructure("empty coinbase result"))?;
    Digest::from_belts(root)
}

pub(crate) fn decode_digest_noun(noun: &Noun) -> Result<Digest, VerifyError> {
    let (b0, r1) = noun
        .as_cell()
        .ok_or(VerifyError::InvalidPageStructure("digest belt 0"))?;
    let (b1, r2) = r1
        .as_cell()
        .ok_or(VerifyError::InvalidPageStructure("digest belt 1"))?;
    let (b2, r3) = r2
        .as_cell()
        .ok_or(VerifyError::InvalidPageStructure("digest belt 2"))?;
    let (b3, b4) = r3
        .as_cell()
        .ok_or(VerifyError::InvalidPageStructure("digest belt 3"))?;
    Digest::from_belts([
        b0.as_u64()
            .ok_or(VerifyError::InvalidPageStructure("digest belt 0 u64"))?,
        b1.as_u64()
            .ok_or(VerifyError::InvalidPageStructure("digest belt 1 u64"))?,
        b2.as_u64()
            .ok_or(VerifyError::InvalidPageStructure("digest belt 2 u64"))?,
        b3.as_u64()
            .ok_or(VerifyError::InvalidPageStructure("digest belt 3 u64"))?,
        b4.as_u64()
            .ok_or(VerifyError::InvalidPageStructure("digest belt 4 u64"))?,
    ])
}

/// Hash a single based `u64` atom matching `hash_noun_varlen(&Noun::from_u64(v))` with zero
/// heap allocation (`leaves = [v]`, `dyck = []` -> `[1, v]`).
fn hash_atom_u64(v: u64) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    ensure_based(v)?;
    hash_belts_slice(&[1, v])
}

/// Hash a 5-belt digest noun `[b0 [b1 [b2 [b3 b4]]]]` matching `tip` (`zoon.hoon:675-678`)
/// with zero heap allocation (`leaves = [b0..b4]`, `dyck = [0, 1, 0, 1, 0, 1, 0, 1]`).
fn tip_digest(d: Digest) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let b = d.belts();
    hash_belts_slice(&[5, b[0], b[1], b[2], b[3], b[4], 0, 1, 0, 1, 0, 1, 0, 1])
}

/// Reverse-belt comparison matching `lth-tip` (`zoon.hoon:686-690`):
/// `digest_to_atom(a) < digest_to_atom(b)` because every belt is strictly `< GOLDILOCKS_P`.
fn cmp_tip_atom(a: &[u64; DIGEST_LENGTH], b: &[u64; DIGEST_LENGTH]) -> core::cmp::Ordering {
    for i in (0..DIGEST_LENGTH).rev() {
        let ord = a[i].cmp(&b[i]);
        if ord != core::cmp::Ordering::Equal {
            return ord;
        }
    }
    core::cmp::Ordering::Equal
}

/// Strict total order matching `gor-tip` (`zoon.hoon:654-661`) on 5-belt digests:
/// ascending `lth-tip(tip(a), tip(b))`, tie-breaking on forward belt order `dor-tip(a, b)`.
fn cmp_gor_tip(
    a_key: Digest,
    a_tip: &[u64; DIGEST_LENGTH],
    b_key: Digest,
    b_tip: &[u64; DIGEST_LENGTH],
) -> core::cmp::Ordering {
    cmp_tip_atom(a_tip, b_tip).then_with(|| a_key.belts().cmp(&b_key.belts()))
}

/// Strict total order matching `mor-tip` (`zoon.hoon:666-673`) on 5-belt digests:
/// ascending `lth-tip(double_tip(a), double_tip(b))`, tie-breaking on forward belt order `dor-tip`.
fn cmp_mor_tip(
    a_key: Digest,
    a_double_tip: &[u64; DIGEST_LENGTH],
    b_key: Digest,
    b_double_tip: &[u64; DIGEST_LENGTH],
) -> core::cmp::Ordering {
    cmp_tip_atom(a_double_tip, b_double_tip).then_with(|| a_key.belts().cmp(&b_key.belts()))
}

struct ZTreapNode {
    key: Digest,
    tip: [u64; DIGEST_LENGTH],
    double_tip: [u64; DIGEST_LENGTH],
    entry_hash: [u64; DIGEST_LENGTH],
    left: Option<usize>,
    right: Option<usize>,
}

/// Compute the canonical Hoon `(z-set Digest)` / `(z-map Digest V)` Tip5 root without recursion
/// or `Rc<Noun>` allocations (`zoon.hoon:197-218, 466-485, 654-690`).
///
/// Sorts entries by `gor-tip`, rejects duplicate keys, builds the unique canonical treap in
/// `O(N)` via a monotonic stack on `mor-tip`, and hashes post-order iteratively.
fn compute_z_treap_root(
    mut nodes: Vec<ZTreapNode>,
    dup_err: &'static str,
) -> Result<Digest, VerifyError> {
    let empty_hash = hash_atom_u64(0)?;
    if nodes.is_empty() {
        return Digest::from_belts(empty_hash);
    }

    nodes.sort_unstable_by(|a, b| cmp_gor_tip(a.key, &a.tip, b.key, &b.tip));
    if nodes.windows(2).any(|w| w[0].key == w[1].key) {
        return Err(VerifyError::InvalidPageStructure(dup_err));
    }

    // Build the unique `apt` treap: in-order = ascending `gor-tip`, min-heap = ascending `mor-tip`.
    let mut spine: Vec<usize> = Vec::with_capacity(nodes.len());
    for i in 0..nodes.len() {
        let mut last_popped: Option<usize> = None;
        while let Some(&top) = spine.last() {
            if cmp_mor_tip(
                nodes[top].key,
                &nodes[top].double_tip,
                nodes[i].key,
                &nodes[i].double_tip,
            ) == core::cmp::Ordering::Less
            {
                break;
            }
            last_popped = spine.pop();
        }
        nodes[i].left = last_popped;
        if let Some(&parent) = spine.last() {
            nodes[parent].right = Some(i);
        }
        spine.push(i);
    }

    let root_idx = *spine
        .first()
        .ok_or(VerifyError::InvalidPageStructure("empty treap spine"))?;

    enum HashStep {
        Visit(Option<usize>),
        Combine([u64; DIGEST_LENGTH]),
    }

    let mut stack: Vec<HashStep> = Vec::with_capacity(nodes.len().saturating_mul(2));
    let mut out: Vec<[u64; DIGEST_LENGTH]> = Vec::with_capacity(nodes.len());
    stack.push(HashStep::Visit(Some(root_idx)));

    while let Some(step) = stack.pop() {
        match step {
            HashStep::Visit(None) => out.push(empty_hash),
            HashStep::Visit(Some(idx)) => {
                stack.push(HashStep::Combine(nodes[idx].entry_hash));
                stack.push(HashStep::Visit(nodes[idx].right));
                stack.push(HashStep::Visit(nodes[idx].left));
            }
            HashStep::Combine(entry_hash) => {
                let r = out
                    .pop()
                    .ok_or(VerifyError::InvalidPageStructure("treap hash underflow"))?;
                let l = out
                    .pop()
                    .ok_or(VerifyError::InvalidPageStructure("treap hash underflow"))?;
                let children = hash_pair(l, r)?;
                out.push(hash_pair(entry_hash, children)?);
            }
        }
    }

    let root = out
        .pop()
        .ok_or(VerifyError::InvalidPageStructure("empty treap hash result"))?;
    Digest::from_belts(root)
}

/// Compute the canonical Tip5 `tx_ids_root` for a set of block transaction IDs, matching
/// `hashable-tx-ids` (`tx-engine-1.hoon:292-298`) and [`Header::tx_ids_root`].
///
/// Refuses slices exceeding [`MAX_TXS_PER_BLOCK`] or containing duplicate transaction IDs.
pub fn compute_tx_ids_root(tx_ids: &[Digest]) -> Result<Digest, VerifyError> {
    if tx_ids.len() > MAX_TXS_PER_BLOCK {
        return Err(VerifyError::InvalidPageStructure(
            "tx_ids count exceeds MAX_TXS_PER_BLOCK",
        ));
    }
    let mut nodes = Vec::with_capacity(tx_ids.len());
    for &tx_id in tx_ids {
        let tip = tip_digest(tx_id)?;
        let double_tip = hash_pair(tip, tip)?;
        nodes.push(ZTreapNode {
            key: tx_id,
            tip,
            double_tip,
            entry_hash: tx_id.belts(),
            left: None,
            right: None,
        });
    }
    compute_z_treap_root(nodes, "duplicate tx_id in tx_ids")
}

/// Compute the canonical Tip5 `coinbase_root` for a v1 coinbase split `(recipient_hash, coins)`,
/// matching `hashable:coinbase-split` (`tx-engine-1.hoon:945-956`) and [`Header::coinbase_root`].
///
/// Refuses slices exceeding [`MAX_COINBASE_ENTRIES`], duplicate recipient hashes, or any
/// `coins >= GOLDILOCKS_P`.
pub fn compute_coinbase_v1_root(entries: &[(Digest, u64)]) -> Result<Digest, VerifyError> {
    if entries.len() > MAX_COINBASE_ENTRIES {
        return Err(VerifyError::InvalidPageStructure(
            "coinbase entries exceed MAX_COINBASE_ENTRIES",
        ));
    }
    let mut nodes = Vec::with_capacity(entries.len());
    for &(recipient_hash, coins) in entries {
        let coins_digest = hash_atom_u64(coins)?;
        let entry_hash = hash_pair(recipient_hash.belts(), coins_digest)?;
        let tip = tip_digest(recipient_hash)?;
        let double_tip = hash_pair(tip, tip)?;
        nodes.push(ZTreapNode {
            key: recipient_hash,
            tip,
            double_tip,
            entry_hash,
            left: None,
            right: None,
        });
    }
    compute_z_treap_root(nodes, "duplicate recipient_hash in coinbase_v1")
}

/// Derive the canonical on-chain note `first_name` (`name.first`) minted for a v1 coinbase
/// recipient key (`recipient_hash` in `CoinbaseSplit::V1`), matching `first-name:v1:coinbase`
/// (`tx-engine.hoon:260-273`, `tx-engine-1.hoon:146-168`):
///
/// ```text
/// note_lock = ~[[%pkh m=1 {recipient_hash}] [%tim rel=[min=~100 max=~] abs=[~ ~]]]
/// first_name = first:nname(hash:lock(note_lock))
/// ```
pub fn coinbase_v1_first_name(recipient_hash: Digest) -> Result<Digest, VerifyError> {
    let h_null = hash_atom_u64(0)?;
    let h_one = hash_atom_u64(1)?;
    let h_pkh_tag = hash_atom_u64(TAS_PKH)?;
    let h_tim_tag = hash_atom_u64(TAS_TIM)?;
    let h_tim_min = hash_atom_u64(COINBASE_TIMELOCK_MIN)?;

    // Singleton z-set `{recipient_hash}` -> `[hash+recipient_hash [leaf+~ leaf+~]]`.
    let empty_children = hash_pair(h_null, h_null)?;
    let pkh_set = hash_pair(recipient_hash.belts(), empty_children)?;
    let pkh_body = hash_pair(h_one, pkh_set)?;
    let pkh_lp = hash_pair(h_pkh_tag, pkh_body)?;

    // `[%tim [rel=[min=[~ 100] max=~] abs=[min=~ max=~]]]` (`tx-engine-1.hoon:2237-2243`).
    let tim_rel_min = hash_pair(h_null, h_tim_min)?;
    let tim_rel = hash_pair(tim_rel_min, h_null)?;
    let tim_abs = hash_pair(h_null, h_null)?;
    let tim_body = hash_pair(tim_rel, tim_abs)?;
    let tim_lp = hash_pair(h_tim_tag, tim_body)?;

    // Single-condition lock: `[pkh_lp [tim_lp leaf+~]]`.
    let lock_tail = hash_pair(tim_lp, h_null)?;
    let lock_root = hash_pair(pkh_lp, lock_tail)?;

    // `first:nname(lock_root) = hash-hashable([leaf+%& hash+lock_root])` where `%& == 0`.
    let first_name = hash_pair(h_null, lock_root)?;
    Digest::from_belts(first_name)
}

#[cfg(test)]
mod base58_tests {
    use alloc::string::String;

    use super::Digest;
    use crate::error::VerifyError;
    use crate::tip5::GOLDILOCKS_P;

    #[test]
    fn digest_base58_zero_max_and_mainnet_round_trip() {
        let zero = match Digest::from_belts([0; 5]) {
            Ok(d) => d,
            Err(e) => panic!("zero digest failed: {e}"),
        };
        assert_eq!(zero.to_base58(), "1");
        assert_eq!(Digest::from_base58("1"), Ok(zero));

        let one = match Digest::from_belts([1, 0, 0, 0, 0]) {
            Ok(d) => d,
            Err(e) => panic!("one digest failed: {e}"),
        };
        assert_eq!(one.to_base58(), "2");
        assert_eq!(Digest::from_base58("2"), Ok(one));

        let max = match Digest::from_belts([GOLDILOCKS_P - 1; 5]) {
            Ok(d) => d,
            Err(e) => panic!("max digest failed: {e}"),
        };
        let max_b58 = max.to_base58();
        assert!(max_b58.len() <= 55);
        assert_eq!(Digest::from_base58(&max_b58), Ok(max));

        let mainnet_205500 = match Digest::from_belts([
            18446034208339442169,
            14541403618810877209,
            6181742739469330728,
            6242694846543820950,
            2668233023860752199,
        ]) {
            Ok(d) => d,
            Err(e) => panic!("mainnet digest failed: {e}"),
        };
        let b58 = "2qiNuGaB6nQ4v1dTBrpmsjXiSVsrJEy35pRwemXP9MqcWiCJQKLkGRc";
        assert_eq!(mainnet_205500.to_base58(), b58);
        assert_eq!(Digest::from_base58(b58), Ok(mainnet_205500));
    }

    #[test]
    fn digest_from_base58_refuses_malformed_non_canonical_and_out_of_domain() {
        assert_eq!(
            Digest::from_base58(""),
            Err(VerifyError::InvalidBase58Digest)
        );
        let len_56: String = core::iter::repeat_n('z', 56).collect();
        assert_eq!(
            Digest::from_base58(&len_56),
            Err(VerifyError::InvalidBase58Digest)
        );
        for bad in [
            "0",
            "O",
            "I",
            "l",
            "abc0def",
            "11",
            "12",
            "12qiNuGaB6nQ4v1dTBrpmsjXiSVsrJEy35pRwemXP9MqcWiCJQKLkGRc",
        ] {
            assert_eq!(
                Digest::from_base58(bad),
                Err(VerifyError::InvalidBase58Digest),
                "expected refusal for {bad:?}"
            );
        }
        // 55 'z' chars = 58^55 - 1 >> P^5 - 1 -> must fail closed with non-zero quotient.
        let overflow: String = core::iter::repeat_n('z', 55).collect();
        assert_eq!(
            Digest::from_base58(&overflow),
            Err(VerifyError::InvalidBase58Digest)
        );
    }

    #[test]
    fn coinbase_v1_first_name_matches_hoon_mainnet_protocol_fund_golden_vector() {
        // Exact consensus-pinned mainnet constants from `tx-engine-1.hoon:146-168`.
        let protocol_fund_address =
            match Digest::from_base58("9EhcJiGhAPcWLYrR9DL4ZPjU2Z9XT6FT2ZFkEEwmSQv7ES2TMC7p6Up") {
                Ok(d) => d,
                Err(e) => panic!("protocol_fund_address decode: {e}"),
            };
        let expected_fund_first_name =
            match Digest::from_base58("8TvVfU7sbFoY8qV53ffUdBag7Kcqw8LXjsnYgY71nQ1biWE6giRYzkn") {
                Ok(d) => d,
                Err(e) => panic!("fund_note_firstname decode: {e}"),
            };
        let computed = super::coinbase_v1_first_name(protocol_fund_address);
        assert_eq!(computed, Ok(expected_fund_first_name));
    }

    #[test]
    fn compute_tx_ids_and_coinbase_v1_roots_match_hoon_treap_and_live_mainnet_pages() {
        use alloc::vec;
        use alloc::vec::Vec;

        use crate::jam::{cue_bounded, JamLimits, Noun};

        fn d(seed: u64) -> Digest {
            match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
                Ok(v) => v,
                Err(e) => panic!("digest {seed}: {e}"),
            }
        }

        // Empty set / map must equal `hash_noun_varlen(0)`.
        let empty_noun_hash = match super::hash_tx_ids_noun(&Noun::zero()) {
            Ok(h) => h,
            Err(e) => panic!("empty tx_ids noun hash: {e}"),
        };
        assert_eq!(super::compute_tx_ids_root(&[]), Ok(empty_noun_hash));
        assert_eq!(super::compute_coinbase_v1_root(&[]), Ok(empty_noun_hash));

        // Duplicate keys and out-of-field coins must be rejected fail-closed.
        assert!(matches!(
            super::compute_tx_ids_root(&[d(7), d(7)]),
            Err(VerifyError::InvalidPageStructure(_))
        ));
        assert!(matches!(
            super::compute_coinbase_v1_root(&[(d(7), 100), (d(7), 200)]),
            Err(VerifyError::InvalidPageStructure(_))
        ));
        assert_eq!(
            super::compute_coinbase_v1_root(&[(d(7), GOLDILOCKS_P)]),
            Err(VerifyError::BeltOutOfField(GOLDILOCKS_P))
        );

        // Permutation invariance across 6 distinct digests (canonical treap shape is order-independent).
        let ids = [d(11), d(22), d(33), d(44), d(55), d(66)];
        let root_fwd = match super::compute_tx_ids_root(&ids) {
            Ok(r) => r,
            Err(e) => panic!("fwd tx_ids root: {e}"),
        };
        let rev_ids = [d(66), d(55), d(44), d(33), d(22), d(11)];
        let shuf_ids = [d(33), d(11), d(66), d(22), d(55), d(44)];
        assert_eq!(super::compute_tx_ids_root(&rev_ids), Ok(root_fwd));
        assert_eq!(super::compute_tx_ids_root(&shuf_ids), Ok(root_fwd));

        let cb_fwd = [(d(11), 100u64), (d(22), 250), (d(33), 500), (d(44), 900)];
        let cb_shuf = [(d(33), 500u64), (d(11), 100), (d(44), 900), (d(22), 250)];
        let cb_root = match super::compute_coinbase_v1_root(&cb_fwd) {
            Ok(r) => r,
            Err(e) => panic!("cb root: {e}"),
        };
        assert_eq!(super::compute_coinbase_v1_root(&cb_shuf), Ok(cb_root));

        // Live mainnet page parity: cue all 6 jammed v1 mainnet pages (`#147,499`, `#205,500`,
        // `#205,501`, `#206,291`, `#206,292`, `#206,293`), walk their raw Hoon `(z-set tx-id)`
        // and `(z-map hash coins)` nouns, and assert `compute_tx_ids_root` and
        // `compute_coinbase_v1_root` match `hash_tx_ids_noun` / `hash_coinbase_v1_noun` bit-for-bit.
        let mut max_cb_entries = 0usize;
        let mut max_tx_entries = 0usize;
        for page_bytes in [
            include_bytes!("../tests/fixtures/mainnet_zkpow_147499.jam").as_slice(),
            include_bytes!("../tests/fixtures/mainnet_aipow_205500.jam").as_slice(),
            include_bytes!("../tests/fixtures/mainnet_aipow_205501.jam").as_slice(),
            include_bytes!("../tests/fixtures/mainnet_aipow_206291.jam").as_slice(),
            include_bytes!("../tests/fixtures/mainnet_zkpow_206292.jam").as_slice(),
            include_bytes!("../tests/fixtures/mainnet_aipow_206293.jam").as_slice(),
        ] {
            let root = match cue_bounded(page_bytes, JamLimits::CONSENSUS) {
                Ok(n) => n,
                Err(e) => panic!("cue page: {e}"),
            };
            // v1 page layout: [%1 [digest [pow [parent [tx_ids [coinbase ...]]]]]]
            let (_ver, r0) = match root.as_cell() {
                Some(c) => c,
                None => panic!("page cell"),
            };
            let (_dig, r1) = match r0.as_cell() {
                Some(c) => c,
                None => panic!("r0 cell"),
            };
            let (_pow, r2) = match r1.as_cell() {
                Some(c) => c,
                None => panic!("r1 cell"),
            };
            let (_par, r3) = match r2.as_cell() {
                Some(c) => c,
                None => panic!("r2 cell"),
            };
            let (tx_ids_noun, r4) = match r3.as_cell() {
                Some(c) => c,
                None => panic!("r3 cell"),
            };
            let (cb_noun, _) = match r4.as_cell() {
                Some(c) => c,
                None => panic!("r4 cell"),
            };

            let mut tx_ids_flat: Vec<Digest> = Vec::new();
            let mut tx_stack = vec![tx_ids_noun.as_ref()];
            while let Some(n) = tx_stack.pop() {
                if !n.is_zero() {
                    let (val, ch) = match n.as_cell() {
                        Some(c) => c,
                        None => panic!("tx node"),
                    };
                    let (l, r) = match ch.as_cell() {
                        Some(c) => c,
                        None => panic!("tx children"),
                    };
                    let dig = match super::decode_digest_noun(val) {
                        Ok(d) => d,
                        Err(e) => panic!("tx digest: {e}"),
                    };
                    tx_ids_flat.push(dig);
                    tx_stack.push(l);
                    tx_stack.push(r);
                }
            }
            let expected_tx_root = match super::hash_tx_ids_noun(tx_ids_noun) {
                Ok(r) => r,
                Err(e) => panic!("hash_tx_ids_noun: {e}"),
            };
            assert_eq!(
                super::compute_tx_ids_root(&tx_ids_flat),
                Ok(expected_tx_root)
            );

            // v1 coinbase noun is directly `(z-map hash coins)` (`pack.rs:91`).
            let mut cb_flat: Vec<(Digest, u64)> = Vec::new();
            let mut cb_stack = vec![cb_noun.as_ref()];
            while let Some(n) = cb_stack.pop() {
                if !n.is_zero() {
                    let (kv, ch) = match n.as_cell() {
                        Some(c) => c,
                        None => panic!("cb node"),
                    };
                    let (k_n, v_n) = match kv.as_cell() {
                        Some(c) => c,
                        None => panic!("cb kv"),
                    };
                    let (l, r) = match ch.as_cell() {
                        Some(c) => c,
                        None => panic!("cb children"),
                    };
                    let k = match super::decode_digest_noun(k_n) {
                        Ok(d) => d,
                        Err(e) => panic!("cb key: {e}"),
                    };
                    let v = match v_n.as_u64() {
                        Some(x) => x,
                        None => panic!("cb coins u64"),
                    };
                    cb_flat.push((k, v));
                    cb_stack.push(l);
                    cb_stack.push(r);
                }
            }
            let expected_cb_root = match super::hash_coinbase_v1_noun(cb_noun) {
                Ok(r) => r,
                Err(e) => panic!("hash_coinbase_v1_noun: {e}"),
            };
            max_tx_entries = max_tx_entries.max(tx_ids_flat.len());
            max_cb_entries = max_cb_entries.max(cb_flat.len());
            assert!(
                !cb_flat.is_empty(),
                "mainnet block must have coinbase entries"
            );
            assert_eq!(
                super::compute_coinbase_v1_root(&cb_flat),
                Ok(expected_cb_root)
            );
        }
        assert!(
            max_cb_entries >= 2,
            "mainnet fixtures must exercise multi-node Hoon z-map treap ordering (max_cb={max_cb_entries}, max_tx={max_tx_entries})"
        );
    }
}
