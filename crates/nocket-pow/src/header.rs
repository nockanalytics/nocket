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
}
