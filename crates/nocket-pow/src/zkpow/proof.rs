//! `ZkPow` proof noun mold and consensus pre-STARK gates
//! (`zkvm-jetpack/src/form/proof.rs`, `nockchain-math/src/convert.rs`, `shape.rs`,
//! `hoon/apps/dumbnet/inner.hoon:108-118`, `types.hoon:673-687`).

use alloc::vec;
use alloc::vec::Vec;

use crate::epoch::{ProofVersion, CANONICAL_POW_POLYNOMIAL_HEIGHT, POW_LEN};
use crate::error::VerifyError;
use crate::header::Digest;
use crate::jam::{atom_bit_len, Noun};
use crate::tip5::{ensure_based, DIGEST_LENGTH};
use crate::zkpow::field::{Belt, Felt};
use crate::zkpow::merk::MAX_MERK_PATH_LEN;
use crate::zkpow::poly::is_canonical_bpoly;

/// Maximum number of `ProofData` objects or cached `hashes` accepted in a `Proof`.
pub(crate) const MAX_PROOF_OBJECTS: usize = 4_096;
/// Maximum number of `Belt` words accepted in a single polynomial array.
pub(crate) const MAX_POLY_WORDS: usize = 1 << 20;
/// Cumulative decoded-word budget across an entire `Proof` (defeats `Rc` DAG amplification).
pub(crate) const MAX_PROOF_TOTAL_WORDS: usize = 2 * (1 << 20);
/// Maximum logical DFS `Visit` steps permitted when decomposing `Puzzle.p` (`shape.rs:9`).
pub(crate) const SHAPE_WALK_MAX_NODES: usize = 1 << 20;
/// Maximum number of table heights accepted in `ProofData::Heights`.
pub(crate) const MAX_HEIGHTS_LEN: usize = 64;

/// Closed discriminant for the 10 `ProofData` variants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProofDataTag {
    MRoot,
    Puzzle,
    Codeword,
    Terms,
    MPath,
    MPathBf,
    CompM,
    Evals,
    Heights,
    Poly,
}

impl ProofDataTag {
    const ALL: [Self; 10] = [
        Self::MRoot,
        Self::Puzzle,
        Self::Codeword,
        Self::Terms,
        Self::MPath,
        Self::MPathBf,
        Self::CompM,
        Self::Evals,
        Self::Heights,
        Self::Poly,
    ];

    /// Single authoritative `(decode_tag, hash_tag)` mapping for every `ProofData` variant.
    ///
    /// `MPath` is the sole upstream case where wire tag (`%m-path`, `proof.rs:1437`) differs from
    /// Tip5 transcript tag (`%m-mpath`, `ztd/four.hoon:213`, `tog.rs:406`).
    const fn wire_and_hash_tags(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::MRoot => (b"m-root", b"m-root"),
            Self::Puzzle => (b"puzzle", b"puzzle"),
            Self::Codeword => (b"codeword", b"codeword"),
            Self::Terms => (b"terms", b"terms"),
            Self::MPath => (b"m-path", b"m-mpath"),
            Self::MPathBf => (b"m-pathbf", b"m-pathbf"),
            Self::CompM => (b"comp-m", b"comp-m"),
            Self::Evals => (b"evals", b"evals"),
            Self::Heights => (b"heights", b"heights"),
            Self::Poly => (b"poly", b"poly"),
        }
    }

    fn from_decode_bytes(bytes: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|&tag| tag.wire_and_hash_tags().0 == bytes)
    }

    pub(crate) const fn hash_tag(self) -> &'static [u8] {
        self.wire_and_hash_tags().1
    }
}

/// Merkle opening of an extension-field (`FPoly`) codeword leaf (`%m-path`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProofPath {
    pub leaf: Vec<Felt>,
    pub path: Vec<[u64; DIGEST_LENGTH]>,
}

/// Merkle opening of a base-field (`BPoly`) table row leaf (`%m-pathbf`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProofPathBf {
    pub leaf: Vec<Belt>,
    pub path: Vec<[u64; DIGEST_LENGTH]>,
}

/// Molded `ZkPow` Fiat-Shamir proof object (`zkvm-jetpack/src/form/proof.rs:19-42`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ProofData {
    MRoot {
        p: [u64; DIGEST_LENGTH],
    },
    Puzzle {
        com: [u64; DIGEST_LENGTH],
        nonce: [u64; DIGEST_LENGTH],
        len: u64,
        leaf: Vec<u64>,
        dyck: Vec<u64>,
    },
    Codeword(Vec<Felt>),
    Terms(Vec<Belt>),
    MPath(ProofPath),
    MPathBf(ProofPathBf),
    CompM {
        p: [u64; DIGEST_LENGTH],
        num: u64,
    },
    Evals(Vec<Felt>),
    Heights(Vec<u64>),
    Poly {
        coeffs: Vec<Belt>,
        /// True iff the wire backing atom satisfied `len * 64 + 1 == atom_bit_len(dat)` (`cank`).
        exact_shape: bool,
    },
}

impl ProofData {
    pub(crate) const fn tag(&self) -> ProofDataTag {
        match self {
            Self::MRoot { .. } => ProofDataTag::MRoot,
            Self::Puzzle { .. } => ProofDataTag::Puzzle,
            Self::Codeword(_) => ProofDataTag::Codeword,
            Self::Terms(_) => ProofDataTag::Terms,
            Self::MPath(_) => ProofDataTag::MPath,
            Self::MPathBf(_) => ProofDataTag::MPathBf,
            Self::CompM { .. } => ProofDataTag::CompM,
            Self::Evals(_) => ProofDataTag::Evals,
            Self::Heights(_) => ProofDataTag::Heights,
            Self::Poly { .. } => ProofDataTag::Poly,
        }
    }

    pub(crate) const fn hash_tag(&self) -> &'static [u8] {
        self.tag().hash_tag()
    }
}

/// Molded `ZkPow` proof noun (`[version objects hashes read_index]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Proof {
    pub version: ProofVersion,
    pub objects: Vec<ProofData>,
    pub hashes: Vec<[u64; DIGEST_LENGTH]>,
    pub read_index: u32,
}

struct Budget {
    remaining: usize,
}

impl Budget {
    const fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    fn charge(&mut self, words: usize) -> Result<(), VerifyError> {
        self.remaining = self
            .remaining
            .checked_sub(words)
            .ok_or(VerifyError::ZkProofLimitExceeded)?;
        Ok(())
    }
}

impl Proof {
    /// Strict untrusted-edge mold for a `ZkPow` proof noun at consensus block `height`.
    ///
    /// Enforces `version == ProofVersion::for_height(height)` before decoding `objects`,
    /// ensuring the height-mandated hardened/legacy polynomial shape rules are applied at the edge.
    pub(crate) fn from_noun(noun: &Noun, height: u64) -> Result<Self, VerifyError> {
        let (ver_n, r1) = noun.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
        let (objects_n, r2) = r1.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
        let (hashes_n, read_index_n) = r2.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;

        let ver_raw = ver_n.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?;
        let version = match ver_raw {
            0 => ProofVersion::V0,
            1 => ProofVersion::V1,
            2 => ProofVersion::V2,
            3 => ProofVersion::V3,
            5 => ProofVersion::V5,
            other => return Err(VerifyError::InvalidZkProofVersion(other)),
        };

        if version != ProofVersion::for_height(height) {
            return Err(VerifyError::InvalidProofVersionForHeight { version, height });
        }

        let hardened = version.uses_hardened_rules();
        let mut budget = Budget::new(MAX_PROOF_TOTAL_WORDS);

        let objects = decode_hoon_list(objects_n, MAX_PROOF_OBJECTS, |item| {
            decode_proof_data(item, hardened, &mut budget)
        })?;

        let hashes = decode_hoon_list(hashes_n, MAX_PROOF_OBJECTS, |item| {
            budget.charge(DIGEST_LENGTH)?;
            decode_digest_belts(item)
        })?;

        let read_index = read_index_n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(VerifyError::InvalidZkProofStructure)?;

        Ok(Self {
            version,
            objects,
            hashes,
            read_index,
        })
    }

    /// Consensus puzzle gate (`hoon/apps/dumbnet/inner.hoon:108-118`):
    /// object 0 must be `ProofData::Puzzle` with `com == block_commitment` and `len == POW_LEN`.
    pub(crate) fn check_puzzle(&self, block_commitment: Digest) -> Result<(), VerifyError> {
        match self.objects.first() {
            Some(ProofData::Puzzle { com, len, .. })
                if *com == block_commitment.belts() && *len == POW_LEN =>
            {
                Ok(())
            }
            _ => Err(VerifyError::PuzzleMismatch),
        }
    }

    /// Consensus `canonical-pow-proof` gate (`types.hoon:673-687`, `ztd/one.hoon:1023-1033, 1119-1123`):
    /// at `height >= CANONICAL_POW_POLYNOMIAL_HEIGHT`, every `ProofData::Poly` must satisfy both
    /// canonical `cank` wire backing shape (`exact_shape`) and `++bcan` (`is_canonical_bpoly`).
    pub(crate) fn check_canonical_polynomials(&self, height: u64) -> Result<(), VerifyError> {
        if height < CANONICAL_POW_POLYNOMIAL_HEIGHT {
            return Ok(());
        }
        for obj in &self.objects {
            if let ProofData::Poly {
                coeffs,
                exact_shape,
            } = obj
            {
                if !*exact_shape || !is_canonical_bpoly(coeffs) {
                    return Err(VerifyError::NoncanonicalPolyInProof);
                }
            }
        }
        Ok(())
    }

    /// Consensus fresh-stream gate (`zkvm-jetpack/src/form/proof.rs:1216-1228`):
    /// `hashes` must be empty and `read_index` must be `0`.
    pub(crate) fn check_fresh_stream(&self) -> Result<(), VerifyError> {
        if !self.hashes.is_empty() || self.read_index != 0 {
            return Err(VerifyError::FreshStreamRequired);
        }
        Ok(())
    }
}

/// Shared strict Hoon list decoder (`[head tail]`, terminating strictly at `~ == 0`).
///
/// Refuses lists longer than `max_len` with `ZkProofLimitExceeded` and any non-zero atom
/// terminator (e.g. `[item 1]`) with `InvalidZkProofStructure`.
fn decode_hoon_list<T, F>(
    noun: &Noun,
    max_len: usize,
    mut decode_item: F,
) -> Result<Vec<T>, VerifyError>
where
    F: FnMut(&Noun) -> Result<T, VerifyError>,
{
    let mut items = Vec::new();
    let mut cur = noun;
    while !cur.is_zero() {
        let (head, tail) = cur.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
        if items.len() >= max_len {
            return Err(VerifyError::ZkProofLimitExceeded);
        }
        items.push(decode_item(head.as_ref())?);
        cur = tail.as_ref();
    }
    Ok(items)
}

fn decode_digest_belts(noun: &Noun) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    let (b0, r1) = noun.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
    let (b1, r2) = r1.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
    let (b2, r3) = r2.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
    let (b3, b4) = r3.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;

    let raw = [
        b0.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?,
        b1.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?,
        b2.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?,
        b3.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?,
        b4.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?,
    ];
    for v in raw {
        ensure_based(v)?;
    }
    Ok(raw)
}

fn decode_poly_words(
    noun: &Noun,
    stride: usize,
    hardened: bool,
    budget: &mut Budget,
) -> Result<(Vec<Belt>, bool), VerifyError> {
    let (len_n, dat_n) = noun.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
    let len = len_n
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(VerifyError::InvalidZkProofStructure)?;

    let expected_words = (len as usize)
        .checked_mul(stride)
        .ok_or(VerifyError::ZkProofLimitExceeded)?;
    if expected_words > MAX_POLY_WORDS {
        return Err(VerifyError::ZkProofLimitExceeded);
    }
    budget.charge(expected_words)?;

    let dat_bytes = dat_n
        .as_atom_bytes()
        .ok_or(VerifyError::InvalidZkProofStructure)?;
    let bit_len = atom_bit_len(dat_bytes);

    let exact_shape = expected_words >= 1
        && expected_words
            .checked_mul(64)
            .and_then(|b| b.checked_add(1))
            == Some(bit_len);

    if hardened {
        if !exact_shape {
            return Err(VerifyError::NoncanonicalPolyArrayShape);
        }
    } else if bit_len < 64 || bit_len.div_ceil(64) < expected_words {
        // Legacy nockvm requires `is_indirect` (`value >= 2^63`, i.e., `bit_len >= 64`)
        // and `ceil(bit_len / 64) >= expected_words` (`convert.rs:21-38`).
        return Err(VerifyError::NoncanonicalPolyArrayShape);
    }

    let mut words = Vec::with_capacity(expected_words);
    for i in 0..expected_words {
        let start = i * 8;
        let mut buf = [0u8; 8];
        if let Some(tail) = dat_bytes.get(start..) {
            let take = tail.len().min(8);
            buf[..take].copy_from_slice(&tail[..take]);
        }
        words.push(Belt::new(u64::from_le_bytes(buf))?);
    }

    Ok((words, exact_shape))
}

fn decode_fpoly(
    noun: &Noun,
    hardened: bool,
    budget: &mut Budget,
) -> Result<Vec<Felt>, VerifyError> {
    let (words, _) = decode_poly_words(noun, 3, hardened, budget)?;
    Ok(words
        .chunks_exact(3)
        .map(|c| Felt::from_belts([c[0], c[1], c[2]]))
        .collect())
}

fn decode_puzzle_shape(p: &Noun, budget: &mut Budget) -> Result<(Vec<u64>, Vec<u64>), VerifyError> {
    enum ShapeStep<'a> {
        Visit(&'a Noun),
        EmitOne,
    }

    let mut stack = vec![ShapeStep::Visit(p)];
    let mut leaf = Vec::new();
    let mut dyck = Vec::new();
    let mut visited: usize = 0;

    while let Some(step) = stack.pop() {
        match step {
            ShapeStep::EmitOne => {
                budget.charge(1)?;
                dyck.push(1);
            }
            ShapeStep::Visit(cur) => {
                visited = visited
                    .checked_add(1)
                    .ok_or(VerifyError::ZkProofLimitExceeded)?;
                if visited > SHAPE_WALK_MAX_NODES {
                    return Err(VerifyError::ZkProofLimitExceeded);
                }
                if let Some((head, tail)) = cur.as_cell() {
                    budget.charge(1)?;
                    dyck.push(0);
                    stack.push(ShapeStep::Visit(tail.as_ref()));
                    stack.push(ShapeStep::EmitOne);
                    stack.push(ShapeStep::Visit(head.as_ref()));
                } else {
                    let val = cur.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?;
                    ensure_based(val)?;
                    budget.charge(1)?;
                    leaf.push(val);
                }
            }
        }
    }

    Ok((leaf, dyck))
}

fn decode_proof_data(
    noun: &Noun,
    hardened: bool,
    budget: &mut Budget,
) -> Result<ProofData, VerifyError> {
    let (tag_n, tail) = noun.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
    let tag_bytes = tag_n
        .as_atom_bytes()
        .ok_or(VerifyError::InvalidZkProofStructure)?;
    let tag = ProofDataTag::from_decode_bytes(tag_bytes).ok_or(VerifyError::UnknownProofDataTag)?;

    match tag {
        ProofDataTag::MRoot => {
            budget.charge(DIGEST_LENGTH)?;
            let p = decode_digest_belts(tail.as_ref())?;
            Ok(ProofData::MRoot { p })
        }
        ProofDataTag::Puzzle => {
            let (com_n, r1) = tail.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
            let (nonce_n, r2) = r1.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
            let (len_n, p_n) = r2.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;

            budget.charge(DIGEST_LENGTH * 2 + 1)?;
            let com = decode_digest_belts(com_n.as_ref())?;
            let nonce = decode_digest_belts(nonce_n.as_ref())?;
            let len = len_n.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?;
            ensure_based(len)?;
            let (leaf, dyck) = decode_puzzle_shape(p_n.as_ref(), budget)?;
            Ok(ProofData::Puzzle {
                com,
                nonce,
                len,
                leaf,
                dyck,
            })
        }
        ProofDataTag::Codeword => Ok(ProofData::Codeword(decode_fpoly(
            tail.as_ref(),
            hardened,
            budget,
        )?)),
        ProofDataTag::Terms => {
            let (coeffs, _) = decode_poly_words(tail.as_ref(), 1, hardened, budget)?;
            Ok(ProofData::Terms(coeffs))
        }
        ProofDataTag::MPath => {
            let (leaf_n, path_n) = tail.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
            let leaf = decode_fpoly(leaf_n.as_ref(), hardened, budget)?;
            let path = decode_hoon_list(path_n.as_ref(), MAX_MERK_PATH_LEN, |item| {
                budget.charge(DIGEST_LENGTH)?;
                decode_digest_belts(item)
            })?;
            Ok(ProofData::MPath(ProofPath { leaf, path }))
        }
        ProofDataTag::MPathBf => {
            let (leaf_n, path_n) = tail.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
            let (leaf, _) = decode_poly_words(leaf_n.as_ref(), 1, hardened, budget)?;
            let path = decode_hoon_list(path_n.as_ref(), MAX_MERK_PATH_LEN, |item| {
                budget.charge(DIGEST_LENGTH)?;
                decode_digest_belts(item)
            })?;
            Ok(ProofData::MPathBf(ProofPathBf { leaf, path }))
        }
        ProofDataTag::CompM => {
            let (p_n, num_n) = tail.as_cell().ok_or(VerifyError::InvalidZkProofStructure)?;
            budget.charge(DIGEST_LENGTH + 1)?;
            let p = decode_digest_belts(p_n.as_ref())?;
            let num = num_n.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?;
            ensure_based(num)?;
            Ok(ProofData::CompM { p, num })
        }
        ProofDataTag::Evals => Ok(ProofData::Evals(decode_fpoly(
            tail.as_ref(),
            hardened,
            budget,
        )?)),
        ProofDataTag::Heights => {
            let heights = decode_hoon_list(tail.as_ref(), MAX_HEIGHTS_LEN, |item| {
                budget.charge(1)?;
                let h = item.as_u64().ok_or(VerifyError::InvalidZkProofStructure)?;
                ensure_based(h)?;
                Ok(h)
            })?;
            Ok(ProofData::Heights(heights))
        }
        ProofDataTag::Poly => {
            let (coeffs, exact_shape) = decode_poly_words(tail.as_ref(), 1, hardened, budget)?;
            Ok(ProofData::Poly {
                coeffs,
                exact_shape,
            })
        }
    }
}
