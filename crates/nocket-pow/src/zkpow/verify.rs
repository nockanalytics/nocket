//! Pure-Rust hardened `ZkPow` STARK & FRI verifier (`zkvm-jetpack/src/form/verify.rs`).
//!
//! Strictly accepts hardened `ProofVersion::V3 | ProofVersion::V5` (`TC-08`), computes all
//! puzzle `TreeSnapshot`s directly with zero `Rc<Noun>` materialization (`SEC-01`), drives
//! terminal decoding from `TableMeta.terminal_felts` (`TC-01`), and enforces deterministic
//! Merkle + DEEP + per-table trace degree-normalization spot checks.

use alloc::vec;
use alloc::vec::Vec;

use crate::epoch::ProofVersion;
use crate::error::VerifyError;
use crate::tip5::DIGEST_LENGTH;
use crate::zkpow::constraints::{ConstraintSchema, ZkConstraintTable};
use crate::zkpow::eval::{
    eval_composition_poly, evaluate_deep, evaluate_trace_degree_normalization,
};
use crate::zkpow::field::{Belt, Felt};
use crate::zkpow::fri::{fri_verify, FriVerifyOutput};
use crate::zkpow::identity::hash_proof_data;
use crate::zkpow::merk::{depth_for_len, index_to_axis, verify_merk_proof};
use crate::zkpow::poly::{bpeval_lift, fpeval, is_canonical_bpoly};
use crate::zkpow::proof::{Proof, ProofData, ProofPathBf, SHAPE_WALK_MAX_NODES};
use crate::zkpow::stark::{
    degree_processing, tables_for_version, validate_heights, StarkCalc, TableMeta,
    MAX_PUBLIC_PUZZLE_LEN, MAX_SAMPLE_ITERS,
};
use crate::zkpow::tog::{hash_bpoly_leaf, Tog};

// Sole stored challenge-round counts (`verify.rs:97-111`, `challenges.rs:7-33`, `TC-02`).
pub(crate) const CHAL_RD1_FELTS: usize = 14;
pub(crate) const CHAL_RD2_FELTS: usize = 12;
const AUGMENT_FELTS: usize = 2;

pub(crate) const NUM_EXT_CHALS: u32 = (CHAL_RD1_FELTS * 3) as u32;
pub(crate) const NUM_MEGA_EXT_CHALS: u32 = (CHAL_RD2_FELTS * 3) as u32;
const TOTAL_AUGMENTED_CHAL_BELTS: usize = (CHAL_RD1_FELTS + CHAL_RD2_FELTS + AUGMENT_FELTS) * 3;

/// Closed typed index into the base challenge vector (`verify.rs:97-111`, `TC-02`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(crate) enum ChallengeSlot {
    A = 0,
    B = 1,
    C = 2,
    Alf = 13,
    J = 14,
    K = 15,
    L = 16,
    M = 17,
    Z = 23,
}

/// Extract one cubic-extension challenge at `slot` from a base-field challenge slice.
pub(crate) fn felt_at(chals: &[Belt], slot: ChallengeSlot) -> Result<Felt, VerifyError> {
    let base = (slot as usize) * 3;
    let slice = chals
        .get(base..base + 3)
        .ok_or(VerifyError::ZkLinkingMismatch)?;
    Ok(Felt::from_belts([slice[0], slice[1], slice[2]]))
}

/// Immutable incremental Fiat-Shamir proof stream (`proof.rs:1209-1262`, `tog.rs:167-205`).
pub(crate) struct ProofStream<'a> {
    proof: &'a Proof,
    cursor: usize,
    committed: usize,
    committed_tog: Tog,
}

impl<'a> ProofStream<'a> {
    pub(crate) fn new(proof: &'a Proof) -> Result<Self, VerifyError> {
        proof.check_fresh_stream()?;
        Ok(Self {
            proof,
            cursor: 0,
            committed: 0,
            committed_tog: Tog::new(),
        })
    }

    pub(crate) fn pull(&mut self) -> Result<&'a ProofData, VerifyError> {
        let obj = self
            .proof
            .objects
            .get(self.cursor)
            .ok_or(VerifyError::InvalidZkProofStream)?;
        self.cursor += 1;
        Ok(obj)
    }

    pub(crate) fn transcript_rng(&mut self) -> Result<Tog, VerifyError> {
        while self.committed < self.cursor {
            let hash = hash_proof_data(&self.proof.objects[self.committed])?;
            self.committed_tog.absorb(&hash)?;
            self.committed += 1;
        }
        Ok(self.committed_tog.clone())
    }

    pub(crate) fn finish(&self) -> Result<(), VerifyError> {
        if self.cursor != self.proof.objects.len() {
            return Err(VerifyError::InvalidZkProofStream);
        }
        Ok(())
    }
}

/// Deferred Tip5 Merkle inclusion check borrowing its path directly from `Proof`.
pub(crate) struct MerkCheck<'a> {
    pub leaf: [u64; DIGEST_LENGTH],
    pub axis: u64,
    pub root: [u64; DIGEST_LENGTH],
    pub path: &'a [[u64; DIGEST_LENGTH]],
}

/// Polynomial fingerprint of a Nock noun tree (`gen_trace.rs:40-85`, `verify.rs:176-182`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TreeSnapshot {
    pub size: Felt,
    pub leaf: Felt,
    pub dyck: Felt,
    pub is_atom: bool,
}

/// Single owner of the `gen_trace.rs:40-85` pre-order tree polynomial recurrence.
struct TreeAcc {
    size: Felt,
    leaf: Felt,
    dyck: Felt,
}

impl TreeAcc {
    const fn new() -> Self {
        Self {
            size: Felt::ONE,
            leaf: Felt::ZERO,
            dyck: Felt::ZERO,
        }
    }

    #[inline(always)]
    fn enter_cell(&mut self, alf: Felt) {
        self.dyck = self.dyck * alf;
    }

    #[inline(always)]
    fn mid_cell(&mut self, alf: Felt) {
        self.dyck = self.dyck * alf + Felt::ONE;
    }

    #[inline(always)]
    fn atom(&mut self, val: Belt, alf: Felt) {
        self.size = self.size * alf;
        self.leaf = self.leaf * alf + Felt::lift(val);
    }

    #[inline(always)]
    fn pair_atoms(&mut self, a: Belt, b: Belt, alf: Felt) {
        self.enter_cell(alf);
        self.atom(a, alf);
        self.mid_cell(alf);
        self.atom(b, alf);
    }

    const fn finish(self, is_atom: bool) -> TreeSnapshot {
        TreeSnapshot {
            size: self.size,
            leaf: self.leaf,
            dyck: self.dyck,
            is_atom,
        }
    }
}

/// Validate public puzzle leaf count (`verify.rs:979-990`, `TC-03`).
pub(crate) fn validate_puzzle_metadata(len: u64) -> Result<(), VerifyError> {
    if len == 0 || !len.is_power_of_two() || len > MAX_PUBLIC_PUZZLE_LEN {
        return Err(VerifyError::InvalidPuzzleWitness);
    }
    Ok(())
}

/// Deterministically sample `len` puzzle subject leaves via one single 10-belt `Tog::absorb`
/// of `[com[0..5], nonce[0..5]]` (`verify.rs:1018-1033`, `SEC-03`).
pub(crate) fn sample_puzzle_leaves(
    com: &[u64; DIGEST_LENGTH],
    nonce: &[u64; DIGEST_LENGTH],
    len: u64,
) -> Result<Vec<Belt>, VerifyError> {
    validate_puzzle_metadata(len)?;
    let count = u32::try_from(len).map_err(|_| VerifyError::InvalidPuzzleWitness)?;
    let mut seed = [0u64; DIGEST_LENGTH * 2];
    seed[..DIGEST_LENGTH].copy_from_slice(com);
    seed[DIGEST_LENGTH..].copy_from_slice(nonce);
    let mut rng = Tog::new();
    rng.absorb(&seed)?;
    rng.belts(count)
}

/// Streaming zero-`Rc<Noun>` validator and `TreeSnapshot` builder for the puzzle product
/// `(leaf, dyck)` (`proof.rs:1631-1707` + `gen_trace.rs:40-85`, `SEC-01`).
pub(crate) fn product_tree_snapshot(
    leaf: &[u64],
    dyck: &[u64],
    alf: Felt,
) -> Result<TreeSnapshot, VerifyError> {
    #[repr(u8)]
    enum Step {
        Parse = 0,
        ExpectOneThenTail = 1,
        BuildCell = 2,
    }

    let total_nodes = leaf
        .len()
        .checked_add(dyck.len() / 2)
        .ok_or(VerifyError::InvalidPuzzleWitness)?;
    if total_nodes > SHAPE_WALK_MAX_NODES {
        return Err(VerifyError::InvalidPuzzleWitness);
    }

    let mut work = vec![Step::Parse];
    let mut values_depth = 0usize;
    let mut leaf_index = 0usize;
    let mut dyck_index = 0usize;
    let mut visited = 0usize;
    let mut acc = TreeAcc::new();

    while let Some(step) = work.pop() {
        match step {
            Step::Parse => {
                visited = visited
                    .checked_add(1)
                    .ok_or(VerifyError::InvalidPuzzleWitness)?;
                if visited > SHAPE_WALK_MAX_NODES {
                    return Err(VerifyError::InvalidPuzzleWitness);
                }
                match dyck.get(dyck_index) {
                    Some(&0) => {
                        dyck_index = dyck_index
                            .checked_add(1)
                            .ok_or(VerifyError::InvalidPuzzleWitness)?;
                        acc.enter_cell(alf);
                        work.push(Step::BuildCell);
                        work.push(Step::ExpectOneThenTail);
                        work.push(Step::Parse);
                    }
                    Some(&1) | None => {
                        let &raw = leaf
                            .get(leaf_index)
                            .ok_or(VerifyError::InvalidPuzzleWitness)?;
                        let belt = Belt::new(raw).map_err(|_| VerifyError::InvalidPuzzleWitness)?;
                        leaf_index = leaf_index
                            .checked_add(1)
                            .ok_or(VerifyError::InvalidPuzzleWitness)?;
                        values_depth = values_depth
                            .checked_add(1)
                            .ok_or(VerifyError::InvalidPuzzleWitness)?;
                        acc.atom(belt, alf);
                    }
                    Some(_) => return Err(VerifyError::InvalidPuzzleWitness),
                }
            }
            Step::ExpectOneThenTail => {
                if dyck.get(dyck_index) != Some(&1) {
                    return Err(VerifyError::InvalidPuzzleWitness);
                }
                dyck_index = dyck_index
                    .checked_add(1)
                    .ok_or(VerifyError::InvalidPuzzleWitness)?;
                acc.mid_cell(alf);
                work.push(Step::Parse);
            }
            Step::BuildCell => {
                if values_depth < 2 {
                    return Err(VerifyError::InvalidPuzzleWitness);
                }
                values_depth -= 1;
            }
        }
    }

    if leaf_index != leaf.len() || dyck_index != dyck.len() || values_depth != 1 {
        return Err(VerifyError::InvalidPuzzleWitness);
    }

    Ok(acc.finish(dyck.is_empty()))
}

fn walk_balanced_leaves(acc: &mut TreeAcc, leaves: &[Belt], alf: Felt) {
    if leaves.len() == 1 {
        acc.atom(leaves[0], alf);
        return;
    }
    let mid = leaves.len() / 2;
    acc.enter_cell(alf);
    walk_balanced_leaves(acc, &leaves[..mid], alf);
    acc.mid_cell(alf);
    walk_balanced_leaves(acc, &leaves[mid..], alf);
}

/// Zero-`Rc<Noun>` `TreeSnapshot` for the balanced binary puzzle subject (depth `<= MAX_PUZZLE_DEPTH`).
pub(crate) fn subject_tree_snapshot(
    leaves: &[Belt],
    alf: Felt,
) -> Result<TreeSnapshot, VerifyError> {
    let len = u64::try_from(leaves.len()).map_err(|_| VerifyError::InvalidPuzzleWitness)?;
    validate_puzzle_metadata(len)?;
    let mut acc = TreeAcc::new();
    walk_balanced_leaves(&mut acc, leaves, alf);
    Ok(acc.finish(leaves.len() == 1))
}

/// Zero-`Rc<Noun>`, O(`len`) time, O(1) stack `TreeSnapshot` for `build_powork(len)`
/// (`verify.rs:1051-1069`, `gen_trace.rs:40-85`, `SEC-01`).
///
/// `build_powork(len)` produces `[head_{len-1} [head_{len-2} ... [head_0 [1 0]]...]]` where
/// `head_i = [6 [[3 [0 hed]] [[0 0] [0 hed]]]]` with `hed = len + i`. Because `Dyck::One` is
/// emitted strictly between each cell's head and tail, each spine iteration emits `enter_cell`,
/// `head_i`, and `mid_cell`, followed after the loop by `[1 0]`.
pub(crate) fn formula_tree_snapshot(len: u64, alf: Felt) -> Result<TreeSnapshot, VerifyError> {
    validate_puzzle_metadata(len)?;
    let mut acc = TreeAcc::new();
    let three = Belt::from_based(3);
    let six = Belt::from_based(6);

    for i in (0..len).rev() {
        let hed = len
            .checked_add(i)
            .ok_or(VerifyError::InvalidPuzzleWitness)?;
        let hed_belt = Belt::new(hed).map_err(|_| VerifyError::InvalidPuzzleWitness)?;

        // Outer spine cell [head_i, tail].
        acc.enter_cell(alf);
        // head_i = [6 [[3 [0 hed]] [[0 0] [0 hed]]]]
        acc.enter_cell(alf);
        acc.atom(six, alf);
        acc.mid_cell(alf);
        acc.enter_cell(alf); // [[3 [0 hed]] [[0 0] [0 hed]]]
        acc.enter_cell(alf); // [3 [0 hed]]
        acc.atom(three, alf);
        acc.mid_cell(alf);
        acc.pair_atoms(Belt::ZERO, hed_belt, alf); // [0 hed]
        acc.mid_cell(alf);
        acc.enter_cell(alf); // [[0 0] [0 hed]]
        acc.pair_atoms(Belt::ZERO, Belt::ZERO, alf); // [0 0]
        acc.mid_cell(alf);
        acc.pair_atoms(Belt::ZERO, hed_belt, alf); // [0 hed]
                                                   // Spine midpoint before tail.
        acc.mid_cell(alf);
    }

    // Base tail [1 0].
    acc.pair_atoms(Belt::ONE, Belt::ZERO, alf);
    Ok(acc.finish(false))
}

/// Append `inv(alf)` and `input_ifp = a * subject.size + b * subject.dyck + c * subject.leaf`
/// to the 78-belt base challenge vector (`challenges.rs:9-33`).
pub(crate) fn augment_challenges(
    chals: &mut Vec<Belt>,
    subject: &TreeSnapshot,
) -> Result<(), VerifyError> {
    let a = felt_at(chals, ChallengeSlot::A)?;
    let b = felt_at(chals, ChallengeSlot::B)?;
    let c = felt_at(chals, ChallengeSlot::C)?;
    let alf = felt_at(chals, ChallengeSlot::Alf)?;

    let inv_alf = alf.inv()?;
    let input_ifp = a * subject.size + (b * subject.dyck + c * subject.leaf);
    chals.extend_from_slice(&inv_alf.belts());
    chals.extend_from_slice(&input_ifp.belts());
    if chals.len() != TOTAL_AUGMENTED_CHAL_BELTS {
        return Err(VerifyError::ZkLinkingMismatch);
    }
    Ok(())
}

/// Decoded terminal Felt values across `[memory, compute]` (`verify.rs:195-212`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TerminalLookup {
    pub memory_nc: Felt,
    pub memory_kvs: Felt,
    pub memory_decode: Felt,
    pub memory_op0: Felt,
    pub compute_s_size: Felt,
    pub compute_s_leaf: Felt,
    pub compute_s_dyck: Felt,
    pub compute_f_size: Felt,
    pub compute_f_leaf: Felt,
    pub compute_f_dyck: Felt,
    pub compute_e_size: Felt,
    pub compute_e_leaf: Felt,
    pub compute_e_dyck: Felt,
    pub compute_decode: Felt,
    pub compute_op0: Felt,
}

fn read_felt_at(belts: &[Belt], felt_idx: usize) -> Result<Felt, VerifyError> {
    let base = felt_idx
        .checked_mul(3)
        .ok_or(VerifyError::ZkLinkingMismatch)?;
    let slice = belts
        .get(base..base + 3)
        .ok_or(VerifyError::ZkLinkingMismatch)?;
    Ok(Felt::from_belts([slice[0], slice[1], slice[2]]))
}

/// Decode terminal buffer and per-table `dyn_list` slices driven strictly by `TableMeta.terminal_felts`
/// in canonical `[memory, compute]` order (`TC-01`, `verify.rs:1097-1136`).
pub(crate) fn decode_terminals<'a>(
    metas: &[TableMeta; 2],
    terminals: &'a [Belt],
) -> Result<(TerminalLookup, [&'a [Belt]; 2]), VerifyError> {
    let mem_belts = metas[0].terminal_belts();
    let comp_belts = metas[1].terminal_belts();
    let expected = mem_belts
        .checked_add(comp_belts)
        .ok_or(VerifyError::ZkLinkingMismatch)?;
    if terminals.len() != expected {
        return Err(VerifyError::ZkLinkingMismatch);
    }

    let mem = &terminals[..mem_belts];
    let comp = &terminals[mem_belts..];
    let lookup = TerminalLookup {
        memory_nc: read_felt_at(mem, 0)?,
        memory_kvs: read_felt_at(mem, 1)?,
        memory_decode: read_felt_at(mem, 2)?,
        memory_op0: read_felt_at(mem, 3)?,
        compute_s_size: read_felt_at(comp, 0)?,
        compute_s_leaf: read_felt_at(comp, 1)?,
        compute_s_dyck: read_felt_at(comp, 2)?,
        compute_f_size: read_felt_at(comp, 3)?,
        compute_f_leaf: read_felt_at(comp, 4)?,
        compute_f_dyck: read_felt_at(comp, 5)?,
        compute_e_size: read_felt_at(comp, 6)?,
        compute_e_leaf: read_felt_at(comp, 7)?,
        compute_e_dyck: read_felt_at(comp, 8)?,
        compute_decode: read_felt_at(comp, 9)?,
        compute_op0: read_felt_at(comp, 10)?,
    };
    Ok((lookup, [mem, comp]))
}

#[inline(always)]
fn compress_tree(j: Felt, k: Felt, l: Felt, tree: &TreeSnapshot) -> Felt {
    j * tree.size + k * tree.dyck + l * tree.leaf
}

/// Verify all 13 exact terminal-table linking equalities (`verify.rs:1150-1241`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_linking(
    subject: &TreeSnapshot,
    formula: &TreeSnapshot,
    product: &TreeSnapshot,
    terminals: &TerminalLookup,
    j: Felt,
    k: Felt,
    l: Felt,
    m: Felt,
    z: Felt,
) -> Result<(), VerifyError> {
    let ifp_f = compress_tree(j, k, l, formula);
    let ifp_s = compress_tree(j, k, l, subject);

    let memory_nc_expected = if subject.is_atom { z } else { z * z };
    if memory_nc_expected != terminals.memory_nc {
        return Err(VerifyError::ZkLinkingMismatch);
    }

    let memory_kvs_expected = if subject.is_atom {
        z * ifp_f
    } else {
        z * (ifp_s + m) + (z * z) * ifp_f
    };
    if memory_kvs_expected != terminals.memory_kvs {
        return Err(VerifyError::ZkLinkingMismatch);
    }

    if subject.size != terminals.compute_s_size
        || subject.dyck != terminals.compute_s_dyck
        || subject.leaf != terminals.compute_s_leaf
        || formula.size != terminals.compute_f_size
        || formula.dyck != terminals.compute_f_dyck
        || formula.leaf != terminals.compute_f_leaf
        || product.size != terminals.compute_e_size
        || product.dyck != terminals.compute_e_dyck
        || product.leaf != terminals.compute_e_leaf
        || terminals.compute_decode != terminals.memory_decode
        || terminals.compute_op0 != terminals.memory_op0
    {
        return Err(VerifyError::ZkLinkingMismatch);
    }

    Ok(())
}

/// Slice flat composition weights into per-table weight slices (`verify.rs:1339-1373`).
pub(crate) fn build_weight_map<'a>(
    weights: &'a [Belt],
    table: &ZkConstraintTable,
    include_extra: bool,
) -> Result<Vec<&'a [Belt]>, VerifyError> {
    let mut map = Vec::with_capacity(table.tables().len());
    let mut offset = 0usize;
    for tbl in table.tables() {
        let count = tbl.counts().total(include_extra)?;
        let needed = count
            .checked_mul(2)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let end = offset
            .checked_add(needed)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let slice = weights
            .get(offset..end)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        map.push(slice);
        offset = end;
    }
    if offset != weights.len() {
        return Err(VerifyError::ZkCompositionMismatch);
    }
    Ok(map)
}

/// Sample the out-of-domain DEEP challenge (`c^n != 1 && c^n != g^n`), bounded by `MAX_SAMPLE_ITERS`.
pub(crate) fn sample_deep_challenge(rng: &mut Tog, calc: &StarkCalc) -> Result<Felt, VerifyError> {
    let n = calc.fri.init_domain_len;
    let exp_offset = Felt::lift(calc.fri.generator.pow(n));
    for _ in 0..MAX_SAMPLE_ITERS {
        let candidate = rng.felt();
        let exp_candidate = candidate.pow(n);
        if exp_candidate != Felt::ONE && exp_candidate != exp_offset {
            return Ok(candidate);
        }
    }
    Err(VerifyError::ZkFriVerificationFailed)
}

pub(crate) fn assemble_trace_elems(
    base: &[Belt],
    ext: &[Belt],
    mega: &[Belt],
    metas: &[TableMeta],
) -> Result<Vec<Belt>, VerifyError> {
    let mut base_total = 0usize;
    let mut ext_total = 0usize;
    let mut mega_total = 0usize;
    for m in metas {
        base_total = base_total
            .checked_add(
                usize::try_from(m.base_width).map_err(|_| VerifyError::InvalidZkProofStream)?,
            )
            .ok_or(VerifyError::InvalidZkProofStream)?;
        ext_total = ext_total
            .checked_add(
                usize::try_from(m.ext_width).map_err(|_| VerifyError::InvalidZkProofStream)?,
            )
            .ok_or(VerifyError::InvalidZkProofStream)?;
        mega_total = mega_total
            .checked_add(
                usize::try_from(m.mega_ext_width).map_err(|_| VerifyError::InvalidZkProofStream)?,
            )
            .ok_or(VerifyError::InvalidZkProofStream)?;
    }

    if base.len() != base_total || ext.len() != ext_total || mega.len() != mega_total {
        return Err(VerifyError::InvalidZkProofStream);
    }

    let total = base_total
        .checked_add(ext_total)
        .and_then(|v| v.checked_add(mega_total))
        .ok_or(VerifyError::InvalidZkProofStream)?;
    let mut trace_elems = Vec::with_capacity(total);
    let mut base_off = 0usize;
    let mut ext_off = 0usize;
    let mut mega_off = 0usize;

    for m in metas {
        let bw = m.base_width as usize;
        let ew = m.ext_width as usize;
        let mw = m.mega_ext_width as usize;
        trace_elems.extend_from_slice(&base[base_off..base_off + bw]);
        trace_elems.extend_from_slice(&ext[ext_off..ext_off + ew]);
        trace_elems.extend_from_slice(&mega[mega_off..mega_off + mw]);
        base_off += bw;
        ext_off += ew;
        mega_off += mw;
    }

    Ok(trace_elems)
}

fn pull_mroot<'a>(stream: &mut ProofStream<'a>) -> Result<[u64; DIGEST_LENGTH], VerifyError> {
    match stream.pull()? {
        ProofData::MRoot { p } => Ok(*p),
        _ => Err(VerifyError::InvalidZkProofStream),
    }
}

fn pull_evals<'a>(stream: &mut ProofStream<'a>) -> Result<&'a [Felt], VerifyError> {
    match stream.pull()? {
        ProofData::Evals(vals) => Ok(vals.as_slice()),
        _ => Err(VerifyError::InvalidZkProofStream),
    }
}

fn pull_mpathbf<'a>(stream: &mut ProofStream<'a>) -> Result<&'a ProofPathBf, VerifyError> {
    match stream.pull()? {
        ProofData::MPathBf(path) => Ok(path),
        _ => Err(VerifyError::InvalidZkProofStream),
    }
}

struct DeepSpotCheck<'a> {
    idx: u64,
    trace_elems: Vec<Belt>,
    comp_elems: &'a [Belt],
    deep_elem: Felt,
}

/// Shared steps 18–21 of `verify_zk_stark`: pull trace/composition `MPathBf` openings for all
/// FRI spot checks, assemble `trace_elems`, enforce exact stream exhaustion, verify every
/// Merkle opening deterministically, and check DEEP + trace degree normalization (`TC-07`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_spot_check_openings<'a>(
    calc: &StarkCalc,
    stream: &mut ProofStream<'a>,
    fri_output: FriVerifyOutput<'a>,
    base_root: [u64; DIGEST_LENGTH],
    ext_root: [u64; DIGEST_LENGTH],
    mega_ext_root: [u64; DIGEST_LENGTH],
    comp_root: [u64; DIGEST_LENGTH],
    num_comp_pieces: u64,
    heights: &[u64],
    metas: &[TableMeta],
    trace_evaluations: &[Felt],
    extra_trace_evaluations: &[Felt],
    composition_piece_evaluations: &[Felt],
    deep_weights: &[Felt],
    deep_challenge: Felt,
    extra_comp_eval_point: Felt,
) -> Result<(), VerifyError> {
    let num_comp_pieces_usize =
        usize::try_from(num_comp_pieces).map_err(|_| VerifyError::InvalidZkProofStream)?;
    let init_domain_len = calc.fri.init_domain_len;
    let folding_deg = calc.fri.folding_deg;
    if folding_deg == 0 || !init_domain_len.is_multiple_of(folding_deg) {
        return Err(VerifyError::ZkFriVerificationFailed);
    }
    let axis_depth = depth_for_len(init_domain_len);
    let deep_span = init_domain_len / folding_deg;

    let mut merks = fri_output.merks;
    let mut spot_checks = Vec::with_capacity(fri_output.indices.len());

    for &idx in &fri_output.indices {
        let axis = index_to_axis(axis_depth, idx)?;
        let base_open = pull_mpathbf(stream)?;
        let ext_open = pull_mpathbf(stream)?;
        let mega_open = pull_mpathbf(stream)?;
        let comp_open = pull_mpathbf(stream)?;

        if comp_open.leaf.len() != num_comp_pieces_usize {
            return Err(VerifyError::InvalidZkProofStream);
        }

        merks.push(MerkCheck {
            leaf: hash_bpoly_leaf(&base_open.leaf)?,
            axis,
            root: base_root,
            path: base_open.path.as_slice(),
        });
        merks.push(MerkCheck {
            leaf: hash_bpoly_leaf(&ext_open.leaf)?,
            axis,
            root: ext_root,
            path: ext_open.path.as_slice(),
        });
        merks.push(MerkCheck {
            leaf: hash_bpoly_leaf(&mega_open.leaf)?,
            axis,
            root: mega_ext_root,
            path: mega_open.path.as_slice(),
        });
        merks.push(MerkCheck {
            leaf: hash_bpoly_leaf(&comp_open.leaf)?,
            axis,
            root: comp_root,
            path: comp_open.path.as_slice(),
        });

        let trace_elems =
            assemble_trace_elems(&base_open.leaf, &ext_open.leaf, &mega_open.leaf, metas)?;
        let coset_idx = idx % deep_span;
        let entry =
            usize::try_from(idx / deep_span).map_err(|_| VerifyError::ZkFriVerificationFailed)?;
        let coset = fri_output
            .deep_cosets
            .get(&coset_idx)
            .copied()
            .ok_or(VerifyError::ZkFriVerificationFailed)?;
        let &deep_elem = coset
            .get(entry)
            .ok_or(VerifyError::ZkFriVerificationFailed)?;

        spot_checks.push(DeepSpotCheck {
            idx,
            trace_elems,
            comp_elems: comp_open.leaf.as_slice(),
            deep_elem,
        });
    }

    stream.finish()?;

    for m in &merks {
        verify_merk_proof(m.leaf, m.axis, m.root, m.path)?;
    }

    let mut all_evals = Vec::with_capacity(trace_evaluations.len() + extra_trace_evaluations.len());
    all_evals.extend_from_slice(trace_evaluations);
    all_evals.extend_from_slice(extra_trace_evaluations);

    let omega = Felt::lift(calc.fri.omega);
    let base_deep_weights_len = trace_evaluations
        .len()
        .checked_add(extra_trace_evaluations.len())
        .and_then(|v| v.checked_add(composition_piece_evaluations.len()))
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    let base_deep_weights = deep_weights
        .get(..base_deep_weights_len)
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    let norm_weights = deep_weights
        .get(base_deep_weights_len..)
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;

    for elem in &spot_checks {
        let deep_part = evaluate_deep(
            &all_evals,
            composition_piece_evaluations,
            &elem.trace_elems,
            elem.comp_elems,
            num_comp_pieces,
            base_deep_weights,
            heights,
            metas,
            omega,
            elem.idx,
            deep_challenge,
            extra_comp_eval_point,
        )?;
        let x = Felt::lift(calc.fri.generator) * omega.pow(elem.idx);
        let degree_part = evaluate_trace_degree_normalization(
            &elem.trace_elems,
            norm_weights,
            heights,
            metas,
            x,
        )?;
        if deep_part + degree_part != elem.deep_elem {
            return Err(VerifyError::ZkDeepVerificationFailed);
        }
    }

    Ok(())
}

/// Complete pure-Rust hardened `ZkPow` STARK & FRI verifier (`ProofVersion::V3 | ProofVersion::V5`).
pub(crate) fn verify_zk_stark(proof: &Proof, table: &ZkConstraintTable) -> Result<(), VerifyError> {
    if table.schema() != ConstraintSchema::V2
        || !matches!(proof.version, ProofVersion::V3 | ProofVersion::V5)
    {
        return Err(VerifyError::UnsupportedZkProofVersion(proof.version));
    }
    let metas = tables_for_version(proof.version);
    if table.tables().len() != metas.len() {
        return Err(VerifyError::InvalidZkConstraintTable);
    }

    let mut stream = ProofStream::new(proof)?;

    let (com, nonce, puzzle_len, puzzle_leaf, puzzle_dyck) = match stream.pull()? {
        ProofData::Puzzle {
            com,
            nonce,
            len,
            leaf,
            dyck,
        } => (*com, *nonce, *len, leaf.as_slice(), dyck.as_slice()),
        _ => return Err(VerifyError::InvalidZkProofStream),
    };
    validate_puzzle_metadata(puzzle_len)?;

    let heights = match stream.pull()? {
        ProofData::Heights(h) => h.as_slice(),
        _ => return Err(VerifyError::InvalidZkProofStream),
    };
    if heights.len() != metas.len() {
        return Err(VerifyError::InvalidStarkParams);
    }
    validate_heights(heights)?;

    let calc = StarkCalc::new(heights)?;
    if proof.objects.len() != calc.expected_num_proof_items()? {
        return Err(VerifyError::InvalidZkProofStream);
    }

    let subject_leaves = sample_puzzle_leaves(&com, &nonce, puzzle_len)?;

    let base_root = pull_mroot(&mut stream)?;
    let round1_chals = stream.transcript_rng()?.belts(NUM_EXT_CHALS)?;
    let ext_root = pull_mroot(&mut stream)?;
    let round2_chals = stream.transcript_rng()?.belts(NUM_MEGA_EXT_CHALS)?;

    let mut challenges = Vec::with_capacity(TOTAL_AUGMENTED_CHAL_BELTS);
    challenges.extend_from_slice(&round1_chals);
    challenges.extend_from_slice(&round2_chals);

    let alf = felt_at(&challenges, ChallengeSlot::Alf)?;
    let tree_subject = subject_tree_snapshot(&subject_leaves, alf)?;
    let tree_formula = formula_tree_snapshot(puzzle_len, alf)?;
    let tree_product = product_tree_snapshot(puzzle_leaf, puzzle_dyck, alf)?;
    augment_challenges(&mut challenges, &tree_subject)?;

    let j = felt_at(&challenges, ChallengeSlot::J)?;
    let k = felt_at(&challenges, ChallengeSlot::K)?;
    let l = felt_at(&challenges, ChallengeSlot::L)?;
    let m = felt_at(&challenges, ChallengeSlot::M)?;
    let z = felt_at(&challenges, ChallengeSlot::Z)?;

    let terminals = match stream.pull()? {
        ProofData::Terms(t) => t.as_slice(),
        _ => return Err(VerifyError::InvalidZkProofStream),
    };
    let (terminal_lookup, dyn_list) = decode_terminals(metas, terminals)?;
    verify_linking(
        &tree_subject,
        &tree_formula,
        &tree_product,
        &terminal_lookup,
        j,
        k,
        l,
        m,
        z,
    )?;

    let total_extra_slots = table.total_constraint_slots(true)?;
    let extra_weight_count = u32::try_from(
        total_extra_slots
            .checked_mul(2)
            .ok_or(VerifyError::ZkCompositionMismatch)?,
    )
    .map_err(|_| VerifyError::ZkCompositionMismatch)?;
    let extra_comp_weights = stream.transcript_rng()?.belts(extra_weight_count)?;
    let extra_weight_map = build_weight_map(&extra_comp_weights, table, true)?;

    let extra_degrees = degree_processing(heights, true, table)?;
    let base_degrees = degree_processing(heights, false, table)?;

    let extra_comp_bpoly = match stream.pull()? {
        ProofData::Poly { coeffs, .. } => coeffs.as_slice(),
        _ => return Err(VerifyError::InvalidZkProofStream),
    };
    let max_extra_len = extra_degrees
        .fri_degree_bound
        .checked_add(1)
        .ok_or(VerifyError::ZkCompositionMismatch)?;
    let extra_bpoly_len_u64 =
        u64::try_from(extra_comp_bpoly.len()).map_err(|_| VerifyError::ZkCompositionMismatch)?;
    if !is_canonical_bpoly(extra_comp_bpoly) || extra_bpoly_len_u64 > max_extra_len {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let extra_comp_eval_point = stream.transcript_rng()?.felt();
    let extra_trace_evaluations = pull_evals(&mut stream)?;

    let total_cols = metas.iter().try_fold(0usize, |acc, meta| {
        let w =
            usize::try_from(meta.full_width()).map_err(|_| VerifyError::ZkCompositionMismatch)?;
        acc.checked_add(w).ok_or(VerifyError::ZkCompositionMismatch)
    })?;
    let expected_evals_len = total_cols
        .checked_mul(2)
        .ok_or(VerifyError::ZkCompositionMismatch)?;
    if extra_trace_evaluations.len() != expected_evals_len {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let extra_comp_eval = eval_composition_poly(
        extra_trace_evaluations,
        heights,
        &extra_degrees,
        table,
        &dyn_list,
        &extra_weight_map,
        &challenges,
        extra_comp_eval_point,
        metas,
        true,
    )?;
    if extra_comp_eval != bpeval_lift(extra_comp_bpoly, extra_comp_eval_point) {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let mega_ext_root = pull_mroot(&mut stream)?;
    let total_base_slots = table.total_constraint_slots(false)?;
    let comp_weight_count = u32::try_from(
        total_base_slots
            .checked_mul(2)
            .ok_or(VerifyError::ZkCompositionMismatch)?,
    )
    .map_err(|_| VerifyError::ZkCompositionMismatch)?;
    let comp_weights = stream.transcript_rng()?.belts(comp_weight_count)?;
    let comp_weight_map = build_weight_map(&comp_weights, table, false)?;

    let (comp_root, num_comp_pieces) = match stream.pull()? {
        ProofData::CompM { p, num } => (*p, *num),
        _ => return Err(VerifyError::InvalidZkProofStream),
    };
    if num_comp_pieces != table.expected_composition_piece_count() {
        return Err(VerifyError::ZkCompositionMismatch);
    }
    let num_comp_pieces_usize =
        usize::try_from(num_comp_pieces).map_err(|_| VerifyError::ZkCompositionMismatch)?;

    let mut deep_rng = stream.transcript_rng()?;
    let deep_challenge = sample_deep_challenge(&mut deep_rng, &calc)?;
    let trace_evaluations = pull_evals(&mut stream)?;
    if trace_evaluations.len() != expected_evals_len {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    // Hardened post-commitment extra composition re-check at `deep_challenge`.
    let extra_comp_deep_eval = eval_composition_poly(
        trace_evaluations,
        heights,
        &extra_degrees,
        table,
        &dyn_list,
        &extra_weight_map,
        &challenges,
        deep_challenge,
        metas,
        true,
    )?;
    if extra_comp_deep_eval != bpeval_lift(extra_comp_bpoly, deep_challenge) {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let composition_piece_evaluations = pull_evals(&mut stream)?;
    if composition_piece_evaluations.len() != num_comp_pieces_usize {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let mut deep_weights_rng = stream.transcript_rng()?;

    let composition_eval = eval_composition_poly(
        trace_evaluations,
        heights,
        &base_degrees,
        table,
        &dyn_list,
        &comp_weight_map,
        &challenges,
        deep_challenge,
        metas,
        false,
    )?;
    let decomposition_eval = fpeval(composition_piece_evaluations, deep_challenge);
    if composition_eval != decomposition_eval {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let base_deep_weights_len = trace_evaluations
        .len()
        .checked_add(extra_trace_evaluations.len())
        .and_then(|v| v.checked_add(composition_piece_evaluations.len()))
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    let deep_weights_len = base_deep_weights_len
        .checked_add(total_cols)
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    let deep_weights_u32 =
        u32::try_from(deep_weights_len).map_err(|_| VerifyError::ZkDeepVerificationFailed)?;
    let deep_weights = deep_weights_rng.felts(deep_weights_u32)?;

    let deep_root = pull_mroot(&mut stream)?;
    let fri_output = fri_verify(&calc, &mut stream, deep_root)?;

    verify_spot_check_openings(
        &calc,
        &mut stream,
        fri_output,
        base_root,
        ext_root,
        mega_ext_root,
        comp_root,
        num_comp_pieces,
        heights,
        metas,
        trace_evaluations,
        extra_trace_evaluations,
        composition_piece_evaluations,
        &deep_weights,
        deep_challenge,
        extra_comp_eval_point,
    )
}
