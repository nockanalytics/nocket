use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::epoch::ProofVersion;
use crate::error::VerifyError;
use crate::header::ProofKind;
use crate::pack::parse_v1_page;
use crate::tip5::{hash_pair, DIGEST_LENGTH};
use crate::verify_page;
use crate::zkpow::constraints::{ConstraintEntry, PolySpan, UltraConstraint, ZkConstraintTable};
use crate::zkpow::eval::{eval_composition_poly, eval_mega_terms, product_slot, REUSE_THRESHOLD};
use crate::zkpow::field::{Belt, Felt};
use crate::zkpow::fri::fri_verify;
use crate::zkpow::merk::{depth_for_len, index_to_axis, verify_merk_proof};
use crate::zkpow::poly::fp_ntt;
use crate::zkpow::proof::{Proof, ProofData};
use crate::zkpow::stark::{
    degree_processing, tables_for_version, MegaFactor, MegaTyp, ProcessedDegrees, StarkCalc,
    TableMeta, MAX_PUBLIC_PUZZLE_LEN, MAX_TRACE_HEIGHT,
};
use crate::zkpow::tog::hash_bpoly_leaf;
use crate::zkpow::verify::{
    assemble_trace_elems, augment_challenges, build_weight_map, decode_terminals, felt_at,
    formula_tree_snapshot, product_tree_snapshot, sample_deep_challenge, sample_puzzle_leaves,
    subject_tree_snapshot, verify_linking, verify_spot_check_openings, verify_zk_stark,
    ChallengeSlot, ProofStream, TerminalLookup, TreeSnapshot, NUM_EXT_CHALS, NUM_MEGA_EXT_CHALS,
};

const MAINNET_ZKPOW_147499: &[u8] = include_bytes!("../../tests/fixtures/mainnet_zkpow_147499.jam");
const MAINNET_ZKPOW_206292: &[u8] = include_bytes!("../../tests/fixtures/mainnet_zkpow_206292.jam");

fn ok_or_panic<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn load_mainnet_proof(raw: &[u8], label: &str) -> Proof {
    let page = ok_or_panic(parse_v1_page(raw), label);
    ok_or_panic(
        Proof::from_noun(page.pow_artifact.as_ref(), page.height),
        label,
    )
}

fn flip_belt(b: Belt) -> Belt {
    b + Belt::ONE
}

fn flip_felt(f: Felt) -> Felt {
    f + Felt::ONE
}

// ---------------------------------------------------------------------------
// 1. Live Mainnet End-to-End Verification (V3 #147,499 & V5 #206,292)
// ---------------------------------------------------------------------------

#[test]
fn mainnet_v3_147499_and_v5_206292_verify_zk_stark_and_verify_page() {
    let table = ok_or_panic(ZkConstraintTable::load_v2(), "load_v2");

    for (label, raw, expected_ver) in [
        ("mainnet_147499_v3", MAINNET_ZKPOW_147499, ProofVersion::V3),
        ("mainnet_206292_v5", MAINNET_ZKPOW_206292, ProofVersion::V5),
    ] {
        let proof = load_mainnet_proof(raw, label);
        assert_eq!(proof.version, expected_ver);
        assert_eq!(
            verify_zk_stark(&proof, &table),
            Ok(()),
            "{label} must pass full pure-Rust ZkPow STARK + FRI verification"
        );
        let hdr = ok_or_panic(verify_page(raw), label);
        assert_eq!(hdr.pow_kind(), ProofKind::ZkPow, "{label}: pow_kind");
    }
}

// ---------------------------------------------------------------------------
// 2. Streaming TreeSnapshot Equivalence & Stack-Safety (SEC-01)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum RefTree {
    Atom(u64),
    Cell(alloc::boxed::Box<RefTree>, alloc::boxed::Box<RefTree>),
}

fn ref_tree_snapshot(tree: &RefTree, alf: Felt) -> TreeSnapshot {
    fn walk(node: &RefTree, alf: Felt, size: &mut Felt, leaf: &mut Felt, dyck: &mut Felt) {
        match node {
            RefTree::Atom(v) => {
                *size = *size * alf;
                *leaf = *leaf * alf + Felt::lift(Belt::from_based(*v));
            }
            RefTree::Cell(h, t) => {
                *dyck = *dyck * alf;
                walk(h, alf, size, leaf, dyck);
                *dyck = *dyck * alf + Felt::ONE;
                walk(t, alf, size, leaf, dyck);
            }
        }
    }

    let mut size = Felt::ONE;
    let mut leaf = Felt::ZERO;
    let mut dyck = Felt::ZERO;
    walk(tree, alf, &mut size, &mut leaf, &mut dyck);
    TreeSnapshot {
        size,
        leaf,
        dyck,
        is_atom: matches!(tree, RefTree::Atom(_)),
    }
}

fn ref_balanced(leaves: &[Belt]) -> RefTree {
    if leaves.len() == 1 {
        return RefTree::Atom(leaves[0].value());
    }
    let mid = leaves.len() / 2;
    RefTree::Cell(
        alloc::boxed::Box::new(ref_balanced(&leaves[..mid])),
        alloc::boxed::Box::new(ref_balanced(&leaves[mid..])),
    )
}

fn ref_powork(len: u64) -> RefTree {
    let cell = |a: RefTree, b: RefTree| {
        RefTree::Cell(alloc::boxed::Box::new(a), alloc::boxed::Box::new(b))
    };
    let mut form = cell(RefTree::Atom(1), RefTree::Atom(0));
    for i in 0..len {
        let hed = len + i;
        let axis_3 = cell(RefTree::Atom(3), cell(RefTree::Atom(0), RefTree::Atom(hed)));
        let zero_pair = cell(RefTree::Atom(0), RefTree::Atom(0));
        let final_axis = cell(RefTree::Atom(0), RefTree::Atom(hed));
        let head = cell(RefTree::Atom(6), cell(axis_3, cell(zero_pair, final_axis)));
        form = cell(head, form);
    }
    form
}

fn ref_flatten_leaf_dyck(tree: &RefTree, leaves: &mut Vec<u64>, dyck: &mut Vec<u64>) {
    match tree {
        RefTree::Atom(v) => leaves.push(*v),
        RefTree::Cell(h, t) => {
            dyck.push(0);
            ref_flatten_leaf_dyck(h, leaves, dyck);
            dyck.push(1);
            ref_flatten_leaf_dyck(t, leaves, dyck);
        }
    }
}

#[test]
fn streaming_tree_snapshots_match_recursive_reference_and_handle_max_limits_without_stack_overflow()
{
    let alf = Felt::from_belts([
        Belt::from_based(17),
        Belt::from_based(42),
        Belt::from_based(999_983),
    ]);

    for len in [1u64, 2, 4, 64] {
        let leaves: Vec<Belt> = (0..len).map(|i| Belt::from_based(i * 13 + 5)).collect();

        let ref_subj = ref_balanced(&leaves);
        let expected_subj = ref_tree_snapshot(&ref_subj, alf);
        let got_subj = ok_or_panic(subject_tree_snapshot(&leaves, alf), "subject");
        assert_eq!(got_subj, expected_subj, "subject len={len}");
        assert_eq!(got_subj.is_atom, len == 1);

        let ref_form = ref_powork(len);
        let expected_form = ref_tree_snapshot(&ref_form, alf);
        let got_form = ok_or_panic(formula_tree_snapshot(len, alf), "formula");
        assert_eq!(got_form, expected_form, "formula len={len}");

        let mut p_leaves = Vec::new();
        let mut p_dyck = Vec::new();
        ref_flatten_leaf_dyck(&ref_form, &mut p_leaves, &mut p_dyck);
        let got_prod = ok_or_panic(product_tree_snapshot(&p_leaves, &p_dyck, alf), "product");
        assert_eq!(got_prod, expected_form, "product len={len}");
    }

    // Single-atom product equivalence (dyck empty).
    let atom_prod = ok_or_panic(product_tree_snapshot(&[12345], &[], alf), "atom product");
    assert_eq!(atom_prod, ref_tree_snapshot(&RefTree::Atom(12345), alf));
    assert!(atom_prod.is_atom);

    // SEC-01 stress 1: MAX_PUBLIC_PUZZLE_LEN (65_536) succeeds with zero stack overflow & no false rejection.
    let max_formula = ok_or_panic(
        formula_tree_snapshot(MAX_PUBLIC_PUZZLE_LEN, alf),
        "max powork 65536",
    );
    assert!(!max_formula.is_atom);
    assert_ne!(max_formula.dyck, Felt::ZERO);

    // SEC-01 stress 2: 524,287-cell linear product (total_nodes = 524,288 + 524,287 = 1,048,575 <= 1,048,576).
    let num_cells = 524_287usize;
    let linear_leaves = vec![1u64; num_cells + 1];
    let mut linear_dyck = Vec::with_capacity(num_cells * 2);
    for _ in 0..num_cells {
        linear_dyck.push(0);
        linear_dyck.push(1);
    }
    let linear_prod = ok_or_panic(
        product_tree_snapshot(&linear_leaves, &linear_dyck, alf),
        "524,287-cell linear product",
    );
    assert!(!linear_prod.is_atom);
    assert_eq!(linear_prod.size, alf.pow((num_cells + 1) as u64));
}

// ---------------------------------------------------------------------------
// 3. Jet Equivalence Pins (TC-05): Shared Megas & Fibonacci Product Cache Collision
// ---------------------------------------------------------------------------

fn ref_eval_mega_uncached(
    table: &ZkConstraintTable,
    span: PolySpan,
    args: &[Felt],
    chals: &[Belt],
    dyns: &[Belt],
    deps: &[Felt],
) -> Result<Felt, VerifyError> {
    let mut sum = Felt::ZERO;
    for t in table.poly_terms(span) {
        let coeff = table.coeff(t.coeff_idx);
        if coeff.is_zero() {
            continue;
        }
        let mut prod = Felt::lift(coeff);
        for &encoded in table.monomial(t.monomial_id) {
            let f = MegaFactor::decode(encoded.value())?;
            let factor = match f.typ {
                MegaTyp::Con => Felt::ONE,
                MegaTyp::Rnd => Felt::lift(chals[f.idx].pow(f.exp)),
                MegaTyp::Dyn => Felt::lift(dyns[f.idx].pow(f.exp)),
                MegaTyp::Var => args[f.idx].pow(f.exp),
                MegaTyp::Com => deps[f.idx].pow(f.exp),
            };
            prod = prod * factor;
        }
        sum = sum + prod;
    }
    Ok(sum)
}

#[allow(clippy::too_many_arguments)]
fn ref_eval_group_unshared(
    table: &ZkConstraintTable,
    entries: &[ConstraintEntry],
    degs_list: &[Vec<u64>],
    dyns: &[Belt],
    evals: &[Felt],
    weights: &[Belt],
    chals: &[Belt],
    bound: u64,
    x: Felt,
) -> Result<Felt, VerifyError> {
    let mut acc = Felt::ZERO;
    let mut idx = 0usize;
    for (entry, degs) in entries.iter().zip(degs_list.iter()) {
        let vals = match &entry.ultra {
            UltraConstraint::Mega(span) => {
                vec![ref_eval_mega_uncached(
                    table,
                    *span,
                    evals,
                    chals,
                    dyns,
                    &[],
                )?]
            }
            UltraConstraint::Comp { dep, com } => {
                let mut deps = Vec::with_capacity(dep.len());
                for &d in dep {
                    deps.push(ref_eval_mega_uncached(table, d, evals, chals, dyns, &[])?);
                }
                let mut out = Vec::with_capacity(com.len());
                for &c in com {
                    out.push(ref_eval_mega_uncached(table, c, evals, chals, dyns, &deps)?);
                }
                out
            }
        };
        for (&deg, val) in degs.iter().zip(vals) {
            let alpha = weights[2 * idx];
            let beta = weights[2 * idx + 1];
            let wf = x.pow(bound - deg).scale(alpha) + Felt::lift(beta);
            acc = acc + val * wf;
            idx += 1;
        }
    }
    Ok(acc)
}

#[allow(clippy::too_many_arguments)]
fn ref_eval_composition_unshared(
    trace_evals: &[Felt],
    heights: &[u64],
    processed: &ProcessedDegrees,
    table: &ZkConstraintTable,
    dyn_list: &[&[Belt]],
    weights_map: &[&[Belt]],
    chals: &[Belt],
    x: Felt,
    metas: &[TableMeta],
    is_extra: bool,
) -> Result<Felt, VerifyError> {
    let b_z = (x - Felt::ONE).inv()?;
    let mut acc = Felt::ZERO;
    let mut off = 0usize;
    for i in 0..heights.len() {
        let h = heights[i];
        let w = metas[i].full_width() as usize;
        let omicron = Felt::lift(Belt::ordered_root(h)?);
        let last_row = x - omicron.inv()?;
        let tm_z = last_row.inv()?;
        let r_z = (x.pow(h) - Felt::ONE).inv()?;
        let tr_z = last_row * r_z;
        let cur = &trace_evals[off..off + 2 * w];
        off += 2 * w;
        let tbl = &table.tables()[i];
        let degs = &processed.tables[i];
        let c = tbl.counts();
        let ws = weights_map[i];
        let b_end = c.boundary * 2;
        let r_end = b_end + c.row * 2;
        let tr_end = r_end + c.transition * 2;
        let tm_end = tr_end + c.terminal * 2;
        let bd = processed.fri_degree_bound;

        acc = acc
            + b_z
                * ref_eval_group_unshared(
                    table,
                    &tbl.boundary,
                    &degs.boundary,
                    dyn_list[i],
                    cur,
                    &ws[0..b_end],
                    chals,
                    bd,
                    x,
                )?;
        acc = acc
            + r_z
                * ref_eval_group_unshared(
                    table,
                    &tbl.row,
                    &degs.row,
                    dyn_list[i],
                    cur,
                    &ws[b_end..r_end],
                    chals,
                    bd,
                    x,
                )?;
        acc = acc
            + tr_z
                * ref_eval_group_unshared(
                    table,
                    &tbl.transition,
                    &degs.transition,
                    dyn_list[i],
                    cur,
                    &ws[r_end..tr_end],
                    chals,
                    bd,
                    x,
                )?;
        acc = acc
            + tm_z
                * ref_eval_group_unshared(
                    table,
                    &tbl.terminal,
                    &degs.terminal,
                    dyn_list[i],
                    cur,
                    &ws[tr_end..tm_end],
                    chals,
                    bd,
                    x,
                )?;
        if is_extra {
            acc = acc
                + r_z
                    * ref_eval_group_unshared(
                        table,
                        &tbl.extra,
                        &degs.extra,
                        dyn_list[i],
                        cur,
                        &ws[tm_end..],
                        chals,
                        bd,
                        x,
                    )?;
        }
    }
    Ok(acc)
}

/// Replay steps 1–17 of a real proof and return every intermediate needed by jet & DEEP tests.
struct ReplayedPrefix<'a> {
    calc: StarkCalc,
    stream: ProofStream<'a>,
    heights: &'a [u64],
    metas: &'static [TableMeta; 2],
    base_root: [u64; DIGEST_LENGTH],
    ext_root: [u64; DIGEST_LENGTH],
    mega_ext_root: [u64; DIGEST_LENGTH],
    comp_root: [u64; DIGEST_LENGTH],
    num_comp_pieces: u64,
    challenges: Vec<Belt>,
    dyn_list: [&'a [Belt]; 2],
    extra_degrees: ProcessedDegrees,
    base_degrees: ProcessedDegrees,
    extra_weight_map_buf: Vec<Belt>,
    comp_weight_map_buf: Vec<Belt>,
    extra_comp_eval_point: Felt,
    extra_trace_evaluations: &'a [Felt],
    deep_challenge: Felt,
    trace_evaluations: &'a [Felt],
    composition_piece_evaluations: &'a [Felt],
    deep_weights: Vec<Felt>,
    deep_root: [u64; DIGEST_LENGTH],
}

fn replay_prefix<'a>(proof: &'a Proof, table: &ZkConstraintTable) -> ReplayedPrefix<'a> {
    let mut stream = ok_or_panic(ProofStream::new(proof), "stream");
    let (com, nonce, puzzle_len) = match ok_or_panic(stream.pull(), "puzzle") {
        ProofData::Puzzle {
            com, nonce, len, ..
        } => (*com, *nonce, *len),
        other => panic!("expected puzzle, got {other:?}"),
    };
    let heights = match ok_or_panic(stream.pull(), "heights") {
        ProofData::Heights(h) => h.as_slice(),
        other => panic!("expected heights, got {other:?}"),
    };
    let metas = tables_for_version(proof.version);
    let calc = ok_or_panic(StarkCalc::new(heights), "calc");
    let leaves = ok_or_panic(sample_puzzle_leaves(&com, &nonce, puzzle_len), "leaves");
    let base_root = match ok_or_panic(stream.pull(), "base_root") {
        ProofData::MRoot { p } => *p,
        other => panic!("expected base_root, got {other:?}"),
    };
    let r1 = ok_or_panic(
        ok_or_panic(stream.transcript_rng(), "r1 rng").belts(NUM_EXT_CHALS),
        "r1",
    );
    let ext_root = match ok_or_panic(stream.pull(), "ext_root") {
        ProofData::MRoot { p } => *p,
        other => panic!("expected ext_root, got {other:?}"),
    };
    let r2 = ok_or_panic(
        ok_or_panic(stream.transcript_rng(), "r2 rng").belts(NUM_MEGA_EXT_CHALS),
        "r2",
    );
    let mut challenges = Vec::with_capacity(84);
    challenges.extend_from_slice(&r1);
    challenges.extend_from_slice(&r2);
    let alf = ok_or_panic(felt_at(&challenges, ChallengeSlot::Alf), "alf");
    let subj = ok_or_panic(subject_tree_snapshot(&leaves, alf), "subj");
    ok_or_panic(augment_challenges(&mut challenges, &subj), "augment");

    let terminals = match ok_or_panic(stream.pull(), "terms") {
        ProofData::Terms(t) => t.as_slice(),
        other => panic!("expected terms, got {other:?}"),
    };
    let (_, dyn_list) = ok_or_panic(decode_terminals(metas, terminals), "decode_terms");

    let extra_slots = ok_or_panic(table.total_constraint_slots(true), "extra slots");
    let extra_weight_map_buf = ok_or_panic(
        ok_or_panic(stream.transcript_rng(), "ex w rng").belts((extra_slots * 2) as u32),
        "ex w",
    );
    let extra_degrees = ok_or_panic(degree_processing(heights, true, table), "extra degs");
    let base_degrees = ok_or_panic(degree_processing(heights, false, table), "base degs");
    let _ = ok_or_panic(stream.pull(), "extra_comp_bpoly");
    let extra_comp_eval_point = ok_or_panic(stream.transcript_rng(), "ex pt rng").felt();
    let extra_trace_evaluations = match ok_or_panic(stream.pull(), "ex evals") {
        ProofData::Evals(e) => e.as_slice(),
        other => panic!("expected evals, got {other:?}"),
    };
    let mega_ext_root = match ok_or_panic(stream.pull(), "mega_root") {
        ProofData::MRoot { p } => *p,
        other => panic!("expected mega_root, got {other:?}"),
    };
    let base_slots = ok_or_panic(table.total_constraint_slots(false), "base slots");
    let comp_weight_map_buf = ok_or_panic(
        ok_or_panic(stream.transcript_rng(), "comp w rng").belts((base_slots * 2) as u32),
        "comp w",
    );
    let (comp_root, num_comp_pieces) = match ok_or_panic(stream.pull(), "comp_m") {
        ProofData::CompM { p, num } => (*p, *num),
        other => panic!("expected comp_m, got {other:?}"),
    };
    let mut deep_rng = ok_or_panic(stream.transcript_rng(), "deep rng");
    let deep_challenge = ok_or_panic(sample_deep_challenge(&mut deep_rng, &calc), "deep chal");
    let trace_evaluations = match ok_or_panic(stream.pull(), "trace_evals") {
        ProofData::Evals(e) => e.as_slice(),
        other => panic!("expected evals, got {other:?}"),
    };
    let composition_piece_evaluations = match ok_or_panic(stream.pull(), "comp_evals") {
        ProofData::Evals(e) => e.as_slice(),
        other => panic!("expected evals, got {other:?}"),
    };
    let mut dw_rng = ok_or_panic(stream.transcript_rng(), "dw rng");
    let total_cols: usize = metas.iter().map(|m| m.full_width() as usize).sum();
    let base_deep_weights_len = trace_evaluations.len()
        + extra_trace_evaluations.len()
        + composition_piece_evaluations.len();
    let deep_weights = ok_or_panic(
        dw_rng.felts((base_deep_weights_len + total_cols) as u32),
        "deep_weights",
    );
    let deep_root = match ok_or_panic(stream.pull(), "deep_root") {
        ProofData::MRoot { p } => *p,
        other => panic!("expected deep_root, got {other:?}"),
    };

    ReplayedPrefix {
        calc,
        stream,
        heights,
        metas,
        base_root,
        ext_root,
        mega_ext_root,
        comp_root,
        num_comp_pieces,
        challenges,
        dyn_list,
        extra_degrees,
        base_degrees,
        extra_weight_map_buf,
        comp_weight_map_buf,
        extra_comp_eval_point,
        extra_trace_evaluations,
        deep_challenge,
        trace_evaluations,
        composition_piece_evaluations,
        deep_weights,
        deep_root,
    }
}

#[test]
fn eval_jets_match_unshared_uncached_spec_and_survive_product_slot_collision() {
    let table = ok_or_panic(ZkConstraintTable::load_v2(), "load_v2");
    // Assert table 0 extra genuinely activates the 3-way eval_shared_megas jet (3×90,127 >= 1,024).
    let extra = &table.tables()[0].extra;
    assert_eq!(extra.len(), 3);
    for entry in extra {
        match entry.ultra {
            UltraConstraint::Mega(span) => {
                assert!(
                    (span.len as usize) >= REUSE_THRESHOLD,
                    "expected span {} >= REUSE_THRESHOLD {}",
                    span.len,
                    REUSE_THRESHOLD
                );
            }
            _ => panic!("expected Mega in table 0 extra"),
        }
    }

    let proof = load_mainnet_proof(MAINNET_ZKPOW_206292, "206292");
    let ctx = replay_prefix(&proof, &table);
    let ex_wmap = ok_or_panic(
        build_weight_map(&ctx.extra_weight_map_buf, &table, true),
        "ex_wmap",
    );
    let base_wmap = ok_or_panic(
        build_weight_map(&ctx.comp_weight_map_buf, &table, false),
        "base_wmap",
    );

    let prod_extra = ok_or_panic(
        eval_composition_poly(
            ctx.extra_trace_evaluations,
            ctx.heights,
            &ctx.extra_degrees,
            &table,
            &ctx.dyn_list,
            &ex_wmap,
            &ctx.challenges,
            ctx.extra_comp_eval_point,
            ctx.metas,
            true,
        ),
        "prod extra",
    );
    let spec_extra = ok_or_panic(
        ref_eval_composition_unshared(
            ctx.extra_trace_evaluations,
            ctx.heights,
            &ctx.extra_degrees,
            &table,
            &ctx.dyn_list,
            &ex_wmap,
            &ctx.challenges,
            ctx.extra_comp_eval_point,
            ctx.metas,
            true,
        ),
        "spec extra",
    );
    assert_eq!(
        prod_extra, spec_extra,
        "shared-mega extra jet must match spec"
    );

    let prod_base = ok_or_panic(
        eval_composition_poly(
            ctx.trace_evaluations,
            ctx.heights,
            &ctx.base_degrees,
            &table,
            &ctx.dyn_list,
            &base_wmap,
            &ctx.challenges,
            ctx.deep_challenge,
            ctx.metas,
            false,
        ),
        "prod base",
    );
    let spec_base = ok_or_panic(
        ref_eval_composition_unshared(
            ctx.trace_evaluations,
            ctx.heights,
            &ctx.base_degrees,
            &table,
            &ctx.dyn_list,
            &base_wmap,
            &ctx.challenges,
            ctx.deep_challenge,
            ctx.metas,
            false,
        ),
        "spec base",
    );
    assert_eq!(prod_base, spec_base, "base composition jet must match spec");

    // Explicit Fibonacci product_slot collision pin: find two distinct valid Var(idx, exp=1)
    // pairs whose packed 32-bit cache keys map to the exact same 256-entry slot.
    type PackedPair = (Belt, Belt, u64);
    let pack_var = |idx: u64, exp: u64| Belt::from_based(1u64 | (idx << 3) | (exp << 13));
    let mut seen: BTreeMap<usize, PackedPair> = BTreeMap::new();
    let mut collision: Option<(PackedPair, PackedPair)> = None;
    'search: for i in 0..32u64 {
        let a = pack_var(i, 1);
        for j in (i + 1)..32u64 {
            let b = pack_var(j, 1);
            let k = (a.value() << 16) | b.value();
            let slot = product_slot(k);
            if let Some(&prev) = seen.get(&slot) {
                if prev.2 != k {
                    collision = Some((prev, (a, b, k)));
                    break 'search;
                }
            } else {
                seen.insert(slot, (a, b, k));
            }
        }
    }
    let ((a1, b1, k1), (a2, b2, k2)) = match collision {
        Some(pair) => pair,
        None => panic!("pigeonhole guarantees a product_slot collision within 496 pairs"),
    };
    assert_ne!(k1, k2);
    assert_eq!(product_slot(k1), product_slot(k2));

    let args: Vec<Felt> = (0..32u64)
        .map(|i| {
            Felt::from_belts([
                Belt::from_based(i * 11 + 3),
                Belt::from_based(i * 7 + 5),
                Belt::from_based(i * 19 + 1),
            ])
        })
        .collect();
    let m1 = [a1, b1];
    let m2 = [a2, b2];
    let terms_data: [(&[Belt], [Belt; 1]); 4] = [
        (&m1, [Belt::from_based(7)]),
        (&m2, [Belt::from_based(13)]),
        (&m1, [Belt::from_based(19)]),
        (&m2, [Belt::from_based(29)]),
    ];
    let cached = ok_or_panic(
        eval_mega_terms::<true, 1>(terms_data.into_iter(), &args, &[], &[], &[], [Felt::ZERO]),
        "cached",
    );
    let uncached = ok_or_panic(
        eval_mega_terms::<false, 1>(terms_data.into_iter(), &args, &[], &[], &[], [Felt::ZERO]),
        "uncached",
    );
    assert_eq!(
        cached, uncached,
        "colliding product_slot must match uncached"
    );
}

// ---------------------------------------------------------------------------
// 4. Targeted Edge Pins: is_atom Linking, DivisionByZero Zerofier, Production-Wired DEEP Fail (TC-07)
// ---------------------------------------------------------------------------

#[test]
fn is_atom_linking_and_division_by_zero_zerofier_fail_closed() {
    let alf = Felt::from_belts([
        Belt::from_based(3),
        Belt::from_based(5),
        Belt::from_based(7),
    ]);
    let j = Felt::from_belts([
        Belt::from_based(11),
        Belt::from_based(13),
        Belt::from_based(17),
    ]);
    let k = Felt::from_belts([
        Belt::from_based(19),
        Belt::from_based(23),
        Belt::from_based(29),
    ]);
    let l = Felt::from_belts([
        Belt::from_based(31),
        Belt::from_based(37),
        Belt::from_based(41),
    ]);
    let m = Felt::from_belts([
        Belt::from_based(43),
        Belt::from_based(47),
        Belt::from_based(53),
    ]);
    let z = Felt::from_belts([
        Belt::from_based(59),
        Belt::from_based(61),
        Belt::from_based(67),
    ]);

    let subject = ok_or_panic(
        subject_tree_snapshot(&[Belt::from_based(99)], alf),
        "atom subj",
    );
    assert!(subject.is_atom);
    let formula = ok_or_panic(formula_tree_snapshot(1, alf), "len=1 formula");
    let product = ok_or_panic(product_tree_snapshot(&[77], &[], alf), "atom prod");

    let ifp_f = j * formula.size + k * formula.dyck + l * formula.leaf;
    let valid_terms = TerminalLookup {
        memory_nc: z,
        memory_kvs: z * ifp_f,
        memory_decode: Felt::from_belts([Belt::from_based(2), Belt::ZERO, Belt::ZERO]),
        memory_op0: Felt::from_belts([Belt::from_based(4), Belt::ZERO, Belt::ZERO]),
        compute_s_size: subject.size,
        compute_s_leaf: subject.leaf,
        compute_s_dyck: subject.dyck,
        compute_f_size: formula.size,
        compute_f_leaf: formula.leaf,
        compute_f_dyck: formula.dyck,
        compute_e_size: product.size,
        compute_e_leaf: product.leaf,
        compute_e_dyck: product.dyck,
        compute_decode: Felt::from_belts([Belt::from_based(2), Belt::ZERO, Belt::ZERO]),
        compute_op0: Felt::from_belts([Belt::from_based(4), Belt::ZERO, Belt::ZERO]),
    };
    assert_eq!(
        verify_linking(&subject, &formula, &product, &valid_terms, j, k, l, m, z),
        Ok(())
    );

    let mut bad_nc = valid_terms;
    bad_nc.memory_nc = z * z;
    assert_eq!(
        verify_linking(&subject, &formula, &product, &bad_nc, j, k, l, m, z),
        Err(VerifyError::ZkLinkingMismatch)
    );

    let mut bad_kvs = valid_terms;
    bad_kvs.memory_kvs = flip_felt(valid_terms.memory_kvs);
    assert_eq!(
        verify_linking(&subject, &formula, &product, &bad_kvs, j, k, l, m, z),
        Err(VerifyError::ZkLinkingMismatch)
    );

    // Direct DivisionByZero zerofier pin (eval_point == Felt::ONE -> boundary_zerofier inv fails).
    let table = ok_or_panic(ZkConstraintTable::load_v2(), "load_v2");
    let proof = load_mainnet_proof(MAINNET_ZKPOW_206292, "206292");
    let ctx = replay_prefix(&proof, &table);
    let base_wmap = ok_or_panic(
        build_weight_map(&ctx.comp_weight_map_buf, &table, false),
        "base_wmap",
    );
    assert_eq!(
        eval_composition_poly(
            ctx.trace_evaluations,
            ctx.heights,
            &ctx.base_degrees,
            &table,
            &ctx.dyn_list,
            &base_wmap,
            &ctx.challenges,
            Felt::ONE,
            ctx.metas,
            false,
        ),
        Err(VerifyError::DivisionByZero)
    );
}

/// Build a valid sparse Tip5 Merkle tree of `depth = depth_for_len(domain_len)` over `(axis, leaf_hash)`
/// pairs, returning `(new_root, paths_by_axis)` so every opening passes `verify_merk_proof`.
fn rebuild_sparse_tip5_merkle(
    domain_len: u64,
    leaves: &[(u64, [u64; DIGEST_LENGTH])],
) -> (
    [u64; DIGEST_LENGTH],
    BTreeMap<u64, Vec<[u64; DIGEST_LENGTH]>>,
) {
    let depth = depth_for_len(domain_len);
    let levels = (depth - 1) as usize;
    let mut defaults = Vec::with_capacity(levels + 1);
    defaults.push([0u64; DIGEST_LENGTH]);
    for lvl in 0..levels {
        let prev = defaults[lvl];
        defaults.push(ok_or_panic(hash_pair(prev, prev), "default hash"));
    }

    let mut nodes: BTreeMap<u64, [u64; DIGEST_LENGTH]> = BTreeMap::new();
    let mut cur_axes: Vec<u64> = Vec::with_capacity(leaves.len());
    for &(axis, hash) in leaves {
        nodes.insert(axis, hash);
        cur_axes.push(axis);
    }

    for &default_hash in defaults.iter().take(levels) {
        let mut parents: Vec<u64> = cur_axes.iter().map(|&ax| ax / 2).collect();
        parents.sort_unstable();
        parents.dedup();
        for &p in &parents {
            let left = nodes.get(&(p * 2)).copied().unwrap_or(default_hash);
            let right = nodes.get(&(p * 2 + 1)).copied().unwrap_or(default_hash);
            nodes.insert(p, ok_or_panic(hash_pair(left, right), "parent hash"));
        }
        cur_axes = parents;
    }

    let root = nodes[&1];
    let mut paths = BTreeMap::new();
    for &(axis, _) in leaves {
        let mut path = Vec::with_capacity(levels);
        let mut cur = axis;
        for &def in defaults.iter().take(levels) {
            let sib = cur ^ 1;
            path.push(nodes.get(&sib).copied().unwrap_or(def));
            cur /= 2;
        }
        paths.insert(axis, path);
    }
    (root, paths)
}

#[test]
fn production_wired_verify_spot_check_openings_catches_mutated_memory_and_compute_columns_past_valid_merkle(
) {
    let table = ok_or_panic(ZkConstraintTable::load_v2(), "load_v2");
    let orig_proof = load_mainnet_proof(MAINNET_ZKPOW_206292, "206292");

    // 1. Sanity: untampered #206,292 passes verify_spot_check_openings.
    {
        let mut ctx = replay_prefix(&orig_proof, &table);
        let fri_out = ok_or_panic(fri_verify(&ctx.calc, &mut ctx.stream, ctx.deep_root), "fri");
        assert_eq!(
            verify_spot_check_openings(
                &ctx.calc,
                &mut ctx.stream,
                fri_out,
                ctx.base_root,
                ctx.ext_root,
                ctx.mega_ext_root,
                ctx.comp_root,
                ctx.num_comp_pieces,
                ctx.heights,
                ctx.metas,
                ctx.trace_evaluations,
                ctx.extra_trace_evaluations,
                ctx.composition_piece_evaluations,
                &ctx.deep_weights,
                ctx.deep_challenge,
                ctx.extra_comp_eval_point,
            ),
            Ok(())
        );
    }

    // Extract FRI spot-check indices and verify base_leaf layout: [memory_base(14), compute_base(11)].
    let spot_indices = {
        let mut ctx = replay_prefix(&orig_proof, &table);
        let fri_out = ok_or_panic(fri_verify(&ctx.calc, &mut ctx.stream, ctx.deep_root), "fri");
        fri_out.indices
    };
    let metas = tables_for_version(orig_proof.version);
    let mem_base_w = metas[0].base_width as usize; // 14
    let comp_base_w = metas[1].base_width as usize; // 11
    let first_mpathbf_idx = orig_proof.objects.len() - spot_indices.len() * 4;

    // 2. Mutate spot check 0's base_leaf at (a) a memory column (0) and (b) a compute column (mem_base_w),
    //    assert the mutated column lands in assembled `trace_elems`, rebuild a valid sparse Tip5
    //    Merkle tree over all 8 spot checks so every verify_merk_proof passes, and assert
    //    production verify_spot_check_openings returns Err(ZkDeepVerificationFailed).
    for (col_label, base_col_idx, expected_trace_idx) in [
        ("memory_col_0", 0usize, 0usize),
        ("compute_col_0", mem_base_w, metas[0].full_width() as usize),
    ] {
        let mut mutated = orig_proof.clone();
        let mutated_val = match mutated.objects.get_mut(first_mpathbf_idx) {
            Some(ProofData::MPathBf(p)) => {
                assert_eq!(p.leaf.len(), mem_base_w + comp_base_w);
                p.leaf[base_col_idx] = flip_belt(p.leaf[base_col_idx]);
                p.leaf[base_col_idx]
            }
            other => panic!("expected MPathBf at {first_mpathbf_idx}, got {other:?}"),
        };

        // Prove the mutated column lands at the exact expected index in assembled `trace_elems`.
        let (orig_base, orig_ext, orig_mega) = match (
            &orig_proof.objects[first_mpathbf_idx],
            &orig_proof.objects[first_mpathbf_idx + 1],
            &orig_proof.objects[first_mpathbf_idx + 2],
        ) {
            (ProofData::MPathBf(b), ProofData::MPathBf(e), ProofData::MPathBf(m)) => {
                (&b.leaf, &e.leaf, &m.leaf)
            }
            _ => panic!("expected MPathBf triple"),
        };
        let mut_base = match &mutated.objects[first_mpathbf_idx] {
            ProofData::MPathBf(b) => &b.leaf,
            _ => panic!("expected MPathBf"),
        };
        let orig_assembled = ok_or_panic(
            assemble_trace_elems(orig_base, orig_ext, orig_mega, metas),
            "orig assemble",
        );
        let mut_assembled = ok_or_panic(
            assemble_trace_elems(mut_base, orig_ext, orig_mega, metas),
            "mut assemble",
        );
        assert_eq!(mut_assembled[expected_trace_idx], mutated_val);
        assert_ne!(
            mut_assembled[expected_trace_idx], orig_assembled[expected_trace_idx],
            "{col_label}: mutated column must differ in assembled trace_elems"
        );

        let ctx_tmp = replay_prefix(&orig_proof, &table);
        let domain_len = ctx_tmp.calc.fri.init_domain_len;
        let depth = depth_for_len(domain_len);

        let mut leaf_entries = Vec::with_capacity(spot_indices.len());
        for (s, &idx) in spot_indices.iter().enumerate() {
            let obj_idx = first_mpathbf_idx + s * 4;
            let leaf_hash = match &mutated.objects[obj_idx] {
                ProofData::MPathBf(p) => ok_or_panic(hash_bpoly_leaf(&p.leaf), "hash leaf"),
                other => panic!("expected MPathBf, got {other:?}"),
            };
            let axis = ok_or_panic(index_to_axis(depth, idx), "axis");
            leaf_entries.push((axis, leaf_hash));
        }

        let (rebuilt_base_root, rebuilt_paths) =
            rebuild_sparse_tip5_merkle(domain_len, &leaf_entries);
        for (s, &(axis, leaf_hash)) in leaf_entries.iter().enumerate() {
            let obj_idx = first_mpathbf_idx + s * 4;
            let path = rebuilt_paths[&axis].clone();
            assert_eq!(
                verify_merk_proof(leaf_hash, axis, rebuilt_base_root, &path),
                Ok(()),
                "{col_label}: rebuilt Merkle proof {s} must verify"
            );
            match &mut mutated.objects[obj_idx] {
                ProofData::MPathBf(p) => p.path = path,
                other => panic!("expected MPathBf, got {other:?}"),
            }
        }

        // Replay prefix on mutated (identical transcript through deep_root because base_root in
        // mutated.objects[2] stays untouched; we pass rebuilt_base_root directly into
        // verify_spot_check_openings so all FRI + trace + comp Merkle proofs pass!).
        let mut ctx = replay_prefix(&mutated, &table);
        let fri_out = ok_or_panic(fri_verify(&ctx.calc, &mut ctx.stream, ctx.deep_root), "fri");
        assert_eq!(
            verify_spot_check_openings(
                &ctx.calc,
                &mut ctx.stream,
                fri_out,
                rebuilt_base_root,
                ctx.ext_root,
                ctx.mega_ext_root,
                ctx.comp_root,
                ctx.num_comp_pieces,
                ctx.heights,
                ctx.metas,
                ctx.trace_evaluations,
                ctx.extra_trace_evaluations,
                ctx.composition_piece_evaluations,
                &ctx.deep_weights,
                ctx.deep_challenge,
                ctx.extra_comp_eval_point,
            ),
            Err(VerifyError::ZkDeepVerificationFailed),
            "{col_label}: mutated column with valid Merkle tree must fail DEEP verification"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Exhaustive Adversarial Tamper Suite Through verify_zk_stark(&mutated, &table)
// ---------------------------------------------------------------------------

#[test]
fn verify_zk_stark_adversarial_tamper_suite_fails_closed() {
    let table = ok_or_panic(ZkConstraintTable::load_v2(), "load_v2");
    let valid = load_mainnet_proof(MAINNET_ZKPOW_206292, "206292");
    assert_eq!(verify_zk_stark(&valid, &table), Ok(()));

    // Confirm exact layout of the 71-object live proof before mutating indices.
    assert_eq!(valid.objects.len(), 71);
    assert!(matches!(valid.objects[0], ProofData::Puzzle { .. }));
    assert!(matches!(valid.objects[1], ProofData::Heights(_)));
    assert!(matches!(valid.objects[4], ProofData::Terms(_)));
    assert!(matches!(valid.objects[5], ProofData::Poly { .. }));
    assert!(matches!(valid.objects[6], ProofData::Evals(_)));
    assert!(matches!(valid.objects[8], ProofData::CompM { .. }));
    assert!(matches!(valid.objects[9], ProofData::Evals(_)));
    assert!(matches!(valid.objects[10], ProofData::Evals(_)));
    assert!(matches!(valid.objects[14], ProofData::Codeword(_)));
    assert!(matches!(valid.objects[15], ProofData::MPath(_))); // top-level FRI opening 0
    assert!(matches!(valid.objects[23], ProofData::MPath(_))); // next-round FRI opening 0
    assert!(matches!(valid.objects[39], ProofData::MPathBf(_))); // spot-check 0 base
    assert!(matches!(valid.objects[42], ProofData::MPathBf(_))); // spot-check 0 comp

    // 1. Unhardened legacy versions refused unconditionally (TC-08).
    for legacy in [ProofVersion::V0, ProofVersion::V1, ProofVersion::V2] {
        let mut p = valid.clone();
        p.version = legacy;
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::UnsupportedZkProofVersion(legacy))
        );
    }

    // 2. Non-fresh stream refused.
    {
        let mut p = valid.clone();
        p.hashes.push([1, 2, 3, 4, 5]);
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::FreshStreamRequired)
        );
    }
    {
        let mut p = valid.clone();
        p.read_index = 1;
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::FreshStreamRequired)
        );
    }

    // 3. Invalid heights refused with InvalidStarkParams.
    for bad_heights in [
        vec![1024],
        vec![1024, 512, 256],
        vec![0, 512],
        vec![3, 512],
        vec![MAX_TRACE_HEIGHT * 2, 512],
    ] {
        let mut p = valid.clone();
        p.objects[1] = ProofData::Heights(bad_heights);
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidStarkParams)
        );
    }

    // 4. Truncated / padded proof.objects refused with InvalidZkProofStream.
    {
        let mut p = valid.clone();
        p.objects.pop();
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidZkProofStream)
        );
    }
    {
        let mut p = valid.clone();
        p.objects.push(ProofData::MRoot { p: [0; 5] });
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidZkProofStream)
        );
    }

    // 5. Invalid puzzle metadata & corrupted (leaf, dyck) witness -> InvalidPuzzleWitness.
    for bad_len in [0u64, 3, MAX_PUBLIC_PUZZLE_LEN * 2] {
        let mut p = valid.clone();
        if let ProofData::Puzzle { len, .. } = &mut p.objects[0] {
            *len = bad_len;
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidPuzzleWitness)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::Puzzle { leaf, .. } = &mut p.objects[0] {
            leaf.push(1);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidPuzzleWitness)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::Puzzle { dyck, .. } = &mut p.objects[0] {
            dyck.push(0);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidPuzzleWitness)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::Puzzle { dyck, .. } = &mut p.objects[0] {
            dyck[0] = 2;
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidPuzzleWitness)
        );
    }

    // 6. Mutated terminals (wrong len, memory-nc, compute-s-size, compute-decode-mset) -> ZkLinkingMismatch.
    {
        let mut p = valid.clone();
        if let ProofData::Terms(t) = &mut p.objects[4] {
            t.pop();
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkLinkingMismatch)
        );
    }
    for term_belt_idx in [0usize, 12, 39] {
        // 0 = memory-nc[0], 12 = compute-s-size[0], 39 = compute-decode-mset[0]
        let mut p = valid.clone();
        if let ProofData::Terms(t) = &mut p.objects[4] {
            t[term_belt_idx] = flip_belt(t[term_belt_idx]);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkLinkingMismatch)
        );
    }

    // 7. Mutated extra_comp_bpoly: trailing zero, len == fri_degree_bound + 2 (TC-06), flipped coeff.
    let heights = match &valid.objects[1] {
        ProofData::Heights(h) => h.as_slice(),
        _ => panic!("expected heights"),
    };
    let extra_degs = ok_or_panic(degree_processing(heights, true, &table), "extra degs");
    let bound_len = (extra_degs.fri_degree_bound + 1) as usize;
    if let ProofData::Poly { coeffs, .. } = &valid.objects[5] {
        // Real mainnet fixture sits right at `len == fri_degree_bound + 1` and passes above.
        assert_eq!(coeffs.len(), bound_len);
    }
    {
        let mut p = valid.clone();
        if let ProofData::Poly { coeffs, .. } = &mut p.objects[5] {
            coeffs.pop();
            coeffs.push(Belt::ZERO);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::Poly { coeffs, .. } = &mut p.objects[5] {
            coeffs.push(Belt::ONE);
            assert_eq!(coeffs.len(), bound_len + 1); // == fri_degree_bound + 2
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::Poly { coeffs, .. } = &mut p.objects[5] {
            coeffs[0] = flip_belt(coeffs[0]);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }

    // 8. Mutated extra_trace_evaluations -> ZkCompositionMismatch.
    {
        let mut p = valid.clone();
        if let ProofData::Evals(e) = &mut p.objects[6] {
            e[0] = flip_felt(e[0]);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }

    // 9. Mutated num_comp_pieces (3 and 5) -> ZkCompositionMismatch.
    for bad_num in [3u64, 5] {
        let mut p = valid.clone();
        if let ProofData::CompM { num, .. } = &mut p.objects[8] {
            *num = bad_num;
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }

    // 10. Mutated trace_evaluations (hits hardened post-commitment extra composition re-check).
    {
        let mut p = valid.clone();
        if let ProofData::Evals(e) = &mut p.objects[9] {
            e[0] = flip_felt(e[0]);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }

    // 11. Mutated composition_piece_evaluations (wrong len and flipped element) -> ZkCompositionMismatch.
    {
        let mut p = valid.clone();
        if let ProofData::Evals(e) = &mut p.objects[10] {
            e.pop();
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::Evals(e) = &mut p.objects[10] {
            e[0] = flip_felt(e[0]);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkCompositionMismatch)
        );
    }

    // 12. Mutated FRI last_codeword (wrong len & high-degree bump >= degree_bound) -> ZkFriVerificationFailed.
    {
        let mut p = valid.clone();
        if let ProofData::Codeword(cw) = &mut p.objects[14] {
            cw.pop();
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkFriVerificationFailed)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::Codeword(cw) = &mut p.objects[14] {
            let n = cw.len();
            let mut high_deg_poly = vec![Felt::ZERO; n];
            high_deg_poly[n / 2] = Felt::ONE; // degree 64 >= degree_bound (128 / 64 = 2)
            let root = Felt::lift(ok_or_panic(Belt::ordered_root(n as u64), "root"));
            let high_cw = ok_or_panic(fp_ntt(&high_deg_poly, root), "ntt");
            for (dst, src) in cw.iter_mut().zip(high_cw) {
                *dst = *dst + src;
            }
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkFriVerificationFailed)
        );
    }

    // 13. Mutated FRI MPath leaf length on BOTH top-level (obj 15) AND next-round (obj 23) (SEC-02),
    //     plus flipped leaf value failing folding consistency -> ZkFriVerificationFailed.
    for fri_obj_idx in [15usize, 23] {
        let mut p = valid.clone();
        if let ProofData::MPath(m) = &mut p.objects[fri_obj_idx] {
            m.leaf.pop();
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkFriVerificationFailed),
            "FRI MPath len tamper at obj {fri_obj_idx} must fail"
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::MPath(m) = &mut p.objects[15] {
            m.leaf[0] = flip_felt(m.leaf[0]);
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::ZkFriVerificationFailed)
        );
    }

    // 14. Mutated Merkle path sibling in FRI MPath (obj 15) and trace MPathBf (obj 39) -> MerkleVerificationFailed.
    {
        let mut p = valid.clone();
        if let ProofData::MPath(m) = &mut p.objects[15] {
            m.path[0][0] = flip_belt(Belt::from_based(m.path[0][0])).value();
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::MerkleVerificationFailed)
        );
    }
    {
        let mut p = valid.clone();
        if let ProofData::MPathBf(m) = &mut p.objects[39] {
            m.path[0][0] = flip_belt(Belt::from_based(m.path[0][0])).value();
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::MerkleVerificationFailed)
        );
    }

    // 15. Mutated comp_leaf length (obj 42) -> InvalidZkProofStream.
    {
        let mut p = valid.clone();
        if let ProofData::MPathBf(m) = &mut p.objects[42] {
            m.leaf.pop();
        }
        assert_eq!(
            verify_zk_stark(&p, &table),
            Err(VerifyError::InvalidZkProofStream)
        );
    }
}
