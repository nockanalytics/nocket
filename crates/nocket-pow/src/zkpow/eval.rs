//! Pure-Rust `ZkPow` composition polynomial, DEEP quotient, and trace degree-normalization
//! evaluators (`zkvm-jetpack/src/form/verifier_math.rs:1-550`).
//!
//! The mathematical spec of `eval_composition_poly` is the unshared, uncached evaluation of
//! every `ConstraintEntry` weighted by `(alpha * x^(fri_degree_bound - deg) + beta)` and scaled
//! by table zerofiers. `eval_shared_megas` and the 256-slot Fibonacci product cache are pure
//! performance jets of that spec (`TC-05`).

use alloc::vec;
use alloc::vec::Vec;

use crate::error::VerifyError;
use crate::zkpow::constraints::{ConstraintEntry, PolySpan, UltraConstraint, ZkConstraintTable};
use crate::zkpow::field::{Belt, Felt};
use crate::zkpow::stark::{MegaFactor, MegaTyp, ProcessedDegrees, TableMeta, FRI_GENERATOR};

/// Direct-mapped Fibonacci product-cache slot count (256 slots = ~8 KiB stack local).
const PRODUCT_SLOTS: usize = 256;
/// Minimum polynomial term count to activate shared-mega zipping & product-cache reuse.
pub(crate) const REUSE_THRESHOLD: usize = 1_024;
/// Sustained cold-term streak after which the product-cache jet falls back to uncached evaluation.
const COLD_TERM_CUTOFF: usize = 128;

#[inline(always)]
pub(crate) fn product_slot(key: u64) -> usize {
    (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (u64::BITS - PRODUCT_SLOTS.ilog2())) as usize
}

#[inline(always)]
fn felt_power(value: Felt, exponent: u64) -> Felt {
    match exponent {
        0 => Felt::ONE,
        1 => value,
        2 => value * value,
        _ => value.pow(exponent),
    }
}

/// Core monomial-term evaluator (`verifier_math.rs:73-177`).
///
/// When `REUSE == true`, caches products of up to four raw `MegaFactor` `Belt` words
/// (`encoded.value() <= u16::MAX`, guaranteed non-zero for `Var`/`Com` since `typ in {1, 4}`)
/// in a 256-slot direct-mapped Fibonacci table, falling back to `REUSE == false` after
/// `COLD_TERM_CUTOFF` consecutive cold terms.
pub(crate) fn eval_mega_terms<'a, const REUSE: bool, const N: usize>(
    mut terms: impl Iterator<Item = (&'a [Belt], [Belt; N])>,
    args: &[Felt],
    chals: &[Belt],
    dyns: &[Belt],
    deps: &[Felt],
    mut acc: [Felt; N],
) -> Result<[Felt; N], VerifyError> {
    let mut products = [(0u64, Felt::ZERO); PRODUCT_SLOTS];
    let mut cold_terms = 0usize;

    for (megas, coefficients) in terms.by_ref() {
        if coefficients.iter().all(|c| c.is_zero()) {
            continue;
        }
        if REUSE {
            cold_terms += 1;
        }

        let mut scalars = coefficients;
        let mut product: Option<Felt> = None;
        let mut key = 0u64;

        for &encoded in megas {
            let encoded_raw = encoded.value();
            let mega = MegaFactor::decode(encoded_raw)?;
            match mega.typ {
                MegaTyp::Con => continue,
                MegaTyp::Rnd | MegaTyp::Dyn => {
                    let inputs = if mega.typ == MegaTyp::Rnd {
                        chals
                    } else {
                        dyns
                    };
                    let &value = inputs
                        .get(mega.idx)
                        .ok_or(VerifyError::ZkCompositionMismatch)?;
                    let power = match mega.exp {
                        0 => continue,
                        1 => value,
                        2 => value * value,
                        exp => value.pow(exp),
                    };
                    for scalar in &mut scalars {
                        *scalar = if *scalar == Belt::ONE {
                            power
                        } else {
                            *scalar * power
                        };
                    }
                }
                MegaTyp::Var | MegaTyp::Com => {
                    let inputs = if mega.typ == MegaTyp::Var { args } else { deps };
                    let &value = inputs
                        .get(mega.idx)
                        .ok_or(VerifyError::ZkCompositionMismatch)?;
                    if mega.exp == 0 {
                        continue;
                    }
                    // Pack up to four raw VAR/COM MegaFactor Belt words (`<= u16::MAX`).
                    // A wide word or fifth factor disables reuse for the remainder of this term.
                    let slot =
                        if REUSE && key <= (u64::MAX >> 16) && encoded_raw <= u64::from(u16::MAX) {
                            key = (key << 16) | encoded_raw;
                            let slot = &mut products[product_slot(key)];
                            if slot.0 == key {
                                if product.is_some() || mega.exp > 1 {
                                    cold_terms = 0;
                                }
                                product = Some(slot.1);
                                continue;
                            }
                            Some(slot)
                        } else {
                            key = u64::MAX;
                            None
                        };
                    let power = felt_power(value, mega.exp);
                    let next = product.map_or(power, |prior| prior * power);
                    product = Some(next);
                    if let Some(slot) = slot {
                        *slot = (key, next);
                    }
                }
            }
        }

        for i in 0..N {
            if N > 1 && coefficients[i].is_zero() {
                continue;
            }
            let scalar = scalars[i];
            let term = match product {
                Some(value) if scalar == Belt::ONE => value,
                Some(value) => value.scale(scalar),
                None => Felt::lift(scalar),
            };
            acc[i] = acc[i] + term;
        }

        if REUSE && cold_terms == COLD_TERM_CUTOFF {
            return eval_mega_terms::<false, N>(terms, args, chals, dyns, deps, acc);
        }
    }

    Ok(acc)
}

#[inline(always)]
fn eval_mega_span(
    table: &ZkConstraintTable,
    span: PolySpan,
    args: &[Felt],
    chals: &[Belt],
    dyns: &[Belt],
    deps: &[Felt],
) -> Result<Felt, VerifyError> {
    let slice = table.poly_terms(span);
    let terms = slice
        .iter()
        .map(|t| (table.monomial(t.monomial_id), [table.coeff(t.coeff_idx)]));
    let [sum] = if slice.len() >= REUSE_THRESHOLD {
        eval_mega_terms::<true, 1>(terms, args, chals, dyns, deps, [Felt::ZERO])?
    } else {
        eval_mega_terms::<false, 1>(terms, args, chals, dyns, deps, [Felt::ZERO])?
    };
    Ok(sum)
}

fn eval_ultra_constraint(
    table: &ZkConstraintTable,
    ultra: &UltraConstraint,
    args: &[Felt],
    chals: &[Belt],
    dyns: &[Belt],
) -> Result<Vec<Felt>, VerifyError> {
    match ultra {
        UltraConstraint::Mega(span) => {
            Ok(vec![eval_mega_span(table, *span, args, chals, dyns, &[])?])
        }
        UltraConstraint::Comp { dep, com } => {
            let mut deps = Vec::with_capacity(dep.len());
            for &d in dep {
                deps.push(eval_mega_span(table, d, args, chals, dyns, &[])?);
            }
            let mut out = Vec::with_capacity(com.len());
            for &c in com {
                out.push(eval_mega_span(table, c, args, chals, dyns, &deps)?);
            }
            Ok(out)
        }
    }
}

/// Shared-monomial jet for three consecutive large `Mega` constraints (e.g. `table 0 extra`:
/// 3×90,127-term `Mega`s in `constraints-2.zkc1`). Zips common `monomial_id` prefixes and
/// finishes any unshared suffixes independently (`verifier_math.rs:183-219`).
fn eval_shared_megas(
    table: &ZkConstraintTable,
    group: &[ConstraintEntry; 3],
    degs: &[Vec<u64>; 3],
    args: &[Felt],
    chals: &[Belt],
    dyns: &[Belt],
) -> Result<Option<[Felt; 3]>, VerifyError> {
    let extract = |entry: &ConstraintEntry, d: &[u64]| -> Option<PolySpan> {
        match entry.ultra {
            UltraConstraint::Mega(span)
                if d.len() == 1 && (span.len as usize) >= REUSE_THRESHOLD =>
            {
                Some(span)
            }
            _ => None,
        }
    };
    let (Some(sa), Some(sb), Some(sc)) = (
        extract(&group[0], &degs[0]),
        extract(&group[1], &degs[1]),
        extract(&group[2], &degs[2]),
    ) else {
        return Ok(None);
    };

    let ta = table.poly_terms(sa);
    let tb = table.poly_terms(sb);
    let tc = table.poly_terms(sc);

    let mut consumed = 0usize;
    let common = ta
        .iter()
        .zip(tb.iter())
        .zip(tc.iter())
        .map_while(|((a, b), c)| {
            if a.monomial_id != b.monomial_id || a.monomial_id != c.monomial_id {
                return None;
            }
            consumed += 1;
            Some((
                table.monomial(a.monomial_id),
                [
                    table.coeff(a.coeff_idx),
                    table.coeff(b.coeff_idx),
                    table.coeff(c.coeff_idx),
                ],
            ))
        });

    let mut sums = eval_mega_terms::<true, 3>(common, args, chals, dyns, &[], [Felt::ZERO; 3])?;
    for (sum, slice) in sums.iter_mut().zip([ta, tb, tc]) {
        let rest = slice[consumed..]
            .iter()
            .map(|t| (table.monomial(t.monomial_id), [table.coeff(t.coeff_idx)]));
        let [value] = eval_mega_terms::<true, 1>(rest, args, chals, dyns, &[], [*sum])?;
        *sum = value;
    }
    Ok(Some(sums))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_constraint_group(
    table: &ZkConstraintTable,
    mut entries: &[ConstraintEntry],
    mut degs_list: &[Vec<u64>],
    dyns: &[Belt],
    evals: &[Felt],
    weights: &[Belt],
    challenges: &[Belt],
    fri_degree_bound: u64,
    eval_point: Felt,
) -> Result<Felt, VerifyError> {
    if entries.len() != degs_list.len() {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let mut acc = Felt::ZERO;
    let mut idx = 0usize;
    let mut previous_power: Option<(u64, Felt)> = None;

    let mut accumulate = |deg: u64, eval: Felt| -> Result<(), VerifyError> {
        let w_idx = idx
            .checked_mul(2)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let &alpha = weights
            .get(w_idx)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let &beta = weights
            .get(w_idx + 1)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let diff = fri_degree_bound
            .checked_sub(deg)
            .ok_or(VerifyError::ZkCompositionMismatch)?;

        let degree_factor = match previous_power {
            Some((prev_deg, factor)) if prev_deg == deg => factor,
            _ => {
                let factor = felt_power(eval_point, diff);
                previous_power = Some((deg, factor));
                factor
            }
        };
        let weight_factor = degree_factor.scale(alpha) + Felt::lift(beta);
        acc = acc + eval * weight_factor;
        idx += 1;
        Ok(())
    };

    while let (Some((entry, rest_entries)), Some((degs, rest_degs))) =
        (entries.split_first(), degs_list.split_first())
    {
        if let (Some((entry_chunk, tail_entries)), Some((deg_chunk, tail_degs))) = (
            entries.split_first_chunk::<3>(),
            degs_list.split_first_chunk::<3>(),
        ) {
            if let Some(values) =
                eval_shared_megas(table, entry_chunk, deg_chunk, evals, challenges, dyns)?
            {
                for (d, val) in deg_chunk.iter().zip(values) {
                    let &deg = d.first().ok_or(VerifyError::ZkCompositionMismatch)?;
                    accumulate(deg, val)?;
                }
                entries = tail_entries;
                degs_list = tail_degs;
                continue;
            }
        }

        let evaled = eval_ultra_constraint(table, &entry.ultra, evals, challenges, dyns)?;
        if evaled.len() != degs.len() {
            return Err(VerifyError::ZkCompositionMismatch);
        }
        for (&deg, val) in degs.iter().zip(evaled) {
            accumulate(deg, val)?;
        }
        entries = rest_entries;
        degs_list = rest_degs;
    }

    if idx.checked_mul(2) != Some(weights.len()) {
        return Err(VerifyError::ZkCompositionMismatch);
    }
    Ok(acc)
}

/// Evaluate the extra (`is_extra = true`) or main (`is_extra = false`) composition polynomial
/// at `eval_point` (`verifier_math.rs:222-317`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_composition_poly(
    trace_evaluations: &[Felt],
    heights: &[u64],
    processed_degrees: &ProcessedDegrees,
    table: &ZkConstraintTable,
    dyn_list: &[&[Belt]],
    weights_map: &[&[Belt]],
    challenges: &[Belt],
    eval_point: Felt,
    metas: &[TableMeta],
    is_extra: bool,
) -> Result<Felt, VerifyError> {
    let n = heights.len();
    if metas.len() != n
        || table.tables().len() != n
        || processed_degrees.tables.len() != n
        || dyn_list.len() != n
        || weights_map.len() != n
    {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    let boundary_zerofier = (eval_point - Felt::ONE).inv()?;
    let mut acc = Felt::ZERO;
    let mut eval_offset = 0usize;

    for i in 0..n {
        let height = heights[i];
        let width = usize::try_from(metas[i].full_width())
            .map_err(|_| VerifyError::ZkCompositionMismatch)?;
        let omicron = Felt::lift(Belt::ordered_root(height)?);
        let last_row = eval_point - omicron.inv()?;
        let terminal_zerofier = last_row.inv()?;
        let row_zerofier = (eval_point.pow(height) - Felt::ONE).inv()?;
        let transition_zerofier = last_row * row_zerofier;

        let two_width = width
            .checked_mul(2)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let eval_end = eval_offset
            .checked_add(two_width)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let current_evals = trace_evaluations
            .get(eval_offset..eval_end)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        eval_offset = eval_end;

        let tbl = &table.tables()[i];
        let degs = &processed_degrees.tables[i];
        let counts = tbl.counts();
        let dyns = dyn_list[i];
        let weights = weights_map[i];
        let bound = processed_degrees.fri_degree_bound;

        let b_end = counts
            .boundary
            .checked_mul(2)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let b_weights = weights
            .get(0..b_end)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let b_eval = evaluate_constraint_group(
            table,
            &tbl.boundary,
            &degs.boundary,
            dyns,
            current_evals,
            b_weights,
            challenges,
            bound,
            eval_point,
        )?;
        acc = acc + boundary_zerofier * b_eval;

        let r_end = b_end
            .checked_add(
                counts
                    .row
                    .checked_mul(2)
                    .ok_or(VerifyError::ZkCompositionMismatch)?,
            )
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let r_weights = weights
            .get(b_end..r_end)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let r_eval = evaluate_constraint_group(
            table,
            &tbl.row,
            &degs.row,
            dyns,
            current_evals,
            r_weights,
            challenges,
            bound,
            eval_point,
        )?;
        acc = acc + row_zerofier * r_eval;

        let tr_end = r_end
            .checked_add(
                counts
                    .transition
                    .checked_mul(2)
                    .ok_or(VerifyError::ZkCompositionMismatch)?,
            )
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let tr_weights = weights
            .get(r_end..tr_end)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let tr_eval = evaluate_constraint_group(
            table,
            &tbl.transition,
            &degs.transition,
            dyns,
            current_evals,
            tr_weights,
            challenges,
            bound,
            eval_point,
        )?;
        acc = acc + transition_zerofier * tr_eval;

        let tm_end = tr_end
            .checked_add(
                counts
                    .terminal
                    .checked_mul(2)
                    .ok_or(VerifyError::ZkCompositionMismatch)?,
            )
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let tm_weights = weights
            .get(tr_end..tm_end)
            .ok_or(VerifyError::ZkCompositionMismatch)?;
        let tm_eval = evaluate_constraint_group(
            table,
            &tbl.terminal,
            &degs.terminal,
            dyns,
            current_evals,
            tm_weights,
            challenges,
            bound,
            eval_point,
        )?;
        acc = acc + terminal_zerofier * tm_eval;

        if is_extra {
            let ex_weights = weights
                .get(tm_end..)
                .ok_or(VerifyError::ZkCompositionMismatch)?;
            let ex_eval = evaluate_constraint_group(
                table,
                &tbl.extra,
                &degs.extra,
                dyns,
                current_evals,
                ex_weights,
                challenges,
                bound,
                eval_point,
            )?;
            acc = acc + row_zerofier * ex_eval;
        } else if tm_end != weights.len() {
            return Err(VerifyError::ZkCompositionMismatch);
        }
    }

    if eval_offset != trace_evaluations.len() {
        return Err(VerifyError::ZkCompositionMismatch);
    }

    Ok(acc)
}

fn process_belt(
    elems: &[Belt],
    evals: &[Felt],
    weights: &[Felt],
    width: usize,
    start_num: usize,
    denom: Felt,
    acc_start: Felt,
) -> Result<(Felt, usize), VerifyError> {
    let denom_inv = denom.inv()?;
    let slice = elems
        .get(..width)
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    let mut numerator = Felt::ZERO;
    let mut num = start_num;

    for &elem in slice {
        let &eval = evals
            .get(num)
            .ok_or(VerifyError::ZkDeepVerificationFailed)?;
        let &weight = weights
            .get(num)
            .ok_or(VerifyError::ZkDeepVerificationFailed)?;
        numerator = numerator + (Felt::lift(elem) - eval) * weight;
        num += 1;
    }

    let acc = if numerator.is_zero() {
        acc_start
    } else {
        acc_start + numerator * denom_inv
    };
    Ok((acc, num))
}

/// Evaluate the DEEP quotient combination at one FRI spot-check point (`verifier_math.rs:396-476`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_deep(
    all_trace_evaluations: &[Felt],
    comp_evaluations: &[Felt],
    trace_elems: &[Belt],
    comp_elems: &[Belt],
    num_comp_pieces: u64,
    weights: &[Felt],
    heights: &[u64],
    metas: &[TableMeta],
    omega: Felt,
    index: u64,
    deep_challenge: Felt,
    extra_comp_eval_point: Felt,
) -> Result<Felt, VerifyError> {
    if heights.len() != metas.len() {
        return Err(VerifyError::ZkDeepVerificationFailed);
    }
    let comp_width =
        usize::try_from(num_comp_pieces).map_err(|_| VerifyError::ZkDeepVerificationFailed)?;
    if comp_elems.len() != comp_width || comp_evaluations.len() != comp_width {
        return Err(VerifyError::ZkDeepVerificationFailed);
    }

    let omega_pow = omega.pow(index) * Felt::lift(FRI_GENERATOR);
    let mut acc = Felt::ZERO;
    let mut num = 0usize;

    for eval_pt in [deep_challenge, extra_comp_eval_point] {
        let mut total_full_width = 0usize;
        for (&height, meta) in heights.iter().zip(metas.iter()) {
            let full_width = usize::try_from(meta.full_width())
                .map_err(|_| VerifyError::ZkDeepVerificationFailed)?;
            let omicron = Felt::lift(Belt::ordered_root(height)?);
            let end = total_full_width
                .checked_add(full_width)
                .ok_or(VerifyError::ZkDeepVerificationFailed)?;
            let current_trace_elems = trace_elems
                .get(total_full_width..end)
                .ok_or(VerifyError::ZkDeepVerificationFailed)?;

            let denom = omega_pow - eval_pt;
            (acc, num) = process_belt(
                current_trace_elems,
                all_trace_evaluations,
                weights,
                full_width,
                num,
                denom,
                acc,
            )?;

            let denom = omega_pow - eval_pt * omicron;
            (acc, num) = process_belt(
                current_trace_elems,
                all_trace_evaluations,
                weights,
                full_width,
                num,
                denom,
                acc,
            )?;

            total_full_width = end;
        }
        if total_full_width != trace_elems.len() {
            return Err(VerifyError::ZkDeepVerificationFailed);
        }
    }

    if num != all_trace_evaluations.len() {
        return Err(VerifyError::ZkDeepVerificationFailed);
    }

    let denom = omega_pow - deep_challenge.pow(num_comp_pieces);
    let comp_end = num
        .checked_add(comp_width)
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    if comp_end != weights.len() {
        return Err(VerifyError::ZkDeepVerificationFailed);
    }
    let comp_weights = weights
        .get(num..comp_end)
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    (acc, _) = process_belt(
        comp_elems,
        comp_evaluations,
        comp_weights,
        comp_width,
        0,
        denom,
        acc,
    )?;

    Ok(acc)
}

/// Evaluate the hardened per-table trace degree-normalization batch (`verifier_math.rs:484-515`).
pub(crate) fn evaluate_trace_degree_normalization(
    trace_elems: &[Belt],
    weights: &[Felt],
    heights: &[u64],
    metas: &[TableMeta],
    x: Felt,
) -> Result<Felt, VerifyError> {
    if heights.len() != metas.len() {
        return Err(VerifyError::ZkDeepVerificationFailed);
    }
    let max_height = heights
        .iter()
        .copied()
        .max()
        .ok_or(VerifyError::ZkDeepVerificationFailed)?;
    let expected_cols = metas.iter().try_fold(0usize, |acc, meta| {
        let w = usize::try_from(meta.full_width())
            .map_err(|_| VerifyError::ZkDeepVerificationFailed)?;
        acc.checked_add(w)
            .ok_or(VerifyError::ZkDeepVerificationFailed)
    })?;
    if trace_elems.len() != expected_cols || weights.len() != expected_cols {
        return Err(VerifyError::ZkDeepVerificationFailed);
    }

    let mut acc = Felt::ZERO;
    let mut offset = 0usize;
    for (&height, meta) in heights.iter().zip(metas.iter()) {
        let width = usize::try_from(meta.full_width())
            .map_err(|_| VerifyError::ZkDeepVerificationFailed)?;
        let end = offset
            .checked_add(width)
            .ok_or(VerifyError::ZkDeepVerificationFailed)?;
        let exp = max_height
            .checked_sub(height)
            .ok_or(VerifyError::ZkDeepVerificationFailed)?;
        let degree_factor = x.pow(exp);
        for (&elem, &weight) in trace_elems[offset..end].iter().zip(&weights[offset..end]) {
            acc = acc + weight * (degree_factor * Felt::lift(elem));
        }
        offset = end;
    }
    Ok(acc)
}
