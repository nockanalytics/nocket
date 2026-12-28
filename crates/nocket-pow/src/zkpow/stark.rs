//! `ZkPow` `MegaFactor` bitfield, `TableMeta`, `StarkCalc` / `FriParams`, and checked
//! `degree_processing` (`zkvm-jetpack/src/form/{config.rs,mega.rs,math/stark.rs,math/prover.rs}`,
//! `hoon/common/ztd/eight.hoon:180-235`).

use alloc::vec::Vec;
use core::num::NonZeroU64;

use crate::epoch::ProofVersion;
use crate::error::VerifyError;
use crate::tip5::GOLDILOCKS_P;
use crate::zkpow::constraints::{ConstraintEntry, ZkConstraintTable};
use crate::zkpow::field::Belt;

// Sole stored bitfield layout facts (`zkvm-jetpack/src/form/mega.rs:38-46`).
const TYP_LEN: u32 = 3;
const IDX_LEN: u32 = 10;
const EXP_LEN: u32 = 30;

const IDX_SHIFT: u32 = TYP_LEN;
const EXP_SHIFT: u32 = TYP_LEN + IDX_LEN;
const TOTAL_BITS: u32 = TYP_LEN + IDX_LEN + EXP_LEN;
const TYP_MASK: u64 = (1u64 << TYP_LEN) - 1;
const IDX_MASK: u64 = (1u64 << IDX_LEN) - 1;
const EXP_MASK: u64 = (1u64 << EXP_LEN) - 1;

// Upstream STARK / FRI parameters (`zkvm-jetpack/src/form/math/stark.rs:6-9, 26, 48-49`,
// `verify.rs:328, 665-680, 1250-1254`).
const LOG_EXPAND_FACTOR: u32 = 6;
const EXPAND_FACTOR: u64 = 1u64 << LOG_EXPAND_FACTOR;
const SECURITY_LEVEL: u64 = 50;
const NUM_SPOT_CHECKS: u64 = SECURITY_LEVEL / (LOG_EXPAND_FACTOR as u64);
/// Canonical multiplicative coset generator for FRI & DEEP domains (`math/stark.rs:7`).
pub(crate) const FRI_GENERATOR: Belt = Belt::from_based(7);
const FRI_FOLDING_DEG: u64 = 8;
/// Independent FRI early-stop domain threshold multiplier (`math/stark.rs:26`).
const FRI_STOP_SPOT_CHECK_FACTOR: u64 = 4;
/// Fixed non-FRI proof stream object count (`verify.rs:1253`).
const FIXED_PROOF_ITEMS: u64 = 12;
/// Number of `m-pathbf` openings per spot check (`base`, `ext`, `mega`, `comp`; `verify.rs:665-680, 1253`).
const OPENINGS_PER_SPOT_CHECK: u64 = 4;

/// Maximum balanced binary tree depth for public puzzle subjects (`verify.rs:327`).
pub(crate) const MAX_PUZZLE_DEPTH: u32 = 16;
/// Maximum public puzzle leaf count, derived from `MAX_PUZZLE_DEPTH` (`2^16 = 65_536`).
pub(crate) const MAX_PUBLIC_PUZZLE_LEN: u64 = 1u64 << MAX_PUZZLE_DEPTH;
/// Maximum trace table height accepted by the verifier (`verify.rs:328`).
pub(crate) const MAX_TRACE_HEIGHT: u64 = 1 << 26;
/// Maximum rejection-sampling iterations for FRI spot-check indices and DEEP challenges.
pub(crate) const MAX_SAMPLE_ITERS: usize = 1_024;

/// Closed discriminant for `MegaFactor` (`+$ mega-typ ?(%var %rnd %dyn %con %com)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub(crate) enum MegaTyp {
    Con = 0,
    Var = 1,
    Rnd = 2,
    Dyn = 3,
    Com = 4,
}

impl MegaTyp {
    const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Con),
            1 => Some(Self::Var),
            2 => Some(Self::Rnd),
            3 => Some(Self::Dyn),
            4 => Some(Self::Com),
            _ => None,
        }
    }
}

/// Decoded factor inside a constraint monomial (`mega.rs:69-80`, `proof.rs:575-590`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MegaFactor {
    pub typ: MegaTyp,
    pub idx: usize,
    pub exp: u64,
}

impl MegaFactor {
    /// Strict untrusted-edge mold for a packed `MegaFactor` belt word.
    ///
    /// Refuses words `>= GOLDILOCKS_P`, non-zero upper bits above `TOTAL_BITS`, or unknown `MegaTyp`.
    pub(crate) fn decode(raw: u64) -> Result<Self, VerifyError> {
        if raw >= GOLDILOCKS_P || (raw >> TOTAL_BITS) != 0 {
            return Err(VerifyError::InvalidMegaFactor(raw));
        }
        let typ = MegaTyp::from_u64(raw & TYP_MASK).ok_or(VerifyError::InvalidMegaFactor(raw))?;
        let idx = usize::try_from((raw >> IDX_SHIFT) & IDX_MASK)
            .map_err(|_| VerifyError::InvalidMegaFactor(raw))?;
        let exp = (raw >> EXP_SHIFT) & EXP_MASK;
        Ok(Self { typ, idx, exp })
    }
}

/// Static width and terminal metadata for one ZkPow execution trace table
/// (`config.rs:9-51`, `verify.rs:150-174`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TableMeta {
    pub base_width: u32,
    pub ext_width: u32,
    pub mega_ext_width: u32,
    /// Number of extension-field (`Felt`) terminal entries emitted by this table (`memory = 4`, `compute = 11`).
    pub terminal_felts: usize,
}

impl TableMeta {
    pub(crate) const fn new(
        base_width: u32,
        ext_width: u32,
        mega_ext_width: u32,
        terminal_felts: usize,
    ) -> Self {
        Self {
            base_width,
            ext_width,
            mega_ext_width,
            terminal_felts,
        }
    }

    /// Total trace width derived from the three component widths (`config.rs:37`).
    pub(crate) const fn full_width(&self) -> u32 {
        self.base_width + self.ext_width + self.mega_ext_width
    }

    /// Number of base-field belts occupied by this table's terminals (`3 * terminal_felts`).
    pub(crate) const fn terminal_belts(&self) -> usize {
        self.terminal_felts * 3
    }
}

/// Historical `V0`/`V1` core table metadata in canonical Hoon `t-order` (`[memory, compute]`,
/// `verify.rs:403, 900-905`: 6-byte `"memory"` < 7-byte `"compute"`).
pub(crate) const V0_V1_TABLES: [TableMeta; 2] = [
    TableMeta::new(14, 33, 24, 4),
    TableMeta::new(11, 165, 18, 11),
];

/// `V2`/`V3`/`V5` core table metadata in canonical Hoon `t-order` (`[memory, compute]`,
/// matching `constraints-2.zkc1` table indices `0 = memory`, `1 = compute`).
pub(crate) const V2_TABLES: [TableMeta; 2] = [
    TableMeta::new(14, 30, 24, 4),
    TableMeta::new(11, 165, 18, 11),
];

/// Select the authoritative core table metadata slice for `version`.
pub(crate) const fn tables_for_version(version: ProofVersion) -> &'static [TableMeta; 2] {
    match version {
        ProofVersion::V0 | ProofVersion::V1 => &V0_V1_TABLES,
        ProofVersion::V2 | ProofVersion::V3 | ProofVersion::V5 => &V2_TABLES,
    }
}

/// Validate trace table heights (`verify.rs:992-1005`): non-empty, each non-zero power of two
/// `<= MAX_TRACE_HEIGHT`.
pub(crate) fn validate_heights(heights: &[u64]) -> Result<(), VerifyError> {
    if heights.is_empty() {
        return Err(VerifyError::InvalidStarkParams);
    }
    for &h in heights {
        if h == 0 || !h.is_power_of_two() || h > MAX_TRACE_HEIGHT {
            return Err(VerifyError::InvalidStarkParams);
        }
    }
    Ok(())
}

/// FRI domain and folding parameters — strictly `u64` across all length/count fields so
/// `MAX_TRACE_HEIGHT = 1 << 26` (`init_domain_len = 1u64 << 32`) is bit-identical on native and `wasm32`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FriParams {
    pub generator: Belt,
    pub omega: Belt,
    pub init_domain_len: u64,
    pub expand_factor: u64,
    pub num_spot_checks: u64,
    pub folding_deg: u64,
}

impl FriParams {
    /// Number of FRI folding rounds (`math/stark.rs:22-33`).
    pub(crate) fn num_rounds(&self) -> u64 {
        let mut len = self.init_domain_len;
        let mut rounds = 0u64;
        let stop_threshold = self
            .num_spot_checks
            .saturating_mul(FRI_STOP_SPOT_CHECK_FACTOR);
        while len > self.expand_factor
            && stop_threshold < len
            && len.is_multiple_of(self.folding_deg)
        {
            len /= self.folding_deg;
            rounds += 1;
        }
        1u64.max(rounds.saturating_sub(1))
    }

    /// Exact final FRI codeword length (`math/stark.rs:35-38`), failing closed if non-exact.
    pub(crate) fn last_codeword_len(&self) -> Result<u64, VerifyError> {
        let rounds =
            u32::try_from(self.num_rounds()).map_err(|_| VerifyError::InvalidStarkParams)?;
        let denom = self
            .folding_deg
            .checked_pow(rounds)
            .ok_or(VerifyError::InvalidStarkParams)?;
        if denom == 0 || !self.init_domain_len.is_multiple_of(denom) {
            return Err(VerifyError::InvalidStarkParams);
        }
        Ok(self.init_domain_len / denom)
    }
}

/// STARK verifier domain parameters derived from proof trace heights (`math/stark.rs:41-71`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StarkCalc {
    pub fri: FriParams,
}

impl StarkCalc {
    pub(crate) fn new(heights: &[u64]) -> Result<Self, VerifyError> {
        validate_heights(heights)?;
        let max_height = heights
            .iter()
            .copied()
            .max()
            .ok_or(VerifyError::InvalidStarkParams)?;
        let init_domain_len = max_height
            .checked_mul(EXPAND_FACTOR)
            .ok_or(VerifyError::InvalidStarkParams)?;
        let omega = Belt::ordered_root(init_domain_len)?;
        Ok(Self {
            fri: FriParams {
                generator: FRI_GENERATOR,
                omega,
                init_domain_len,
                expand_factor: EXPAND_FACTOR,
                num_spot_checks: NUM_SPOT_CHECKS,
                folding_deg: FRI_FOLDING_DEG,
            },
        })
    }

    /// Exact expected `Proof.objects.len()` (`verify.rs:1250-1254`).
    pub(crate) fn expected_num_proof_items(&self) -> Result<usize, VerifyError> {
        let num_rounds = self.fri.num_rounds();
        let num_spot_checks = self.fri.num_spot_checks;
        let round_openings = num_rounds
            .checked_mul(num_spot_checks)
            .ok_or(VerifyError::InvalidStarkParams)?;
        let trace_openings = OPENINGS_PER_SPOT_CHECK
            .checked_mul(num_spot_checks)
            .ok_or(VerifyError::InvalidStarkParams)?;
        let total = FIXED_PROOF_ITEMS
            .checked_add(num_rounds)
            .and_then(|v| v.checked_add(round_openings))
            .and_then(|v| v.checked_add(trace_openings))
            .ok_or(VerifyError::InvalidStarkParams)?;
        usize::try_from(total).map_err(|_| VerifyError::InvalidStarkParams)
    }
}

/// Closed constraint group discriminant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConstraintGroup {
    Boundary,
    Row,
    Transition,
    Terminal,
    Extra,
}

/// Processed quotient degrees for one table, indexed in lockstep with `TableConstraints`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TableProcessedDegrees {
    pub boundary: Vec<Vec<u64>>,
    pub row: Vec<Vec<u64>>,
    pub transition: Vec<Vec<u64>>,
    pub terminal: Vec<Vec<u64>>,
    pub extra: Vec<Vec<u64>>,
}

/// Output of `degree_processing` (`hoon/common/ztd/eight.hoon:180-235`, `math/prover.rs:248-373`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProcessedDegrees {
    pub fri_degree_bound: u64,
    pub tables: Vec<TableProcessedDegrees>,
}

fn compute_degree(
    group: ConstraintGroup,
    height: u64,
    deg: NonZeroU64,
) -> Result<u64, VerifyError> {
    let d = deg.get();
    match group {
        ConstraintGroup::Boundary | ConstraintGroup::Terminal => {
            if height == 1 {
                Ok(0)
            } else {
                d.checked_mul(height - 1)
                    .and_then(|v| v.checked_sub(1))
                    .ok_or(VerifyError::InvalidStarkParams)
            }
        }
        ConstraintGroup::Row | ConstraintGroup::Extra => {
            if height == 1 || d == 1 {
                Ok(0)
            } else {
                d.checked_mul(height - 1)
                    .and_then(|v| v.checked_sub(height))
                    .ok_or(VerifyError::InvalidStarkParams)
            }
        }
        ConstraintGroup::Transition => d
            .checked_sub(1)
            .and_then(|dm1| height.checked_sub(1).and_then(|hm1| dm1.checked_mul(hm1)))
            .ok_or(VerifyError::InvalidStarkParams),
    }
}

fn process_group(
    group: ConstraintGroup,
    height: u64,
    entries: &[ConstraintEntry],
) -> Result<(u64, Vec<Vec<u64>>), VerifyError> {
    let mut max_deg = 0u64;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut degs = Vec::with_capacity(entry.degs.len());
        for &deg in &entry.degs {
            let computed = compute_degree(group, height, deg)?;
            max_deg = max_deg.max(computed);
            degs.push(computed);
        }
        out.push(degs);
    }
    Ok((max_deg, out))
}

/// Checked degree preprocessor (`hoon/common/ztd/eight.hoon:180-235`, `math/prover.rs:258-373`).
pub(crate) fn degree_processing(
    heights: &[u64],
    is_extra: bool,
    table: &ZkConstraintTable,
) -> Result<ProcessedDegrees, VerifyError> {
    validate_heights(heights)?;
    if heights.len() != table.tables().len() {
        return Err(VerifyError::InvalidStarkParams);
    }

    let mut max_degree = 0u64;
    let mut tables = Vec::with_capacity(heights.len());

    for (&height, tbl) in heights.iter().zip(table.tables().iter()) {
        let (b_max, boundary) = process_group(ConstraintGroup::Boundary, height, &tbl.boundary)?;
        let (r_max, row) = process_group(ConstraintGroup::Row, height, &tbl.row)?;
        let (tr_max, transition) =
            process_group(ConstraintGroup::Transition, height, &tbl.transition)?;
        let (tm_max, terminal) = process_group(ConstraintGroup::Terminal, height, &tbl.terminal)?;
        let (ex_max, extra) = if is_extra {
            process_group(ConstraintGroup::Extra, height, &tbl.extra)?
        } else {
            (0u64, Vec::new())
        };

        max_degree = max_degree
            .max(b_max)
            .max(r_max)
            .max(tr_max)
            .max(tm_max)
            .max(ex_max);

        tables.push(TableProcessedDegrees {
            boundary,
            row,
            transition,
            terminal,
            extra,
        });
    }

    if max_degree == 0 {
        return Err(VerifyError::InvalidStarkParams);
    }
    let fri_degree_bound = max_degree
        .checked_next_power_of_two()
        .and_then(|p| p.checked_sub(1))
        .ok_or(VerifyError::InvalidStarkParams)?;

    Ok(ProcessedDegrees {
        fri_degree_bound,
        tables,
    })
}
