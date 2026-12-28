//! Compact BLAKE3-pinned `ZKC1` constraint table codec (`constraints-2.zkc1`).
//!
//! Pure `#![no_std]+alloc`, `#![forbid(unsafe_code)]`, zero-`nockvm`, zero mutable global state.
//! Mirrors the static pinned setup pattern in `crate::aipow::setup`.

use alloc::vec::Vec;
use core::num::NonZeroU64;

use crate::error::VerifyError;
use crate::zkpow::field::Belt;
use crate::zkpow::stark::{MegaFactor, MegaTyp, V2_TABLES};

const ZKC1_MAGIC: &[u8; 4] = b"ZKC1";
const SCHEMA_V2_BYTE: u8 = 2;

/// Anti-DoS ceilings for untrusted `ZKC1` payloads (checked before allocation or EOF).
pub(crate) const MAX_ZKC_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_ZKC_PALETTE: usize = 4_096;
pub(crate) const MAX_ZKC_MONOMIALS: usize = 262_144;
pub(crate) const MAX_ZKC_MONOMIAL_LEN: usize = 64;
pub(crate) const MAX_ZKC_TOTAL_FACTORS: usize = 1_048_576;
pub(crate) const MAX_ZKC_TABLES: usize = 8;
pub(crate) const MAX_ZKC_GROUP_CONSTRAINTS: usize = 4_096;
pub(crate) const MAX_ZKC_DEGS_PER_CONSTRAINT: usize = 64;
pub(crate) const MAX_ZKC_COMP_POLYS: usize = 64;
pub(crate) const MAX_ZKC_TOTAL_TERMS: usize = 1_048_576;

/// Embedded `V2`/`V3`/`V5` `ZKC1` constraint table packed from upstream `constraints-2.jam`.
const EMBEDDED_CONSTRAINTS_V2: &[u8] = include_bytes!("../../data/constraints-2.zkc1");

/// Hardcoded BLAKE3 digest pinning `crates/nocket-pow/data/constraints-2.zkc1`.
pub const ZKPOW_CONSTRAINTS_V2_BLAKE3: [u8; 32] = [
    0x10, 0x47, 0x88, 0x54, 0x9e, 0x11, 0x80, 0x7b, 0x83, 0x0f, 0x18, 0x55, 0x5b, 0x36, 0x50, 0xc9,
    0x21, 0x0e, 0x3d, 0x05, 0xc3, 0x87, 0xc2, 0x10, 0x04, 0xc3, 0x54, 0x40, 0xdd, 0xc4, 0xc2, 0x17,
];

/// Closed constraint-table schema discriminant (`TC-04`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConstraintSchema {
    V2,
}

impl ConstraintSchema {
    const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            SCHEMA_V2_BYTE => Some(Self::V2),
            _ => None,
        }
    }

    #[cfg(test)]
    const fn to_wire(self) -> u8 {
        match self {
            Self::V2 => SCHEMA_V2_BYTE,
        }
    }
}

/// Derived degree-slot counts (`sum(c.degs.len())`) matching upstream `CountMap` (`Counts`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TableCounts {
    pub boundary: usize,
    pub row: usize,
    pub transition: usize,
    pub terminal: usize,
    pub extra: usize,
}

impl TableCounts {
    pub(crate) fn total(self, include_extra: bool) -> Result<usize, VerifyError> {
        let base = self
            .boundary
            .checked_add(self.row)
            .and_then(|v| v.checked_add(self.transition))
            .and_then(|v| v.checked_add(self.terminal))
            .ok_or(VerifyError::InvalidZkConstraintTable)?;
        if include_extra {
            base.checked_add(self.extra)
                .ok_or(VerifyError::InvalidZkConstraintTable)
        } else {
            Ok(base)
        }
    }
}

/// Compact term inside the flat polynomial term arena (`8` bytes per term).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CompactTerm {
    pub monomial_id: u32,
    pub coeff_idx: u16,
}

/// Contiguous slice of terms inside `ZkConstraintTable::terms`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PolySpan {
    pub start: u32,
    pub len: u32,
}

/// Molded constraint polynomial (`Mega` or composed `Comp`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum UltraConstraint {
    Mega(PolySpan),
    Comp {
        dep: Vec<PolySpan>,
        com: Vec<PolySpan>,
    },
}

/// Single constraint entry with non-zero molded degrees (`degs.len() >= 1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ConstraintEntry {
    pub ultra: UltraConstraint,
    pub degs: Vec<NonZeroU64>,
}

/// Five constraint groups for one execution trace table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TableConstraints {
    pub boundary: Vec<ConstraintEntry>,
    pub row: Vec<ConstraintEntry>,
    pub transition: Vec<ConstraintEntry>,
    pub terminal: Vec<ConstraintEntry>,
    pub extra: Vec<ConstraintEntry>,
}

impl TableConstraints {
    fn group_slot_count(entries: &[ConstraintEntry]) -> usize {
        entries.iter().map(|e| e.degs.len()).sum()
    }

    /// Derive exact `CountMap` (`sum(c.degs.len())`) counts directly from the molded constraints.
    pub(crate) fn counts(&self) -> TableCounts {
        TableCounts {
            boundary: Self::group_slot_count(&self.boundary),
            row: Self::group_slot_count(&self.row),
            transition: Self::group_slot_count(&self.transition),
            terminal: Self::group_slot_count(&self.terminal),
            extra: Self::group_slot_count(&self.extra),
        }
    }
}

/// Decoded, BLAKE3-authenticated ZkPow constraint table stored in flat contiguous arenas.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ZkConstraintTable {
    schema: ConstraintSchema,
    coeff_palette: Vec<Belt>,
    monomial_factors: Vec<Belt>,
    monomial_offsets: Vec<u32>,
    terms: Vec<CompactTerm>,
    tables: Vec<TableConstraints>,
}

impl ZkConstraintTable {
    pub(crate) const fn schema(&self) -> ConstraintSchema {
        self.schema
    }

    pub(crate) fn tables(&self) -> &[TableConstraints] {
        &self.tables
    }

    #[cfg(test)]
    pub(crate) fn monomial_count(&self) -> usize {
        self.monomial_offsets.len().saturating_sub(1)
    }

    #[cfg(test)]
    pub(crate) fn total_factors(&self) -> usize {
        self.monomial_factors.len()
    }

    #[cfg(test)]
    pub(crate) fn total_terms(&self) -> usize {
        self.terms.len()
    }

    pub(crate) fn monomial(&self, id: u32) -> &[Belt] {
        let idx = id as usize;
        let start = self.monomial_offsets[idx] as usize;
        let end = self.monomial_offsets[idx + 1] as usize;
        &self.monomial_factors[start..end]
    }

    pub(crate) fn coeff(&self, idx: u16) -> Belt {
        self.coeff_palette[idx as usize]
    }

    pub(crate) fn poly_terms(&self, span: PolySpan) -> &[CompactTerm] {
        let start = span.start as usize;
        let end = start + span.len as usize;
        &self.terms[start..end]
    }

    /// Total degree slots (`sum(c.degs.len())`) folded across all tables (`verify.rs:1299-1319`).
    pub(crate) fn total_constraint_slots(&self, include_extra: bool) -> Result<usize, VerifyError> {
        let mut total = 0usize;
        for tbl in &self.tables {
            let tbl_total = tbl.counts().total(include_extra)?;
            total = total
                .checked_add(tbl_total)
                .ok_or(VerifyError::InvalidZkConstraintTable)?;
        }
        Ok(total)
    }

    /// Expected composition piece count: max `deg` across `boundary`, `row`, `transition`,
    /// `terminal` of all tables (`verify.rs:1321-1337`).
    pub(crate) fn expected_composition_piece_count(&self) -> u64 {
        self.tables
            .iter()
            .flat_map(|t| {
                t.boundary
                    .iter()
                    .chain(&t.row)
                    .chain(&t.transition)
                    .chain(&t.terminal)
            })
            .flat_map(|c| c.degs.iter().map(|d| d.get()))
            .max()
            .unwrap_or(0)
    }

    /// Complete V2 constraint-table mold: verifies BLAKE3 pin, `ConstraintSchema::V2`, and
    /// exact `V2_TABLES.len()` table count against the embedded `constraints-2.zkc1`.
    pub(crate) fn load_v2() -> Result<Self, VerifyError> {
        let table = Self::from_zkc1_bytes(EMBEDDED_CONSTRAINTS_V2, &ZKPOW_CONSTRAINTS_V2_BLAKE3)?;
        if table.schema != ConstraintSchema::V2 || table.tables.len() != V2_TABLES.len() {
            return Err(VerifyError::InvalidZkConstraintTable);
        }
        Ok(table)
    }

    /// Authenticate `bytes` against `expected_blake3` and decode a strict canonical `ZKC1` table.
    pub(crate) fn from_zkc1_bytes(
        bytes: &[u8],
        expected_blake3: &[u8; 32],
    ) -> Result<Self, VerifyError> {
        if bytes.len() > MAX_ZKC_BYTES {
            return Err(VerifyError::InvalidZkConstraintTable);
        }
        if blake3::hash(bytes).as_bytes() != expected_blake3 {
            return Err(VerifyError::ZkConstraintTableDigestMismatch);
        }

        let mut reader = Reader::new(bytes);
        let magic = reader.read_exact::<4>()?;
        if &magic != ZKC1_MAGIC {
            return Err(VerifyError::InvalidZkConstraintTable);
        }
        let schema_byte = reader.read_u8()?;
        let schema = ConstraintSchema::from_wire(schema_byte)
            .ok_or(VerifyError::InvalidZkConstraintTable)?;

        // 1. Strictly ascending validated mega_palette.
        let mega_count = reader.read_bounded_count(MAX_ZKC_PALETTE)?;
        let mut mega_palette = Vec::with_capacity(mega_count.min(reader.remaining() / 8));
        let mut mega_com_idx: Vec<Option<usize>> =
            Vec::with_capacity(mega_count.min(reader.remaining() / 8));
        let mut prev_mega: Option<u64> = None;
        for _ in 0..mega_count {
            let raw = reader.read_u64_le()?;
            let factor = MegaFactor::decode(raw)?;
            if prev_mega.is_some_and(|p| raw <= p) {
                return Err(VerifyError::InvalidZkConstraintTable);
            }
            prev_mega = Some(raw);
            mega_palette.push(Belt::from_based(raw));
            mega_com_idx.push((factor.typ == MegaTyp::Com).then_some(factor.idx));
        }

        // 2. Strictly ascending validated coeff_palette.
        let coeff_count = reader.read_bounded_count(MAX_ZKC_PALETTE)?;
        let mut coeff_palette = Vec::with_capacity(coeff_count.min(reader.remaining() / 8));
        let mut prev_coeff: Option<u64> = None;
        for _ in 0..coeff_count {
            let raw = reader.read_u64_le()?;
            let belt = Belt::new(raw)?;
            if prev_coeff.is_some_and(|p| raw <= p) {
                return Err(VerifyError::InvalidZkConstraintTable);
            }
            prev_coeff = Some(raw);
            coeff_palette.push(belt);
        }

        // 3. Strictly ascending prefix-compressed monomial dictionary stored in a flat arena.
        let monomial_count = reader.read_bounded_count(MAX_ZKC_MONOMIALS)?;
        let mono_cap = monomial_count.min(reader.remaining() / 2);
        let mut monomial_offsets: Vec<u32> = Vec::with_capacity(mono_cap.saturating_add(1));
        monomial_offsets.push(0);
        let mut monomial_factors: Vec<Belt> = Vec::new();
        // Per-monomial max referenced `MegaTyp::Com` index (None if monomial contains no Com factor).
        let mut monomial_max_com: Vec<Option<usize>> = Vec::with_capacity(mono_cap);

        let mut prev_start = 0usize;
        let mut prev_len = 0usize;
        for m_idx in 0..monomial_count {
            let shared = usize::from(reader.read_u8()?);
            let suffix_len = usize::from(reader.read_u8()?);
            if shared > prev_len {
                return Err(VerifyError::InvalidZkConstraintTable);
            }
            let total_len = shared
                .checked_add(suffix_len)
                .ok_or(VerifyError::InvalidZkConstraintTable)?;
            if total_len > MAX_ZKC_MONOMIAL_LEN {
                return Err(VerifyError::InvalidZkConstraintTable);
            }
            let new_total_factors = monomial_factors
                .len()
                .checked_add(total_len)
                .ok_or(VerifyError::InvalidZkConstraintTable)?;
            if new_total_factors > MAX_ZKC_TOTAL_FACTORS {
                return Err(VerifyError::InvalidZkConstraintTable);
            }

            let cur_start = monomial_factors.len();
            let mut max_com: Option<usize> = None;

            for i in 0..shared {
                let belt = monomial_factors[prev_start + i];
                monomial_factors.push(belt);
            }
            if shared > 0 {
                // Re-derive max_com on the shared prefix from its factors.
                for i in 0..shared {
                    let factor = MegaFactor::decode(monomial_factors[cur_start + i].value())?;
                    if factor.typ == MegaTyp::Com {
                        max_com = Some(max_com.map_or(factor.idx, |cur| cur.max(factor.idx)));
                    }
                }
            }

            for _ in 0..suffix_len {
                let pal_idx = reader.read_uleb_usize()?;
                let &belt = mega_palette
                    .get(pal_idx)
                    .ok_or(VerifyError::InvalidZkConstraintTable)?;
                if let Some(c_idx) = mega_com_idx[pal_idx] {
                    max_com = Some(max_com.map_or(c_idx, |cur| cur.max(c_idx)));
                }
                monomial_factors.push(belt);
            }

            if m_idx > 0 {
                let prev_slice = &monomial_factors[prev_start..prev_start + prev_len];
                let cur_slice = &monomial_factors[cur_start..cur_start + total_len];
                if prev_slice >= cur_slice {
                    return Err(VerifyError::InvalidZkConstraintTable);
                }
            }

            let end_u32 = u32::try_from(monomial_factors.len())
                .map_err(|_| VerifyError::InvalidZkConstraintTable)?;
            monomial_offsets.push(end_u32);
            monomial_max_com.push(max_com);
            prev_start = cur_start;
            prev_len = total_len;
        }

        // 4. Tables & 5 groups per table.
        let num_tables = reader.read_bounded_count(MAX_ZKC_TABLES)?;
        if num_tables == 0 {
            return Err(VerifyError::InvalidZkConstraintTable);
        }
        let mut terms: Vec<CompactTerm> = Vec::new();
        let mut tables = Vec::with_capacity(num_tables.min(reader.remaining()));

        for _ in 0..num_tables {
            let boundary = decode_group(
                &mut reader,
                monomial_count,
                coeff_count,
                &monomial_max_com,
                &mut terms,
            )?;
            let row = decode_group(
                &mut reader,
                monomial_count,
                coeff_count,
                &monomial_max_com,
                &mut terms,
            )?;
            let transition = decode_group(
                &mut reader,
                monomial_count,
                coeff_count,
                &monomial_max_com,
                &mut terms,
            )?;
            let terminal = decode_group(
                &mut reader,
                monomial_count,
                coeff_count,
                &monomial_max_com,
                &mut terms,
            )?;
            let extra = decode_group(
                &mut reader,
                monomial_count,
                coeff_count,
                &monomial_max_com,
                &mut terms,
            )?;
            tables.push(TableConstraints {
                boundary,
                row,
                transition,
                terminal,
                extra,
            });
        }

        if reader.remaining() != 0 {
            return Err(VerifyError::InvalidZkConstraintTable);
        }

        Ok(Self {
            schema,
            coeff_palette,
            monomial_factors,
            monomial_offsets,
            terms,
            tables,
        })
    }
}

/// Decode and validate the embedded `V2`/`V3`/`V5` `ZKC1` constraint table against
/// [`ZKPOW_CONSTRAINTS_V2_BLAKE3`].
pub fn verify_embedded_zk_constraints() -> Result<(), VerifyError> {
    ZkConstraintTable::load_v2().map(|_| ())
}

fn decode_group(
    reader: &mut Reader<'_>,
    monomial_count: usize,
    coeff_count: usize,
    monomial_max_com: &[Option<usize>],
    terms: &mut Vec<CompactTerm>,
) -> Result<Vec<ConstraintEntry>, VerifyError> {
    let count = reader.read_bounded_count(MAX_ZKC_GROUP_CONSTRAINTS)?;
    let mut entries = Vec::with_capacity(count.min(reader.remaining()));

    for _ in 0..count {
        let deg_count = reader.read_bounded_count(MAX_ZKC_DEGS_PER_CONSTRAINT)?;
        if deg_count == 0 {
            return Err(VerifyError::InvalidZkConstraintTable);
        }
        let mut degs = Vec::with_capacity(deg_count.min(reader.remaining()));
        for _ in 0..deg_count {
            let raw_deg = reader.read_uleb128()?;
            let nz = NonZeroU64::new(raw_deg).ok_or(VerifyError::InvalidZkConstraintTable)?;
            degs.push(nz);
        }

        let kind = reader.read_u8()?;
        let ultra = match kind {
            0 => {
                if degs.len() != 1 {
                    return Err(VerifyError::InvalidZkConstraintTable);
                }
                let span = decode_poly(
                    reader,
                    monomial_count,
                    coeff_count,
                    monomial_max_com,
                    None,
                    terms,
                )?;
                UltraConstraint::Mega(span)
            }
            1 => {
                let dep_count = reader.read_bounded_count(MAX_ZKC_COMP_POLYS)?;
                let mut dep = Vec::with_capacity(dep_count.min(reader.remaining()));
                for _ in 0..dep_count {
                    dep.push(decode_poly(
                        reader,
                        monomial_count,
                        coeff_count,
                        monomial_max_com,
                        None,
                        terms,
                    )?);
                }
                let com_count = reader.read_bounded_count(MAX_ZKC_COMP_POLYS)?;
                if com_count == 0 || com_count != degs.len() {
                    return Err(VerifyError::InvalidZkConstraintTable);
                }
                let mut com = Vec::with_capacity(com_count.min(reader.remaining()));
                for _ in 0..com_count {
                    com.push(decode_poly(
                        reader,
                        monomial_count,
                        coeff_count,
                        monomial_max_com,
                        Some(dep.len()),
                        terms,
                    )?);
                }
                UltraConstraint::Comp { dep, com }
            }
            _ => return Err(VerifyError::InvalidZkConstraintTable),
        };

        entries.push(ConstraintEntry { ultra, degs });
    }

    Ok(entries)
}

fn decode_poly(
    reader: &mut Reader<'_>,
    monomial_count: usize,
    coeff_count: usize,
    monomial_max_com: &[Option<usize>],
    max_com_dep_len: Option<usize>,
    terms: &mut Vec<CompactTerm>,
) -> Result<PolySpan, VerifyError> {
    let num_terms = reader.read_bounded_count(MAX_ZKC_TOTAL_TERMS)?;
    let new_total = terms
        .len()
        .checked_add(num_terms)
        .ok_or(VerifyError::InvalidZkConstraintTable)?;
    if new_total > MAX_ZKC_TOTAL_TERMS {
        return Err(VerifyError::InvalidZkConstraintTable);
    }

    let start = u32::try_from(terms.len()).map_err(|_| VerifyError::InvalidZkConstraintTable)?;
    let reserve = num_terms.min(reader.remaining() / 2);
    terms.reserve(reserve);

    let mut prev_id: Option<u64> = None;
    for _ in 0..num_terms {
        let delta = reader.read_uleb128()?;
        let id_u64 = match prev_id {
            None => delta,
            Some(prev) => prev
                .checked_add(1)
                .and_then(|p| p.checked_add(delta))
                .ok_or(VerifyError::InvalidZkConstraintTable)?,
        };
        let id_usize =
            usize::try_from(id_u64).map_err(|_| VerifyError::InvalidZkConstraintTable)?;
        if id_usize >= monomial_count {
            return Err(VerifyError::InvalidZkConstraintTable);
        }
        let coeff_usize = reader.read_uleb_usize()?;
        if coeff_usize >= coeff_count {
            return Err(VerifyError::InvalidZkConstraintTable);
        }

        // Enforce MegaTyp::Com invariant at decode time:
        // standalone Mega and Comp.dep allow zero Com factors; Comp.com requires idx < dep.len().
        if let Some(max_com_idx) = monomial_max_com[id_usize] {
            match max_com_dep_len {
                None => return Err(VerifyError::InvalidZkConstraintTable),
                Some(dep_len) if max_com_idx >= dep_len => {
                    return Err(VerifyError::InvalidZkConstraintTable);
                }
                Some(_) => {}
            }
        }

        let monomial_id =
            u32::try_from(id_u64).map_err(|_| VerifyError::InvalidZkConstraintTable)?;
        let coeff_idx =
            u16::try_from(coeff_usize).map_err(|_| VerifyError::InvalidZkConstraintTable)?;
        terms.push(CompactTerm {
            monomial_id,
            coeff_idx,
        });
        prev_id = Some(id_u64);
    }

    let len = u32::try_from(num_terms).map_err(|_| VerifyError::InvalidZkConstraintTable)?;
    Ok(PolySpan { start, len })
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, VerifyError> {
        let &b = self
            .bytes
            .get(self.pos)
            .ok_or(VerifyError::InvalidZkConstraintTable)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], VerifyError> {
        let end = self
            .pos
            .checked_add(N)
            .ok_or(VerifyError::InvalidZkConstraintTable)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(VerifyError::InvalidZkConstraintTable)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        self.pos = end;
        Ok(out)
    }

    fn read_u64_le(&mut self) -> Result<u64, VerifyError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    /// Strict canonical ULEB128 decoder (`SEC-02`):
    /// - Refuses overlong trailing `0x00` continuation bytes.
    /// - At `shift == 63` (10th byte), requires `byte == 1` strictly (blocks bit-64 truncation
    ///   such as `[0x80; 9, 0x02]` and 11+ byte encodings).
    fn read_uleb128(&mut self) -> Result<u64, VerifyError> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.read_u8()?;
            if shift == 63 {
                if byte != 1 {
                    return Err(VerifyError::InvalidZkConstraintTable);
                }
                return Ok(val | (1u64 << 63));
            }
            if shift > 0 && byte == 0 {
                return Err(VerifyError::InvalidZkConstraintTable);
            }
            val |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
    }

    fn read_uleb_usize(&mut self) -> Result<usize, VerifyError> {
        let raw = self.read_uleb128()?;
        usize::try_from(raw).map_err(|_| VerifyError::InvalidZkConstraintTable)
    }

    fn read_bounded_count(&mut self, max: usize) -> Result<usize, VerifyError> {
        let count = self.read_uleb_usize()?;
        if count > max {
            return Err(VerifyError::InvalidZkConstraintTable);
        }
        Ok(count)
    }
}

#[cfg(test)]
pub(crate) mod test_encoder {
    use alloc::collections::{BTreeMap, BTreeSet};
    use alloc::vec::Vec;

    use super::ConstraintSchema;
    use super::ZKC1_MAGIC;

    pub(crate) type EncodeMega = BTreeMap<Vec<u64>, u64>;

    pub(crate) enum EncodeUltra {
        Mega(EncodeMega),
        Comp {
            dep: Vec<EncodeMega>,
            com: Vec<EncodeMega>,
        },
    }

    pub(crate) struct EncodeConstraint {
        pub degs: Vec<u64>,
        pub ultra: EncodeUltra,
    }

    pub(crate) struct EncodeTable {
        pub boundary: Vec<EncodeConstraint>,
        pub row: Vec<EncodeConstraint>,
        pub transition: Vec<EncodeConstraint>,
        pub terminal: Vec<EncodeConstraint>,
        pub extra: Vec<EncodeConstraint>,
    }

    pub(crate) fn put_uleb128(buf: &mut Vec<u8>, mut val: u64) {
        while val >= 0x80 {
            buf.push(((val as u8) & 0x7f) | 0x80);
            val >>= 7;
        }
        buf.push(val as u8);
    }

    /// Single canonical `ZKC1` encoder shared by unit tests and the `constraints-2.zkc1`
    /// generator (`TC-05`).
    pub(crate) fn encode_zkc1(schema: ConstraintSchema, tables: &[EncodeTable]) -> Vec<u8> {
        let mut mega_words: BTreeSet<u64> = BTreeSet::new();
        let mut coeffs: BTreeSet<u64> = BTreeSet::new();
        let mut monomials: BTreeSet<Vec<u64>> = BTreeSet::new();

        let mut collect_mega = |m: &EncodeMega| {
            for (mono, &c) in m {
                for &w in mono {
                    mega_words.insert(w);
                }
                monomials.insert(mono.clone());
                coeffs.insert(c);
            }
        };

        for t in tables {
            for grp in [&t.boundary, &t.row, &t.transition, &t.terminal, &t.extra] {
                for c in grp {
                    match &c.ultra {
                        EncodeUltra::Mega(m) => collect_mega(m),
                        EncodeUltra::Comp { dep, com } => {
                            for d in dep {
                                collect_mega(d);
                            }
                            for cm in com {
                                collect_mega(cm);
                            }
                        }
                    }
                }
            }
        }

        let mega_vec: Vec<u64> = mega_words.into_iter().collect();
        let mega_idx: BTreeMap<u64, u64> = mega_vec
            .iter()
            .enumerate()
            .map(|(i, &w)| (w, i as u64))
            .collect();
        let coeff_vec: Vec<u64> = coeffs.into_iter().collect();
        let coeff_idx: BTreeMap<u64, u64> = coeff_vec
            .iter()
            .enumerate()
            .map(|(i, &c)| (c, i as u64))
            .collect();
        let mono_vec: Vec<Vec<u64>> = monomials.into_iter().collect();
        let mono_idx: BTreeMap<Vec<u64>, u64> = mono_vec
            .iter()
            .enumerate()
            .map(|(i, m)| (m.clone(), i as u64))
            .collect();

        let mut out = Vec::new();
        out.extend_from_slice(ZKC1_MAGIC);
        out.push(schema.to_wire());

        put_uleb128(&mut out, mega_vec.len() as u64);
        for &w in &mega_vec {
            out.extend_from_slice(&w.to_le_bytes());
        }

        put_uleb128(&mut out, coeff_vec.len() as u64);
        for &c in &coeff_vec {
            out.extend_from_slice(&c.to_le_bytes());
        }

        put_uleb128(&mut out, mono_vec.len() as u64);
        let mut prev: &[u64] = &[];
        for mono in &mono_vec {
            let mut shared = 0usize;
            while shared < prev.len() && shared < mono.len() && prev[shared] == mono[shared] {
                shared += 1;
            }
            let suffix = &mono[shared..];
            out.push(shared as u8);
            out.push(suffix.len() as u8);
            for &w in suffix {
                put_uleb128(&mut out, mega_idx[&w]);
            }
            prev = mono.as_slice();
        }

        let encode_mega = |buf: &mut Vec<u8>, m: &EncodeMega| {
            put_uleb128(buf, m.len() as u64);
            let mut prev_id: Option<u64> = None;
            for (k, &c) in m {
                let id = mono_idx[k];
                let delta = match prev_id {
                    None => id,
                    Some(p) => id - p - 1,
                };
                put_uleb128(buf, delta);
                put_uleb128(buf, coeff_idx[&c]);
                prev_id = Some(id);
            }
        };

        put_uleb128(&mut out, tables.len() as u64);
        for t in tables {
            for grp in [&t.boundary, &t.row, &t.transition, &t.terminal, &t.extra] {
                put_uleb128(&mut out, grp.len() as u64);
                for c in grp {
                    put_uleb128(&mut out, c.degs.len() as u64);
                    for &d in &c.degs {
                        put_uleb128(&mut out, d);
                    }
                    match &c.ultra {
                        EncodeUltra::Mega(m) => {
                            out.push(0);
                            encode_mega(&mut out, m);
                        }
                        EncodeUltra::Comp { dep, com } => {
                            out.push(1);
                            put_uleb128(&mut out, dep.len() as u64);
                            for d in dep {
                                encode_mega(&mut out, d);
                            }
                            put_uleb128(&mut out, com.len() as u64);
                            for cm in com {
                                encode_mega(&mut out, cm);
                            }
                        }
                    }
                }
            }
        }

        out
    }
}
