//! Pure `#![no_std]+alloc` iterative bounded Nock `cue`/`jam` codec (zero `nockvm`).
//!
//! Enforces upstream `CertificateNounLimits` against deep recursion, DAG expansion bombs,
//! and oversized atoms.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::VerifyError;

/// Resource ceilings matching upstream `ai-pow-miner::certificate_noun::CertificateNounLimits`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JamLimits {
    pub max_depth: usize,
    pub max_total_nodes: usize,
    pub max_atom_bytes: usize,
    pub max_jam_bytes: usize,
    pub max_total_atom_bytes: usize,
}

impl JamLimits {
    pub const CONSENSUS: Self = Self {
        max_depth: 256,
        max_total_nodes: 1_000_000,
        max_atom_bytes: 1_048_576,
        max_jam_bytes: 4_194_304,
        max_total_atom_bytes: 67_108_864,
    };
}

/// Owned `#![no_std]` Nock noun with structural sharing (`Rc`) to keep cued DAGs compact.
///
/// Atom invariant: canonical trimmed little-endian bytes (`[]` represents `0`; otherwise last
/// byte is non-zero).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Noun {
    Atom(Vec<u8>),
    Cell(Rc<Noun>, Rc<Noun>),
}

impl Noun {
    pub fn zero() -> Rc<Self> {
        Rc::new(Self::Atom(Vec::new()))
    }

    pub fn from_u64(v: u64) -> Rc<Self> {
        if v == 0 {
            return Self::zero();
        }
        let raw = v.to_le_bytes();
        let mut end = raw.len();
        while end > 0 && raw[end - 1] == 0 {
            end -= 1;
        }
        Rc::new(Self::Atom(raw[..end].to_vec()))
    }

    pub fn from_atom_bytes_trimmed(bytes: &[u8]) -> Rc<Self> {
        let mut end = bytes.len();
        while end > 0 && bytes[end - 1] == 0 {
            end -= 1;
        }
        Rc::new(Self::Atom(bytes[..end].to_vec()))
    }

    pub fn cell(head: Rc<Self>, tail: Rc<Self>) -> Rc<Self> {
        Rc::new(Self::Cell(head, tail))
    }

    pub fn as_atom_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Atom(b) => Some(b),
            Self::Cell(_, _) => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        let bytes = self.as_atom_bytes()?;
        if bytes.len() > 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(u64::from_le_bytes(buf))
    }

    pub fn as_cell(&self) -> Option<(&Rc<Self>, &Rc<Self>)> {
        match self {
            Self::Cell(h, t) => Some((h, t)),
            Self::Atom(_) => None,
        }
    }

    pub fn is_zero(&self) -> bool {
        matches!(self, Self::Atom(b) if b.is_empty())
    }
}

/// Bit-length of canonical trimmed LE atom bytes (`met 0`).
pub(crate) fn atom_bit_len(bytes: &[u8]) -> usize {
    let Some(&last) = bytes.last() else {
        return 0;
    };
    (bytes.len() - 1) * 8 + (8 - last.leading_zeros() as usize)
}

fn u64_bit_len(v: u64) -> usize {
    if v == 0 {
        0
    } else {
        (u64::BITS - v.leading_zeros()) as usize
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    total_bits: usize,
    cursor: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            total_bits: bytes.len().saturating_mul(8),
            cursor: 0,
        }
    }

    fn next_bit(&mut self) -> bool {
        if self.cursor >= self.total_bits {
            self.cursor = self.cursor.saturating_add(1);
            return false;
        }
        let byte = self.bytes[self.cursor >> 3];
        let bit = ((byte >> (self.cursor & 7)) & 1) != 0;
        self.cursor += 1;
        bit
    }

    fn read_size(&mut self) -> Result<usize, VerifyError> {
        let mut zeros = 0usize;
        while self.cursor < self.total_bits {
            let bit = self.next_bit();
            if bit {
                if zeros == 0 {
                    return Ok(0);
                }
                if zeros > usize::BITS as usize {
                    return Err(VerifyError::JamDecode("rub size width overflow"));
                }
                let extra_bits = zeros - 1;
                if extra_bits > self.total_bits.saturating_sub(self.cursor) {
                    return Err(VerifyError::JamDecode("truncated rub size"));
                }
                let mut low = 0usize;
                for i in 0..extra_bits {
                    if self.next_bit() {
                        low |= 1usize << i;
                    }
                }
                return Ok((1usize << extra_bits) + low);
            }
            zeros += 1;
            if zeros > usize::BITS as usize {
                return Err(VerifyError::JamDecode("rub unary prefix overflow"));
            }
        }
        Err(VerifyError::JamDecode("unterminated rub size"))
    }

    fn read_atom_bytes(&mut self, max_atom_bytes: usize) -> Result<Vec<u8>, VerifyError> {
        let bit_len = self.read_size()?;
        if bit_len == 0 {
            return Ok(Vec::new());
        }
        if bit_len > self.total_bits.saturating_sub(self.cursor) {
            return Err(VerifyError::JamDecode("atom exceeds jam bitstream"));
        }
        let byte_len = bit_len.div_ceil(8);
        if byte_len > max_atom_bytes {
            return Err(VerifyError::JamDecode("atom exceeds max_atom_bytes"));
        }
        let mut out = vec![0u8; byte_len];
        let bit_off = self.cursor & 7;
        let byte_off = self.cursor >> 3;
        if bit_off == 0 {
            let full_bytes = bit_len >> 3;
            out[..full_bytes].copy_from_slice(&self.bytes[byte_off..byte_off + full_bytes]);
            let rem = bit_len & 7;
            if rem != 0 {
                let mask = (1u8 << rem) - 1;
                out[full_bytes] = self.bytes[byte_off + full_bytes] & mask;
            }
            self.cursor += bit_len;
        } else {
            let shift_right = bit_off;
            let shift_left = 8 - bit_off;
            for (i, dst) in out.iter_mut().enumerate() {
                let lo = self.bytes[byte_off + i] >> shift_right;
                let hi = self.bytes.get(byte_off + i + 1).copied().unwrap_or(0) << shift_left;
                *dst = lo | hi;
            }
            let rem = bit_len & 7;
            if rem != 0 {
                let mask = (1u8 << rem) - 1;
                if let Some(last) = out.last_mut() {
                    *last &= mask;
                }
            }
            self.cursor += bit_len;
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        Ok(out)
    }

    fn read_backref(&mut self) -> Result<u64, VerifyError> {
        let bit_len = self.read_size()?;
        if bit_len == 0 {
            return Ok(0);
        }
        if bit_len > 64 || bit_len > self.total_bits.saturating_sub(self.cursor) {
            return Err(VerifyError::JamDecode("invalid backref size"));
        }
        let mut val = 0u64;
        for i in 0..bit_len {
            if self.next_bit() {
                val |= 1u64 << i;
            }
        }
        Ok(val)
    }
}

/// Iterative bounded Nock `++cue` matching `nockvm::serialization::cue_bitslice`.
pub(crate) fn cue_bounded(jam_bytes: &[u8], limits: JamLimits) -> Result<Rc<Noun>, VerifyError> {
    if jam_bytes.is_empty() || jam_bytes.len() > limits.max_jam_bytes {
        return Err(VerifyError::JamDecode("jam length out of bounds"));
    }

    enum Frame {
        Decode { depth: usize },
        BuildCell { start_cursor: u64 },
    }

    let mut reader = BitReader::new(jam_bytes);
    let mut stack = vec![Frame::Decode { depth: 0 }];
    // Each result carries (node, expanded_nodes, expanded_atom_bytes, subtree_depth).
    let mut results: Vec<(Rc<Noun>, usize, usize, usize)> = Vec::new();
    let mut backrefs: BTreeMap<u64, (Rc<Noun>, usize, usize, usize)> = BTreeMap::new();
    let mut visited_nodes = 0usize;

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Decode { depth } => {
                if depth > limits.max_depth {
                    return Err(VerifyError::JamDecode("noun depth exceeds limit"));
                }
                visited_nodes = visited_nodes.saturating_add(1);
                if visited_nodes > limits.max_total_nodes {
                    return Err(VerifyError::JamDecode("noun node count exceeds limit"));
                }
                let start_cursor = reader.cursor as u64;
                if !reader.next_bit() {
                    // 0 tag: atom
                    let atom_bytes = reader.read_atom_bytes(limits.max_atom_bytes)?;
                    let byte_len = atom_bytes.len();
                    if byte_len > limits.max_total_atom_bytes {
                        return Err(VerifyError::JamDecode("total atom bytes exceed limit"));
                    }
                    let node = Rc::new(Noun::Atom(atom_bytes));
                    backrefs.insert(start_cursor, (Rc::clone(&node), 1, byte_len, 0));
                    results.push((node, 1, byte_len, 0));
                } else if !reader.next_bit() {
                    // 10 tag: cell
                    stack.push(Frame::BuildCell { start_cursor });
                    stack.push(Frame::Decode { depth: depth + 1 });
                    stack.push(Frame::Decode { depth: depth + 1 });
                } else {
                    // 11 tag: backref
                    let target = reader.read_backref()?;
                    let Some((node, sub_nodes, sub_bytes, sub_depth)) = backrefs.get(&target)
                    else {
                        return Err(VerifyError::JamDecode("dangling backref"));
                    };
                    if depth.saturating_add(*sub_depth) > limits.max_depth {
                        return Err(VerifyError::JamDecode("expanded noun depth exceeds limit"));
                    }
                    results.push((Rc::clone(node), *sub_nodes, *sub_bytes, *sub_depth));
                }
            }
            Frame::BuildCell { start_cursor } => {
                let (tail, t_nodes, t_bytes, t_depth) = results
                    .pop()
                    .ok_or(VerifyError::JamDecode("cue stack underflow"))?;
                let (head, h_nodes, h_bytes, h_depth) = results
                    .pop()
                    .ok_or(VerifyError::JamDecode("cue stack underflow"))?;
                let total_nodes = 1usize.saturating_add(h_nodes).saturating_add(t_nodes);
                if total_nodes > limits.max_total_nodes {
                    return Err(VerifyError::JamDecode(
                        "expanded noun node count exceeds limit",
                    ));
                }
                let total_bytes = h_bytes.saturating_add(t_bytes);
                if total_bytes > limits.max_total_atom_bytes {
                    return Err(VerifyError::JamDecode(
                        "expanded noun atom bytes exceed limit",
                    ));
                }
                let cell_depth = 1usize.saturating_add(h_depth.max(t_depth));
                if cell_depth > limits.max_depth {
                    return Err(VerifyError::JamDecode("expanded noun depth exceeds limit"));
                }
                let cell = Rc::new(Noun::Cell(head, tail));
                backrefs.insert(
                    start_cursor,
                    (Rc::clone(&cell), total_nodes, total_bytes, cell_depth),
                );
                results.push((cell, total_nodes, total_bytes, cell_depth));
            }
        }
    }

    let (root, _, _, _) = results
        .pop()
        .ok_or(VerifyError::JamDecode("cue produced empty result"))?;
    if !results.is_empty() {
        return Err(VerifyError::JamDecode("cue produced trailing stack items"));
    }
    // Trailing word-alignment zero padding (from nockvm NounSlab::jam) is permitted,
    // but any non-zero bit past the end of the cued noun must fail closed.
    while reader.cursor < reader.total_bits {
        if reader.next_bit() {
            return Err(VerifyError::JamDecode("non-zero trailing bits in jam"));
        }
    }
    Ok(root)
}

struct BitWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit_len: 0,
        }
    }

    fn push_bit(&mut self, bit: bool) {
        let byte_idx = self.bit_len >> 3;
        let bit_idx = self.bit_len & 7;
        if byte_idx == self.bytes.len() {
            self.bytes.push(0);
        }
        if bit {
            self.bytes[byte_idx] |= 1u8 << bit_idx;
        }
        self.bit_len += 1;
    }

    fn push_u64_bits(&mut self, value: u64, count: usize) {
        for i in 0..count {
            self.push_bit(((value >> i) & 1) != 0);
        }
    }

    fn push_atom_bits(&mut self, bytes: &[u8], bit_count: usize) {
        let bit_off = self.bit_len & 7;
        if bit_off == 0 {
            let full_bytes = bit_count >> 3;
            self.bytes.extend_from_slice(&bytes[..full_bytes]);
            self.bit_len += full_bytes * 8;
            let rem = bit_count & 7;
            if rem != 0 {
                let tail = bytes[full_bytes];
                for i in 0..rem {
                    self.push_bit(((tail >> i) & 1) != 0);
                }
            }
        } else {
            for i in 0..bit_count {
                let b = bytes[i >> 3];
                self.push_bit(((b >> (i & 7)) & 1) != 0);
            }
        }
    }

    fn mat_atom(&mut self, bytes: &[u8]) {
        let b = atom_bit_len(bytes);
        if b == 0 {
            self.push_bit(true);
            return;
        }
        let c = u64_bit_len(b as u64);
        for _ in 0..c {
            self.push_bit(false);
        }
        self.push_bit(true);
        self.push_u64_bits(b as u64, c - 1);
        self.push_atom_bits(bytes, b);
    }

    fn mat_u64(&mut self, v: u64) {
        let b = u64_bit_len(v);
        if b == 0 {
            self.push_bit(true);
            return;
        }
        let c = u64_bit_len(b as u64);
        for _ in 0..c {
            self.push_bit(false);
        }
        self.push_bit(true);
        self.push_u64_bits(b as u64, c - 1);
        self.push_u64_bits(v, b);
    }

    fn finish_trimmed(mut self) -> Vec<u8> {
        while self.bytes.last() == Some(&0) {
            self.bytes.pop();
        }
        self.bytes
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hash_atom_128(bytes: &[u8]) -> u128 {
    let mut h1 = 0x243f_6a88_85a3_08d3u64;
    let mut h2 = 0x1319_8a2e_0370_7344u64;
    let blen = atom_bit_len(bytes) as u64;
    h1 = splitmix64(h1 ^ blen);
    h2 = splitmix64(h2 ^ blen.rotate_left(32));
    for chunk in bytes.chunks(8) {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        let w = u64::from_le_bytes(buf);
        h1 = splitmix64(h1 ^ w);
        h2 = splitmix64(h2 ^ w.rotate_left(17));
    }
    (u128::from(h1) << 64) | u128::from(h2)
}

fn hash_cell_128(head: u128, tail: u128) -> u128 {
    let h1 = splitmix64((head as u64) ^ ((tail >> 64) as u64) ^ 0x9e37_79b9_7f4a_7c15);
    let h2 = splitmix64(((head >> 64) as u64) ^ (tail as u64) ^ 0xbf58_476d_1ce4_e5b9);
    (u128::from(h1) << 64) | u128::from(h2)
}

fn compute_structural_hashes(root: &Rc<Noun>) -> BTreeMap<usize, u128> {
    let mut hashes = BTreeMap::new();
    let mut work: Vec<(Rc<Noun>, bool)> = vec![(Rc::clone(root), false)];
    while let Some((node, children_done)) = work.pop() {
        let ptr = Rc::as_ptr(&node) as usize;
        if hashes.contains_key(&ptr) {
            continue;
        }
        match node.as_ref() {
            Noun::Atom(bytes) => {
                hashes.insert(ptr, hash_atom_128(bytes));
            }
            Noun::Cell(head, tail) => {
                if children_done {
                    let h_ptr = Rc::as_ptr(head) as usize;
                    let t_ptr = Rc::as_ptr(tail) as usize;
                    let h_hash = hashes
                        .get(&h_ptr)
                        .copied()
                        .unwrap_or_else(|| panic!("post-order head structural hash missing"));
                    let t_hash = hashes
                        .get(&t_ptr)
                        .copied()
                        .unwrap_or_else(|| panic!("post-order tail structural hash missing"));
                    hashes.insert(ptr, hash_cell_128(h_hash, t_hash));
                } else {
                    work.push((Rc::clone(&node), true));
                    let t_ptr = Rc::as_ptr(tail) as usize;
                    if !hashes.contains_key(&t_ptr) {
                        work.push((Rc::clone(tail), false));
                    }
                    let h_ptr = Rc::as_ptr(head) as usize;
                    if !hashes.contains_key(&h_ptr) {
                        work.push((Rc::clone(head), false));
                    }
                }
            }
        }
    }
    hashes
}

/// Iterative canonical Nock `++jam` returning trimmed little-endian atom bytes.
pub(crate) fn jam_noun(root: &Rc<Noun>) -> Vec<u8> {
    let hashes = compute_structural_hashes(root);
    let mut backref_map: BTreeMap<u128, Vec<(Rc<Noun>, u64)>> = BTreeMap::new();
    let mut writer = BitWriter::new();
    let mut stack: Vec<Rc<Noun>> = vec![Rc::clone(root)];

    while let Some(node) = stack.pop() {
        let ptr = Rc::as_ptr(&node) as usize;
        let h128 = hashes
            .get(&ptr)
            .copied()
            .unwrap_or_else(|| panic!("structural hash missing for root subtree node"));
        if let Some(bucket) = backref_map.get(&h128) {
            if let Some((_, backref)) = bucket.iter().find(|(existing, _)| {
                Rc::ptr_eq(existing, &node) || existing.as_ref() == node.as_ref()
            }) {
                let backref = *backref;
                match node.as_ref() {
                    Noun::Atom(bytes) => {
                        if atom_bit_len(bytes) <= u64_bit_len(backref) {
                            writer.push_bit(false);
                            writer.mat_atom(bytes);
                        } else {
                            writer.push_bit(true);
                            writer.push_bit(true);
                            writer.mat_u64(backref);
                        }
                    }
                    Noun::Cell(_, _) => {
                        writer.push_bit(true);
                        writer.push_bit(true);
                        writer.mat_u64(backref);
                    }
                }
                continue;
            }
        }
        let cursor = writer.bit_len as u64;
        backref_map
            .entry(h128)
            .or_default()
            .push((Rc::clone(&node), cursor));

        match node.as_ref() {
            Noun::Atom(bytes) => {
                writer.push_bit(false);
                writer.mat_atom(bytes);
            }
            Noun::Cell(head, tail) => {
                writer.push_bit(true);
                writer.push_bit(false);
                stack.push(Rc::clone(tail));
                stack.push(Rc::clone(head));
            }
        }
    }

    writer.finish_trimmed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cue_and_jam_roundtrip_real_mainnet_147kb_pages_bit_for_bit() {
        let page0 = include_bytes!("../tests/fixtures/mainnet_aipow_205500.jam");
        let cued0 = cue_bounded(page0, JamLimits::CONSENSUS);
        let Ok(noun0) = cued0 else {
            panic!("failed to cue mainnet 205500: {cued0:?}");
        };
        let rejam0 = jam_noun(&noun0);
        // Trimmed LE equality (page0 itself is canonical jammed bytes from nock_tip5).
        let mut trimmed0 = page0.as_slice();
        while trimmed0.last() == Some(&0) {
            trimmed0 = &trimmed0[..trimmed0.len() - 1];
        }
        assert_eq!(rejam0.as_slice(), trimmed0);

        let page1 = include_bytes!("../tests/fixtures/mainnet_aipow_205501.jam");
        let cued1 = cue_bounded(page1, JamLimits::CONSENSUS);
        let Ok(noun1) = cued1 else {
            panic!("failed to cue mainnet 205501: {cued1:?}");
        };
        let rejam1 = jam_noun(&noun1);
        let mut trimmed1 = page1.as_slice();
        while trimmed1.last() == Some(&0) {
            trimmed1 = &trimmed1[..trimmed1.len() - 1];
        }
        assert_eq!(rejam1.as_slice(), trimmed1);
    }

    #[test]
    fn cue_rejects_depth_bomb_and_oversized_jam_fail_closed() {
        // 300 nested cells (`10` repeated 300 times) exceeds max_depth=256.
        let mut bomb = BitWriter::new();
        for _ in 0..300 {
            bomb.push_bit(true);
            bomb.push_bit(false);
        }
        bomb.push_bit(false);
        bomb.push_bit(true);
        let bytes = bomb.finish_trimmed();
        assert!(matches!(
            cue_bounded(&bytes, JamLimits::CONSENSUS),
            Err(VerifyError::JamDecode(_))
        ));

        // Backref-chain depth bomb: cue depth stays <= 201 <= 256, but expanded tree depth = 401 > 256.
        // Without subtree-depth tracking, chaining backrefs can create depth-100k DAGs that stack-overflow Drop.
        let mut backref_bomb = BitWriter::new();
        // Root cell [chain_a chain_b]
        backref_bomb.push_bit(true);
        backref_bomb.push_bit(false);
        let chain_a_cursor = backref_bomb.bit_len as u64; // bit 2
        for _ in 0..200 {
            backref_bomb.push_bit(true);
            backref_bomb.push_bit(false);
            // head = atom 0 (`0` tag + `1` size=0)
            backref_bomb.push_bit(false);
            backref_bomb.push_bit(true);
        }
        // deepest tail of chain_a = atom 0
        backref_bomb.push_bit(false);
        backref_bomb.push_bit(true);
        // chain_b: 200 cells whose deepest tail is backref `11` -> chain_a_cursor
        for _ in 0..200 {
            backref_bomb.push_bit(true);
            backref_bomb.push_bit(false);
            backref_bomb.push_bit(false);
            backref_bomb.push_bit(true);
        }
        backref_bomb.push_bit(true);
        backref_bomb.push_bit(true);
        backref_bomb.mat_u64(chain_a_cursor);
        let backref_bytes = backref_bomb.finish_trimmed();
        assert!(matches!(
            cue_bounded(&backref_bytes, JamLimits::CONSENSUS),
            Err(VerifyError::JamDecode(_))
        ));

        // Empty jam fails closed.
        assert!(matches!(
            cue_bounded(&[], JamLimits::CONSENSUS),
            Err(VerifyError::JamDecode(_))
        ));
    }
}
