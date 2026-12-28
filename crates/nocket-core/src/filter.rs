//! Pure BIP-158-style Golomb-Coded Set (GCS) compact block filter codec & watchlist scanner.
//!
//! Workspace Laws:
//! - `#![no_std] + alloc`, `#![forbid(unsafe_code)]`, `wasm32`-clean.
//! - [`BlockFilter`] fields are strictly private: every instance is canonically validated once
//!   at construction ([`BlockFilter::encode`] or [`decode_filter_batch`]).
//! - Watchlist identities are hashed strictly locally against `(block_id, Identity)` using
//!   domain-separated `blake3` — watchlist entries never leave the device.

use alloc::vec::Vec;
use core::fmt;

use nocket_pow::{Digest, VerifyError};

use crate::rpc::{Identity, MoldError};

/// Golomb-Rice remainder bit width (`P = 19`, BIP-158 standard).
pub const GCS_P: u8 = 19;
/// False-positive rate modulus (`M = 784_931`, ~`1 / 2^19.58`, BIP-158 standard).
pub const GCS_M: u64 = 784_931;
/// Canonical magic header for `NGF1` filter batch blobs.
pub const NGF1_MAGIC: &[u8; 4] = b"NGF1";
/// Domain separation prefix for GCS identity hashing.
const GCS_DOMAIN_PREFIX: &[u8] = b"nocket.gcs.v1";

/// Maximum elements allowed in a single block filter.
pub const MAX_FILTER_ELEMENTS: u32 = 100_000;
/// Maximum encoded bitstream bytes allowed for a single block filter (512 KiB).
pub const MAX_FILTER_BYTES: usize = 512 * 1024;
/// Maximum filters allowed in a single `NGF1` batch.
pub const MAX_FILTERS_PER_BATCH: usize = 2_048;
/// Maximum total wire bytes allowed for a single `NGF1` batch (4 MiB).
pub const MAX_FILTER_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Maximum identities allowed in a watchlist scan.
pub const MAX_WATCHLIST_LEN: usize = 4_096;

/// Minimum wire size of one `NGF1` filter entry: `height(8) + block_id(40) + count(4) + len(4)`.
const MIN_NGF1_ENTRY_BYTES: usize = 8 + Identity::DIGEST_BYTES_LEN + 4 + 4;

/// Canonically validated single-block GCS filter bound to `(height, block_id)`.
///
/// Fields are strictly private: [`BlockFilter::encode`] and [`decode_filter_batch`] are the
/// sole constructors, and both validate the full Golomb-Rice bitstream at construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockFilter {
    height: u64,
    block_id: Digest,
    element_count: u32,
    data: Vec<u8>,
}

impl BlockFilter {
    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn block_id(&self) -> Digest {
        self.block_id
    }

    pub const fn element_count(&self) -> u32 {
        self.element_count
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Encode a slice of watched identities into a canonical single-block GCS filter.
    pub fn encode(height: u64, block_id: Digest, items: &[Identity]) -> Result<Self, FilterError> {
        if items.len() > MAX_FILTER_ELEMENTS as usize {
            return Err(FilterError::TooManyElements);
        }
        let mut unique = Vec::with_capacity(items.len());
        for &item in items {
            item.validate().map_err(FilterError::InvalidIdentity)?;
            unique.push(item);
        }
        unique.sort();
        unique.dedup();

        if unique.is_empty() {
            return Ok(Self {
                height,
                block_id,
                element_count: 0,
                data: Vec::new(),
            });
        }

        let element_count =
            u32::try_from(unique.len()).map_err(|_| FilterError::TooManyElements)?;
        let mut hashes = Vec::with_capacity(unique.len());
        for item in unique {
            hashes.push(hash_identity_to_range(block_id, item, element_count));
        }
        hashes.sort_unstable();

        let mut writer = BitWriter::new();
        let rem_mask = (1u64 << GCS_P) - 1;
        let mut prev = 0u64;
        for v in hashes {
            let delta = v - prev;
            prev = v;
            let q = delta >> GCS_P;
            let r = delta & rem_mask;
            for _ in 0..q {
                writer.write_bit(true);
            }
            writer.write_bit(false);
            writer.write_bits(r, GCS_P);
        }
        let data = writer.finish();
        if data.len() > MAX_FILTER_BYTES {
            return Err(FilterError::FilterTooLarge);
        }
        validate_bitstream(element_count, &data)?;

        Ok(Self {
            height,
            block_id,
            element_count,
            data,
        })
    }

    /// Return `Ok(true)` iff any identity in `watchlist` matches this already-validated filter.
    pub fn matches_any(&self, watchlist: &[Identity]) -> Result<bool, FilterError> {
        if watchlist.len() > MAX_WATCHLIST_LEN {
            return Err(FilterError::WatchlistTooLarge);
        }
        for item in watchlist {
            item.validate().map_err(FilterError::InvalidIdentity)?;
        }
        if watchlist.is_empty() || self.element_count == 0 {
            return Ok(false);
        }

        let mut targets = Vec::with_capacity(watchlist.len());
        for &item in watchlist {
            targets.push(hash_identity_to_range(
                self.block_id,
                item,
                self.element_count,
            ));
        }
        targets.sort_unstable();
        targets.dedup();

        let mut reader = BitReader::new(&self.data);
        let mut target_idx = 0usize;
        let mut prev = 0u64;
        let f = u64::from(self.element_count) * GCS_M;

        for _ in 0..self.element_count {
            let cur = decode_next_value(&mut reader, prev, f)?;
            prev = cur;
            while target_idx < targets.len() && targets[target_idx] < cur {
                target_idx += 1;
            }
            if target_idx == targets.len() {
                return Ok(false);
            }
            if targets[target_idx] == cur {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Closed fail-closed error enum for GCS filter encoding, `NGF1` decoding, and scanning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FilterError {
    PayloadTooLarge,
    TruncatedHeader,
    BadMagic,
    EmptyBatch,
    TooManyFilters,
    EntryCountExceedsPayload,
    TruncatedEntry,
    TrailingBytes,
    TooManyElements,
    FilterTooLarge,
    NonEmptyZeroElementFilter,
    TruncatedBitstream,
    ValueOutOfRange,
    NonCanonicalPadding,
    NonContiguousHeights {
        prev: u64,
        next: u64,
    },
    InvalidDigest(VerifyError),
    InvalidIdentity(MoldError),
    WatchlistTooLarge,
    RangeMismatch {
        expected_from: u64,
        expected_to: u64,
        observed_from: u64,
        observed_to: u64,
    },
    UnverifiedHeight(u64),
    BlockIdMismatch {
        height: u64,
        expected: Digest,
        observed: Digest,
    },
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "filter batch exceeds MAX_FILTER_BATCH_BYTES"),
            Self::TruncatedHeader => write!(f, "NGF1 header shorter than 8 bytes"),
            Self::BadMagic => write!(f, "NGF1 magic mismatch"),
            Self::EmptyBatch => write!(f, "NGF1 filter batch must contain at least one filter"),
            Self::TooManyFilters => write!(f, "NGF1 filter count exceeds MAX_FILTERS_PER_BATCH"),
            Self::EntryCountExceedsPayload => {
                write!(f, "NGF1 declared filter count exceeds payload length")
            }
            Self::TruncatedEntry => write!(f, "NGF1 filter entry truncated"),
            Self::TrailingBytes => write!(f, "trailing bytes after NGF1 filter payload"),
            Self::TooManyElements => write!(f, "filter element count exceeds MAX_FILTER_ELEMENTS"),
            Self::FilterTooLarge => write!(f, "filter bitstream exceeds MAX_FILTER_BYTES"),
            Self::NonEmptyZeroElementFilter => {
                write!(f, "zero-element filter carries non-empty bitstream")
            }
            Self::TruncatedBitstream => write!(f, "Golomb-Rice bitstream truncated"),
            Self::ValueOutOfRange => write!(f, "Golomb-Rice decoded value out of [0, N*M) range"),
            Self::NonCanonicalPadding => {
                write!(f, "non-zero padding bits in final Golomb-Rice byte")
            }
            Self::NonContiguousHeights { prev, next } => {
                write!(f, "non-contiguous filter heights: {prev} -> {next}")
            }
            Self::InvalidDigest(e) => write!(f, "invalid filter block_id digest: {e}"),
            Self::InvalidIdentity(e) => write!(f, "invalid watched identity: {e}"),
            Self::WatchlistTooLarge => write!(f, "watchlist exceeds MAX_WATCHLIST_LEN"),
            Self::RangeMismatch {
                expected_from,
                expected_to,
                observed_from,
                observed_to,
            } => write!(
                f,
                "filter range mismatch: expected {expected_from}..={expected_to}, observed {observed_from}..={observed_to}"
            ),
            Self::UnverifiedHeight(h) => {
                write!(f, "filter height {h} is not present in verified header cache")
            }
            Self::BlockIdMismatch { height, .. } => {
                write!(f, "filter block_id disagrees with verified header at height {height}")
            }
        }
    }
}

impl core::error::Error for FilterError {}

/// Canonical `NGF1` batch encoder — exact inverse of [`decode_filter_batch`].
pub fn encode_filter_batch(filters: &[BlockFilter]) -> Result<Vec<u8>, FilterError> {
    if filters.is_empty() {
        return Err(FilterError::EmptyBatch);
    }
    if filters.len() > MAX_FILTERS_PER_BATCH {
        return Err(FilterError::TooManyFilters);
    }
    let mut total_bytes = 8usize;
    for (idx, filter) in filters.iter().enumerate() {
        if idx > 0 {
            let prev = filters[idx - 1].height;
            if prev.checked_add(1) != Some(filter.height) {
                return Err(FilterError::NonContiguousHeights {
                    prev,
                    next: filter.height,
                });
            }
        }
        total_bytes = total_bytes
            .checked_add(MIN_NGF1_ENTRY_BYTES)
            .and_then(|n| n.checked_add(filter.data.len()))
            .ok_or(FilterError::PayloadTooLarge)?;
        if total_bytes > MAX_FILTER_BATCH_BYTES {
            return Err(FilterError::PayloadTooLarge);
        }
    }

    let count = u32::try_from(filters.len()).map_err(|_| FilterError::TooManyFilters)?;
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(NGF1_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());

    for filter in filters {
        let filter_len =
            u32::try_from(filter.data.len()).map_err(|_| FilterError::FilterTooLarge)?;
        out.extend_from_slice(&filter.height.to_le_bytes());
        out.extend_from_slice(&filter.block_id.to_le_bytes());
        out.extend_from_slice(&filter.element_count.to_le_bytes());
        out.extend_from_slice(&filter_len.to_le_bytes());
        out.extend_from_slice(&filter.data);
    }
    Ok(out)
}

/// Strict fail-closed `NGF1` batch decoder.
pub fn decode_filter_batch(bytes: &[u8]) -> Result<Vec<BlockFilter>, FilterError> {
    if bytes.len() > MAX_FILTER_BATCH_BYTES {
        return Err(FilterError::PayloadTooLarge);
    }
    if bytes.len() < 8 {
        return Err(FilterError::TruncatedHeader);
    }
    if &bytes[0..4] != NGF1_MAGIC {
        return Err(FilterError::BadMagic);
    }
    let count_u32 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if count_u32 == 0 {
        return Err(FilterError::EmptyBatch);
    }
    let count = usize::try_from(count_u32).map_err(|_| FilterError::TooManyFilters)?;
    if count > MAX_FILTERS_PER_BATCH {
        return Err(FilterError::TooManyFilters);
    }
    if count > (bytes.len() - 8) / MIN_NGF1_ENTRY_BYTES {
        return Err(FilterError::EntryCountExceedsPayload);
    }

    let mut off = 8usize;
    let mut filters = Vec::with_capacity(count);
    let mut prev_height: Option<u64> = None;

    for _ in 0..count {
        let header_end = off
            .checked_add(MIN_NGF1_ENTRY_BYTES)
            .filter(|&end| end <= bytes.len())
            .ok_or(FilterError::TruncatedEntry)?;

        let height = u64::from_le_bytes(
            bytes[off..off + 8]
                .try_into()
                .map_err(|_| FilterError::TruncatedEntry)?,
        );
        off += 8;

        let mut belts = [0u64; 5];
        for belt in &mut belts {
            *belt = u64::from_le_bytes(
                bytes[off..off + 8]
                    .try_into()
                    .map_err(|_| FilterError::TruncatedEntry)?,
            );
            off += 8;
        }
        let block_id = Digest::from_belts(belts).map_err(FilterError::InvalidDigest)?;

        let element_count = u32::from_le_bytes(
            bytes[off..off + 4]
                .try_into()
                .map_err(|_| FilterError::TruncatedEntry)?,
        );
        off += 4;

        let filter_len_u32 = u32::from_le_bytes(
            bytes[off..header_end]
                .try_into()
                .map_err(|_| FilterError::TruncatedEntry)?,
        );
        off = header_end;

        let filter_len =
            usize::try_from(filter_len_u32).map_err(|_| FilterError::FilterTooLarge)?;
        if filter_len > MAX_FILTER_BYTES {
            return Err(FilterError::FilterTooLarge);
        }
        let data_end = off
            .checked_add(filter_len)
            .filter(|&end| end <= bytes.len())
            .ok_or(FilterError::TruncatedEntry)?;
        let data = bytes[off..data_end].to_vec();
        off = data_end;

        validate_bitstream(element_count, &data)?;

        if let Some(prev) = prev_height {
            if prev.checked_add(1) != Some(height) {
                return Err(FilterError::NonContiguousHeights { prev, next: height });
            }
        }
        prev_height = Some(height);

        filters.push(BlockFilter {
            height,
            block_id,
            element_count,
            data,
        });
    }

    if off != bytes.len() {
        return Err(FilterError::TrailingBytes);
    }

    Ok(filters)
}

/// Domain-separated `blake3` fast-range hash into `[0, n * GCS_M)` (called only when `n > 0`).
fn hash_identity_to_range(block_id: Digest, item: Identity, n: u32) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(GCS_DOMAIN_PREFIX);
    hasher.update(&block_id.to_le_bytes());
    hasher.update(&[item.tag()]);
    match item {
        Identity::FirstName(d) => {
            hasher.update(&d.to_le_bytes());
        }
        Identity::LegacyPubkey(pk) => {
            hasher.update(&pk.to_le_bytes());
        }
    }
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let h = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let f = u128::from(n) * u128::from(GCS_M);
    ((u128::from(h) * f) >> 64) as u64
}

fn validate_bitstream(element_count: u32, data: &[u8]) -> Result<(), FilterError> {
    if element_count == 0 {
        if !data.is_empty() {
            return Err(FilterError::NonEmptyZeroElementFilter);
        }
        return Ok(());
    }
    if element_count > MAX_FILTER_ELEMENTS {
        return Err(FilterError::TooManyElements);
    }
    if data.len() > MAX_FILTER_BYTES {
        return Err(FilterError::FilterTooLarge);
    }

    let f = u64::from(element_count) * GCS_M;
    let mut reader = BitReader::new(data);
    let mut prev = 0u64;
    for _ in 0..element_count {
        prev = decode_next_value(&mut reader, prev, f)?;
    }
    reader.verify_canonical_end()
}

fn decode_next_value(reader: &mut BitReader<'_>, prev: u64, f: u64) -> Result<u64, FilterError> {
    if prev >= f {
        return Err(FilterError::ValueOutOfRange);
    }
    let max_q = (f - 1 - prev) >> GCS_P;
    let mut q = 0u64;
    loop {
        let bit = reader.read_bit()?;
        if !bit {
            break;
        }
        q += 1;
        if q > max_q {
            return Err(FilterError::ValueOutOfRange);
        }
    }
    let rem = reader.read_bits(GCS_P)?;
    let delta = (q << GCS_P) | rem;
    let cur = prev
        .checked_add(delta)
        .filter(|&v| v < f)
        .ok_or(FilterError::ValueOutOfRange)?;
    Ok(cur)
}

struct BitWriter {
    bytes: Vec<u8>,
    cur: u8,
    bits_in_cur: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            cur: 0,
            bits_in_cur: 0,
        }
    }

    fn write_bit(&mut self, bit: bool) {
        self.cur = (self.cur << 1) | u8::from(bit);
        self.bits_in_cur += 1;
        if self.bits_in_cur == 8 {
            self.bytes.push(self.cur);
            self.cur = 0;
            self.bits_in_cur = 0;
        }
    }

    fn write_bits(&mut self, value: u64, count: u8) {
        for shift in (0..count).rev() {
            self.write_bit(((value >> shift) & 1) != 0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_in_cur > 0 {
            self.cur <<= 8 - self.bits_in_cur;
            self.bytes.push(self.cur);
        }
        self.bytes
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_idx: usize,
    bit_idx: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_idx: 0,
            bit_idx: 0,
        }
    }

    fn read_bit(&mut self) -> Result<bool, FilterError> {
        if self.byte_idx >= self.data.len() {
            return Err(FilterError::TruncatedBitstream);
        }
        let byte = self.data[self.byte_idx];
        let bit = ((byte >> (7 - self.bit_idx)) & 1) != 0;
        self.bit_idx += 1;
        if self.bit_idx == 8 {
            self.bit_idx = 0;
            self.byte_idx += 1;
        }
        Ok(bit)
    }

    fn read_bits(&mut self, count: u8) -> Result<u64, FilterError> {
        let mut out = 0u64;
        for _ in 0..count {
            out = (out << 1) | u64::from(self.read_bit()?);
        }
        Ok(out)
    }

    fn verify_canonical_end(&self) -> Result<(), FilterError> {
        if self.bit_idx == 0 {
            if self.byte_idx != self.data.len() {
                return Err(FilterError::TrailingBytes);
            }
            return Ok(());
        }
        if self.byte_idx + 1 != self.data.len() {
            return Err(FilterError::TrailingBytes);
        }
        let remaining_bits = 8 - self.bit_idx;
        let pad_mask = (1u8 << remaining_bits) - 1;
        if (self.data[self.byte_idx] & pad_mask) != 0 {
            return Err(FilterError::NonCanonicalPadding);
        }
        Ok(())
    }
}
