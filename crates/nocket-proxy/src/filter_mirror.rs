//! Pure `docs/filters-v1.md` §3–§4 manifest/path molds and immutable local disk cache.
//!
//! Security & architecture invariants:
//! - Single closed fetchable object enum ([`MirrorObject`]) derived exclusively from validated
//!   [`FilterPath`] or [`MirrorObject::Head`]; raw strings never reach the HTTP client.
//! - Manifest nouns ([`FilterBatchMeta`], [`FilterIndexPointer`]) never duplicate height or hash
//!   prefix fields already owned by [`FilterPath`]: wire JSON duplicates are verified equal at
//!   parse time and dropped.
//! - Strict typed `#[serde(deny_unknown_fields)]` DTOs reject unknown fields AND duplicate JSON
//!   keys fail-closed (`serde_derive`'s `duplicate_field` guard); untrusted manifest strings are
//!   never echoed in [`MirrorMoldError::Display`].
//! - [`FilterDiskCache`] caches verified immutable `Epoch` and `Index` objects ONLY (keyed by full
//!   64-char SHA-256, `0o700` dirs, `0o600` files, symlink-refused) and fails closed with
//!   [`CacheError::CorruptEntry`] on any corruption without falling back to network.

use std::fmt;
use std::path::{Path, PathBuf};

use nocket_core::filter::{FilterHeader, FILTER_EPOCH_SIZE, MAX_FILTER_BATCH_BYTES};
use nocket_core::Digest;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::filters::encode_lower_hex;
use crate::fs_io::{
    atomic_write_file, ensure_private_dir_no_symlink, read_bounded_regular_file,
    verify_dir_no_symlink, AtomicWriteError, CacheDirError, FileReadError, WriteMode,
};

/// Default public static `filters/v1/` mirror origin.
pub const DEFAULT_FILTER_MIRROR: &str = "https://snapshots.nockanalytics.com";
/// Maximum decompressed byte size of `filters/v1/head.json` (`docs/filters-v1.md §3.1`).
pub const MAX_FILTER_HEAD_JSON_BYTES: usize = 16_384;
/// Maximum decompressed byte size of `filters/v1/index/*.json` (`docs/filters-v1.md §3.2`).
pub const MAX_FILTER_INDEX_JSON_BYTES: usize = 262_144;
/// Maximum finalized epoch entries permitted in one index manifest (`docs/filters-v1.md §3.2`).
pub const MAX_INDEX_EPOCHS: usize = 1_024;
/// Required manifest network identifier (`docs/filters-v1.md §3`).
pub const MANIFEST_NETWORK: &str = "mainnet";

const EPOCHS_PREFIX: &str = "filters/v1/epochs/";
const TAILS_PREFIX: &str = "filters/v1/tails/";
const INDEX_PREFIX: &str = "filters/v1/index/";
const NGF1_SUFFIX: &str = ".ngf1";
const JSON_SUFFIX: &str = ".json";

/// Strictly validated 32-byte SHA-256 digest parsed from 64 lowercase ASCII hex chars.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Sha256Hex([u8; 32]);

impl Sha256Hex {
    /// Parse exact 64-character lowercase ASCII hex into a [`Sha256Hex`].
    pub fn from_hex(s: &str) -> Result<Self, MirrorMoldError> {
        let bytes = decode_exact_lower_hex::<32>(s)?;
        Ok(Self(bytes))
    }

    /// Compute the SHA-256 digest of `bytes`.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    /// Canonical 64-character lowercase hex string (reusing [`encode_lower_hex`]).
    pub fn to_hex(self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Return `true` iff the first 8 bytes (16 hex chars) match `prefix`.
    pub fn matches_prefix(self, prefix: [u8; 8]) -> bool {
        self.0[..8] == prefix
    }

    /// Return `true` iff `SHA-256(bytes)` equals `self`.
    pub fn verify_bytes(self, bytes: &[u8]) -> bool {
        Self::of_bytes(bytes) == self
    }
}

fn decode_lower_hex_nibble(b: u8) -> Result<u8, MirrorMoldError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(MirrorMoldError::InvalidHex),
    }
}

fn decode_exact_lower_hex<const N: usize>(s: &str) -> Result<[u8; N], MirrorMoldError> {
    let raw = s.as_bytes();
    if raw.len() != N * 2 {
        return Err(MirrorMoldError::InvalidHex);
    }
    let mut out = [0u8; N];
    for (idx, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = decode_lower_hex_nibble(chunk[0])?;
        let lo = decode_lower_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Canonical decimal `u64` parser (`"0"` or `'1'..='9'` followed by ASCII digits, fits `u64`).
fn parse_canonical_u64(s: &str) -> Result<u64, MirrorMoldError> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Err(MirrorMoldError::InvalidFilterPath);
    }
    if b.len() > 1 && b[0] == b'0' {
        return Err(MirrorMoldError::InvalidFilterPath);
    }
    if !b.iter().all(u8::is_ascii_digit) {
        return Err(MirrorMoldError::InvalidFilterPath);
    }
    s.parse::<u64>()
        .map_err(|_| MirrorMoldError::InvalidFilterPath)
}

/// Strictly parsed 3-variant `filters/v1` object path (`docs/filters-v1.md §4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FilterPath {
    Epoch {
        first_height: u64,
        last_height: u64,
        sha256_prefix: [u8; 8],
    },
    Tail {
        first_height: u64,
        last_height: u64,
        sha256_prefix: [u8; 8],
    },
    Index {
        last_epoch_end: u64,
        sha256_prefix: [u8; 8],
    },
}

impl FilterPath {
    /// Total mold over untrusted manifest path strings (`docs/filters-v1.md §4`).
    pub fn parse(raw: &str) -> Result<Self, MirrorMoldError> {
        if let Some(stem) = raw
            .strip_prefix(EPOCHS_PREFIX)
            .and_then(|s| s.strip_suffix(NGF1_SUFFIX))
        {
            let mut parts = stem.split('-');
            let (Some(p0), Some(p1), Some(p2), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(MirrorMoldError::InvalidFilterPath);
            };
            let first_height = parse_canonical_u64(p0)?;
            let last_height = parse_canonical_u64(p1)?;
            if !first_height.is_multiple_of(FILTER_EPOCH_SIZE)
                || first_height.checked_add(FILTER_EPOCH_SIZE - 1) != Some(last_height)
            {
                return Err(MirrorMoldError::InvalidFilterPath);
            }
            let sha256_prefix =
                decode_exact_lower_hex::<8>(p2).map_err(|_| MirrorMoldError::InvalidFilterPath)?;
            return Ok(Self::Epoch {
                first_height,
                last_height,
                sha256_prefix,
            });
        }

        if let Some(stem) = raw
            .strip_prefix(TAILS_PREFIX)
            .and_then(|s| s.strip_suffix(NGF1_SUFFIX))
        {
            let mut parts = stem.split('-');
            let (Some(p0), Some(p1), Some(p2), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(MirrorMoldError::InvalidFilterPath);
            };
            let first_height = parse_canonical_u64(p0)?;
            let last_height = parse_canonical_u64(p1)?;
            if !first_height.is_multiple_of(FILTER_EPOCH_SIZE) {
                return Err(MirrorMoldError::InvalidFilterPath);
            }
            let Some(diff) = last_height.checked_sub(first_height) else {
                return Err(MirrorMoldError::InvalidFilterPath);
            };
            if diff >= FILTER_EPOCH_SIZE {
                return Err(MirrorMoldError::InvalidFilterPath);
            }
            let sha256_prefix =
                decode_exact_lower_hex::<8>(p2).map_err(|_| MirrorMoldError::InvalidFilterPath)?;
            return Ok(Self::Tail {
                first_height,
                last_height,
                sha256_prefix,
            });
        }

        if let Some(stem) = raw
            .strip_prefix(INDEX_PREFIX)
            .and_then(|s| s.strip_suffix(JSON_SUFFIX))
        {
            let mut parts = stem.split('-');
            let (Some(p0), Some(p1), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(MirrorMoldError::InvalidFilterPath);
            };
            let last_epoch_end = parse_canonical_u64(p0)?;
            if last_epoch_end % FILTER_EPOCH_SIZE != FILTER_EPOCH_SIZE - 1 {
                return Err(MirrorMoldError::InvalidFilterPath);
            }
            let sha256_prefix =
                decode_exact_lower_hex::<8>(p1).map_err(|_| MirrorMoldError::InvalidFilterPath)?;
            return Ok(Self::Index {
                last_epoch_end,
                sha256_prefix,
            });
        }

        Err(MirrorMoldError::InvalidFilterPath)
    }

    /// Reconstruct the canonical wire relative path (`filters/v1/...`) strictly from typed fields.
    pub fn as_wire_path(self) -> String {
        match self {
            Self::Epoch {
                first_height,
                last_height,
                sha256_prefix,
            } => format!(
                "{EPOCHS_PREFIX}{first_height}-{last_height}-{}{NGF1_SUFFIX}",
                encode_lower_hex(&sha256_prefix)
            ),
            Self::Tail {
                first_height,
                last_height,
                sha256_prefix,
            } => format!(
                "{TAILS_PREFIX}{first_height}-{last_height}-{}{NGF1_SUFFIX}",
                encode_lower_hex(&sha256_prefix)
            ),
            Self::Index {
                last_epoch_end,
                sha256_prefix,
            } => format!(
                "{INDEX_PREFIX}{last_epoch_end}-{}{JSON_SUFFIX}",
                encode_lower_hex(&sha256_prefix)
            ),
        }
    }

    pub const fn sha256_prefix(self) -> [u8; 8] {
        match self {
            Self::Epoch { sha256_prefix, .. }
            | Self::Tail { sha256_prefix, .. }
            | Self::Index { sha256_prefix, .. } => sha256_prefix,
        }
    }

    /// Flat canonical disk-cache filename keyed by full 64-hex SHA-256 (`Epoch` and `Index` ONLY).
    ///
    /// Fails closed with [`MirrorMoldError::HashPrefixMismatch`] if `sha256` disagrees with the
    /// path's embedded 16-hex prefix, and returns `Ok(None)` ONLY for uncacheable `Tail` paths.
    pub fn cache_filename(self, sha256: Sha256Hex) -> Result<Option<String>, MirrorMoldError> {
        if !sha256.matches_prefix(self.sha256_prefix()) {
            return Err(MirrorMoldError::HashPrefixMismatch);
        }
        Ok(match self {
            Self::Epoch {
                first_height,
                last_height,
                ..
            } => Some(format!(
                "epochs-{first_height}-{last_height}-{}.ngf1",
                sha256.to_hex()
            )),
            Self::Index { last_epoch_end, .. } => {
                Some(format!("index-{last_epoch_end}-{}.json", sha256.to_hex()))
            }
            Self::Tail { .. } => None,
        })
    }
}

/// Closed kind for an `NGF1` filter batch (`Epoch` or `Tail`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BatchKind {
    Epoch,
    Tail,
}

/// Narrowed validated path for an `NGF1` batch (`Epoch` or `Tail` only — never `Index`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct BatchPath {
    kind: BatchKind,
    first_height: u64,
    last_height: u64,
    sha256_prefix: [u8; 8],
}

impl BatchPath {
    const fn to_filter_path(self) -> FilterPath {
        match self.kind {
            BatchKind::Epoch => FilterPath::Epoch {
                first_height: self.first_height,
                last_height: self.last_height,
                sha256_prefix: self.sha256_prefix,
            },
            BatchKind::Tail => FilterPath::Tail {
                first_height: self.first_height,
                last_height: self.last_height,
                sha256_prefix: self.sha256_prefix,
            },
        }
    }
}

/// Narrowed validated path for an immutable `index/*.json` manifest (`Index` only).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct IndexPath {
    last_epoch_end: u64,
    sha256_prefix: [u8; 8],
}

impl IndexPath {
    const fn to_filter_path(self) -> FilterPath {
        FilterPath::Index {
            last_epoch_end: self.last_epoch_end,
            sha256_prefix: self.sha256_prefix,
        }
    }
}

/// Closed fetchable mirror object enum (`Head` + the 3 [`FilterPath`] variants).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum MirrorObject {
    Head,
    Path(FilterPath),
}

impl MirrorObject {
    /// Canonical relative HTTP wire path (`filters/v1/...`).
    pub fn as_wire_path(self) -> String {
        match self {
            Self::Head => String::from("filters/v1/head.json"),
            Self::Path(p) => p.as_wire_path(),
        }
    }

    /// Specification response byte ceiling (`docs/filters-v1.md §5`).
    pub const fn default_ceiling(self) -> usize {
        match self {
            Self::Head => MAX_FILTER_HEAD_JSON_BYTES,
            Self::Path(FilterPath::Index { .. }) => MAX_FILTER_INDEX_JSON_BYTES,
            Self::Path(FilterPath::Epoch { .. } | FilterPath::Tail { .. }) => {
                MAX_FILTER_BATCH_BYTES
            }
        }
    }
}

/// Validated metadata for one `NGF1` batch (`Epoch` or `Tail`), storing narrowed [`BatchPath`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilterBatchMeta {
    batch_path: BatchPath,
    prev_filter_header: FilterHeader,
    end_filter_header: FilterHeader,
    byte_len: usize,
    sha256: Sha256Hex,
}

impl FilterBatchMeta {
    pub const fn path(&self) -> FilterPath {
        self.batch_path.to_filter_path()
    }

    pub const fn kind(&self) -> BatchKind {
        self.batch_path.kind
    }

    pub const fn is_epoch(&self) -> bool {
        matches!(self.batch_path.kind, BatchKind::Epoch)
    }

    pub const fn first_height(&self) -> u64 {
        self.batch_path.first_height
    }

    pub const fn last_height(&self) -> u64 {
        self.batch_path.last_height
    }

    pub const fn prev_filter_header(&self) -> FilterHeader {
        self.prev_filter_header
    }

    pub const fn end_filter_header(&self) -> FilterHeader {
        self.end_filter_header
    }

    pub const fn byte_len(&self) -> usize {
        self.byte_len
    }

    pub const fn sha256(&self) -> Sha256Hex {
        self.sha256
    }

    /// Canonical cache filename for finalized epochs (`None` for uncacheable `Tail`).
    pub fn cache_filename(&self) -> Option<String> {
        match self.batch_path.kind {
            BatchKind::Epoch => Some(format!(
                "epochs-{}-{}-{}.ngf1",
                self.batch_path.first_height,
                self.batch_path.last_height,
                self.sha256.to_hex()
            )),
            BatchKind::Tail => None,
        }
    }
}

/// Validated pointer from `head.json` to an immutable `index/*.json` manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilterIndexPointer {
    index_path: IndexPath,
    first_height: u64,
    epoch_count: usize,
    end_filter_header: FilterHeader,
    byte_len: usize,
    sha256: Sha256Hex,
}

impl FilterIndexPointer {
    pub const fn path(&self) -> FilterPath {
        self.index_path.to_filter_path()
    }

    pub const fn epoch_count(&self) -> usize {
        self.epoch_count
    }

    pub const fn last_height(&self) -> u64 {
        self.index_path.last_epoch_end
    }

    pub const fn first_height(&self) -> u64 {
        self.first_height
    }

    pub const fn end_filter_header(&self) -> FilterHeader {
        self.end_filter_header
    }

    pub const fn byte_len(&self) -> usize {
        self.byte_len
    }

    pub const fn sha256(&self) -> Sha256Hex {
        self.sha256
    }

    /// Infallible canonical disk-cache filename (constructor already verified prefix match).
    pub fn cache_filename(&self) -> String {
        format!(
            "index-{}-{}.json",
            self.index_path.last_epoch_end,
            self.sha256.to_hex()
        )
    }
}

/// Validated `filters/v1/head.json` manifest (`docs/filters-v1.md §3.1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilterHeadManifest {
    first_height: u64,
    updated_at_unix_s: u64,
    tip_height: u64,
    tip_block_id: Digest,
    tip_filter_header: FilterHeader,
    index: Option<FilterIndexPointer>,
    tail: Option<FilterBatchMeta>,
}

impl FilterHeadManifest {
    pub const fn first_height(&self) -> u64 {
        self.first_height
    }

    pub const fn updated_at_unix_s(&self) -> u64 {
        self.updated_at_unix_s
    }

    pub const fn tip_height(&self) -> u64 {
        self.tip_height
    }

    pub const fn tip_block_id(&self) -> Digest {
        self.tip_block_id
    }

    pub const fn tip_filter_header(&self) -> FilterHeader {
        self.tip_filter_header
    }

    pub const fn index(&self) -> Option<&FilterIndexPointer> {
        self.index.as_ref()
    }

    pub const fn tail(&self) -> Option<&FilterBatchMeta> {
        self.tail.as_ref()
    }
}

/// Validated `filters/v1/index/*.json` manifest (`docs/filters-v1.md §3.2`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilterIndexManifest {
    epochs: Vec<FilterBatchMeta>,
}

impl FilterIndexManifest {
    pub fn epochs(&self) -> &[FilterBatchMeta] {
        &self.epochs
    }
}

/// Closed, strictly redacted error enum for `filters/v1` path and manifest molding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MirrorMoldError {
    InvalidFilterPath,
    InvalidHex,
    ManifestByteLenOutOfBounds,
    InvalidUtf8,
    InvalidJson,
    UnsupportedSchemaVersion,
    UnsupportedNetwork,
    EpochSizeMismatch,
    UnalignedFirstHeight,
    TipBelowFirstHeight,
    InvalidTipBlockId,
    EmptyManifest,
    ByteLenMismatch,
    Sha256Mismatch,
    HashPrefixMismatch,
    EpochCountOutOfBounds,
    HeightPathMismatch,
    HeightOverflow,
    ContinuityViolation,
}

impl fmt::Display for MirrorMoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFilterPath => write!(f, "invalid filters/v1 object path"),
            Self::InvalidHex => write!(f, "invalid lowercase hex digest in filter manifest"),
            Self::ManifestByteLenOutOfBounds => {
                write!(f, "filter manifest byte length is empty or exceeds ceiling")
            }
            Self::InvalidUtf8 => write!(f, "filter manifest is not valid UTF-8"),
            Self::InvalidJson => {
                write!(
                    f,
                    "filter manifest is not valid strict JSON (or contains unknown/duplicate keys)"
                )
            }
            Self::UnsupportedSchemaVersion => {
                write!(f, "unsupported filter manifest schema_version (expected 1)")
            }
            Self::UnsupportedNetwork => {
                write!(f, "unsupported filter manifest network (expected mainnet)")
            }
            Self::EpochSizeMismatch => write!(f, "filter manifest epoch_size disagrees with 2048"),
            Self::UnalignedFirstHeight => {
                write!(f, "filter manifest first_height is not epoch-aligned")
            }
            Self::TipBelowFirstHeight => {
                write!(f, "filter manifest tip_height is below first_height")
            }
            Self::InvalidTipBlockId => {
                write!(
                    f,
                    "filter manifest tip_block_id is not a valid base58 digest"
                )
            }
            Self::EmptyManifest => {
                write!(f, "filter head manifest must contain index or tail")
            }
            Self::ByteLenMismatch => {
                write!(f, "filter object byte length disagrees with manifest")
            }
            Self::Sha256Mismatch => write!(f, "filter object SHA-256 disagrees with manifest"),
            Self::HashPrefixMismatch => {
                write!(f, "filter manifest sha256 disagrees with path hash prefix")
            }
            Self::EpochCountOutOfBounds => {
                write!(
                    f,
                    "filter index epoch_count is zero, out of bounds, or mismatched"
                )
            }
            Self::HeightPathMismatch => {
                write!(f, "filter manifest descriptor heights disagree with path")
            }
            Self::HeightOverflow => write!(f, "filter manifest height arithmetic overflow"),
            Self::ContinuityViolation => {
                write!(
                    f,
                    "filter manifest height or FilterHeader continuity failed"
                )
            }
        }
    }
}

impl std::error::Error for MirrorMoldError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBatchDescriptor {
    path: String,
    first_height: u64,
    last_height: u64,
    prev_filter_header: String,
    end_filter_header: String,
    byte_len: usize,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeadIndexPointer {
    path: String,
    epoch_count: usize,
    first_height: u64,
    last_height: u64,
    end_filter_header: String,
    byte_len: usize,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeadManifest {
    schema_version: u64,
    network: String,
    epoch_size: u64,
    first_height: u64,
    updated_at_unix_s: u64,
    tip_height: u64,
    tip_block_id: String,
    tip_filter_header: String,
    // Custom `deserialize_with` disables serde's implicit Option missing-field default,
    // requiring explicit `"index": null` / `"tail": null` keys (`docs/filters-v1.md §3.1`).
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    index: Option<RawHeadIndexPointer>,
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    tail: Option<RawBatchDescriptor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIndexManifest {
    schema_version: u64,
    network: String,
    epoch_size: u64,
    epochs: Vec<RawBatchDescriptor>,
}

fn mold_batch_descriptor(
    raw: RawBatchDescriptor,
    expected_kind: BatchKind,
) -> Result<FilterBatchMeta, MirrorMoldError> {
    let path = FilterPath::parse(&raw.path)?;
    let batch_path = match (expected_kind, path) {
        (
            BatchKind::Epoch,
            FilterPath::Epoch {
                first_height,
                last_height,
                sha256_prefix,
            },
        ) => BatchPath {
            kind: BatchKind::Epoch,
            first_height,
            last_height,
            sha256_prefix,
        },
        (
            BatchKind::Tail,
            FilterPath::Tail {
                first_height,
                last_height,
                sha256_prefix,
            },
        ) => BatchPath {
            kind: BatchKind::Tail,
            first_height,
            last_height,
            sha256_prefix,
        },
        _ => return Err(MirrorMoldError::InvalidFilterPath),
    };
    if raw.first_height != batch_path.first_height || raw.last_height != batch_path.last_height {
        return Err(MirrorMoldError::HeightPathMismatch);
    }
    if raw.byte_len == 0 || raw.byte_len > MAX_FILTER_BATCH_BYTES {
        return Err(MirrorMoldError::ManifestByteLenOutOfBounds);
    }
    let prev_filter_header =
        FilterHeader::from_hex(&raw.prev_filter_header).map_err(|_| MirrorMoldError::InvalidHex)?;
    let end_filter_header =
        FilterHeader::from_hex(&raw.end_filter_header).map_err(|_| MirrorMoldError::InvalidHex)?;
    let sha256 = Sha256Hex::from_hex(&raw.sha256)?;
    if !sha256.matches_prefix(batch_path.sha256_prefix) {
        return Err(MirrorMoldError::HashPrefixMismatch);
    }
    Ok(FilterBatchMeta {
        batch_path,
        prev_filter_header,
        end_filter_header,
        byte_len: raw.byte_len,
        sha256,
    })
}

fn mold_head_index_pointer(
    raw: RawHeadIndexPointer,
    head_first_height: u64,
) -> Result<FilterIndexPointer, MirrorMoldError> {
    let path = FilterPath::parse(&raw.path)?;
    let FilterPath::Index {
        last_epoch_end,
        sha256_prefix,
    } = path
    else {
        return Err(MirrorMoldError::InvalidFilterPath);
    };
    if raw.epoch_count == 0 || raw.epoch_count > MAX_INDEX_EPOCHS {
        return Err(MirrorMoldError::EpochCountOutOfBounds);
    }
    if raw.byte_len == 0 || raw.byte_len > MAX_FILTER_INDEX_JSON_BYTES {
        return Err(MirrorMoldError::ManifestByteLenOutOfBounds);
    }
    if raw.first_height != head_first_height || raw.last_height != last_epoch_end {
        return Err(MirrorMoldError::HeightPathMismatch);
    }
    let span = u64::try_from(raw.epoch_count)
        .ok()
        .and_then(|c| c.checked_mul(FILTER_EPOCH_SIZE))
        .and_then(|s| s.checked_sub(1))
        .ok_or(MirrorMoldError::HeightOverflow)?;
    let expected_last = head_first_height
        .checked_add(span)
        .ok_or(MirrorMoldError::HeightOverflow)?;
    if expected_last != last_epoch_end {
        return Err(MirrorMoldError::ContinuityViolation);
    }
    let end_filter_header =
        FilterHeader::from_hex(&raw.end_filter_header).map_err(|_| MirrorMoldError::InvalidHex)?;
    let sha256 = Sha256Hex::from_hex(&raw.sha256)?;
    if !sha256.matches_prefix(sha256_prefix) {
        return Err(MirrorMoldError::HashPrefixMismatch);
    }
    Ok(FilterIndexPointer {
        index_path: IndexPath {
            last_epoch_end,
            sha256_prefix,
        },
        first_height: head_first_height,
        epoch_count: raw.epoch_count,
        end_filter_header,
        byte_len: raw.byte_len,
        sha256,
    })
}

/// Total mold over untrusted `filters/v1/head.json` bytes (`docs/filters-v1.md §3.1`).
pub fn parse_filter_head_manifest(bytes: &[u8]) -> Result<FilterHeadManifest, MirrorMoldError> {
    if bytes.is_empty() || bytes.len() > MAX_FILTER_HEAD_JSON_BYTES {
        return Err(MirrorMoldError::ManifestByteLenOutOfBounds);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| MirrorMoldError::InvalidUtf8)?;
    let raw: RawHeadManifest =
        serde_json::from_str(text).map_err(|_| MirrorMoldError::InvalidJson)?;

    if raw.schema_version != 1 {
        return Err(MirrorMoldError::UnsupportedSchemaVersion);
    }
    if raw.network != MANIFEST_NETWORK {
        return Err(MirrorMoldError::UnsupportedNetwork);
    }
    if raw.epoch_size != FILTER_EPOCH_SIZE {
        return Err(MirrorMoldError::EpochSizeMismatch);
    }
    if !raw.first_height.is_multiple_of(FILTER_EPOCH_SIZE) {
        return Err(MirrorMoldError::UnalignedFirstHeight);
    }
    if raw.tip_height < raw.first_height {
        return Err(MirrorMoldError::TipBelowFirstHeight);
    }
    let tip_block_id =
        Digest::from_base58(&raw.tip_block_id).map_err(|_| MirrorMoldError::InvalidTipBlockId)?;
    let tip_filter_header =
        FilterHeader::from_hex(&raw.tip_filter_header).map_err(|_| MirrorMoldError::InvalidHex)?;

    let index = match raw.index {
        Some(idx) => Some(mold_head_index_pointer(idx, raw.first_height)?),
        None => None,
    };
    let tail = match raw.tail {
        Some(t) => Some(mold_batch_descriptor(t, BatchKind::Tail)?),
        None => None,
    };

    match (&index, &tail) {
        (None, None) => return Err(MirrorMoldError::EmptyManifest),
        (Some(idx), None) => {
            if idx.last_height() != raw.tip_height || idx.end_filter_header() != tip_filter_header {
                return Err(MirrorMoldError::ContinuityViolation);
            }
        }
        (None, Some(t)) => {
            if t.first_height() != raw.first_height
                || t.last_height() != raw.tip_height
                || t.prev_filter_header() != FilterHeader::GENESIS_PREV
                || t.end_filter_header() != tip_filter_header
            {
                return Err(MirrorMoldError::ContinuityViolation);
            }
        }
        (Some(idx), Some(t)) => {
            let expected_tail_first = idx
                .last_height()
                .checked_add(1)
                .ok_or(MirrorMoldError::HeightOverflow)?;
            if t.first_height() != expected_tail_first
                || t.prev_filter_header() != idx.end_filter_header()
                || t.last_height() != raw.tip_height
                || t.end_filter_header() != tip_filter_header
            {
                return Err(MirrorMoldError::ContinuityViolation);
            }
        }
    }

    Ok(FilterHeadManifest {
        first_height: raw.first_height,
        updated_at_unix_s: raw.updated_at_unix_s,
        tip_height: raw.tip_height,
        tip_block_id,
        tip_filter_header,
        index,
        tail,
    })
}

/// Total mold over untrusted `filters/v1/index/*.json` bytes (`docs/filters-v1.md §3.2`).
pub fn parse_filter_index_manifest(
    bytes: &[u8],
    expected: &FilterIndexPointer,
) -> Result<FilterIndexManifest, MirrorMoldError> {
    if bytes.is_empty() || bytes.len() > MAX_FILTER_INDEX_JSON_BYTES {
        return Err(MirrorMoldError::ManifestByteLenOutOfBounds);
    }
    if bytes.len() != expected.byte_len() {
        return Err(MirrorMoldError::ByteLenMismatch);
    }
    if !expected.sha256().verify_bytes(bytes) {
        return Err(MirrorMoldError::Sha256Mismatch);
    }
    parse_hash_verified_index_manifest(bytes, expected)
}

/// Parse an index manifest whose exact `byte_len` and `sha256` were just verified by
/// [`FilterDiskCache::read_verified`] (avoids hashing the exact same bytes twice).
pub fn parse_hash_verified_index_manifest(
    bytes: &[u8],
    expected: &FilterIndexPointer,
) -> Result<FilterIndexManifest, MirrorMoldError> {
    if bytes.is_empty() || bytes.len() > MAX_FILTER_INDEX_JSON_BYTES {
        return Err(MirrorMoldError::ManifestByteLenOutOfBounds);
    }
    if bytes.len() != expected.byte_len() {
        return Err(MirrorMoldError::ByteLenMismatch);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| MirrorMoldError::InvalidUtf8)?;
    let raw: RawIndexManifest =
        serde_json::from_str(text).map_err(|_| MirrorMoldError::InvalidJson)?;

    if raw.schema_version != 1 {
        return Err(MirrorMoldError::UnsupportedSchemaVersion);
    }
    if raw.network != MANIFEST_NETWORK {
        return Err(MirrorMoldError::UnsupportedNetwork);
    }
    if raw.epoch_size != FILTER_EPOCH_SIZE {
        return Err(MirrorMoldError::EpochSizeMismatch);
    }
    if raw.epochs.is_empty()
        || raw.epochs.len() > MAX_INDEX_EPOCHS
        || raw.epochs.len() != expected.epoch_count()
    {
        return Err(MirrorMoldError::EpochCountOutOfBounds);
    }

    let mut epochs: Vec<FilterBatchMeta> = Vec::with_capacity(raw.epochs.len());
    for (idx, raw_ep) in raw.epochs.into_iter().enumerate() {
        let ep = mold_batch_descriptor(raw_ep, BatchKind::Epoch)?;
        if idx == 0 {
            if ep.first_height() != expected.first_height()
                || ep.prev_filter_header() != FilterHeader::GENESIS_PREV
            {
                return Err(MirrorMoldError::ContinuityViolation);
            }
        } else {
            let prev = &epochs[idx - 1];
            let expected_first = prev
                .last_height()
                .checked_add(1)
                .ok_or(MirrorMoldError::HeightOverflow)?;
            if ep.first_height() != expected_first
                || ep.prev_filter_header() != prev.end_filter_header()
            {
                return Err(MirrorMoldError::ContinuityViolation);
            }
        }
        epochs.push(ep);
    }

    let Some(last) = epochs.last() else {
        return Err(MirrorMoldError::EpochCountOutOfBounds);
    };
    if last.last_height() != expected.last_height()
        || last.end_filter_header() != expected.end_filter_header()
    {
        return Err(MirrorMoldError::ContinuityViolation);
    }

    Ok(FilterIndexManifest { epochs })
}

/// Closed, redacted error enum for [`FilterDiskCache`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CacheError {
    Dir(CacheDirError),
    HashPrefixMismatch,
    SymlinkOrNonRegular,
    ReadFailed,
    CorruptEntry { filename: String },
    WriteFailed,
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dir(err) => write!(f, "filter cache directory error: {err}"),
            Self::HashPrefixMismatch => {
                write!(f, "filter cache path prefix disagrees with expected SHA-256")
            }
            Self::SymlinkOrNonRegular => {
                write!(f, "filter cache refused symlink or non-regular entry")
            }
            Self::ReadFailed => write!(f, "failed reading local filter cache entry"),
            Self::CorruptEntry { filename } => write!(
                f,
                "corrupt local filter cache entry '{filename}'; remove the corrupt file or pass --no-cache"
            ),
            Self::WriteFailed => write!(f, "failed writing verified entry to local filter cache"),
        }
    }
}

impl std::error::Error for CacheError {}

/// Immutable local disk cache storing verified `Epoch` and `Index` objects keyed by full SHA-256.
#[derive(Clone, Debug)]
pub struct FilterDiskCache {
    v1_dir: PathBuf,
}

impl FilterDiskCache {
    /// Open or create `<base>/<owned_segments...>/v1` without following symlinks (`0o700` on Unix).
    pub fn open(
        base: &Path,
        create_base: bool,
        owned_segments: &[&str],
    ) -> Result<Self, CacheError> {
        let mut all_segments: Vec<&str> = Vec::with_capacity(owned_segments.len() + 1);
        all_segments.extend_from_slice(owned_segments);
        all_segments.push("v1");
        let v1_dir = ensure_private_dir_no_symlink(base, create_base, &all_segments)
            .map_err(CacheError::Dir)?;
        Ok(Self { v1_dir })
    }

    pub fn v1_dir(&self) -> &Path {
        &self.v1_dir
    }

    /// Read a verified cached `Epoch` or `Index` entry.
    ///
    /// Returns `Ok(None)` on cache miss (or for `Tail`, which is never cached). Fails closed on
    /// hash-prefix mismatch, directory tampering, symlinks, I/O read failures, or corrupt bytes —
    /// never silently overwrites or falls back to network.
    pub fn read_verified(
        &self,
        path: FilterPath,
        expected_len: usize,
        expected_sha256: Sha256Hex,
    ) -> Result<Option<Vec<u8>>, CacheError> {
        let Some(filename) = path
            .cache_filename(expected_sha256)
            .map_err(|_| CacheError::HashPrefixMismatch)?
        else {
            return Ok(None);
        };
        verify_dir_no_symlink(&self.v1_dir).map_err(CacheError::Dir)?;
        let entry_path = self.v1_dir.join(&filename);
        let bytes = match read_bounded_regular_file(&entry_path, expected_len) {
            Ok(b) => b,
            Err(FileReadError::NotFound) => return Ok(None),
            Err(FileReadError::SymlinkOrNonRegular) => return Err(CacheError::SymlinkOrNonRegular),
            Err(FileReadError::TooLarge { .. }) => {
                return Err(CacheError::CorruptEntry { filename })
            }
            Err(FileReadError::OpenFailed | FileReadError::ReadFailed) => {
                return Err(CacheError::ReadFailed);
            }
        };
        if bytes.len() != expected_len || !expected_sha256.verify_bytes(&bytes) {
            return Err(CacheError::CorruptEntry { filename });
        }
        Ok(Some(bytes))
    }

    /// Atomically write an already-verified `Epoch` or `Index` payload (`0o600` on Unix).
    pub fn write_verified(
        &self,
        path: FilterPath,
        expected_sha256: Sha256Hex,
        bytes: &[u8],
    ) -> Result<(), CacheError> {
        let Some(filename) = path
            .cache_filename(expected_sha256)
            .map_err(|_| CacheError::HashPrefixMismatch)?
        else {
            return Ok(());
        };
        verify_dir_no_symlink(&self.v1_dir).map_err(CacheError::Dir)?;
        let entry_path = self.v1_dir.join(&filename);
        match atomic_write_file(&self.v1_dir, &entry_path, bytes, WriteMode::Private0600) {
            Ok(()) => Ok(()),
            Err(AtomicWriteError::OutTargetForbidden) => Err(CacheError::SymlinkOrNonRegular),
            Err(_) => Err(CacheError::WriteFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn test_digest(seed: u64) -> Digest {
        match Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]) {
            Ok(d) => d,
            Err(e) => panic!("valid digest: {e}"),
        }
    }

    fn unique_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nocket_filter_mirror_{label}_{}_{nanos}",
            std::process::id()
        ));
        if let Err(e) = fs::create_dir(&dir) {
            panic!("create temp dir: {e}");
        }
        dir
    }

    #[test]
    fn filter_path_parse_enforces_three_variants_alignment_overflow_and_cache_names() {
        let ep = match FilterPath::parse("filters/v1/epochs/0-2047-0123456789abcdef.ngf1") {
            Ok(p) => p,
            Err(e) => panic!("valid epoch path: {e}"),
        };
        assert_eq!(
            ep.as_wire_path(),
            "filters/v1/epochs/0-2047-0123456789abcdef.ngf1"
        );
        let full_hash = match Sha256Hex::from_hex(
            "0123456789abcdef000000000000000000000000000000000000000000000000",
        ) {
            Ok(h) => h,
            Err(e) => panic!("sha: {e}"),
        };
        assert_eq!(
            ep.cache_filename(full_hash),
            Ok(Some(String::from(
                "epochs-0-2047-0123456789abcdef000000000000000000000000000000000000000000000000.ngf1"
            )))
        );

        let tail = match FilterPath::parse("filters/v1/tails/40960-40960-fedcba9876543210.ngf1") {
            Ok(p) => p,
            Err(e) => panic!("valid tail path: {e}"),
        };
        let tail_hash = match Sha256Hex::from_hex(
            "fedcba9876543210000000000000000000000000000000000000000000000000",
        ) {
            Ok(h) => h,
            Err(e) => panic!("sha: {e}"),
        };
        assert_eq!(tail.cache_filename(tail_hash), Ok(None));
        // Hash-prefix mismatch MUST fail closed, never silently degrade to Ok(None).
        assert_eq!(
            ep.cache_filename(tail_hash),
            Err(MirrorMoldError::HashPrefixMismatch)
        );

        let idx = match FilterPath::parse("filters/v1/index/43007-1122334455667788.json") {
            Ok(p) => p,
            Err(e) => panic!("valid index path: {e}"),
        };
        let idx_hash = match Sha256Hex::from_hex(
            "1122334455667788aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ) {
            Ok(h) => h,
            Err(e) => panic!("sha: {e}"),
        };
        assert_eq!(
            idx.cache_filename(idx_hash),
            Ok(Some(String::from(
                "index-43007-1122334455667788aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"
            )))
        );
        assert_eq!(MirrorObject::Head.as_wire_path(), "filters/v1/head.json");
        assert_eq!(
            MirrorObject::Path(ep).default_ceiling(),
            MAX_FILTER_BATCH_BYTES
        );

        // Max u64 aligned boundary (`u64::MAX - 2047 = 18446744073709549568` is divisible by 2048).
        let max_first = u64::MAX - (FILTER_EPOCH_SIZE - 1);
        let max_ep = format!(
            "filters/v1/epochs/{max_first}-{}-0123456789abcdef.ngf1",
            u64::MAX
        );
        assert!(FilterPath::parse(&max_ep).is_ok());

        // Refusals: unaligned tail, u64 overflow wrap, leading zeros, uppercase hex, traversal, query, etc.
        let bad_paths = [
            "filters/v1/tails/1-10-0123456789abcdef.ngf1",
            "filters/v1/tails/0-2048-0123456789abcdef.ngf1",
            "filters/v1/tails/0-18446744073709551615-0123456789abcdef.ngf1",
            "filters/v1/tails/2048-2047-0123456789abcdef.ngf1",
            "filters/v1/epochs/00-2047-0123456789abcdef.ngf1",
            "filters/v1/epochs/0-2046-0123456789abcdef.ngf1",
            "filters/v1/epochs/0-2047-0123456789ABCDEF.ngf1",
            "filters/v1/epochs/0-2047-0123456789abcde.ngf1",
            "filters/v1/index/2048-0123456789abcdef.json",
            "/filters/v1/epochs/0-2047-0123456789abcdef.ngf1",
            "filters/v1/epochs/../0-2047-0123456789abcdef.ngf1",
            "filters/v1/epochs/0-2047-0123456789abcdef.ngf1?x=1",
            "filters/v1/epochs/0-2047-0123456789abcdef.ngf1#frag",
            "filters/v1/head.json",
        ];
        for bad in bad_paths {
            assert_eq!(
                FilterPath::parse(bad),
                Err(MirrorMoldError::InvalidFilterPath),
                "expected refusal for {bad}"
            );
        }
    }

    #[test]
    fn head_and_index_manifests_enforce_continuity_duplicate_keys_and_redaction() {
        let tip_id = test_digest(99).to_base58();
        let h0 = FilterHeader::GENESIS_PREV.to_hex();
        let h1 = FilterHeader([0x11; 32]).to_hex();
        let h2 = FilterHeader([0x22; 32]).to_hex();
        let ep_sha = Sha256Hex::of_bytes(b"epoch-0").to_hex();
        let ep_prefix = &ep_sha[..16];
        let tail_sha = Sha256Hex::of_bytes(b"tail-1").to_hex();
        let tail_prefix = &tail_sha[..16];

        let idx_json = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"epochs\":[{{\"path\":\"filters/v1/epochs/40960-43007-{ep_prefix}.ngf1\",\"first_height\":40960,\"last_height\":43007,\"prev_filter_header\":\"{h0}\",\"end_filter_header\":\"{h1}\",\"byte_len\":7,\"sha256\":\"{ep_sha}\"}}]}}"
        );
        let idx_sha = Sha256Hex::of_bytes(idx_json.as_bytes()).to_hex();
        let idx_prefix = &idx_sha[..16];

        let head_both = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":40960,\"updated_at_unix_s\":1798300000,\"tip_height\":43010,\"tip_block_id\":\"{tip_id}\",\"tip_filter_header\":\"{h2}\",\"index\":{{\"path\":\"filters/v1/index/43007-{idx_prefix}.json\",\"epoch_count\":1,\"first_height\":40960,\"last_height\":43007,\"end_filter_header\":\"{h1}\",\"byte_len\":{},\"sha256\":\"{idx_sha}\"}},\"tail\":{{\"path\":\"filters/v1/tails/43008-43010-{tail_prefix}.ngf1\",\"first_height\":43008,\"last_height\":43010,\"prev_filter_header\":\"{h1}\",\"end_filter_header\":\"{h2}\",\"byte_len\":6,\"sha256\":\"{tail_sha}\"}}}}",
            idx_json.len()
        );
        let head = match parse_filter_head_manifest(head_both.as_bytes()) {
            Ok(h) => h,
            Err(e) => panic!("valid index+tail head: {e}"),
        };
        let idx_ptr = match head.index() {
            Some(p) => p,
            None => panic!("expected index pointer"),
        };
        assert_eq!(idx_ptr.first_height(), 40_960);
        assert_eq!(idx_ptr.last_height(), 43_007);
        let parsed_idx = match parse_filter_index_manifest(idx_json.as_bytes(), idx_ptr) {
            Ok(i) => i,
            Err(e) => panic!("valid index manifest: {e}"),
        };
        assert_eq!(parsed_idx.epochs().len(), 1);

        // Index-only head
        let head_idx_only = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":40960,\"updated_at_unix_s\":1798300000,\"tip_height\":43007,\"tip_block_id\":\"{tip_id}\",\"tip_filter_header\":\"{h1}\",\"index\":{{\"path\":\"filters/v1/index/43007-{idx_prefix}.json\",\"epoch_count\":1,\"first_height\":40960,\"last_height\":43007,\"end_filter_header\":\"{h1}\",\"byte_len\":{},\"sha256\":\"{idx_sha}\"}},\"tail\":null}}",
            idx_json.len()
        );
        assert!(parse_filter_head_manifest(head_idx_only.as_bytes()).is_ok());

        // Tail-only head
        let head_tail_only = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":40960,\"updated_at_unix_s\":1798300000,\"tip_height\":40960,\"tip_block_id\":\"{tip_id}\",\"tip_filter_header\":\"{h1}\",\"index\":null,\"tail\":{{\"path\":\"filters/v1/tails/40960-40960-{tail_prefix}.ngf1\",\"first_height\":40960,\"last_height\":40960,\"prev_filter_header\":\"{h0}\",\"end_filter_header\":\"{h1}\",\"byte_len\":6,\"sha256\":\"{tail_sha}\"}}}}"
        );
        assert!(parse_filter_head_manifest(head_tail_only.as_bytes()).is_ok());

        // Duplicate JSON keys MUST fail closed (`TC-05`) on BOTH head.json and index.json
        let dup_head = head_tail_only.replacen(
            "\"schema_version\":1,",
            "\"schema_version\":1,\"schema_version\":1,",
            1,
        );
        assert_eq!(
            parse_filter_head_manifest(dup_head.as_bytes()),
            Err(MirrorMoldError::InvalidJson)
        );
        let dup_idx = idx_json.replacen(
            "\"schema_version\":1,",
            "\"schema_version\":1,\"schema_version\":1,",
            1,
        );
        let dup_idx_sha = Sha256Hex::of_bytes(dup_idx.as_bytes());
        let dup_idx_prefix = match decode_exact_lower_hex::<8>(&dup_idx_sha.to_hex()[..16]) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let dup_idx_ptr = FilterIndexPointer {
            index_path: IndexPath {
                last_epoch_end: 43_007,
                sha256_prefix: dup_idx_prefix,
            },
            first_height: 40_960,
            epoch_count: 1,
            end_filter_header: FilterHeader([0x11; 32]),
            byte_len: dup_idx.len(),
            sha256: dup_idx_sha,
        };
        assert_eq!(
            parse_filter_index_manifest(dup_idx.as_bytes(), &dup_idx_ptr),
            Err(MirrorMoldError::InvalidJson)
        );

        // Omitted `"index"` or `"tail"` keys MUST fail closed (matching `packages/nocket-web/src/filters.js`).
        let omitted_index_head = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":40960,\"updated_at_unix_s\":1798300000,\"tip_height\":40960,\"tip_block_id\":\"{tip_id}\",\"tip_filter_header\":\"{h1}\",\"tail\":{{\"path\":\"filters/v1/tails/40960-40960-{tail_prefix}.ngf1\",\"first_height\":40960,\"last_height\":40960,\"prev_filter_header\":\"{h0}\",\"end_filter_header\":\"{h1}\",\"byte_len\":6,\"sha256\":\"{tail_sha}\"}}}}"
        );
        assert_eq!(
            parse_filter_head_manifest(omitted_index_head.as_bytes()),
            Err(MirrorMoldError::InvalidJson)
        );
        let omitted_tail_head = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":40960,\"updated_at_unix_s\":1798300000,\"tip_height\":43007,\"tip_block_id\":\"{tip_id}\",\"tip_filter_header\":\"{h1}\",\"index\":{{\"path\":\"filters/v1/index/43007-{idx_prefix}.json\",\"epoch_count\":1,\"first_height\":40960,\"last_height\":43007,\"end_filter_header\":\"{h1}\",\"byte_len\":{},\"sha256\":\"{idx_sha}\"}}}}",
            idx_json.len()
        );
        assert_eq!(
            parse_filter_head_manifest(omitted_tail_head.as_bytes()),
            Err(MirrorMoldError::InvalidJson)
        );

        // Unknown field refused
        let unknown_head = head_tail_only.replacen(
            "\"schema_version\":1,",
            "\"schema_version\":1,\"extra_field\":true,",
            1,
        );
        assert_eq!(
            parse_filter_head_manifest(unknown_head.as_bytes()),
            Err(MirrorMoldError::InvalidJson)
        );

        // Empty manifest (index == null && tail == null) refused
        let empty_head = format!(
            "{{\"schema_version\":1,\"network\":\"mainnet\",\"epoch_size\":2048,\"first_height\":40960,\"updated_at_unix_s\":1798300000,\"tip_height\":40960,\"tip_block_id\":\"{tip_id}\",\"tip_filter_header\":\"{h1}\",\"index\":null,\"tail\":null}}"
        );
        assert_eq!(
            parse_filter_head_manifest(empty_head.as_bytes()),
            Err(MirrorMoldError::EmptyManifest)
        );

        // Oversized head (> 16 KiB) refused before JSON parse
        assert_eq!(
            parse_filter_head_manifest(&vec![b' '; MAX_FILTER_HEAD_JSON_BYTES + 1]),
            Err(MirrorMoldError::ManifestByteLenOutOfBounds)
        );

        // Sentinel redaction check: untrusted manifest bytes/paths never echo in Display
        const SENTINEL: &str = "SENTINEL_UNTRUSTED_MANIFEST_TOKEN_999";
        let bad_json = format!("{{\"{SENTINEL}\":1}}");
        let err_json = match parse_filter_head_manifest(bad_json.as_bytes()) {
            Ok(_) => panic!("must reject bad json"),
            Err(e) => e,
        };
        assert!(!err_json.to_string().contains(SENTINEL));

        let bad_path_head = head_tail_only.replace(
            &format!("filters/v1/tails/40960-40960-{tail_prefix}.ngf1"),
            &format!("filters/v1/tails/{SENTINEL}.ngf1"),
        );
        let err_path = match parse_filter_head_manifest(bad_path_head.as_bytes()) {
            Ok(_) => panic!("must reject bad path"),
            Err(e) => e,
        };
        assert_eq!(err_path, MirrorMoldError::InvalidFilterPath);
        assert!(!err_path.to_string().contains(SENTINEL));
    }

    #[test]
    fn disk_cache_enforces_permissions_corruption_and_symlinks_fail_closed() {
        let base = unique_dir("cache");
        let cache = match FilterDiskCache::open(&base, false, &["filters"]) {
            Ok(c) => c,
            Err(e) => panic!("open cache: {e}"),
        };
        let payload = b"verified-ngf1-epoch-bytes";
        let sha = Sha256Hex::of_bytes(payload);
        let ep_path = match FilterPath::parse(&format!(
            "filters/v1/epochs/0-2047-{}.ngf1",
            &sha.to_hex()[..16]
        )) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let fname = match ep_path.cache_filename(sha) {
            Ok(Some(f)) => f,
            other => panic!("expected epoch filename, got {other:?}"),
        };

        // Prefix mismatch fails closed on BOTH read and write (never silent miss/no-op).
        let wrong_sha = Sha256Hex::of_bytes(b"different-bytes");
        assert_eq!(
            cache.read_verified(ep_path, payload.len(), wrong_sha),
            Err(CacheError::HashPrefixMismatch)
        );
        assert_eq!(
            cache.write_verified(ep_path, wrong_sha, payload),
            Err(CacheError::HashPrefixMismatch)
        );

        // Miss -> write -> hit
        assert_eq!(cache.read_verified(ep_path, payload.len(), sha), Ok(None));
        assert_eq!(cache.write_verified(ep_path, sha, payload), Ok(()));
        assert_eq!(
            cache.read_verified(ep_path, payload.len(), sha),
            Ok(Some(payload.to_vec()))
        );

        let entry_file = cache.v1_dir().join(&fname);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = match fs::metadata(cache.v1_dir()) {
                Ok(m) => m.permissions().mode() & 0o777,
                Err(e) => panic!("{e}"),
            };
            let file_mode = match fs::metadata(&entry_file) {
                Ok(m) => m.permissions().mode() & 0o777,
                Err(e) => panic!("{e}"),
            };
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        // Flip 1 byte -> CorruptEntry
        let mut flipped = payload.to_vec();
        flipped[0] ^= 0xff;
        if let Err(e) = fs::write(&entry_file, &flipped) {
            panic!("{e}");
        }
        assert_eq!(
            cache.read_verified(ep_path, payload.len(), sha),
            Err(CacheError::CorruptEntry {
                filename: fname.clone(),
            })
        );

        // Truncated -> CorruptEntry
        if let Err(e) = fs::write(&entry_file, &payload[..5]) {
            panic!("{e}");
        }
        assert_eq!(
            cache.read_verified(ep_path, payload.len(), sha),
            Err(CacheError::CorruptEntry {
                filename: fname.clone(),
            })
        );

        // Oversized (> expected_len) -> CorruptEntry
        let mut oversized = payload.to_vec();
        oversized.push(0x42);
        if let Err(e) = fs::write(&entry_file, &oversized) {
            panic!("{e}");
        }
        assert_eq!(
            cache.read_verified(ep_path, payload.len(), sha),
            Err(CacheError::CorruptEntry {
                filename: fname.clone(),
            })
        );

        // Symlinked cache file -> SymlinkOrNonRegular
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = base.join("outside.bin");
            if let Err(e) = fs::write(&outside, payload) {
                panic!("{e}");
            }
            if let Err(e) = fs::remove_file(&entry_file) {
                panic!("{e}");
            }
            if let Err(e) = symlink(&outside, &entry_file) {
                panic!("{e}");
            }
            assert_eq!(
                cache.read_verified(ep_path, payload.len(), sha),
                Err(CacheError::SymlinkOrNonRegular)
            );
        }

        // Parent traversal in base -> CacheDirError::ParentTraversal
        assert_eq!(
            FilterDiskCache::open(Path::new("/tmp/a/../b"), false, &["filters"]).err(),
            Some(CacheError::Dir(CacheDirError::ParentTraversal))
        );

        let _ = fs::remove_dir_all(&base);
    }
}
