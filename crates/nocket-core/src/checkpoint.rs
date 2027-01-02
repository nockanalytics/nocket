//! Pure, deterministic `NKC1` checkpoint anchor codec and continuity verifier.
//!
//! Workspace Laws:
//! - `#![no_std] + alloc`, `#![forbid(unsafe_code)]`, `wasm32`-clean, zero I/O, zero URLs.
//! - Calls `nocket_pow::{split_header_pack, verify_header_pack, work::block_work}` privately.
//! - [`CheckpointAnchor::new`], [`FilterAnchor::new`], and [`StarkV1Proof::new`] are the sole
//!   invariant gates; [`Checkpoint::decode_nkc1`] parses wire types and delegates directly to them.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use nocket_pow::work::{
    block_work, check_epoch_counter_link, check_epoch_counter_value, check_sequence_consensus,
    check_timestamp_not_in_future, checkpoint_block_work_lower_bound, SequenceHeaderRef,
    BLOCKS_PER_EPOCH, MAX_TIP5_ATOM,
};
use nocket_pow::{
    split_header_pack as pow_split_header_pack, verify_header_pack as pow_verify_header_pack,
    BigNum, Digest, Header, ProofKind, SplitPack, Target, VerifyError, Work,
};

use crate::filter::{
    compute_filter_header_chain, BlockFilter, FilterError, FilterHeader, FILTER_EPOCH_SIZE,
    MAX_FILTERS_PER_BATCH,
};
use crate::reducer::{MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES};
use crate::rpc::BlockDetails;

pub const NKC1_MAGIC: &[u8; 4] = b"NKC1";
pub const CHECKPOINT_SCHEMA_VERSION: u16 = 1;
pub const CHECKPOINT_ID_DOMAIN: &[u8] = b"nocket.checkpoint.v1\0";
pub const CHECKPOINT_STARK_V1_DIGEST_DOMAIN: &[u8] = b"nocket.checkpoint.stark-v1\0";
pub const MAX_STARK_V1_PROOF_BYTES: usize = 512 * 1024;

const NPK1_MAGIC: &[u8; 4] = b"NPK1";
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

const NETWORK_TAG_MAINNET: u8 = 0x01;
const FILTER_ANCHOR_TAG_NONE: u8 = 0x00;
const FILTER_ANCHOR_TAG_SOME: u8 = 0x01;
const PROOF_TAG_PINNED: u8 = 0x01;
const PROOF_TAG_STARK_V1: u8 = 0x02;

const MAX_BIGNUM_WIRE_BYTES: usize = 64;
const SCHEMA_VERSION_WIRE_BYTES: usize = 2;
const NETWORK_WIRE_BYTES: usize = 1;
const HEIGHT_WIRE_BYTES: usize = 8;
const DIGEST_WIRE_BYTES: usize = 40;
const TIMESTAMP_WIRE_BYTES: usize = 8;
const EPOCH_COUNTER_WIRE_BYTES: usize = 8;
const BIGNUM_LEN_WIRE_BYTES: usize = 2;
const TARGET_MAX_WIRE_BYTES: usize = BIGNUM_LEN_WIRE_BYTES + MAX_TIP5_ATOM.len();
const WORK_MAX_WIRE_BYTES: usize = BIGNUM_LEN_WIRE_BYTES + MAX_BIGNUM_WIRE_BYTES;
const FILTER_ANCHOR_TAG_WIRE_BYTES: usize = 1;
const FILTER_HEADER_WIRE_BYTES: usize = 32;
const FILTER_ANCHOR_MAX_WIRE_BYTES: usize =
    FILTER_ANCHOR_TAG_WIRE_BYTES + HEIGHT_WIRE_BYTES + FILTER_HEADER_WIRE_BYTES;
const PROOF_TAG_WIRE_BYTES: usize = 1;
const PROOF_LEN_WIRE_BYTES: usize = 4;

pub const MAX_CHECKPOINT_ANCHOR_BYTES: usize = SCHEMA_VERSION_WIRE_BYTES
    + NETWORK_WIRE_BYTES
    + HEIGHT_WIRE_BYTES
    + DIGEST_WIRE_BYTES
    + DIGEST_WIRE_BYTES
    + TIMESTAMP_WIRE_BYTES
    + EPOCH_COUNTER_WIRE_BYTES
    + TARGET_MAX_WIRE_BYTES
    + WORK_MAX_WIRE_BYTES
    + FILTER_ANCHOR_MAX_WIRE_BYTES;

pub const MAX_CHECKPOINT_BYTES: usize = NKC1_MAGIC.len()
    + MAX_CHECKPOINT_ANCHOR_BYTES
    + PROOF_TAG_WIRE_BYTES
    + PROOF_LEN_WIRE_BYTES
    + MAX_STARK_V1_PROOF_BYTES;

const _: () = assert!(MAX_CHECKPOINT_ANCHOR_BYTES == 256);
const _: () = assert!(MAX_STARK_V1_PROOF_BYTES <= u32::MAX as usize);
const _: () = assert!(MAX_BIGNUM_WIRE_BYTES <= u16::MAX as usize);
const _: () = assert!(MAX_TIP5_ATOM[MAX_TIP5_ATOM.len() - 1] != 0);

/// Format a canonical [`BigNum`] as trimmed big-endian lowercase hex (`"0x0"`, `"0xff"`, `"0x100"`).
pub fn format_bignum_be_hex(bn: &BigNum) -> String {
    let le = bn.as_le_bytes();
    if le.len() == 1 && le[0] == 0 {
        return String::from("0x0");
    }
    let mut out = String::with_capacity(2 + le.len() * 2);
    out.push_str("0x");
    for (idx, &byte) in le.iter().rev().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        if idx > 0 || hi != 0 {
            out.push(LOWER_HEX[usize::from(hi)] as char);
        }
        out.push(LOWER_HEX[usize::from(lo)] as char);
    }
    out
}

fn format_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(LOWER_HEX[usize::from(byte >> 4)] as char);
        out.push(LOWER_HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn decode_lower_hex_nibble(b: u8) -> Result<u8, CheckpointError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(CheckpointError::InvalidCheckpointIdHex),
    }
}

/// Zero-alloc canonical little-endian unsigned comparison `le > MAX_TIP5_ATOM`.
fn le_bytes_gt_max_tip5_atom(le: &[u8]) -> bool {
    if le.len() != MAX_TIP5_ATOM.len() {
        return le.len() > MAX_TIP5_ATOM.len();
    }
    let mut idx = MAX_TIP5_ATOM.len();
    while idx > 0 {
        idx -= 1;
        if le[idx] != MAX_TIP5_ATOM[idx] {
            return le[idx] > MAX_TIP5_ATOM[idx];
        }
    }
    false
}

/// Closed network identifier committed inside [`CheckpointAnchor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Network {
    Mainnet,
}

impl Network {
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::Mainnet => NETWORK_TAG_MAINNET,
        }
    }

    pub const fn from_wire_tag(tag: u8) -> Result<Self, CheckpointError> {
        match tag {
            NETWORK_TAG_MAINNET => Ok(Self::Mainnet),
            other => Err(CheckpointError::UnsupportedNetwork(other)),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
        }
    }
}

/// 32-byte domain-separated BLAKE3 identifier over a canonical [`CheckpointAnchor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CheckpointId([u8; 32]);

impl CheckpointId {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        format_hex_32(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, CheckpointError> {
        let raw = s.as_bytes();
        if raw.len() != 64 {
            return Err(CheckpointError::InvalidCheckpointIdHex);
        }
        let mut out = [0u8; 32];
        for (idx, chunk) in raw.chunks_exact(2).enumerate() {
            let hi = decode_lower_hex_nibble(chunk[0])?;
            let lo = decode_lower_hex_nibble(chunk[1])?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

/// Optional `FILT-02` filter-chain commitment embedded in a [`CheckpointAnchor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FilterAnchor {
    first_height: u64,
    filter_header: FilterHeader,
}

impl FilterAnchor {
    pub fn new(first_height: u64, filter_header: FilterHeader) -> Result<Self, CheckpointError> {
        if !first_height.is_multiple_of(FILTER_EPOCH_SIZE) {
            return Err(CheckpointError::UnalignedFilterFirstHeight { first_height });
        }
        if filter_header == FilterHeader::GENESIS_PREV {
            return Err(CheckpointError::ZeroFilterHeader);
        }
        Ok(Self {
            first_height,
            filter_header,
        })
    }

    pub const fn first_height(&self) -> u64 {
        self.first_height
    }

    pub const fn filter_header(&self) -> FilterHeader {
        self.filter_header
    }
}

/// Full consensus header commitment and optional [`FilterAnchor`] for a finalized block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointAnchor {
    network: Network,
    height: u64,
    block_id: Digest,
    parent: Digest,
    timestamp: u64,
    epoch_counter: u64,
    target: Target,
    accumulated_work: Work,
    filter_anchor: Option<FilterAnchor>,
}

impl CheckpointAnchor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: Network,
        height: u64,
        block_id: Digest,
        parent: Digest,
        timestamp: u64,
        epoch_counter: u64,
        target: Target,
        accumulated_work: Work,
        filter_anchor: Option<FilterAnchor>,
    ) -> Result<Self, CheckpointError> {
        let target_le = target.as_bignum().as_le_bytes();
        if target_le == [0u8] {
            return Err(CheckpointError::ZeroTarget);
        }
        if le_bytes_gt_max_tip5_atom(target_le) {
            return Err(CheckpointError::TargetAboveMax);
        }
        if accumulated_work.as_bignum().as_le_bytes() == [0u8] {
            return Err(CheckpointError::ZeroAccumulatedWork);
        }
        if block_id == parent {
            return Err(CheckpointError::SelfParentCycle);
        }
        if check_epoch_counter_value(epoch_counter).is_err() {
            return Err(CheckpointError::InvalidEpochCounter(epoch_counter));
        }
        if let Some(fa) = filter_anchor {
            if fa.first_height() > height {
                return Err(CheckpointError::FilterAnchorAfterCheckpoint {
                    first_height: fa.first_height(),
                    checkpoint_height: height,
                });
            }
        }
        Ok(Self {
            network,
            height,
            block_id,
            parent,
            timestamp,
            epoch_counter,
            target,
            accumulated_work,
            filter_anchor,
        })
    }

    pub fn from_header(
        network: Network,
        header: &Header,
        filter_anchor: Option<FilterAnchor>,
    ) -> Result<Self, CheckpointError> {
        Self::new(
            network,
            header.height(),
            header.block_id(),
            header.parent(),
            header.timestamp(),
            header.epoch_counter(),
            header.target().clone(),
            header.accumulated_work().clone(),
            filter_anchor,
        )
    }

    pub const fn schema_version(&self) -> u16 {
        CHECKPOINT_SCHEMA_VERSION
    }

    pub const fn network(&self) -> Network {
        self.network
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn block_id(&self) -> Digest {
        self.block_id
    }

    pub const fn parent(&self) -> Digest {
        self.parent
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

    pub const fn filter_anchor(&self) -> Option<FilterAnchor> {
        self.filter_anchor
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&CHECKPOINT_SCHEMA_VERSION.to_le_bytes());
        out.push(self.network.wire_tag());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.block_id.to_le_bytes());
        out.extend_from_slice(&self.parent.to_le_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.epoch_counter.to_le_bytes());

        let target_le = self.target.as_bignum().as_le_bytes();
        out.extend_from_slice(&(target_le.len() as u16).to_le_bytes());
        out.extend_from_slice(target_le);

        let work_le = self.accumulated_work.as_bignum().as_le_bytes();
        out.extend_from_slice(&(work_le.len() as u16).to_le_bytes());
        out.extend_from_slice(work_le);

        match self.filter_anchor {
            None => out.push(FILTER_ANCHOR_TAG_NONE),
            Some(fa) => {
                out.push(FILTER_ANCHOR_TAG_SOME);
                out.extend_from_slice(&fa.first_height().to_le_bytes());
                out.extend_from_slice(fa.filter_header().as_bytes());
            }
        }
    }

    /// Proof-agnostic domain-separated BLAKE3 identifier of this anchor.
    pub fn checkpoint_id(&self) -> CheckpointId {
        let mut body = Vec::with_capacity(MAX_CHECKPOINT_ANCHOR_BYTES);
        self.encode_body(&mut body);
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHECKPOINT_ID_DOMAIN);
        hasher.update(&body);
        CheckpointId(*hasher.finalize().as_bytes())
    }
}

/// Reserved recursive STARK genesis proof payload (`1..=MAX_STARK_V1_PROOF_BYTES`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StarkV1Proof(Vec<u8>);

impl StarkV1Proof {
    pub fn new(bytes: Vec<u8>) -> Result<Self, CheckpointError> {
        if bytes.is_empty() {
            return Err(CheckpointError::EmptyProofPayload);
        }
        if bytes.len() > MAX_STARK_V1_PROOF_BYTES {
            return Err(CheckpointError::ProofTooLarge);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Domain-separated BLAKE3 audit digest over the raw proof bytes.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHECKPOINT_STARK_V1_DIGEST_DOMAIN);
        hasher.update(&self.0);
        *hasher.finalize().as_bytes()
    }
}

/// Closed checkpoint proof envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointProof {
    Pinned,
    StarkV1(StarkV1Proof),
}

/// Validated checkpoint anchor paired with its proof envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    anchor: CheckpointAnchor,
    proof: CheckpointProof,
}

impl Checkpoint {
    pub fn new(anchor: CheckpointAnchor, proof: CheckpointProof) -> Self {
        Self { anchor, proof }
    }

    pub const fn anchor(&self) -> &CheckpointAnchor {
        &self.anchor
    }

    pub const fn proof(&self) -> &CheckpointProof {
        &self.proof
    }

    pub fn checkpoint_id(&self) -> CheckpointId {
        self.anchor.checkpoint_id()
    }

    /// Verify the checkpoint proof envelope (fails closed on reserved `StarkV1`).
    pub fn verify_proof(&self) -> Result<(), CheckpointError> {
        match &self.proof {
            CheckpointProof::Pinned => Ok(()),
            CheckpointProof::StarkV1(_) => Err(CheckpointError::UnsupportedProofKind),
        }
    }

    /// Encode this checkpoint into canonical `NKC1` wire bytes (`<= MAX_CHECKPOINT_BYTES`).
    pub fn encode_nkc1(&self) -> Vec<u8> {
        let proof_extra = match &self.proof {
            CheckpointProof::Pinned => PROOF_TAG_WIRE_BYTES,
            CheckpointProof::StarkV1(p) => {
                PROOF_TAG_WIRE_BYTES + PROOF_LEN_WIRE_BYTES + p.as_bytes().len()
            }
        };
        let mut out =
            Vec::with_capacity(NKC1_MAGIC.len() + MAX_CHECKPOINT_ANCHOR_BYTES + proof_extra);
        out.extend_from_slice(NKC1_MAGIC);
        self.anchor.encode_body(&mut out);
        match &self.proof {
            CheckpointProof::Pinned => out.push(PROOF_TAG_PINNED),
            CheckpointProof::StarkV1(p) => {
                out.push(PROOF_TAG_STARK_V1);
                out.extend_from_slice(&(p.as_bytes().len() as u32).to_le_bytes());
                out.extend_from_slice(p.as_bytes());
            }
        }
        out
    }

    /// Strictly decode and validate an `NKC1` binary checkpoint blob.
    pub fn decode_nkc1(bytes: &[u8]) -> Result<Self, CheckpointError> {
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(CheckpointError::PayloadTooLarge);
        }
        let mut off = 0usize;
        let magic = read_exact(bytes, &mut off, NKC1_MAGIC.len())?;
        if magic != NKC1_MAGIC {
            return Err(CheckpointError::BadMagic);
        }

        let schema_version = read_u16_le(bytes, &mut off)?;
        if schema_version != CHECKPOINT_SCHEMA_VERSION {
            return Err(CheckpointError::UnsupportedSchemaVersion(schema_version));
        }

        let network = Network::from_wire_tag(read_u8(bytes, &mut off)?)?;
        let height = read_u64_le(bytes, &mut off)?;
        let block_id = read_digest(bytes, &mut off)?;
        let parent = read_digest(bytes, &mut off)?;
        let timestamp = read_u64_le(bytes, &mut off)?;
        let epoch_counter = read_u64_le(bytes, &mut off)?;
        let target = Target::new(read_bignum(bytes, &mut off)?);
        let accumulated_work = Work::new(read_bignum(bytes, &mut off)?);

        let filter_anchor = match read_u8(bytes, &mut off)? {
            FILTER_ANCHOR_TAG_NONE => None,
            FILTER_ANCHOR_TAG_SOME => {
                let first_height = read_u64_le(bytes, &mut off)?;
                let fh_slice = read_exact(bytes, &mut off, FILTER_HEADER_WIRE_BYTES)?;
                let mut fh_bytes = [0u8; FILTER_HEADER_WIRE_BYTES];
                fh_bytes.copy_from_slice(fh_slice);
                Some(FilterAnchor::new(first_height, FilterHeader(fh_bytes))?)
            }
            other => return Err(CheckpointError::InvalidFilterAnchorTag(other)),
        };

        let anchor = CheckpointAnchor::new(
            network,
            height,
            block_id,
            parent,
            timestamp,
            epoch_counter,
            target,
            accumulated_work,
            filter_anchor,
        )?;

        let proof = match read_u8(bytes, &mut off)? {
            PROOF_TAG_PINNED => {
                if off != bytes.len() {
                    return Err(CheckpointError::TrailingBytes);
                }
                CheckpointProof::Pinned
            }
            PROOF_TAG_STARK_V1 => {
                let proof_len_u32 = read_u32_le(bytes, &mut off)?;
                if proof_len_u32 == 0 {
                    return Err(CheckpointError::EmptyProofPayload);
                }
                let proof_len =
                    usize::try_from(proof_len_u32).map_err(|_| CheckpointError::ProofTooLarge)?;
                if proof_len > MAX_STARK_V1_PROOF_BYTES {
                    return Err(CheckpointError::ProofTooLarge);
                }
                let end = off
                    .checked_add(proof_len)
                    .filter(|&e| e <= bytes.len())
                    .ok_or(CheckpointError::Truncated)?;
                if end != bytes.len() {
                    return Err(CheckpointError::TrailingBytes);
                }
                let proof_bytes = bytes[off..end].to_vec();
                CheckpointProof::StarkV1(StarkV1Proof::new(proof_bytes)?)
            }
            other => return Err(CheckpointError::UnknownProofTag(other)),
        };

        Ok(Self::new(anchor, proof))
    }

    /// Canonical single-line JSON audit projection (all `u64` fields encoded as decimal strings).
    pub fn to_json(&self) -> String {
        let a = &self.anchor;
        let filter_anchor_json = match a.filter_anchor() {
            None => String::from("null"),
            Some(fa) => format!(
                "{{\"first_height\":\"{}\",\"filter_header\":\"{}\"}}",
                fa.first_height(),
                fa.filter_header().to_hex(),
            ),
        };
        let proof_json = match &self.proof {
            CheckpointProof::Pinned => String::from("{\"tag\":\"pinned\"}"),
            CheckpointProof::StarkV1(p) => format!(
                "{{\"tag\":\"stark_v1\",\"byte_len\":{},\"digest\":\"{}\"}}",
                p.as_bytes().len(),
                format_hex_32(&p.digest()),
            ),
        };
        format!(
            "{{\"schema_version\":{},\"network\":\"{}\",\"checkpoint_id\":\"{}\",\"height\":\"{}\",\"block_id\":\"{}\",\"parent\":\"{}\",\"timestamp\":\"{}\",\"epoch_counter\":\"{}\",\"target_hex\":\"{}\",\"accumulated_work_hex\":\"{}\",\"filter_anchor\":{filter_anchor_json},\"proof\":{proof_json}}}",
            a.schema_version(),
            a.network().as_str(),
            a.checkpoint_id().to_hex(),
            a.height(),
            a.block_id().to_base58(),
            a.parent().to_base58(),
            a.timestamp(),
            a.epoch_counter(),
            format_bignum_be_hex(a.target().as_bignum()),
            format_bignum_be_hex(a.accumulated_work().as_bignum()),
        )
    }
}

/// How a verified header window binds to a [`Checkpoint`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointBindingKind {
    Included,
    Extended,
}

/// Verified continuity binding between a contiguous header window and a [`Checkpoint`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointBinding {
    kind: CheckpointBindingKind,
    first_height: u64,
    last_height: u64,
    tip_block_id: Digest,
    tip_accumulated_work: Work,
}

impl CheckpointBinding {
    pub const fn kind(&self) -> CheckpointBindingKind {
        self.kind
    }

    pub const fn first_height(&self) -> u64 {
        self.first_height
    }

    pub const fn last_height(&self) -> u64 {
        self.last_height
    }

    pub const fn tip_block_id(&self) -> Digest {
        self.tip_block_id
    }

    pub const fn tip_accumulated_work(&self) -> &Work {
        &self.tip_accumulated_work
    }
}

/// Closed, redacted error enum for `NKC1` decoding and continuity verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointError {
    PayloadTooLarge,
    Truncated,
    BadMagic,
    UnsupportedSchemaVersion(u16),
    UnsupportedNetwork(u8),
    InvalidDigest(VerifyError),
    InvalidBigNum(VerifyError),
    ZeroTarget,
    TargetAboveMax,
    ZeroAccumulatedWork,
    SelfParentCycle,
    InvalidEpochCounter(u64),
    InvalidFilterAnchorTag(u8),
    UnalignedFilterFirstHeight {
        first_height: u64,
    },
    ZeroFilterHeader,
    FilterAnchorAfterCheckpoint {
        first_height: u64,
        checkpoint_height: u64,
    },
    UnknownProofTag(u8),
    EmptyProofPayload,
    ProofTooLarge,
    TrailingBytes,
    InvalidCheckpointIdHex,
    UnsupportedProofKind,
    PackTooLarge,
    EmptyHeaders,
    TooManyHeaders,
    NonContiguousHeaders {
        prev: u64,
        next: u64,
    },
    DiscontinuousRange {
        checkpoint_height: u64,
        first_height: u64,
        last_height: u64,
    },
    BlockIdMismatch,
    ParentMismatch,
    TimestampMismatch,
    EpochCounterMismatch,
    TargetMismatch,
    WorkMismatch,
    Verify(VerifyError),
    MissingFilterAnchor,
    MissingPrevFilterHeader,
    InvalidFilterGenesisPrev,
    UnexpectedPrevFilterHeader,
    FilterAnchorFirstHeightMismatch {
        anchor_first_height: u64,
        batch_first_height: u64,
    },
    DiscontinuousFilterRange {
        checkpoint_height: u64,
        first_height: u64,
        last_height: u64,
    },
    FilterBlockIdMismatch {
        height: u64,
    },
    FilterHeaderMismatch {
        expected: FilterHeader,
        observed: FilterHeader,
    },
    HitBlockMismatch {
        height: u64,
    },
    Filter(FilterError),
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(
                f,
                "NKC1 payload exceeds MAX_CHECKPOINT_BYTES ({MAX_CHECKPOINT_BYTES} bytes)"
            ),
            Self::Truncated => write!(f, "unexpected EOF while decoding NKC1 checkpoint"),
            Self::BadMagic => write!(f, "invalid NKC1 magic bytes"),
            Self::UnsupportedSchemaVersion(v) => {
                write!(f, "unsupported NKC1 schema version {v}")
            }
            Self::UnsupportedNetwork(tag) => write!(f, "unsupported NKC1 network tag {tag}"),
            Self::InvalidDigest(err) => write!(f, "invalid checkpoint digest: {err}"),
            Self::InvalidBigNum(err) => write!(f, "invalid checkpoint bignum: {err}"),
            Self::ZeroTarget => write!(f, "checkpoint target must be non-zero"),
            Self::TargetAboveMax => write!(f, "checkpoint target exceeds MAX_TIP5_ATOM"),
            Self::ZeroAccumulatedWork => {
                write!(f, "checkpoint accumulated_work must be non-zero")
            }
            Self::SelfParentCycle => write!(f, "checkpoint block_id must differ from parent"),
            Self::InvalidEpochCounter(ep) => write!(
                f,
                "checkpoint epoch_counter {ep} is not below BLOCKS_PER_EPOCH ({BLOCKS_PER_EPOCH})"
            ),
            Self::InvalidFilterAnchorTag(tag) => {
                write!(f, "invalid NKC1 filter_anchor tag {tag}")
            }
            Self::UnalignedFilterFirstHeight { first_height } => write!(
                f,
                "filter anchor first_height {first_height} is not aligned to {FILTER_EPOCH_SIZE}"
            ),
            Self::ZeroFilterHeader => {
                write!(f, "filter anchor filter_header must not be all-zero")
            }
            Self::FilterAnchorAfterCheckpoint {
                first_height,
                checkpoint_height,
            } => write!(
                f,
                "filter anchor first_height {first_height} exceeds checkpoint height {checkpoint_height}"
            ),
            Self::UnknownProofTag(tag) => write!(f, "unknown NKC1 proof tag {tag}"),
            Self::EmptyProofPayload => write!(f, "NKC1 proof payload must be non-empty"),
            Self::ProofTooLarge => write!(
                f,
                "NKC1 proof payload exceeds MAX_STARK_V1_PROOF_BYTES ({MAX_STARK_V1_PROOF_BYTES} bytes)"
            ),
            Self::TrailingBytes => write!(f, "trailing bytes after NKC1 checkpoint payload"),
            Self::InvalidCheckpointIdHex => {
                write!(f, "checkpoint_id must be 64 lowercase hex characters")
            }
            Self::UnsupportedProofKind => {
                write!(f, "unsupported checkpoint proof kind (recursive STARK verification is not yet enabled)")
            }
            Self::PackTooLarge => write!(
                f,
                "NPK1 pack exceeds MAX_PROOF_PACK_BYTES ({MAX_PROOF_PACK_BYTES} bytes)"
            ),
            Self::EmptyHeaders => write!(f, "header window must be non-empty"),
            Self::TooManyHeaders => write!(
                f,
                "header count exceeds MAX_HEADERS_PER_PACK ({MAX_HEADERS_PER_PACK})"
            ),
            Self::NonContiguousHeaders { prev, next } => {
                write!(f, "non-contiguous headers: {prev} followed by {next}")
            }
            Self::DiscontinuousRange {
                checkpoint_height,
                first_height,
                last_height,
            } => write!(
                f,
                "header range [{first_height}..={last_height}] does not include or extend checkpoint height {checkpoint_height}"
            ),
            Self::BlockIdMismatch => write!(f, "header block_id does not match checkpoint"),
            Self::ParentMismatch => write!(f, "header parent does not match checkpoint or chain"),
            Self::TimestampMismatch => write!(f, "header timestamp does not match checkpoint"),
            Self::EpochCounterMismatch => {
                write!(f, "header epoch_counter does not match checkpoint")
            }
            Self::TargetMismatch => write!(f, "header target does not match checkpoint"),
            Self::WorkMismatch => write!(f, "header accumulated_work does not match chain"),
            Self::Verify(err) => write!(f, "header/pack verification failed: {err}"),
            Self::MissingFilterAnchor => {
                write!(f, "checkpoint does not carry a filter_anchor")
            }
            Self::MissingPrevFilterHeader => {
                write!(f, "prev_filter_header is required when batch starts after filter_anchor.first_height")
            }
            Self::InvalidFilterGenesisPrev => {
                write!(f, "prev_filter_header must be None at filter_anchor.first_height")
            }
            Self::UnexpectedPrevFilterHeader => {
                write!(f, "prev_filter_header must be None when immediately extending a checkpoint")
            }
            Self::FilterAnchorFirstHeightMismatch {
                anchor_first_height,
                batch_first_height,
            } => write!(
                f,
                "filter batch first_height {batch_first_height} precedes filter_anchor first_height {anchor_first_height}"
            ),
            Self::DiscontinuousFilterRange {
                checkpoint_height,
                first_height,
                last_height,
            } => write!(
                f,
                "filter range [{first_height}..={last_height}] does not include or extend checkpoint height {checkpoint_height}"
            ),
            Self::FilterBlockIdMismatch { height } => {
                write!(f, "filter block_id at checkpoint height {height} does not match checkpoint")
            }
            Self::FilterHeaderMismatch { .. } => {
                write!(f, "computed filter header does not match checkpoint filter_anchor")
            }
            Self::HitBlockMismatch { height } => {
                write!(
                    f,
                    "hit block details at height {height} disagree with pinned checkpoint anchor"
                )
            }
            Self::Filter(err) => write!(f, "filter chain verification failed: {err}"),
        }
    }
}

impl core::error::Error for CheckpointError {}

fn read_exact<'a>(
    bytes: &'a [u8],
    off: &mut usize,
    len: usize,
) -> Result<&'a [u8], CheckpointError> {
    let end = off
        .checked_add(len)
        .filter(|&e| e <= bytes.len())
        .ok_or(CheckpointError::Truncated)?;
    let slice = &bytes[*off..end];
    *off = end;
    Ok(slice)
}

fn read_u8(bytes: &[u8], off: &mut usize) -> Result<u8, CheckpointError> {
    let slice = read_exact(bytes, off, 1)?;
    Ok(slice[0])
}

fn read_u16_le(bytes: &[u8], off: &mut usize) -> Result<u16, CheckpointError> {
    let slice = read_exact(bytes, off, 2)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: &mut usize) -> Result<u32, CheckpointError> {
    let slice = read_exact(bytes, off, 4)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: &mut usize) -> Result<u64, CheckpointError> {
    let slice = read_exact(bytes, off, 8)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_digest(bytes: &[u8], off: &mut usize) -> Result<Digest, CheckpointError> {
    let slice = read_exact(bytes, off, DIGEST_WIRE_BYTES)?;
    let mut belts = [0u64; 5];
    for (idx, chunk) in slice.chunks_exact(8).enumerate() {
        belts[idx] = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
    }
    Digest::from_belts(belts).map_err(CheckpointError::InvalidDigest)
}

fn read_bignum(bytes: &[u8], off: &mut usize) -> Result<BigNum, CheckpointError> {
    let len = usize::from(read_u16_le(bytes, off)?);
    if len == 0 || len > MAX_BIGNUM_WIRE_BYTES {
        return Err(CheckpointError::InvalidBigNum(
            VerifyError::NonCanonicalBigNum,
        ));
    }
    let slice = read_exact(bytes, off, len)?;
    BigNum::from_le_bytes(slice).map_err(CheckpointError::InvalidBigNum)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PackEnvelopeError {
    PackTooLarge,
    EmptyPack,
    TooManyHeaders,
}

pub(crate) fn check_npk1_envelope(bytes: &[u8]) -> Result<(), PackEnvelopeError> {
    if bytes.len() > MAX_PROOF_PACK_BYTES {
        return Err(PackEnvelopeError::PackTooLarge);
    }
    if bytes.len() >= 8 && &bytes[0..4] == NPK1_MAGIC {
        let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if count == 0 {
            return Err(PackEnvelopeError::EmptyPack);
        }
        let count_usize = usize::try_from(count).map_err(|_| PackEnvelopeError::TooManyHeaders)?;
        if count_usize > MAX_HEADERS_PER_PACK {
            return Err(PackEnvelopeError::TooManyHeaders);
        }
    }
    Ok(())
}

pub(crate) fn classify_binding_range(
    checkpoint_height: u64,
    first_height: u64,
    last_height: u64,
) -> Option<CheckpointBindingKind> {
    if first_height <= checkpoint_height && checkpoint_height <= last_height {
        Some(CheckpointBindingKind::Included)
    } else if checkpoint_height.checked_add(1) == Some(first_height) {
        Some(CheckpointBindingKind::Extended)
    } else {
        None
    }
}

pub(crate) fn check_split_pack_against_checkpoint(
    split: &SplitPack,
    checkpoint: &Checkpoint,
) -> Result<CheckpointBindingKind, CheckpointError> {
    checkpoint.verify_proof()?;
    let anchor = checkpoint.anchor();
    let kind = classify_binding_range(anchor.height(), split.first_height, split.last_height)
        .ok_or(CheckpointError::DiscontinuousRange {
            checkpoint_height: anchor.height(),
            first_height: split.first_height,
            last_height: split.last_height,
        })?;
    match kind {
        CheckpointBindingKind::Included => {
            let idx = checked_offset(anchor.height(), split.first_height).ok_or(
                CheckpointError::DiscontinuousRange {
                    checkpoint_height: anchor.height(),
                    first_height: split.first_height,
                    last_height: split.last_height,
                },
            )?;
            let entry = split
                .entries
                .get(idx)
                .ok_or(CheckpointError::DiscontinuousRange {
                    checkpoint_height: anchor.height(),
                    first_height: split.first_height,
                    last_height: split.last_height,
                })?;
            verify_core_anchor_fields(
                anchor,
                entry.block_id,
                entry.parent,
                &entry.target,
                &entry.accumulated_work,
            )?;
            if entry.timestamp != anchor.timestamp() {
                return Err(CheckpointError::TimestampMismatch);
            }
            if entry.epoch_counter != anchor.epoch_counter() {
                return Err(CheckpointError::EpochCounterMismatch);
            }
        }
        CheckpointBindingKind::Extended => {
            let first = split.entries.first().ok_or(CheckpointError::EmptyHeaders)?;
            if first.parent != anchor.block_id() {
                return Err(CheckpointError::ParentMismatch);
            }
            if check_epoch_counter_link(anchor.epoch_counter(), first.epoch_counter).is_err() {
                return Err(CheckpointError::EpochCounterMismatch);
            }
            verify_work_extension(
                anchor.accumulated_work(),
                first.height,
                first.pow_kind,
                &first.target,
                &first.accumulated_work,
            )?;
            let anchor_work_lb =
                checkpoint_block_work_lower_bound(anchor.height(), anchor.target())
                    .map_err(CheckpointError::Verify)?;
            let seq_refs: Vec<SequenceHeaderRef<'_>> = split
                .entries
                .iter()
                .map(|e| SequenceHeaderRef {
                    height: e.height,
                    timestamp: e.timestamp,
                    epoch_counter: e.epoch_counter,
                    pow_kind: e.pow_kind,
                    target: &e.target,
                })
                .collect();
            check_sequence_consensus(&[], &seq_refs, Some((anchor.height(), &anchor_work_lb)))
                .map_err(CheckpointError::Verify)?;
        }
    }
    Ok(kind)
}

fn checked_offset(anchor_height: u64, first_height: u64) -> Option<usize> {
    anchor_height
        .checked_sub(first_height)
        .and_then(|delta| usize::try_from(delta).ok())
}

fn verify_work_extension(
    prev_work: &Work,
    next_height: u64,
    next_pow_kind: ProofKind,
    next_target: &Target,
    next_work: &Work,
) -> Result<(), CheckpointError> {
    let delta =
        block_work(next_height, next_pow_kind, next_target).map_err(CheckpointError::Verify)?;
    let expected = prev_work
        .checked_add(&delta)
        .map_err(CheckpointError::Verify)?;
    if next_work != &expected {
        return Err(CheckpointError::WorkMismatch);
    }
    Ok(())
}

fn verify_core_anchor_fields(
    anchor: &CheckpointAnchor,
    block_id: Digest,
    parent: Digest,
    target: &Target,
    accumulated_work: &Work,
) -> Result<(), CheckpointError> {
    if block_id != anchor.block_id() {
        return Err(CheckpointError::BlockIdMismatch);
    }
    if parent != anchor.parent() {
        return Err(CheckpointError::ParentMismatch);
    }
    if target != anchor.target() {
        return Err(CheckpointError::TargetMismatch);
    }
    if accumulated_work != anchor.accumulated_work() {
        return Err(CheckpointError::WorkMismatch);
    }
    Ok(())
}

/// Verify that a contiguous slice of PoW-verified [`Header`]s includes or immediately extends
/// `checkpoint`.
pub fn verify_headers_against_checkpoint(
    headers: &[Header],
    checkpoint: &Checkpoint,
) -> Result<CheckpointBinding, CheckpointError> {
    checkpoint.verify_proof()?;
    if headers.is_empty() {
        return Err(CheckpointError::EmptyHeaders);
    }
    if headers.len() > MAX_HEADERS_PER_PACK {
        return Err(CheckpointError::TooManyHeaders);
    }

    for pair in headers.windows(2) {
        let prev = &pair[0];
        let cur = &pair[1];
        if prev.height().checked_add(1) != Some(cur.height()) {
            return Err(CheckpointError::NonContiguousHeaders {
                prev: prev.height(),
                next: cur.height(),
            });
        }
        if cur.parent() != prev.block_id() {
            return Err(CheckpointError::ParentMismatch);
        }
        if check_epoch_counter_link(prev.epoch_counter(), cur.epoch_counter()).is_err() {
            return Err(CheckpointError::EpochCounterMismatch);
        }
        verify_work_extension(
            prev.accumulated_work(),
            cur.height(),
            cur.pow_kind(),
            cur.target(),
            cur.accumulated_work(),
        )?;
    }

    let (Some(first), Some(last)) = (headers.first(), headers.last()) else {
        return Err(CheckpointError::EmptyHeaders);
    };
    let anchor = checkpoint.anchor();
    let kind = classify_binding_range(anchor.height(), first.height(), last.height()).ok_or(
        CheckpointError::DiscontinuousRange {
            checkpoint_height: anchor.height(),
            first_height: first.height(),
            last_height: last.height(),
        },
    )?;

    match kind {
        CheckpointBindingKind::Included => {
            let idx = checked_offset(anchor.height(), first.height()).ok_or(
                CheckpointError::DiscontinuousRange {
                    checkpoint_height: anchor.height(),
                    first_height: first.height(),
                    last_height: last.height(),
                },
            )?;
            let h = headers
                .get(idx)
                .ok_or(CheckpointError::DiscontinuousRange {
                    checkpoint_height: anchor.height(),
                    first_height: first.height(),
                    last_height: last.height(),
                })?;
            verify_core_anchor_fields(
                anchor,
                h.block_id(),
                h.parent(),
                h.target(),
                h.accumulated_work(),
            )?;
            if h.timestamp() != anchor.timestamp() {
                return Err(CheckpointError::TimestampMismatch);
            }
            if h.epoch_counter() != anchor.epoch_counter() {
                return Err(CheckpointError::EpochCounterMismatch);
            }
        }
        CheckpointBindingKind::Extended => {
            if first.parent() != anchor.block_id() {
                return Err(CheckpointError::ParentMismatch);
            }
            if check_epoch_counter_link(anchor.epoch_counter(), first.epoch_counter()).is_err() {
                return Err(CheckpointError::EpochCounterMismatch);
            }
            verify_work_extension(
                anchor.accumulated_work(),
                first.height(),
                first.pow_kind(),
                first.target(),
                first.accumulated_work(),
            )?;
        }
    }

    let anchor_work_lb = match kind {
        CheckpointBindingKind::Extended => Some((
            anchor.height(),
            checkpoint_block_work_lower_bound(anchor.height(), anchor.target())
                .map_err(CheckpointError::Verify)?,
        )),
        CheckpointBindingKind::Included => None,
    };
    let seq_refs: Vec<SequenceHeaderRef<'_>> = headers
        .iter()
        .map(|h| SequenceHeaderRef {
            height: h.height(),
            timestamp: h.timestamp(),
            epoch_counter: h.epoch_counter(),
            pow_kind: h.pow_kind(),
            target: h.target(),
        })
        .collect();
    check_sequence_consensus(
        &[],
        &seq_refs,
        anchor_work_lb.as_ref().map(|(h, w)| (*h, w)),
    )
    .map_err(CheckpointError::Verify)?;

    Ok(CheckpointBinding {
        kind,
        first_height: first.height(),
        last_height: last.height(),
        tip_block_id: last.block_id(),
        tip_accumulated_work: last.accumulated_work().clone(),
    })
}

fn verify_pack_against_checkpoint_inner(
    pack_bytes: &[u8],
    checkpoint: &Checkpoint,
    now_unix_secs: Option<u64>,
) -> Result<(Vec<Header>, CheckpointBinding), CheckpointError> {
    checkpoint.verify_proof()?;
    check_npk1_envelope(pack_bytes).map_err(|err| match err {
        PackEnvelopeError::PackTooLarge => CheckpointError::PackTooLarge,
        PackEnvelopeError::EmptyPack => CheckpointError::EmptyHeaders,
        PackEnvelopeError::TooManyHeaders => CheckpointError::TooManyHeaders,
    })?;

    let split = pow_split_header_pack(pack_bytes, MAX_PROOF_PACK_BYTES, MAX_HEADERS_PER_PACK)
        .map_err(CheckpointError::Verify)?;
    let _ = check_split_pack_against_checkpoint(&split, checkpoint)?;
    if let Some(now) = now_unix_secs {
        for entry in &split.entries {
            check_timestamp_not_in_future(entry.timestamp, now).map_err(CheckpointError::Verify)?;
        }
    }

    let headers = pow_verify_header_pack(pack_bytes, None).map_err(CheckpointError::Verify)?;
    let binding = verify_headers_against_checkpoint(&headers, checkpoint)?;
    Ok((headers, binding))
}

/// Verify an untrusted `NPK1` proof pack against `checkpoint`, rejecting envelope, range, and
/// core-anchor mismatches BEFORE executing STARK verification.
pub fn verify_pack_against_checkpoint(
    pack_bytes: &[u8],
    checkpoint: &Checkpoint,
) -> Result<(Vec<Header>, CheckpointBinding), CheckpointError> {
    verify_pack_against_checkpoint_inner(pack_bytes, checkpoint, None)
}

/// Same as [`verify_pack_against_checkpoint`], additionally enforcing the pre-STARK wall-clock
/// future-timestamp guard (`P0-1`) against `now_unix_secs`.
pub fn verify_pack_against_checkpoint_at(
    pack_bytes: &[u8],
    checkpoint: &Checkpoint,
    now_unix_secs: u64,
) -> Result<(Vec<Header>, CheckpointBinding), CheckpointError> {
    verify_pack_against_checkpoint_inner(pack_bytes, checkpoint, Some(now_unix_secs))
}

/// Verify a contiguous [`BlockFilter`] slice against `checkpoint`'s [`FilterAnchor`].
///
/// Trust boundary: filters at heights `<= checkpoint.anchor().height()` are cryptographically
/// authenticated against `filter_anchor.filter_header()` via BLAKE3 second-preimage resistance.
/// Filters strictly above `checkpoint.anchor().height()` only chain forward from that commitment
/// and still require cross-checking against PoW-verified headers or independent mirrors.
pub fn verify_filter_header_against_checkpoint(
    checkpoint: &Checkpoint,
    prev_filter_header: Option<FilterHeader>,
    filters: &[BlockFilter],
) -> Result<FilterHeader, CheckpointError> {
    checkpoint.verify_proof()?;
    let fa = checkpoint
        .anchor()
        .filter_anchor()
        .ok_or(CheckpointError::MissingFilterAnchor)?;

    if filters.is_empty() {
        return Err(CheckpointError::Filter(FilterError::EmptyBatch));
    }
    if filters.len() > MAX_FILTERS_PER_BATCH {
        return Err(CheckpointError::Filter(FilterError::TooManyFilters));
    }
    for pair in filters.windows(2) {
        let prev_h = pair[0].height();
        let next_h = pair[1].height();
        if prev_h.checked_add(1) != Some(next_h) {
            return Err(CheckpointError::Filter(FilterError::NonContiguousHeights {
                prev: prev_h,
                next: next_h,
            }));
        }
    }

    let (Some(first), Some(last)) = (filters.first(), filters.last()) else {
        return Err(CheckpointError::Filter(FilterError::EmptyBatch));
    };
    let anchor_h = checkpoint.anchor().height();
    let first_h = first.height();
    let last_h = last.height();

    let kind = classify_binding_range(anchor_h, first_h, last_h).ok_or(
        CheckpointError::DiscontinuousFilterRange {
            checkpoint_height: anchor_h,
            first_height: first_h,
            last_height: last_h,
        },
    )?;

    match kind {
        CheckpointBindingKind::Extended => {
            if prev_filter_header.is_some() {
                return Err(CheckpointError::UnexpectedPrevFilterHeader);
            }
            compute_filter_header_chain(fa.filter_header(), filters)
                .map_err(CheckpointError::Filter)
        }
        CheckpointBindingKind::Included => {
            if first_h < fa.first_height() {
                return Err(CheckpointError::FilterAnchorFirstHeightMismatch {
                    anchor_first_height: fa.first_height(),
                    batch_first_height: first_h,
                });
            }
            let prev = if first_h == fa.first_height() {
                if prev_filter_header.is_some() {
                    return Err(CheckpointError::InvalidFilterGenesisPrev);
                }
                FilterHeader::GENESIS_PREV
            } else {
                prev_filter_header.ok_or(CheckpointError::MissingPrevFilterHeader)?
            };

            let idx = checked_offset(anchor_h, first_h).ok_or(
                CheckpointError::DiscontinuousFilterRange {
                    checkpoint_height: anchor_h,
                    first_height: first_h,
                    last_height: last_h,
                },
            )?;
            let anchor_filter =
                filters
                    .get(idx)
                    .ok_or(CheckpointError::DiscontinuousFilterRange {
                        checkpoint_height: anchor_h,
                        first_height: first_h,
                        last_height: last_h,
                    })?;
            if anchor_filter.block_id() != checkpoint.anchor().block_id() {
                return Err(CheckpointError::FilterBlockIdMismatch { height: anchor_h });
            }

            let at_anchor = compute_filter_header_chain(prev, &filters[..=idx])
                .map_err(CheckpointError::Filter)?;
            if at_anchor != fa.filter_header() {
                return Err(CheckpointError::FilterHeaderMismatch {
                    expected: fa.filter_header(),
                    observed: at_anchor,
                });
            }

            if idx + 1 < filters.len() {
                compute_filter_header_chain(at_anchor, &filters[idx + 1..])
                    .map_err(CheckpointError::Filter)
            } else {
                Ok(at_anchor)
            }
        }
    }
}

/// Typed outcome of [`verify_filter_batch_for_checkpoint`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilterBatchBinding {
    NoFilterAnchor,
    HeaderOnlyIncluded,
    OutOfRange,
    UncheckedWithoutPrev,
    Included { end: FilterHeader },
    Extended { end: FilterHeader },
}

/// Single-owner checkpoint filter-batch verification policy shared by `reducer` (`prev = None`),
/// `nocket-proxy`, and `nocket-wasm` (`prev = Some(prev_filter_header)`).
pub fn verify_filter_batch_for_checkpoint(
    checkpoint: &Checkpoint,
    prev: Option<FilterHeader>,
    filters: &[BlockFilter],
) -> Result<FilterBatchBinding, CheckpointError> {
    checkpoint.verify_proof()?;

    if filters.is_empty() {
        return Err(CheckpointError::Filter(FilterError::EmptyBatch));
    }
    if filters.len() > MAX_FILTERS_PER_BATCH {
        return Err(CheckpointError::Filter(FilterError::TooManyFilters));
    }
    for pair in filters.windows(2) {
        let prev_h = pair[0].height();
        let next_h = pair[1].height();
        if prev_h.checked_add(1) != Some(next_h) {
            return Err(CheckpointError::Filter(FilterError::NonContiguousHeights {
                prev: prev_h,
                next: next_h,
            }));
        }
    }

    let (Some(first), Some(last)) = (filters.first(), filters.last()) else {
        return Err(CheckpointError::Filter(FilterError::EmptyBatch));
    };
    let anchor = checkpoint.anchor();
    let anchor_h = anchor.height();
    let first_h = first.height();
    let last_h = last.height();

    // Unconditionally check `anchor.height() - 1` against `anchor.parent()` for BOTH
    // filter-anchored and header-only checkpoints whenever present in this batch.
    if let Some(prev_h) = anchor_h.checked_sub(1) {
        if first_h <= prev_h && prev_h <= last_h {
            let idx = checked_offset(prev_h, first_h)
                .ok_or(CheckpointError::FilterBlockIdMismatch { height: prev_h })?;
            let prev_filter = filters
                .get(idx)
                .ok_or(CheckpointError::FilterBlockIdMismatch { height: prev_h })?;
            if prev_filter.block_id() != anchor.parent() {
                return Err(CheckpointError::FilterBlockIdMismatch { height: prev_h });
            }
        }
    }

    let Some(fa) = anchor.filter_anchor() else {
        if first_h <= anchor_h && anchor_h <= last_h {
            let idx = checked_offset(anchor_h, first_h)
                .ok_or(CheckpointError::FilterBlockIdMismatch { height: anchor_h })?;
            let anchor_filter = filters
                .get(idx)
                .ok_or(CheckpointError::FilterBlockIdMismatch { height: anchor_h })?;
            if anchor_filter.block_id() != anchor.block_id() {
                return Err(CheckpointError::FilterBlockIdMismatch { height: anchor_h });
            }
            return Ok(FilterBatchBinding::HeaderOnlyIncluded);
        }
        return Ok(FilterBatchBinding::NoFilterAnchor);
    };

    if prev == Some(FilterHeader::GENESIS_PREV) && first_h != fa.first_height() {
        return Err(CheckpointError::FilterAnchorFirstHeightMismatch {
            anchor_first_height: fa.first_height(),
            batch_first_height: first_h,
        });
    }

    match classify_binding_range(anchor_h, first_h, last_h) {
        Some(CheckpointBindingKind::Included) => {
            if first_h < fa.first_height() {
                return Err(CheckpointError::FilterAnchorFirstHeightMismatch {
                    anchor_first_height: fa.first_height(),
                    batch_first_height: first_h,
                });
            }
            if first_h == fa.first_height() {
                if let Some(p) = prev {
                    if p != FilterHeader::GENESIS_PREV {
                        return Err(CheckpointError::InvalidFilterGenesisPrev);
                    }
                }
                verify_filter_header_against_checkpoint(checkpoint, None, filters)
                    .map(|end| FilterBatchBinding::Included { end })
            } else {
                match prev {
                    Some(p) => {
                        verify_filter_header_against_checkpoint(checkpoint, Some(p), filters)
                            .map(|end| FilterBatchBinding::Included { end })
                    }
                    None => Ok(FilterBatchBinding::UncheckedWithoutPrev),
                }
            }
        }
        Some(CheckpointBindingKind::Extended) => {
            if let Some(p) = prev {
                if p != fa.filter_header() {
                    return Err(CheckpointError::FilterHeaderMismatch {
                        expected: fa.filter_header(),
                        observed: p,
                    });
                }
            }
            verify_filter_header_against_checkpoint(checkpoint, None, filters)
                .map(|end| FilterBatchBinding::Extended { end })
        }
        None => Ok(FilterBatchBinding::OutOfRange),
    }
}

/// Shared field-level cross-check of [`BlockDetails`] against a [`CheckpointAnchor`] across
/// `anchor.height() - 1`, all 6 consensus fields at `anchor.height()`, and `anchor.height() + 1`.
/// Returns `Err((height, field, expected_digest, observed_digest))` on any mismatch.
pub(crate) fn check_block_details_fields_against_anchor(
    anchor: &CheckpointAnchor,
    details: &BlockDetails,
) -> Result<(), (u64, &'static str, Digest, Digest)> {
    if details.height.checked_add(1) == Some(anchor.height()) {
        if details.block_id != anchor.parent() {
            return Err((
                details.height,
                "next_parent",
                anchor.parent(),
                details.block_id,
            ));
        }
    } else if details.height == anchor.height() {
        if details.block_id != anchor.block_id() {
            return Err((
                details.height,
                "block_id",
                anchor.block_id(),
                details.block_id,
            ));
        }
        if details.parent != anchor.parent() {
            return Err((
                details.height,
                "parent",
                anchor.block_id(),
                details.block_id,
            ));
        }
        if details.timestamp != anchor.timestamp() {
            return Err((
                details.height,
                "timestamp",
                anchor.block_id(),
                details.block_id,
            ));
        }
        if details.epoch_counter != anchor.epoch_counter() {
            return Err((
                details.height,
                "epoch_counter",
                anchor.block_id(),
                details.block_id,
            ));
        }
        if &details.target != anchor.target() {
            return Err((
                details.height,
                "target",
                anchor.block_id(),
                details.block_id,
            ));
        }
        if &details.accumulated_work != anchor.accumulated_work() {
            return Err((
                details.height,
                "accumulated_work",
                anchor.block_id(),
                details.block_id,
            ));
        }
    } else if anchor.height().checked_add(1) == Some(details.height)
        && details.parent != anchor.block_id()
    {
        return Err((
            details.height,
            "prev_block_id",
            anchor.block_id(),
            details.parent,
        ));
    }
    Ok(())
}

/// Single-owner cross-check of quorum-verified [`BlockDetails`] against a pinned [`Checkpoint`]
/// across all three exact/adjacent heights (`anchor.height() - 1`, all 6 consensus fields at
/// `anchor.height()`, and `anchor.height() + 1`).
pub fn verify_block_details_against_checkpoint(
    checkpoint: &Checkpoint,
    details: &BlockDetails,
) -> Result<(), CheckpointError> {
    checkpoint.verify_proof()?;
    check_block_details_fields_against_anchor(checkpoint.anchor(), details)
        .map_err(|(height, ..)| CheckpointError::HitBlockMismatch { height })
}
