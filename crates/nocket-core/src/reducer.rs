//! Pure `(KernelState, Event) -> (KernelState, Vec<Card>)` reducer state machine.
//!
//! Workspace Laws:
//! - `#![no_std] + alloc`, `#![forbid(unsafe_code)]`, `wasm32`-clean, zero I/O, zero URLs.
//! - Calls `nocket_pow::{verify_page, verify_header_pack}` and `block_work` privately.
//! - `watchlist` lives strictly on [`KernelState`] and never appears on [`Card::FetchFilters`].
//! - [`KernelState::on_save`] / [`KernelState::on_load`] (`NKS1`) persist raw untrusted proof bytes
//!   and re-verify every anchor header through `nocket_pow` on load.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use nocket_pow::work::block_work;
use nocket_pow::{
    concat_header_packs as pow_concat_header_packs, frame_single_entry_pack,
    pack_verified_pages as pow_pack_verified_pages, split_header_pack as pow_split_header_pack,
    verify_header_pack, verify_page, Digest, Header, ProofKind, SplitPackEntry, Target,
    VerifyError, Work,
};

use crate::filter::{
    decode_filter_batch, BlockFilter, FilterError, MAX_FILTERS_PER_BATCH, MAX_WATCHLIST_LEN,
};
use crate::quorum::{
    evaluate_header_quorum, quorum_balance, quorum_block_details, quorum_blocks, quorum_broadcast,
    quorum_filter_batches, quorum_tx_accepted, quorum_tx_block, quorum_tx_details,
    BroadcastSummary, Divergence, HeaderQuorumInner, KofN, KofNError, QuorumOutcome, QuorumValue,
    SkewPolicy, UpstreamFailure, UpstreamId, UpstreamReply, VerifiedHeaderView, MAX_UPSTREAMS,
};
use crate::rpc::{
    decode_rpc_reply, BalanceReply, BalanceSnapshot, BlockDetails, BlockDetailsReply, BlocksReply,
    BlocksSnapshot, Identity, MoldError, NoteName, ReadRpc, RpcKind, RpcReply, SchnorrPubkey,
    TxBlockRef, TxDetails, TxLookup, MAX_PAGE_TOKEN_BYTES,
};

/// Maximum concurrent in-flight requests tracked in [`KernelState`].
pub const MAX_IN_FLIGHT_REQUESTS: usize = 256;
/// Maximum concurrent in-flight `HeaderTip` rounds (bounds raw jammed page retention on `wasm32`).
pub const MAX_IN_FLIGHT_HEADER_TIPS: usize = 4;
/// Maximum concurrent in-flight `FilterSync` rounds (bounds decoded filter retention on `wasm32`).
pub const MAX_IN_FLIGHT_FILTER_SYNCS: usize = 4;
/// Maximum stored per-upstream pagination cursors (FIFO evicted).
pub const MAX_STORED_CURSORS: usize = 64;
/// Maximum verified headers cached in `KernelState` (lowest heights evicted; tip never evicted).
pub const MAX_CACHED_HEADERS: usize = 2_048;
/// Maximum verified headers accepted in a single `NPK1` pack.
pub const MAX_HEADERS_PER_PACK: usize = MAX_CACHED_HEADERS;
/// Maximum raw transaction payload bytes accepted on `Event::StartBroadcast` (1 MiB).
pub const MAX_RAW_TX_BYTES: usize = 1024 * 1024;
/// Maximum `NPK1` proof-pack size accepted on `Event::ProofPack` and `NKS1` (4 MiB).
pub const MAX_PROOF_PACK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw jammed v1 page size accepted on `Event::VerifiedPage` and `NKS1` (4 MiB).
pub const MAX_VERIFY_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total `NKS1` save-state size (5 MiB — strictly above config + max watchlist + 4 MiB pack).
pub const MAX_SAVE_BYTES: usize = 5 * 1024 * 1024;
/// Canonical magic header for `NKS1` kernel save blobs.
pub const NKS1_MAGIC: &[u8; 4] = b"NKS1";

const NPK1_MAGIC: &[u8; 4] = b"NPK1";
const ANCHOR_TAG_NONE: u8 = 0x00;
const ANCHOR_TAG_PAGE: u8 = 0x01;
const ANCHOR_TAG_PACK: u8 = 0x02;

/// Canonical `NPK1` proof-pack descriptor returned by [`pack_verified_pages`] and
/// [`concat_header_packs`].
///
/// Exposes canonical `NPK1` bytes plus scalar/digest metadata without leaking `Header` constructors
/// outside `nocket-core` (`TC-01`, `TC-02`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackedProofPack {
    pub bytes: Vec<u8>,
    pub first_height: u64,
    pub last_height: u64,
    pub count: u32,
    pub aipow_count: u32,
    pub zkpow_count: u32,
    pub tip_block_id: Digest,
}

/// Closed fail-closed error enum returned by [`pack_verified_pages`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackPagesError {
    EmptyInput,
    TooManyPages,
    PageTooLarge,
    PackTooLarge,
    Verify(VerifyError),
}

impl fmt::Display for PackPagesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "at least one block page is required to build a pack"),
            Self::TooManyPages => write!(
                f,
                "page count exceeds MAX_HEADERS_PER_PACK ({MAX_HEADERS_PER_PACK})"
            ),
            Self::PageTooLarge => write!(
                f,
                "page exceeds MAX_VERIFY_PAGE_BYTES ({MAX_VERIFY_PAGE_BYTES} bytes)"
            ),
            Self::PackTooLarge => write!(
                f,
                "encoded NPK1 pack exceeds MAX_PROOF_PACK_BYTES ({MAX_PROOF_PACK_BYTES} bytes)"
            ),
            Self::Verify(err) => write!(f, "page verification failed: {err}"),
        }
    }
}

impl core::error::Error for PackPagesError {}

/// Verify consecutive raw jammed v1 pages and encode them into one canonical `NPK1` proof pack
/// guaranteed to satisfy `MAX_HEADERS_PER_PACK`, `MAX_VERIFY_PAGE_BYTES`, and `MAX_PROOF_PACK_BYTES`.
pub fn pack_verified_pages(pages: &[&[u8]]) -> Result<PackedProofPack, PackPagesError> {
    pack_verified_pages_with_limit(pages, MAX_PROOF_PACK_BYTES)
}

fn pack_verified_pages_with_limit(
    pages: &[&[u8]],
    max_pack_bytes: usize,
) -> Result<PackedProofPack, PackPagesError> {
    if pages.is_empty() {
        return Err(PackPagesError::EmptyInput);
    }
    if pages.len() > MAX_HEADERS_PER_PACK {
        return Err(PackPagesError::TooManyPages);
    }
    for page in pages {
        if page.len() > MAX_VERIFY_PAGE_BYTES {
            return Err(PackPagesError::PageTooLarge);
        }
    }

    let (bytes, headers) =
        pow_pack_verified_pages(pages, max_pack_bytes).map_err(|err| match err {
            VerifyError::PackExceedsLimit => PackPagesError::PackTooLarge,
            other => PackPagesError::Verify(other),
        })?;
    if bytes.len() > max_pack_bytes {
        return Err(PackPagesError::PackTooLarge);
    }
    let count = u32::try_from(headers.len()).map_err(|_| PackPagesError::TooManyPages)?;
    let (Some(first), Some(last)) = (headers.first(), headers.last()) else {
        return Err(PackPagesError::EmptyInput);
    };
    let mut aipow_count = 0u32;
    let mut zkpow_count = 0u32;
    for h in &headers {
        match h.pow_kind() {
            ProofKind::AiPow => aipow_count = aipow_count.saturating_add(1),
            ProofKind::ZkPow => zkpow_count = zkpow_count.saturating_add(1),
        }
    }

    Ok(PackedProofPack {
        bytes,
        first_height: first.height(),
        last_height: last.height(),
        count,
        aipow_count,
        zkpow_count,
        tip_block_id: last.block_id(),
    })
}

/// Concatenate already-verified consecutive `NPK1` proof packs into one canonical `NPK1` pack
/// guaranteed to satisfy `MAX_HEADERS_PER_PACK` and `MAX_PROOF_PACK_BYTES` (framing + continuity
/// checks only; zero STARK re-verifications).
pub fn concat_header_packs(packs: &[&[u8]]) -> Result<PackedProofPack, PackPagesError> {
    if packs.is_empty() {
        return Err(PackPagesError::EmptyInput);
    }
    if packs.len() > MAX_HEADERS_PER_PACK {
        return Err(PackPagesError::TooManyPages);
    }
    for pack in packs {
        if pack.len() > MAX_PROOF_PACK_BYTES {
            return Err(PackPagesError::PackTooLarge);
        }
    }
    let spliced = pow_concat_header_packs(packs, MAX_PROOF_PACK_BYTES, MAX_HEADERS_PER_PACK)
        .map_err(|err| match err {
            VerifyError::PackExceedsLimit => PackPagesError::PackTooLarge,
            other => PackPagesError::Verify(other),
        })?;
    Ok(PackedProofPack {
        bytes: spliced.bytes,
        first_height: spliced.first_height,
        last_height: spliced.last_height,
        count: spliced.count,
        aipow_count: spliced.aipow_count,
        zkpow_count: spliced.zkpow_count,
        tip_block_id: spliced.tip_block_id,
    })
}

/// Closed fail-closed error enum returned by [`KernelState::plan_pack_verification`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackPlanError {
    Verify(VerifyError),
    Reducer(ReducerError),
}

/// Untrusted per-block descriptor inside a continuity-checked [`PackVerifyPlan`] (`TC-01`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackPlanEntry {
    pub height: u64,
    pub block_id: Digest,
    pub parent: Digest,
    pub pow_kind: ProofKind,
}

/// Continuity-checked verification plan over an untrusted `NPK1` pack.
///
/// Validates outer envelope limits, `NPK1` framing, consecutive `parent`/`height`/`work` links,
/// and exact cache linkage against `KernelState::verified_headers` before any STARK verification
/// runs. Holds zero [`Header`] values (`TC-01`); callers MUST verify each entry `verify_from_index..`
/// via `Event::ProofPack` before trusting any block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackVerifyPlan {
    bytes: Vec<u8>,
    first_height: u64,
    last_height: u64,
    verify_from_index: usize,
    entries: Vec<PackPlanEntry>,
    spans: Vec<(usize, usize)>,
}

impl PackVerifyPlan {
    pub fn first_height(&self) -> u64 {
        self.first_height
    }

    pub fn last_height(&self) -> u64 {
        self.last_height
    }

    /// First entry index that requires cryptographic PoW verification (`< self.entries().len()`).
    pub fn verify_from_index(&self) -> usize {
        self.verify_from_index
    }

    pub fn entries(&self) -> &[PackPlanEntry] {
        &self.entries
    }

    /// Frame entry `index` into a canonical 1-block `NPK1` pack owned by `nocket-pow`.
    pub fn entry_pack(&self, index: usize) -> Result<Vec<u8>, VerifyError> {
        let Some(&(byte_start, byte_end)) = self.spans.get(index) else {
            return Err(VerifyError::InvalidPackFormat(
                "pack entry index out of range",
            ));
        };
        frame_single_entry_pack(&self.bytes, byte_start, byte_end)
    }
}

fn validate_pack_envelope(bytes: &[u8]) -> Result<(), ReducerError> {
    if bytes.len() > MAX_PROOF_PACK_BYTES {
        return Err(ReducerError::PayloadTooLarge);
    }
    if bytes.len() >= 8 && &bytes[0..4] == NPK1_MAGIC {
        let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let count_usize = usize::try_from(count).map_err(|_| ReducerError::TooManyPackHeaders)?;
        if count_usize > MAX_HEADERS_PER_PACK {
            return Err(ReducerError::TooManyPackHeaders);
        }
    }
    Ok(())
}

/// Caller-assigned unique identifier for an in-flight kernel request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RequestId(pub u64);

/// Monotonic kernel-assigned handle referencing stored per-upstream opaque pagination tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PageCursorId(pub u64);

/// Shell-reported transport/timeout failure (shells cannot spoof `Mold`/`Rpc`/`Verify`/`Filter`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TransportFailure {
    Transport,
    Timeout,
}

impl From<TransportFailure> for UpstreamFailure {
    fn from(f: TransportFailure) -> Self {
        match f {
            TransportFailure::Transport => Self::Transport,
            TransportFailure::Timeout => Self::Timeout,
        }
    }
}

/// Raw untrusted proof bytes retained strictly for `on_save` -> `on_load` re-verification.
#[derive(Clone, Debug, Eq, PartialEq)]
enum TipProofBytes {
    Page(Vec<u8>),
    Pack(Vec<u8>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BalanceCursor {
    selector: Identity,
    expected_height: u64,
    expected_block_id: Digest,
    last_note_name: NoteName,
    tokens: BTreeMap<UpstreamId, String>,
}

/// Stored per-upstream opaque pagination cursor (reusable across retries until FIFO eviction).
#[derive(Clone, Debug, Eq, PartialEq)]
enum StoredCursor {
    Balance(Box<BalanceCursor>),
    Blocks {
        last_height: u64,
        tokens: BTreeMap<UpstreamId, String>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CursorGuard {
    Balance {
        cursor: PageCursorId,
        expected_height: u64,
        expected_block_id: Digest,
        last_note_name: NoteName,
    },
    Blocks {
        cursor: PageCursorId,
        last_height: u64,
    },
}

/// Closed union of active in-flight rounds (ephemeral; omitted from `NKS1`).
#[derive(Clone, Debug, Eq, PartialEq)]
enum InFlight {
    HeaderTip {
        expected: Vec<UpstreamId>,
        replies: Vec<UpstreamReply<Header>>,
        raw_pages: BTreeMap<Digest, Vec<u8>>,
    },
    Query {
        cursor_guard: Option<Box<CursorGuard>>,
        expected: Vec<UpstreamId>,
        replies: QueryReplies,
    },
    Broadcast {
        expected: Vec<UpstreamId>,
        replies: Vec<UpstreamReply<()>>,
    },
    FilterSync {
        from_height: u64,
        to_height: u64,
        expected: Vec<UpstreamId>,
        replies: Vec<UpstreamReply<Vec<BlockFilter>>>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum QueryReplies {
    Balance {
        selector: Identity,
        replies: Vec<UpstreamReply<BalanceReply>>,
    },
    Blocks(Vec<UpstreamReply<BlocksReply>>),
    BlockDetails(Vec<UpstreamReply<BlockDetailsReply>>),
    TransactionBlock(Vec<UpstreamReply<TxLookup<TxBlockRef>>>),
    TransactionDetails(Vec<UpstreamReply<TxLookup<TxDetails>>>),
    TransactionAccepted(Vec<UpstreamReply<bool>>),
}

impl QueryReplies {
    const fn rpc_kind(&self) -> RpcKind {
        match self {
            Self::Balance { .. } => RpcKind::WalletGetBalance,
            Self::Blocks(_) => RpcKind::GetBlocks,
            Self::BlockDetails(_) => RpcKind::GetBlockDetails,
            Self::TransactionBlock(_) => RpcKind::GetTransactionBlock,
            Self::TransactionDetails(_) => RpcKind::GetTransactionDetails,
            Self::TransactionAccepted(_) => RpcKind::TransactionAccepted,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Balance { replies, .. } => replies.len(),
            Self::Blocks(r) => r.len(),
            Self::BlockDetails(r) => r.len(),
            Self::TransactionBlock(r) => r.len(),
            Self::TransactionDetails(r) => r.len(),
            Self::TransactionAccepted(r) => r.len(),
        }
    }

    fn has_replied(&self, upstream: UpstreamId) -> bool {
        match self {
            Self::Balance { replies, .. } => replies.iter().any(|r| r.upstream == upstream),
            Self::Blocks(r) => r.iter().any(|x| x.upstream == upstream),
            Self::BlockDetails(r) => r.iter().any(|x| x.upstream == upstream),
            Self::TransactionBlock(r) => r.iter().any(|x| x.upstream == upstream),
            Self::TransactionDetails(r) => r.iter().any(|x| x.upstream == upstream),
            Self::TransactionAccepted(r) => r.iter().any(|x| x.upstream == upstream),
        }
    }

    fn push_failure(&mut self, upstream: UpstreamId, failure: UpstreamFailure) {
        match self {
            Self::Balance { replies, .. } => replies.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
            Self::Blocks(r) => r.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
            Self::BlockDetails(r) => r.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
            Self::TransactionBlock(r) => r.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
            Self::TransactionDetails(r) => r.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
            Self::TransactionAccepted(r) => r.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
        }
    }
}

/// Pure kernel state — single subject of [`reduce`].
///
/// Cache invariant: `verified_headers` maps `height -> Header` exclusively from `nocket_pow::verify_*`
/// outputs (capped at [`MAX_CACHED_HEADERS`], never evicting the highest-work tip). Every adjacent
/// pair `(h, h + 1)` satisfies exact parent + `block_work` continuity, and `accumulated_work`
/// is strictly increasing with `height` across the entire map.
/// `active_requests`, `cursors`, and `next_cursor_id` are ephemeral and omitted by `on_save`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelState {
    // Persisted in NKS1:
    k_of_n: KofN,
    skew_policy: SkewPolicy,
    watchlist: Vec<Identity>,
    verified_headers: BTreeMap<u64, Header>,
    anchor_proof: Option<TipProofBytes>,
    // Ephemeral (not persisted in NKS1):
    active_requests: BTreeMap<RequestId, InFlight>,
    cursors: BTreeMap<PageCursorId, StoredCursor>,
    next_cursor_id: u64,
}

impl KernelState {
    /// Initialize a clean kernel state for a validated `k_of_n` policy and `skew_policy`.
    pub fn init(k_of_n: KofN, skew_policy: SkewPolicy) -> Self {
        Self {
            k_of_n,
            skew_policy,
            watchlist: Vec::new(),
            verified_headers: BTreeMap::new(),
            anchor_proof: None,
            active_requests: BTreeMap::new(),
            cursors: BTreeMap::new(),
            next_cursor_id: 1,
        }
    }

    pub const fn k_of_n(&self) -> &KofN {
        &self.k_of_n
    }

    pub const fn skew_policy(&self) -> SkewPolicy {
        self.skew_policy
    }

    pub fn watchlist(&self) -> &[Identity] {
        &self.watchlist
    }

    /// Peek the verified tip maximizing `(accumulated_work, height)` across `verified_headers`.
    pub fn verified_tip(&self) -> Option<&Header> {
        self.verified_headers.values().max_by(|a, b| {
            (a.accumulated_work(), a.height()).cmp(&(b.accumulated_work(), b.height()))
        })
    }

    pub fn verified_header(&self, height: u64) -> Option<&Header> {
        self.verified_headers.get(&height)
    }

    pub fn verified_header_count(&self) -> usize {
        self.verified_headers.len()
    }

    pub fn active_request_count(&self) -> usize {
        self.active_requests.len()
    }

    /// Validate `NPK1` envelope limits, framing, internal continuity, and exact linkage against
    /// `self.verified_headers` (0 STARK verifications), returning a [`PackVerifyPlan`] whose
    /// entries from `verify_from_index()` onward can be verified in parallel across workers.
    pub fn plan_pack_verification(
        &self,
        request_id: RequestId,
        bytes: Vec<u8>,
    ) -> Result<PackVerifyPlan, PackPlanError> {
        if self.active_requests.contains_key(&request_id) {
            return Err(PackPlanError::Reducer(ReducerError::DuplicateRequestId(
                request_id,
            )));
        }
        validate_pack_envelope(&bytes).map_err(PackPlanError::Reducer)?;

        let split = pow_split_header_pack(&bytes, MAX_PROOF_PACK_BYTES, MAX_HEADERS_PER_PACK)
            .map_err(PackPlanError::Verify)?;
        check_headers_against_cache(&self.verified_headers, &split.entries, true)
            .map_err(PackPlanError::Reducer)?;

        let verify_from_index = match self.verified_tip() {
            None => 0,
            Some(tip) => split
                .entries
                .iter()
                .position(|entry| entry.height > tip.height())
                .unwrap_or(0),
        };

        let mut entries = Vec::with_capacity(split.entries.len());
        let mut spans = Vec::with_capacity(split.entries.len());
        for entry in split.entries {
            spans.push((entry.byte_start, entry.byte_end));
            entries.push(PackPlanEntry {
                height: entry.height,
                block_id: entry.block_id,
                parent: entry.parent,
                pow_kind: entry.pow_kind,
            });
        }

        Ok(PackVerifyPlan {
            bytes,
            first_height: split.first_height,
            last_height: split.last_height,
            verify_from_index,
            entries,
            spans,
        })
    }

    /// Serialize kernel config, watchlist, and raw untrusted anchor proof bytes into `NKS1`.
    ///
    /// Never serializes trusted `Header` structs; [`KernelState::on_load`] re-verifies the
    /// saved proof bytes through `nocket_pow::verify_*`.
    pub fn on_save(&self) -> Result<Vec<u8>, SaveError> {
        let n = u16::try_from(self.k_of_n.n()).map_err(|_| SaveError::PayloadTooLarge)?;
        let k = u16::try_from(self.k_of_n.k()).map_err(|_| SaveError::PayloadTooLarge)?;
        let watchlist_len =
            u32::try_from(self.watchlist.len()).map_err(|_| SaveError::WatchlistTooLarge)?;

        let mut out = Vec::new();
        out.extend_from_slice(NKS1_MAGIC);
        out.extend_from_slice(&k.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        for &up in self.k_of_n.upstreams() {
            out.extend_from_slice(&up.0.to_le_bytes());
        }
        out.extend_from_slice(&self.skew_policy.max_height_skew.to_le_bytes());
        out.extend_from_slice(&watchlist_len.to_le_bytes());
        for item in &self.watchlist {
            out.push(item.tag());
            match item {
                Identity::FirstName(d) => out.extend_from_slice(&d.to_le_bytes()),
                Identity::LegacyPubkey(pk) => out.extend_from_slice(&pk.to_le_bytes()),
            }
        }
        match &self.anchor_proof {
            None => out.push(ANCHOR_TAG_NONE),
            Some(TipProofBytes::Page(bytes)) => {
                if bytes.is_empty() {
                    return Err(SaveError::EmptyAnchorPayload);
                }
                if bytes.len() > MAX_VERIFY_PAGE_BYTES {
                    return Err(SaveError::AnchorTooLarge);
                }
                let len = u32::try_from(bytes.len()).map_err(|_| SaveError::AnchorTooLarge)?;
                out.push(ANCHOR_TAG_PAGE);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes);
            }
            Some(TipProofBytes::Pack(bytes)) => {
                if bytes.is_empty() {
                    return Err(SaveError::EmptyAnchorPayload);
                }
                if bytes.len() > MAX_PROOF_PACK_BYTES {
                    return Err(SaveError::AnchorTooLarge);
                }
                let len = u32::try_from(bytes.len()).map_err(|_| SaveError::AnchorTooLarge)?;
                out.push(ANCHOR_TAG_PACK);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
        if out.len() > MAX_SAVE_BYTES {
            return Err(SaveError::PayloadTooLarge);
        }
        Ok(out)
    }

    /// Decode an untrusted `NKS1` save blob and re-verify any saved proof anchor via `nocket_pow`.
    pub fn on_load(bytes: &[u8]) -> Result<Self, SaveError> {
        if bytes.len() > MAX_SAVE_BYTES {
            return Err(SaveError::PayloadTooLarge);
        }
        let mut off = 0usize;
        let magic = take_slice(bytes, &mut off, 4)?;
        if magic != NKS1_MAGIC {
            return Err(SaveError::BadMagic);
        }

        let k = usize::from(take_u16(bytes, &mut off)?);
        let n = usize::from(take_u16(bytes, &mut off)?);
        if n > MAX_UPSTREAMS {
            return Err(SaveError::InvalidPolicy(KofNError::TooManyUpstreams));
        }
        let mut upstreams = Vec::with_capacity(n);
        for _ in 0..n {
            let id = UpstreamId(take_u16(bytes, &mut off)?);
            if let Some(&prev) = upstreams.last() {
                if id <= prev {
                    return Err(SaveError::InvalidUpstreamOrder);
                }
            }
            upstreams.push(id);
        }
        let k_of_n = KofN::new(k, upstreams).map_err(SaveError::InvalidPolicy)?;
        let max_height_skew = take_u64(bytes, &mut off)?;
        let skew_policy = SkewPolicy { max_height_skew };

        let watchlist_len_u32 = take_u32(bytes, &mut off)?;
        let watchlist_len =
            usize::try_from(watchlist_len_u32).map_err(|_| SaveError::WatchlistTooLarge)?;
        if watchlist_len > MAX_WATCHLIST_LEN {
            return Err(SaveError::WatchlistTooLarge);
        }
        let min_item_bytes = 1 + Identity::DIGEST_BYTES_LEN;
        let remaining = bytes.len().saturating_sub(off);
        if watchlist_len > remaining / min_item_bytes {
            return Err(SaveError::WatchlistExceedsPayload);
        }

        let mut watchlist = Vec::with_capacity(watchlist_len);
        for _ in 0..watchlist_len {
            let tag = take_u8(bytes, &mut off)?;
            let item = match tag {
                Identity::TAG_FIRST_NAME => {
                    let raw = take_slice(bytes, &mut off, Identity::DIGEST_BYTES_LEN)?;
                    let mut belts = [0u64; 5];
                    for (i, belt) in belts.iter_mut().enumerate() {
                        let chunk: [u8; 8] = raw[i * 8..i * 8 + 8]
                            .try_into()
                            .map_err(|_| SaveError::Truncated)?;
                        *belt = u64::from_le_bytes(chunk);
                    }
                    Identity::FirstName(
                        Digest::from_belts(belts).map_err(SaveError::InvalidDigest)?,
                    )
                }
                Identity::TAG_LEGACY_PUBKEY => {
                    let raw = take_slice(bytes, &mut off, SchnorrPubkey::LE_BYTES_LEN)?;
                    let arr: &[u8; SchnorrPubkey::LE_BYTES_LEN] =
                        raw.try_into().map_err(|_| SaveError::Truncated)?;
                    Identity::LegacyPubkey(
                        SchnorrPubkey::from_le_bytes(arr).map_err(SaveError::InvalidPubkey)?,
                    )
                }
                other => return Err(SaveError::UnknownWatchTag(other)),
            };
            if let Some(&prev) = watchlist.last() {
                if item <= prev {
                    return Err(SaveError::UnsortedOrDuplicateWatchItem);
                }
            }
            watchlist.push(item);
        }

        let anchor_tag = take_u8(bytes, &mut off)?;
        let mut verified_headers = BTreeMap::new();
        let anchor_proof = match anchor_tag {
            ANCHOR_TAG_NONE => None,
            ANCHOR_TAG_PAGE => {
                let len_u32 = take_u32(bytes, &mut off)?;
                let len = usize::try_from(len_u32).map_err(|_| SaveError::AnchorTooLarge)?;
                if len == 0 {
                    return Err(SaveError::EmptyAnchorPayload);
                }
                if len > MAX_VERIFY_PAGE_BYTES {
                    return Err(SaveError::AnchorTooLarge);
                }
                let page_bytes = take_slice(bytes, &mut off, len)?.to_vec();
                let header = verify_page(&page_bytes).map_err(SaveError::Verify)?;
                verified_headers.insert(header.height(), header);
                Some(TipProofBytes::Page(page_bytes))
            }
            ANCHOR_TAG_PACK => {
                let len_u32 = take_u32(bytes, &mut off)?;
                let len = usize::try_from(len_u32).map_err(|_| SaveError::AnchorTooLarge)?;
                if len == 0 {
                    return Err(SaveError::EmptyAnchorPayload);
                }
                if len > MAX_PROOF_PACK_BYTES {
                    return Err(SaveError::AnchorTooLarge);
                }
                let pack_bytes = take_slice(bytes, &mut off, len)?.to_vec();
                if pack_bytes.len() >= 8 && &pack_bytes[0..4] == NPK1_MAGIC {
                    let count = u32::from_le_bytes([
                        pack_bytes[4],
                        pack_bytes[5],
                        pack_bytes[6],
                        pack_bytes[7],
                    ]);
                    let count_usize =
                        usize::try_from(count).map_err(|_| SaveError::TooManyPackHeaders)?;
                    if count_usize > MAX_HEADERS_PER_PACK {
                        return Err(SaveError::TooManyPackHeaders);
                    }
                }
                let headers = verify_header_pack(&pack_bytes, None).map_err(SaveError::Verify)?;
                if headers.len() > MAX_HEADERS_PER_PACK {
                    return Err(SaveError::TooManyPackHeaders);
                }
                for h in headers {
                    verified_headers.insert(h.height(), h);
                }
                Some(TipProofBytes::Pack(pack_bytes))
            }
            other => return Err(SaveError::UnknownAnchorTag(other)),
        };

        if off != bytes.len() {
            return Err(SaveError::TrailingBytes);
        }

        Ok(Self {
            k_of_n,
            skew_policy,
            watchlist,
            verified_headers,
            anchor_proof,
            active_requests: BTreeMap::new(),
            cursors: BTreeMap::new(),
            next_cursor_id: 1,
        })
    }

    fn count_in_flight_header_tips(&self) -> usize {
        self.active_requests
            .values()
            .filter(|r| matches!(r, InFlight::HeaderTip { .. }))
            .count()
    }

    fn count_in_flight_filter_syncs(&self) -> usize {
        self.active_requests
            .values()
            .filter(|r| matches!(r, InFlight::FilterSync { .. }))
            .count()
    }

    fn insert_verified_headers(&mut self, headers: Vec<Header>) {
        for h in headers {
            self.verified_headers.insert(h.height(), h);
        }
        while self.verified_headers.len() > MAX_CACHED_HEADERS {
            let tip_height = self.verified_tip().map(Header::height);
            let victim = self
                .verified_headers
                .keys()
                .copied()
                .find(|&h| Some(h) != tip_height);
            match victim {
                Some(h) => {
                    self.verified_headers.remove(&h);
                }
                None => break,
            }
        }
    }

    fn mint_cursor(&mut self, cursor: StoredCursor) -> PageCursorId {
        let id = PageCursorId(self.next_cursor_id);
        self.next_cursor_id = self.next_cursor_id.saturating_add(1);
        if self.cursors.len() >= MAX_STORED_CURSORS {
            if let Some(oldest) = self.cursors.keys().next().copied() {
                self.cursors.remove(&oldest);
            }
        }
        self.cursors.insert(id, cursor);
        id
    }
}

/// Closed tagged union of events poked into [`reduce`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    SetWatchlist {
        entries: Vec<Identity>,
    },
    ProofPack {
        request_id: RequestId,
        bytes: Vec<u8>,
    },
    StartHeaderTip {
        request_id: RequestId,
    },
    VerifiedPage {
        request_id: RequestId,
        upstream: UpstreamId,
        bytes: Vec<u8>,
    },
    StartQuery {
        request_id: RequestId,
        query: ReadRpc<Option<PageCursorId>>,
    },
    StartBroadcast {
        request_id: RequestId,
        tx_id: Digest,
        raw_tx_bytes: Vec<u8>,
    },
    StartFilterSync {
        request_id: RequestId,
        from_height: u64,
        to_height: u64,
    },
    ProtoFrame {
        request_id: RequestId,
        upstream: UpstreamId,
        rpc: RpcKind,
        bytes: Vec<u8>,
    },
    UpstreamFailed {
        request_id: RequestId,
        upstream: UpstreamId,
        failure: TransportFailure,
    },
    FilterBatch {
        request_id: RequestId,
        upstream: UpstreamId,
        bytes: Vec<u8>,
    },
}

/// Resolved read-RPC quorum output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryResult {
    Balance {
        outcome: QuorumOutcome<BalanceSnapshot>,
        next_cursor: Option<PageCursorId>,
    },
    Blocks {
        outcome: QuorumOutcome<BlocksSnapshot>,
        next_cursor: Option<PageCursorId>,
    },
    BlockDetails(QuorumOutcome<BlockDetails>),
    TransactionBlock(QuorumOutcome<TxLookup<TxBlockRef>>),
    TransactionDetails(QuorumOutcome<TxLookup<TxDetails>>),
    TransactionAccepted(QuorumOutcome<bool>),
}

/// Fail-closed pagination cursor failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryFailure {
    UnknownCursor(PageCursorId),
    CursorKindMismatch(PageCursorId),
    CursorSelectorMismatch(PageCursorId),
    SnapshotCursorMismatch {
        cursor: PageCursorId,
        expected_height: u64,
        expected_block_id: Digest,
        observed_height: u64,
        observed_block_id: Digest,
    },
    CursorProgressViolation(PageCursorId),
}

/// Closed fail-closed error enum emitted on [`Card::EventRejected`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReducerError {
    WatchlistTooLarge,
    InvalidIdentity(MoldError),
    DuplicateRequestId(RequestId),
    TooManyInFlightRequests,
    UnknownRequestId(RequestId),
    UnexpectedEventForRequest(RequestId),
    UnexpectedUpstream {
        request_id: RequestId,
        upstream: UpstreamId,
    },
    DuplicateUpstreamReply {
        request_id: RequestId,
        upstream: UpstreamId,
    },
    RpcKindMismatch {
        request_id: RequestId,
        expected: RpcKind,
        observed: RpcKind,
    },
    InvalidFilterRange {
        from_height: u64,
        to_height: u64,
    },
    UnverifiedFilterHeight(u64),
    InvalidRawTxBytes,
    PayloadTooLarge,
    TooManyPackHeaders,
    DisconnectedProofPack,
    HeaderConflictWithVerifiedCache {
        height: u64,
        cached: Digest,
        incoming: Digest,
    },
}

/// Closed tagged union of pure effect/result cards emitted by [`reduce`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Card {
    CallRpc {
        request_id: RequestId,
        upstream: UpstreamId,
        call: ReadRpc<String>,
    },
    FetchTipPage {
        request_id: RequestId,
        upstream: UpstreamId,
    },
    /// Carries ONLY upstream and height range — `watchlist` never appears on any card.
    FetchFilters {
        request_id: RequestId,
        upstream: UpstreamId,
        from_height: u64,
        to_height: u64,
    },
    Broadcast {
        request_id: RequestId,
        upstream: UpstreamId,
        tx_id: Digest,
        raw_tx_bytes: Vec<u8>,
    },
    QueryResolved {
        request_id: RequestId,
        result: QueryResult,
    },
    QueryFailed {
        request_id: RequestId,
        reason: QueryFailure,
    },
    HeaderTipResolved {
        request_id: RequestId,
        outcome: QuorumOutcome<Header>,
    },
    ProofPackVerified {
        request_id: RequestId,
        first_height: u64,
        last_height: u64,
        tip: Header,
    },
    ProofPackRejected {
        request_id: RequestId,
        error: VerifyError,
    },
    BroadcastResolved {
        request_id: RequestId,
        summary: BroadcastSummary,
    },
    FilterScanResolved {
        request_id: RequestId,
        from_height: u64,
        to_height: u64,
        outcome: QuorumOutcome<Vec<u64>>,
    },
    EventRejected {
        request_id: Option<RequestId>,
        reason: ReducerError,
    },
}

/// Closed fail-closed error enum for [`KernelState::on_save`] and [`KernelState::on_load`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SaveError {
    PayloadTooLarge,
    Truncated,
    BadMagic,
    TrailingBytes,
    InvalidUpstreamOrder,
    InvalidPolicy(KofNError),
    WatchlistTooLarge,
    WatchlistExceedsPayload,
    UnknownWatchTag(u8),
    UnsortedOrDuplicateWatchItem,
    InvalidDigest(VerifyError),
    InvalidPubkey(MoldError),
    UnknownAnchorTag(u8),
    EmptyAnchorPayload,
    AnchorTooLarge,
    TooManyPackHeaders,
    Verify(VerifyError),
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "NKS1 save payload exceeds MAX_SAVE_BYTES"),
            Self::Truncated => write!(f, "NKS1 save payload truncated"),
            Self::BadMagic => write!(f, "NKS1 magic mismatch"),
            Self::TrailingBytes => write!(f, "trailing bytes after NKS1 payload"),
            Self::InvalidUpstreamOrder => write!(f, "NKS1 upstream IDs must be strictly ascending"),
            Self::InvalidPolicy(e) => write!(f, "invalid NKS1 KofN policy: {e}"),
            Self::WatchlistTooLarge => write!(f, "NKS1 watchlist exceeds MAX_WATCHLIST_LEN"),
            Self::WatchlistExceedsPayload => {
                write!(f, "NKS1 watchlist count exceeds remaining payload")
            }
            Self::UnknownWatchTag(t) => write!(f, "unknown NKS1 identity tag: {t:#x}"),
            Self::UnsortedOrDuplicateWatchItem => {
                write!(
                    f,
                    "NKS1 watchlist entries must be strictly ascending and unique"
                )
            }
            Self::InvalidDigest(e) => write!(f, "invalid NKS1 digest: {e}"),
            Self::InvalidPubkey(e) => write!(f, "invalid NKS1 pubkey: {e}"),
            Self::UnknownAnchorTag(t) => write!(f, "unknown NKS1 anchor tag: {t:#x}"),
            Self::EmptyAnchorPayload => write!(f, "NKS1 anchor payload must be non-empty"),
            Self::AnchorTooLarge => write!(f, "NKS1 anchor payload exceeds ceiling"),
            Self::TooManyPackHeaders => write!(f, "NKS1 anchor pack exceeds MAX_HEADERS_PER_PACK"),
            Self::Verify(e) => write!(f, "NKS1 anchor PoW re-verification failed: {e}"),
        }
    }
}

impl core::error::Error for SaveError {}

/// Crate-private read-only header view used by [`check_headers_against_cache`] and
/// [`resolve_header_tip_round`] so unit tests can exercise cryptographically unforgeable PoW
/// conflicts against the exact production logic without adding any fake `Header` constructor.
trait CacheHeaderView: VerifiedHeaderView {
    fn target(&self) -> &Target;
    fn pow_kind(&self) -> ProofKind;
}

impl CacheHeaderView for Header {
    fn target(&self) -> &Target {
        Header::target(self)
    }

    fn pow_kind(&self) -> ProofKind {
        Header::pow_kind(self)
    }
}

impl VerifiedHeaderView for SplitPackEntry {
    fn height(&self) -> u64 {
        self.height
    }

    fn block_id(&self) -> Digest {
        self.block_id
    }

    fn parent(&self) -> Digest {
        self.parent
    }

    fn accumulated_work(&self) -> &Work {
        &self.accumulated_work
    }
}

impl CacheHeaderView for SplitPackEntry {
    fn target(&self) -> &Target {
        &self.target
    }

    fn pow_kind(&self) -> ProofKind {
        self.pow_kind
    }
}

fn verify_exact_link<P: CacheHeaderView, Q: CacheHeaderView>(prev: &P, cur: &Q) -> bool {
    if cur.parent() != prev.block_id() {
        return false;
    }
    if prev.height().checked_add(1) != Some(cur.height()) {
        return false;
    }
    let delta = match block_work(cur.height(), cur.pow_kind(), cur.target()) {
        Ok(d) => d,
        Err(_) => return false,
    };
    prev.accumulated_work()
        .checked_add(&delta)
        .is_ok_and(|expected| expected == *cur.accumulated_work())
}

/// Exact production cache-consistency validator called by `Event::ProofPack`
/// (`require_connected = true`), `KernelState::plan_pack_verification` (`require_connected = true`),
/// and `HeaderTip` commit (`require_connected = false`).
fn check_headers_against_cache<C: CacheHeaderView, I: CacheHeaderView>(
    cache: &BTreeMap<u64, C>,
    incoming: &[I],
    require_connected: bool,
) -> Result<(), ReducerError> {
    let mut connected = false;

    for h in incoming {
        let height = h.height();
        if let Some(cached) = cache.get(&height) {
            if cached.block_id() != h.block_id() {
                return Err(ReducerError::HeaderConflictWithVerifiedCache {
                    height,
                    cached: cached.block_id(),
                    incoming: h.block_id(),
                });
            }
            connected = true;
        }

        if let Some((&prev_h, prev)) = cache.range(..height).next_back() {
            if prev_h.checked_add(1) == Some(height) {
                if !verify_exact_link(prev, h) {
                    return Err(ReducerError::HeaderConflictWithVerifiedCache {
                        height,
                        cached: prev.block_id(),
                        incoming: h.block_id(),
                    });
                }
                connected = true;
            } else if prev.accumulated_work() >= h.accumulated_work() {
                return Err(ReducerError::HeaderConflictWithVerifiedCache {
                    height,
                    cached: prev.block_id(),
                    incoming: h.block_id(),
                });
            }
        }

        if let Some((&next_h, next)) = cache
            .range((Bound::Excluded(height), Bound::Unbounded))
            .next()
        {
            if height.checked_add(1) == Some(next_h) {
                if !verify_exact_link(h, next) {
                    return Err(ReducerError::HeaderConflictWithVerifiedCache {
                        height: next_h,
                        cached: next.block_id(),
                        incoming: h.block_id(),
                    });
                }
                connected = true;
            } else if h.accumulated_work() >= next.accumulated_work() {
                return Err(ReducerError::HeaderConflictWithVerifiedCache {
                    height: next_h,
                    cached: next.block_id(),
                    incoming: h.block_id(),
                });
            }
        }
    }

    if require_connected && !cache.is_empty() && !connected {
        return Err(ReducerError::DisconnectedProofPack);
    }

    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum HeaderTipResolution<H> {
    Commit(QuorumValue<H>),
    CacheRejected(ReducerError),
    Conflict {
        height: u64,
        left: (UpstreamId, H),
        right: (UpstreamId, H),
    },
    HeightSkew(crate::quorum::HeightSkew),
    QuorumNotMet(crate::quorum::QuorumNotMet),
    InvalidInput(crate::quorum::QuorumInputError),
}

/// Exact production `HeaderTip` round resolver invoked on `VerifiedPage` / `UpstreamFailed` completion.
fn resolve_header_tip_round<H: CacheHeaderView + Clone + Eq>(
    cache: &BTreeMap<u64, H>,
    replies: &[UpstreamReply<H>],
    k_of_n: &KofN,
    skew: SkewPolicy,
) -> HeaderTipResolution<H> {
    match evaluate_header_quorum(replies, k_of_n, skew) {
        HeaderQuorumInner::Quorum(qv) => {
            if let Err(err) =
                check_headers_against_cache(cache, core::slice::from_ref(&qv.value), false)
            {
                return HeaderTipResolution::CacheRejected(err);
            }
            HeaderTipResolution::Commit(qv)
        }
        HeaderQuorumInner::Conflict {
            height,
            left,
            right,
        } => HeaderTipResolution::Conflict {
            height,
            left,
            right,
        },
        HeaderQuorumInner::HeightSkew(s) => HeaderTipResolution::HeightSkew(s),
        HeaderQuorumInner::QuorumNotMet(nm) => HeaderTipResolution::QuorumNotMet(nm),
        HeaderQuorumInner::InvalidInput(e) => HeaderTipResolution::InvalidInput(e),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CompletedKind {
    HeaderTip,
    Query,
    Broadcast,
    FilterSync,
}

fn check_upstream_slot(
    request_id: RequestId,
    upstream: UpstreamId,
    expected: &[UpstreamId],
    already_replied: bool,
) -> Result<(), ReducerError> {
    if !expected.contains(&upstream) {
        return Err(ReducerError::UnexpectedUpstream {
            request_id,
            upstream,
        });
    }
    if already_replied {
        return Err(ReducerError::DuplicateUpstreamReply {
            request_id,
            upstream,
        });
    }
    Ok(())
}

/// Pure kernel reducer: `(state, event) -> (state, cards)`.
pub fn reduce(mut state: KernelState, event: Event) -> (KernelState, Vec<Card>) {
    match event {
        Event::SetWatchlist { entries } => {
            if entries.len() > MAX_WATCHLIST_LEN {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: None,
                        reason: ReducerError::WatchlistTooLarge,
                    }],
                );
            }
            for item in &entries {
                if let Err(err) = item.validate() {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: None,
                            reason: ReducerError::InvalidIdentity(err),
                        }],
                    );
                }
            }
            let mut sorted = entries;
            sorted.sort();
            sorted.dedup();
            state.watchlist = sorted;
            (state, Vec::new())
        }

        Event::ProofPack { request_id, bytes } => {
            if state.active_requests.contains_key(&request_id) {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason: ReducerError::DuplicateRequestId(request_id),
                    }],
                );
            }
            if let Err(reason) = validate_pack_envelope(&bytes) {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason,
                    }],
                );
            }

            let headers = match verify_header_pack(&bytes, None) {
                Ok(h) => h,
                Err(error) => {
                    return (state, vec![Card::ProofPackRejected { request_id, error }]);
                }
            };
            if headers.len() > MAX_HEADERS_PER_PACK {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason: ReducerError::TooManyPackHeaders,
                    }],
                );
            }
            if let Err(reason) =
                check_headers_against_cache(&state.verified_headers, &headers, true)
            {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason,
                    }],
                );
            }

            let first_height = headers[0].height();
            let last_header = headers[headers.len() - 1].clone();
            let last_height = last_header.height();
            let should_update_anchor = match state.verified_tip() {
                None => true,
                Some(prev) => {
                    (last_header.accumulated_work(), last_header.height())
                        > (prev.accumulated_work(), prev.height())
                }
            };
            state.insert_verified_headers(headers);
            if should_update_anchor {
                state.anchor_proof = Some(TipProofBytes::Pack(bytes));
            }
            (
                state,
                vec![Card::ProofPackVerified {
                    request_id,
                    first_height,
                    last_height,
                    tip: last_header,
                }],
            )
        }

        Event::StartHeaderTip { request_id } => {
            if let Some(reason) = check_async_occupancy(&state, request_id) {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason,
                    }],
                );
            }
            if state.count_in_flight_header_tips() >= MAX_IN_FLIGHT_HEADER_TIPS {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason: ReducerError::TooManyInFlightRequests,
                    }],
                );
            }
            let expected = state.k_of_n.upstreams().to_vec();
            let cards = expected
                .iter()
                .map(|&upstream| Card::FetchTipPage {
                    request_id,
                    upstream,
                })
                .collect();
            state.active_requests.insert(
                request_id,
                InFlight::HeaderTip {
                    expected,
                    replies: Vec::new(),
                    raw_pages: BTreeMap::new(),
                },
            );
            (state, cards)
        }

        Event::VerifiedPage {
            request_id,
            upstream,
            bytes,
        } => {
            if bytes.len() > MAX_VERIFY_PAGE_BYTES {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason: ReducerError::PayloadTooLarge,
                    }],
                );
            }
            let complete = match state.active_requests.get_mut(&request_id) {
                None => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnknownRequestId(request_id),
                        }],
                    );
                }
                Some(InFlight::HeaderTip {
                    expected,
                    replies,
                    raw_pages,
                }) => {
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.iter().any(|r| r.upstream == upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    match verify_page(&bytes) {
                        Ok(header) => {
                            raw_pages.entry(header.block_id()).or_insert(bytes);
                            replies.push(UpstreamReply {
                                upstream,
                                outcome: Ok(header),
                            });
                        }
                        Err(err) => {
                            replies.push(UpstreamReply {
                                upstream,
                                outcome: Err(UpstreamFailure::Verify(err)),
                            });
                        }
                    }
                    replies.len() == expected.len()
                }
                Some(_) => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnexpectedEventForRequest(request_id),
                        }],
                    );
                }
            };
            if !complete {
                return (state, Vec::new());
            }
            finish_header_tip(state, request_id)
        }

        Event::StartQuery { request_id, query } => {
            if let Some(reason) = check_async_occupancy(&state, request_id) {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason,
                    }],
                );
            }
            if let ReadRpc::WalletGetBalance { selector, .. } = &query {
                if let Err(err) = selector.validate() {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::InvalidIdentity(err),
                        }],
                    );
                }
            }

            let (cursor_guard, expected, token_map): (
                Option<CursorGuard>,
                Vec<UpstreamId>,
                Option<BTreeMap<UpstreamId, String>>,
            ) = match &query {
                ReadRpc::WalletGetBalance {
                    selector,
                    page: Some(cid),
                    ..
                } => match state.cursors.get(cid) {
                    None => {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::UnknownCursor(*cid),
                            }],
                        );
                    }
                    Some(StoredCursor::Blocks { .. }) => {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::CursorKindMismatch(*cid),
                            }],
                        );
                    }
                    Some(StoredCursor::Balance(b)) => {
                        if &b.selector != selector {
                            return (
                                state,
                                vec![Card::QueryFailed {
                                    request_id,
                                    reason: QueryFailure::CursorSelectorMismatch(*cid),
                                }],
                            );
                        }
                        let upstreams: Vec<UpstreamId> = b.tokens.keys().copied().collect();
                        (
                            Some(CursorGuard::Balance {
                                cursor: *cid,
                                expected_height: b.expected_height,
                                expected_block_id: b.expected_block_id,
                                last_note_name: b.last_note_name,
                            }),
                            upstreams,
                            Some(b.tokens.clone()),
                        )
                    }
                },
                ReadRpc::GetBlocks {
                    page: Some(cid), ..
                } => match state.cursors.get(cid) {
                    None => {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::UnknownCursor(*cid),
                            }],
                        );
                    }
                    Some(StoredCursor::Balance(_)) => {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::CursorKindMismatch(*cid),
                            }],
                        );
                    }
                    Some(StoredCursor::Blocks {
                        last_height,
                        tokens,
                    }) => {
                        let upstreams: Vec<UpstreamId> = tokens.keys().copied().collect();
                        (
                            Some(CursorGuard::Blocks {
                                cursor: *cid,
                                last_height: *last_height,
                            }),
                            upstreams,
                            Some(tokens.clone()),
                        )
                    }
                },
                _ => (None, state.k_of_n.upstreams().to_vec(), None),
            };

            let replies = match &query {
                ReadRpc::WalletGetBalance { selector, .. } => QueryReplies::Balance {
                    selector: *selector,
                    replies: Vec::new(),
                },
                ReadRpc::GetBlocks { .. } => QueryReplies::Blocks(Vec::new()),
                ReadRpc::GetBlockDetails { .. } => QueryReplies::BlockDetails(Vec::new()),
                ReadRpc::GetTransactionBlock { .. } => QueryReplies::TransactionBlock(Vec::new()),
                ReadRpc::GetTransactionDetails { .. } => {
                    QueryReplies::TransactionDetails(Vec::new())
                }
                ReadRpc::TransactionAccepted { .. } => {
                    QueryReplies::TransactionAccepted(Vec::new())
                }
            };

            let mut cards = Vec::with_capacity(expected.len());
            for &upstream in &expected {
                let tok = token_map
                    .as_ref()
                    .and_then(|m| m.get(&upstream))
                    .cloned()
                    .unwrap_or_else(String::new);
                let call = match &query {
                    ReadRpc::WalletGetBalance {
                        selector,
                        limit,
                        max_bytes,
                        ..
                    } => ReadRpc::WalletGetBalance {
                        selector: *selector,
                        limit: *limit,
                        max_bytes: *max_bytes,
                        page: tok,
                    },
                    ReadRpc::GetBlocks {
                        limit, max_bytes, ..
                    } => ReadRpc::GetBlocks {
                        limit: *limit,
                        max_bytes: *max_bytes,
                        page: tok,
                    },
                    ReadRpc::GetBlockDetails { selector } => ReadRpc::GetBlockDetails {
                        selector: *selector,
                    },
                    ReadRpc::GetTransactionBlock { tx_id } => {
                        ReadRpc::GetTransactionBlock { tx_id: *tx_id }
                    }
                    ReadRpc::GetTransactionDetails { tx_id } => {
                        ReadRpc::GetTransactionDetails { tx_id: *tx_id }
                    }
                    ReadRpc::TransactionAccepted { tx_id } => {
                        ReadRpc::TransactionAccepted { tx_id: *tx_id }
                    }
                };
                cards.push(Card::CallRpc {
                    request_id,
                    upstream,
                    call,
                });
            }

            state.active_requests.insert(
                request_id,
                InFlight::Query {
                    cursor_guard: cursor_guard.map(Box::new),
                    expected,
                    replies,
                },
            );
            (state, cards)
        }

        Event::StartBroadcast {
            request_id,
            tx_id,
            raw_tx_bytes,
        } => {
            if let Some(reason) = check_async_occupancy(&state, request_id) {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason,
                    }],
                );
            }
            if raw_tx_bytes.is_empty() || raw_tx_bytes.len() > MAX_RAW_TX_BYTES {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason: ReducerError::InvalidRawTxBytes,
                    }],
                );
            }
            let expected = state.k_of_n.upstreams().to_vec();
            let cards = expected
                .iter()
                .map(|&upstream| Card::Broadcast {
                    request_id,
                    upstream,
                    tx_id,
                    raw_tx_bytes: raw_tx_bytes.clone(),
                })
                .collect();
            state.active_requests.insert(
                request_id,
                InFlight::Broadcast {
                    expected,
                    replies: Vec::new(),
                },
            );
            (state, cards)
        }

        Event::StartFilterSync {
            request_id,
            from_height,
            to_height,
        } => {
            if let Some(reason) = check_async_occupancy(&state, request_id) {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason,
                    }],
                );
            }
            if state.count_in_flight_filter_syncs() >= MAX_IN_FLIGHT_FILTER_SYNCS {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason: ReducerError::TooManyInFlightRequests,
                    }],
                );
            }
            if from_height > to_height || to_height - from_height >= MAX_FILTERS_PER_BATCH as u64 {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: Some(request_id),
                        reason: ReducerError::InvalidFilterRange {
                            from_height,
                            to_height,
                        },
                    }],
                );
            }
            for h in from_height..=to_height {
                if !state.verified_headers.contains_key(&h) {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnverifiedFilterHeight(h),
                        }],
                    );
                }
            }
            let expected = state.k_of_n.upstreams().to_vec();
            let cards = expected
                .iter()
                .map(|&upstream| Card::FetchFilters {
                    request_id,
                    upstream,
                    from_height,
                    to_height,
                })
                .collect();
            state.active_requests.insert(
                request_id,
                InFlight::FilterSync {
                    from_height,
                    to_height,
                    expected,
                    replies: Vec::new(),
                },
            );
            (state, cards)
        }

        Event::ProtoFrame {
            request_id,
            upstream,
            rpc,
            bytes,
        } => {
            let complete_kind = match state.active_requests.get_mut(&request_id) {
                None => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnknownRequestId(request_id),
                        }],
                    );
                }
                Some(InFlight::Query {
                    expected, replies, ..
                }) => {
                    let expected_rpc = replies.rpc_kind();
                    if rpc != expected_rpc {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason: ReducerError::RpcKindMismatch {
                                    request_id,
                                    expected: expected_rpc,
                                    observed: rpc,
                                },
                            }],
                        );
                    }
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.has_replied(upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    match decode_rpc_reply(rpc, &bytes) {
                        Err(mold_err) => {
                            replies.push_failure(upstream, UpstreamFailure::Mold(mold_err));
                        }
                        Ok(decoded) => push_decoded_query_reply(replies, upstream, decoded),
                    }
                    if replies.len() == expected.len() {
                        Some(CompletedKind::Query)
                    } else {
                        None
                    }
                }
                Some(InFlight::Broadcast { expected, replies }) => {
                    if rpc != RpcKind::WalletSendTransaction {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason: ReducerError::RpcKindMismatch {
                                    request_id,
                                    expected: RpcKind::WalletSendTransaction,
                                    observed: rpc,
                                },
                            }],
                        );
                    }
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.iter().any(|r| r.upstream == upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    let outcome = match decode_rpc_reply(RpcKind::WalletSendTransaction, &bytes) {
                        Err(mold_err) => Err(UpstreamFailure::Mold(mold_err)),
                        Ok(RpcReply::SendTransaction(Ok(()))) => Ok(()),
                        Ok(RpcReply::SendTransaction(Err(rpc_err))) => {
                            Err(UpstreamFailure::Rpc(rpc_err))
                        }
                        Ok(_) => Err(UpstreamFailure::Mold(MoldError::WireDecode)),
                    };
                    replies.push(UpstreamReply { upstream, outcome });
                    if replies.len() == expected.len() {
                        Some(CompletedKind::Broadcast)
                    } else {
                        None
                    }
                }
                Some(_) => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnexpectedEventForRequest(request_id),
                        }],
                    );
                }
            };

            match complete_kind {
                None => (state, Vec::new()),
                Some(CompletedKind::Query) => finish_query(state, request_id),
                Some(CompletedKind::Broadcast) => finish_broadcast(state, request_id),
                Some(CompletedKind::HeaderTip) => finish_header_tip(state, request_id),
                Some(CompletedKind::FilterSync) => finish_filter_sync(state, request_id),
            }
        }

        Event::UpstreamFailed {
            request_id,
            upstream,
            failure,
        } => {
            let uf = UpstreamFailure::from(failure);
            let done_kind: Option<CompletedKind> = match state.active_requests.get_mut(&request_id)
            {
                None => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnknownRequestId(request_id),
                        }],
                    );
                }
                Some(InFlight::HeaderTip {
                    expected, replies, ..
                }) => {
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.iter().any(|r| r.upstream == upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    replies.push(UpstreamReply {
                        upstream,
                        outcome: Err(uf),
                    });
                    if replies.len() == expected.len() {
                        Some(CompletedKind::HeaderTip)
                    } else {
                        None
                    }
                }
                Some(InFlight::Query {
                    expected, replies, ..
                }) => {
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.has_replied(upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    replies.push_failure(upstream, uf);
                    if replies.len() == expected.len() {
                        Some(CompletedKind::Query)
                    } else {
                        None
                    }
                }
                Some(InFlight::Broadcast { expected, replies }) => {
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.iter().any(|r| r.upstream == upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    replies.push(UpstreamReply {
                        upstream,
                        outcome: Err(uf),
                    });
                    if replies.len() == expected.len() {
                        Some(CompletedKind::Broadcast)
                    } else {
                        None
                    }
                }
                Some(InFlight::FilterSync {
                    expected, replies, ..
                }) => {
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.iter().any(|r| r.upstream == upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    replies.push(UpstreamReply {
                        upstream,
                        outcome: Err(uf),
                    });
                    if replies.len() == expected.len() {
                        Some(CompletedKind::FilterSync)
                    } else {
                        None
                    }
                }
            };

            match done_kind {
                None => (state, Vec::new()),
                Some(CompletedKind::HeaderTip) => finish_header_tip(state, request_id),
                Some(CompletedKind::Query) => finish_query(state, request_id),
                Some(CompletedKind::Broadcast) => finish_broadcast(state, request_id),
                Some(CompletedKind::FilterSync) => finish_filter_sync(state, request_id),
            }
        }

        Event::FilterBatch {
            request_id,
            upstream,
            bytes,
        } => {
            let (from_height, to_height) = match state.active_requests.get(&request_id) {
                None => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnknownRequestId(request_id),
                        }],
                    );
                }
                Some(InFlight::FilterSync {
                    from_height,
                    to_height,
                    expected,
                    replies,
                }) => {
                    if let Err(reason) = check_upstream_slot(
                        request_id,
                        upstream,
                        expected,
                        replies.iter().any(|r| r.upstream == upstream),
                    ) {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                    (*from_height, *to_height)
                }
                Some(_) => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::UnexpectedEventForRequest(request_id),
                        }],
                    );
                }
            };

            let validated = validate_filter_batch_for_range(
                &state.verified_headers,
                from_height,
                to_height,
                &bytes,
            );
            let complete = match state.active_requests.get_mut(&request_id) {
                Some(InFlight::FilterSync {
                    expected, replies, ..
                }) => {
                    replies.push(UpstreamReply {
                        upstream,
                        outcome: validated.map_err(UpstreamFailure::Filter),
                    });
                    replies.len() == expected.len()
                }
                _ => false,
            };

            if !complete {
                return (state, Vec::new());
            }
            finish_filter_sync(state, request_id)
        }
    }
}

fn check_async_occupancy(state: &KernelState, request_id: RequestId) -> Option<ReducerError> {
    if state.active_requests.contains_key(&request_id) {
        return Some(ReducerError::DuplicateRequestId(request_id));
    }
    if state.active_requests.len() >= MAX_IN_FLIGHT_REQUESTS {
        return Some(ReducerError::TooManyInFlightRequests);
    }
    None
}

fn push_decoded_query_reply(replies: &mut QueryReplies, upstream: UpstreamId, decoded: RpcReply) {
    match (replies, decoded) {
        (QueryReplies::Balance { replies, .. }, RpcReply::Balance(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (QueryReplies::Blocks(replies), RpcReply::Blocks(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (QueryReplies::BlockDetails(replies), RpcReply::BlockDetails(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (QueryReplies::TransactionBlock(replies), RpcReply::TransactionBlock(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (QueryReplies::TransactionDetails(replies), RpcReply::TransactionDetails(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (QueryReplies::TransactionAccepted(replies), RpcReply::TransactionAccepted(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (other, _) => {
            other.push_failure(upstream, UpstreamFailure::Mold(MoldError::WireDecode));
        }
    }
}

fn finish_header_tip(mut state: KernelState, request_id: RequestId) -> (KernelState, Vec<Card>) {
    // Always remove `request_id` on every terminal path (Quorum, Divergence/Skew/NotMet, CacheRejected).
    let (replies, mut raw_pages) = match state.active_requests.remove(&request_id) {
        Some(InFlight::HeaderTip {
            replies, raw_pages, ..
        }) => (replies, raw_pages),
        _ => return (state, Vec::new()),
    };

    match resolve_header_tip_round(
        &state.verified_headers,
        &replies,
        &state.k_of_n,
        state.skew_policy,
    ) {
        HeaderTipResolution::Commit(qv) => {
            let header = qv.value.clone();
            let should_update_anchor = match state.verified_tip() {
                None => true,
                Some(prev) => {
                    (header.accumulated_work(), header.height())
                        > (prev.accumulated_work(), prev.height())
                }
            };
            state.insert_verified_headers(vec![header.clone()]);
            if should_update_anchor {
                if let Some(page_bytes) = raw_pages.remove(&header.block_id()) {
                    state.anchor_proof = Some(TipProofBytes::Page(page_bytes));
                }
            }
            (
                state,
                vec![Card::HeaderTipResolved {
                    request_id,
                    outcome: QuorumOutcome::Quorum(qv),
                }],
            )
        }
        HeaderTipResolution::CacheRejected(reason) => (
            state,
            vec![Card::EventRejected {
                request_id: Some(request_id),
                reason,
            }],
        ),
        HeaderTipResolution::Conflict {
            height,
            left,
            right,
        } => (
            state,
            vec![Card::HeaderTipResolved {
                request_id,
                outcome: QuorumOutcome::Divergence(Box::new(
                    Divergence::ConflictingVerifiedHeader {
                        height,
                        left,
                        right,
                    },
                )),
            }],
        ),
        HeaderTipResolution::HeightSkew(s) => (
            state,
            vec![Card::HeaderTipResolved {
                request_id,
                outcome: QuorumOutcome::HeightSkew(s),
            }],
        ),
        HeaderTipResolution::QuorumNotMet(nm) => (
            state,
            vec![Card::HeaderTipResolved {
                request_id,
                outcome: QuorumOutcome::QuorumNotMet(nm),
            }],
        ),
        HeaderTipResolution::InvalidInput(e) => (
            state,
            vec![Card::HeaderTipResolved {
                request_id,
                outcome: QuorumOutcome::InvalidInput(e),
            }],
        ),
    }
}

fn finish_query(mut state: KernelState, request_id: RequestId) -> (KernelState, Vec<Card>) {
    let (cursor_guard, replies) = match state.active_requests.remove(&request_id) {
        Some(InFlight::Query {
            cursor_guard,
            replies,
            ..
        }) => (cursor_guard.map(|g| *g), replies),
        _ => return (state, Vec::new()),
    };

    match replies {
        QueryReplies::Balance { selector, replies } => {
            let outcome = quorum_balance(&replies, &state.k_of_n, state.skew_policy);
            if let QuorumOutcome::Quorum(ref qv) = outcome {
                if let Some(CursorGuard::Balance {
                    cursor: cid,
                    expected_height,
                    expected_block_id,
                    last_note_name,
                }) = cursor_guard
                {
                    if qv.value.height != expected_height || qv.value.block_id != expected_block_id
                    {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::SnapshotCursorMismatch {
                                    cursor: cid,
                                    expected_height,
                                    expected_block_id,
                                    observed_height: qv.value.height,
                                    observed_block_id: qv.value.block_id,
                                },
                            }],
                        );
                    }
                    let valid_progress = qv
                        .value
                        .notes
                        .first()
                        .is_some_and(|first| first.name > last_note_name);
                    if !valid_progress {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::CursorProgressViolation(cid),
                            }],
                        );
                    }
                }

                let next_cursor = maybe_mint_balance_cursor(&mut state, selector, qv);
                return (
                    state,
                    vec![Card::QueryResolved {
                        request_id,
                        result: QueryResult::Balance {
                            outcome,
                            next_cursor,
                        },
                    }],
                );
            }
            (
                state,
                vec![Card::QueryResolved {
                    request_id,
                    result: QueryResult::Balance {
                        outcome,
                        next_cursor: None,
                    },
                }],
            )
        }

        QueryReplies::Blocks(replies) => {
            let outcome = quorum_blocks(&replies, &state.k_of_n, state.skew_policy);
            if let QuorumOutcome::Quorum(ref qv) = outcome {
                if let Some(CursorGuard::Blocks {
                    cursor: cid,
                    last_height,
                }) = cursor_guard
                {
                    let valid_progress = qv
                        .value
                        .blocks
                        .first()
                        .is_some_and(|top| Some(top.height) == last_height.checked_sub(1));
                    if !valid_progress {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::CursorProgressViolation(cid),
                            }],
                        );
                    }
                }

                let next_cursor = maybe_mint_blocks_cursor(&mut state, &replies, qv);
                return (
                    state,
                    vec![Card::QueryResolved {
                        request_id,
                        result: QueryResult::Blocks {
                            outcome,
                            next_cursor,
                        },
                    }],
                );
            }
            (
                state,
                vec![Card::QueryResolved {
                    request_id,
                    result: QueryResult::Blocks {
                        outcome,
                        next_cursor: None,
                    },
                }],
            )
        }

        QueryReplies::BlockDetails(replies) => {
            let outcome = quorum_block_details(&replies, &state.k_of_n);
            (
                state,
                vec![Card::QueryResolved {
                    request_id,
                    result: QueryResult::BlockDetails(outcome),
                }],
            )
        }

        QueryReplies::TransactionBlock(replies) => {
            let outcome = quorum_tx_block(&replies, &state.k_of_n);
            (
                state,
                vec![Card::QueryResolved {
                    request_id,
                    result: QueryResult::TransactionBlock(outcome),
                }],
            )
        }

        QueryReplies::TransactionDetails(replies) => {
            let outcome = quorum_tx_details(&replies, &state.k_of_n);
            (
                state,
                vec![Card::QueryResolved {
                    request_id,
                    result: QueryResult::TransactionDetails(outcome),
                }],
            )
        }

        QueryReplies::TransactionAccepted(replies) => {
            let outcome = quorum_tx_accepted(&replies, &state.k_of_n);
            (
                state,
                vec![Card::QueryResolved {
                    request_id,
                    result: QueryResult::TransactionAccepted(outcome),
                }],
            )
        }
    }
}

fn maybe_mint_balance_cursor(
    state: &mut KernelState,
    selector: Identity,
    qv: &QuorumValue<BalanceSnapshot>,
) -> Option<PageCursorId> {
    let last_note_name = qv.value.notes.last()?.name;
    let mut tokens = BTreeMap::new();
    for &up in &qv.agreeing {
        let tok = qv.next_page_tokens.get(&up)?;
        if tok.is_empty() || tok.len() > MAX_PAGE_TOKEN_BYTES {
            return None;
        }
        tokens.insert(up, tok.clone());
    }
    if tokens.len() < state.k_of_n.k() {
        return None;
    }
    Some(
        state.mint_cursor(StoredCursor::Balance(Box::new(BalanceCursor {
            selector,
            expected_height: qv.value.height,
            expected_block_id: qv.value.block_id,
            last_note_name,
            tokens,
        }))),
    )
}

fn maybe_mint_blocks_cursor(
    state: &mut KernelState,
    raw_replies: &[UpstreamReply<BlocksReply>],
    qv: &QuorumValue<BlocksSnapshot>,
) -> Option<PageCursorId> {
    let agreed_floor = qv.value.blocks.last()?.height;
    let mut tokens = BTreeMap::new();
    for &up in &qv.agreeing {
        // Require every agreeing upstream's original lowest block height to match `agreed_floor`
        // (cursor-aligned — prevents misaligned tip-skew tokens from firing false Divergence on Page 2).
        let raw_floor = raw_replies
            .iter()
            .find(|r| r.upstream == up)
            .and_then(|r| r.outcome.as_ref().ok())
            .and_then(|br| br.page.blocks.last())
            .map(|b| b.height)?;
        if raw_floor != agreed_floor {
            return None;
        }
        let tok = qv.next_page_tokens.get(&up)?;
        if tok.is_empty() || tok.len() > MAX_PAGE_TOKEN_BYTES {
            return None;
        }
        tokens.insert(up, tok.clone());
    }
    if tokens.len() < state.k_of_n.k() {
        return None;
    }
    Some(state.mint_cursor(StoredCursor::Blocks {
        last_height: agreed_floor,
        tokens,
    }))
}

fn finish_broadcast(mut state: KernelState, request_id: RequestId) -> (KernelState, Vec<Card>) {
    let replies = match state.active_requests.remove(&request_id) {
        Some(InFlight::Broadcast { replies, .. }) => replies,
        _ => return (state, Vec::new()),
    };
    let summary = match quorum_broadcast(&replies, &state.k_of_n) {
        Ok(s) => s,
        Err(_) => return (state, Vec::new()),
    };
    (
        state,
        vec![Card::BroadcastResolved {
            request_id,
            summary,
        }],
    )
}

fn validate_filter_batch_for_range(
    verified_headers: &BTreeMap<u64, Header>,
    from_height: u64,
    to_height: u64,
    bytes: &[u8],
) -> Result<Vec<BlockFilter>, FilterError> {
    let filters = decode_filter_batch(bytes)?;
    let observed_from = filters[0].height();
    let observed_to = filters[filters.len() - 1].height();
    if observed_from != from_height || observed_to != to_height {
        return Err(FilterError::RangeMismatch {
            expected_from: from_height,
            expected_to: to_height,
            observed_from,
            observed_to,
        });
    }
    for f in &filters {
        let cached = verified_headers
            .get(&f.height())
            .ok_or(FilterError::UnverifiedHeight(f.height()))?;
        if f.block_id() != cached.block_id() {
            return Err(FilterError::BlockIdMismatch {
                height: f.height(),
                expected: cached.block_id(),
                observed: f.block_id(),
            });
        }
    }
    Ok(filters)
}

fn finish_filter_sync(mut state: KernelState, request_id: RequestId) -> (KernelState, Vec<Card>) {
    let (from_height, to_height, replies) = match state.active_requests.remove(&request_id) {
        Some(InFlight::FilterSync {
            from_height,
            to_height,
            replies,
            ..
        }) => (from_height, to_height, replies),
        _ => return (state, Vec::new()),
    };

    let outcome = match quorum_filter_batches(&replies, &state.k_of_n) {
        QuorumOutcome::Quorum(qv) => {
            let mut matched_heights = Vec::new();
            for filter in &qv.value {
                match filter.matches_any(&state.watchlist) {
                    Ok(true) => matched_heights.push(filter.height()),
                    Ok(false) => {}
                    Err(err) => {
                        let required_k = state.k_of_n.k();
                        return (
                            state,
                            vec![Card::FilterScanResolved {
                                request_id,
                                from_height,
                                to_height,
                                outcome: QuorumOutcome::QuorumNotMet(crate::quorum::QuorumNotMet {
                                    required_k,
                                    ok_count: 0,
                                    failures: qv
                                        .agreeing
                                        .into_iter()
                                        .map(|id| (id, UpstreamFailure::Filter(err.clone())))
                                        .collect(),
                                    min_k_window_skew: None,
                                    incomparable_pagination: false,
                                }),
                            }],
                        );
                    }
                }
            }
            QuorumOutcome::Quorum(QuorumValue {
                value: matched_heights,
                agreeing: qv.agreeing,
                next_page_tokens: BTreeMap::new(),
                agreed_raw_page_bytes: None,
            })
        }
        QuorumOutcome::Divergence(d) => QuorumOutcome::Divergence(d),
        QuorumOutcome::HeightSkew(s) => QuorumOutcome::HeightSkew(s),
        QuorumOutcome::PropagationSkew(p) => QuorumOutcome::PropagationSkew(p),
        QuorumOutcome::QuorumNotMet(nm) => QuorumOutcome::QuorumNotMet(nm),
        QuorumOutcome::InvalidInput(e) => QuorumOutcome::InvalidInput(e),
    };

    (
        state,
        vec![Card::FilterScanResolved {
            request_id,
            from_height,
            to_height,
            outcome,
        }],
    )
}

fn take_slice<'a>(bytes: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8], SaveError> {
    let end = off
        .checked_add(len)
        .filter(|&e| e <= bytes.len())
        .ok_or(SaveError::Truncated)?;
    let slice = &bytes[*off..end];
    *off = end;
    Ok(slice)
}

fn take_u8(bytes: &[u8], off: &mut usize) -> Result<u8, SaveError> {
    Ok(take_slice(bytes, off, 1)?[0])
}

fn take_u16(bytes: &[u8], off: &mut usize) -> Result<u16, SaveError> {
    let s = take_slice(bytes, off, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn take_u32(bytes: &[u8], off: &mut usize) -> Result<u32, SaveError> {
    let s = take_slice(bytes, off, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn take_u64(bytes: &[u8], off: &mut usize) -> Result<u64, SaveError> {
    let s = take_slice(bytes, off, 8)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec;

    use nocket_pow::work::block_work;
    use nocket_pow::{BigNum, Digest, ProofKind, Target, Work};

    use super::{
        check_headers_against_cache, resolve_header_tip_round, CacheHeaderView,
        HeaderTipResolution, ReducerError,
    };
    use crate::quorum::{KofN, SkewPolicy, UpstreamId, UpstreamReply, VerifiedHeaderView};

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct StubCacheHeader {
        height: u64,
        block_id: Digest,
        parent: Digest,
        target: Target,
        work: Work,
        pow_kind: ProofKind,
    }

    impl VerifiedHeaderView for StubCacheHeader {
        fn height(&self) -> u64 {
            self.height
        }
        fn block_id(&self) -> Digest {
            self.block_id
        }
        fn parent(&self) -> Digest {
            self.parent
        }
        fn accumulated_work(&self) -> &Work {
            &self.work
        }
    }

    impl CacheHeaderView for StubCacheHeader {
        fn target(&self) -> &Target {
            &self.target
        }

        fn pow_kind(&self) -> ProofKind {
            self.pow_kind
        }
    }

    fn d(n: u64) -> Digest {
        match Digest::from_belts([n, 0, 0, 0, 0]) {
            Ok(v) => v,
            Err(_) => panic!("valid digest"),
        }
    }

    fn valid_target() -> Target {
        // 2^224 target (well below AI_POW_MAX_CONSENSUS_TARGET = 2^232 - 1).
        let mut raw = [0u8; 29];
        raw[28] = 0x01;
        match BigNum::from_le_bytes(&raw) {
            Ok(b) => Target::new(b),
            Err(_) => panic!("valid target"),
        }
    }

    fn work_u8(v: u8) -> Work {
        match BigNum::from_le_bytes(&[v]) {
            Ok(b) => Work::new(b),
            Err(_) => panic!("valid work"),
        }
    }

    #[test]
    fn check_headers_against_cache_refuses_disconnected_fake_work_conflict_and_non_monotonic() {
        let target = valid_target();
        let h500 = StubCacheHeader {
            height: 205_500,
            block_id: d(500),
            parent: d(499),
            target: target.clone(),
            work: work_u8(100),
            pow_kind: ProofKind::AiPow,
        };
        let mut cache = BTreeMap::new();
        cache.insert(205_500, h500.clone());

        // 1. Disconnected floating pack at 205_505 -> DisconnectedProofPack.
        let h505_floating = StubCacheHeader {
            height: 205_505,
            block_id: d(505),
            parent: d(504),
            target: target.clone(),
            work: work_u8(200),
            pow_kind: ProofKind::AiPow,
        };
        assert_eq!(
            check_headers_against_cache(&cache, &[h505_floating], true),
            Err(ReducerError::DisconnectedProofPack)
        );
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&205_500), Some(&h500));

        // 2. Adjacent 205_501 with matching parent but forged accumulated_work != prev + block_work.
        let expected_delta = match block_work(205_501, ProofKind::AiPow, &target) {
            Ok(delta) => delta,
            Err(_) => panic!("valid block_work"),
        };
        let exact_work = match h500.work.checked_add(&expected_delta) {
            Ok(w) => w,
            Err(_) => panic!("valid work sum"),
        };
        let forged_work = match exact_work.checked_add(&work_u8(1)) {
            Ok(w) => w,
            Err(_) => panic!("valid forged work"),
        };
        let h501_forged = StubCacheHeader {
            height: 205_501,
            block_id: d(501),
            parent: d(500),
            target: target.clone(),
            work: forged_work,
            pow_kind: ProofKind::AiPow,
        };
        assert_eq!(
            check_headers_against_cache(&cache, &[h501_forged], true),
            Err(ReducerError::HeaderConflictWithVerifiedCache {
                height: 205_501,
                cached: d(500),
                incoming: d(501),
            })
        );
        // Exact AiPow work passes!
        let h501_exact = StubCacheHeader {
            height: 205_501,
            block_id: d(501),
            parent: d(500),
            target: target.clone(),
            work: exact_work.clone(),
            pow_kind: ProofKind::AiPow,
        };
        assert_eq!(
            check_headers_against_cache(&cache, &[h501_exact], true),
            Ok(())
        );

        // 2b. ZkPow header at 205_501 accepts block_work(ZkPow) and rejects block_work(AiPow).
        let zk_delta = match block_work(205_501, ProofKind::ZkPow, &target) {
            Ok(delta) => delta,
            Err(_) => panic!("valid zk block_work"),
        };
        assert_ne!(zk_delta, expected_delta);
        let zk_exact_work = match h500.work.checked_add(&zk_delta) {
            Ok(w) => w,
            Err(_) => panic!("valid zk work sum"),
        };
        let h501_zk_wrong_delta = StubCacheHeader {
            height: 205_501,
            block_id: d(502),
            parent: d(500),
            target: target.clone(),
            work: exact_work,
            pow_kind: ProofKind::ZkPow,
        };
        assert_eq!(
            check_headers_against_cache(&cache, &[h501_zk_wrong_delta], true),
            Err(ReducerError::HeaderConflictWithVerifiedCache {
                height: 205_501,
                cached: d(500),
                incoming: d(502),
            })
        );
        let h501_zk_exact = StubCacheHeader {
            height: 205_501,
            block_id: d(502),
            parent: d(500),
            target: target.clone(),
            work: zk_exact_work,
            pow_kind: ProofKind::ZkPow,
        };
        assert_eq!(
            check_headers_against_cache(&cache, &[h501_zk_exact], true),
            Ok(())
        );

        // 3. Same-height conflict (block_id B vs cached A) refuses on BOTH ProofPack (true) and HeaderTip (false).
        let h500_conflict = StubCacheHeader {
            height: 205_500,
            block_id: d(999),
            parent: d(499),
            target: target.clone(),
            work: work_u8(100),
            pow_kind: ProofKind::AiPow,
        };
        for require_connected in [true, false] {
            assert_eq!(
                check_headers_against_cache(
                    &cache,
                    core::slice::from_ref(&h500_conflict),
                    require_connected
                ),
                Err(ReducerError::HeaderConflictWithVerifiedCache {
                    height: 205_500,
                    cached: d(500),
                    incoming: d(999),
                })
            );
            assert_eq!(cache.get(&205_500).map(|h| h.block_id), Some(d(500)));
        }

        // 4. Non-adjacent work monotonicity: height 205_505 with work <= 100 refuses even with require_connected = false.
        let h505_low_work = StubCacheHeader {
            height: 205_505,
            block_id: d(505),
            parent: d(504),
            target,
            work: work_u8(100),
            pow_kind: ProofKind::AiPow,
        };
        assert_eq!(
            check_headers_against_cache(&cache, &[h505_low_work], false),
            Err(ReducerError::HeaderConflictWithVerifiedCache {
                height: 205_505,
                cached: d(500),
                incoming: d(505),
            })
        );
    }

    #[test]
    fn resolve_header_tip_round_2_of_3_same_height_conflict_diverges_and_cache_conflict_rejects() {
        let target = valid_target();
        let policy = match KofN::new(2, vec![UpstreamId(0), UpstreamId(1), UpstreamId(2)]) {
            Ok(p) => p,
            Err(_) => panic!("valid KofN"),
        };
        let h_a = StubCacheHeader {
            height: 205_500,
            block_id: d(500),
            parent: d(499),
            target: target.clone(),
            work: work_u8(100),
            pow_kind: ProofKind::AiPow,
        };
        let h_b = StubCacheHeader {
            height: 205_500,
            block_id: d(777),
            parent: d(499),
            target,
            work: work_u8(100),
            pow_kind: ProofKind::AiPow,
        };

        // 2-of-3: two agreeing valid headers + 3rd conflicting same-height valid header -> Conflict (Divergence).
        let empty_cache: BTreeMap<u64, StubCacheHeader> = BTreeMap::new();
        let res = resolve_header_tip_round(
            &empty_cache,
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(h_a.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(h_a.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(2),
                    outcome: Ok(h_b.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert_eq!(
            res,
            HeaderTipResolution::Conflict {
                height: 205_500,
                left: (UpstreamId(0), h_a.clone()),
                right: (UpstreamId(2), h_b.clone()),
            }
        );

        // Cache already has h_a; 2-of-3 quorum on conflicting h_b -> CacheRejected, cache stays h_a.
        let mut cache = BTreeMap::new();
        cache.insert(205_500, h_a);
        let res_cached = resolve_header_tip_round(
            &cache,
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(h_b.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(h_b.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert_eq!(
            res_cached,
            HeaderTipResolution::CacheRejected(ReducerError::HeaderConflictWithVerifiedCache {
                height: 205_500,
                cached: d(500),
                incoming: d(777),
            })
        );
        assert_eq!(cache.get(&205_500).map(|h| h.block_id), Some(d(500)));
    }

    #[test]
    fn pack_verified_pages_error_matrix_and_pre_stark_size_boundary() {
        use super::{
            pack_verified_pages, pack_verified_pages_with_limit, PackPagesError, VerifyError,
            MAX_HEADERS_PER_PACK, MAX_VERIFY_PAGE_BYTES,
        };

        const MAINNET_206292_ZKPOW: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");

        // 1. Empty input -> EmptyInput.
        assert_eq!(pack_verified_pages(&[]), Err(PackPagesError::EmptyInput));

        // 2. Over MAX_HEADERS_PER_PACK -> TooManyPages before touching nocket-pow.
        let tiny: &[u8] = &[0u8];
        let too_many = vec![tiny; MAX_HEADERS_PER_PACK + 1];
        assert_eq!(
            pack_verified_pages(&too_many),
            Err(PackPagesError::TooManyPages)
        );

        // 3. Over MAX_VERIFY_PAGE_BYTES -> PageTooLarge before touching nocket-pow.
        let oversized = vec![0u8; MAX_VERIFY_PAGE_BYTES + 1];
        assert_eq!(
            pack_verified_pages(&[oversized.as_slice()]),
            Err(PackPagesError::PageTooLarge)
        );

        // 4. Valid ZkPow V5 (#206,292) succeeds and falsifies exact len - 1 vs len PackTooLarge boundary.
        let packed = match pack_verified_pages(&[MAINNET_206292_ZKPOW]) {
            Ok(p) => p,
            Err(e) => panic!("pack_verified_pages 206292 failed: {e}"),
        };
        assert_eq!(packed.first_height, 206_292);
        assert_eq!(packed.last_height, 206_292);
        assert_eq!(packed.count, 1);
        assert_eq!(packed.aipow_count, 0);
        assert_eq!(packed.zkpow_count, 1);
        assert_eq!(
            pack_verified_pages_with_limit(&[MAINNET_206292_ZKPOW], packed.bytes.len() - 1),
            Err(PackPagesError::PackTooLarge)
        );
        assert_eq!(
            pack_verified_pages_with_limit(&[MAINNET_206292_ZKPOW], packed.bytes.len()),
            Ok(packed.clone())
        );

        // 5. TC-08: STARK-failing #206,292 page returns Verify(MerkleVerificationFailed) at full
        //    ceiling and PackTooLarge (Pass 3 before Pass 4) when max_pack_bytes < encoded len.
        const ZKPOW_206292_STARK_MUTATION_OFFSET: usize = 1_000;
        let mut stark_failing_292 = MAINNET_206292_ZKPOW.to_vec();
        stark_failing_292[ZKPOW_206292_STARK_MUTATION_OFFSET] ^= 0x01;
        let stark_err = pack_verified_pages(&[&stark_failing_292]);
        assert!(
            matches!(
                stark_err,
                Err(PackPagesError::Verify(
                    VerifyError::ZkFriVerificationFailed
                        | VerifyError::MerkleVerificationFailed
                        | VerifyError::ZkDeepVerificationFailed
                        | VerifyError::ZkCompositionMismatch
                        | VerifyError::ZkLinkingMismatch
                ))
            ),
            "pinned mutation offset must reach STARK/FRI verification, got {stark_err:?}"
        );
        // Any limit strictly below the single-block encoded length (packed.bytes.len() / 2 is well
        // below even 1-byte jam-length variance) MUST fail in Pass 3 with PackTooLarge, not Verify.
        assert_eq!(
            pack_verified_pages_with_limit(&[&stark_failing_292], packed.bytes.len() / 2),
            Err(PackPagesError::PackTooLarge)
        );
    }

    #[test]
    fn plan_pack_verification_computes_verify_from_index_and_fails_closed() {
        use super::{
            concat_header_packs, pack_verified_pages, reduce, Event, KernelState, PackPlanError,
            ReducerError, RequestId, MAX_PROOF_PACK_BYTES,
        };

        const MAINNET_147499_ZKPOW: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_147499.jam");
        const MAINNET_206291_AIPOW: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206291.jam");
        const MAINNET_206292_ZKPOW: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_zkpow_206292.jam");
        const MAINNET_206293_AIPOW: &[u8] =
            include_bytes!("../../nocket-pow/tests/fixtures/mainnet_aipow_206293.jam");

        let p_v3 = pack_verified_pages(&[MAINNET_147499_ZKPOW])
            .ok()
            .unwrap_or_else(|| panic!("pack 147499"));
        let p_291 = pack_verified_pages(&[MAINNET_206291_AIPOW])
            .ok()
            .unwrap_or_else(|| panic!("pack 206291"));
        let p_292 = pack_verified_pages(&[MAINNET_206292_ZKPOW])
            .ok()
            .unwrap_or_else(|| panic!("pack 206292"));
        let p_293 = pack_verified_pages(&[MAINNET_206293_AIPOW])
            .ok()
            .unwrap_or_else(|| panic!("pack 206293"));
        let pack3 = concat_header_packs(&[&p_291.bytes, &p_292.bytes, &p_293.bytes])
            .ok()
            .unwrap_or_else(|| panic!("concat pack3"));

        let kofn = KofN::new(1, vec![UpstreamId(0)])
            .ok()
            .unwrap_or_else(|| panic!("kofn"));
        let empty = KernelState::init(kofn, SkewPolicy::default_policy());

        // 1. Cold start plans all 3 entries starting at index 0 and frames exact singletons.
        let cold_plan = empty
            .plan_pack_verification(RequestId(1), pack3.bytes.clone())
            .ok()
            .unwrap_or_else(|| panic!("cold plan"));
        assert_eq!(cold_plan.first_height(), 206_291);
        assert_eq!(cold_plan.last_height(), 206_293);
        assert_eq!(cold_plan.verify_from_index(), 0);
        assert_eq!(cold_plan.entries().len(), 3);
        assert_eq!(cold_plan.entry_pack(0), Ok(p_291.bytes.clone()));
        assert_eq!(cold_plan.entry_pack(1), Ok(p_292.bytes.clone()));
        assert_eq!(cold_plan.entry_pack(2), Ok(p_293.bytes.clone()));
        assert!(cold_plan.entry_pack(3).is_err());

        // 2. With #206,291 verified in cache, overlapping pack3 (#206,291..=#206,293) skips index 0.
        let (state_291, _) = reduce(
            empty,
            Event::ProofPack {
                request_id: RequestId(2),
                bytes: p_291.bytes.clone(),
            },
        );
        let overlap_plan = state_291
            .plan_pack_verification(RequestId(3), pack3.bytes.clone())
            .ok()
            .unwrap_or_else(|| panic!("overlap plan"));
        assert_eq!(overlap_plan.verify_from_index(), 1);
        assert_eq!(overlap_plan.entries()[1].height, 206_292);

        // 2b. Non-advancing multi-block pack ending at current tip verifies from index 0 (no silent skip).
        let (state_293, _) = reduce(
            state_291.clone(),
            Event::ProofPack {
                request_id: RequestId(20),
                bytes: pack3.bytes.clone(),
            },
        );
        let non_advancing_plan = state_293
            .plan_pack_verification(RequestId(21), pack3.bytes.clone())
            .ok()
            .unwrap_or_else(|| panic!("non-advancing plan"));
        assert_eq!(non_advancing_plan.verify_from_index(), 0);

        // 3. Disconnected pack (#147,499) fails closed with DisconnectedProofPack before STARKs.
        assert_eq!(
            state_291.plan_pack_verification(RequestId(4), p_v3.bytes),
            Err(PackPlanError::Reducer(ReducerError::DisconnectedProofPack))
        );

        // 4. Oversized pack fails closed with PayloadTooLarge before parsing.
        assert_eq!(
            state_291.plan_pack_verification(RequestId(5), vec![0u8; MAX_PROOF_PACK_BYTES + 1]),
            Err(PackPlanError::Reducer(ReducerError::PayloadTooLarge))
        );

        // 5. Same-height differing block_id at #206,291 fails closed with HeaderConflictWithVerifiedCache.
        let mut conflicting = pack3.bytes;
        // Entry 0 declared_block_id starts at offset 8 (header) + 4 (version) = 12.
        conflicting[12] ^= 0x01;
        // Entry 1 parent must match entry 0's mutated block_id so Pass 2 internal continuity passes
        // and cache-conflict check fires directly.
        let entry1_parent_off = 8 + (p_291.bytes.len() - 8) + 4 + 40;
        conflicting[entry1_parent_off] ^= 0x01;
        assert!(matches!(
            state_291.plan_pack_verification(RequestId(6), conflicting),
            Err(PackPlanError::Reducer(
                ReducerError::HeaderConflictWithVerifiedCache {
                    height: 206_291,
                    ..
                }
            ))
        ));
    }
}
