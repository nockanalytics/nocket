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

use nocket_pow::{
    split_header_pack as pow_split_header_pack, verify_header_pack, verify_page, Digest, Header,
    VerifyError,
};

use crate::checkpoint::{
    check_split_pack_against_checkpoint, classify_binding_range,
    verify_filter_batch_for_checkpoint, verify_headers_against_checkpoint,
    verify_pack_against_checkpoint, Checkpoint, CheckpointError, CheckpointId,
};
use crate::filter::{
    decode_filter_batch, BlockFilter, FilterError, MAX_FILTERS_PER_BATCH, MAX_WATCHLIST_LEN,
};
use crate::quorum::{
    quorum_broadcast, quorum_filter_batches, BroadcastSummary, Divergence, KofN, QuorumOutcome,
    QuorumValue, SkewPolicy, UpstreamFailure, UpstreamId, UpstreamReply, VerifiedHeaderView,
};
use crate::rpc::{
    decode_rpc_reply, BalanceReply, BalanceSnapshot, BlockDetails, BlockDetailsReply,
    BlockSelector, BlocksReply, BlocksSnapshot, Identity, MoldError, NoteName, ReadRpc, RpcKind,
    RpcReply, TxBlockRef, TxDetails, TxLookup,
};

mod nks1;
mod query_verify;
mod reorg;
#[cfg(test)]
mod tests;

pub use self::nks1::SaveError;
pub use self::reorg::{
    concat_header_packs, pack_verified_pages, PackPagesError, PackPlanEntry, PackPlanError,
    PackVerifyPlan, PackedProofPack,
};

use self::nks1::{
    anchor_proof_binds_to_checkpoint, update_checkpoint_anchor_proof_pack,
    update_checkpoint_anchor_proof_page,
};
use self::query_verify::{finish_query, push_decoded_query_reply};
use self::reorg::{
    check_cache_boundary_consensus, plan_headers_against_cache, resolve_header_tip_round,
    validate_pack_envelope, CacheAction, HeaderTipResolution,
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
pub use crate::rpc::MAX_RAW_TX_BYTES;
/// Maximum `NPK1` proof-pack size accepted on `Event::ProofPack` and `NKS1` (4 MiB).
pub const MAX_PROOF_PACK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw jammed v1 page size accepted on `Event::VerifiedPage` and `NKS1` (4 MiB).
pub const MAX_VERIFY_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total `NKS1` save-state size (5 MiB — strictly above config + max watchlist + 4 MiB pack).
pub const MAX_SAVE_BYTES: usize = 5 * 1024 * 1024;
/// Canonical magic header for `NKS1` kernel save blobs.
pub const NKS1_MAGIC: &[u8; 4] = b"NKS1";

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
    Page {
        tip_height: u64,
        tip_block_id: Digest,
        bytes: Vec<u8>,
    },
    Pack {
        tip_height: u64,
        tip_block_id: Digest,
        bytes: Vec<u8>,
    },
}

impl TipProofBytes {
    const fn tip_height(&self) -> u64 {
        match self {
            Self::Page { tip_height, .. } | Self::Pack { tip_height, .. } => *tip_height,
        }
    }

    const fn tip_block_id(&self) -> Digest {
        match self {
            Self::Page { tip_block_id, .. } | Self::Pack { tip_block_id, .. } => *tip_block_id,
        }
    }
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
    BlockDetails {
        selector: BlockSelector,
        replies: Vec<UpstreamReply<BlockDetailsReply>>,
    },
    TransactionBlock(Vec<UpstreamReply<TxLookup<TxBlockRef>>>),
    TransactionDetails {
        tx_id: Digest,
        replies: Vec<UpstreamReply<TxLookup<TxDetails>>>,
    },
    TransactionAccepted(Vec<UpstreamReply<bool>>),
}

impl QueryReplies {
    const fn rpc_kind(&self) -> RpcKind {
        match self {
            Self::Balance { .. } => RpcKind::WalletGetBalance,
            Self::Blocks(_) => RpcKind::GetBlocks,
            Self::BlockDetails { .. } => RpcKind::GetBlockDetails,
            Self::TransactionBlock(_) => RpcKind::GetTransactionBlock,
            Self::TransactionDetails { .. } => RpcKind::GetTransactionDetails,
            Self::TransactionAccepted(_) => RpcKind::TransactionAccepted,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Balance { replies, .. } => replies.len(),
            Self::Blocks(r) => r.len(),
            Self::BlockDetails { replies, .. } => replies.len(),
            Self::TransactionBlock(r) => r.len(),
            Self::TransactionDetails { replies, .. } => replies.len(),
            Self::TransactionAccepted(r) => r.len(),
        }
    }

    fn has_replied(&self, upstream: UpstreamId) -> bool {
        match self {
            Self::Balance { replies, .. } => replies.iter().any(|r| r.upstream == upstream),
            Self::Blocks(r) => r.iter().any(|x| x.upstream == upstream),
            Self::BlockDetails { replies, .. } => replies.iter().any(|x| x.upstream == upstream),
            Self::TransactionBlock(r) => r.iter().any(|x| x.upstream == upstream),
            Self::TransactionDetails { replies, .. } => {
                replies.iter().any(|x| x.upstream == upstream)
            }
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
            Self::BlockDetails { replies, .. } => replies.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
            Self::TransactionBlock(r) => r.push(UpstreamReply {
                upstream,
                outcome: Err(failure),
            }),
            Self::TransactionDetails { replies, .. } => replies.push(UpstreamReply {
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
    checkpoint: Option<Checkpoint>,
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
            checkpoint: None,
            verified_headers: BTreeMap::new(),
            anchor_proof: None,
            active_requests: BTreeMap::new(),
            cursors: BTreeMap::new(),
            next_cursor_id: 1,
        }
    }

    /// Initialize a clean kernel state pinned to a validated `checkpoint`.
    pub fn init_with_checkpoint(
        k_of_n: KofN,
        skew_policy: SkewPolicy,
        checkpoint: Checkpoint,
    ) -> Result<Self, CheckpointError> {
        checkpoint.verify_proof()?;
        let mut state = Self::init(k_of_n, skew_policy);
        state.checkpoint = Some(checkpoint);
        Ok(state)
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

    pub const fn checkpoint(&self) -> Option<&Checkpoint> {
        self.checkpoint.as_ref()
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

    /// Read-only check whether `cursor_id` is an active balance pagination cursor for `selector`.
    pub fn has_balance_cursor(&self, cursor_id: PageCursorId, selector: Identity) -> bool {
        matches!(
            self.cursors.get(&cursor_id),
            Some(StoredCursor::Balance(b)) if b.selector == selector
        )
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

    fn apply_reorg_prune(&mut self, fork_height: u64) {
        self.verified_headers.retain(|&h, _| h <= fork_height);
        self.cursors.retain(|_, cursor| match cursor {
            StoredCursor::Balance(b) => b.expected_height <= fork_height,
            StoredCursor::Blocks { last_height, .. } => *last_height <= fork_height,
        });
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
    PinCheckpoint {
        bytes: Vec<u8>,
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

/// Fail-closed pagination cursor or verified-header cross-check failure.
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
    VerifiedHeaderMismatch {
        height: u64,
        field: &'static str,
        expected_block_id: Digest,
        observed_block_id: Digest,
    },
    StaleSnapshot {
        snapshot_height: u64,
        verified_height: u64,
        max_allowed_skew: u64,
    },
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
    InvalidCheckpoint(CheckpointError),
    CheckpointAlreadyPinned {
        existing: CheckpointId,
        incoming: CheckpointId,
    },
    CheckpointConflict(CheckpointError),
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
        reorg_fork_height: Option<u64>,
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

        Event::PinCheckpoint { bytes } => {
            let cp = match Checkpoint::decode_nkc1(&bytes) {
                Ok(cp) => cp,
                Err(err) => {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: None,
                            reason: ReducerError::InvalidCheckpoint(err),
                        }],
                    );
                }
            };
            if let Err(err) = cp.verify_proof() {
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: None,
                        reason: ReducerError::InvalidCheckpoint(err),
                    }],
                );
            }
            if let Some(existing) = &state.checkpoint {
                if existing == &cp {
                    return (state, Vec::new());
                }
                let existing_id = existing.checkpoint_id();
                let incoming_id = cp.checkpoint_id();
                return (
                    state,
                    vec![Card::EventRejected {
                        request_id: None,
                        reason: ReducerError::CheckpointAlreadyPinned {
                            existing: existing_id,
                            incoming: incoming_id,
                        },
                    }],
                );
            }
            if !state.verified_headers.is_empty() {
                let cached: Vec<Header> = state.verified_headers.values().cloned().collect();
                if let Err(err) = verify_headers_against_checkpoint(&cached, &cp) {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: None,
                            reason: ReducerError::CheckpointConflict(err),
                        }],
                    );
                }
                if let Err(err) =
                    anchor_proof_binds_to_checkpoint(state.anchor_proof.as_ref(), &cached, &cp)
                {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: None,
                            reason: ReducerError::CheckpointConflict(err),
                        }],
                    );
                }
            }
            state.checkpoint = Some(cp);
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

            let (headers, action) = if let (Some(cp), true) =
                (&state.checkpoint, state.verified_headers.is_empty())
            {
                match verify_pack_against_checkpoint(&bytes, cp) {
                    Ok((h, _)) => (h, CacheAction::Merge),
                    Err(CheckpointError::Verify(error)) => {
                        return (state, vec![Card::ProofPackRejected { request_id, error }]);
                    }
                    Err(CheckpointError::PackTooLarge) => {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason: ReducerError::PayloadTooLarge,
                            }],
                        );
                    }
                    Err(CheckpointError::TooManyHeaders) => {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason: ReducerError::TooManyPackHeaders,
                            }],
                        );
                    }
                    Err(err) => {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason: ReducerError::CheckpointConflict(err),
                            }],
                        );
                    }
                }
            } else {
                // Pre-STARK structural, checkpoint, cache-topology, and boundary-consensus check
                // for BOTH pinned and unpinned states (0 STARKs on disconnected/conflicting packs).
                let split =
                    match pow_split_header_pack(&bytes, MAX_PROOF_PACK_BYTES, MAX_HEADERS_PER_PACK)
                    {
                        Ok(s) => s,
                        Err(error) => {
                            return (state, vec![Card::ProofPackRejected { request_id, error }]);
                        }
                    };
                let binds_cp = if let Some(cp) = &state.checkpoint {
                    let overlaps_cp = classify_binding_range(
                        cp.anchor().height(),
                        split.first_height,
                        split.last_height,
                    )
                    .is_some();
                    if overlaps_cp {
                        if let Err(err) = check_split_pack_against_checkpoint(&split, cp) {
                            return match err {
                                CheckpointError::Verify(error) => {
                                    (state, vec![Card::ProofPackRejected { request_id, error }])
                                }
                                other => (
                                    state,
                                    vec![Card::EventRejected {
                                        request_id: Some(request_id),
                                        reason: ReducerError::CheckpointConflict(other),
                                    }],
                                ),
                            };
                        }
                    }
                    overlaps_cp
                } else {
                    false
                };
                let pre_action = match plan_headers_against_cache(
                    &state.verified_headers,
                    state.checkpoint.as_ref(),
                    &split.entries,
                    true,
                ) {
                    Ok(a) => a,
                    Err(reason) => {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                };
                if let Err(error) = check_cache_boundary_consensus(
                    &state.verified_headers,
                    state.checkpoint.as_ref(),
                    &split.entries,
                    pre_action,
                ) {
                    return (state, vec![Card::ProofPackRejected { request_id, error }]);
                }

                let h = match verify_header_pack(&bytes, None) {
                    Ok(h) => h,
                    Err(error) => {
                        return (state, vec![Card::ProofPackRejected { request_id, error }]);
                    }
                };
                if h.len() > MAX_HEADERS_PER_PACK {
                    return (
                        state,
                        vec![Card::EventRejected {
                            request_id: Some(request_id),
                            reason: ReducerError::TooManyPackHeaders,
                        }],
                    );
                }
                if binds_cp {
                    if let Some(cp) = &state.checkpoint {
                        if let Err(err) = verify_headers_against_checkpoint(&h, cp) {
                            return match err {
                                CheckpointError::Verify(error) => {
                                    (state, vec![Card::ProofPackRejected { request_id, error }])
                                }
                                other => (
                                    state,
                                    vec![Card::EventRejected {
                                        request_id: Some(request_id),
                                        reason: ReducerError::CheckpointConflict(other),
                                    }],
                                ),
                            };
                        }
                    }
                }
                let post_action = match plan_headers_against_cache(
                    &state.verified_headers,
                    state.checkpoint.as_ref(),
                    &h,
                    true,
                ) {
                    Ok(a) => a,
                    Err(reason) => {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason,
                            }],
                        );
                    }
                };
                if let Err(error) = check_cache_boundary_consensus(
                    &state.verified_headers,
                    state.checkpoint.as_ref(),
                    &h,
                    post_action,
                ) {
                    return (state, vec![Card::ProofPackRejected { request_id, error }]);
                }
                (h, post_action)
            };

            let first_height = headers[0].height();
            let last_header = headers[headers.len() - 1].clone();
            let last_height = last_header.height();
            let last_block_id = last_header.block_id();
            let reorg_fork_height = match action {
                CacheAction::Merge => None,
                CacheAction::Reorg { fork_height } => Some(fork_height),
            };
            let should_update_anchor = reorg_fork_height.is_some()
                || match state.verified_tip() {
                    None => true,
                    Some(prev) => {
                        (last_header.accumulated_work(), last_header.height())
                            > (prev.accumulated_work(), prev.height())
                    }
                };
            if let Some(fork_height) = reorg_fork_height {
                state.apply_reorg_prune(fork_height);
            }
            state.insert_verified_headers(headers);
            if should_update_anchor {
                if let Some(cp) = state.checkpoint.clone() {
                    update_checkpoint_anchor_proof_pack(
                        &mut state.anchor_proof,
                        &cp,
                        first_height,
                        last_height,
                        last_block_id,
                        reorg_fork_height,
                        bytes,
                        MAX_PROOF_PACK_BYTES,
                    );
                } else {
                    state.anchor_proof = Some(TipProofBytes::Pack {
                        tip_height: last_height,
                        tip_block_id: last_block_id,
                        bytes,
                    });
                }
            }
            (
                state,
                vec![Card::ProofPackVerified {
                    request_id,
                    first_height,
                    last_height,
                    tip: last_header,
                    reorg_fork_height,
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
                ReadRpc::GetBlockDetails { selector } => QueryReplies::BlockDetails {
                    selector: *selector,
                    replies: Vec::new(),
                },
                ReadRpc::GetTransactionBlock { .. } => QueryReplies::TransactionBlock(Vec::new()),
                ReadRpc::GetTransactionDetails { tx_id } => QueryReplies::TransactionDetails {
                    tx_id: *tx_id,
                    replies: Vec::new(),
                },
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
                state.checkpoint.as_ref(),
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
        state.checkpoint.as_ref(),
        &replies,
        &state.k_of_n,
        state.skew_policy,
        state.checkpoint.is_some(),
    ) {
        HeaderTipResolution::Commit {
            qv,
            reorg_fork_height,
        } => {
            let header = qv.value.clone();
            if let Some(cp) = &state.checkpoint {
                if state.verified_headers.is_empty()
                    || classify_binding_range(
                        cp.anchor().height(),
                        header.height(),
                        header.height(),
                    )
                    .is_some()
                {
                    if let Err(err) =
                        verify_headers_against_checkpoint(core::slice::from_ref(&header), cp)
                    {
                        return (
                            state,
                            vec![Card::EventRejected {
                                request_id: Some(request_id),
                                reason: ReducerError::CheckpointConflict(err),
                            }],
                        );
                    }
                }
            }
            let should_update_anchor = reorg_fork_height.is_some()
                || match state.verified_tip() {
                    None => true,
                    Some(prev) => {
                        (header.accumulated_work(), header.height())
                            > (prev.accumulated_work(), prev.height())
                    }
                };
            if let Some(fork_height) = reorg_fork_height {
                state.apply_reorg_prune(fork_height);
            }
            state.insert_verified_headers(vec![header.clone()]);
            if should_update_anchor {
                if let Some(page_bytes) = raw_pages.remove(&header.block_id()) {
                    if let Some(cp) = state.checkpoint.clone() {
                        update_checkpoint_anchor_proof_page(
                            &mut state.anchor_proof,
                            &cp,
                            header.height(),
                            header.block_id(),
                            reorg_fork_height,
                            page_bytes,
                            MAX_PROOF_PACK_BYTES,
                        );
                    } else {
                        state.anchor_proof = Some(TipProofBytes::Page {
                            tip_height: header.height(),
                            tip_block_id: header.block_id(),
                            bytes: page_bytes,
                        });
                    }
                } else if state.checkpoint.is_some() {
                    state.anchor_proof = None;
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
        HeaderTipResolution::ConsensusRejected(error) => {
            (state, vec![Card::ProofPackRejected { request_id, error }])
        }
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

fn validate_filter_batch_for_range<H: VerifiedHeaderView>(
    verified_headers: &BTreeMap<u64, H>,
    checkpoint: Option<&Checkpoint>,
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
    if let Some(cp) = checkpoint {
        verify_filter_batch_for_checkpoint(cp, None, &filters).map_err(|err| match err {
            CheckpointError::FilterHeaderMismatch { expected, observed } => {
                FilterError::FilterHeaderMismatch { expected, observed }
            }
            CheckpointError::FilterBlockIdMismatch { height } => {
                if let Some(observed) = filters
                    .iter()
                    .find(|f| f.height() == height)
                    .map(BlockFilter::block_id)
                {
                    FilterError::BlockIdMismatch {
                        height,
                        expected: if height == cp.anchor().height() {
                            cp.anchor().block_id()
                        } else {
                            cp.anchor().parent()
                        },
                        observed,
                    }
                } else {
                    FilterError::RangeMismatch {
                        expected_from: from_height,
                        expected_to: to_height,
                        observed_from,
                        observed_to,
                    }
                }
            }
            CheckpointError::Filter(e) => e,
            CheckpointError::FilterAnchorFirstHeightMismatch {
                anchor_first_height,
                batch_first_height,
            } => FilterError::RangeMismatch {
                expected_from: anchor_first_height,
                expected_to: to_height,
                observed_from: batch_first_height,
                observed_to,
            },
            _ => FilterError::RangeMismatch {
                expected_from: from_height,
                expected_to: to_height,
                observed_from,
                observed_to,
            },
        })?;
    }
    Ok(filters)
}

fn finish_filter_sync(mut state: KernelState, request_id: RequestId) -> (KernelState, Vec<Card>) {
    let (from_height, to_height, mut replies) = match state.active_requests.remove(&request_id) {
        Some(InFlight::FilterSync {
            from_height,
            to_height,
            replies,
            ..
        }) => (from_height, to_height, replies),
        _ => return (state, Vec::new()),
    };

    // Re-validate buffered Ok filter batches against current `verified_headers` so an intervening
    // reorg cannot resolve orphaned pre-reorg filter replies.
    for reply in &mut replies {
        if let Ok(filters) = &reply.outcome {
            let mut reorg_err: Option<FilterError> = None;
            for f in filters {
                match state.verified_headers.get(&f.height()) {
                    None => {
                        reorg_err = Some(FilterError::UnverifiedHeight(f.height()));
                        break;
                    }
                    Some(cached) if cached.block_id() != f.block_id() => {
                        reorg_err = Some(FilterError::BlockIdMismatch {
                            height: f.height(),
                            expected: cached.block_id(),
                            observed: f.block_id(),
                        });
                        break;
                    }
                    Some(_) => {}
                }
            }
            if let Some(err) = reorg_err {
                reply.outcome = Err(UpstreamFailure::Filter(err));
            }
        }
    }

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
