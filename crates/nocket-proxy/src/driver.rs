//! Thin card-interpreter driver over `nocket_core::reducer::reduce`.
//!
//! Security & architecture invariants:
//! - Zero verification or quorum logic outside `nocket-core`: every raw wire reply is poked
//!   verbatim into `Event::ProtoFrame` and every proof pack is poked verbatim into `Event::ProofPack`.
//! - Single `Mutex<KernelCell>` holds `(KernelState, next_request_id, session_epoch)` and is NEVER
//!   held across `.await`. Mutex poisoning aborts the process (`std::process::abort()`, crash-only).
//! - Pre-spawn [`PendingDrainGuard`] tracks all expected `UpstreamId`s and drains any remaining
//!   pending upstreams in a single lock on `Drop` so mid-flight client disconnects or `JoinError`s
//!   never leak `KernelState.active_requests`.
//! - Paginated `balance()` intersects agreeing upstreams across every fetched page and enforces
//!   both page-count and cumulative-note ceilings.
//! - `DriverError::fmt` strictly redacts untrusted operator error strings, pagination cursors,
//!   note names, pubkeys, and URLs.

use std::collections::BTreeSet;
use std::fmt;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nocket_core::quorum::{
    BroadcastSummary, Divergence, HeightSkew, PropagationSkew, QuorumNotMet, QuorumOutcome,
    QuorumValue, UpstreamFailure, UpstreamId,
};
use nocket_core::reducer::{
    reduce, Card, Event, KernelState, PackPlanError, PageCursorId, QueryFailure, QueryResult,
    ReducerError, RequestId, TransportFailure,
};
use nocket_core::rpc::{
    BlockDetails, BlockSelector, BlocksSnapshot, Identity, Note, ReadRpc, RpcKind, TxBlockRef,
    TxDetails, TxLookup,
};
use nocket_core::{Digest, Header, VerifyError};
use tokio::task::JoinSet;

use crate::config::{
    EndpointUrl, VaneConfig, MAX_CLI_BALANCE_NOTES, MAX_CLI_BALANCE_PAGES, STATUS_BLOCKS_LIMIT,
};
use crate::privacy::AttemptSchedule;
use crate::transport::{
    encode_broadcast_request, encode_read_rpc_request, TransportConfigError, UpstreamClient,
};

/// Base backoff duration between retries on transient `HeightSkew`.
pub const SKEW_RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// Quorum-verified full balance across all fetched pages of a single snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBalance {
    pub height: u64,
    pub block_id: Digest,
    pub notes: Vec<Note>,
    pub total_nicks: u128,
    pub pages_fetched: usize,
    /// Intersection of agreeing `UpstreamId`s across every fetched page (`len >= k`).
    pub agreeing: Vec<UpstreamId>,
}

/// Verified `NPK1` proof-pack summary returned by `nocket-core`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPackSummary {
    pub first_height: u64,
    pub last_height: u64,
    pub tip: Header,
}

/// Closed error enum returned by [`VaneDriver`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DriverError {
    Divergence(Box<Divergence>),
    HeightSkew(HeightSkew),
    PropagationSkew(PropagationSkew),
    QuorumNotMet(QuorumNotMet),
    BroadcastQuorumNotMet {
        accepted: usize,
        total: usize,
        required_k: usize,
        failures: Vec<(UpstreamId, UpstreamFailure)>,
    },
    QueryFailed(QueryFailure),
    ProofPackRejected(VerifyError),
    ReducerRejected(ReducerError),
    TooManyBalancePages {
        max_pages: usize,
    },
    TooManyBalanceNotes {
        max_notes: usize,
    },
    UnexpectedOutcome,
}

impl DriverError {
    /// Deterministic CLI exit code (`3` for hard protocol divergence, `4` for quorum/skew/verify).
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Divergence(_) => ExitCode::from(3),
            Self::HeightSkew(_)
            | Self::PropagationSkew(_)
            | Self::QuorumNotMet(_)
            | Self::BroadcastQuorumNotMet { .. }
            | Self::QueryFailed(_)
            | Self::ProofPackRejected(_)
            | Self::ReducerRejected(_)
            | Self::TooManyBalancePages { .. }
            | Self::TooManyBalanceNotes { .. }
            | Self::UnexpectedOutcome => ExitCode::from(4),
        }
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Divergence(div) => fmt_divergence(div, f),
            Self::HeightSkew(skew) => {
                write!(
                    f,
                    "height skew across upstreams (window={}, max_allowed={}): ",
                    skew.window_skew, skew.max_allowed_skew
                )?;
                for (idx, (up, h)) in skew.observed_heights.iter().enumerate() {
                    if idx > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "upstream({})=#{}", up.0, h)?;
                }
                Ok(())
            }
            Self::PropagationSkew(skew) => {
                write!(
                    f,
                    "propagation skew across upstreams (positive={}, negative={})",
                    skew.positive.len(),
                    skew.negative.len()
                )
            }
            Self::QuorumNotMet(q) => {
                write!(
                    f,
                    "quorum not met (required_k={}, ok_count={}",
                    q.required_k, q.ok_count
                )?;
                if let Some(skew) = q.min_k_window_skew {
                    write!(f, ", min_k_window_skew={skew}")?;
                }
                if q.incomparable_pagination {
                    write!(f, ", incomparable_pagination=true")?;
                }
                if !q.failures.is_empty() {
                    write!(f, "; failures: ")?;
                    fmt_failure_list(&q.failures, f)?;
                }
                write!(f, ")")
            }
            Self::BroadcastQuorumNotMet {
                accepted,
                total,
                required_k,
                failures,
            } => {
                write!(
                    f,
                    "broadcast quorum not met (accepted={accepted}/{total}, required_k={required_k}"
                )?;
                if *accepted > 0 {
                    write!(f, "; check TransactionAccepted before retrying")?;
                }
                if !failures.is_empty() {
                    write!(f, "; failures: ")?;
                    fmt_failure_list(failures, f)?;
                }
                write!(f, ")")
            }
            Self::QueryFailed(reason) => fmt_query_failure(reason, f),
            Self::ProofPackRejected(err) => write!(f, "proof pack rejected: {err}"),
            Self::ReducerRejected(reason) => fmt_reducer_error(reason, f),
            Self::TooManyBalancePages { max_pages } => {
                write!(f, "balance pagination exceeded limit of {max_pages} pages")
            }
            Self::TooManyBalanceNotes { max_notes } => {
                write!(f, "balance exceeded limit of {max_notes} notes")
            }
            Self::UnexpectedOutcome => write!(f, "unexpected kernel reducer card outcome"),
        }
    }
}

impl std::error::Error for DriverError {}

fn fmt_failure_list(
    failures: &[(UpstreamId, UpstreamFailure)],
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    for (idx, (up, failure)) in failures.iter().enumerate() {
        if idx > 0 {
            write!(f, ", ")?;
        }
        write!(f, "upstream({})=", up.0)?;
        fmt_upstream_failure(failure, f)?;
    }
    Ok(())
}

fn fmt_divergence(div: &Divergence, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match div {
        Divergence::ConflictingVerifiedHeader {
            height,
            left: (lu, lh),
            right: (ru, rh),
        } => write!(
            f,
            "HARD DIVERGENCE (verified header) at #{height}: upstream({})={} vs upstream({})={}",
            lu.0,
            lh.block_id().to_base58(),
            ru.0,
            rh.block_id().to_base58(),
        ),
        Divergence::ConflictingRpcBlock {
            height,
            left: (lu, lb),
            right: (ru, rb),
        } => {
            let l_id = lb
                .as_ref()
                .map_or_else(|| "missing".to_owned(), |b| b.block_id.to_base58());
            let r_id = rb
                .as_ref()
                .map_or_else(|| "missing".to_owned(), |b| b.block_id.to_base58());
            write!(
                f,
                "HARD DIVERGENCE (rpc block) at #{height}: upstream({})={l_id} vs upstream({})={r_id}",
                lu.0, ru.0
            )
        }
        Divergence::ConflictingBalance {
            height,
            left: (lu, lb),
            right: (ru, rb),
        } => write!(
            f,
            "HARD DIVERGENCE (balance) at #{height}: upstream({}) block_id={} notes={} has_more={} vs upstream({}) block_id={} notes={} has_more={}",
            lu.0,
            lb.snapshot.block_id.to_base58(),
            lb.snapshot.notes.len(),
            !lb.next_page_token.is_empty(),
            ru.0,
            rb.snapshot.block_id.to_base58(),
            rb.snapshot.notes.len(),
            !rb.next_page_token.is_empty(),
        ),
        Divergence::ConflictingBlockDetails {
            left: (lu, lb),
            right: (ru, rb),
        } => write!(
            f,
            "HARD DIVERGENCE (block details): upstream({}) #{} {} vs upstream({}) #{} {}",
            lu.0,
            lb.height,
            lb.block_id.to_base58(),
            ru.0,
            rb.height,
            rb.block_id.to_base58(),
        ),
        Divergence::ConflictingTxBlock {
            left: (lu, lb),
            right: (ru, rb),
        } => write!(
            f,
            "HARD DIVERGENCE (tx block): upstream({}) #{} {} vs upstream({}) #{} {}",
            lu.0,
            lb.height,
            lb.block_id.to_base58(),
            ru.0,
            rb.height,
            rb.block_id.to_base58(),
        ),
        Divergence::ConflictingTxDetails {
            left: (lu, lt),
            right: (ru, rt),
        } => write!(
            f,
            "HARD DIVERGENCE (tx details): upstream({}) tx={} #{} {} vs upstream({}) tx={} #{} {}",
            lu.0,
            lt.tx_id.to_base58(),
            lt.height,
            lt.block_id.to_base58(),
            ru.0,
            rt.tx_id.to_base58(),
            rt.height,
            rt.block_id.to_base58(),
        ),
        Divergence::ConflictingFilterBatch {
            left: (lu, lf),
            right: (ru, rf),
        } => write!(
            f,
            "HARD DIVERGENCE (filter batch): upstream({}) filters={} vs upstream({}) filters={}",
            lu.0,
            lf.len(),
            ru.0,
            rf.len(),
        ),
    }
}

fn fmt_upstream_failure(failure: &UpstreamFailure, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match failure {
        UpstreamFailure::Transport => write!(f, "transport"),
        UpstreamFailure::Timeout => write!(f, "timeout"),
        UpstreamFailure::Mold(err) => write!(f, "mold({err})"),
        UpstreamFailure::Rpc(err) => write!(f, "rpc({:?})", err.code),
        UpstreamFailure::Verify(err) => write!(f, "verify({err})"),
        UpstreamFailure::Filter(err) => write!(f, "filter({err})"),
    }
}

fn fmt_query_failure(reason: &QueryFailure, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match reason {
        QueryFailure::UnknownCursor(c) => write!(f, "query failed: unknown cursor {}", c.0),
        QueryFailure::CursorKindMismatch(c) => {
            write!(f, "query failed: cursor kind mismatch {}", c.0)
        }
        QueryFailure::CursorSelectorMismatch(c) => {
            write!(f, "query failed: cursor selector mismatch {}", c.0)
        }
        QueryFailure::SnapshotCursorMismatch {
            cursor,
            expected_height,
            expected_block_id,
            observed_height,
            observed_block_id,
        } => write!(
            f,
            "query failed: balance snapshot drifted on cursor {} (expected #{} {}, observed #{} {})",
            cursor.0,
            expected_height,
            expected_block_id.to_base58(),
            observed_height,
            observed_block_id.to_base58(),
        ),
        QueryFailure::CursorProgressViolation(c) => {
            write!(
                f,
                "query failed: non-monotonic pagination progress on cursor {}",
                c.0
            )
        }
        QueryFailure::VerifiedHeaderMismatch {
            height,
            field,
            expected_block_id,
            observed_block_id,
        } => write!(
            f,
            "query failed: RPC reply contradicted verified header at #{height} on field {field} (expected {}, observed {})",
            expected_block_id.to_base58(),
            observed_block_id.to_base58(),
        ),
        QueryFailure::StaleSnapshot {
            snapshot_height,
            verified_height,
            max_allowed_skew,
        } => write!(
            f,
            "query failed: RPC snapshot height #{snapshot_height} is stale relative to verified height #{verified_height} (max allowed skew {max_allowed_skew})"
        ),
    }
}

fn fmt_reducer_error(reason: &ReducerError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match reason {
        ReducerError::WatchlistTooLarge => write!(f, "reducer rejected: watchlist too large"),
        ReducerError::InvalidIdentity(e) => write!(f, "reducer rejected: invalid identity ({e})"),
        ReducerError::DuplicateRequestId(id) => {
            write!(f, "reducer rejected: duplicate request id {}", id.0)
        }
        ReducerError::TooManyInFlightRequests => {
            write!(f, "reducer rejected: too many in-flight requests")
        }
        ReducerError::UnknownRequestId(id) => {
            write!(f, "reducer rejected: unknown request id {}", id.0)
        }
        ReducerError::UnexpectedEventForRequest(id) => {
            write!(f, "reducer rejected: unexpected event for request {}", id.0)
        }
        ReducerError::UnexpectedUpstream {
            request_id,
            upstream,
        } => write!(
            f,
            "reducer rejected: unexpected upstream({}) for request {}",
            upstream.0, request_id.0
        ),
        ReducerError::DuplicateUpstreamReply {
            request_id,
            upstream,
        } => write!(
            f,
            "reducer rejected: duplicate reply from upstream({}) for request {}",
            upstream.0, request_id.0
        ),
        ReducerError::RpcKindMismatch {
            request_id,
            expected,
            observed,
        } => write!(
            f,
            "reducer rejected: RPC kind mismatch on request {} (expected {:?}, observed {:?})",
            request_id.0, expected, observed
        ),
        ReducerError::InvalidFilterRange {
            from_height,
            to_height,
        } => write!(
            f,
            "reducer rejected: invalid filter range {from_height}..={to_height}"
        ),
        ReducerError::UnverifiedFilterHeight(h) => {
            write!(f, "reducer rejected: unverified filter height #{h}")
        }
        ReducerError::InvalidRawTxBytes => write!(f, "reducer rejected: invalid raw tx bytes"),
        ReducerError::PayloadTooLarge => write!(f, "reducer rejected: payload too large"),
        ReducerError::TooManyPackHeaders => {
            write!(f, "reducer rejected: proof pack exceeds header limit")
        }
        ReducerError::DisconnectedProofPack => {
            write!(
                f,
                "reducer rejected: proof pack disconnected from cached headers"
            )
        }
        ReducerError::HeaderConflictWithVerifiedCache {
            height,
            cached,
            incoming,
        } => write!(
            f,
            "reducer rejected: header conflict at #{height} (cached={}, incoming={})",
            cached.to_base58(),
            incoming.to_base58()
        ),
        ReducerError::InvalidCheckpoint(e) => {
            write!(f, "reducer rejected: invalid checkpoint ({e})")
        }
        ReducerError::CheckpointAlreadyPinned { existing, incoming } => write!(
            f,
            "reducer rejected: checkpoint already pinned (existing={}, incoming={})",
            existing.to_hex(),
            incoming.to_hex()
        ),
        ReducerError::CheckpointConflict(e) => {
            write!(f, "reducer rejected: checkpoint conflict ({e})")
        }
    }
}

fn unwrap_quorum<T>(outcome: QuorumOutcome<T>) -> Result<QuorumValue<T>, DriverError> {
    match outcome {
        QuorumOutcome::Quorum(qv) => Ok(qv),
        QuorumOutcome::Divergence(div) => Err(DriverError::Divergence(div)),
        QuorumOutcome::HeightSkew(skew) => Err(DriverError::HeightSkew(skew)),
        QuorumOutcome::PropagationSkew(skew) => Err(DriverError::PropagationSkew(skew)),
        QuorumOutcome::QuorumNotMet(q) => Err(DriverError::QuorumNotMet(q)),
        QuorumOutcome::InvalidInput(_) => Err(DriverError::UnexpectedOutcome),
    }
}

fn extract_query_card(
    cards: Vec<Card>,
    request_id: RequestId,
) -> Option<Result<QueryResult, DriverError>> {
    let mut out = None;
    for card in cards {
        match card {
            Card::QueryResolved {
                request_id: cid,
                result,
            } if cid == request_id => {
                out = Some(Ok(result));
            }
            Card::QueryFailed {
                request_id: cid,
                reason,
            } if cid == request_id => {
                out = Some(Err(DriverError::QueryFailed(reason)));
            }
            Card::EventRejected { reason, .. } => {
                out = Some(Err(DriverError::ReducerRejected(reason)));
            }
            _ => {}
        }
    }
    out
}

fn extract_broadcast_card(
    cards: Vec<Card>,
    request_id: RequestId,
) -> Option<Result<BroadcastSummary, DriverError>> {
    let mut out = None;
    for card in cards {
        match card {
            Card::BroadcastResolved {
                request_id: cid,
                summary,
            } if cid == request_id => {
                out = Some(Ok(summary));
            }
            Card::EventRejected { reason, .. } => {
                out = Some(Err(DriverError::ReducerRejected(reason)));
            }
            _ => {}
        }
    }
    out
}

/// Single-subject kernel state locked synchronously (never held across `.await`).
struct KernelCell {
    kernel: KernelState,
    next_request_id: u64,
    session_epoch: u64,
}

impl KernelCell {
    fn step(&mut self, event: Event) -> Vec<Card> {
        let placeholder =
            KernelState::init(self.kernel.k_of_n().clone(), self.kernel.skew_policy());
        let prev = core::mem::replace(&mut self.kernel, placeholder);
        let (next, cards) = reduce(prev, event);
        self.kernel = next;
        cards
    }

    fn alloc_request_id(&mut self) -> RequestId {
        let id = RequestId(self.next_request_id);
        self.next_request_id = self.next_request_id.saturating_add(1);
        id
    }
}

/// Drop-safe cleanup guard ensuring mid-flight client cancellation or task panic drains every
/// remaining pending upstream in a single mutex acquisition so `KernelState` never leaks.
struct PendingDrainGuard<'a> {
    driver: &'a VaneDriver,
    request_id: RequestId,
    pending: BTreeSet<UpstreamId>,
}

impl<'a> PendingDrainGuard<'a> {
    fn new(driver: &'a VaneDriver, request_id: RequestId, pending: BTreeSet<UpstreamId>) -> Self {
        Self {
            driver,
            request_id,
            pending,
        }
    }

    fn mark_done(&mut self, upstream: UpstreamId) {
        self.pending.remove(&upstream);
    }

    fn drain_remaining_collect(&mut self) -> Vec<Card> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let remaining: Vec<UpstreamId> = self.pending.iter().copied().collect();
        self.pending.clear();
        let mut cell = self.driver.lock_kernel();
        let mut all_cards = Vec::new();
        for upstream in remaining {
            let cards = cell.step(Event::UpstreamFailed {
                request_id: self.request_id,
                upstream,
                failure: TransportFailure::Transport,
            });
            all_cards.extend(cards);
        }
        all_cards
    }
}

impl Drop for PendingDrainGuard<'_> {
    fn drop(&mut self) {
        let _ = self.drain_remaining_collect();
    }
}

/// Thin native shell vane driving `nocket_core::reducer::reduce` over `tonic` upstreams.
///
/// Safe to share across concurrent `nocket serve` handlers via `Arc<VaneDriver>`.
pub struct VaneDriver {
    cell: Mutex<KernelCell>,
    clients: Arc<[UpstreamClient]>,
    endpoints: Vec<EndpointUrl>,
    upstream_ids: Vec<UpstreamId>,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    upstream_count: usize,
    required_quorum: usize,
    skew_retries: usize,
}

/// Single-owner wall-clock Unix timestamp helper for pre-STARK future-timestamp enforcement.
/// Fails closed if the host clock precedes `UNIX_EPOCH`.
pub(crate) fn wall_clock_unix_secs() -> Result<u64, VerifyError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| VerifyError::TimestampTooFarInFuture)
}

impl VaneDriver {
    /// Initialize a [`VaneDriver`] from a validated [`VaneConfig`] and caller-supplied
    /// `session_epoch` (binding opaque server pagination cursors to this process instance).
    pub fn new(config: VaneConfig, session_epoch: u64) -> Result<Self, TransportConfigError> {
        let mut clients = Vec::with_capacity(config.endpoints().len());
        for ep in config.endpoints() {
            clients.push(UpstreamClient::new(
                ep,
                config.connect_timeout(),
                config.rpc_timeout(),
            )?);
        }
        let upstream_count = config.k_of_n().n();
        let required_quorum = config.k_of_n().k();
        let endpoints = config.endpoints().to_vec();
        let upstream_ids = config.k_of_n().upstreams().to_vec();
        let connect_timeout = config.connect_timeout();
        let rpc_timeout = config.rpc_timeout();
        let kernel = KernelState::init(config.k_of_n().clone(), config.skew_policy());
        Ok(Self {
            cell: Mutex::new(KernelCell {
                kernel,
                next_request_id: 1,
                session_epoch,
            }),
            clients: Arc::from(clients),
            endpoints,
            upstream_ids,
            connect_timeout,
            rpc_timeout,
            upstream_count,
            required_quorum,
            skew_retries: config.skew_retries(),
        })
    }

    /// Crash-only lock acquisition: a poisoned mutex means a prior handler panicked while
    /// mutating kernel state; abort rather than continuing to serve a corrupted kernel.
    fn lock_kernel(&self) -> MutexGuard<'_, KernelCell> {
        match self.cell.lock() {
            Ok(guard) => guard,
            Err(_) => std::process::abort(),
        }
    }

    pub const fn upstream_count(&self) -> usize {
        self.upstream_count
    }

    pub const fn required_quorum(&self) -> usize {
        self.required_quorum
    }

    pub fn endpoints(&self) -> &[EndpointUrl] {
        &self.endpoints
    }

    pub fn upstream_ids(&self) -> &[UpstreamId] {
        &self.upstream_ids
    }

    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub const fn rpc_timeout(&self) -> Duration {
        self.rpc_timeout
    }

    pub const fn skew_retries(&self) -> usize {
        self.skew_retries
    }

    pub fn active_request_count(&self) -> usize {
        self.lock_kernel().kernel.active_request_count()
    }

    pub fn session_epoch(&self) -> u64 {
        self.lock_kernel().session_epoch
    }

    pub fn verified_header(&self, height: u64) -> Option<Header> {
        self.lock_kernel().kernel.verified_header(height).cloned()
    }

    pub fn verified_tip(&self) -> Option<Header> {
        self.lock_kernel().kernel.verified_tip().cloned()
    }

    pub fn verified_header_count(&self) -> usize {
        self.lock_kernel().kernel.verified_header_count()
    }

    /// Read-only check whether `cursor_id` is an active balance cursor for `selector`.
    pub fn has_balance_cursor(&self, cursor_id: PageCursorId, selector: Identity) -> bool {
        self.lock_kernel()
            .kernel
            .has_balance_cursor(cursor_id, selector)
    }

    fn start_step(&self, make_event: impl FnOnce(RequestId) -> Event) -> (RequestId, Vec<Card>) {
        let mut cell = self.lock_kernel();
        let request_id = cell.alloc_request_id();
        let cards = cell.step(make_event(request_id));
        (request_id, cards)
    }

    fn step(&self, event: Event) -> Vec<Card> {
        self.lock_kernel().step(event)
    }

    async fn execute_query_once(
        &self,
        query: ReadRpc<Option<PageCursorId>>,
        schedule: Option<&AttemptSchedule>,
    ) -> Result<QueryResult, DriverError> {
        if let Some(sched) = schedule {
            if !sched.matches_upstream_ids(&self.upstream_ids) {
                return Err(DriverError::UnexpectedOutcome);
            }
        }

        let (request_id, start_cards) =
            self.start_step(|request_id| Event::StartQuery { request_id, query });

        let mut rpc_tasks: Vec<(UpstreamId, RpcKind, Vec<u8>)> = Vec::new();
        for card in start_cards {
            match card {
                Card::CallRpc {
                    request_id: cid,
                    upstream,
                    call,
                } if cid == request_id => {
                    let rpc_kind = call.rpc_kind();
                    let req_bytes = encode_read_rpc_request(&call);
                    rpc_tasks.push((upstream, rpc_kind, req_bytes));
                }
                Card::QueryResolved {
                    request_id: cid,
                    result,
                } if cid == request_id => return Ok(result),
                Card::QueryFailed {
                    request_id: cid,
                    reason,
                } if cid == request_id => return Err(DriverError::QueryFailed(reason)),
                Card::EventRejected { reason, .. } => {
                    return Err(DriverError::ReducerRejected(reason));
                }
                _ => {}
            }
        }

        // Construct the drop guard BEFORE spawning any task so cancellation or early return
        // always drains every pending upstream in one lock.
        let pending: BTreeSet<UpstreamId> = rpc_tasks.iter().map(|(u, _, _)| *u).collect();
        let mut guard = PendingDrainGuard::new(self, request_id, pending);

        let mut join_set: JoinSet<(UpstreamId, RpcKind, Result<Vec<u8>, TransportFailure>)> =
            JoinSet::new();
        for (upstream, rpc_kind, req_bytes) in rpc_tasks {
            let Some(client) = self.clients.get(usize::from(upstream.0)).cloned() else {
                return Err(DriverError::UnexpectedOutcome);
            };
            let upstream_slots = match schedule {
                None => None,
                Some(sched) => {
                    let Some(slots) = sched.get(upstream).cloned() else {
                        return Err(DriverError::UnexpectedOutcome);
                    };
                    Some(slots)
                }
            };
            join_set.spawn(async move {
                let res = match upstream_slots {
                    None => client.call_raw(rpc_kind, req_bytes).await,
                    Some(slots) => {
                        for decoy in slots.before_real() {
                            if !decoy.delay().is_zero() {
                                tokio::time::sleep(decoy.delay()).await;
                            }
                            let _ = client.call_raw(rpc_kind, decoy.req_bytes().to_vec()).await;
                        }
                        if !slots.real_delay().is_zero() {
                            tokio::time::sleep(slots.real_delay()).await;
                        }
                        let real_res = client.call_raw(rpc_kind, req_bytes).await;
                        for decoy in slots.after_real() {
                            if !decoy.delay().is_zero() {
                                tokio::time::sleep(decoy.delay()).await;
                            }
                            let _ = client.call_raw(rpc_kind, decoy.req_bytes().to_vec()).await;
                        }
                        real_res
                    }
                };
                (upstream, rpc_kind, res)
            });
        }

        let mut resolved: Option<Result<QueryResult, DriverError>> = None;
        let drain_all_cohorts = schedule.is_some();

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((upstream, rpc, res)) => {
                    guard.mark_done(upstream);
                    if resolved.is_none() {
                        let event = match res {
                            Ok(bytes) => Event::ProtoFrame {
                                request_id,
                                upstream,
                                rpc,
                                bytes,
                            },
                            Err(failure) => Event::UpstreamFailed {
                                request_id,
                                upstream,
                                failure,
                            },
                        };
                        if let Some(outcome) = extract_query_card(self.step(event), request_id) {
                            resolved = Some(outcome);
                            if !drain_all_cohorts {
                                break;
                            }
                        }
                    }
                }
                Err(_join_err) => {
                    if resolved.is_none() {
                        let cards = guard.drain_remaining_collect();
                        if let Some(outcome) = extract_query_card(cards, request_id) {
                            resolved = Some(outcome);
                        }
                    }
                    if !drain_all_cohorts {
                        break;
                    }
                }
            }
        }

        resolved.unwrap_or(Err(DriverError::UnexpectedOutcome))
    }

    /// Fetch one quorum-verified `GetBlocks` page, retrying transient `HeightSkew` ONLY on page 1.
    pub async fn blocks_page(
        &self,
        limit: u32,
        max_bytes: u64,
        page: Option<PageCursorId>,
    ) -> Result<(QuorumValue<BlocksSnapshot>, Option<PageCursorId>), DriverError> {
        let mut attempt = 0usize;
        loop {
            let result = self
                .execute_query_once(
                    ReadRpc::GetBlocks {
                        limit,
                        max_bytes,
                        page,
                    },
                    None,
                )
                .await?;
            match result {
                QueryResult::Blocks {
                    outcome,
                    next_cursor,
                } => match unwrap_quorum(outcome) {
                    Ok(qv) => return Ok((qv, next_cursor)),
                    Err(DriverError::HeightSkew(_))
                        if page.is_none() && attempt < self.skew_retries =>
                    {
                        attempt += 1;
                        tokio::time::sleep(SKEW_RETRY_BACKOFF).await;
                    }
                    Err(err) => return Err(err),
                },
                _ => return Err(DriverError::UnexpectedOutcome),
            }
        }
    }

    /// Execute one `WalletGetBalance` page attempt through the single `execute_query_once` loop,
    /// optionally wrapped in a validated per-attempt [`AttemptSchedule`].
    pub async fn execute_balance_attempt(
        &self,
        selector: Identity,
        limit: u32,
        max_bytes: u64,
        page: Option<PageCursorId>,
        schedule: Option<&AttemptSchedule>,
    ) -> Result<
        (
            QuorumValue<nocket_core::rpc::BalanceSnapshot>,
            Option<PageCursorId>,
        ),
        DriverError,
    > {
        let result = self
            .execute_query_once(
                ReadRpc::WalletGetBalance {
                    selector,
                    limit,
                    max_bytes,
                    page,
                },
                schedule,
            )
            .await?;
        match result {
            QueryResult::Balance {
                outcome,
                next_cursor,
            } => unwrap_quorum(outcome).map(|qv| (qv, next_cursor)),
            _ => Err(DriverError::UnexpectedOutcome),
        }
    }

    /// Fetch one quorum-verified `WalletGetBalance` page, retrying transient `HeightSkew` ONLY on page 1.
    pub async fn balance_page(
        &self,
        selector: Identity,
        limit: u32,
        max_bytes: u64,
        page: Option<PageCursorId>,
    ) -> Result<
        (
            QuorumValue<nocket_core::rpc::BalanceSnapshot>,
            Option<PageCursorId>,
        ),
        DriverError,
    > {
        let mut attempt = 0usize;
        loop {
            match self
                .execute_balance_attempt(selector, limit, max_bytes, page, None)
                .await
            {
                Ok(res) => return Ok(res),
                Err(DriverError::HeightSkew(_))
                    if page.is_none() && attempt < self.skew_retries =>
                {
                    attempt += 1;
                    tokio::time::sleep(SKEW_RETRY_BACKOFF).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Fetch a quorum-verified tip and recent block summary (`GetBlocks`).
    pub async fn status(&self) -> Result<QuorumValue<BlocksSnapshot>, DriverError> {
        let (qv, _) = self.blocks_page(STATUS_BLOCKS_LIMIT, 0, None).await?;
        Ok(qv)
    }

    /// Fetch quorum-verified block details by height or block digest (`GetBlockDetails`).
    pub async fn block(
        &self,
        selector: BlockSelector,
    ) -> Result<QuorumValue<BlockDetails>, DriverError> {
        let result = self
            .execute_query_once(ReadRpc::GetBlockDetails { selector }, None)
            .await?;
        match result {
            QueryResult::BlockDetails(outcome) => unwrap_quorum(outcome),
            _ => Err(DriverError::UnexpectedOutcome),
        }
    }

    /// Fetch quorum-verified transaction confirmation location (`GetTransactionBlock`).
    pub async fn tx_block(
        &self,
        tx_id: Digest,
    ) -> Result<QuorumValue<TxLookup<TxBlockRef>>, DriverError> {
        let result = self
            .execute_query_once(ReadRpc::GetTransactionBlock { tx_id }, None)
            .await?;
        match result {
            QueryResult::TransactionBlock(outcome) => unwrap_quorum(outcome),
            _ => Err(DriverError::UnexpectedOutcome),
        }
    }

    /// Fetch quorum-verified transaction details (`GetTransactionDetails`).
    pub async fn tx(&self, tx_id: Digest) -> Result<QuorumValue<TxLookup<TxDetails>>, DriverError> {
        let result = self
            .execute_query_once(ReadRpc::GetTransactionDetails { tx_id }, None)
            .await?;
        match result {
            QueryResult::TransactionDetails(outcome) => unwrap_quorum(outcome),
            _ => Err(DriverError::UnexpectedOutcome),
        }
    }

    /// Fetch quorum-verified mempool acceptance status (`TransactionAccepted`).
    pub async fn tx_accepted(&self, tx_id: Digest) -> Result<QuorumValue<bool>, DriverError> {
        let result = self
            .execute_query_once(ReadRpc::TransactionAccepted { tx_id }, None)
            .await?;
        match result {
            QueryResult::TransactionAccepted(outcome) => unwrap_quorum(outcome),
            _ => Err(DriverError::UnexpectedOutcome),
        }
    }

    /// Fetch a quorum-verified full balance across all snapshot pages (`WalletGetBalance`).
    ///
    /// Intersects agreeing upstreams across every fetched page and enforces page/note ceilings.
    pub async fn balance(&self, selector: Identity) -> Result<VerifiedBalance, DriverError> {
        let mut cursor: Option<PageCursorId> = None;
        let mut pages_fetched = 0usize;
        let mut snapshot_meta: Option<(u64, Digest)> = None;
        let mut notes: Vec<Note> = Vec::new();
        let mut total_nicks = 0u128;
        let mut agreeing_set: Option<BTreeSet<UpstreamId>> = None;

        loop {
            let (qv, next_cursor) = self.balance_page(selector, 0, 0, cursor).await?;

            let page_agreeing: BTreeSet<UpstreamId> = qv.agreeing.iter().copied().collect();
            let intersected = match agreeing_set {
                None => page_agreeing,
                Some(prev) => prev.intersection(&page_agreeing).copied().collect(),
            };
            if intersected.len() < self.required_quorum() {
                return Err(DriverError::QuorumNotMet(QuorumNotMet {
                    required_k: self.required_quorum(),
                    ok_count: intersected.len(),
                    failures: Vec::new(),
                    min_k_window_skew: None,
                    incomparable_pagination: false,
                }));
            }

            if snapshot_meta.is_none() {
                snapshot_meta = Some((qv.value.height, qv.value.block_id));
            }
            pages_fetched += 1;

            if notes.len().saturating_add(qv.value.notes.len()) > MAX_CLI_BALANCE_NOTES {
                return Err(DriverError::TooManyBalanceNotes {
                    max_notes: MAX_CLI_BALANCE_NOTES,
                });
            }
            for note in qv.value.notes {
                total_nicks = total_nicks.saturating_add(u128::from(note.assets));
                notes.push(note);
            }

            match next_cursor {
                None => {
                    let Some((snapshot_height, snapshot_block_id)) = snapshot_meta else {
                        return Err(DriverError::UnexpectedOutcome);
                    };
                    return Ok(VerifiedBalance {
                        height: snapshot_height,
                        block_id: snapshot_block_id,
                        notes,
                        total_nicks,
                        pages_fetched,
                        agreeing: intersected.into_iter().collect(),
                    });
                }
                Some(next) => {
                    if pages_fetched >= MAX_CLI_BALANCE_PAGES {
                        return Err(DriverError::TooManyBalancePages {
                            max_pages: MAX_CLI_BALANCE_PAGES,
                        });
                    }
                    agreeing_set = Some(intersected);
                    cursor = Some(next);
                }
            }
        }
    }

    /// Broadcast a signed transaction once to all configured upstreams (never retried),
    /// returning `Ok(summary)` iff at least `required_quorum` upstreams acknowledged it.
    pub async fn broadcast(
        &self,
        tx_id: Digest,
        raw_tx_bytes: Vec<u8>,
    ) -> Result<BroadcastSummary, DriverError> {
        let (request_id, start_cards) = self.start_step(|request_id| Event::StartBroadcast {
            request_id,
            tx_id,
            raw_tx_bytes,
        });

        let mut tasks: Vec<(UpstreamId, Digest, Vec<u8>)> = Vec::new();
        for card in start_cards {
            match card {
                Card::Broadcast {
                    request_id: cid,
                    upstream,
                    tx_id: card_tx_id,
                    raw_tx_bytes: card_raw_tx,
                } if cid == request_id => {
                    tasks.push((upstream, card_tx_id, card_raw_tx));
                }
                Card::BroadcastResolved {
                    request_id: cid,
                    summary,
                } if cid == request_id => return self.finish_broadcast_quorum(summary),
                Card::EventRejected { reason, .. } => {
                    return Err(DriverError::ReducerRejected(reason));
                }
                _ => {}
            }
        }

        let pending: BTreeSet<UpstreamId> = tasks.iter().map(|(u, _, _)| *u).collect();
        let mut guard = PendingDrainGuard::new(self, request_id, pending);

        let mut join_set: JoinSet<(UpstreamId, Result<Vec<u8>, TransportFailure>)> = JoinSet::new();
        for (upstream, card_tx_id, card_raw_tx) in tasks {
            let Some(client) = self.clients.get(usize::from(upstream.0)).cloned() else {
                return Err(DriverError::UnexpectedOutcome);
            };
            join_set.spawn(async move {
                let res = match encode_broadcast_request(card_tx_id, &card_raw_tx) {
                    Ok(req_bytes) => {
                        client
                            .call_raw(RpcKind::WalletSendTransaction, req_bytes)
                            .await
                    }
                    Err(failure) => Err(failure),
                };
                (upstream, res)
            });
        }

        let mut resolved: Option<Result<BroadcastSummary, DriverError>> = None;

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((upstream, res)) => {
                    guard.mark_done(upstream);
                    let event = match res {
                        Ok(bytes) => Event::ProtoFrame {
                            request_id,
                            upstream,
                            rpc: RpcKind::WalletSendTransaction,
                            bytes,
                        },
                        Err(failure) => Event::UpstreamFailed {
                            request_id,
                            upstream,
                            failure,
                        },
                    };
                    if let Some(outcome) = extract_broadcast_card(self.step(event), request_id) {
                        resolved = Some(outcome);
                        break;
                    }
                }
                Err(_join_err) => {
                    let cards = guard.drain_remaining_collect();
                    if let Some(outcome) = extract_broadcast_card(cards, request_id) {
                        resolved = Some(outcome);
                    }
                    break;
                }
            }
        }

        let summary = resolved.unwrap_or(Err(DriverError::UnexpectedOutcome))?;
        self.finish_broadcast_quorum(summary)
    }

    fn finish_broadcast_quorum(
        &self,
        summary: BroadcastSummary,
    ) -> Result<BroadcastSummary, DriverError> {
        if summary.accepted.len() >= self.required_quorum {
            Ok(summary)
        } else {
            Err(DriverError::BroadcastQuorumNotMet {
                accepted: summary.accepted.len(),
                total: self.upstream_count,
                required_k: self.required_quorum,
                failures: summary.failed,
            })
        }
    }

    /// Validate `NPK1` pack framing/linkage without running STARK verification or mutating state,
    /// returning `(first_height, last_height)`.
    pub fn plan_pack_bounds(&self, pack_bytes: &[u8]) -> Result<(u64, u64), DriverError> {
        let cell = self.lock_kernel();
        match cell
            .kernel
            .plan_pack_verification(RequestId(0), pack_bytes.to_vec())
        {
            Ok(plan) => Ok((plan.first_height(), plan.last_height())),
            Err(PackPlanError::Verify(err)) => Err(DriverError::ProofPackRejected(err)),
            Err(PackPlanError::Reducer(err)) => Err(DriverError::ReducerRejected(err)),
        }
    }

    /// Verify a raw `NPK1` proof-pack blob via `nocket-core`'s native CPU verifier.
    /// Holds a single kernel lock across planning, wall-clock future-timestamp validation, and
    /// `Event::ProofPack` commit (zero TOCTOU window, zero extra pack clone).
    pub fn verify_pack(&self, pack_bytes: Vec<u8>) -> Result<VerifiedPackSummary, DriverError> {
        let now_unix_secs = wall_clock_unix_secs().map_err(DriverError::ProofPackRejected)?;
        let (request_id, cards) = {
            let mut cell = self.lock_kernel();
            let plan = cell
                .kernel
                .plan_pack_verification(RequestId(0), pack_bytes)
                .map_err(|err| match err {
                    PackPlanError::Verify(e) => DriverError::ProofPackRejected(e),
                    PackPlanError::Reducer(e) => DriverError::ReducerRejected(e),
                })?;
            plan.check_timestamps_not_in_future(now_unix_secs)
                .map_err(DriverError::ProofPackRejected)?;
            let bytes = plan.into_bytes();
            let request_id = cell.alloc_request_id();
            let cards = cell.step(Event::ProofPack { request_id, bytes });
            (request_id, cards)
        };
        for card in cards {
            match card {
                Card::ProofPackVerified {
                    request_id: cid,
                    first_height,
                    last_height,
                    tip,
                    reorg_fork_height: _,
                } if cid == request_id => {
                    return Ok(VerifiedPackSummary {
                        first_height,
                        last_height,
                        tip,
                    });
                }
                Card::ProofPackRejected {
                    request_id: cid,
                    error,
                } if cid == request_id => return Err(DriverError::ProofPackRejected(error)),
                Card::EventRejected { reason, .. } => {
                    return Err(DriverError::ReducerRejected(reason));
                }
                _ => {}
            }
        }
        Err(DriverError::UnexpectedOutcome)
    }
}

#[cfg(test)]
mod tests {
    use nocket_core::rpc::{
        BalanceReply, BalanceSnapshot, NoteDataEntry, NoteName, NotePayload, OperatorRpcError,
        RpcErrorCode,
    };

    use super::*;

    fn d(belts: [u64; 5]) -> Digest {
        match Digest::from_belts(belts) {
            Ok(v) => v,
            Err(e) => panic!("valid test digest: {e}"),
        }
    }

    #[test]
    fn redacted_display_never_leaks_note_names_cursors_or_operator_ansi_text() {
        let secret_note_first = d([7, 8, 9, 10, 11]);
        let secret_note_last = d([12, 13, 14, 15, 16]);
        let note = Note {
            origin_page: 205_500,
            name: NoteName {
                first: secret_note_first,
                last: secret_note_last,
            },
            assets: 123_456,
            payload: NotePayload::V1 {
                note_data: vec![NoteDataEntry {
                    key: "SECRET_KEY_TAG".to_owned(),
                    blob: b"SECRET_BLOB".to_vec(),
                }],
            },
        };
        let div = DriverError::Divergence(Box::new(Divergence::ConflictingBalance {
            height: 205_500,
            left: (
                UpstreamId(0),
                BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d([1, 2, 3, 4, 5]),
                        notes: vec![note],
                    },
                    next_page_token: "SECRET_CURSOR_999".to_owned(),
                },
            ),
            right: (
                UpstreamId(1),
                BalanceReply {
                    snapshot: BalanceSnapshot {
                        height: 205_500,
                        block_id: d([6, 7, 8, 9, 10]),
                        notes: Vec::new(),
                    },
                    next_page_token: "SECRET_CURSOR_888".to_owned(),
                },
            ),
        }));
        let div_str = div.to_string();
        assert!(!div_str.contains("SECRET_CURSOR_999"));
        assert!(!div_str.contains("SECRET_CURSOR_888"));
        assert!(!div_str.contains("SECRET_KEY_TAG"));
        assert!(!div_str.contains(&secret_note_first.to_base58()));
        assert!(!div_str.contains(&secret_note_last.to_base58()));
        assert!(div_str.contains("notes=1"));
        assert!(div_str.contains("has_more=true"));
        assert_eq!(div.exit_code(), ExitCode::from(3));

        let qnm = DriverError::QuorumNotMet(QuorumNotMet {
            required_k: 2,
            ok_count: 1,
            failures: vec![(
                UpstreamId(1),
                UpstreamFailure::Rpc(OperatorRpcError {
                    code: RpcErrorCode::InternalError,
                    message: "\x1b[31mINJECT\x1b[0m".to_owned(),
                    details: Some("SECRET_DETAIL_XYZ".to_owned()),
                }),
            )],
            min_k_window_skew: None,
            incomparable_pagination: false,
        });
        let qnm_str = qnm.to_string();
        assert!(!qnm_str.contains("INJECT"));
        assert!(!qnm_str.contains('\x1b'));
        assert!(!qnm_str.contains("SECRET_DETAIL_XYZ"));
        assert!(qnm_str.contains("rpc(InternalError)"));
        assert_eq!(qnm.exit_code(), ExitCode::from(4));

        let bqnm = DriverError::BroadcastQuorumNotMet {
            accepted: 1,
            total: 2,
            required_k: 2,
            failures: vec![(
                UpstreamId(1),
                UpstreamFailure::Rpc(OperatorRpcError {
                    code: RpcErrorCode::PokeFailed,
                    message: "\x1b[31mBAD_TX_MSG\x1b[0m".to_owned(),
                    details: Some("SECRET_TX_DETAIL".to_owned()),
                }),
            )],
        };
        let bqnm_str = bqnm.to_string();
        assert!(bqnm_str.contains("accepted=1/2"));
        assert!(bqnm_str.contains("required_k=2"));
        assert!(bqnm_str.contains("rpc(PokeFailed)"));
        assert!(!bqnm_str.contains("BAD_TX_MSG"));
        assert!(!bqnm_str.contains("SECRET_TX_DETAIL"));
        assert_eq!(bqnm.exit_code(), ExitCode::from(4));
    }

    #[test]
    fn driver_error_exit_codes_are_deterministic() {
        assert_eq!(
            DriverError::HeightSkew(HeightSkew {
                observed_heights: vec![],
                window_skew: 1,
                max_allowed_skew: 2,
            })
            .exit_code(),
            ExitCode::from(4)
        );
        assert_eq!(
            DriverError::PropagationSkew(PropagationSkew {
                positive: vec![UpstreamId(0)],
                negative: vec![UpstreamId(1)],
            })
            .exit_code(),
            ExitCode::from(4)
        );
        assert_eq!(
            DriverError::TooManyBalancePages { max_pages: 64 }.exit_code(),
            ExitCode::from(4)
        );
        assert_eq!(
            DriverError::TooManyBalanceNotes { max_notes: 20_000 }.exit_code(),
            ExitCode::from(4)
        );
        assert_eq!(
            DriverError::UnexpectedOutcome.exit_code(),
            ExitCode::from(4)
        );
    }
}
