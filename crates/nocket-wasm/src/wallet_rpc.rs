//! Pure `#![no_std] + alloc`, `#[forbid(unsafe_code)]` domain quorum reducers for the 3 wallet
//! RPCs (`WalletGetBalance`, `WalletSendTransaction`, `TransactionAccepted`).
//!
//! Workspace Laws (`TC-01`, `TC-07`):
//! - ZERO JSON, ZERO Base64, ZERO gRPC-Web framing (`grpc_web.rs`), and ZERO
//!   `wasm_bindgen` / `JsValue` coupling.
//! - Calls `nocket_core::quorum::{quorum_balance_at_tip, quorum_broadcast, quorum_tx_accepted}`
//!   verbatim (isolating per-upstream `first_name` mismatches as `MoldError::InconsistentField`).
//! - Pre-finalization errors (`InvalidUpstreamId`, `DuplicateUpstreamReply`, `RoundIncomplete`,
//!   `PageNotFinalized`, `NoMorePages`, `RoundAlreadyFinalized`) leave round state intact.
//! - Post-completeness finalize failures take & drop `replies` via `core::mem::take` and transition
//!   the round to terminal `Complete` / `finalized = true` so finalized rounds retain O(1) heap.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use nocket_core::quorum::{
    quorum_balance_at_tip, quorum_broadcast, quorum_tx_accepted, BroadcastSummary, KofN, KofNError,
    QuorumOutcome, SkewPolicy, UpstreamFailure, UpstreamId, UpstreamReply, MAX_UPSTREAMS,
};
use nocket_core::rpc::{
    BalanceReply, MoldError, Note, NoteName, MAX_BALANCE_NOTES, MAX_BALANCE_PAGES,
};
use nocket_core::Digest;

/// Maximum caller-configurable block-height skew accepted on [`BalanceSessionState`].
pub const MAX_WALLET_HEIGHT_SKEW: u64 = 64;

/// Pure domain reducer error variants (exhaustive via `error_code_table!`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoundOwnError {
    InvalidUpstreamId,
    DuplicateUpstreamReply,
    RoundAlreadyFinalized,
    RoundIncomplete,
    ExpectedFirstNameMismatch,
    SnapshotCursorMismatch,
    CursorProgressViolation,
    TooManyBalancePages,
    TooManyBalanceNotes,
    HeightSkewTooLarge,
    NoMorePages,
    PageNotFinalized,
    Divergence,
    HeightSkew,
    PropagationSkew,
    QuorumNotMet,
    IncomparablePagination,
    InvalidQuorumInput,
    VerifiedHeaderMismatch,
    StaleBalanceSnapshot,
}

error_code_table!(pub(crate) ROUND_ERROR_CODES, pub(crate) round_own_error_code, RoundOwnError => {
    RoundOwnError::InvalidUpstreamId => "invalid_upstream_id",
    RoundOwnError::DuplicateUpstreamReply => "duplicate_upstream_reply",
    RoundOwnError::RoundAlreadyFinalized => "round_already_finalized",
    RoundOwnError::RoundIncomplete => "round_incomplete",
    RoundOwnError::ExpectedFirstNameMismatch => "expected_first_name_mismatch",
    RoundOwnError::SnapshotCursorMismatch => "snapshot_cursor_mismatch",
    RoundOwnError::CursorProgressViolation => "cursor_progress_violation",
    RoundOwnError::TooManyBalancePages => "too_many_balance_pages",
    RoundOwnError::TooManyBalanceNotes => "too_many_balance_notes",
    RoundOwnError::HeightSkewTooLarge => "height_skew_too_large",
    RoundOwnError::NoMorePages => "no_more_pages",
    RoundOwnError::PageNotFinalized => "page_not_finalized",
    RoundOwnError::Divergence => "divergence",
    RoundOwnError::HeightSkew => "height_skew",
    RoundOwnError::PropagationSkew => "propagation_skew",
    RoundOwnError::QuorumNotMet => "quorum_not_met",
    RoundOwnError::IncomparablePagination => "incomparable_pagination",
    RoundOwnError::InvalidQuorumInput => "invalid_quorum_input",
    RoundOwnError::VerifiedHeaderMismatch => "verified_header_mismatch",
    RoundOwnError::StaleBalanceSnapshot => "stale_balance_snapshot",
});

/// Closed pure domain error enum returned by [`reduce_balance`], [`reduce_broadcast`], and
/// [`reduce_tx_accepted`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoundError {
    Policy(KofNError),
    Own(RoundOwnError),
}

fn build_policy(required_k: u16, upstream_count: u16) -> Result<KofN, RoundError> {
    if usize::from(upstream_count) > MAX_UPSTREAMS {
        return Err(RoundError::Policy(KofNError::TooManyUpstreams));
    }
    let upstreams: Vec<UpstreamId> = (0..upstream_count).map(UpstreamId).collect();
    KofN::new(usize::from(required_k), upstreams).map_err(RoundError::Policy)
}

/// Closed lifecycle phase of a multi-page cursor-pinned `WalletGetBalance` quorum session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BalancePhase {
    CollectingPage,
    AwaitingNextPage,
    Complete,
}

/// Pure multi-page cursor-pinned `WalletGetBalance` quorum state.
pub struct BalanceSessionState {
    expected_first_name: Digest,
    policy: KofN,
    skew: SkewPolicy,
    phase: BalancePhase,
    replies: Vec<UpstreamReply<BalanceReply>>,
    pinned_snapshot: Option<(u64, Digest)>,
    last_note_name: Option<NoteName>,
    agreeing_set: Option<BTreeSet<UpstreamId>>,
    pages_fetched: usize,
    total_notes: usize,
}

impl BalanceSessionState {
    pub fn new(
        expected_first_name: Digest,
        required_k: u16,
        upstream_count: u16,
        max_height_skew: u64,
    ) -> Result<Self, RoundError> {
        let policy = build_policy(required_k, upstream_count)?;
        if max_height_skew > MAX_WALLET_HEIGHT_SKEW {
            return Err(RoundError::Own(RoundOwnError::HeightSkewTooLarge));
        }
        Ok(Self {
            expected_first_name,
            policy,
            skew: SkewPolicy { max_height_skew },
            phase: BalancePhase::CollectingPage,
            replies: Vec::with_capacity(usize::from(upstream_count)),
            pinned_snapshot: None,
            last_note_name: None,
            agreeing_set: None,
            pages_fetched: 0,
            total_notes: 0,
        })
    }

    fn is_expected_upstream(&self, id: UpstreamId) -> bool {
        match &self.agreeing_set {
            Some(set) => set.contains(&id),
            None => self.policy.upstreams().binary_search(&id).is_ok(),
        }
    }

    fn expected_upstream_count(&self) -> usize {
        match &self.agreeing_set {
            Some(set) => set.len(),
            None => self.policy.n(),
        }
    }

    #[cfg(test)]
    pub(crate) fn replies_is_empty(&self) -> bool {
        self.replies.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn phase(&self) -> BalancePhase {
        self.phase
    }
}

/// Closed event union for [`reduce_balance`].
pub enum BalanceEvent {
    PushReply {
        upstream: UpstreamId,
        reply: Result<BalanceReply, UpstreamFailure>,
    },
    FinalizePage,
    BeginNextPage,
}

/// Quorum-verified page product emitted by [`reduce_balance`] on `FinalizePage`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBalancePage {
    pub height: u64,
    pub block_id: Digest,
    /// Strictly ascending `UpstreamId`s agreeing on this page (`len >= k`).
    pub agreeing: Vec<UpstreamId>,
    pub has_more: bool,
    /// Per-upstream non-empty pagination cursors when `has_more`, empty when `!has_more`.
    pub next_page_tokens: BTreeMap<UpstreamId, String>,
    pub notes: Vec<Note>,
}

const FIRST_NAME_MISMATCH_FIELD: &str = "balance.notes.first_name";

/// Pure `(BalanceSessionState, BalanceEvent) -> Result<Option<VerifiedBalancePage>, RoundError>`
/// reducer without an external PoW verifier anchor.
pub fn reduce_balance(
    state: &mut BalanceSessionState,
    event: BalanceEvent,
) -> Result<Option<VerifiedBalancePage>, RoundError> {
    reduce_balance_with_verifier(state, event, None, |_, _, _| Ok(()))
}

/// Pure `(BalanceSessionState, BalanceEvent)` reducer cross-checked against a PoW verifier anchor
/// (`verified_tip_height` + single-owner snapshot verification callback).
pub fn reduce_balance_with_verifier<F>(
    state: &mut BalanceSessionState,
    event: BalanceEvent,
    verified_tip_height: Option<u64>,
    verify_snapshot: F,
) -> Result<Option<VerifiedBalancePage>, RoundError>
where
    F: FnOnce(u64, Digest, u64) -> Result<(), RoundOwnError>,
{
    match event {
        BalanceEvent::PushReply { upstream, reply } => {
            if state.phase != BalancePhase::CollectingPage {
                return Err(RoundError::Own(RoundOwnError::RoundAlreadyFinalized));
            }
            if !state.is_expected_upstream(upstream) {
                return Err(RoundError::Own(RoundOwnError::InvalidUpstreamId));
            }
            if state.replies.iter().any(|r| r.upstream == upstream) {
                return Err(RoundError::Own(RoundOwnError::DuplicateUpstreamReply));
            }
            // Isolate any single upstream returning notes for a mismatched `first_name` before
            // quorum evaluation so 1 Byzantine upstream in `2-of-3` cannot cause false Divergence.
            let outcome = match reply {
                Ok(bal)
                    if bal
                        .snapshot
                        .notes
                        .iter()
                        .any(|note| note.name.first != state.expected_first_name) =>
                {
                    Err(UpstreamFailure::Mold(MoldError::InconsistentField(
                        FIRST_NAME_MISMATCH_FIELD,
                    )))
                }
                other => other,
            };
            state.replies.push(UpstreamReply { upstream, outcome });
            Ok(None)
        }
        BalanceEvent::BeginNextPage => match state.phase {
            BalancePhase::CollectingPage => Err(RoundError::Own(RoundOwnError::PageNotFinalized)),
            BalancePhase::Complete => Err(RoundError::Own(RoundOwnError::NoMorePages)),
            BalancePhase::AwaitingNextPage => {
                if state.pages_fetched >= MAX_BALANCE_PAGES {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::TooManyBalancePages));
                }
                state.replies.clear();
                state.phase = BalancePhase::CollectingPage;
                Ok(None)
            }
        },
        BalanceEvent::FinalizePage => {
            if state.phase != BalancePhase::CollectingPage {
                return Err(RoundError::Own(RoundOwnError::RoundAlreadyFinalized));
            }
            if state.replies.len() != state.expected_upstream_count() {
                return Err(RoundError::Own(RoundOwnError::RoundIncomplete));
            }

            // Take & drop replies BEFORE any post-quorum allocation or error return (`SEC-05`).
            let replies = core::mem::take(&mut state.replies);

            let page_policy = match &state.agreeing_set {
                None => state.policy.clone(),
                Some(set) => {
                    let upstreams: Vec<UpstreamId> = set.iter().copied().collect();
                    match KofN::new(state.policy.k(), upstreams) {
                        Ok(p) => p,
                        Err(e) => {
                            drop(replies);
                            state.phase = BalancePhase::Complete;
                            return Err(RoundError::Policy(e));
                        }
                    }
                }
            };

            let outcome =
                quorum_balance_at_tip(&replies, &page_policy, state.skew, verified_tip_height);
            drop(replies);

            let qv = match outcome {
                QuorumOutcome::Quorum(qv) => qv,
                QuorumOutcome::Divergence(_) => {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::Divergence));
                }
                QuorumOutcome::HeightSkew(_) => {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::HeightSkew));
                }
                QuorumOutcome::PropagationSkew(_) => {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::PropagationSkew));
                }
                QuorumOutcome::QuorumNotMet(qnm) => {
                    state.phase = BalancePhase::Complete;
                    let first_name_mismatches = qnm
                        .failures
                        .iter()
                        .filter(|(_, f)| {
                            matches!(
                                f,
                                UpstreamFailure::Mold(MoldError::InconsistentField(field))
                                    if *field == FIRST_NAME_MISMATCH_FIELD
                            )
                        })
                        .count();
                    return Err(RoundError::Own(
                        if first_name_mismatches >= page_policy.k() {
                            RoundOwnError::ExpectedFirstNameMismatch
                        } else if qnm.incomparable_pagination {
                            RoundOwnError::IncomparablePagination
                        } else {
                            RoundOwnError::QuorumNotMet
                        },
                    ));
                }
                QuorumOutcome::InvalidInput(_) => {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::InvalidQuorumInput));
                }
            };

            // Cross-check resolved `(height, block_id)` against PoW-verified headers & checkpoint.
            if let Err(err) = verify_snapshot(
                qv.value.height,
                qv.value.block_id,
                state.skew.max_height_skew,
            ) {
                state.phase = BalancePhase::Complete;
                return Err(RoundError::Own(err));
            }

            // Pin cross-page snapshot `(height, block_id)`.
            if let Some((pinned_height, pinned_block_id)) = state.pinned_snapshot {
                if qv.value.height != pinned_height || qv.value.block_id != pinned_block_id {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::SnapshotCursorMismatch));
                }
            }

            // Enforce strict monotonic note-name cursor progress across pages (matches
            // `nocket_core::reducer` `CursorGuard::Balance` — empty continuation pages fail closed).
            if let Some(prev_last) = state.last_note_name {
                let valid_progress = qv
                    .value
                    .notes
                    .first()
                    .is_some_and(|first_note| first_note.name > prev_last);
                if !valid_progress {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::CursorProgressViolation));
                }
            }

            // Intersect agreeing upstreams across pages and ensure `>= k` survive.
            let mut agreeing = qv.agreeing;
            agreeing.sort();
            let next_agreeing_set = match &state.agreeing_set {
                Some(prev_set) => {
                    let intersected: BTreeSet<UpstreamId> = agreeing
                        .iter()
                        .copied()
                        .filter(|id| prev_set.contains(id))
                        .collect();
                    if intersected.len() < state.policy.k() {
                        state.phase = BalancePhase::Complete;
                        return Err(RoundError::Own(RoundOwnError::QuorumNotMet));
                    }
                    agreeing = intersected.iter().copied().collect();
                    intersected
                }
                None => agreeing.iter().copied().collect(),
            };

            let new_total_notes = match state.total_notes.checked_add(qv.value.notes.len()) {
                Some(n) if n <= MAX_BALANCE_NOTES => n,
                _ => {
                    state.phase = BalancePhase::Complete;
                    return Err(RoundError::Own(RoundOwnError::TooManyBalanceNotes));
                }
            };

            let has_more = agreeing.iter().any(|id| {
                qv.next_page_tokens
                    .get(id)
                    .is_some_and(|tok| !tok.is_empty())
            });
            let mut next_page_tokens = BTreeMap::new();
            if has_more {
                for &id in &agreeing {
                    let Some(tok) = qv.next_page_tokens.get(&id).filter(|tok| !tok.is_empty())
                    else {
                        state.phase = BalancePhase::Complete;
                        return Err(RoundError::Own(RoundOwnError::InvalidQuorumInput));
                    };
                    next_page_tokens.insert(id, tok.clone());
                }
            }

            state.pages_fetched += 1;
            state.total_notes = new_total_notes;
            state.pinned_snapshot = Some((qv.value.height, qv.value.block_id));
            if let Some(last_note) = qv.value.notes.last() {
                state.last_note_name = Some(last_note.name);
            }
            state.agreeing_set = Some(next_agreeing_set);
            state.phase = if has_more {
                BalancePhase::AwaitingNextPage
            } else {
                BalancePhase::Complete
            };

            Ok(Some(VerifiedBalancePage {
                height: qv.value.height,
                block_id: qv.value.block_id,
                agreeing,
                has_more,
                next_page_tokens,
                notes: qv.value.notes,
            }))
        }
    }
}

/// Pure `WalletSendTransaction` broadcast round state.
pub struct BroadcastRoundState {
    policy: KofN,
    replies: Vec<UpstreamReply<()>>,
    finalized: bool,
}

impl BroadcastRoundState {
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, RoundError> {
        let policy = build_policy(required_k, upstream_count)?;
        Ok(Self {
            policy,
            replies: Vec::with_capacity(usize::from(upstream_count)),
            finalized: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn replies_is_empty(&self) -> bool {
        self.replies.is_empty()
    }
}

/// Closed event union for [`reduce_broadcast`].
pub enum BroadcastEvent {
    PushReply {
        upstream: UpstreamId,
        reply: Result<(), UpstreamFailure>,
    },
    Finalize,
}

/// Verified broadcast summary product emitted by [`reduce_broadcast`] on `Finalize`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBroadcast {
    pub required_k: u16,
    pub quorum_met: bool,
    pub summary: BroadcastSummary,
}

/// Pure `(BroadcastRoundState, BroadcastEvent) -> Result<Option<VerifiedBroadcast>, RoundError>` reducer.
pub fn reduce_broadcast(
    state: &mut BroadcastRoundState,
    event: BroadcastEvent,
) -> Result<Option<VerifiedBroadcast>, RoundError> {
    match event {
        BroadcastEvent::PushReply { upstream, reply } => {
            if state.finalized {
                return Err(RoundError::Own(RoundOwnError::RoundAlreadyFinalized));
            }
            if state.policy.upstreams().binary_search(&upstream).is_err() {
                return Err(RoundError::Own(RoundOwnError::InvalidUpstreamId));
            }
            if state.replies.iter().any(|r| r.upstream == upstream) {
                return Err(RoundError::Own(RoundOwnError::DuplicateUpstreamReply));
            }
            state.replies.push(UpstreamReply {
                upstream,
                outcome: reply,
            });
            Ok(None)
        }
        BroadcastEvent::Finalize => {
            if state.finalized {
                return Err(RoundError::Own(RoundOwnError::RoundAlreadyFinalized));
            }
            if state.replies.len() != state.policy.n() {
                return Err(RoundError::Own(RoundOwnError::RoundIncomplete));
            }
            let replies = core::mem::take(&mut state.replies);
            state.finalized = true;
            let summary = quorum_broadcast(&replies, &state.policy)
                .map_err(|_| RoundError::Own(RoundOwnError::InvalidQuorumInput))?;
            drop(replies);
            let required_k = u16::try_from(state.policy.k())
                .map_err(|_| RoundError::Own(RoundOwnError::InvalidQuorumInput))?;
            let quorum_met = summary.accepted.len() >= state.policy.k();
            Ok(Some(VerifiedBroadcast {
                required_k,
                quorum_met,
                summary,
            }))
        }
    }
}

/// Pure `TransactionAccepted` quorum round state.
pub struct TxAcceptedRoundState {
    policy: KofN,
    replies: Vec<UpstreamReply<bool>>,
    finalized: bool,
}

impl TxAcceptedRoundState {
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, RoundError> {
        let policy = build_policy(required_k, upstream_count)?;
        Ok(Self {
            policy,
            replies: Vec::with_capacity(usize::from(upstream_count)),
            finalized: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn replies_is_empty(&self) -> bool {
        self.replies.is_empty()
    }
}

/// Closed event union for [`reduce_tx_accepted`].
pub enum TxAcceptedEvent {
    PushReply {
        upstream: UpstreamId,
        reply: Result<bool, UpstreamFailure>,
    },
    Finalize,
}

/// Quorum-verified `TransactionAccepted` product emitted by [`reduce_tx_accepted`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedTxAccepted {
    pub accepted: bool,
    pub agreeing: Vec<UpstreamId>,
}

/// Pure `(TxAcceptedRoundState, TxAcceptedEvent) -> Result<Option<VerifiedTxAccepted>, RoundError>` reducer.
pub fn reduce_tx_accepted(
    state: &mut TxAcceptedRoundState,
    event: TxAcceptedEvent,
) -> Result<Option<VerifiedTxAccepted>, RoundError> {
    match event {
        TxAcceptedEvent::PushReply { upstream, reply } => {
            if state.finalized {
                return Err(RoundError::Own(RoundOwnError::RoundAlreadyFinalized));
            }
            if state.policy.upstreams().binary_search(&upstream).is_err() {
                return Err(RoundError::Own(RoundOwnError::InvalidUpstreamId));
            }
            if state.replies.iter().any(|r| r.upstream == upstream) {
                return Err(RoundError::Own(RoundOwnError::DuplicateUpstreamReply));
            }
            state.replies.push(UpstreamReply {
                upstream,
                outcome: reply,
            });
            Ok(None)
        }
        TxAcceptedEvent::Finalize => {
            if state.finalized {
                return Err(RoundError::Own(RoundOwnError::RoundAlreadyFinalized));
            }
            if state.replies.len() != state.policy.n() {
                return Err(RoundError::Own(RoundOwnError::RoundIncomplete));
            }
            let replies = core::mem::take(&mut state.replies);
            state.finalized = true;
            let outcome = quorum_tx_accepted(&replies, &state.policy);
            drop(replies);

            match outcome {
                QuorumOutcome::Quorum(qv) => {
                    let mut agreeing = qv.agreeing;
                    agreeing.sort();
                    Ok(Some(VerifiedTxAccepted {
                        accepted: qv.value,
                        agreeing,
                    }))
                }
                QuorumOutcome::Divergence(_) => Err(RoundError::Own(RoundOwnError::Divergence)),
                QuorumOutcome::HeightSkew(_) => Err(RoundError::Own(RoundOwnError::HeightSkew)),
                QuorumOutcome::PropagationSkew(_) => {
                    Err(RoundError::Own(RoundOwnError::PropagationSkew))
                }
                QuorumOutcome::QuorumNotMet(_) => Err(RoundError::Own(RoundOwnError::QuorumNotMet)),
                QuorumOutcome::InvalidInput(_) => {
                    Err(RoundError::Own(RoundOwnError::InvalidQuorumInput))
                }
            }
        }
    }
}
