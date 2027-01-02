//! Pure `k-of-n` quorum and divergence engine.
//!
//! Universal overlay evaluation order across all read evaluators:
//! 0. Validate & sort replies ascending by [`UpstreamId`] (`InvalidInput` on unknown/duplicate).
//! 1. Global hard conflict scan across ALL `Ok` replies (any conflict -> immediate [`Divergence`]).
//! 2. Conflict-free `k`-agreement (unique `>= k` group -> [`QuorumOutcome::Quorum`]; multiple
//!    distinct `>= k` height groups/windows -> [`QuorumOutcome::HeightSkew`]).
//! 3. Residual skew classification ([`PropagationSkew`], [`HeightSkew`], or [`QuorumNotMet`]).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use nocket_pow::{Digest, Header, VerifyError, Work};

use crate::filter::{BlockFilter, FilterError};
use crate::rpc::{
    BalanceReply, BalanceSnapshot, BlockDetails, BlockDetailsReply, BlockSummary, BlocksReply,
    BlocksSnapshot, MoldError, OperatorRpcError, TxBlockRef, TxDetails, TxLookup,
};

/// Maximum configured independent upstreams in a [`KofN`] policy.
pub const MAX_UPSTREAMS: usize = 32;
/// Default maximum tolerated block-height tip skew across independent upstreams.
pub const DEFAULT_MAX_HEIGHT_SKEW: u64 = 2;

/// Opaque numeric identifier for a configured independent upstream operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UpstreamId(pub u16);

/// Closed error enum for invalid [`KofN`] policies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KofNError {
    ZeroQuorum,
    EmptyUpstreams,
    QuorumExceedsUpstreams,
    TooManyUpstreams,
    DuplicateUpstream(UpstreamId),
}

impl fmt::Display for KofNError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroQuorum => write!(f, "quorum k must be at least 1"),
            Self::EmptyUpstreams => write!(f, "upstreams list must be non-empty"),
            Self::QuorumExceedsUpstreams => {
                write!(f, "quorum k exceeds configured upstreams count")
            }
            Self::TooManyUpstreams => write!(f, "configured upstreams exceeds MAX_UPSTREAMS"),
            Self::DuplicateUpstream(id) => write!(f, "duplicate upstream id: {}", id.0),
        }
    }
}

impl core::error::Error for KofNError {}

/// Validated `k-of-n` quorum policy (`1 <= k <= upstreams.len() <= MAX_UPSTREAMS`, unique sorted IDs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KofN {
    k: usize,
    upstreams: Vec<UpstreamId>,
}

impl KofN {
    /// Construct a validated `k-of-n` policy, failing closed on zero `k`, empty/overlong lists,
    /// `k > n`, or duplicate upstream IDs.
    pub fn new(k: usize, mut upstreams: Vec<UpstreamId>) -> Result<Self, KofNError> {
        if upstreams.is_empty() {
            return Err(KofNError::EmptyUpstreams);
        }
        if upstreams.len() > MAX_UPSTREAMS {
            return Err(KofNError::TooManyUpstreams);
        }
        if k == 0 {
            return Err(KofNError::ZeroQuorum);
        }
        if k > upstreams.len() {
            return Err(KofNError::QuorumExceedsUpstreams);
        }
        upstreams.sort();
        if let Some(pair) = upstreams.windows(2).find(|w| w[0] == w[1]) {
            return Err(KofNError::DuplicateUpstream(pair[0]));
        }
        Ok(Self { k, upstreams })
    }

    pub const fn k(&self) -> usize {
        self.k
    }

    pub fn n(&self) -> usize {
        self.upstreams.len()
    }

    pub fn upstreams(&self) -> &[UpstreamId] {
        &self.upstreams
    }

    fn contains(&self, id: UpstreamId) -> bool {
        self.upstreams.binary_search(&id).is_ok()
    }
}

/// Height-skew tolerance policy for height-indexed quorum reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SkewPolicy {
    pub max_height_skew: u64,
}

impl SkewPolicy {
    pub const fn default_policy() -> Self {
        Self {
            max_height_skew: DEFAULT_MAX_HEIGHT_SKEW,
        }
    }
}

/// One upstream's molded reply or failure for a quorum round.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamReply<T> {
    pub upstream: UpstreamId,
    pub outcome: Result<T, UpstreamFailure>,
}

/// Classified per-upstream failure in a quorum round.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpstreamFailure {
    Transport,
    Timeout,
    Mold(MoldError),
    Rpc(OperatorRpcError),
    Verify(VerifyError),
    Filter(FilterError),
}

/// Closed outcome product returned by all read quorum evaluators.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuorumOutcome<T> {
    /// At least `k` distinct configured upstreams agreed with zero hard conflicts.
    Quorum(QuorumValue<T>),
    /// Hard protocol conflict across replying upstreams — NEVER suppressed by skew or partial agreement.
    Divergence(Box<Divergence>),
    /// No hard conflict; replies are split across heights (either two distinct heights/windows each
    /// reached `>= k`, a single `>= k` group/window lags a leading `Ok` upstream beyond
    /// `max_height_skew` without PoW-fresh confirmation, or no group reached `k` while a `>= k`
    /// subset sits within `max_height_skew`).
    HeightSkew(HeightSkew),
    /// No hard conflict; operators disagree on mempool/propagation state (`Confirmed` vs `Pending`,
    /// or `TransactionAccepted` `true` vs `false`) across `>= k` usable replies.
    PropagationSkew(PropagationSkew),
    /// Fewer than `k` compatible replies reached agreement.
    QuorumNotMet(QuorumNotMet),
    /// Caller supplied an unknown or duplicate `UpstreamId`.
    InvalidInput(QuorumInputError),
}

/// Agreed quorum value plus operator-local cursor/stat metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumValue<T> {
    pub value: T,
    /// Sorted list of configured `UpstreamId`s that agreed on `value` (`len >= k`).
    pub agreeing: Vec<UpstreamId>,
    /// Per-upstream opaque pagination cursors (populated for `quorum_balance` & `quorum_blocks`).
    pub next_page_tokens: BTreeMap<UpstreamId, String>,
    /// Optional consensus-agreed node-local `raw_page_bytes` (`quorum_block_details` only).
    pub agreed_raw_page_bytes: Option<u64>,
}

/// Height split preventing a single consensus snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeightSkew {
    /// Sorted `(upstream, observed_height)` across all `Ok` replies.
    pub observed_heights: Vec<(UpstreamId, u64)>,
    /// Observed height span (`hi - lo`): on the Phase 3 path, the minimum span of a `>= k`
    /// subset (`<= max_allowed_skew`); on the Phase 2 dual-`k` or leading-outlier skew paths,
    /// the observed span across the leading height and selected/lower `>= k` height (which MAY
    /// exceed `max_allowed_skew`).
    pub window_skew: u64,
    pub max_allowed_skew: u64,
}

/// Mempool/confirmation propagation race across `>= k` usable replies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PropagationSkew {
    pub positive: Vec<UpstreamId>,
    pub negative: Vec<UpstreamId>,
}

/// Insufficient compatible replies to reach `k`-agreement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumNotMet {
    pub required_k: usize,
    pub ok_count: usize,
    pub failures: Vec<(UpstreamId, UpstreamFailure)>,
    /// Set when `ok_count >= k` failed due to height spread exceeding `max_height_skew`.
    pub min_k_window_skew: Option<u64>,
    /// Set when `quorum_balance` saw nested partial pages (differing operator page sizes) with no conflict.
    pub incomparable_pagination: bool,
}

/// Caller-supplied invalid reply set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuorumInputError {
    UnknownUpstream(UpstreamId),
    DuplicateUpstream(UpstreamId),
}

/// Hard protocol divergence carrying both conflicting payloads alongside their `UpstreamId`s.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Divergence {
    /// Two PoW-verified `nocket_pow::Header`s disagree at the same height or fail parent/work continuity.
    ConflictingVerifiedHeader {
        height: u64,
        left: (UpstreamId, Header),
        right: (UpstreamId, Header),
    },
    /// Two unverified RPC block summaries disagree at the same height, fail adjacent parent linkage,
    /// or one upstream omitted a block present in the other (`None` for the omitting upstream).
    ConflictingRpcBlock {
        height: u64,
        left: (UpstreamId, Option<BlockSummary>),
        right: (UpstreamId, Option<BlockSummary>),
    },
    /// Two upstreams at the same `height` disagreed on `block_id`, notes, or `has_more` completeness.
    ConflictingBalance {
        height: u64,
        left: (UpstreamId, BalanceReply),
        right: (UpstreamId, BalanceReply),
    },
    /// Two upstreams returned conflicting `BlockDetails` for the same query.
    ConflictingBlockDetails {
        left: (UpstreamId, BlockDetails),
        right: (UpstreamId, BlockDetails),
    },
    /// Two upstreams returned conflicting confirmed transaction locations.
    ConflictingTxBlock {
        left: (UpstreamId, TxBlockRef),
        right: (UpstreamId, TxBlockRef),
    },
    /// Two upstreams returned conflicting confirmed transaction details.
    ConflictingTxDetails {
        left: (UpstreamId, TxDetails),
        right: (UpstreamId, TxDetails),
    },
    /// Two upstreams returned conflicting GCS filter batches for the same verified height range.
    ConflictingFilterBatch {
        left: (UpstreamId, Vec<BlockFilter>),
        right: (UpstreamId, Vec<BlockFilter>),
    },
}

/// Result of broadcasting a signed transaction across configured upstreams.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BroadcastSummary {
    pub accepted: Vec<UpstreamId>,
    pub failed: Vec<(UpstreamId, UpstreamFailure)>,
}

type ValidatedReplies<'a, T> = (Vec<(UpstreamId, &'a T)>, Vec<(UpstreamId, UpstreamFailure)>);

/// Phase 0: Validate every `UpstreamId` against `k_of_n`, reject duplicates, and sort ascending.
fn validate_and_partition<'a, T>(
    replies: &'a [UpstreamReply<T>],
    k_of_n: &KofN,
) -> Result<ValidatedReplies<'a, T>, QuorumInputError> {
    let mut ordered: Vec<&'a UpstreamReply<T>> = Vec::with_capacity(replies.len());
    for r in replies {
        if !k_of_n.contains(r.upstream) {
            return Err(QuorumInputError::UnknownUpstream(r.upstream));
        }
        ordered.push(r);
    }
    ordered.sort_by_key(|r| r.upstream);
    if let Some(pair) = ordered.windows(2).find(|w| w[0].upstream == w[1].upstream) {
        return Err(QuorumInputError::DuplicateUpstream(pair[0].upstream));
    }

    let mut oks = Vec::new();
    let mut failures = Vec::new();
    for r in ordered {
        match &r.outcome {
            Ok(v) => oks.push((r.upstream, v)),
            Err(f) => failures.push((r.upstream, f.clone())),
        }
    }
    Ok((oks, failures))
}

/// Minimum span `max - min` across any `k`-sized subset of observed heights.
fn min_k_height_span(observed: &[(UpstreamId, u64)], k: usize) -> Option<u64> {
    if observed.len() < k || k == 0 {
        return None;
    }
    let mut hs: Vec<u64> = observed.iter().map(|(_, h)| *h).collect();
    hs.sort_unstable();
    let mut best = u64::MAX;
    for window in hs.windows(k) {
        let span = window[k - 1] - window[0];
        if span < best {
            best = span;
        }
    }
    Some(best)
}

/// Crate-private read-only view over a verified header so unit tests can exercise the exact
/// production `parent` and `accumulated_work` conflict logic without exposing any fake `Header`
/// constructor.
pub(crate) trait VerifiedHeaderView {
    fn height(&self) -> u64;
    fn block_id(&self) -> Digest;
    fn parent(&self) -> Digest;
    fn accumulated_work(&self) -> &Work;
}

impl VerifiedHeaderView for Header {
    fn height(&self) -> u64 {
        Header::height(self)
    }

    fn block_id(&self) -> Digest {
        Header::block_id(self)
    }

    fn parent(&self) -> Digest {
        Header::parent(self)
    }

    fn accumulated_work(&self) -> &Work {
        Header::accumulated_work(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum HeaderQuorumInner<H> {
    Quorum(QuorumValue<H>),
    Conflict {
        height: u64,
        left: (UpstreamId, H),
        right: (UpstreamId, H),
    },
    HeightSkew(HeightSkew),
    QuorumNotMet(QuorumNotMet),
    InvalidInput(QuorumInputError),
}

pub(crate) fn evaluate_header_quorum<H: VerifiedHeaderView + Clone + Eq>(
    replies: &[UpstreamReply<H>],
    k_of_n: &KofN,
    skew: SkewPolicy,
) -> HeaderQuorumInner<H> {
    let (oks, failures) = match validate_and_partition(replies, k_of_n) {
        Ok(v) => v,
        Err(e) => return HeaderQuorumInner::InvalidInput(e),
    };

    // Phase 1: Global hard conflict scan across ALL Ok verified headers.
    for i in 0..oks.len() {
        for j in (i + 1)..oks.len() {
            let (id_a, a) = oks[i];
            let (id_b, b) = oks[j];
            let ha = a.height();
            let hb = b.height();
            if ha == hb {
                if a != b {
                    return HeaderQuorumInner::Conflict {
                        height: ha,
                        left: (id_a, a.clone()),
                        right: (id_b, b.clone()),
                    };
                }
            } else if ha.checked_add(1) == Some(hb) {
                if b.parent() != a.block_id() || b.accumulated_work() <= a.accumulated_work() {
                    return HeaderQuorumInner::Conflict {
                        height: hb,
                        left: (id_a, a.clone()),
                        right: (id_b, b.clone()),
                    };
                }
            } else if hb.checked_add(1) == Some(ha)
                && (a.parent() != b.block_id() || a.accumulated_work() <= b.accumulated_work())
            {
                return HeaderQuorumInner::Conflict {
                    height: ha,
                    left: (id_a, a.clone()),
                    right: (id_b, b.clone()),
                };
            } else if ha < hb && b.accumulated_work() <= a.accumulated_work() {
                return HeaderQuorumInner::Conflict {
                    height: hb,
                    left: (id_a, a.clone()),
                    right: (id_b, b.clone()),
                };
            } else if hb < ha && a.accumulated_work() <= b.accumulated_work() {
                return HeaderQuorumInner::Conflict {
                    height: ha,
                    left: (id_a, a.clone()),
                    right: (id_b, b.clone()),
                };
            }
        }
    }

    let observed_heights: Vec<(UpstreamId, u64)> =
        oks.iter().map(|(id, h)| (*id, h.height())).collect();

    // Phase 2: Group conflict-free headers by (height, block_id).
    let mut groups: BTreeMap<(u64, Digest), Vec<(UpstreamId, &H)>> = BTreeMap::new();
    for &(id, h) in &oks {
        groups
            .entry((h.height(), h.block_id()))
            .or_default()
            .push((id, h));
    }

    let quorum_groups: Vec<_> = groups
        .into_iter()
        .filter(|(_, members)| members.len() >= k_of_n.k())
        .collect();

    if quorum_groups.len() == 1 {
        let ((group_height, _), members) = &quorum_groups[0];
        let max_ok_height = oks
            .iter()
            .map(|(_, h)| h.height())
            .max()
            .unwrap_or(*group_height);
        if max_ok_height.saturating_sub(*group_height) > skew.max_height_skew {
            return HeaderQuorumInner::HeightSkew(HeightSkew {
                observed_heights,
                window_skew: max_ok_height - *group_height,
                max_allowed_skew: skew.max_height_skew,
            });
        }
        let value = members[0].1.clone();
        let agreeing = members.iter().map(|(id, _)| *id).collect();
        return HeaderQuorumInner::Quorum(QuorumValue {
            value,
            agreeing,
            next_page_tokens: BTreeMap::new(),
            agreed_raw_page_bytes: None,
        });
    }
    if quorum_groups.len() > 1 {
        let min_h = quorum_groups[0].0 .0;
        let max_h = quorum_groups[quorum_groups.len() - 1].0 .0;
        return HeaderQuorumInner::HeightSkew(HeightSkew {
            observed_heights,
            window_skew: max_h - min_h,
            max_allowed_skew: skew.max_height_skew,
        });
    }

    // Phase 3: Residual skew classification.
    if let Some(best_span) = min_k_height_span(&observed_heights, k_of_n.k()) {
        if best_span <= skew.max_height_skew {
            return HeaderQuorumInner::HeightSkew(HeightSkew {
                observed_heights,
                window_skew: best_span,
                max_allowed_skew: skew.max_height_skew,
            });
        }
        return HeaderQuorumInner::QuorumNotMet(QuorumNotMet {
            required_k: k_of_n.k(),
            ok_count: oks.len(),
            failures,
            min_k_window_skew: Some(best_span),
            incomparable_pagination: false,
        });
    }

    HeaderQuorumInner::QuorumNotMet(QuorumNotMet {
        required_k: k_of_n.k(),
        ok_count: oks.len(),
        failures,
        min_k_window_skew: None,
        incomparable_pagination: false,
    })
}

/// Evaluate `k-of-n` quorum over PoW-verified [`Header`]s.
pub fn quorum_verified_headers(
    replies: &[UpstreamReply<Header>],
    k_of_n: &KofN,
    skew: SkewPolicy,
) -> QuorumOutcome<Header> {
    match evaluate_header_quorum(replies, k_of_n, skew) {
        HeaderQuorumInner::Quorum(q) => QuorumOutcome::Quorum(q),
        HeaderQuorumInner::Conflict {
            height,
            left,
            right,
        } => QuorumOutcome::Divergence(Box::new(Divergence::ConflictingVerifiedHeader {
            height,
            left,
            right,
        })),
        HeaderQuorumInner::HeightSkew(s) => QuorumOutcome::HeightSkew(s),
        HeaderQuorumInner::QuorumNotMet(nm) => QuorumOutcome::QuorumNotMet(nm),
        HeaderQuorumInner::InvalidInput(e) => QuorumOutcome::InvalidInput(e),
    }
}

/// Evaluate `k-of-n` quorum over `GetBlocks` RPC replies without a synced PoW tip anchor.
///
/// Without a synced PoW tip (`verified_tip_height = None`), `k < n` trades `f = 1` liveness for
/// stale-snapshot safety: a single leading `Ok` upstream strictly beyond `max_height_skew` above
/// a `>= k` window fails closed with [`QuorumOutcome::HeightSkew`]. Callers holding a synced PoW
/// tip should use [`quorum_blocks_at_tip`].
pub fn quorum_blocks(
    replies: &[UpstreamReply<BlocksReply>],
    k_of_n: &KofN,
    skew: SkewPolicy,
) -> QuorumOutcome<BlocksSnapshot> {
    quorum_blocks_at_tip(replies, k_of_n, skew, None)
}

/// Evaluate `k-of-n` quorum over `GetBlocks` RPC replies with an optional PoW-verified tip height.
///
/// When `verified_tip_height` confirms the winning `>= k` window is fresh
/// (`tip_h.saturating_sub(common_height) <= skew.max_height_skew`), a lone unverified Byzantine
/// outlier claiming an inflated `current_height` cannot DoS the PoW-fresh quorum.
pub fn quorum_blocks_at_tip(
    replies: &[UpstreamReply<BlocksReply>],
    k_of_n: &KofN,
    skew: SkewPolicy,
    verified_tip_height: Option<u64>,
) -> QuorumOutcome<BlocksSnapshot> {
    let (oks, failures) = match validate_and_partition(replies, k_of_n) {
        Ok(v) => v,
        Err(e) => return QuorumOutcome::InvalidInput(e),
    };

    // Phase 1: Global hard conflict scan across ALL Ok replies (sorted ascending by UpstreamId).
    for i in 0..oks.len() {
        for j in (i + 1)..oks.len() {
            let (id_a, a) = oks[i];
            let (id_b, b) = oks[j];

            // 1a. Same-height mismatch and adjacent-height parent linkage across all reported blocks.
            for ba in &a.page.blocks {
                for bb in &b.page.blocks {
                    if ba.height == bb.height {
                        if ba != bb {
                            return QuorumOutcome::Divergence(Box::new(
                                Divergence::ConflictingRpcBlock {
                                    height: ba.height,
                                    left: (id_a, Some(ba.clone())),
                                    right: (id_b, Some(bb.clone())),
                                },
                            ));
                        }
                    } else if ba.height.checked_add(1) == Some(bb.height) {
                        if bb.parent != ba.block_id {
                            return QuorumOutcome::Divergence(Box::new(
                                Divergence::ConflictingRpcBlock {
                                    height: bb.height,
                                    left: (id_a, Some(ba.clone())),
                                    right: (id_b, Some(bb.clone())),
                                },
                            ));
                        }
                    } else if bb.height.checked_add(1) == Some(ba.height)
                        && ba.parent != bb.block_id
                    {
                        return QuorumOutcome::Divergence(Box::new(
                            Divergence::ConflictingRpcBlock {
                                height: ba.height,
                                left: (id_a, Some(ba.clone())),
                                right: (id_b, Some(bb.clone())),
                            },
                        ));
                    }
                }
            }

            // 1b. Original empty-page censorship (before any common_height truncation).
            if a.page.blocks.is_empty() {
                if let Some(blk) = b
                    .page
                    .blocks
                    .iter()
                    .find(|blk| blk.height <= a.page.current_height)
                {
                    return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
                        height: blk.height,
                        left: (id_a, None),
                        right: (id_b, Some(blk.clone())),
                    }));
                }
            }
            if b.page.blocks.is_empty() {
                if let Some(blk) = a
                    .page
                    .blocks
                    .iter()
                    .find(|blk| blk.height <= b.page.current_height)
                {
                    return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
                        height: blk.height,
                        left: (id_a, Some(blk.clone())),
                        right: (id_b, None),
                    }));
                }
            }

            // 1c. End-of-chain tail omission when an upstream claims next_page_token is empty.
            // Note: upstream `server.rs:2213` filters `next_cursor = (last.height - 1).filter(|h| *h > 0)`,
            // so a legitimate page ending at height 1 emits `next_page_token == ""` without including genesis 0.
            // Above height 1 (`floor > 1`), upstream always emits a non-empty cursor.
            if a.next_page_token.is_empty() {
                if let Some(floor_a) = a.page.blocks.last().map(|blk| blk.height) {
                    if floor_a > 1 {
                        if let Some(blk) = b.page.blocks.iter().find(|blk| blk.height < floor_a) {
                            return QuorumOutcome::Divergence(Box::new(
                                Divergence::ConflictingRpcBlock {
                                    height: blk.height,
                                    left: (id_a, None),
                                    right: (id_b, Some(blk.clone())),
                                },
                            ));
                        }
                    }
                }
            }
            if b.next_page_token.is_empty() {
                if let Some(floor_b) = b.page.blocks.last().map(|blk| blk.height) {
                    if floor_b > 1 {
                        if let Some(blk) = a.page.blocks.iter().find(|blk| blk.height < floor_b) {
                            return QuorumOutcome::Divergence(Box::new(
                                Divergence::ConflictingRpcBlock {
                                    height: blk.height,
                                    left: (id_a, Some(blk.clone())),
                                    right: (id_b, None),
                                },
                            ));
                        }
                    }
                }
            }
        }
    }

    let k = k_of_n.k();
    if oks.len() < k {
        return QuorumOutcome::QuorumNotMet(QuorumNotMet {
            required_k: k,
            ok_count: oks.len(),
            failures,
            min_k_window_skew: None,
            incomparable_pagination: false,
        });
    }

    let observed_heights: Vec<(UpstreamId, u64)> = oks
        .iter()
        .map(|(id, r)| (*id, r.page.current_height))
        .collect();

    // Sort indices by ascending (current_height, upstream_id) to locate sliding windows.
    let mut by_height: Vec<usize> = (0..oks.len()).collect();
    by_height.sort_by_key(|&idx| (oks[idx].1.page.current_height, oks[idx].0));

    // Find the highest minimal-skew window [win_l..=win_r] of size >= k within max_height_skew:
    // expand `l` leftward only until `r - l + 1 >= k` (including all exact-height ties at `h[l]`),
    // so a lagging node within `max_height_skew` cannot drag `common_height` down and DoS a `>= k` tip group.
    let mut best_window: Option<(usize, usize)> = None;
    for r in (0..by_height.len()).rev() {
        let hi_h = oks[by_height[r]].1.page.current_height;
        let mut l = r;
        while l > 0
            && hi_h.saturating_sub(oks[by_height[l - 1]].1.page.current_height)
                <= skew.max_height_skew
        {
            if r - l + 1 >= k
                && oks[by_height[l - 1]].1.page.current_height
                    < oks[by_height[l]].1.page.current_height
            {
                break;
            }
            l -= 1;
        }
        if r - l + 1 >= k {
            best_window = Some((l, r));
            break;
        }
    }

    let (win_l, win_r) = match best_window {
        Some(w) => w,
        None => {
            return QuorumOutcome::QuorumNotMet(QuorumNotMet {
                required_k: k,
                ok_count: oks.len(),
                failures,
                min_k_window_skew: min_k_height_span(&observed_heights, k),
                incomparable_pagination: false,
            });
        }
    };

    // Dual-k check: does a disjoint >= k window also exist strictly below win_l?
    let mut lower_disjoint_lo: Option<u64> = None;
    for r2 in 0..win_l {
        let hi_h2 = oks[by_height[r2]].1.page.current_height;
        let mut l2 = r2;
        while l2 > 0
            && hi_h2.saturating_sub(oks[by_height[l2 - 1]].1.page.current_height)
                <= skew.max_height_skew
        {
            l2 -= 1;
        }
        if r2 - l2 + 1 >= k {
            lower_disjoint_lo = Some(oks[by_height[l2]].1.page.current_height);
            break;
        }
    }
    if let Some(lo_h) = lower_disjoint_lo {
        let hi_h = oks[by_height[win_r]].1.page.current_height;
        return QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights,
            window_skew: hi_h - lo_h,
            max_allowed_skew: skew.max_height_skew,
        });
    }

    // Collect winning replies sorted ascending by UpstreamId.
    let common_height = oks[by_height[win_l]].1.page.current_height;
    let hi_height = oks[by_height[win_r]].1.page.current_height;
    let max_ok_height = oks[by_height[by_height.len() - 1]].1.page.current_height;
    let confirmed_fresh_by_pow = verified_tip_height
        .is_some_and(|tip_h| tip_h.abs_diff(common_height) <= skew.max_height_skew);
    if !confirmed_fresh_by_pow && max_ok_height.saturating_sub(common_height) > skew.max_height_skew
    {
        return QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights,
            window_skew: max_ok_height - common_height,
            max_allowed_skew: skew.max_height_skew,
        });
    }
    let mut winners: Vec<(UpstreamId, &BlocksReply)> = by_height[win_l..=win_r]
        .iter()
        .map(|&idx| oks[idx])
        .collect();
    winners.sort_by_key(|(id, _)| *id);

    // If every winning reply was originally empty (e.g. empty chain), form Quorum immediately.
    if winners.iter().all(|(_, r)| r.page.blocks.is_empty()) {
        let agreeing = winners.iter().map(|(id, _)| *id).collect();
        let next_page_tokens = winners
            .iter()
            .map(|(id, r)| (*id, r.next_page_token.clone()))
            .collect();
        return QuorumOutcome::Quorum(QuorumValue {
            value: BlocksSnapshot {
                current_height: common_height,
                blocks: Vec::new(),
            },
            agreeing,
            next_page_tokens,
            agreed_raw_page_bytes: None,
        });
    }

    // Truncate each winning reply to height <= common_height; partition overlapping vs emptied-by-truncation.
    let mut overlapping: Vec<(UpstreamId, &BlocksReply, Vec<&BlockSummary>)> = Vec::new();
    for &(id, reply) in &winners {
        let truncated: Vec<&BlockSummary> = reply
            .page
            .blocks
            .iter()
            .filter(|b| b.height <= common_height)
            .collect();
        if !truncated.is_empty() {
            overlapping.push((id, reply, truncated));
        }
    }

    // Top-height omission check among overlapping replies.
    for i in 0..overlapping.len() {
        for j in (i + 1)..overlapping.len() {
            let (id_a, _, slice_a) = &overlapping[i];
            let (id_b, _, slice_b) = &overlapping[j];
            let top_a = slice_a[0].height;
            let top_b = slice_b[0].height;
            if top_a > top_b {
                return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
                    height: top_a,
                    left: (*id_a, Some(slice_a[0].clone())),
                    right: (*id_b, None),
                }));
            }
            if top_b > top_a {
                return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
                    height: top_b,
                    left: (*id_a, None),
                    right: (*id_b, Some(slice_b[0].clone())),
                }));
            }
        }
    }

    // If fewer than k winning replies overlap at <= common_height (e.g., GetBlocks(limit=1) tip skew),
    // return HeightSkew rather than false Divergence.
    if overlapping.len() < k {
        return QuorumOutcome::HeightSkew(HeightSkew {
            observed_heights,
            window_skew: hi_height - common_height,
            max_allowed_skew: skew.max_height_skew,
        });
    }

    // Mask every overlapping reply to [min_common_floor..=top] and verify byte-for-byte identity.
    let mut min_common_floor = 0u64;
    for (_, _, slice) in &overlapping {
        if let Some(last) = slice.last() {
            if last.height > min_common_floor {
                min_common_floor = last.height;
            }
        }
    }

    let masked_slices: Vec<(UpstreamId, &BlocksReply, Vec<BlockSummary>)> = overlapping
        .into_iter()
        .map(|(id, reply, slice)| {
            let masked = slice
                .into_iter()
                .filter(|b| b.height >= min_common_floor)
                .cloned()
                .collect();
            (id, reply, masked)
        })
        .collect();

    for i in 0..masked_slices.len() {
        for j in (i + 1)..masked_slices.len() {
            let (id_a, _, a_blocks) = &masked_slices[i];
            let (id_b, _, b_blocks) = &masked_slices[j];
            if let Some((h, la, rb)) = first_block_slice_diff(a_blocks, b_blocks) {
                return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingRpcBlock {
                    height: h,
                    left: (*id_a, la),
                    right: (*id_b, rb),
                }));
            }
        }
    }

    let agreed_blocks = masked_slices[0].2.clone();
    let agreeing = masked_slices.iter().map(|(id, _, _)| *id).collect();
    let next_page_tokens = masked_slices
        .iter()
        .map(|(id, reply, _)| (*id, reply.next_page_token.clone()))
        .collect();

    QuorumOutcome::Quorum(QuorumValue {
        value: BlocksSnapshot {
            current_height: common_height,
            blocks: agreed_blocks,
        },
        agreeing,
        next_page_tokens,
        agreed_raw_page_bytes: None,
    })
}

fn first_block_slice_diff(
    a: &[BlockSummary],
    b: &[BlockSummary],
) -> Option<(u64, Option<BlockSummary>, Option<BlockSummary>)> {
    let common = a.len().min(b.len());
    for idx in 0..common {
        if a[idx] != b[idx] {
            let h = a[idx].height.max(b[idx].height);
            return Some((h, Some(a[idx].clone()), Some(b[idx].clone())));
        }
    }
    if a.len() > common {
        return Some((a[common].height, Some(a[common].clone()), None));
    }
    if b.len() > common {
        return Some((b[common].height, None, Some(b[common].clone())));
    }
    None
}

/// Evaluate `k-of-n` quorum over `WalletGetBalance` RPC replies without a synced PoW tip anchor.
///
/// Without a synced PoW tip (`verified_tip_height = None`), `k < n` trades `f = 1` liveness for
/// stale-UTXO safety: a single leading `Ok` upstream strictly beyond `max_height_skew` above a
/// `>= k` group fails closed with [`QuorumOutcome::HeightSkew`]. Callers holding a synced PoW tip
/// should use [`quorum_balance_at_tip`].
pub fn quorum_balance(
    replies: &[UpstreamReply<BalanceReply>],
    k_of_n: &KofN,
    skew: SkewPolicy,
) -> QuorumOutcome<BalanceSnapshot> {
    quorum_balance_at_tip(replies, k_of_n, skew, None)
}

/// Evaluate `k-of-n` quorum over `WalletGetBalance` RPC replies with an optional PoW-verified tip
/// height.
///
/// When `verified_tip_height` confirms the winning `>= k` group is fresh
/// (`tip_h.saturating_sub(group_height) <= skew.max_height_skew`), a lone unverified Byzantine
/// outlier claiming an inflated `height` cannot DoS the PoW-fresh quorum.
pub fn quorum_balance_at_tip(
    replies: &[UpstreamReply<BalanceReply>],
    k_of_n: &KofN,
    skew: SkewPolicy,
    verified_tip_height: Option<u64>,
) -> QuorumOutcome<BalanceSnapshot> {
    let (oks, failures) = match validate_and_partition(replies, k_of_n) {
        Ok(v) => v,
        Err(e) => return QuorumOutcome::InvalidInput(e),
    };

    // Phase 1: Global hard conflict scan across ALL Ok BalanceReplies.
    for i in 0..oks.len() {
        for j in (i + 1)..oks.len() {
            let (id_a, a) = oks[i];
            let (id_b, b) = oks[j];
            if a.snapshot.height != b.snapshot.height {
                continue;
            }
            let conflict = if a.snapshot.block_id != b.snapshot.block_id {
                true
            } else {
                let more_a = !a.next_page_token.is_empty();
                let more_b = !b.next_page_token.is_empty();
                let na = &a.snapshot.notes;
                let nb = &b.snapshot.notes;
                match (more_a, more_b) {
                    (false, false) => na != nb,
                    (true, true) => {
                        let min_len = na.len().min(nb.len());
                        na[..min_len] != nb[..min_len]
                    }
                    (true, false) => !(na.len() < nb.len() && nb[..na.len()] == na[..]),
                    (false, true) => !(nb.len() < na.len() && na[..nb.len()] == nb[..]),
                }
            };
            if conflict {
                return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingBalance {
                    height: a.snapshot.height,
                    left: (id_a, a.clone()),
                    right: (id_b, b.clone()),
                }));
            }
        }
    }

    let k = k_of_n.k();
    let observed_heights: Vec<(UpstreamId, u64)> =
        oks.iter().map(|(id, r)| (*id, r.snapshot.height)).collect();

    // Phase 2: Exact grouping by (height, block_id, notes, has_more).
    let mut exact_groups: Vec<Vec<(UpstreamId, &BalanceReply)>> = Vec::new();
    for &(id, reply) in &oks {
        let has_more = !reply.next_page_token.is_empty();
        if let Some(group) = exact_groups.iter_mut().find(|g| {
            let rep = g[0].1;
            rep.snapshot == reply.snapshot && rep.next_page_token.is_empty() != has_more
        }) {
            group.push((id, reply));
        } else {
            exact_groups.push(alloc::vec![(id, reply)]);
        }
    }

    let quorum_groups: Vec<Vec<(UpstreamId, &BalanceReply)>> =
        exact_groups.into_iter().filter(|g| g.len() >= k).collect();

    if quorum_groups.len() == 1 {
        let group = &quorum_groups[0];
        let group_height = group[0].1.snapshot.height;
        let max_ok_height = oks
            .iter()
            .map(|(_, r)| r.snapshot.height)
            .max()
            .unwrap_or(group_height);
        let confirmed_fresh_by_pow = verified_tip_height
            .is_some_and(|tip_h| tip_h.abs_diff(group_height) <= skew.max_height_skew);
        if !confirmed_fresh_by_pow
            && max_ok_height.saturating_sub(group_height) > skew.max_height_skew
        {
            return QuorumOutcome::HeightSkew(HeightSkew {
                observed_heights,
                window_skew: max_ok_height - group_height,
                max_allowed_skew: skew.max_height_skew,
            });
        }
        let agreeing = group.iter().map(|(id, _)| *id).collect();
        let next_page_tokens = group
            .iter()
            .map(|(id, r)| (*id, r.next_page_token.clone()))
            .collect();
        return QuorumOutcome::Quorum(QuorumValue {
            value: group[0].1.snapshot.clone(),
            agreeing,
            next_page_tokens,
            agreed_raw_page_bytes: None,
        });
    }
    if quorum_groups.len() > 1 {
        let mut min_h = u64::MAX;
        let mut max_h = 0u64;
        for g in &quorum_groups {
            let h = g[0].1.snapshot.height;
            if h < min_h {
                min_h = h;
            }
            if h > max_h {
                max_h = h;
            }
        }
        if min_h != max_h {
            return QuorumOutcome::HeightSkew(HeightSkew {
                observed_heights,
                window_skew: max_h - min_h,
                max_allowed_skew: skew.max_height_skew,
            });
        }
        // Multiple >= k groups at the exact same (height, block_id) with valid nested page sizes.
        return QuorumOutcome::QuorumNotMet(QuorumNotMet {
            required_k: k,
            ok_count: oks.len(),
            failures,
            min_k_window_skew: Some(0),
            incomparable_pagination: true,
        });
    }

    // Phase 3: Residual classification.
    if oks.len() >= k {
        let mut by_snapshot_id: BTreeMap<(u64, Digest), usize> = BTreeMap::new();
        for (_, r) in &oks {
            *by_snapshot_id
                .entry((r.snapshot.height, r.snapshot.block_id))
                .or_insert(0) += 1;
        }
        if by_snapshot_id.values().any(|&cnt| cnt >= k) {
            return QuorumOutcome::QuorumNotMet(QuorumNotMet {
                required_k: k,
                ok_count: oks.len(),
                failures,
                min_k_window_skew: Some(0),
                incomparable_pagination: true,
            });
        }
        if let Some(best_span) = min_k_height_span(&observed_heights, k) {
            if best_span <= skew.max_height_skew {
                return QuorumOutcome::HeightSkew(HeightSkew {
                    observed_heights,
                    window_skew: best_span,
                    max_allowed_skew: skew.max_height_skew,
                });
            }
            return QuorumOutcome::QuorumNotMet(QuorumNotMet {
                required_k: k,
                ok_count: oks.len(),
                failures,
                min_k_window_skew: Some(best_span),
                incomparable_pagination: false,
            });
        }
    }

    QuorumOutcome::QuorumNotMet(QuorumNotMet {
        required_k: k,
        ok_count: oks.len(),
        failures,
        min_k_window_skew: None,
        incomparable_pagination: false,
    })
}

/// Evaluate `k-of-n` quorum over `GetBlockDetails` RPC replies.
pub fn quorum_block_details(
    replies: &[UpstreamReply<BlockDetailsReply>],
    k_of_n: &KofN,
) -> QuorumOutcome<BlockDetails> {
    let (oks, failures) = match validate_and_partition(replies, k_of_n) {
        Ok(v) => v,
        Err(e) => return QuorumOutcome::InvalidInput(e),
    };

    // Phase 1: Global hard conflict scan across ALL Ok replies.
    for i in 0..oks.len() {
        for j in (i + 1)..oks.len() {
            let (id_a, a) = oks[i];
            let (id_b, b) = oks[j];
            if a.details != b.details {
                return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingBlockDetails {
                    left: (id_a, a.details.clone()),
                    right: (id_b, b.details.clone()),
                }));
            }
        }
    }

    // Phase 2: All Ok replies are consensus-equal.
    if oks.len() >= k_of_n.k() {
        let first_stat = oks[0].1.raw_page_bytes;
        let agreed_raw_page_bytes = match first_stat {
            Some(n) if oks.iter().all(|(_, r)| r.raw_page_bytes == Some(n)) => Some(n),
            _ => None,
        };
        let agreeing = oks.iter().map(|(id, _)| *id).collect();
        return QuorumOutcome::Quorum(QuorumValue {
            value: oks[0].1.details.clone(),
            agreeing,
            next_page_tokens: BTreeMap::new(),
            agreed_raw_page_bytes,
        });
    }

    QuorumOutcome::QuorumNotMet(QuorumNotMet {
        required_k: k_of_n.k(),
        ok_count: oks.len(),
        failures,
        min_k_window_skew: None,
        incomparable_pagination: false,
    })
}

fn evaluate_tx_lookup<T, F>(
    replies: &[UpstreamReply<TxLookup<T>>],
    k_of_n: &KofN,
    make_divergence: F,
) -> QuorumOutcome<TxLookup<T>>
where
    T: Clone + Eq,
    F: FnOnce((UpstreamId, T), (UpstreamId, T)) -> Divergence,
{
    let (oks, failures) = match validate_and_partition(replies, k_of_n) {
        Ok(v) => v,
        Err(e) => return QuorumOutcome::InvalidInput(e),
    };

    let mut confirmed: Vec<(UpstreamId, &T)> = Vec::new();
    let mut pending: Vec<UpstreamId> = Vec::new();
    for &(id, lookup) in &oks {
        match lookup {
            TxLookup::Confirmed(v) => confirmed.push((id, v)),
            TxLookup::Pending => pending.push(id),
        }
    }

    // Phase 1: Any two Confirmed replies that disagree -> immediate Divergence.
    for i in 0..confirmed.len() {
        for j in (i + 1)..confirmed.len() {
            let (id_a, a) = confirmed[i];
            let (id_b, b) = confirmed[j];
            if a != b {
                return QuorumOutcome::Divergence(Box::new(make_divergence(
                    (id_a, a.clone()),
                    (id_b, b.clone()),
                )));
            }
        }
    }

    let k = k_of_n.k();
    // Phase 2: Conflict-free k-agreement.
    if confirmed.len() >= k {
        let agreeing = confirmed.iter().map(|(id, _)| *id).collect();
        return QuorumOutcome::Quorum(QuorumValue {
            value: TxLookup::Confirmed(confirmed[0].1.clone()),
            agreeing,
            next_page_tokens: BTreeMap::new(),
            agreed_raw_page_bytes: None,
        });
    }
    if pending.len() >= k && confirmed.is_empty() {
        return QuorumOutcome::Quorum(QuorumValue {
            value: TxLookup::Pending,
            agreeing: pending,
            next_page_tokens: BTreeMap::new(),
            agreed_raw_page_bytes: None,
        });
    }

    // Phase 3: PropagationSkew if >= k usable replies split Confirmed vs Pending.
    if oks.len() >= k && !confirmed.is_empty() && !pending.is_empty() {
        return QuorumOutcome::PropagationSkew(PropagationSkew {
            positive: confirmed.into_iter().map(|(id, _)| id).collect(),
            negative: pending,
        });
    }

    QuorumOutcome::QuorumNotMet(QuorumNotMet {
        required_k: k,
        ok_count: oks.len(),
        failures,
        min_k_window_skew: None,
        incomparable_pagination: false,
    })
}

/// Evaluate `k-of-n` quorum over `GetTransactionBlock` RPC replies.
pub fn quorum_tx_block(
    replies: &[UpstreamReply<TxLookup<TxBlockRef>>],
    k_of_n: &KofN,
) -> QuorumOutcome<TxLookup<TxBlockRef>> {
    evaluate_tx_lookup(replies, k_of_n, |left, right| {
        Divergence::ConflictingTxBlock { left, right }
    })
}

/// Evaluate `k-of-n` quorum over `GetTransactionDetails` RPC replies.
pub fn quorum_tx_details(
    replies: &[UpstreamReply<TxLookup<TxDetails>>],
    k_of_n: &KofN,
) -> QuorumOutcome<TxLookup<TxDetails>> {
    evaluate_tx_lookup(replies, k_of_n, |left, right| {
        Divergence::ConflictingTxDetails { left, right }
    })
}

/// Evaluate `k-of-n` quorum over `TransactionAccepted` RPC replies.
pub fn quorum_tx_accepted(replies: &[UpstreamReply<bool>], k_of_n: &KofN) -> QuorumOutcome<bool> {
    let (oks, failures) = match validate_and_partition(replies, k_of_n) {
        Ok(v) => v,
        Err(e) => return QuorumOutcome::InvalidInput(e),
    };

    let mut positive = Vec::new();
    let mut negative = Vec::new();
    for &(id, &accepted) in &oks {
        if accepted {
            positive.push(id);
        } else {
            negative.push(id);
        }
    }

    let k = k_of_n.k();
    if positive.len() >= k {
        return QuorumOutcome::Quorum(QuorumValue {
            value: true,
            agreeing: positive,
            next_page_tokens: BTreeMap::new(),
            agreed_raw_page_bytes: None,
        });
    }
    if negative.len() >= k && positive.is_empty() {
        return QuorumOutcome::Quorum(QuorumValue {
            value: false,
            agreeing: negative,
            next_page_tokens: BTreeMap::new(),
            agreed_raw_page_bytes: None,
        });
    }
    if oks.len() >= k && !positive.is_empty() && !negative.is_empty() {
        return QuorumOutcome::PropagationSkew(PropagationSkew { positive, negative });
    }

    QuorumOutcome::QuorumNotMet(QuorumNotMet {
        required_k: k,
        ok_count: oks.len(),
        failures,
        min_k_window_skew: None,
        incomparable_pagination: false,
    })
}

/// Evaluate `k-of-n` quorum over decoded GCS filter batches for a verified height range.
pub fn quorum_filter_batches(
    replies: &[UpstreamReply<Vec<BlockFilter>>],
    k_of_n: &KofN,
) -> QuorumOutcome<Vec<BlockFilter>> {
    let (oks, failures) = match validate_and_partition(replies, k_of_n) {
        Ok(v) => v,
        Err(e) => return QuorumOutcome::InvalidInput(e),
    };

    // Phase 1: Any two Ok filter batches that disagree -> immediate Divergence.
    for i in 0..oks.len() {
        for j in (i + 1)..oks.len() {
            let (id_a, a) = oks[i];
            let (id_b, b) = oks[j];
            if a != b {
                return QuorumOutcome::Divergence(Box::new(Divergence::ConflictingFilterBatch {
                    left: (id_a, a.clone()),
                    right: (id_b, b.clone()),
                }));
            }
        }
    }

    // Phase 2: All Ok filter batches are identical.
    if oks.len() >= k_of_n.k() {
        let agreeing = oks.iter().map(|(id, _)| *id).collect();
        return QuorumOutcome::Quorum(QuorumValue {
            value: oks[0].1.clone(),
            agreeing,
            next_page_tokens: BTreeMap::new(),
            agreed_raw_page_bytes: None,
        });
    }

    QuorumOutcome::QuorumNotMet(QuorumNotMet {
        required_k: k_of_n.k(),
        ok_count: oks.len(),
        failures,
        min_k_window_skew: None,
        incomparable_pagination: false,
    })
}

/// Summarize `WalletSendTransaction` broadcast outcomes across configured upstreams.
pub fn quorum_broadcast(
    replies: &[UpstreamReply<()>],
    k_of_n: &KofN,
) -> Result<BroadcastSummary, QuorumInputError> {
    let (oks, failed) = validate_and_partition(replies, k_of_n)?;
    let accepted = oks.into_iter().map(|(id, _)| id).collect();
    Ok(BroadcastSummary { accepted, failed })
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use nocket_pow::{BigNum, Digest, Work};

    use super::{
        evaluate_header_quorum, HeaderQuorumInner, KofN, SkewPolicy, UpstreamId, UpstreamReply,
        VerifiedHeaderView,
    };

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct StubHeader {
        height: u64,
        block_id: Digest,
        parent: Digest,
        work: Work,
    }

    impl VerifiedHeaderView for StubHeader {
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

    fn d(n: u64) -> Digest {
        match Digest::from_belts([n, 0, 0, 0, 0]) {
            Ok(v) => v,
            Err(_) => panic!("valid belt"),
        }
    }

    fn w(n: u8) -> Work {
        match BigNum::from_le_bytes(&[n]) {
            Ok(b) => Work::new(b),
            Err(_) => panic!("valid bignum"),
        }
    }

    #[test]
    fn verified_header_adjacent_matching_parent_with_non_increasing_work_diverges() {
        let policy = match KofN::new(2, vec![UpstreamId(0), UpstreamId(1)]) {
            Ok(p) => p,
            Err(_) => panic!("valid KofN"),
        };
        let parent = StubHeader {
            height: 205_500,
            block_id: d(500),
            parent: d(499),
            work: w(100),
        };
        // Exact matching parent, but accumulated_work == parent.work (must strictly increase!).
        let bad_child_equal = StubHeader {
            height: 205_501,
            block_id: d(501),
            parent: d(500),
            work: w(100),
        };
        let out = evaluate_header_quorum(
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(parent.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(bad_child_equal.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert_eq!(
            out,
            HeaderQuorumInner::Conflict {
                height: 205_501,
                left: (UpstreamId(0), parent.clone()),
                right: (UpstreamId(1), bad_child_equal),
            }
        );

        // Strictly smaller accumulated_work also diverges regardless of reply order.
        let bad_child_smaller = StubHeader {
            height: 205_501,
            block_id: d(501),
            parent: d(500),
            work: w(99),
        };
        let out_rev = evaluate_header_quorum(
            &[
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(bad_child_smaller.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(parent.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert_eq!(
            out_rev,
            HeaderQuorumInner::Conflict {
                height: 205_501,
                left: (UpstreamId(0), parent),
                right: (UpstreamId(1), bad_child_smaller),
            }
        );
    }

    #[test]
    fn verified_header_adjacent_mismatched_parent_and_same_height_fork_diverge() {
        let policy = match KofN::new(2, vec![UpstreamId(0), UpstreamId(1)]) {
            Ok(p) => p,
            Err(_) => panic!("valid KofN"),
        };
        let parent = StubHeader {
            height: 205_500,
            block_id: d(500),
            parent: d(499),
            work: w(100),
        };
        let forked_child = StubHeader {
            height: 205_501,
            block_id: d(501),
            parent: d(999),
            work: w(120),
        };
        let out = evaluate_header_quorum(
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(parent.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(forked_child.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert_eq!(
            out,
            HeaderQuorumInner::Conflict {
                height: 205_501,
                left: (UpstreamId(0), parent.clone()),
                right: (UpstreamId(1), forked_child),
            }
        );

        let same_height_fork = StubHeader {
            height: 205_500,
            block_id: d(777),
            parent: d(499),
            work: w(100),
        };
        let out_same = evaluate_header_quorum(
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(parent.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(same_height_fork.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert_eq!(
            out_same,
            HeaderQuorumInner::Conflict {
                height: 205_500,
                left: (UpstreamId(0), parent),
                right: (UpstreamId(1), same_height_fork),
            }
        );
    }

    #[test]
    fn verified_header_quorum_blocks_stale_group_behind_leading_pow_header_and_keeps_laggard_liveness(
    ) {
        let policy = match KofN::new(2, vec![UpstreamId(0), UpstreamId(1), UpstreamId(2)]) {
            Ok(p) => p,
            Err(_) => panic!("valid KofN"),
        };
        let stale = StubHeader {
            height: 205_400,
            block_id: d(400),
            parent: d(399),
            work: w(50),
        };
        let fresh = StubHeader {
            height: 205_500,
            block_id: d(500),
            parent: d(499),
            work: w(150),
        };
        // 2-of-3 stale group at 205_400 vs 1 PoW-verified header at 205_500 -> HeightSkew (skew=100 > 2).
        let stale_out = evaluate_header_quorum(
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(stale.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(stale.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(2),
                    outcome: Ok(fresh.clone()),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert!(matches!(
            stale_out,
            HeaderQuorumInner::HeightSkew(s) if s.window_skew == 100 && s.max_allowed_skew == 2
        ));

        // 2-of-3 fresh group at 205_500 vs 1 lagging header at 205_400 -> Quorum on [0, 1].
        let fresh_out = evaluate_header_quorum(
            &[
                UpstreamReply {
                    upstream: UpstreamId(0),
                    outcome: Ok(fresh.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(1),
                    outcome: Ok(fresh.clone()),
                },
                UpstreamReply {
                    upstream: UpstreamId(2),
                    outcome: Ok(stale),
                },
            ],
            &policy,
            SkewPolicy::default_policy(),
        );
        assert!(matches!(
            fresh_out,
            HeaderQuorumInner::Quorum(q) if q.value == fresh && q.agreeing == vec![UpstreamId(0), UpstreamId(1)]
        ));
    }
}
