//! Proof-pack assembly/planning, heaviest-work reorg planning, and cache boundary consensus.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use nocket_pow::work::{
    block_work, check_epoch_counter_link, check_sequence_consensus, check_timestamp_not_in_future,
    checkpoint_block_work_lower_bound, SequenceHeaderRef, ANTI_COMPOUND_WINDOW,
};
use nocket_pow::{
    concat_header_packs as pow_concat_header_packs, frame_single_entry_pack,
    pack_verified_pages as pow_pack_verified_pages, split_header_pack as pow_split_header_pack,
    Digest, Header, ProofKind, SplitPackEntry, Target, VerifyError, Work,
};

use crate::checkpoint::{
    check_npk1_envelope, check_split_pack_against_checkpoint, classify_binding_range, Checkpoint,
    CheckpointError, PackEnvelopeError,
};
use crate::quorum::{
    evaluate_header_quorum, HeaderQuorumInner, KofN, QuorumValue, SkewPolicy, UpstreamId,
    UpstreamReply, VerifiedHeaderView,
};

use super::{
    KernelState, ReducerError, RequestId, MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES,
    MAX_VERIFY_PAGE_BYTES,
};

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

pub(super) fn pack_verified_pages_with_limit(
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
    pub timestamp: u64,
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
    reorg_fork_height: Option<u64>,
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

    /// Common ancestor height when this pack triggers a heavier-work reorg (`None` on normal merge).
    pub fn reorg_fork_height(&self) -> Option<u64> {
        self.reorg_fork_height
    }

    /// Wall-clock pre-STARK guard ensuring no entry timestamp exceeds `now_unix_secs + MAX_FUTURE_TIMESTAMP_SECS`.
    pub fn check_timestamps_not_in_future(&self, now_unix_secs: u64) -> Result<(), VerifyError> {
        for entry in &self.entries {
            check_timestamp_not_in_future(entry.timestamp, now_unix_secs)?;
        }
        Ok(())
    }

    pub fn entries(&self) -> &[PackPlanEntry] {
        &self.entries
    }

    /// Consume this plan and return its owned `NPK1` bytes without cloning.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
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

    /// Frame the unverified suffix `entries[verify_from_index..]` into one canonical `NPK1` pack
    /// owned by `nocket-pow`, skipping already-verified cached headers and pre-checkpoint blocks.
    pub fn unverified_suffix_pack(&self) -> Result<Vec<u8>, VerifyError> {
        if self.verify_from_index == 0 {
            return Ok(self.bytes.clone());
        }
        if self.verify_from_index + 1 == self.entries.len() {
            return self.entry_pack(self.verify_from_index);
        }
        let mut single_packs = Vec::with_capacity(self.entries.len() - self.verify_from_index);
        for idx in self.verify_from_index..self.entries.len() {
            single_packs.push(self.entry_pack(idx)?);
        }
        let slices: Vec<&[u8]> = single_packs.iter().map(Vec::as_slice).collect();
        let spliced = pow_concat_header_packs(&slices, MAX_PROOF_PACK_BYTES, MAX_HEADERS_PER_PACK)?;
        Ok(spliced.bytes)
    }
}

pub(super) fn validate_pack_envelope(bytes: &[u8]) -> Result<(), ReducerError> {
    match check_npk1_envelope(bytes) {
        Ok(()) | Err(PackEnvelopeError::EmptyPack) => Ok(()),
        Err(PackEnvelopeError::PackTooLarge) => Err(ReducerError::PayloadTooLarge),
        Err(PackEnvelopeError::TooManyHeaders) => Err(ReducerError::TooManyPackHeaders),
    }
}

impl KernelState {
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
        if let Some(cp) = &self.checkpoint {
            if self.verified_headers.is_empty()
                || classify_binding_range(
                    cp.anchor().height(),
                    split.first_height,
                    split.last_height,
                )
                .is_some()
            {
                check_split_pack_against_checkpoint(&split, cp).map_err(|err| match err {
                    CheckpointError::Verify(v) => PackPlanError::Verify(v),
                    other => PackPlanError::Reducer(ReducerError::CheckpointConflict(other)),
                })?;
            }
        }
        let action = plan_headers_against_cache(
            &self.verified_headers,
            self.checkpoint.as_ref(),
            &split.entries,
            true,
        )
        .map_err(PackPlanError::Reducer)?;
        check_cache_boundary_consensus(
            &self.verified_headers,
            self.checkpoint.as_ref(),
            &split.entries,
            action,
        )
        .map_err(PackPlanError::Verify)?;

        let floor_index = match &self.checkpoint {
            Some(cp) => split
                .entries
                .iter()
                .position(|entry| entry.height >= cp.anchor().height())
                .ok_or(PackPlanError::Reducer(ReducerError::CheckpointConflict(
                    CheckpointError::DiscontinuousRange {
                        checkpoint_height: cp.anchor().height(),
                        first_height: split.first_height,
                        last_height: split.last_height,
                    },
                )))?,
            None => 0,
        };
        let (verify_from_index, reorg_fork_height) = match action {
            CacheAction::Reorg { fork_height } => {
                let reorg_idx = split
                    .entries
                    .iter()
                    .position(|entry| entry.height > fork_height)
                    .map_or(floor_index, |idx| idx.max(floor_index));
                (reorg_idx, Some(fork_height))
            }
            CacheAction::Merge => {
                let idx = match self.verified_tip() {
                    None => floor_index,
                    Some(tip) => split
                        .entries
                        .iter()
                        .position(|entry| entry.height > tip.height())
                        .map_or(floor_index, |idx| idx.max(floor_index)),
                };
                (idx, None)
            }
        };

        let mut entries = Vec::with_capacity(split.entries.len());
        let mut spans = Vec::with_capacity(split.entries.len());
        for entry in split.entries {
            spans.push((entry.byte_start, entry.byte_end));
            entries.push(PackPlanEntry {
                height: entry.height,
                block_id: entry.block_id,
                parent: entry.parent,
                timestamp: entry.timestamp,
                pow_kind: entry.pow_kind,
            });
        }

        Ok(PackVerifyPlan {
            bytes,
            first_height: split.first_height,
            last_height: split.last_height,
            verify_from_index,
            reorg_fork_height,
            entries,
            spans,
        })
    }
}

/// Crate-private read-only header view used by [`check_headers_against_cache`] and
/// [`resolve_header_tip_round`] so unit tests can exercise cryptographically unforgeable PoW
/// conflicts against the exact production logic without adding any fake `Header` constructor.
pub(super) trait CacheHeaderView: VerifiedHeaderView {
    fn timestamp(&self) -> u64;
    fn epoch_counter(&self) -> u64;
    fn target(&self) -> &Target;
    fn pow_kind(&self) -> ProofKind;
}

impl CacheHeaderView for Header {
    fn timestamp(&self) -> u64 {
        Header::timestamp(self)
    }

    fn epoch_counter(&self) -> u64 {
        Header::epoch_counter(self)
    }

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
    fn timestamp(&self) -> u64 {
        self.timestamp
    }

    fn epoch_counter(&self) -> u64 {
        self.epoch_counter
    }

    fn target(&self) -> &Target {
        &self.target
    }

    fn pow_kind(&self) -> ProofKind {
        self.pow_kind
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CacheAction {
    Merge,
    Reorg { fork_height: u64 },
}

pub(super) fn verify_exact_link<P: CacheHeaderView, Q: CacheHeaderView>(prev: &P, cur: &Q) -> bool {
    if cur.parent() != prev.block_id() {
        return false;
    }
    if prev.height().checked_add(1) != Some(cur.height()) {
        return false;
    }
    if check_epoch_counter_link(prev.epoch_counter(), cur.epoch_counter()).is_err() {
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

pub(super) fn verify_checkpoint_extension_link<I: CacheHeaderView>(
    anchor: &crate::checkpoint::CheckpointAnchor,
    first: &I,
) -> bool {
    if anchor.height().checked_add(1) != Some(first.height()) {
        return false;
    }
    if first.parent() != anchor.block_id() {
        return false;
    }
    if check_epoch_counter_link(anchor.epoch_counter(), first.epoch_counter()).is_err() {
        return false;
    }
    let delta = match block_work(first.height(), first.pow_kind(), first.target()) {
        Ok(d) => d,
        Err(_) => return false,
    };
    anchor
        .accumulated_work()
        .checked_add(&delta)
        .is_ok_and(|expected| expected == *first.accumulated_work())
}

/// Exact production cache-consistency & heaviest-work reorg planner called by `Event::ProofPack`
/// (`require_connected = true`), `KernelState::plan_pack_verification` (`require_connected = true`),
/// and `HeaderTip` commit (`require_connected = checkpoint.is_some()`).
///
/// Guarantees:
/// - Never reorgs at or below `checkpoint.anchor().height()`.
/// - Only emits `CacheAction::Reorg { fork_height }` when `incoming` is internally contiguous,
///   branches from a verified common ancestor (`cache` or `checkpoint`), preserves lower-cache
///   exact linkage and strict work monotonicity, and has strictly greater `(accumulated_work, height)`
///   than `cache`'s current heaviest tip.
pub(super) fn plan_headers_against_cache<C: CacheHeaderView, I: CacheHeaderView>(
    cache: &BTreeMap<u64, C>,
    checkpoint: Option<&Checkpoint>,
    incoming: &[I],
    require_connected: bool,
) -> Result<CacheAction, ReducerError> {
    if incoming.is_empty() || cache.is_empty() {
        return Ok(CacheAction::Merge);
    }

    let mut connected = false;
    let mut first_conflict: Option<ReducerError> = None;

    for h in incoming {
        let height = h.height();
        if let Some(cached) = cache.get(&height) {
            if cached.block_id() != h.block_id() {
                first_conflict.get_or_insert(ReducerError::HeaderConflictWithVerifiedCache {
                    height,
                    cached: cached.block_id(),
                    incoming: h.block_id(),
                });
            } else {
                connected = true;
            }
        }

        if let Some((&prev_h, prev)) = cache.range(..height).next_back() {
            if prev_h.checked_add(1) == Some(height) {
                if !verify_exact_link(prev, h) {
                    first_conflict.get_or_insert(ReducerError::HeaderConflictWithVerifiedCache {
                        height,
                        cached: prev.block_id(),
                        incoming: h.block_id(),
                    });
                } else {
                    connected = true;
                }
            } else if prev.accumulated_work() >= h.accumulated_work() {
                first_conflict.get_or_insert(ReducerError::HeaderConflictWithVerifiedCache {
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
                    first_conflict.get_or_insert(ReducerError::HeaderConflictWithVerifiedCache {
                        height: next_h,
                        cached: next.block_id(),
                        incoming: h.block_id(),
                    });
                } else {
                    connected = true;
                }
            } else if h.accumulated_work() >= next.accumulated_work() {
                first_conflict.get_or_insert(ReducerError::HeaderConflictWithVerifiedCache {
                    height: next_h,
                    cached: next.block_id(),
                    incoming: h.block_id(),
                });
            }
        }
    }

    let Some(conflict_err) = first_conflict else {
        if require_connected && !connected {
            return Err(ReducerError::DisconnectedProofPack);
        }
        return Ok(CacheAction::Merge);
    };

    // Competing fork evaluation: fail closed to `conflict_err` unless every reorg invariant holds.
    for pair in incoming.windows(2) {
        if !verify_exact_link(&pair[0], &pair[1]) {
            return Err(conflict_err);
        }
    }

    // First index where `incoming` conflicts with `cache` (at same height or lower adjacent link).
    let mut conflict_idx = incoming.len();
    for (idx, h) in incoming.iter().enumerate() {
        let height = h.height();
        if let Some(cached) = cache.get(&height) {
            if cached.block_id() != h.block_id() {
                conflict_idx = idx;
                break;
            }
        }
        if let Some((&prev_h, prev)) = cache.range(..height).next_back() {
            if prev_h.checked_add(1) == Some(height) && !verify_exact_link(prev, h) {
                conflict_idx = idx;
                break;
            }
        }
    }

    // Locate the highest common ancestor strictly preceding `conflict_idx` in `incoming`
    // (matching `cache` or `checkpoint`), or `incoming[0].height() - 1` linking directly.
    let mut fork_height: Option<u64> = None;
    for h in incoming[..conflict_idx].iter().rev() {
        let height = h.height();
        if cache
            .get(&height)
            .is_some_and(|c| c.block_id() == h.block_id())
        {
            fork_height = Some(height);
            break;
        }
        if checkpoint.is_some_and(|cp| {
            cp.anchor().height() == height && cp.anchor().block_id() == h.block_id()
        }) {
            fork_height = Some(height);
            break;
        }
    }
    if fork_height.is_none() {
        let first = &incoming[0];
        if let Some(parent_h) = first.height().checked_sub(1) {
            let links_cache = cache
                .get(&parent_h)
                .is_some_and(|prev| verify_exact_link(prev, first));
            let links_cp =
                checkpoint.is_some_and(|cp| verify_checkpoint_extension_link(cp.anchor(), first));
            if links_cache || links_cp {
                fork_height = Some(parent_h);
            }
        }
    }

    let Some(fork_height) = fork_height else {
        return Err(conflict_err);
    };
    let inc_tip = &incoming[incoming.len() - 1];
    if fork_height >= inc_tip.height() {
        return Err(conflict_err);
    }

    // Checkpoint finality guard: never prune at or below the pinned checkpoint height.
    if checkpoint.is_some_and(|cp| fork_height < cp.anchor().height()) {
        return Err(conflict_err);
    }

    // Lower-cache integrity & sparse monotonicity check for every preserved cached entry <= fork_height.
    for h in incoming.iter().filter(|h| h.height() <= fork_height) {
        if let Some(cached) = cache.get(&h.height()) {
            if cached.block_id() != h.block_id() {
                return Err(conflict_err);
            }
        }
    }
    let first = &incoming[0];
    if let Some((&prev_h, prev)) = cache.range(..first.height()).next_back() {
        if prev_h.checked_add(1) == Some(first.height()) {
            if !verify_exact_link(prev, first) {
                return Err(conflict_err);
            }
        } else if prev.accumulated_work() >= first.accumulated_work() {
            return Err(conflict_err);
        }
    }

    // Heaviest-work fork-choice rule: competing tip must strictly dominate current cached tip.
    let Some(cur_tip) = cache
        .values()
        .max_by(|a, b| (a.accumulated_work(), a.height()).cmp(&(b.accumulated_work(), b.height())))
    else {
        return Err(conflict_err);
    };
    if (inc_tip.accumulated_work(), inc_tip.height())
        <= (cur_tip.accumulated_work(), cur_tip.height())
    {
        return Err(conflict_err);
    }

    Ok(CacheAction::Reorg { fork_height })
}

/// Single-owner consensus boundary check (`MTP_11`, `aserti3-2d`, and anti-compounding work
/// collapse) across `cache` + `incoming` for BOTH `CacheAction::Merge` and `CacheAction::Reorg`.
pub(super) fn check_cache_boundary_consensus<C: CacheHeaderView, I: CacheHeaderView>(
    cache: &BTreeMap<u64, C>,
    checkpoint: Option<&Checkpoint>,
    incoming: &[I],
    action: CacheAction,
) -> Result<(), VerifyError> {
    if incoming.is_empty() {
        return Ok(());
    }

    // Walk enough contiguous cached ancestors (capped at 64) to supply both ANTI_COMPOUND_WINDOW
    // (12) and two prior blocks of the same puzzle plus MIN_PAST_BLOCKS - 1 (10) trailing blocks
    // so exact `aserti3-2d` executes on 1-block HeaderTip/ProofPack extensions and reorgs.
    const MAX_BOUNDARY_ANCESTOR_WALK: usize = 64;
    let (ancestors, suffix_start): (Vec<SequenceHeaderRef<'_>>, usize) = match action {
        CacheAction::Merge => {
            let mut rev_anc = Vec::with_capacity(MAX_BOUNDARY_ANCESTOR_WALK);
            let mut cur_h = incoming[0].height();
            while rev_anc.len() < MAX_BOUNDARY_ANCESTOR_WALK {
                let Some(prev_h) = cur_h.checked_sub(1) else {
                    break;
                };
                let Some(prev) = cache.get(&prev_h) else {
                    break;
                };
                rev_anc.push(SequenceHeaderRef {
                    height: prev.height(),
                    timestamp: prev.timestamp(),
                    epoch_counter: prev.epoch_counter(),
                    pow_kind: prev.pow_kind(),
                    target: prev.target(),
                });
                cur_h = prev_h;
            }
            rev_anc.reverse();
            (rev_anc, 0)
        }
        CacheAction::Reorg { fork_height } => {
            let suffix_start = incoming
                .iter()
                .position(|h| h.height() > fork_height)
                .unwrap_or(incoming.len());
            let mut rev_anc = Vec::with_capacity(MAX_BOUNDARY_ANCESTOR_WALK);
            let mut cur_h_opt = Some(fork_height);
            while rev_anc.len() < MAX_BOUNDARY_ANCESTOR_WALK {
                let Some(h) = cur_h_opt else {
                    break;
                };
                if let Some(c) = cache.get(&h) {
                    rev_anc.push(SequenceHeaderRef {
                        height: c.height(),
                        timestamp: c.timestamp(),
                        epoch_counter: c.epoch_counter(),
                        pow_kind: c.pow_kind(),
                        target: c.target(),
                    });
                } else if let Some(inc) = incoming[..suffix_start].iter().find(|e| e.height() == h)
                {
                    rev_anc.push(SequenceHeaderRef {
                        height: inc.height(),
                        timestamp: inc.timestamp(),
                        epoch_counter: inc.epoch_counter(),
                        pow_kind: inc.pow_kind(),
                        target: inc.target(),
                    });
                } else {
                    break;
                }
                cur_h_opt = h.checked_sub(1);
            }
            rev_anc.reverse();
            (rev_anc, suffix_start)
        }
    };

    let entries: Vec<SequenceHeaderRef<'_>> = incoming[suffix_start..]
        .iter()
        .map(|h| SequenceHeaderRef {
            height: h.height(),
            timestamp: h.timestamp(),
            epoch_counter: h.epoch_counter(),
            pow_kind: h.pow_kind(),
            target: h.target(),
        })
        .collect();
    if entries.is_empty() {
        return Ok(());
    }

    let earliest_chain_h = ancestors.first().map_or(entries[0].height, |a| a.height);
    let anchor_floor = match checkpoint {
        Some(cp)
            if cp.anchor().height() < earliest_chain_h
                && entries[0].height.saturating_sub(cp.anchor().height())
                    <= ANTI_COMPOUND_WINDOW as u64 =>
        {
            Some((
                cp.anchor().height(),
                checkpoint_block_work_lower_bound(cp.anchor().height(), cp.anchor().target())?,
            ))
        }
        _ => None,
    };

    check_sequence_consensus(
        &ancestors,
        &entries,
        anchor_floor.as_ref().map(|(h, w)| (*h, w)),
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum HeaderTipResolution<H> {
    Commit {
        qv: QuorumValue<H>,
        reorg_fork_height: Option<u64>,
    },
    CacheRejected(ReducerError),
    ConsensusRejected(VerifyError),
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
pub(super) fn resolve_header_tip_round<H: CacheHeaderView + Clone + Eq>(
    cache: &BTreeMap<u64, H>,
    checkpoint: Option<&Checkpoint>,
    replies: &[UpstreamReply<H>],
    k_of_n: &KofN,
    skew: SkewPolicy,
    require_connected: bool,
) -> HeaderTipResolution<H> {
    match evaluate_header_quorum(replies, k_of_n, skew) {
        HeaderQuorumInner::Quorum(qv) => {
            let action = match plan_headers_against_cache(
                cache,
                checkpoint,
                core::slice::from_ref(&qv.value),
                require_connected,
            ) {
                Ok(a) => a,
                Err(err) => return HeaderTipResolution::CacheRejected(err),
            };
            if let Err(err) = check_cache_boundary_consensus(
                cache,
                checkpoint,
                core::slice::from_ref(&qv.value),
                action,
            ) {
                return HeaderTipResolution::ConsensusRejected(err);
            }
            let reorg_fork_height = match action {
                CacheAction::Merge => None,
                CacheAction::Reorg { fork_height } => Some(fork_height),
            };
            HeaderTipResolution::Commit {
                qv,
                reorg_fork_height,
            }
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
