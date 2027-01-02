//! Page adapter (`verify_page`), private `NPK1` proof-pack codec (`verify_header_pack`,
//! `encode_header_pack`), and pure continuity link verifier (`check_header_link`).

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::ops::Range;

use crate::asert::{
    check_epoch_counter_link, check_sequence_consensus, check_single_header_consensus,
    SequenceHeaderRef,
};
use crate::bignum::{block_work, BigNum, Target, Work};
use crate::error::{PackError, VerifyError};
use crate::header::{
    check_height_activation, decode_digest_noun, hash_coinbase_v1_noun, hash_tx_ids_noun,
    verify_candidate, CandidateHeader, Digest, Header, PowPayload, ProofKind,
};
use crate::jam::{cue_bounded, JamLimits, Noun};
use crate::zkpow::constraints::ZkConstraintTable;

const NPK1_MAGIC: &[u8; 4] = b"NPK1";
const AI_POW_TAG_BYTES: &[u8] = b"ai-pow";
const BN_TAG_BYTES: &[u8] = b"bn";
const MAX_PACK_POW_BYTES: usize = 4 * 1024 * 1024;
const MAX_PACK_MSG_BYTES: usize = 1024 * 1024;
const MIN_PACK_ENTRY_BYTES: usize = 4 + 40 * 4 + 8 * 3 + 2 * 2 + 4 + 1 + 4;

/// Parsed (unverified) fields extracted from a jammed Nockchain v1 `page:t`.
///
/// Single v1 page parser shared by [`verify_page`] and crate-internal ZkPow identity tests.
pub(crate) struct ParsedPage {
    pub version: u32,
    pub declared_block_id: Digest,
    pub parent: Digest,
    pub tx_ids_root: Digest,
    pub coinbase_root: Digest,
    pub height: u64,
    pub timestamp: u64,
    pub epoch_counter: u64,
    pub target: Target,
    pub accumulated_work: Work,
    pub msg: Vec<u8>,
    pub pow_kind: ProofKind,
    pub pow_artifact: Rc<Noun>,
}

/// Decode a jammed Nockchain v1 `page:t` into its typed untrusted fields.
pub(crate) fn parse_v1_page(jammed_page_bytes: &[u8]) -> Result<ParsedPage, VerifyError> {
    let page = cue_bounded(jammed_page_bytes, JamLimits::CONSENSUS)?;
    let (ver_n, r1) = page
        .as_cell()
        .ok_or(VerifyError::InvalidPageStructure("page is not a cell"))?;
    let version = ver_n.as_u64().and_then(|v| u32::try_from(v).ok()).ok_or(
        VerifyError::InvalidPageStructure("page version must be v1 atom"),
    )?;
    if version != 1 {
        return Err(VerifyError::InvalidPageStructure(
            "only v1 pages are supported by verify_page",
        ));
    }

    let (digest_n, r2) = split_page_cell(r1, "page.digest")?;
    let (pow_unit_n, r3) = split_page_cell(r2, "page.pow")?;
    let (parent_n, r4) = split_page_cell(r3, "page.parent")?;
    let (tx_ids_n, r5) = split_page_cell(r4, "page.tx_ids")?;
    let (coinbase_n, r6) = split_page_cell(r5, "page.coinbase")?;
    let (ts_n, r7) = split_page_cell(r6, "page.timestamp")?;
    let (ep_n, r8) = split_page_cell(r7, "page.epoch_counter")?;
    let (target_n, r9) = split_page_cell(r8, "page.target")?;
    let (work_n, r10) = split_page_cell(r9, "page.accumulated_work")?;
    let (height_n, msg_n) = split_page_cell(r10, "page.height")?;

    // Unwrap (unit pow-artifact)
    if pow_unit_n.is_zero() {
        return Err(VerifyError::MissingProof);
    }
    let (unit_head, pow_artifact) =
        pow_unit_n
            .as_cell()
            .ok_or(VerifyError::InvalidPageStructure(
                "pow unit is non-zero atom",
            ))?;
    if !unit_head.is_zero() {
        return Err(VerifyError::InvalidPageStructure("pow unit head is not ~"));
    }

    let pow_kind = match pow_artifact.as_cell() {
        Some((tag, _)) if tag.as_atom_bytes() == Some(AI_POW_TAG_BYTES) => ProofKind::AiPow,
        _ => ProofKind::ZkPow,
    };

    let declared_block_id = decode_digest_noun(digest_n)?;
    let parent = decode_digest_noun(parent_n)?;
    let tx_ids_root = hash_tx_ids_noun(tx_ids_n)?;
    let coinbase_root = hash_coinbase_v1_noun(coinbase_n)?;
    let timestamp = ts_n
        .as_u64()
        .ok_or(VerifyError::InvalidPageStructure("page.timestamp"))?;
    let epoch_counter = ep_n
        .as_u64()
        .ok_or(VerifyError::InvalidPageStructure("page.epoch_counter"))?;
    let target = Target::new(decode_hoon_bignum(target_n)?);
    let accumulated_work = Work::new(decode_hoon_bignum(work_n)?);
    let height = height_n
        .as_u64()
        .ok_or(VerifyError::InvalidPageStructure("page.height"))?;
    let msg = decode_hoon_msg(msg_n)?;

    Ok(ParsedPage {
        version,
        declared_block_id,
        parent,
        tx_ids_root,
        coinbase_root,
        height,
        timestamp,
        epoch_counter,
        target,
        accumulated_work,
        msg,
        pow_kind,
        pow_artifact: Rc::clone(pow_artifact),
    })
}

/// Verify a full jammed Nockchain v1 `page:t` and return the verified `Header`.
pub fn verify_page(jammed_page_bytes: &[u8]) -> Result<Header, VerifyError> {
    let parsed = parse_v1_page(jammed_page_bytes)?;
    check_height_activation(parsed.height, parsed.pow_kind)?;
    let zk_table = match parsed.pow_kind {
        ProofKind::ZkPow => Some(ZkConstraintTable::load_v2()?),
        ProofKind::AiPow => None,
    };
    verify_candidate(
        CandidateHeader {
            version: parsed.version,
            declared_block_id: parsed.declared_block_id,
            parent: parsed.parent,
            tx_ids_root: parsed.tx_ids_root,
            coinbase_root: parsed.coinbase_root,
            height: parsed.height,
            timestamp: parsed.timestamp,
            epoch_counter: parsed.epoch_counter,
            target: parsed.target,
            accumulated_work: parsed.accumulated_work,
            msg: &parsed.msg,
            pow_kind: parsed.pow_kind,
            pow_payload: PowPayload::CuedNoun(&parsed.pow_artifact),
        },
        zk_table.as_ref(),
    )
}

/// Pure chain-accounting link verifier (`TC-12`), invoked before PoW checks (`SEC-01`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_header_link(
    prev_id: Digest,
    prev_height: u64,
    prev_epoch_counter: u64,
    prev_work: &Work,
    cur_parent: Digest,
    cur_height: u64,
    cur_epoch_counter: u64,
    cur_pow_kind: ProofKind,
    cur_target: &Target,
    cur_work: &Work,
) -> Result<(), VerifyError> {
    if cur_parent != prev_id {
        return Err(VerifyError::ContinuityParentMismatch);
    }
    if prev_height.checked_add(1) != Some(cur_height) {
        return Err(VerifyError::ContinuityHeightMismatch);
    }
    check_epoch_counter_link(prev_epoch_counter, cur_epoch_counter)?;
    let delta = block_work(cur_height, cur_pow_kind, cur_target)?;
    let expected_work = prev_work.checked_add(&delta)?;
    if cur_work != &expected_work {
        return Err(VerifyError::ContinuityWorkMismatch);
    }
    Ok(())
}

/// Canonical `NPK1` pack and summary metadata returned by [`concat_header_packs`].
///
/// Contains zero [`Header`] values (`TC-01`): `concat_header_packs` validates `NPK1` framing,
/// size/header ceilings, height activation, and consecutive `parent`/`height`/`accumulated_work`
/// linkage without re-running STARK PoW verifications.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConcatenatedPack {
    pub bytes: Vec<u8>,
    pub first_height: u64,
    pub last_height: u64,
    pub count: u32,
    pub aipow_count: u32,
    pub zkpow_count: u32,
    pub tip_block_id: Digest,
}

/// Parsed (unverified) entry metadata and byte span returned by [`split_header_pack`].
///
/// Contains zero [`Header`] values (`TC-01`): callers MUST verify each framed singleton pack
/// through [`verify_header_pack`] before accepting any entry as consensus state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitPackEntry {
    pub height: u64,
    pub block_id: Digest,
    pub parent: Digest,
    pub timestamp: u64,
    pub epoch_counter: u64,
    pub target: Target,
    pub accumulated_work: Work,
    pub pow_kind: ProofKind,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Framing- and continuity-checked entry index returned by [`split_header_pack`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitPack {
    pub first_height: u64,
    pub last_height: u64,
    pub entries: Vec<SplitPackEntry>,
}

/// Pass 1: parse one `NPK1` pack frame into untrusted [`CandidateHeader`]s plus exact byte spans,
/// enforcing exact EOF.
fn parse_npk1_candidates_with_spans(
    pack_bytes: &[u8],
) -> Result<Vec<(CandidateHeader<'_>, Range<usize>)>, VerifyError> {
    if pack_bytes.len() < 8 {
        return Err(VerifyError::InvalidPackFormat(
            "pack shorter than 8-byte header",
        ));
    }
    if &pack_bytes[0..4] != NPK1_MAGIC {
        return Err(VerifyError::InvalidPackFormat("bad NPK1 magic"));
    }
    let count =
        u32::from_le_bytes([pack_bytes[4], pack_bytes[5], pack_bytes[6], pack_bytes[7]]) as usize;
    if count == 0 {
        return Err(VerifyError::EmptyPack);
    }
    if count > (pack_bytes.len() - 8) / MIN_PACK_ENTRY_BYTES {
        return Err(VerifyError::InvalidPackFormat(
            "pack shorter than declared entry count",
        ));
    }

    let mut off = 8usize;
    let mut candidates = Vec::with_capacity(count);
    for _ in 0..count {
        let entry_start = off;
        let version = read_u32(pack_bytes, &mut off)?;
        let declared_block_id = read_digest(pack_bytes, &mut off)?;
        let parent = read_digest(pack_bytes, &mut off)?;
        let tx_ids_root = read_digest(pack_bytes, &mut off)?;
        let coinbase_root = read_digest(pack_bytes, &mut off)?;
        let height = read_u64(pack_bytes, &mut off)?;
        let timestamp = read_u64(pack_bytes, &mut off)?;
        let epoch_counter = read_u64(pack_bytes, &mut off)?;

        let target_len = usize::from(read_u16(pack_bytes, &mut off)?);
        let target_slice = read_slice(pack_bytes, &mut off, target_len)?;
        let target = Target::new(BigNum::from_le_bytes(target_slice)?);

        let work_len = usize::from(read_u16(pack_bytes, &mut off)?);
        let work_slice = read_slice(pack_bytes, &mut off, work_len)?;
        let accumulated_work = Work::new(BigNum::from_le_bytes(work_slice)?);

        let msg_len = read_u32(pack_bytes, &mut off)? as usize;
        if msg_len > MAX_PACK_MSG_BYTES {
            return Err(VerifyError::InvalidPackFormat("msg_len exceeds limit"));
        }
        let msg = read_slice(pack_bytes, &mut off, msg_len)?;

        let pow_tag = read_u8(pack_bytes, &mut off)?;
        let pow_kind = ProofKind::from_npk1_tag(pow_tag)?;

        let pow_len = read_u32(pack_bytes, &mut off)? as usize;
        if pow_len > MAX_PACK_POW_BYTES {
            return Err(VerifyError::InvalidPackFormat("pow_len exceeds limit"));
        }
        let pow_bytes = read_slice(pack_bytes, &mut off, pow_len)?;
        let entry_end = off;

        candidates.push((
            CandidateHeader {
                version,
                declared_block_id,
                parent,
                tx_ids_root,
                coinbase_root,
                height,
                timestamp,
                epoch_counter,
                target,
                accumulated_work,
                msg,
                pow_kind,
                pow_payload: PowPayload::JamBytes(pow_bytes),
            },
            entry_start..entry_end,
        ));
    }

    if off != pack_bytes.len() {
        return Err(VerifyError::TrailingBytes);
    }
    Ok(candidates)
}

/// Pass 1: parse one `NPK1` pack frame into untrusted [`CandidateHeader`]s, enforcing exact EOF.
fn parse_npk1_candidates(pack_bytes: &[u8]) -> Result<Vec<CandidateHeader<'_>>, VerifyError> {
    Ok(parse_npk1_candidates_with_spans(pack_bytes)?
        .into_iter()
        .map(|(candidate, _)| candidate)
        .collect())
}

/// Shared borrowed view over untrusted pre-STARK candidate headers (`CandidateHeader` and `ParsedPage`).
struct PreStarkView<'a> {
    version: u32,
    declared_block_id: Digest,
    parent: Digest,
    height: u64,
    timestamp: u64,
    epoch_counter: u64,
    pow_kind: ProofKind,
    target: &'a Target,
    accumulated_work: &'a Work,
}

/// Pass 2: single-owner cheap O(N) pre-STARK validator shared by `verify_header_pack`,
/// `concat_header_packs`, `split_header_pack`, and `pack_verified_pages`.
fn check_sequence_pre_stark(
    entries: &[PreStarkView<'_>],
    anchor: Option<&Header>,
) -> Result<(), VerifyError> {
    if entries.is_empty() {
        return Err(VerifyError::EmptyPack);
    }
    for c in entries {
        if c.version != 1 {
            return Err(VerifyError::InvalidPageStructure(
                "blocks require page version 1",
            ));
        }
        check_height_activation(c.height, c.pow_kind)?;
        check_single_header_consensus(c.height, c.epoch_counter, c.pow_kind, c.target)?;
    }
    if let Some(prev) = anchor {
        let cur = &entries[0];
        check_header_link(
            prev.block_id(),
            prev.height(),
            prev.epoch_counter(),
            prev.accumulated_work(),
            cur.parent,
            cur.height,
            cur.epoch_counter,
            cur.pow_kind,
            cur.target,
            cur.accumulated_work,
        )?;
    }
    for pair in entries.windows(2) {
        let prev = &pair[0];
        let cur = &pair[1];
        check_header_link(
            prev.declared_block_id,
            prev.height,
            prev.epoch_counter,
            prev.accumulated_work,
            cur.parent,
            cur.height,
            cur.epoch_counter,
            cur.pow_kind,
            cur.target,
            cur.accumulated_work,
        )?;
    }
    let anchor_ref: [SequenceHeaderRef<'_>; 1];
    let ancestors: &[SequenceHeaderRef<'_>] = match anchor {
        Some(prev) => {
            anchor_ref = [SequenceHeaderRef {
                height: prev.height(),
                timestamp: prev.timestamp(),
                epoch_counter: prev.epoch_counter(),
                pow_kind: prev.pow_kind(),
                target: prev.target(),
            }];
            &anchor_ref
        }
        None => &[],
    };
    let seq_refs: Vec<SequenceHeaderRef<'_>> = entries
        .iter()
        .map(|c| SequenceHeaderRef {
            height: c.height,
            timestamp: c.timestamp,
            epoch_counter: c.epoch_counter,
            pow_kind: c.pow_kind,
            target: c.target,
        })
        .collect();
    check_sequence_consensus(ancestors, &seq_refs, None)
}

/// Pass 2 adapter over [`CandidateHeader`].
fn check_candidates_pre_stark(
    candidates: &[CandidateHeader<'_>],
    anchor: Option<&Header>,
) -> Result<(), VerifyError> {
    let views: Vec<PreStarkView<'_>> = candidates
        .iter()
        .map(|c| PreStarkView {
            version: c.version,
            declared_block_id: c.declared_block_id,
            parent: c.parent,
            height: c.height,
            timestamp: c.timestamp,
            epoch_counter: c.epoch_counter,
            pow_kind: c.pow_kind,
            target: &c.target,
            accumulated_work: &c.accumulated_work,
        })
        .collect();
    check_sequence_pre_stark(&views, anchor)
}

/// Verify an `NPK1` binary proof pack (and optional anchor continuity) and return verified `Header`s.
///
/// Three-pass fail-closed pipeline (`SEC-01`, `TC-01`):
/// 1. Parse all entry frames and immediately refuse trailing bytes (`TrailingBytes`).
/// 2. Enforce O(1) height activation and `block_work` continuity across `(anchor, entries[0])`
///    and every consecutive pair — rejecting replay or disconnected packs in 0 STARK verifications.
/// 3. Load `ZkConstraintTable::load_v2()` once at the edge iff any entry carries `ProofKind::ZkPow`,
///    then verify each entry through pure immutable `verify_candidate`.
pub fn verify_header_pack(
    pack_bytes: &[u8],
    anchor: Option<&Header>,
) -> Result<Vec<Header>, VerifyError> {
    let candidates = parse_npk1_candidates(pack_bytes)?;
    check_candidates_pre_stark(&candidates, anchor)?;

    // Pass 3: load ZkConstraintTable once at the edge iff needed, then verify each candidate.
    let zk_table = if candidates.iter().any(|c| c.pow_kind == ProofKind::ZkPow) {
        Some(ZkConstraintTable::load_v2()?)
    } else {
        None
    };

    let mut headers = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        headers.push(verify_candidate(candidate, zk_table.as_ref())?);
    }

    Ok(headers)
}

/// Concatenate already-verified consecutive `NPK1` proof packs into one canonical `NPK1` pack.
///
/// Fail-closed framing + continuity splicer for server publishers assembling rolling tails from
/// previously verified packs (0 STARK re-verifications; untrusted clients MUST still call
/// [`verify_header_pack`]). Enforces exact `NPK1` framing, zero trailing bytes, `max_pack_bytes`,
/// `max_headers`, page version 1, height activation, and consecutive `parent`/`height`/`work`
/// linkage before copying any output bytes.
pub fn concat_header_packs(
    packs: &[&[u8]],
    max_pack_bytes: usize,
    max_headers: usize,
) -> Result<ConcatenatedPack, VerifyError> {
    if packs.is_empty() {
        return Err(VerifyError::EmptyPack);
    }
    let mut total_bytes = 8usize;
    if total_bytes > max_pack_bytes {
        return Err(VerifyError::PackExceedsLimit);
    }

    let mut all_candidates = Vec::new();
    for &pack in packs {
        let parsed = parse_npk1_candidates(pack)?;
        let next_count = all_candidates
            .len()
            .checked_add(parsed.len())
            .ok_or(VerifyError::PackExceedsLimit)?;
        if next_count > max_headers || u32::try_from(next_count).is_err() {
            return Err(VerifyError::PackExceedsLimit);
        }
        let body_len = pack.len() - 8;
        total_bytes = total_bytes
            .checked_add(body_len)
            .ok_or(VerifyError::PackExceedsLimit)?;
        if total_bytes > max_pack_bytes {
            return Err(VerifyError::PackExceedsLimit);
        }
        all_candidates.extend(parsed);
    }

    check_candidates_pre_stark(&all_candidates, None)?;

    let (Some(first), Some(last)) = (all_candidates.first(), all_candidates.last()) else {
        return Err(VerifyError::EmptyPack);
    };
    let count = u32::try_from(all_candidates.len()).map_err(|_| VerifyError::PackExceedsLimit)?;
    let mut aipow_count = 0u32;
    let mut zkpow_count = 0u32;
    for c in &all_candidates {
        match c.pow_kind {
            ProofKind::AiPow => aipow_count = aipow_count.saturating_add(1),
            ProofKind::ZkPow => zkpow_count = zkpow_count.saturating_add(1),
        }
    }

    let mut bytes = Vec::with_capacity(total_bytes);
    bytes.extend_from_slice(NPK1_MAGIC);
    bytes.extend_from_slice(&count.to_le_bytes());
    for &pack in packs {
        bytes.extend_from_slice(&pack[8..]);
    }

    Ok(ConcatenatedPack {
        bytes,
        first_height: first.height,
        last_height: last.height,
        count,
        aipow_count,
        zkpow_count,
        tip_block_id: last.declared_block_id,
    })
}

/// Parse and pre-STARK continuity-check an `NPK1` pack into per-entry metadata and exact byte
/// spans without running STARK verification or constructing any [`Header`] (`TC-01`).
///
/// Used by multi-worker verifiers to schedule independent per-block [`verify_header_pack`]
/// checks across workers after Rust validates framing, size/header ceilings, page version 1,
/// height activation, and every consecutive `parent`/`height`/`accumulated_work` link.
pub fn split_header_pack(
    pack_bytes: &[u8],
    max_pack_bytes: usize,
    max_headers: usize,
) -> Result<SplitPack, VerifyError> {
    if pack_bytes.len() > max_pack_bytes {
        return Err(VerifyError::PackExceedsLimit);
    }
    let parsed = parse_npk1_candidates_with_spans(pack_bytes)?;
    if parsed.len() > max_headers {
        return Err(VerifyError::PackExceedsLimit);
    }

    let mut candidates = Vec::with_capacity(parsed.len());
    let mut spans = Vec::with_capacity(parsed.len());
    for (candidate, span) in parsed {
        candidates.push(candidate);
        spans.push(span);
    }

    check_candidates_pre_stark(&candidates, None)?;

    let (Some(first), Some(last)) = (candidates.first(), candidates.last()) else {
        return Err(VerifyError::EmptyPack);
    };
    let first_height = first.height;
    let last_height = last.height;

    let entries = candidates
        .into_iter()
        .zip(spans)
        .map(|(c, span)| SplitPackEntry {
            height: c.height,
            block_id: c.declared_block_id,
            parent: c.parent,
            timestamp: c.timestamp,
            epoch_counter: c.epoch_counter,
            target: c.target,
            accumulated_work: c.accumulated_work,
            pow_kind: c.pow_kind,
            byte_start: span.start,
            byte_end: span.end,
        })
        .collect();

    Ok(SplitPack {
        first_height,
        last_height,
        entries,
    })
}

/// Frame one validated entry byte span from an `NPK1` pack into a canonical 1-block `NPK1` pack.
pub fn frame_single_entry_pack(
    pack_bytes: &[u8],
    byte_start: usize,
    byte_end: usize,
) -> Result<Vec<u8>, VerifyError> {
    if byte_start < 8
        || byte_end > pack_bytes.len()
        || byte_end.saturating_sub(byte_start) < MIN_PACK_ENTRY_BYTES
    {
        return Err(VerifyError::InvalidPackFormat(
            "invalid entry byte span for single-block NPK1 frame",
        ));
    }
    let body = &pack_bytes[byte_start..byte_end];
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(NPK1_MAGIC);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Exact `NPK1` framing width (in bytes) of one encoded entry, enforcing the framing bounds
/// owned by this module (`u16::MAX` for target/work, `MAX_PACK_MSG_BYTES`, `MAX_PACK_POW_BYTES`).
pub(crate) fn encoded_entry_len(
    target_len: usize,
    work_len: usize,
    msg_len: usize,
    pow_len: usize,
) -> Result<usize, VerifyError> {
    if target_len > usize::from(u16::MAX) {
        return Err(VerifyError::InvalidPackFormat("target_len exceeds limit"));
    }
    if work_len > usize::from(u16::MAX) {
        return Err(VerifyError::InvalidPackFormat("work_len exceeds limit"));
    }
    if msg_len > MAX_PACK_MSG_BYTES {
        return Err(VerifyError::InvalidPackFormat("msg_len exceeds limit"));
    }
    if pow_len > MAX_PACK_POW_BYTES {
        return Err(VerifyError::InvalidPackFormat("pow_len exceeds limit"));
    }
    MIN_PACK_ENTRY_BYTES
        .checked_add(target_len)
        .and_then(|n| n.checked_add(work_len))
        .and_then(|n| n.checked_add(msg_len))
        .and_then(|n| n.checked_add(pow_len))
        .ok_or(VerifyError::PackExceedsLimit)
}

/// Verify raw jammed v1 pages in sequence and encode them into a canonical `NPK1` proof pack.
///
/// Four-pass fail-closed pipeline (0 STARK verifications run on framing, continuity, or size failure):
/// 1. Parse all raw jammed pages (`parse_v1_page`, 0 re-jamming).
/// 2. Enforce height activation and O(1) continuity/work linkage (`check_header_link`).
/// 3. Re-jam each `pow_artifact` once and enforce exact encoded `NPK1` byte length `<= max_pack_bytes`.
/// 4. Load `ZkConstraintTable::load_v2()` once iff any page is `ZkPow`, verify each page once via
///    `verify_candidate`, and encode the canonical `NPK1` bytes via `encode_header_pack`.
pub fn pack_verified_pages(
    pages: &[&[u8]],
    max_pack_bytes: usize,
) -> Result<(Vec<u8>, Vec<Header>), VerifyError> {
    if pages.is_empty() {
        return Err(VerifyError::EmptyPack);
    }

    // Pass 1: cheap O(N) structural parse (0 re-jamming, 0 STARKs).
    let mut parsed_pages = Vec::with_capacity(pages.len());
    for raw in pages {
        parsed_pages.push(parse_v1_page(raw)?);
    }

    // Pass 2: cheap O(N) height-activation, consensus target/epoch/MTP/ASERT, and continuity pre-pass.
    let views: Vec<PreStarkView<'_>> = parsed_pages
        .iter()
        .map(|p| PreStarkView {
            version: p.version,
            declared_block_id: p.declared_block_id,
            parent: p.parent,
            height: p.height,
            timestamp: p.timestamp,
            epoch_counter: p.epoch_counter,
            pow_kind: p.pow_kind,
            target: &p.target,
            accumulated_work: &p.accumulated_work,
        })
        .collect();
    check_sequence_pre_stark(&views, None)?;

    // Pass 3: re-jam pow_artifact once per page and enforce exact encoded NPK1 ceiling before STARKs.
    let mut total_len = 8usize;
    let mut pow_jams = Vec::with_capacity(parsed_pages.len());
    for p in &parsed_pages {
        let pow_bytes = crate::jam::jam_noun(&p.pow_artifact);
        let entry_len = encoded_entry_len(
            p.target.as_bignum().as_le_bytes().len(),
            p.accumulated_work.as_bignum().as_le_bytes().len(),
            p.msg.len(),
            pow_bytes.len(),
        )?;
        total_len = total_len
            .checked_add(entry_len)
            .ok_or(VerifyError::PackExceedsLimit)?;
        if total_len > max_pack_bytes {
            return Err(VerifyError::PackExceedsLimit);
        }
        pow_jams.push(pow_bytes);
    }

    // Pass 4: load ZkConstraintTable once iff needed, verify each page once, encode NPK1.
    let zk_table = if parsed_pages.iter().any(|p| p.pow_kind == ProofKind::ZkPow) {
        Some(ZkConstraintTable::load_v2()?)
    } else {
        None
    };

    let mut headers = Vec::with_capacity(parsed_pages.len());
    for p in &parsed_pages {
        let header = verify_candidate(
            CandidateHeader {
                version: p.version,
                declared_block_id: p.declared_block_id,
                parent: p.parent,
                tx_ids_root: p.tx_ids_root,
                coinbase_root: p.coinbase_root,
                height: p.height,
                timestamp: p.timestamp,
                epoch_counter: p.epoch_counter,
                target: p.target.clone(),
                accumulated_work: p.accumulated_work.clone(),
                msg: &p.msg,
                pow_kind: p.pow_kind,
                pow_payload: PowPayload::CuedNoun(&p.pow_artifact),
            },
            zk_table.as_ref(),
        )?;
        headers.push(header);
    }

    let entries: Vec<(&Header, &[u8])> = headers
        .iter()
        .zip(pow_jams.iter())
        .map(|(h, pj)| (h, pj.as_slice()))
        .collect();
    let pack_bytes = encode_header_pack(&entries).map_err(|err| match err {
        PackError::EmptyEntries => VerifyError::EmptyPack,
        PackError::FieldTooLarge(_) => {
            VerifyError::InvalidPackFormat("NPK1 field exceeds wire length limit")
        }
    })?;
    if pack_bytes.len() != total_len {
        return Err(VerifyError::InvalidPackFormat(
            "encoded NPK1 pack length mismatch",
        ));
    }

    Ok((pack_bytes, headers))
}

/// Encode already-verified `(&Header, raw_pow_bytes)` pairs into the canonical `NPK1` wire format.
pub fn encode_header_pack(entries: &[(&Header, &[u8])]) -> Result<Vec<u8>, PackError> {
    if entries.is_empty() {
        return Err(PackError::EmptyEntries);
    }
    let count = u32::try_from(entries.len()).map_err(|_| PackError::FieldTooLarge("count"))?;
    let mut out = Vec::new();
    out.extend_from_slice(NPK1_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());

    for &(header, pow_bytes) in entries {
        out.extend_from_slice(&header.version().to_le_bytes());
        out.extend_from_slice(&header.block_id().to_le_bytes());
        out.extend_from_slice(&header.parent().to_le_bytes());
        out.extend_from_slice(&header.tx_ids_root().to_le_bytes());
        out.extend_from_slice(&header.coinbase_root().to_le_bytes());
        out.extend_from_slice(&header.height().to_le_bytes());
        out.extend_from_slice(&header.timestamp().to_le_bytes());
        out.extend_from_slice(&header.epoch_counter().to_le_bytes());

        let target_bytes = header.target().as_bignum().as_le_bytes();
        let target_len =
            u16::try_from(target_bytes.len()).map_err(|_| PackError::FieldTooLarge("target"))?;
        out.extend_from_slice(&target_len.to_le_bytes());
        out.extend_from_slice(target_bytes);

        let work_bytes = header.accumulated_work().as_bignum().as_le_bytes();
        let work_len =
            u16::try_from(work_bytes.len()).map_err(|_| PackError::FieldTooLarge("work"))?;
        out.extend_from_slice(&work_len.to_le_bytes());
        out.extend_from_slice(work_bytes);

        let msg_bytes = header.msg();
        let msg_len =
            u32::try_from(msg_bytes.len()).map_err(|_| PackError::FieldTooLarge("msg"))?;
        out.extend_from_slice(&msg_len.to_le_bytes());
        out.extend_from_slice(msg_bytes);

        out.push(header.pow_kind().npk1_tag());

        let pow_len =
            u32::try_from(pow_bytes.len()).map_err(|_| PackError::FieldTooLarge("pow_bytes"))?;
        out.extend_from_slice(&pow_len.to_le_bytes());
        out.extend_from_slice(pow_bytes);
    }

    Ok(out)
}

fn split_page_cell<'a>(
    noun: &'a Rc<Noun>,
    label: &'static str,
) -> Result<(&'a Rc<Noun>, &'a Rc<Noun>), VerifyError> {
    noun.as_cell()
        .ok_or(VerifyError::InvalidPageStructure(label))
}

fn decode_hoon_bignum(noun: &Noun) -> Result<BigNum, VerifyError> {
    let (tag, list) = noun
        .as_cell()
        .ok_or(VerifyError::InvalidPageStructure("bignum not cell"))?;
    if tag.as_atom_bytes() != Some(BN_TAG_BYTES) {
        return Err(VerifyError::InvalidPageStructure("bignum missing %bn tag"));
    }
    let mut raw = Vec::new();
    let mut cur = list.as_ref();
    while !cur.is_zero() {
        let (head, tail) = cur
            .as_cell()
            .ok_or(VerifyError::InvalidPageStructure("bignum list malformed"))?;
        let limb = head
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(VerifyError::InvalidPageStructure("bignum limb not u32"))?;
        raw.extend_from_slice(&limb.to_le_bytes());
        cur = tail.as_ref();
    }
    BigNum::from_le_bytes_trimmed(&raw)
}

fn decode_hoon_msg(noun: &Noun) -> Result<Vec<u8>, VerifyError> {
    let mut out = Vec::new();
    let mut cur = noun;
    while !cur.is_zero() {
        let (head, tail) = cur
            .as_cell()
            .ok_or(VerifyError::InvalidPageStructure("msg list malformed"))?;
        let word = head
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(VerifyError::InvalidPageStructure("msg word not u32"))?;
        out.extend_from_slice(&word.to_le_bytes());
        if out.len() > MAX_PACK_MSG_BYTES {
            return Err(VerifyError::InvalidPageStructure("msg exceeds limit"));
        }
        cur = tail.as_ref();
    }
    Ok(out)
}

fn read_u8(bytes: &[u8], off: &mut usize) -> Result<u8, VerifyError> {
    let b = *bytes
        .get(*off)
        .ok_or(VerifyError::InvalidPackFormat("unexpected EOF reading u8"))?;
    *off += 1;
    Ok(b)
}

fn read_u16(bytes: &[u8], off: &mut usize) -> Result<u16, VerifyError> {
    let s = read_slice(bytes, off, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], off: &mut usize) -> Result<u32, VerifyError> {
    let s = read_slice(bytes, off, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], off: &mut usize) -> Result<u64, VerifyError> {
    let s = read_slice(bytes, off, 8)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_digest(bytes: &[u8], off: &mut usize) -> Result<Digest, VerifyError> {
    let s = read_slice(bytes, off, 40)?;
    let mut belts = [0u64; 5];
    for (i, slot) in belts.iter_mut().enumerate() {
        let base = i * 8;
        *slot = u64::from_le_bytes([
            s[base],
            s[base + 1],
            s[base + 2],
            s[base + 3],
            s[base + 4],
            s[base + 5],
            s[base + 6],
            s[base + 7],
        ]);
    }
    Digest::from_belts(belts)
}

fn read_slice<'a>(bytes: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8], VerifyError> {
    let end = off
        .checked_add(len)
        .ok_or(VerifyError::InvalidPackFormat("pack offset overflow"))?;
    if end > bytes.len() {
        return Err(VerifyError::InvalidPackFormat(
            "unexpected EOF in NPK1 pack",
        ));
    }
    let slice = &bytes[*off..end];
    *off = end;
    Ok(slice)
}

/// Extract raw jammed proof-of-work artifact bytes from a jammed v1 page for [`encode_header_pack`].
pub fn extract_pow_artifact_jam(jammed_page_bytes: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let page = cue_bounded(jammed_page_bytes, JamLimits::CONSENSUS)?;
    let (_, r1) = split_page_cell(&page, "page")?;
    let (_, r2) = split_page_cell(r1, "page.digest")?;
    let (pow_unit, _) = split_page_cell(r2, "page.pow")?;
    let (_, pow_artifact) = split_page_cell(pow_unit, "pow_unit")?;
    Ok(crate::jam::jam_noun(pow_artifact))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::{ProofVersion, POW_LEN};
    use crate::header::compute_block_commitment;
    use crate::zkpow::identity::{compute_zk_pow_block_id, hash_proof_for_block, proof_to_pow};
    use crate::zkpow::proof::Proof;

    const MAINNET_205500: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_205500.jam");
    const MAINNET_205501: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_205501.jam");
    const MAINNET_206291: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206291.jam");
    const MAINNET_206292: &[u8] = include_bytes!("../tests/fixtures/mainnet_zkpow_206292.jam");
    const MAINNET_206293: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206293.jam");

    #[test]
    fn check_header_link_rejects_mutated_height_and_work_and_dispatches_by_pow_kind() {
        let h0 = verify_page(MAINNET_205500)
            .ok()
            .unwrap_or_else(|| panic!("mainnet 205500 must verify"));
        let h1 = verify_page(MAINNET_205501)
            .ok()
            .unwrap_or_else(|| panic!("mainnet 205501 must verify"));

        // Untampered AiPow link passes
        assert_eq!(
            check_header_link(
                h0.block_id(),
                h0.height(),
                h0.epoch_counter(),
                h0.accumulated_work(),
                h1.parent(),
                h1.height(),
                h1.epoch_counter(),
                h1.pow_kind(),
                h1.target(),
                h1.accumulated_work(),
            ),
            Ok(())
        );

        // Parent matches, height mutated -> ContinuityHeightMismatch
        assert_eq!(
            check_header_link(
                h0.block_id(),
                h0.height(),
                h0.epoch_counter(),
                h0.accumulated_work(),
                h1.parent(),
                h1.height() + 1,
                h1.epoch_counter(),
                h1.pow_kind(),
                h1.target(),
                h1.accumulated_work(),
            ),
            Err(VerifyError::ContinuityHeightMismatch)
        );

        // Parent & height match, epoch_counter mutated -> ContinuityEpochCounterMismatch
        assert_eq!(
            check_header_link(
                h0.block_id(),
                h0.height(),
                h0.epoch_counter(),
                h0.accumulated_work(),
                h1.parent(),
                h1.height(),
                (h1.epoch_counter() + 1) % 2_016,
                h1.pow_kind(),
                h1.target(),
                h1.accumulated_work(),
            ),
            Err(VerifyError::ContinuityEpochCounterMismatch)
        );

        // Parent & height match, accumulated_work mutated -> ContinuityWorkMismatch
        let bad_work = h1
            .accumulated_work()
            .checked_add(&Work::new(BigNum::from_u128(1)))
            .ok()
            .unwrap_or_else(|| panic!("work add overflow"));
        assert_eq!(
            check_header_link(
                h0.block_id(),
                h0.height(),
                h0.epoch_counter(),
                h0.accumulated_work(),
                h1.parent(),
                h1.height(),
                h1.epoch_counter(),
                h1.pow_kind(),
                h1.target(),
                &bad_work,
            ),
            Err(VerifyError::ContinuityWorkMismatch)
        );

        // Mixed-puzzle work pin:
        // - #206,291 (AiPow) -> #206,292 (ZkPow): passes with ZkPow; forcing AiPow fails
        //   TargetAboveMax because ZkPow's 35-byte target exceeds AI_POW_MAX_CONSENSUS_TARGET.
        // - #206,292 (ZkPow) -> #206,293 (AiPow): passes with AiPow; forcing ZkPow fails
        //   ContinuityWorkMismatch because zk_block_work != ai_pow_block_work.
        let h291 = verify_page(MAINNET_206291)
            .ok()
            .unwrap_or_else(|| panic!("mainnet 206291 must verify"));
        let h292 = verify_page(MAINNET_206292)
            .ok()
            .unwrap_or_else(|| panic!("mainnet 206292 must verify"));
        let h293 = verify_page(MAINNET_206293)
            .ok()
            .unwrap_or_else(|| panic!("mainnet 206293 must verify"));
        assert_eq!(
            check_header_link(
                h291.block_id(),
                h291.height(),
                h291.epoch_counter(),
                h291.accumulated_work(),
                h292.parent(),
                h292.height(),
                h292.epoch_counter(),
                ProofKind::ZkPow,
                h292.target(),
                h292.accumulated_work(),
            ),
            Ok(())
        );
        assert_eq!(
            check_header_link(
                h291.block_id(),
                h291.height(),
                h291.epoch_counter(),
                h291.accumulated_work(),
                h292.parent(),
                h292.height(),
                h292.epoch_counter(),
                ProofKind::AiPow,
                h292.target(),
                h292.accumulated_work(),
            ),
            Err(VerifyError::TargetAboveMax)
        );
        assert_eq!(
            check_header_link(
                h292.block_id(),
                h292.height(),
                h292.epoch_counter(),
                h292.accumulated_work(),
                h293.parent(),
                h293.height(),
                h293.epoch_counter(),
                ProofKind::AiPow,
                h293.target(),
                h293.accumulated_work(),
            ),
            Ok(())
        );
        assert_eq!(
            check_header_link(
                h292.block_id(),
                h292.height(),
                h292.epoch_counter(),
                h292.accumulated_work(),
                h293.parent(),
                h293.height(),
                h293.epoch_counter(),
                ProofKind::ZkPow,
                h293.target(),
                h293.accumulated_work(),
            ),
            Err(VerifyError::ContinuityWorkMismatch)
        );
    }

    #[test]
    fn zkpow_candidate_gates_survive_block_id_check_and_fail_at_exact_target_gate() {
        let table = ZkConstraintTable::load_v2()
            .ok()
            .unwrap_or_else(|| panic!("load_v2"));
        let parsed = parse_v1_page(MAINNET_206292)
            .ok()
            .unwrap_or_else(|| panic!("parse 206292"));
        let block_commit = compute_block_commitment(
            parsed.parent,
            parsed.tx_ids_root,
            parsed.coinbase_root,
            parsed.timestamp,
            parsed.epoch_counter,
            &parsed.target,
            &parsed.accumulated_work,
            parsed.height,
            &parsed.msg,
        )
        .ok()
        .unwrap_or_else(|| panic!("block_commit"));

        // 0. TC-01: ZkPow candidate with None constraint table fails closed with InvalidZkConstraintTable.
        assert_eq!(
            verify_candidate(
                CandidateHeader {
                    version: parsed.version,
                    declared_block_id: parsed.declared_block_id,
                    parent: parsed.parent,
                    tx_ids_root: parsed.tx_ids_root,
                    coinbase_root: parsed.coinbase_root,
                    height: parsed.height,
                    timestamp: parsed.timestamp,
                    epoch_counter: parsed.epoch_counter,
                    target: parsed.target.clone(),
                    accumulated_work: parsed.accumulated_work.clone(),
                    msg: &parsed.msg,
                    pow_kind: ProofKind::ZkPow,
                    pow_payload: PowPayload::CuedNoun(&parsed.pow_artifact),
                },
                None,
            ),
            Err(VerifyError::InvalidZkConstraintTable)
        );

        // 1. TC-03 PuzzleMismatch: mutate object-0 com (keeping len == POW_LEN), recompute
        //    declared_block_id from the mutated proof so step 4 passes and step 5 fires.
        let (ver_n, r1) = parsed
            .pow_artifact
            .as_cell()
            .unwrap_or_else(|| panic!("proof cell"));
        let (objs_n, rest_n) = r1.as_cell().unwrap_or_else(|| panic!("objs cell"));
        let (obj0_n, tail_objs_n) = objs_n.as_cell().unwrap_or_else(|| panic!("obj0 cell"));
        let (tag_n, puz_body) = obj0_n.as_cell().unwrap_or_else(|| panic!("puzzle cell"));
        let (com_n, puz_rest) = puz_body.as_cell().unwrap_or_else(|| panic!("com cell"));
        let orig_com = decode_digest_noun(com_n)
            .ok()
            .unwrap_or_else(|| panic!("orig com"));
        let mut bad_belts = orig_com.belts();
        bad_belts[0] = bad_belts[0].wrapping_add(1);
        let bad_com = Digest::from_belts(bad_belts)
            .ok()
            .unwrap_or_else(|| panic!("bad com"));
        let bad_obj0 = Noun::cell(
            Rc::clone(tag_n),
            Noun::cell(bad_com.to_noun(), Rc::clone(puz_rest)),
        );
        let bad_pow_noun = Noun::cell(
            Rc::clone(ver_n),
            Noun::cell(
                Noun::cell(bad_obj0, Rc::clone(tail_objs_n)),
                Rc::clone(rest_n),
            ),
        );
        let bad_proof = Proof::from_noun(bad_pow_noun.as_ref(), parsed.height)
            .ok()
            .unwrap_or_else(|| panic!("molded mutated proof"));
        let bad_proof_hash = hash_proof_for_block(&bad_proof)
            .ok()
            .unwrap_or_else(|| panic!("hash mutated proof"));
        let bad_block_id = compute_zk_pow_block_id(bad_proof_hash, block_commit)
            .ok()
            .unwrap_or_else(|| panic!("recompute block_id"));
        assert_eq!(
            verify_candidate(
                CandidateHeader {
                    version: parsed.version,
                    declared_block_id: bad_block_id,
                    parent: parsed.parent,
                    tx_ids_root: parsed.tx_ids_root,
                    coinbase_root: parsed.coinbase_root,
                    height: parsed.height,
                    timestamp: parsed.timestamp,
                    epoch_counter: parsed.epoch_counter,
                    target: parsed.target.clone(),
                    accumulated_work: parsed.accumulated_work.clone(),
                    msg: &parsed.msg,
                    pow_kind: ProofKind::ZkPow,
                    pow_payload: PowPayload::CuedNoun(&bad_pow_noun),
                },
                Some(&table),
            ),
            Err(VerifyError::PuzzleMismatch)
        );

        // 2a. Zero consensus target fails closed pre-STARK with TargetIsZero.
        let zero_target = Target::new(BigNum::from_u128(0));
        assert_eq!(
            verify_candidate(
                CandidateHeader {
                    version: parsed.version,
                    declared_block_id: parsed.declared_block_id,
                    parent: parsed.parent,
                    tx_ids_root: parsed.tx_ids_root,
                    coinbase_root: parsed.coinbase_root,
                    height: parsed.height,
                    timestamp: parsed.timestamp,
                    epoch_counter: parsed.epoch_counter,
                    target: zero_target,
                    accumulated_work: parsed.accumulated_work.clone(),
                    msg: &parsed.msg,
                    pow_kind: ProofKind::ZkPow,
                    pow_payload: PowPayload::CuedNoun(&parsed.pow_artifact),
                },
                Some(&table),
            ),
            Err(VerifyError::TargetIsZero)
        );

        // 2b. TC-03 ZkPowTargetNotMet: construct a valid-shape V5 puzzle bound to new_commit
        //     under target = 1 (< proof_to_pow), with matching declared_block_id so steps 1..=6
        //     all pass and step 7 fires ZkPowTargetNotMet.
        let min_target = Target::new(BigNum::from_u128(1));
        let min_commit = compute_block_commitment(
            parsed.parent,
            parsed.tx_ids_root,
            parsed.coinbase_root,
            parsed.timestamp,
            parsed.epoch_counter,
            &min_target,
            &parsed.accumulated_work,
            parsed.height,
            &parsed.msg,
        )
        .ok()
        .unwrap_or_else(|| panic!("min_commit"));
        let zero_nonce = Digest::from_belts([0; 5])
            .ok()
            .unwrap_or_else(|| panic!("zero nonce"));
        let puz_obj = Noun::cell(
            Noun::from_atom_bytes_trimmed(b"puzzle"),
            Noun::cell(
                min_commit.to_noun(),
                Noun::cell(
                    zero_nonce.to_noun(),
                    Noun::cell(Noun::from_u64(POW_LEN), Noun::zero()),
                ),
            ),
        );
        let synth_pow = Noun::cell(
            Noun::from_u64(ProofVersion::V5.as_u64()),
            Noun::cell(
                Noun::cell(puz_obj, Noun::zero()),
                Noun::cell(Noun::zero(), Noun::zero()),
            ),
        );
        let synth_proof = Proof::from_noun(synth_pow.as_ref(), parsed.height)
            .ok()
            .unwrap_or_else(|| panic!("synth V5 proof"));
        let synth_pow_atom = proof_to_pow(&synth_proof)
            .ok()
            .unwrap_or_else(|| panic!("proof_to_pow"));
        assert!(synth_pow_atom > *min_target.as_bignum());
        let synth_hash = hash_proof_for_block(&synth_proof)
            .ok()
            .unwrap_or_else(|| panic!("hash synth proof"));
        let synth_block_id = compute_zk_pow_block_id(synth_hash, min_commit)
            .ok()
            .unwrap_or_else(|| panic!("synth block_id"));
        assert_eq!(
            verify_candidate(
                CandidateHeader {
                    version: parsed.version,
                    declared_block_id: synth_block_id,
                    parent: parsed.parent,
                    tx_ids_root: parsed.tx_ids_root,
                    coinbase_root: parsed.coinbase_root,
                    height: parsed.height,
                    timestamp: parsed.timestamp,
                    epoch_counter: parsed.epoch_counter,
                    target: min_target,
                    accumulated_work: parsed.accumulated_work,
                    msg: &parsed.msg,
                    pow_kind: ProofKind::ZkPow,
                    pow_payload: PowPayload::CuedNoun(&synth_pow),
                },
                Some(&table),
            ),
            Err(VerifyError::ZkPowTargetNotMet)
        );
    }

    fn replace_list_item(
        list: &Rc<Noun>,
        idx: usize,
        mut f: impl FnMut(&Rc<Noun>) -> Rc<Noun>,
    ) -> Rc<Noun> {
        let mut heads = Vec::new();
        let mut cur = Rc::clone(list);
        for _ in 0..idx {
            let (h, t) = cur.as_cell().unwrap_or_else(|| panic!("list cell"));
            heads.push(Rc::clone(h));
            cur = Rc::clone(t);
        }
        let (target, tail) = cur.as_cell().unwrap_or_else(|| panic!("target cell"));
        let mut out = Noun::cell(f(target), Rc::clone(tail));
        for h in heads.into_iter().rev() {
            out = Noun::cell(h, out);
        }
        out
    }

    fn flip_poly_dat_lsb(poly_noun: &Rc<Noun>) -> Rc<Noun> {
        let (len_n, dat_n) = poly_noun.as_cell().unwrap_or_else(|| panic!("poly cell"));
        let mut bytes = dat_n
            .as_atom_bytes()
            .unwrap_or_else(|| panic!("poly dat atom"))
            .to_vec();
        bytes[0] ^= 1;
        Noun::cell(Rc::clone(len_n), Noun::from_atom_bytes_trimmed(&bytes))
    }

    #[test]
    fn v5_post_puzzle_npk1_tampers_survive_block_id_and_hit_exact_stark_fri_merkle_errors() {
        let h292 = verify_page(MAINNET_206292)
            .ok()
            .unwrap_or_else(|| panic!("verify 206292"));
        let parsed = parse_v1_page(MAINNET_206292)
            .ok()
            .unwrap_or_else(|| panic!("parse 206292"));
        let (ver_n, r1) = parsed
            .pow_artifact
            .as_cell()
            .unwrap_or_else(|| panic!("proof cell"));
        let (objs_n, rest_n) = r1.as_cell().unwrap_or_else(|| panic!("objs cell"));

        // Because V5 hash_proof_for_block & proof_to_pow commit only object 0 (Puzzle),
        // mutating post-puzzle objects leaves declared_block_id, check_puzzle, and target intact.
        let make_tampered_pack = |obj_idx: usize, mutate: fn(&Rc<Noun>) -> Rc<Noun>| -> Vec<u8> {
            let new_objs = replace_list_item(objs_n, obj_idx, mutate);
            let new_pow = Noun::cell(Rc::clone(ver_n), Noun::cell(new_objs, Rc::clone(rest_n)));
            let jammed = crate::jam::jam_noun(&new_pow);
            encode_header_pack(&[(&h292, &jammed)])
                .ok()
                .unwrap_or_else(|| panic!("encode tampered V5 pack"))
        };

        // 1. Object 4 (Terms) belt flip -> ZkLinkingMismatch
        let pack_terms = make_tampered_pack(4, |obj| {
            let (tag, body) = obj.as_cell().unwrap_or_else(|| panic!("terms cell"));
            Noun::cell(Rc::clone(tag), flip_poly_dat_lsb(body))
        });
        assert_eq!(
            verify_header_pack(&pack_terms, None),
            Err(VerifyError::ZkLinkingMismatch)
        );

        // 2. Object 15 (top-level FRI MPath) leaf flip -> ZkFriVerificationFailed
        let pack_fri = make_tampered_pack(15, |obj| {
            let (tag, body) = obj.as_cell().unwrap_or_else(|| panic!("m-path cell"));
            let (leaf, path) = body.as_cell().unwrap_or_else(|| panic!("m-path body"));
            Noun::cell(
                Rc::clone(tag),
                Noun::cell(flip_poly_dat_lsb(leaf), Rc::clone(path)),
            )
        });
        assert_eq!(
            verify_header_pack(&pack_fri, None),
            Err(VerifyError::ZkFriVerificationFailed)
        );

        // 3. Object 39 (spot-check 0 base MPathBf) path sibling flip -> MerkleVerificationFailed
        let pack_merk = make_tampered_pack(39, |obj| {
            let (tag, body) = obj.as_cell().unwrap_or_else(|| panic!("m-pathbf cell"));
            let (leaf, path) = body.as_cell().unwrap_or_else(|| panic!("m-pathbf body"));
            let (sib0, rest_path) = path.as_cell().unwrap_or_else(|| panic!("sib0 cell"));
            let mut belts = decode_digest_noun(sib0)
                .ok()
                .unwrap_or_else(|| panic!("sib0 digest"))
                .belts();
            belts[0] = belts[0].wrapping_add(1);
            let bad_sib0 = Digest::from_belts(belts)
                .ok()
                .unwrap_or_else(|| panic!("bad sib0"))
                .to_noun();
            Noun::cell(
                Rc::clone(tag),
                Noun::cell(Rc::clone(leaf), Noun::cell(bad_sib0, Rc::clone(rest_path))),
            )
        });
        assert_eq!(
            verify_header_pack(&pack_merk, None),
            Err(VerifyError::MerkleVerificationFailed)
        );
    }

    #[test]
    fn npk1_two_block_chain_anchor_and_exact_tamper_variants() {
        let h0 = verify_page(MAINNET_205500)
            .ok()
            .unwrap_or_else(|| panic!("mainnet 205500 must verify"));
        let h1 = verify_page(MAINNET_205501)
            .ok()
            .unwrap_or_else(|| panic!("mainnet 205501 must verify"));
        let pow0 = extract_pow_artifact_jam(MAINNET_205500)
            .ok()
            .unwrap_or_else(|| panic!("extract pow0"));
        let pow1 = extract_pow_artifact_jam(MAINNET_205501)
            .ok()
            .unwrap_or_else(|| panic!("extract pow1"));

        // 1. 2-block consecutive mainnet pack verifies and matches verify_page Headers exactly.
        let pack2 = encode_header_pack(&[(&h0, &pow0), (&h1, &pow1)])
            .ok()
            .unwrap_or_else(|| panic!("encode pack2"));
        assert_eq!(
            verify_header_pack(&pack2, None),
            Ok(alloc::vec![h0.clone(), h1.clone()])
        );

        // 2. Anchored 1-block pack verifies continuity against anchor h0.
        let pack1 = encode_header_pack(&[(&h1, &pow1)])
            .ok()
            .unwrap_or_else(|| panic!("encode pack1"));
        assert_eq!(
            verify_header_pack(&pack1, Some(&h0)),
            Ok(alloc::vec![h1.clone()])
        );

        // 3. Reachable parent continuity negatives (independently valid headers, non-linking order).
        let pack_rev = encode_header_pack(&[(&h1, &pow1), (&h0, &pow0)])
            .ok()
            .unwrap_or_else(|| panic!("encode pack_rev"));
        assert_eq!(
            verify_header_pack(&pack_rev, None),
            Err(VerifyError::ContinuityParentMismatch)
        );
        assert_eq!(
            verify_header_pack(&pack1, Some(&h1)),
            Err(VerifyError::ContinuityParentMismatch)
        );

        // 4. Committed field flips in NPK1 -> BlockIdMismatch.
        for offset in [12usize, 52, 172] {
            let mut bad = pack1.clone();
            bad[offset] ^= 1;
            assert_eq!(
                verify_header_pack(&bad, None),
                Err(VerifyError::BlockIdMismatch),
                "flip at offset {offset} must hit BlockIdMismatch"
            );
        }

        // 5. Trailing byte -> TrailingBytes.
        let mut trailing = pack1.clone();
        trailing.push(0x00);
        assert_eq!(
            verify_header_pack(&trailing, None),
            Err(VerifyError::TrailingBytes)
        );

        // 6. Unknown pow_kind -> InvalidProofKind; cross-kind spoof AiPow -> ZkPow fails closed.
        let target_len = h1.target().as_bignum().as_le_bytes().len();
        let work_len = h1.accumulated_work().as_bignum().as_le_bytes().len();
        let msg_len = h1.msg().len();
        let pow_kind_off = 8 + 4 + 160 + 24 + 2 + target_len + 2 + work_len + 4 + msg_len;
        assert_eq!(pack1[pow_kind_off], ProofKind::AiPow.npk1_tag());

        for unknown in [0u8, 3u8] {
            let mut bad = pack1.clone();
            bad[pow_kind_off] = unknown;
            assert_eq!(
                verify_header_pack(&bad, None),
                Err(VerifyError::InvalidProofKind(unknown))
            );
        }
        let mut zk_pack = pack1.clone();
        zk_pack[pow_kind_off] = ProofKind::ZkPow.npk1_tag();
        assert!(matches!(
            verify_header_pack(&zk_pack, None),
            Err(VerifyError::InvalidZkProofVersion(_))
        ));

        // 7. Non-canonical BigNum in NPK1 (append 0x00 MSB zero byte to target) -> NonCanonicalBigNum.
        let target_len_off = 8 + 4 + 160 + 24;
        let mut non_canon = Vec::with_capacity(pack1.len() + 1);
        non_canon.extend_from_slice(&pack1[..target_len_off]);
        non_canon.extend_from_slice(&((target_len + 1) as u16).to_le_bytes());
        non_canon.extend_from_slice(&pack1[target_len_off + 2..target_len_off + 2 + target_len]);
        non_canon.push(0x00);
        non_canon.extend_from_slice(&pack1[target_len_off + 2 + target_len..]);
        assert_eq!(
            verify_header_pack(&non_canon, None),
            Err(VerifyError::NonCanonicalBigNum)
        );
    }

    /// Mutate object 15 (top-level FRI `MPath` leaf, well past V5 `pow_prefix_len() == 1`)
    /// inside a jammed `#206,292` ZkPow V5 page so `parse_v1_page`, `check_height_activation`,
    /// `check_header_link`, `block_id`, and `proof_to_pow <= target` all succeed while FRI
    /// verification fails specifically with `VerifyError::ZkFriVerificationFailed`.
    fn mutate_zkpow_v5_page_fri_leaf(jammed_page: &[u8]) -> Vec<u8> {
        let page = cue_bounded(jammed_page, JamLimits::CONSENSUS)
            .ok()
            .unwrap_or_else(|| panic!("cue 206292 must succeed"));
        let (ver, r1) = page
            .as_cell()
            .unwrap_or_else(|| panic!("page must be cell"));
        let (digest, r2) = r1
            .as_cell()
            .unwrap_or_else(|| panic!("page.digest must be cell"));
        let (pow_unit, r3) = r2
            .as_cell()
            .unwrap_or_else(|| panic!("page.pow must be cell"));
        let (unit_head, pow_art) = pow_unit
            .as_cell()
            .unwrap_or_else(|| panic!("pow_unit must be cell"));
        let (pver, prest) = pow_art
            .as_cell()
            .unwrap_or_else(|| panic!("proof must be cell"));
        let (objects, phashes_and_idx) = prest
            .as_cell()
            .unwrap_or_else(|| panic!("proof.objects must be cell"));

        let mutated_objects = replace_list_item(objects, 15, |obj| {
            let (tag, body) = obj.as_cell().unwrap_or_else(|| panic!("m-path cell"));
            let (leaf, path) = body.as_cell().unwrap_or_else(|| panic!("m-path body"));
            Noun::cell(
                Rc::clone(tag),
                Noun::cell(flip_poly_dat_lsb(leaf), Rc::clone(path)),
            )
        });
        let mutated_proof = Noun::cell(
            Rc::clone(pver),
            Noun::cell(mutated_objects, Rc::clone(phashes_and_idx)),
        );
        let mutated_pow_unit = Noun::cell(Rc::clone(unit_head), mutated_proof);
        let mutated_page = Noun::cell(
            Rc::clone(ver),
            Noun::cell(
                Rc::clone(digest),
                Noun::cell(mutated_pow_unit, Rc::clone(r3)),
            ),
        );
        crate::jam::jam_noun(&mutated_page)
    }

    #[test]
    fn encoded_entry_len_enforces_exact_npk1_framing_bounds() {
        assert_eq!(
            encoded_entry_len(32, 32, MAX_PACK_MSG_BYTES, MAX_PACK_POW_BYTES),
            Ok(MIN_PACK_ENTRY_BYTES + 64 + MAX_PACK_MSG_BYTES + MAX_PACK_POW_BYTES)
        );
        assert_eq!(
            encoded_entry_len(32, 32, 0, MAX_PACK_POW_BYTES + 1),
            Err(VerifyError::InvalidPackFormat("pow_len exceeds limit"))
        );
        assert_eq!(
            encoded_entry_len(32, 32, MAX_PACK_MSG_BYTES + 1, 1),
            Err(VerifyError::InvalidPackFormat("msg_len exceeds limit"))
        );
    }

    #[test]
    fn pack_verified_pages_enforces_continuity_and_size_before_stark() {
        assert_eq!(
            pack_verified_pages(&[], 4 * 1024 * 1024),
            Err(VerifyError::EmptyPack)
        );

        let mutated_292 = mutate_zkpow_v5_page_fri_leaf(MAINNET_206292);

        // Preconditions: parse, height activation, and link from #206,291 all succeed.
        let p291 = parse_v1_page(MAINNET_206291)
            .ok()
            .unwrap_or_else(|| panic!("parse 206291"));
        let p292_bad = parse_v1_page(&mutated_292)
            .ok()
            .unwrap_or_else(|| panic!("mutated 206292 must still parse"));
        assert_eq!(
            check_height_activation(p292_bad.height, p292_bad.pow_kind),
            Ok(())
        );
        assert_eq!(
            check_header_link(
                p291.declared_block_id,
                p291.height,
                p291.epoch_counter,
                &p291.accumulated_work,
                p292_bad.parent,
                p292_bad.height,
                p292_bad.epoch_counter,
                p292_bad.pow_kind,
                &p292_bad.target,
                &p292_bad.accumulated_work,
            ),
            Ok(())
        );

        // TC-04: Singleton mutated #206,292 reaches and fails specifically in FRI verification.
        assert_eq!(
            pack_verified_pages(&[&mutated_292], 4 * 1024 * 1024),
            Err(VerifyError::ZkFriVerificationFailed)
        );

        // TC-03: Disconnected chain containing the same STARK-failing page dies in Pass 2 continuity.
        assert_eq!(
            pack_verified_pages(&[MAINNET_206293, &mutated_292], 4 * 1024 * 1024),
            Err(VerifyError::ContinuityParentMismatch)
        );

        // TC-08: Oversized singleton of the same STARK-failing page dies in Pass 3 size gate.
        let bad_pow_jam = crate::jam::jam_noun(&p292_bad.pow_artifact);
        let mutated_encoded_len = 8 + encoded_entry_len(
            p292_bad.target.as_bignum().as_le_bytes().len(),
            p292_bad.accumulated_work.as_bignum().as_le_bytes().len(),
            p292_bad.msg.len(),
            bad_pow_jam.len(),
        )
        .ok()
        .unwrap_or_else(|| panic!("encoded_entry_len"));
        assert_eq!(
            pack_verified_pages(&[&mutated_292], mutated_encoded_len - 1),
            Err(VerifyError::PackExceedsLimit)
        );

        // Exact len - 1 vs len boundary on valid ZkPow V5 singleton (#206,292).
        let (pack292, headers292) = pack_verified_pages(&[MAINNET_206292], 4 * 1024 * 1024)
            .ok()
            .unwrap_or_else(|| panic!("valid 206292 pack must succeed"));
        assert_eq!(headers292.len(), 1);
        assert_eq!(verify_header_pack(&pack292, None), Ok(headers292.clone()));
        assert_eq!(
            pack_verified_pages(&[MAINNET_206292], pack292.len() - 1),
            Err(VerifyError::PackExceedsLimit)
        );
        assert_eq!(
            pack_verified_pages(&[MAINNET_206292], pack292.len()),
            Ok((pack292, headers292))
        );
    }

    #[test]
    fn concat_header_packs_matches_direct_pack_byte_for_byte_and_fails_closed() {
        const MAINNET_206291: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206291.jam");
        const MAINNET_206292: &[u8] = include_bytes!("../tests/fixtures/mainnet_zkpow_206292.jam");
        const MAINNET_206293: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206293.jam");

        let (p1, h1) = pack_verified_pages(&[MAINNET_206291], 4 * 1024 * 1024)
            .ok()
            .unwrap_or_else(|| panic!("pack 206291"));
        let (p2, h2) = pack_verified_pages(&[MAINNET_206292], 4 * 1024 * 1024)
            .ok()
            .unwrap_or_else(|| panic!("pack 206292"));
        let (p3, h3) = pack_verified_pages(&[MAINNET_206293], 4 * 1024 * 1024)
            .ok()
            .unwrap_or_else(|| panic!("pack 206293"));
        let (direct_3, direct_headers) = pack_verified_pages(
            &[MAINNET_206291, MAINNET_206292, MAINNET_206293],
            4 * 1024 * 1024,
        )
        .ok()
        .unwrap_or_else(|| panic!("direct 3-block pack"));

        let spliced = concat_header_packs(&[&p1, &p2, &p3], 4 * 1024 * 1024, 2_048)
            .ok()
            .unwrap_or_else(|| panic!("concat_header_packs failed"));
        assert_eq!(spliced.bytes, direct_3);
        assert_eq!(spliced.first_height, 206_291);
        assert_eq!(spliced.last_height, 206_293);
        assert_eq!(spliced.count, 3);
        assert_eq!(spliced.aipow_count, 2);
        assert_eq!(spliced.zkpow_count, 1);
        assert_eq!(spliced.tip_block_id, h3[0].block_id());
        assert_eq!(verify_header_pack(&spliced.bytes, None), Ok(direct_headers));
        assert_eq!(h1.len() + h2.len() + h3.len(), 3);

        // Multi-block + single-block splice also matches byte-for-byte.
        let spliced_2 = concat_header_packs(&[&p1, &p2], 4 * 1024 * 1024, 2_048)
            .ok()
            .unwrap_or_else(|| panic!("splice 2"));
        let spliced_2_plus_1 =
            concat_header_packs(&[&spliced_2.bytes, &p3], 4 * 1024 * 1024, 2_048)
                .ok()
                .unwrap_or_else(|| panic!("splice 2+1"));
        assert_eq!(spliced_2_plus_1.bytes, direct_3);

        // Fail-closed negatives:
        assert_eq!(
            concat_header_packs(&[], 4 * 1024 * 1024, 2_048),
            Err(VerifyError::EmptyPack)
        );
        // Exact size boundary (len - 1 rejected, len accepted).
        assert_eq!(
            concat_header_packs(&[&p1, &p2, &p3], direct_3.len() - 1, 2_048),
            Err(VerifyError::PackExceedsLimit)
        );
        assert_eq!(
            concat_header_packs(&[&p1, &p2, &p3], direct_3.len(), 2_048),
            Ok(spliced.clone())
        );
        // Exact header-count boundary (count - 1 rejected).
        assert_eq!(
            concat_header_packs(&[&p1, &p2, &p3], 4 * 1024 * 1024, 2),
            Err(VerifyError::PackExceedsLimit)
        );
        // Trailing byte in any input pack rejected.
        let mut trailing_p2 = p2.clone();
        trailing_p2.push(0x00);
        assert_eq!(
            concat_header_packs(&[&p1, &trailing_p2, &p3], 4 * 1024 * 1024, 2_048),
            Err(VerifyError::TrailingBytes)
        );
        // Bad magic rejected.
        let mut bad_magic = p1.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            concat_header_packs(&[&bad_magic, &p2], 4 * 1024 * 1024, 2_048),
            Err(VerifyError::InvalidPackFormat("bad NPK1 magic"))
        );
        // Height gap / parent mismatch rejected.
        assert_eq!(
            concat_header_packs(&[&p1, &p3], 4 * 1024 * 1024, 2_048),
            Err(VerifyError::ContinuityParentMismatch)
        );
        // Duplicate / replay block rejected.
        assert_eq!(
            concat_header_packs(&[&p1, &p1], 4 * 1024 * 1024, 2_048),
            Err(VerifyError::ContinuityParentMismatch)
        );
    }

    #[test]
    fn split_header_pack_frames_exact_singletons_and_fails_closed() {
        const MAINNET_206291: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206291.jam");
        const MAINNET_206292: &[u8] = include_bytes!("../tests/fixtures/mainnet_zkpow_206292.jam");
        const MAINNET_206293: &[u8] = include_bytes!("../tests/fixtures/mainnet_aipow_206293.jam");

        let (p1, _) = pack_verified_pages(&[MAINNET_206291], 4 * 1024 * 1024)
            .ok()
            .unwrap_or_else(|| panic!("pack 206291"));
        let (p2, _) = pack_verified_pages(&[MAINNET_206292], 4 * 1024 * 1024)
            .ok()
            .unwrap_or_else(|| panic!("pack 206292"));
        let (p3, _) = pack_verified_pages(&[MAINNET_206293], 4 * 1024 * 1024)
            .ok()
            .unwrap_or_else(|| panic!("pack 206293"));
        let spliced = concat_header_packs(&[&p1, &p2, &p3], 4 * 1024 * 1024, 2_048)
            .ok()
            .unwrap_or_else(|| panic!("concat 3"));

        let split = split_header_pack(&spliced.bytes, 4 * 1024 * 1024, 2_048)
            .ok()
            .unwrap_or_else(|| panic!("split_header_pack"));
        assert_eq!(split.first_height, 206_291);
        assert_eq!(split.last_height, 206_293);
        assert_eq!(split.entries.len(), 3);
        assert_eq!(split.entries[0].pow_kind, ProofKind::AiPow);
        assert_eq!(split.entries[1].pow_kind, ProofKind::ZkPow);
        assert_eq!(split.entries[2].pow_kind, ProofKind::AiPow);

        let f1 = frame_single_entry_pack(
            &spliced.bytes,
            split.entries[0].byte_start,
            split.entries[0].byte_end,
        )
        .ok()
        .unwrap_or_else(|| panic!("frame 0"));
        let f2 = frame_single_entry_pack(
            &spliced.bytes,
            split.entries[1].byte_start,
            split.entries[1].byte_end,
        )
        .ok()
        .unwrap_or_else(|| panic!("frame 1"));
        let f3 = frame_single_entry_pack(
            &spliced.bytes,
            split.entries[2].byte_start,
            split.entries[2].byte_end,
        )
        .ok()
        .unwrap_or_else(|| panic!("frame 2"));
        assert_eq!(f1, p1);
        assert_eq!(f2, p2);
        assert_eq!(f3, p3);

        // Exact size & header ceilings fail closed.
        assert_eq!(
            split_header_pack(&spliced.bytes, spliced.bytes.len() - 1, 2_048),
            Err(VerifyError::PackExceedsLimit)
        );
        assert_eq!(
            split_header_pack(&spliced.bytes, spliced.bytes.len(), 2),
            Err(VerifyError::PackExceedsLimit)
        );
        // Trailing byte fails closed.
        let mut trailing = spliced.bytes.clone();
        trailing.push(0);
        assert_eq!(
            split_header_pack(&trailing, 4 * 1024 * 1024, 2_048),
            Err(VerifyError::TrailingBytes)
        );
        // Invalid span fails closed (including sub-MIN_PACK_ENTRY_BYTES span).
        assert!(frame_single_entry_pack(&spliced.bytes, 0, 8).is_err());
        assert!(frame_single_entry_pack(&spliced.bytes, 8, 8).is_err());
        assert!(frame_single_entry_pack(&spliced.bytes, 8, 8 + MIN_PACK_ENTRY_BYTES - 1).is_err());
        assert!(frame_single_entry_pack(&spliced.bytes, 8, spliced.bytes.len() + 1).is_err());
    }
}
