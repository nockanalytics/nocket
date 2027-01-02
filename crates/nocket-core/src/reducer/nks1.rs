//! `NKS1` snapshot persistence: serializes config, watchlist, checkpoint, and raw untrusted
//! proof bytes, and cryptographically re-verifies every anchor header on load.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use nocket_pow::{
    concat_header_packs as pow_concat_header_packs, frame_single_entry_pack,
    pack_verified_pages as pow_pack_verified_pages, split_header_pack as pow_split_header_pack,
    verify_header_pack, verify_page, Digest, Header, VerifyError,
};

use crate::checkpoint::{
    check_npk1_envelope, check_split_pack_against_checkpoint, classify_binding_range,
    verify_headers_against_checkpoint, verify_pack_against_checkpoint, Checkpoint, CheckpointError,
    CheckpointId, PackEnvelopeError, MAX_CHECKPOINT_BYTES,
};
use crate::filter::MAX_WATCHLIST_LEN;
use crate::quorum::{KofN, KofNError, SkewPolicy, UpstreamId, MAX_UPSTREAMS};
use crate::rpc::{Identity, MoldError, SchnorrPubkey};

use super::{
    KernelState, TipProofBytes, MAX_HEADERS_PER_PACK, MAX_PROOF_PACK_BYTES, MAX_SAVE_BYTES,
    MAX_VERIFY_PAGE_BYTES, NKS1_MAGIC,
};

const ANCHOR_TAG_NONE: u8 = 0x00;
const ANCHOR_TAG_PAGE: u8 = 0x01;
const ANCHOR_TAG_PACK: u8 = 0x02;
const ANCHOR_TAG_CHECKPOINT: u8 = 0x03;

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
    Checkpoint(CheckpointError),
    CheckpointDowngrade,
    CheckpointMismatch {
        expected: CheckpointId,
        observed: CheckpointId,
    },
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
            Self::Checkpoint(e) => write!(f, "NKS1 checkpoint verification failed: {e}"),
            Self::CheckpointDowngrade => {
                write!(
                    f,
                    "unpinned NKS1 state refused because a checkpoint is required"
                )
            }
            Self::CheckpointMismatch { expected, observed } => {
                write!(
                    f,
                    "NKS1 checkpoint mismatch: expected {}, observed {}",
                    expected.to_hex(),
                    observed.to_hex()
                )
            }
        }
    }
}

impl core::error::Error for SaveError {}

impl KernelState {
    /// Serialize kernel config, watchlist, optional pinned checkpoint, and raw untrusted anchor
    /// proof bytes into `NKS1`.
    ///
    /// Never serializes trusted `Header` structs; [`KernelState::on_load`] and
    /// [`KernelState::on_load_with_checkpoint`] re-verify the saved proof bytes through
    /// `nocket_pow::verify_*`.
    pub fn on_save(&self) -> Result<Vec<u8>, SaveError> {
        if self.checkpoint.is_some() {
            if let Some(tip) = self.verified_tip() {
                let anchor_matches = self.anchor_proof.as_ref().is_some_and(|ap| {
                    ap.tip_height() == tip.height() && ap.tip_block_id() == tip.block_id()
                });
                if !anchor_matches {
                    return Err(SaveError::AnchorTooLarge);
                }
            }
        }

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
        if let Some(cp) = &self.checkpoint {
            let nkc1_bytes = cp.encode_nkc1();
            if nkc1_bytes.is_empty() {
                return Err(SaveError::EmptyAnchorPayload);
            }
            if nkc1_bytes.len() > MAX_CHECKPOINT_BYTES {
                return Err(SaveError::Checkpoint(CheckpointError::PayloadTooLarge));
            }
            let nkc1_len = u32::try_from(nkc1_bytes.len())
                .map_err(|_| SaveError::Checkpoint(CheckpointError::PayloadTooLarge))?;
            out.push(ANCHOR_TAG_CHECKPOINT);
            out.extend_from_slice(&nkc1_len.to_le_bytes());
            out.extend_from_slice(&nkc1_bytes);
            write_anchor_proof(&mut out, self.anchor_proof.as_ref())?;
        } else {
            write_anchor_proof(&mut out, self.anchor_proof.as_ref())?;
        }
        if out.len() > MAX_SAVE_BYTES {
            return Err(SaveError::PayloadTooLarge);
        }
        Ok(out)
    }

    /// Decode an untrusted `NKS1` save blob and re-verify any saved proof anchor via `nocket_pow`.
    pub fn on_load(bytes: &[u8]) -> Result<Self, SaveError> {
        Self::on_load_inner(bytes, None)
    }

    /// Decode an untrusted `NKS1` save blob while enforcing that it is pinned to
    /// `expected_checkpoint`, rejecting unpinned blobs (`CheckpointDowngrade`) and mismatched
    /// checkpoints (`CheckpointMismatch`) before executing STARK verification.
    pub fn on_load_with_checkpoint(
        bytes: &[u8],
        expected_checkpoint: &Checkpoint,
    ) -> Result<Self, SaveError> {
        Self::on_load_inner(bytes, Some(expected_checkpoint))
    }

    fn on_load_inner(
        bytes: &[u8],
        expected_checkpoint: Option<&Checkpoint>,
    ) -> Result<Self, SaveError> {
        if let Some(exp) = expected_checkpoint {
            exp.verify_proof().map_err(SaveError::Checkpoint)?;
        }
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
        let (checkpoint, anchor_proof) = match anchor_tag {
            ANCHOR_TAG_NONE | ANCHOR_TAG_PAGE | ANCHOR_TAG_PACK
                if expected_checkpoint.is_some() =>
            {
                return Err(SaveError::CheckpointDowngrade);
            }
            ANCHOR_TAG_NONE | ANCHOR_TAG_PAGE | ANCHOR_TAG_PACK => {
                let proof =
                    decode_anchor_proof(bytes, &mut off, anchor_tag, None, &mut verified_headers)?;
                (None, proof)
            }
            ANCHOR_TAG_CHECKPOINT => {
                let nkc1_len_u32 = take_u32(bytes, &mut off)?;
                let nkc1_len = usize::try_from(nkc1_len_u32)
                    .map_err(|_| SaveError::Checkpoint(CheckpointError::PayloadTooLarge))?;
                if nkc1_len == 0 {
                    return Err(SaveError::EmptyAnchorPayload);
                }
                if nkc1_len > MAX_CHECKPOINT_BYTES {
                    return Err(SaveError::Checkpoint(CheckpointError::PayloadTooLarge));
                }
                let nkc1_slice = take_slice(bytes, &mut off, nkc1_len)?;
                let cp = Checkpoint::decode_nkc1(nkc1_slice).map_err(SaveError::Checkpoint)?;
                cp.verify_proof().map_err(SaveError::Checkpoint)?;
                if let Some(exp) = expected_checkpoint {
                    if &cp != exp {
                        return Err(SaveError::CheckpointMismatch {
                            expected: exp.checkpoint_id(),
                            observed: cp.checkpoint_id(),
                        });
                    }
                }
                let inner_tag = take_u8(bytes, &mut off)?;
                if !matches!(
                    inner_tag,
                    ANCHOR_TAG_NONE | ANCHOR_TAG_PAGE | ANCHOR_TAG_PACK
                ) {
                    return Err(SaveError::UnknownAnchorTag(inner_tag));
                }
                let proof = decode_anchor_proof(
                    bytes,
                    &mut off,
                    inner_tag,
                    Some(&cp),
                    &mut verified_headers,
                )?;
                (Some(cp), proof)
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
            checkpoint,
            verified_headers,
            anchor_proof,
            active_requests: BTreeMap::new(),
            cursors: BTreeMap::new(),
            next_cursor_id: 1,
        })
    }
}

fn write_anchor_proof(
    out: &mut Vec<u8>,
    anchor_proof: Option<&TipProofBytes>,
) -> Result<(), SaveError> {
    match anchor_proof {
        None => {
            out.push(ANCHOR_TAG_NONE);
            Ok(())
        }
        Some(TipProofBytes::Page { bytes, .. }) => {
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
            Ok(())
        }
        Some(TipProofBytes::Pack { bytes, .. }) => {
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
            Ok(())
        }
    }
}

fn decode_anchor_proof(
    bytes: &[u8],
    off: &mut usize,
    anchor_tag: u8,
    checkpoint: Option<&Checkpoint>,
    verified_headers: &mut BTreeMap<u64, Header>,
) -> Result<Option<TipProofBytes>, SaveError> {
    match anchor_tag {
        ANCHOR_TAG_NONE => Ok(None),
        ANCHOR_TAG_PAGE => {
            let len_u32 = take_u32(bytes, off)?;
            let len = usize::try_from(len_u32).map_err(|_| SaveError::AnchorTooLarge)?;
            if len == 0 {
                return Err(SaveError::EmptyAnchorPayload);
            }
            if len > MAX_VERIFY_PAGE_BYTES {
                return Err(SaveError::AnchorTooLarge);
            }
            let page_slice = take_slice(bytes, off, len)?;
            let header = verify_page(page_slice).map_err(SaveError::Verify)?;
            if let Some(cp) = checkpoint {
                verify_headers_against_checkpoint(core::slice::from_ref(&header), cp)
                    .map_err(SaveError::Checkpoint)?;
            }
            let tip_height = header.height();
            let tip_block_id = header.block_id();
            verified_headers.insert(tip_height, header);
            Ok(Some(TipProofBytes::Page {
                tip_height,
                tip_block_id,
                bytes: page_slice.to_vec(),
            }))
        }
        ANCHOR_TAG_PACK => {
            let len_u32 = take_u32(bytes, off)?;
            let len = usize::try_from(len_u32).map_err(|_| SaveError::AnchorTooLarge)?;
            if len == 0 {
                return Err(SaveError::EmptyAnchorPayload);
            }
            if len > MAX_PROOF_PACK_BYTES {
                return Err(SaveError::AnchorTooLarge);
            }
            let pack_slice = take_slice(bytes, off, len)?;
            match check_npk1_envelope(pack_slice) {
                Ok(()) | Err(PackEnvelopeError::EmptyPack) => {}
                Err(PackEnvelopeError::PackTooLarge) => return Err(SaveError::AnchorTooLarge),
                Err(PackEnvelopeError::TooManyHeaders) => {
                    return Err(SaveError::TooManyPackHeaders);
                }
            }
            if let Some(cp) = checkpoint {
                let (headers, binding) =
                    verify_pack_against_checkpoint(pack_slice, cp).map_err(|err| match err {
                        CheckpointError::Verify(e) => SaveError::Verify(e),
                        CheckpointError::PackTooLarge => SaveError::AnchorTooLarge,
                        CheckpointError::TooManyHeaders => SaveError::TooManyPackHeaders,
                        other => SaveError::Checkpoint(other),
                    })?;
                if headers.len() > MAX_HEADERS_PER_PACK {
                    return Err(SaveError::TooManyPackHeaders);
                }
                for h in headers {
                    verified_headers.insert(h.height(), h);
                }
                Ok(Some(TipProofBytes::Pack {
                    tip_height: binding.last_height(),
                    tip_block_id: binding.tip_block_id(),
                    bytes: pack_slice.to_vec(),
                }))
            } else {
                let headers = verify_header_pack(pack_slice, None).map_err(SaveError::Verify)?;
                if headers.len() > MAX_HEADERS_PER_PACK {
                    return Err(SaveError::TooManyPackHeaders);
                }
                let Some(tip) = headers.last() else {
                    return Err(SaveError::Verify(VerifyError::EmptyPack));
                };
                let tip_height = tip.height();
                let tip_block_id = tip.block_id();
                for h in headers {
                    verified_headers.insert(h.height(), h);
                }
                Ok(Some(TipProofBytes::Pack {
                    tip_height,
                    tip_block_id,
                    bytes: pack_slice.to_vec(),
                }))
            }
        }
        other => Err(SaveError::UnknownAnchorTag(other)),
    }
}

pub(super) fn anchor_proof_binds_to_checkpoint(
    anchor_proof: Option<&TipProofBytes>,
    cached: &[Header],
    cp: &Checkpoint,
) -> Result<(), CheckpointError> {
    let (Some(first), Some(tip)) = (cached.first(), cached.last()) else {
        return Err(CheckpointError::EmptyHeaders);
    };
    match anchor_proof {
        None => Err(CheckpointError::DiscontinuousRange {
            checkpoint_height: cp.anchor().height(),
            first_height: first.height(),
            last_height: tip.height(),
        }),
        Some(TipProofBytes::Page { bytes, .. }) => {
            let h = verify_page(bytes).map_err(CheckpointError::Verify)?;
            verify_headers_against_checkpoint(core::slice::from_ref(&h), cp)?;
            if h.height() != tip.height() || h.block_id() != tip.block_id() {
                return Err(CheckpointError::DiscontinuousRange {
                    checkpoint_height: cp.anchor().height(),
                    first_height: h.height(),
                    last_height: tip.height(),
                });
            }
            Ok(())
        }
        Some(TipProofBytes::Pack { bytes, .. }) => {
            let (_, binding) = verify_pack_against_checkpoint(bytes, cp)?;
            if binding.last_height() != tip.height() || binding.tip_block_id() != tip.block_id() {
                return Err(CheckpointError::DiscontinuousRange {
                    checkpoint_height: cp.anchor().height(),
                    first_height: binding.first_height(),
                    last_height: binding.last_height(),
                });
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn update_checkpoint_anchor_proof_pack(
    anchor_proof: &mut Option<TipProofBytes>,
    cp: &Checkpoint,
    first_height: u64,
    last_height: u64,
    last_block_id: Digest,
    reorg_fork_height: Option<u64>,
    bytes: Vec<u8>,
    max_pack_bytes: usize,
) {
    if classify_binding_range(cp.anchor().height(), first_height, last_height).is_some() {
        if bytes.len() <= max_pack_bytes {
            *anchor_proof = Some(TipProofBytes::Pack {
                tip_height: last_height,
                tip_block_id: last_block_id,
                bytes,
            });
        } else {
            *anchor_proof = None;
        }
        return;
    }
    *anchor_proof = splice_pack_onto_checkpoint_anchor(
        anchor_proof.as_ref(),
        cp,
        &bytes,
        last_height,
        last_block_id,
        reorg_fork_height,
        max_pack_bytes,
    );
}

pub(super) fn update_checkpoint_anchor_proof_page(
    anchor_proof: &mut Option<TipProofBytes>,
    cp: &Checkpoint,
    height: u64,
    block_id: Digest,
    reorg_fork_height: Option<u64>,
    page_bytes: Vec<u8>,
    max_pack_bytes: usize,
) {
    if classify_binding_range(cp.anchor().height(), height, height).is_some() {
        *anchor_proof = Some(TipProofBytes::Page {
            tip_height: height,
            tip_block_id: block_id,
            bytes: page_bytes,
        });
        return;
    }
    let single_pack = match pow_pack_verified_pages(&[page_bytes.as_slice()], max_pack_bytes) {
        Ok((bytes, _)) => bytes,
        Err(_) => {
            *anchor_proof = None;
            return;
        }
    };
    *anchor_proof = splice_pack_onto_checkpoint_anchor(
        anchor_proof.as_ref(),
        cp,
        &single_pack,
        height,
        block_id,
        reorg_fork_height,
        max_pack_bytes,
    );
}

pub(super) fn splice_pack_onto_checkpoint_anchor(
    existing: Option<&TipProofBytes>,
    cp: &Checkpoint,
    incoming_pack: &[u8],
    incoming_last_height: u64,
    incoming_tip_id: Digest,
    reorg_fork_height: Option<u64>,
    max_pack_bytes: usize,
) -> Option<TipProofBytes> {
    let (raw_base_bytes, raw_base_last_height) = match existing? {
        TipProofBytes::Page {
            tip_height, bytes, ..
        } => {
            if reorg_fork_height.is_some_and(|fork_h| *tip_height > fork_h) {
                return None;
            }
            let (packed, _) = pow_pack_verified_pages(&[bytes.as_slice()], max_pack_bytes).ok()?;
            (packed, *tip_height)
        }
        TipProofBytes::Pack {
            tip_height, bytes, ..
        } => {
            if bytes.len() > max_pack_bytes {
                return None;
            }
            (bytes.clone(), *tip_height)
        }
    };

    // On reorg, truncate the existing anchor pack strictly to `height <= fork_height` before
    // splicing the winning fork suffix so orphaned blocks never remain in `anchor_proof`.
    let (base_bytes, base_last_height) = match reorg_fork_height {
        Some(fork_h) if raw_base_last_height > fork_h => {
            let base_split =
                pow_split_header_pack(&raw_base_bytes, max_pack_bytes, MAX_HEADERS_PER_PACK)
                    .ok()?;
            let mut kept: Vec<Vec<u8>> = Vec::new();
            for entry in &base_split.entries {
                if entry.height <= fork_h {
                    kept.push(
                        frame_single_entry_pack(&raw_base_bytes, entry.byte_start, entry.byte_end)
                            .ok()?,
                    );
                }
            }
            if kept.is_empty() {
                return None;
            }
            let kept_slices: Vec<&[u8]> = kept.iter().map(Vec::as_slice).collect();
            let truncated =
                pow_concat_header_packs(&kept_slices, max_pack_bytes, MAX_HEADERS_PER_PACK).ok()?;
            (truncated.bytes, truncated.last_height)
        }
        _ => (raw_base_bytes, raw_base_last_height),
    };

    let split =
        pow_split_header_pack(incoming_pack, MAX_PROOF_PACK_BYTES, MAX_HEADERS_PER_PACK).ok()?;

    let mut owned_tails: Vec<Vec<u8>> = Vec::new();
    let spliced = if split.first_height > base_last_height {
        pow_concat_header_packs(
            &[base_bytes.as_slice(), incoming_pack],
            max_pack_bytes,
            MAX_HEADERS_PER_PACK,
        )
        .ok()?
    } else {
        for entry in &split.entries {
            if entry.height > base_last_height {
                let single =
                    frame_single_entry_pack(incoming_pack, entry.byte_start, entry.byte_end)
                        .ok()?;
                owned_tails.push(single);
            }
        }
        if owned_tails.is_empty() {
            return None;
        }
        let mut slices: Vec<&[u8]> = Vec::with_capacity(1 + owned_tails.len());
        slices.push(base_bytes.as_slice());
        for tail in &owned_tails {
            slices.push(tail.as_slice());
        }
        pow_concat_header_packs(&slices, max_pack_bytes, MAX_HEADERS_PER_PACK).ok()?
    };

    if spliced.last_height != incoming_last_height || spliced.tip_block_id != incoming_tip_id {
        return None;
    }
    let combined_split =
        pow_split_header_pack(&spliced.bytes, max_pack_bytes, MAX_HEADERS_PER_PACK).ok()?;
    check_split_pack_against_checkpoint(&combined_split, cp).ok()?;

    Some(TipProofBytes::Pack {
        tip_height: spliced.last_height,
        tip_block_id: spliced.tip_block_id,
        bytes: spliced.bytes,
    })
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
