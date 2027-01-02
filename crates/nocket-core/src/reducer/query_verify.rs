//! RPC reply request-binding, verified-header/checkpoint cross-checks, and query resolution.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use nocket_pow::{compute_tx_ids_root, Digest, Header};

use crate::ledger::{verify_block_details_against_header, HeaderVerifyFailure};
use crate::quorum::{
    quorum_balance_at_tip, quorum_block_details, quorum_blocks_at_tip, quorum_tx_accepted,
    quorum_tx_block, quorum_tx_details, QuorumOutcome, QuorumValue, UpstreamFailure, UpstreamId,
    UpstreamReply,
};
use crate::rpc::{
    BalanceSnapshot, BlockDetails, BlockSelector, BlocksReply, BlocksSnapshot, Identity, MoldError,
    NotePayload, RpcReply, TxLookup, MAX_PAGE_TOKEN_BYTES,
};

use super::{
    BalanceCursor, Card, CursorGuard, InFlight, KernelState, PageCursorId, QueryFailure,
    QueryReplies, QueryResult, RequestId, StoredCursor,
};

impl KernelState {
    /// Single-owner cross-check of an untrusted RPC `(height, block_id, parent?, timestamp?)`
    /// reference against cached PoW-verified headers and any pinned checkpoint, including exact
    /// height match and adjacent `height + 1` (`next_parent`) / `height - 1` (`prev_block_id`)
    /// linkage.
    fn check_block_ref_against_verified(
        &self,
        height: u64,
        block_id: Digest,
        parent: Option<Digest>,
        timestamp: Option<u64>,
    ) -> Result<(), QueryFailure> {
        if let Some(hdr) = self.verified_headers.get(&height) {
            if hdr.block_id() != block_id {
                return Err(QueryFailure::VerifiedHeaderMismatch {
                    height,
                    field: "block_id",
                    expected_block_id: hdr.block_id(),
                    observed_block_id: block_id,
                });
            }
            if let Some(p) = parent {
                if hdr.parent() != p {
                    return Err(QueryFailure::VerifiedHeaderMismatch {
                        height,
                        field: "parent",
                        expected_block_id: hdr.block_id(),
                        observed_block_id: block_id,
                    });
                }
            }
            if let Some(ts) = timestamp {
                if hdr.timestamp() != ts {
                    return Err(QueryFailure::VerifiedHeaderMismatch {
                        height,
                        field: "timestamp",
                        expected_block_id: hdr.block_id(),
                        observed_block_id: block_id,
                    });
                }
            }
        }
        if let Some(cp) = &self.checkpoint {
            let anchor = cp.anchor();
            if anchor.height() == height {
                if anchor.block_id() != block_id {
                    return Err(QueryFailure::VerifiedHeaderMismatch {
                        height,
                        field: "block_id",
                        expected_block_id: anchor.block_id(),
                        observed_block_id: block_id,
                    });
                }
                if let Some(p) = parent {
                    if anchor.parent() != p {
                        return Err(QueryFailure::VerifiedHeaderMismatch {
                            height,
                            field: "parent",
                            expected_block_id: anchor.block_id(),
                            observed_block_id: block_id,
                        });
                    }
                }
                if let Some(ts) = timestamp {
                    if anchor.timestamp() != ts {
                        return Err(QueryFailure::VerifiedHeaderMismatch {
                            height,
                            field: "timestamp",
                            expected_block_id: anchor.block_id(),
                            observed_block_id: block_id,
                        });
                    }
                }
            }
        }
        if let Some(next_h) = height.checked_add(1) {
            if let Some(next_hdr) = self.verified_headers.get(&next_h) {
                if next_hdr.parent() != block_id {
                    return Err(QueryFailure::VerifiedHeaderMismatch {
                        height,
                        field: "next_parent",
                        expected_block_id: next_hdr.parent(),
                        observed_block_id: block_id,
                    });
                }
            }
            if let Some(cp) = &self.checkpoint {
                let anchor = cp.anchor();
                if anchor.height() == next_h && anchor.parent() != block_id {
                    return Err(QueryFailure::VerifiedHeaderMismatch {
                        height,
                        field: "next_parent",
                        expected_block_id: anchor.parent(),
                        observed_block_id: block_id,
                    });
                }
            }
        }
        if let (Some(p), Some(prev_h)) = (parent, height.checked_sub(1)) {
            if let Some(prev_hdr) = self.verified_headers.get(&prev_h) {
                if prev_hdr.block_id() != p {
                    return Err(QueryFailure::VerifiedHeaderMismatch {
                        height,
                        field: "prev_block_id",
                        expected_block_id: prev_hdr.block_id(),
                        observed_block_id: p,
                    });
                }
            }
            if let Some(cp) = &self.checkpoint {
                let anchor = cp.anchor();
                if anchor.height() == prev_h && anchor.block_id() != p {
                    return Err(QueryFailure::VerifiedHeaderMismatch {
                        height,
                        field: "prev_block_id",
                        expected_block_id: anchor.block_id(),
                        observed_block_id: p,
                    });
                }
            }
        }
        Ok(())
    }

    /// Single-owner freshness & PoW-header/checkpoint cross-check for a quorum-agreed balance
    /// snapshot `(height, block_id)`. Shared by `finish_query` and `nocket-wasm`.
    pub fn verify_balance_snapshot(
        &self,
        height: u64,
        block_id: Digest,
        max_height_skew: u64,
    ) -> Result<(), QueryFailure> {
        self.check_block_ref_against_verified(height, block_id, None, None)?;
        if let Some(cp) = &self.checkpoint {
            if height < cp.anchor().height() {
                return Err(QueryFailure::StaleSnapshot {
                    snapshot_height: height,
                    verified_height: cp.anchor().height(),
                    max_allowed_skew: 0,
                });
            }
        }
        if let Some(tip) = self.verified_tip() {
            if tip.height().saturating_sub(height) > max_height_skew {
                return Err(QueryFailure::StaleSnapshot {
                    snapshot_height: height,
                    verified_height: tip.height(),
                    max_allowed_skew: max_height_skew,
                });
            }
        }
        Ok(())
    }

    fn check_block_details_against_verified(&self, bd: &BlockDetails) -> Result<(), QueryFailure> {
        self.check_block_ref_against_verified(
            bd.height,
            bd.block_id,
            Some(bd.parent),
            Some(bd.timestamp),
        )?;
        if let Some(hdr) = self.verified_headers.get(&bd.height) {
            if let Err(err) = verify_block_details_against_header(bd, hdr) {
                let field = match err {
                    HeaderVerifyFailure::Metadata(f) | HeaderVerifyFailure::Commitment(f) => f,
                    HeaderVerifyFailure::Verify(_) => "header_commitment",
                };
                return Err(QueryFailure::VerifiedHeaderMismatch {
                    height: bd.height,
                    field,
                    expected_block_id: hdr.block_id(),
                    observed_block_id: bd.block_id,
                });
            }
        }
        if let Some(cp) = &self.checkpoint {
            if let Err((height, field, expected_block_id, observed_block_id)) =
                crate::checkpoint::check_block_details_fields_against_anchor(cp.anchor(), bd)
            {
                return Err(QueryFailure::VerifiedHeaderMismatch {
                    height,
                    field,
                    expected_block_id,
                    observed_block_id,
                });
            }
        }
        Ok(())
    }
}

pub(super) fn push_decoded_query_reply(
    replies: &mut QueryReplies,
    upstream: UpstreamId,
    decoded: RpcReply,
) {
    match (replies, decoded) {
        (QueryReplies::Balance { selector, replies }, RpcReply::Balance(res)) => {
            let outcome = match res {
                Ok(bal) => {
                    let mismatch_field = match selector {
                        Identity::FirstName(expected) => bal
                            .snapshot
                            .notes
                            .iter()
                            .any(|note| note.name.first != *expected)
                            .then_some("balance.notes.first_name"),
                        Identity::LegacyPubkey(expected_pk) => bal
                            .snapshot
                            .notes
                            .iter()
                            .any(|note| match &note.payload {
                                NotePayload::V0 { lock, .. } => {
                                    lock.schnorr_pubkeys.binary_search(expected_pk).is_err()
                                }
                                NotePayload::V1 { .. } => true,
                            })
                            .then_some("balance.notes.lock_pubkey"),
                    };
                    match mismatch_field {
                        Some(field) => {
                            Err(UpstreamFailure::Mold(MoldError::InconsistentField(field)))
                        }
                        None => Ok(bal),
                    }
                }
                Err(op) => Err(UpstreamFailure::Rpc(op)),
            };
            replies.push(UpstreamReply { upstream, outcome });
        }
        (QueryReplies::Blocks(replies), RpcReply::Blocks(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (QueryReplies::BlockDetails { selector, replies }, RpcReply::BlockDetails(res)) => {
            let outcome = match res {
                Ok(bd) => match selector {
                    BlockSelector::Height(expected_h) if bd.details.height != *expected_h => Err(
                        UpstreamFailure::Mold(MoldError::InconsistentField("block_details.height")),
                    ),
                    BlockSelector::BlockId(expected_id) if bd.details.block_id != *expected_id => {
                        Err(UpstreamFailure::Mold(MoldError::InconsistentField(
                            "block_details.block_id",
                        )))
                    }
                    _ => Ok(bd),
                },
                Err(op) => Err(UpstreamFailure::Rpc(op)),
            };
            replies.push(UpstreamReply { upstream, outcome });
        }
        (QueryReplies::TransactionBlock(replies), RpcReply::TransactionBlock(res)) => {
            replies.push(UpstreamReply {
                upstream,
                outcome: res.map_err(UpstreamFailure::Rpc),
            });
        }
        (
            QueryReplies::TransactionDetails { tx_id, replies },
            RpcReply::TransactionDetails(res),
        ) => {
            let outcome = match res {
                Ok(TxLookup::Confirmed(td)) if td.tx_id != *tx_id => Err(UpstreamFailure::Mold(
                    MoldError::InconsistentField("tx_details.tx_id"),
                )),
                Ok(lookup) => Ok(lookup),
                Err(op) => Err(UpstreamFailure::Rpc(op)),
            };
            replies.push(UpstreamReply { upstream, outcome });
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

pub(super) fn finish_query(
    mut state: KernelState,
    request_id: RequestId,
) -> (KernelState, Vec<Card>) {
    let (cursor_guard, replies) = match state.active_requests.remove(&request_id) {
        Some(InFlight::Query {
            cursor_guard,
            replies,
            ..
        }) => (cursor_guard.map(|g| *g), replies),
        _ => return (state, Vec::new()),
    };

    let verified_tip_height = state.verified_tip().map(Header::height);

    match replies {
        QueryReplies::Balance { selector, replies } => {
            let outcome = quorum_balance_at_tip(
                &replies,
                &state.k_of_n,
                state.skew_policy,
                verified_tip_height,
            );
            if let QuorumOutcome::Quorum(ref qv) = outcome {
                if let Err(reason) = state.verify_balance_snapshot(
                    qv.value.height,
                    qv.value.block_id,
                    state.skew_policy.max_height_skew,
                ) {
                    return (state, vec![Card::QueryFailed { request_id, reason }]);
                }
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
            let outcome = quorum_blocks_at_tip(
                &replies,
                &state.k_of_n,
                state.skew_policy,
                verified_tip_height,
            );
            if let QuorumOutcome::Quorum(ref qv) = outcome {
                let max_allowed_skew = state.skew_policy.max_height_skew;
                if let Some(cp_height) = state.checkpoint.as_ref().map(|cp| cp.anchor().height()) {
                    if qv.value.current_height < cp_height {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::StaleSnapshot {
                                    snapshot_height: qv.value.current_height,
                                    verified_height: cp_height,
                                    max_allowed_skew: 0,
                                },
                            }],
                        );
                    }
                }
                if let Some(tip_h) = verified_tip_height {
                    if tip_h.saturating_sub(qv.value.current_height) > max_allowed_skew {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::StaleSnapshot {
                                    snapshot_height: qv.value.current_height,
                                    verified_height: tip_h,
                                    max_allowed_skew,
                                },
                            }],
                        );
                    }
                }
                if cursor_guard.is_none() && qv.value.blocks.is_empty() {
                    if let Some(verified_height) = verified_tip_height
                        .or_else(|| state.checkpoint.as_ref().map(|cp| cp.anchor().height()))
                    {
                        return (
                            state,
                            vec![Card::QueryFailed {
                                request_id,
                                reason: QueryFailure::StaleSnapshot {
                                    snapshot_height: qv.value.current_height,
                                    verified_height,
                                    max_allowed_skew,
                                },
                            }],
                        );
                    }
                }
                for blk in &qv.value.blocks {
                    if let Err(reason) = state.check_block_ref_against_verified(
                        blk.height,
                        blk.block_id,
                        Some(blk.parent),
                        Some(blk.timestamp),
                    ) {
                        return (state, vec![Card::QueryFailed { request_id, reason }]);
                    }
                    if let Some((expected_block_id, expected_tx_root)) = state
                        .verified_headers
                        .get(&blk.height)
                        .map(|hdr| (hdr.block_id(), hdr.tx_ids_root()))
                    {
                        let tx_root_ok = compute_tx_ids_root(&blk.tx_ids)
                            .is_ok_and(|root| root == expected_tx_root);
                        if !tx_root_ok {
                            return (
                                state,
                                vec![Card::QueryFailed {
                                    request_id,
                                    reason: QueryFailure::VerifiedHeaderMismatch {
                                        height: blk.height,
                                        field: "tx_ids_root",
                                        expected_block_id,
                                        observed_block_id: blk.block_id,
                                    },
                                }],
                            );
                        }
                    }
                }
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

        QueryReplies::BlockDetails { replies, .. } => {
            let outcome = quorum_block_details(&replies, &state.k_of_n);
            if let QuorumOutcome::Quorum(ref qv) = outcome {
                if let Err(reason) = state.check_block_details_against_verified(&qv.value) {
                    return (state, vec![Card::QueryFailed { request_id, reason }]);
                }
            }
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
            if let QuorumOutcome::Quorum(ref qv) = outcome {
                if let TxLookup::Confirmed(ref tx_ref) = qv.value {
                    if let Err(reason) = state.check_block_ref_against_verified(
                        tx_ref.height,
                        tx_ref.block_id,
                        Some(tx_ref.parent),
                        Some(tx_ref.timestamp),
                    ) {
                        return (state, vec![Card::QueryFailed { request_id, reason }]);
                    }
                }
            }
            (
                state,
                vec![Card::QueryResolved {
                    request_id,
                    result: QueryResult::TransactionBlock(outcome),
                }],
            )
        }

        QueryReplies::TransactionDetails { replies, .. } => {
            let outcome = quorum_tx_details(&replies, &state.k_of_n);
            if let QuorumOutcome::Quorum(ref qv) = outcome {
                if let TxLookup::Confirmed(ref td) = qv.value {
                    if let Err(reason) = state.check_block_ref_against_verified(
                        td.height,
                        td.block_id,
                        Some(td.parent),
                        Some(td.timestamp),
                    ) {
                        return (state, vec![Card::QueryFailed { request_id, reason }]);
                    }
                }
            }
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
