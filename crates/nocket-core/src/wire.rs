//! Strictly private protobuf wire boundary (`nocket_proto` + `prost` -> `rpc` domain nouns).
//!
//! Enforces schema-aware pre-decode wire bounds before `prost::Message::decode` allocates,
//! collapses `common/v1` and `common/v2` shapes into single domain nouns, and fails closed
//! on every missing, out-of-range, non-canonical, inconsistent, duplicate, or oversized field.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use nocket_pow::{BigNum, Digest, Target, Work};
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;
use prost::Message as _;

use crate::rpc::{
    BalanceReply, BalanceSnapshot, BlockDetails, BlockDetailsReply, BlockSummary, BlocksReply,
    BlocksSnapshot, CoinbaseSplit, Identity, LegacyLock, MoldError, Note, NoteDataEntry, NoteName,
    NotePayload, NoteSource, OperatorRpcError, RpcErrorCode, RpcKind, RpcReply, SchnorrPubkey,
    TimeLockIntent, TimeLockRangeAbsolute, TimeLockRangeRelative, TxBlockRef, TxDetails,
    TxDetailsPayload, TxInputV0, TxInputV1, TxLookup, TxOutput, MAX_BIGNUM_TEXT_BYTES,
    MAX_BLOCKS_PER_PAGE, MAX_COINBASE_ENTRIES, MAX_ERROR_TEXT_BYTES, MAX_LOCK_PUBKEYS,
    MAX_LOCK_SUMMARY_BYTES, MAX_MERKLE_PATH_LEN, MAX_NOTES_PER_PAGE, MAX_NOTE_DATA_BLOB_BYTES,
    MAX_NOTE_DATA_ENTRIES_PER_NOTE, MAX_NOTE_DATA_KEY_BYTES, MAX_NOTE_TEXT_BYTES,
    MAX_PAGE_MSG_BYTES, MAX_PAGE_TOKEN_BYTES, MAX_RAW_TX_AUX_ENTRIES, MAX_RAW_TX_BYTES,
    MAX_RPC_REPLY_BYTES, MAX_TOTAL_LOCK_PUBKEYS_PER_PAGE, MAX_TOTAL_NOTE_DATA_BYTES_PER_PAGE,
    MAX_TOTAL_NOTE_DATA_ENTRIES_PER_PAGE, MAX_TOTAL_TX_IDS_PER_BLOCKS_PAGE, MAX_TXS_PER_BLOCK,
    MAX_TX_IO, MAX_WIRE_DEPTH, MAX_WIRE_FIELDS,
};

#[derive(Clone, Copy, Debug)]
enum ProtoFrame {
    WalletGetBalanceResponse,
    Balance,
    BalanceEntry,
    Name,
    V2Note,
    LegacyNote,
    TimeLockIntent,
    TimeLockRangeAbsoluteAndRelative,
    TimeLockRange,
    Lock,
    SchnorrPubkey,
    CheetahPoint,
    SixBelt,
    Source,
    NoteV1,
    NoteData,
    Hash,
    WalletSendTransactionResponse,
    TransactionAcceptedResponse,
    GetBlocksResponse,
    BlocksData,
    BlockEntry,
    GetBlockDetailsResponse,
    BlockDetails,
    CoinbaseSplit,
    CoinbaseSplitV0,
    CoinbaseSplitV0Entry,
    CoinbaseSplitV1,
    CoinbaseSplitV1Entry,
    GetTransactionBlockResponse,
    TransactionBlockData,
    GetTransactionDetailsResponse,
    TransactionDetails,
    TransactionInput,
    TransactionOutput,
    RawTransaction,
    SpendEntry,
    Spend,
    LegacySpend,
    WitnessSpend,
    Signature,
    SignatureEntry,
    SchnorrSignature,
    EightBelt,
    Seed,
    Witness,
    HaxPreimage,
    PkhSignature,
    PkhSignatureEntry,
    LockMerkleProof,
    SpendCondition,
    LockPrimitive,
    PkhLock,
    LockTim,
    HaxLock,
    MerkleProof,
    LeafMessage,
}

fn root_frame(rpc: RpcKind) -> ProtoFrame {
    match rpc {
        RpcKind::WalletGetBalance => ProtoFrame::WalletGetBalanceResponse,
        RpcKind::WalletSendTransaction => ProtoFrame::WalletSendTransactionResponse,
        RpcKind::TransactionAccepted => ProtoFrame::TransactionAcceptedResponse,
        RpcKind::GetBlocks => ProtoFrame::GetBlocksResponse,
        RpcKind::GetBlockDetails => ProtoFrame::GetBlockDetailsResponse,
        RpcKind::GetTransactionBlock => ProtoFrame::GetTransactionBlockResponse,
        RpcKind::GetTransactionDetails => ProtoFrame::GetTransactionDetailsResponse,
    }
}

/// Exact `(ProtoFrame, field_number) -> child submessage frame` table for all 7 allowlisted
/// `nockchain.public.v2` responses. Returns `None` for opaque `bytes`/`string` leaf fields
/// (and unknown fields) so the pre-scanner skips their contents in O(1) without mis-parsing.
fn submessage_frame(frame: ProtoFrame, field_num: u64) -> Option<ProtoFrame> {
    match (frame, field_num) {
        (ProtoFrame::WalletGetBalanceResponse, 1) => Some(ProtoFrame::Balance),
        (ProtoFrame::WalletGetBalanceResponse, 2) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::Balance, 1) => Some(ProtoFrame::BalanceEntry),
        (ProtoFrame::Balance, 2 | 4) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::Balance, 3) => Some(ProtoFrame::Hash),

        (ProtoFrame::BalanceEntry, 1) => Some(ProtoFrame::Name),
        (ProtoFrame::BalanceEntry, 2) => Some(ProtoFrame::V2Note),

        (ProtoFrame::Name, 1 | 2) => Some(ProtoFrame::Hash),

        (ProtoFrame::V2Note, 1) => Some(ProtoFrame::LegacyNote),
        (ProtoFrame::V2Note, 2) => Some(ProtoFrame::NoteV1),

        (ProtoFrame::LegacyNote, 1 | 6 | 7) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::LegacyNote, 2) => Some(ProtoFrame::TimeLockIntent),
        (ProtoFrame::LegacyNote, 3) => Some(ProtoFrame::Name),
        (ProtoFrame::LegacyNote, 4) => Some(ProtoFrame::Lock),
        (ProtoFrame::LegacyNote, 5) => Some(ProtoFrame::Source),

        (ProtoFrame::TimeLockIntent, 1 | 2) => Some(ProtoFrame::TimeLockRange),
        (ProtoFrame::TimeLockIntent, 3) => Some(ProtoFrame::TimeLockRangeAbsoluteAndRelative),
        (ProtoFrame::TimeLockIntent, 4) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::TimeLockRangeAbsoluteAndRelative, 1 | 2) => Some(ProtoFrame::TimeLockRange),
        (ProtoFrame::TimeLockRange, 1 | 2) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::Lock, 2) => Some(ProtoFrame::SchnorrPubkey),
        (ProtoFrame::SchnorrPubkey, 1) => Some(ProtoFrame::CheetahPoint),
        (ProtoFrame::CheetahPoint, 1 | 2) => Some(ProtoFrame::SixBelt),
        (ProtoFrame::SixBelt, 1..=6) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::Source, 1) => Some(ProtoFrame::Hash),

        (ProtoFrame::NoteV1, 1 | 2 | 5) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::NoteV1, 3) => Some(ProtoFrame::Name),
        (ProtoFrame::NoteV1, 4) => Some(ProtoFrame::NoteData),

        (ProtoFrame::NoteData, 1) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::Hash, 1..=5) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::WalletSendTransactionResponse, 1 | 2) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::TransactionAcceptedResponse, 2) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::GetBlocksResponse, 1) => Some(ProtoFrame::BlocksData),
        (ProtoFrame::GetBlocksResponse, 2) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::BlocksData, 1) => Some(ProtoFrame::BlockEntry),
        (ProtoFrame::BlocksData, 3) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::BlockEntry, 1 | 3) => Some(ProtoFrame::Hash),
        (ProtoFrame::BlockEntry, 5) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::GetBlockDetailsResponse, 1) => Some(ProtoFrame::BlockDetails),
        (ProtoFrame::GetBlockDetailsResponse, 2) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::BlockDetails, 1 | 3) => Some(ProtoFrame::Hash),
        (ProtoFrame::BlockDetails, 4 | 7 | 8 | 9 | 11) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::BlockDetails, 10) => Some(ProtoFrame::CoinbaseSplit),

        (ProtoFrame::CoinbaseSplit, 1) => Some(ProtoFrame::CoinbaseSplitV0),
        (ProtoFrame::CoinbaseSplit, 2) => Some(ProtoFrame::CoinbaseSplitV1),
        (ProtoFrame::CoinbaseSplitV0, 1) => Some(ProtoFrame::CoinbaseSplitV0Entry),
        (ProtoFrame::CoinbaseSplitV0Entry, 1 | 2) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::CoinbaseSplitV1, 1) => Some(ProtoFrame::CoinbaseSplitV1Entry),
        (ProtoFrame::CoinbaseSplitV1Entry, 1 | 2) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::GetTransactionBlockResponse, 1) => Some(ProtoFrame::TransactionBlockData),
        (ProtoFrame::GetTransactionBlockResponse, 2 | 3) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::TransactionBlockData, 1 | 3) => Some(ProtoFrame::Hash),

        (ProtoFrame::GetTransactionDetailsResponse, 1) => Some(ProtoFrame::TransactionDetails),
        (ProtoFrame::GetTransactionDetailsResponse, 2 | 3) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::TransactionDetails, 2 | 12) => Some(ProtoFrame::Hash),
        (ProtoFrame::TransactionDetails, 7..=9) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::TransactionDetails, 10) => Some(ProtoFrame::TransactionInput),
        (ProtoFrame::TransactionDetails, 11) => Some(ProtoFrame::TransactionOutput),
        (ProtoFrame::TransactionInput, 2) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::TransactionOutput, 2) => Some(ProtoFrame::LeafMessage),

        (ProtoFrame::RawTransaction, 1) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::RawTransaction, 2) => Some(ProtoFrame::Hash),
        (ProtoFrame::RawTransaction, 3) => Some(ProtoFrame::SpendEntry),
        (ProtoFrame::SpendEntry, 1) => Some(ProtoFrame::Name),
        (ProtoFrame::SpendEntry, 2) => Some(ProtoFrame::Spend),
        (ProtoFrame::Spend, 1) => Some(ProtoFrame::LegacySpend),
        (ProtoFrame::Spend, 2) => Some(ProtoFrame::WitnessSpend),
        (ProtoFrame::LegacySpend, 1) => Some(ProtoFrame::Signature),
        (ProtoFrame::LegacySpend, 2) => Some(ProtoFrame::Seed),
        (ProtoFrame::LegacySpend, 3) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::WitnessSpend, 1) => Some(ProtoFrame::Witness),
        (ProtoFrame::WitnessSpend, 2) => Some(ProtoFrame::Seed),
        (ProtoFrame::WitnessSpend, 3) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::Signature, 1) => Some(ProtoFrame::SignatureEntry),
        (ProtoFrame::SignatureEntry, 1) => Some(ProtoFrame::SchnorrPubkey),
        (ProtoFrame::SignatureEntry, 2) => Some(ProtoFrame::SchnorrSignature),
        (ProtoFrame::SchnorrSignature, 1 | 2) => Some(ProtoFrame::EightBelt),
        (ProtoFrame::EightBelt, 1..=8) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::Seed, 1) => Some(ProtoFrame::Source),
        (ProtoFrame::Seed, 2 | 5) => Some(ProtoFrame::Hash),
        (ProtoFrame::Seed, 3) => Some(ProtoFrame::NoteData),
        (ProtoFrame::Seed, 4) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::Witness, 1) => Some(ProtoFrame::LockMerkleProof),
        (ProtoFrame::Witness, 2) => Some(ProtoFrame::PkhSignature),
        (ProtoFrame::Witness, 3) => Some(ProtoFrame::HaxPreimage),
        (ProtoFrame::HaxPreimage, 1) => Some(ProtoFrame::Hash),
        (ProtoFrame::PkhSignature, 1) => Some(ProtoFrame::PkhSignatureEntry),
        (ProtoFrame::PkhSignatureEntry, 1) => Some(ProtoFrame::Hash),
        (ProtoFrame::PkhSignatureEntry, 2) => Some(ProtoFrame::SchnorrPubkey),
        (ProtoFrame::PkhSignatureEntry, 3) => Some(ProtoFrame::SchnorrSignature),
        (ProtoFrame::LockMerkleProof, 1) => Some(ProtoFrame::SpendCondition),
        (ProtoFrame::LockMerkleProof, 3) => Some(ProtoFrame::MerkleProof),
        (ProtoFrame::SpendCondition, 1) => Some(ProtoFrame::LockPrimitive),
        (ProtoFrame::LockPrimitive, 1) => Some(ProtoFrame::PkhLock),
        (ProtoFrame::LockPrimitive, 2) => Some(ProtoFrame::LockTim),
        (ProtoFrame::LockPrimitive, 3) => Some(ProtoFrame::HaxLock),
        (ProtoFrame::LockPrimitive, 4) => Some(ProtoFrame::LeafMessage),
        (ProtoFrame::PkhLock, 2) => Some(ProtoFrame::Hash),
        (ProtoFrame::LockTim, 1 | 2) => Some(ProtoFrame::TimeLockRange),
        (ProtoFrame::HaxLock, 1) => Some(ProtoFrame::Hash),
        (ProtoFrame::MerkleProof, 1 | 2) => Some(ProtoFrame::Hash),

        _ => None,
    }
}

fn read_varint(bytes: &[u8], pos: &mut usize, end: usize) -> Result<u64, MoldError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for step in 0..10 {
        if *pos >= end {
            return Err(MoldError::WireDecode);
        }
        let b = bytes[*pos];
        *pos += 1;
        if step == 9 && b > 1 {
            return Err(MoldError::WireDecode);
        }
        value |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(MoldError::WireDecode)
}

#[derive(Default)]
struct PrescanCounters {
    balance_notes: usize,
    total_lock_pubkeys: usize,
    total_note_data_entries: usize,
    blocks: usize,
    blocks_total_tx_ids: usize,
    block_details_tx_ids: usize,
    coinbase_entries: usize,
    tx_inputs: usize,
    tx_outputs: usize,
    raw_tx_spends: usize,
    raw_tx_seeds: usize,
    raw_tx_sig_entries: usize,
    raw_tx_pkh_sig_entries: usize,
    raw_tx_hax_preimages: usize,
    raw_tx_primitives: usize,
    raw_tx_pkh_hashes: usize,
    raw_tx_hax_hashes: usize,
    raw_tx_merkle_path: usize,
}

impl PrescanCounters {
    fn bump(counter: &mut usize, limit: usize, field: &'static str) -> Result<(), MoldError> {
        *counter += 1;
        if *counter > limit {
            return Err(MoldError::TooManyEntries(field));
        }
        Ok(())
    }

    fn record_repeated(
        &mut self,
        frame: ProtoFrame,
        field_num: u64,
        local_count: &mut usize,
    ) -> Result<(), MoldError> {
        match (frame, field_num) {
            (ProtoFrame::Balance, 1) => {
                Self::bump(&mut self.balance_notes, MAX_NOTES_PER_PAGE, "balance.notes")
            }
            (ProtoFrame::Lock, 2) => {
                Self::bump(
                    local_count,
                    MAX_LOCK_PUBKEYS,
                    "note.v0.lock.schnorr_pubkeys",
                )?;
                Self::bump(
                    &mut self.total_lock_pubkeys,
                    MAX_TOTAL_LOCK_PUBKEYS_PER_PAGE,
                    "note.v0.lock.schnorr_pubkeys",
                )
            }
            (ProtoFrame::NoteData, 1) => {
                Self::bump(
                    local_count,
                    MAX_NOTE_DATA_ENTRIES_PER_NOTE,
                    "note.v1.note_data.entries",
                )?;
                Self::bump(
                    &mut self.total_note_data_entries,
                    MAX_TOTAL_NOTE_DATA_ENTRIES_PER_PAGE,
                    "balance.note_data.entries",
                )
            }
            (ProtoFrame::BlocksData, 1) => {
                Self::bump(&mut self.blocks, MAX_BLOCKS_PER_PAGE, "blocks.blocks")
            }
            (ProtoFrame::BlockEntry, 5) => {
                Self::bump(local_count, MAX_TXS_PER_BLOCK, "block_entry.tx_ids")?;
                Self::bump(
                    &mut self.blocks_total_tx_ids,
                    MAX_TOTAL_TX_IDS_PER_BLOCKS_PAGE,
                    "blocks.tx_ids",
                )
            }
            (ProtoFrame::BlockDetails, 9) => Self::bump(
                &mut self.block_details_tx_ids,
                MAX_TXS_PER_BLOCK,
                "block_details.tx_ids",
            ),
            (ProtoFrame::CoinbaseSplitV0, 1) => Self::bump(
                &mut self.coinbase_entries,
                MAX_COINBASE_ENTRIES,
                "coinbase.v0.entries",
            ),
            (ProtoFrame::CoinbaseSplitV1, 1) => Self::bump(
                &mut self.coinbase_entries,
                MAX_COINBASE_ENTRIES,
                "coinbase.v1.entries",
            ),
            (ProtoFrame::TransactionDetails, 10) => {
                Self::bump(&mut self.tx_inputs, MAX_TX_IO, "tx_details.inputs")
            }
            (ProtoFrame::TransactionDetails, 11) => {
                Self::bump(&mut self.tx_outputs, MAX_TX_IO, "tx_details.outputs")
            }
            (ProtoFrame::RawTransaction, 3) => {
                Self::bump(&mut self.raw_tx_spends, MAX_TX_IO, "raw_tx.spends")
            }
            (ProtoFrame::LegacySpend | ProtoFrame::WitnessSpend, 2) => Self::bump(
                &mut self.raw_tx_seeds,
                MAX_RAW_TX_AUX_ENTRIES,
                "raw_tx.spend.seeds",
            ),
            (ProtoFrame::Signature, 1) => {
                Self::bump(local_count, MAX_LOCK_PUBKEYS, "raw_tx.signature.entries")?;
                Self::bump(
                    &mut self.raw_tx_sig_entries,
                    MAX_RAW_TX_AUX_ENTRIES,
                    "raw_tx.signature.entries",
                )
            }
            (ProtoFrame::PkhSignature, 1) => {
                Self::bump(
                    local_count,
                    MAX_LOCK_PUBKEYS,
                    "raw_tx.pkh_signature.entries",
                )?;
                Self::bump(
                    &mut self.raw_tx_pkh_sig_entries,
                    MAX_RAW_TX_AUX_ENTRIES,
                    "raw_tx.pkh_signature.entries",
                )
            }
            (ProtoFrame::Witness, 3) => {
                Self::bump(local_count, MAX_LOCK_PUBKEYS, "raw_tx.witness.hax")?;
                Self::bump(
                    &mut self.raw_tx_hax_preimages,
                    MAX_RAW_TX_AUX_ENTRIES,
                    "raw_tx.witness.hax",
                )
            }
            (ProtoFrame::SpendCondition, 1) => {
                Self::bump(
                    local_count,
                    MAX_LOCK_PUBKEYS,
                    "raw_tx.spend_condition.primitives",
                )?;
                Self::bump(
                    &mut self.raw_tx_primitives,
                    MAX_RAW_TX_AUX_ENTRIES,
                    "raw_tx.spend_condition.primitives",
                )
            }
            (ProtoFrame::PkhLock, 2) => {
                Self::bump(local_count, MAX_LOCK_PUBKEYS, "raw_tx.pkh_lock.hashes")?;
                Self::bump(
                    &mut self.raw_tx_pkh_hashes,
                    MAX_RAW_TX_AUX_ENTRIES,
                    "raw_tx.pkh_lock.hashes",
                )
            }
            (ProtoFrame::HaxLock, 1) => {
                Self::bump(local_count, MAX_LOCK_PUBKEYS, "raw_tx.hax_lock.hashes")?;
                Self::bump(
                    &mut self.raw_tx_hax_hashes,
                    MAX_RAW_TX_AUX_ENTRIES,
                    "raw_tx.hax_lock.hashes",
                )
            }
            (ProtoFrame::MerkleProof, 2) => {
                Self::bump(local_count, MAX_MERKLE_PATH_LEN, "raw_tx.merkle_proof.path")?;
                Self::bump(
                    &mut self.raw_tx_merkle_path,
                    MAX_RAW_TX_AUX_ENTRIES,
                    "raw_tx.merkle_proof.path",
                )
            }
            _ => Ok(()),
        }
    }
}

/// Zero-recursion, schema-aware protobuf pre-scanner run BEFORE `prost::Message::decode`.
///
/// Enforces payload size, nesting depth, total field budget, strict submessage wire types,
/// per-frame repeated field caps, and response-wide cumulative caps (immune to protobuf
/// singular-submessage merge splitting and `oneof` toggling).
fn prescan_wire(root: ProtoFrame, bytes: &[u8]) -> Result<(), MoldError> {
    if bytes.len() > MAX_RPC_REPLY_BYTES {
        return Err(MoldError::PayloadTooLarge);
    }

    let mut stack = Vec::with_capacity(16);
    stack.push((root, 0usize, bytes.len(), 1usize, 0usize));
    let mut field_count = 0usize;
    let mut counters = PrescanCounters::default();

    while let Some((frame, mut pos, end, depth, mut local_count)) = stack.pop() {
        while pos < end {
            let tag = read_varint(bytes, &mut pos, end)?;
            let field_num = tag >> 3;
            let wire_type = (tag & 0x07) as u8;
            if field_num == 0 {
                return Err(MoldError::WireDecode);
            }
            field_count += 1;
            if field_count > MAX_WIRE_FIELDS {
                return Err(MoldError::TooManyEntries("wire_fields"));
            }

            let expected_submessage = submessage_frame(frame, field_num);
            if expected_submessage.is_some() && wire_type != 2 {
                return Err(MoldError::WireDecode);
            }

            match wire_type {
                0 => {
                    let _ = read_varint(bytes, &mut pos, end)?;
                }
                1 => {
                    pos = pos
                        .checked_add(8)
                        .filter(|&p| p <= end)
                        .ok_or(MoldError::WireDecode)?;
                }
                5 => {
                    pos = pos
                        .checked_add(4)
                        .filter(|&p| p <= end)
                        .ok_or(MoldError::WireDecode)?;
                }
                2 => {
                    let raw_len = read_varint(bytes, &mut pos, end)?;
                    let len = usize::try_from(raw_len).map_err(|_| MoldError::WireDecode)?;
                    let child_end = pos
                        .checked_add(len)
                        .filter(|&p| p <= end)
                        .ok_or(MoldError::WireDecode)?;
                    counters.record_repeated(frame, field_num, &mut local_count)?;
                    if let Some(child_frame) = expected_submessage {
                        let next_depth = depth + 1;
                        if next_depth > MAX_WIRE_DEPTH {
                            return Err(MoldError::WireDecode);
                        }
                        if child_end < end {
                            stack.push((frame, child_end, end, depth, local_count));
                        }
                        stack.push((child_frame, pos, child_end, next_depth, 0));
                        break;
                    }
                    pos = child_end;
                }
                _ => return Err(MoldError::WireDecode),
            }
        }
    }

    Ok(())
}

pub(crate) fn decode_rpc_reply(rpc: RpcKind, bytes: &[u8]) -> Result<RpcReply, MoldError> {
    prescan_wire(root_frame(rpc), bytes)?;

    match rpc {
        RpcKind::WalletGetBalance => {
            let resp = pb_pub::WalletGetBalanceResponse::decode(bytes)
                .map_err(|_| MoldError::WireDecode)?;
            let result = resp
                .result
                .ok_or(MoldError::MissingField("wallet_get_balance.result"))?;
            match result {
                pb_pub::wallet_get_balance_response::Result::Balance(b) => {
                    Ok(RpcReply::Balance(Ok(mold_balance(b)?)))
                }
                pb_pub::wallet_get_balance_response::Result::Error(e) => {
                    Ok(RpcReply::Balance(Err(mold_error_status(e)?)))
                }
            }
        }
        RpcKind::WalletSendTransaction => {
            let resp = pb_pub::WalletSendTransactionResponse::decode(bytes)
                .map_err(|_| MoldError::WireDecode)?;
            let result = resp
                .result
                .ok_or(MoldError::MissingField("wallet_send_transaction.result"))?;
            match result {
                pb_pub::wallet_send_transaction_response::Result::Ack(_) => {
                    Ok(RpcReply::SendTransaction(Ok(())))
                }
                pb_pub::wallet_send_transaction_response::Result::Error(e) => {
                    Ok(RpcReply::SendTransaction(Err(mold_error_status(e)?)))
                }
            }
        }
        RpcKind::TransactionAccepted => {
            let resp = pb_pub::TransactionAcceptedResponse::decode(bytes)
                .map_err(|_| MoldError::WireDecode)?;
            let result = resp
                .result
                .ok_or(MoldError::MissingField("transaction_accepted.result"))?;
            match result {
                pb_pub::transaction_accepted_response::Result::Accepted(accepted) => {
                    Ok(RpcReply::TransactionAccepted(Ok(accepted)))
                }
                pb_pub::transaction_accepted_response::Result::Error(e) => {
                    Ok(RpcReply::TransactionAccepted(Err(mold_error_status(e)?)))
                }
            }
        }
        RpcKind::GetBlocks => {
            let resp =
                pb_pub::GetBlocksResponse::decode(bytes).map_err(|_| MoldError::WireDecode)?;
            let result = resp
                .result
                .ok_or(MoldError::MissingField("get_blocks.result"))?;
            match result {
                pb_pub::get_blocks_response::Result::Blocks(b) => {
                    Ok(RpcReply::Blocks(Ok(mold_blocks(b)?)))
                }
                pb_pub::get_blocks_response::Result::Error(e) => {
                    Ok(RpcReply::Blocks(Err(mold_error_status(e)?)))
                }
            }
        }
        RpcKind::GetBlockDetails => {
            let resp = pb_pub::GetBlockDetailsResponse::decode(bytes)
                .map_err(|_| MoldError::WireDecode)?;
            let result = resp
                .result
                .ok_or(MoldError::MissingField("get_block_details.result"))?;
            match result {
                pb_pub::get_block_details_response::Result::Details(d) => {
                    Ok(RpcReply::BlockDetails(Ok(mold_block_details(d)?)))
                }
                pb_pub::get_block_details_response::Result::Error(e) => {
                    Ok(RpcReply::BlockDetails(Err(mold_error_status(e)?)))
                }
            }
        }
        RpcKind::GetTransactionBlock => {
            let resp = pb_pub::GetTransactionBlockResponse::decode(bytes)
                .map_err(|_| MoldError::WireDecode)?;
            let result = resp
                .result
                .ok_or(MoldError::MissingField("get_transaction_block.result"))?;
            match result {
                pb_pub::get_transaction_block_response::Result::Block(b) => Ok(
                    RpcReply::TransactionBlock(Ok(TxLookup::Confirmed(mold_tx_block(b)?))),
                ),
                pb_pub::get_transaction_block_response::Result::Pending(_) => {
                    Ok(RpcReply::TransactionBlock(Ok(TxLookup::Pending)))
                }
                pb_pub::get_transaction_block_response::Result::Error(e) => {
                    Ok(RpcReply::TransactionBlock(Err(mold_error_status(e)?)))
                }
            }
        }
        RpcKind::GetTransactionDetails => {
            let resp = pb_pub::GetTransactionDetailsResponse::decode(bytes)
                .map_err(|_| MoldError::WireDecode)?;
            let result = resp
                .result
                .ok_or(MoldError::MissingField("get_transaction_details.result"))?;
            match result {
                pb_pub::get_transaction_details_response::Result::Details(d) => Ok(
                    RpcReply::TransactionDetails(Ok(TxLookup::Confirmed(mold_tx_details(d)?))),
                ),
                pb_pub::get_transaction_details_response::Result::Pending(_) => {
                    Ok(RpcReply::TransactionDetails(Ok(TxLookup::Pending)))
                }
                pb_pub::get_transaction_details_response::Result::Error(e) => {
                    Ok(RpcReply::TransactionDetails(Err(mold_error_status(e)?)))
                }
            }
        }
    }
}

fn mold_error_status(err: pb_v1::ErrorStatus) -> Result<OperatorRpcError, MoldError> {
    let code = match pb_v1::ErrorCode::try_from(err.code) {
        Ok(pb_v1::ErrorCode::Unspecified) => RpcErrorCode::Unspecified,
        Ok(pb_v1::ErrorCode::InvalidRequest) => RpcErrorCode::InvalidRequest,
        Ok(pb_v1::ErrorCode::PeekFailed) => RpcErrorCode::PeekFailed,
        Ok(pb_v1::ErrorCode::PeekReturnedNoData) => RpcErrorCode::PeekReturnedNoData,
        Ok(pb_v1::ErrorCode::PokeFailed) => RpcErrorCode::PokeFailed,
        Ok(pb_v1::ErrorCode::NackappError) => RpcErrorCode::NackAppError,
        Ok(pb_v1::ErrorCode::Timeout) => RpcErrorCode::Timeout,
        Ok(pb_v1::ErrorCode::InternalError) => RpcErrorCode::InternalError,
        Ok(pb_v1::ErrorCode::NotFound) => RpcErrorCode::NotFound,
        Ok(pb_v1::ErrorCode::PermissionDenied) => RpcErrorCode::PermissionDenied,
        Ok(pb_v1::ErrorCode::InvalidWire) => RpcErrorCode::InvalidWire,
        Ok(pb_v1::ErrorCode::KernelError) => RpcErrorCode::KernelError,
        Err(_) => return Err(MoldError::InvalidEnumValue("error_status.code", err.code)),
    };
    if err.message.len() > MAX_ERROR_TEXT_BYTES {
        return Err(MoldError::FieldTooLarge("error_status.message"));
    }
    if let Some(ref details) = err.details {
        if details.len() > MAX_ERROR_TEXT_BYTES {
            return Err(MoldError::FieldTooLarge("error_status.details"));
        }
    }
    Ok(OperatorRpcError {
        code,
        message: err.message,
        details: err.details,
    })
}

fn mold_hash(hash: Option<pb_v1::Hash>, field: &'static str) -> Result<Digest, MoldError> {
    let h = hash.ok_or(MoldError::MissingField(field))?;
    let belts = [
        h.belt_1.ok_or(MoldError::MissingField(field))?.value,
        h.belt_2.ok_or(MoldError::MissingField(field))?.value,
        h.belt_3.ok_or(MoldError::MissingField(field))?.value,
        h.belt_4.ok_or(MoldError::MissingField(field))?.value,
        h.belt_5.ok_or(MoldError::MissingField(field))?.value,
    ];
    Digest::from_belts(belts).map_err(|e| match e {
        nocket_pow::VerifyError::BeltOutOfField(v) => MoldError::BeltOutOfField(v),
        _ => MoldError::InvalidField(field),
    })
}

fn mold_base58_hash_str(s: &str, field: &'static str) -> Result<Digest, MoldError> {
    Digest::from_base58(s).map_err(|_| MoldError::InvalidBase58Hash(field))
}

fn mold_six_belt(sb: Option<pb_v1::SixBelt>, field: &'static str) -> Result<[u64; 6], MoldError> {
    let s = sb.ok_or(MoldError::MissingField(field))?;
    Ok([
        s.belt_1.ok_or(MoldError::MissingField(field))?.value,
        s.belt_2.ok_or(MoldError::MissingField(field))?.value,
        s.belt_3.ok_or(MoldError::MissingField(field))?.value,
        s.belt_4.ok_or(MoldError::MissingField(field))?.value,
        s.belt_5.ok_or(MoldError::MissingField(field))?.value,
        s.belt_6.ok_or(MoldError::MissingField(field))?.value,
    ])
}

fn mold_schnorr_pubkey(pk: pb_v1::SchnorrPubkey) -> Result<SchnorrPubkey, MoldError> {
    let pt = pk
        .value
        .ok_or(MoldError::MissingField("schnorr_pubkey.value"))?;
    if pt.inf {
        return Err(MoldError::InvalidField("schnorr_pubkey.inf"));
    }
    let x = mold_six_belt(pt.x, "schnorr_pubkey.x")?;
    let y = mold_six_belt(pt.y, "schnorr_pubkey.y")?;
    SchnorrPubkey::from_belts(x, y)
}

fn mold_name(name: Option<pb_v1::Name>, field: &'static str) -> Result<NoteName, MoldError> {
    let n = name.ok_or(MoldError::MissingField(field))?;
    Ok(NoteName {
        first: mold_hash(n.first, field)?,
        last: mold_hash(n.last, field)?,
    })
}

fn mold_bignum(bn: Option<pb_pub::BigNum>, field: &'static str) -> Result<BigNum, MoldError> {
    let b = bn.ok_or(MoldError::MissingField(field))?;
    if b.display.len() > MAX_BIGNUM_TEXT_BYTES {
        return Err(MoldError::FieldTooLarge("bignum.display"));
    }
    if b.hex.len() > MAX_BIGNUM_TEXT_BYTES {
        return Err(MoldError::FieldTooLarge("bignum.hex"));
    }
    // Upstream `block_explorer.rs` may emit `[]` or `[0]` for zero.
    let slice: &[u8] = if b.raw_bytes.is_empty() {
        &[0u8]
    } else {
        &b.raw_bytes
    };
    BigNum::from_le_bytes(slice).map_err(|_| MoldError::NonCanonicalBigNum)
}

fn mold_page_token(
    page: Option<pb_v1::PageResponse>,
    field: &'static str,
) -> Result<String, MoldError> {
    let p = page.ok_or(MoldError::MissingField(field))?;
    if p.next_page_token.len() > MAX_PAGE_TOKEN_BYTES {
        return Err(MoldError::FieldTooLarge(field));
    }
    Ok(p.next_page_token)
}

fn mold_timelock_abs(t: pb_v1::TimeLockRangeAbsolute) -> TimeLockRangeAbsolute {
    TimeLockRangeAbsolute {
        min: t.min.map(|b| b.value),
        max: t.max.map(|b| b.value),
    }
}

fn mold_timelock_rel(t: pb_v1::TimeLockRangeRelative) -> TimeLockRangeRelative {
    TimeLockRangeRelative {
        min: t.min.map(|b| b.value),
        max: t.max.map(|b| b.value),
    }
}

fn mold_timelock_intent(tl: pb_v1::TimeLockIntent) -> Result<TimeLockIntent, MoldError> {
    let v = tl
        .value
        .ok_or(MoldError::MissingField("note.timelock.value"))?;
    match v {
        pb_v1::time_lock_intent::Value::Absolute(a) => {
            Ok(TimeLockIntent::Absolute(mold_timelock_abs(a)))
        }
        pb_v1::time_lock_intent::Value::Relative(r) => {
            Ok(TimeLockIntent::Relative(mold_timelock_rel(r)))
        }
        pb_v1::time_lock_intent::Value::AbsoluteAndRelative(ar) => {
            let absolute = mold_timelock_abs(ar.absolute.ok_or(MoldError::MissingField(
                "note.timelock.absolute_and_relative.absolute",
            ))?);
            let relative = mold_timelock_rel(ar.relative.ok_or(MoldError::MissingField(
                "note.timelock.absolute_and_relative.relative",
            ))?);
            Ok(TimeLockIntent::AbsoluteAndRelative { absolute, relative })
        }
        pb_v1::time_lock_intent::Value::Neither(_) => Ok(TimeLockIntent::Neither),
    }
}

fn mold_balance(b: pb_v2::Balance) -> Result<BalanceReply, MoldError> {
    let height = b
        .height
        .ok_or(MoldError::MissingField("balance.height"))?
        .value;
    let block_id = mold_hash(b.block_id, "balance.block_id")?;
    let next_page_token = mold_page_token(b.page, "balance.page")?;

    if b.notes.len() > MAX_NOTES_PER_PAGE {
        return Err(MoldError::TooManyEntries("balance.notes"));
    }
    if b.notes.is_empty() && !next_page_token.is_empty() {
        return Err(MoldError::InconsistentField("balance.next_page_token"));
    }

    let mut total_note_data_entries = 0usize;
    let mut total_note_data_bytes = 0usize;
    let mut notes = Vec::with_capacity(b.notes.len());

    for entry in b.notes {
        let entry_name = mold_name(entry.name, "balance.entry.name")?;
        let note_wrap = entry
            .note
            .ok_or(MoldError::MissingField("balance.entry.note"))?;
        let note_ver = note_wrap
            .note_version
            .ok_or(MoldError::MissingField("balance.entry.note_version"))?;

        let molded = match note_ver {
            pb_v2::note::NoteVersion::Legacy(v0) => {
                let version = v0
                    .version
                    .ok_or(MoldError::MissingField("note.v0.version"))?
                    .value;
                if version != 0 {
                    return Err(MoldError::InvalidField("note.v0.version"));
                }
                let origin_page = v0
                    .origin_page
                    .ok_or(MoldError::MissingField("note.v0.origin_page"))?
                    .value;
                if origin_page > height {
                    return Err(MoldError::InconsistentField("note.origin_page"));
                }
                let inner_name = mold_name(v0.name, "note.v0.name")?;
                if inner_name != entry_name {
                    return Err(MoldError::InconsistentField("note.name"));
                }
                let assets = v0
                    .assets
                    .ok_or(MoldError::MissingField("note.v0.assets"))?
                    .value;
                let pb_lock = v0.lock.ok_or(MoldError::MissingField("note.v0.lock"))?;
                if pb_lock.schnorr_pubkeys.len() > MAX_LOCK_PUBKEYS {
                    return Err(MoldError::TooManyEntries("note.v0.lock.schnorr_pubkeys"));
                }
                let keys_req_usize = usize::try_from(pb_lock.keys_required)
                    .map_err(|_| MoldError::InvalidField("note.v0.lock.keys_required"))?;
                if pb_lock.keys_required == 0 || keys_req_usize > pb_lock.schnorr_pubkeys.len() {
                    return Err(MoldError::InvalidField("note.v0.lock.keys_required"));
                }
                let mut pubkeys = Vec::with_capacity(pb_lock.schnorr_pubkeys.len());
                for pk in pb_lock.schnorr_pubkeys {
                    pubkeys.push(mold_schnorr_pubkey(pk)?);
                }
                pubkeys.sort();
                if pubkeys.windows(2).any(|w| w[0] == w[1]) {
                    return Err(MoldError::DuplicateEntry("note.v0.lock.schnorr_pubkeys"));
                }
                let pb_src = v0.source.ok_or(MoldError::MissingField("note.v0.source"))?;
                let source = NoteSource {
                    hash: mold_hash(pb_src.hash, "note.v0.source.hash")?,
                    coinbase: pb_src.coinbase,
                };
                let timelock = match v0.timelock {
                    Some(tl) => Some(mold_timelock_intent(tl)?),
                    None => None,
                };
                Note {
                    origin_page,
                    name: entry_name,
                    assets,
                    payload: NotePayload::V0 {
                        lock: LegacyLock {
                            keys_required: pb_lock.keys_required,
                            schnorr_pubkeys: pubkeys,
                        },
                        source,
                        timelock,
                    },
                }
            }
            pb_v2::note::NoteVersion::V1(v1) => {
                let version = v1
                    .version
                    .ok_or(MoldError::MissingField("note.v1.version"))?
                    .value;
                if version != 1 {
                    return Err(MoldError::InvalidField("note.v1.version"));
                }
                let origin_page = v1
                    .origin_page
                    .ok_or(MoldError::MissingField("note.v1.origin_page"))?
                    .value;
                if origin_page > height {
                    return Err(MoldError::InconsistentField("note.origin_page"));
                }
                let inner_name = mold_name(v1.name, "note.v1.name")?;
                if inner_name != entry_name {
                    return Err(MoldError::InconsistentField("note.name"));
                }
                let assets = v1
                    .assets
                    .ok_or(MoldError::MissingField("note.v1.assets"))?
                    .value;
                let pb_data = v1
                    .note_data
                    .ok_or(MoldError::MissingField("note.v1.note_data"))?;
                if pb_data.entries.len() > MAX_NOTE_DATA_ENTRIES_PER_NOTE {
                    return Err(MoldError::TooManyEntries("note.v1.note_data.entries"));
                }
                total_note_data_entries = total_note_data_entries
                    .checked_add(pb_data.entries.len())
                    .ok_or(MoldError::TooManyEntries("balance.note_data.entries"))?;
                if total_note_data_entries > MAX_TOTAL_NOTE_DATA_ENTRIES_PER_PAGE {
                    return Err(MoldError::TooManyEntries("balance.note_data.entries"));
                }

                let mut entries = Vec::with_capacity(pb_data.entries.len());
                for nd in pb_data.entries {
                    if nd.key.len() > MAX_NOTE_DATA_KEY_BYTES {
                        return Err(MoldError::FieldTooLarge("note_data.key"));
                    }
                    if nd.blob.len() > MAX_NOTE_DATA_BLOB_BYTES {
                        return Err(MoldError::FieldTooLarge("note_data.blob"));
                    }
                    total_note_data_bytes = total_note_data_bytes
                        .checked_add(nd.key.len())
                        .and_then(|n| n.checked_add(nd.blob.len()))
                        .ok_or(MoldError::FieldTooLarge("balance.note_data.bytes"))?;
                    if total_note_data_bytes > MAX_TOTAL_NOTE_DATA_BYTES_PER_PAGE {
                        return Err(MoldError::FieldTooLarge("balance.note_data.bytes"));
                    }
                    entries.push(NoteDataEntry {
                        key: nd.key,
                        blob: nd.blob,
                    });
                }
                entries.sort_by(|a, b| a.key.cmp(&b.key));
                if entries.windows(2).any(|w| w[0].key == w[1].key) {
                    return Err(MoldError::DuplicateEntry("note.v1.note_data.key"));
                }
                Note {
                    origin_page,
                    name: entry_name,
                    assets,
                    payload: NotePayload::V1 { note_data: entries },
                }
            }
        };

        notes.push(molded);
    }

    notes.sort_by_key(|n| n.name);
    if notes.windows(2).any(|w| w[0].name == w[1].name) {
        return Err(MoldError::DuplicateEntry("balance.notes.name"));
    }

    Ok(BalanceReply {
        snapshot: BalanceSnapshot {
            height,
            block_id,
            notes,
        },
        next_page_token,
    })
}

fn mold_blocks(data: pb_pub::BlocksData) -> Result<BlocksReply, MoldError> {
    let next_page_token = mold_page_token(data.page, "blocks.page")?;
    if data.blocks.len() > MAX_BLOCKS_PER_PAGE {
        return Err(MoldError::TooManyEntries("blocks.blocks"));
    }
    if data.blocks.is_empty() && !next_page_token.is_empty() {
        return Err(MoldError::InconsistentField("blocks.next_page_token"));
    }

    let current_height = data.current_height;
    let mut total_tx_ids = 0usize;
    let mut blocks = Vec::with_capacity(data.blocks.len());

    for entry in data.blocks {
        let block_id = mold_hash(entry.block_id, "block_entry.block_id")?;
        let parent = mold_hash(entry.parent, "block_entry.parent")?;
        if entry.height > current_height {
            return Err(MoldError::InconsistentField("block_entry.height"));
        }
        if entry.height > 0 && block_id == parent {
            return Err(MoldError::InvalidField("block_entry.parent"));
        }
        if entry.tx_ids.len() > MAX_TXS_PER_BLOCK {
            return Err(MoldError::TooManyEntries("block_entry.tx_ids"));
        }
        total_tx_ids = total_tx_ids
            .checked_add(entry.tx_ids.len())
            .ok_or(MoldError::TooManyEntries("blocks.tx_ids"))?;
        if total_tx_ids > MAX_TOTAL_TX_IDS_PER_BLOCKS_PAGE {
            return Err(MoldError::TooManyEntries("blocks.tx_ids"));
        }

        let mut tx_ids = Vec::with_capacity(entry.tx_ids.len());
        for tx in entry.tx_ids {
            tx_ids.push(mold_base58_hash_str(&tx.hash, "block_entry.tx_ids")?);
        }
        tx_ids.sort();
        if tx_ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(MoldError::DuplicateEntry("block_entry.tx_ids"));
        }

        blocks.push(BlockSummary {
            block_id,
            height: entry.height,
            parent,
            timestamp: entry.timestamp,
            tx_ids,
        });
    }

    blocks.sort_by_key(|b| core::cmp::Reverse(b.height));
    for pair in blocks.windows(2) {
        let hi = &pair[0];
        let lo = &pair[1];
        if hi.height == lo.height {
            return Err(MoldError::DuplicateEntry("blocks.height"));
        }
        if lo.height.checked_add(1) != Some(hi.height) {
            return Err(MoldError::InconsistentField("blocks.height_contiguous"));
        }
        if hi.parent != lo.block_id {
            return Err(MoldError::InconsistentField("blocks.parent_link"));
        }
    }

    Ok(BlocksReply {
        page: BlocksSnapshot {
            current_height,
            blocks,
        },
        next_page_token,
    })
}

fn mold_block_details(d: pb_pub::BlockDetails) -> Result<BlockDetailsReply, MoldError> {
    let block_id = mold_hash(d.block_id, "block_details.block_id")?;
    let parent = mold_hash(d.parent, "block_details.parent")?;
    if d.version > 1 {
        return Err(MoldError::InvalidField("block_details.version"));
    }
    if d.height > 0 && block_id == parent {
        return Err(MoldError::InvalidField("block_details.parent"));
    }

    let pow = d.pow.ok_or(MoldError::MissingField("block_details.pow"))?;
    if pow.present != d.has_pow {
        return Err(MoldError::InconsistentField("block_details.has_pow"));
    }
    if !pow.present && pow.raw_proof.as_deref().is_some_and(|b| !b.is_empty()) {
        return Err(MoldError::InconsistentField("block_details.pow.raw_proof"));
    }

    let target = Target::new(mold_bignum(d.target, "block_details.target")?);
    let accumulated_work = Work::new(mold_bignum(
        d.accumulated_work,
        "block_details.accumulated_work",
    )?);

    if d.tx_ids.len() > MAX_TXS_PER_BLOCK {
        return Err(MoldError::TooManyEntries("block_details.tx_ids"));
    }
    let expected_tx_count = usize::try_from(d.tx_count)
        .map_err(|_| MoldError::InconsistentField("block_details.tx_count"))?;
    if d.tx_ids.len() != expected_tx_count {
        return Err(MoldError::InconsistentField("block_details.tx_count"));
    }
    let mut tx_ids = Vec::with_capacity(d.tx_ids.len());
    for tx in d.tx_ids {
        tx_ids.push(mold_base58_hash_str(&tx.hash, "block_details.tx_ids")?);
    }
    tx_ids.sort();
    if tx_ids.windows(2).any(|w| w[0] == w[1]) {
        return Err(MoldError::DuplicateEntry("block_details.tx_ids"));
    }

    let pb_cb = d
        .coinbase
        .ok_or(MoldError::MissingField("block_details.coinbase"))?
        .version
        .ok_or(MoldError::MissingField("block_details.coinbase.version"))?;
    let coinbase = match pb_cb {
        pb_pub::coinbase_split::Version::V0(v0) => {
            if v0.note.len() > MAX_NOTE_TEXT_BYTES {
                return Err(MoldError::FieldTooLarge("coinbase.v0.note"));
            }
            if v0.entries.is_empty() {
                CoinbaseSplit::V0Summary {
                    entry_count: v0.entry_count,
                    note: v0.note,
                }
            } else {
                if v0.entries.len() > MAX_COINBASE_ENTRIES {
                    return Err(MoldError::TooManyEntries("coinbase.v0.entries"));
                }
                let expected = usize::try_from(v0.entry_count)
                    .map_err(|_| MoldError::InconsistentField("coinbase.v0.entry_count"))?;
                if v0.entries.len() != expected {
                    return Err(MoldError::InconsistentField("coinbase.v0.entry_count"));
                }
                let mut entries = Vec::with_capacity(v0.entries.len());
                for e in v0.entries {
                    let pb_pk = e
                        .pubkey
                        .ok_or(MoldError::MissingField("coinbase.v0.pubkey"))?;
                    let pk =
                        SchnorrPubkey::from_base58_for_field(&pb_pk.key, "coinbase.v0.pubkey")?;
                    let amount = e
                        .amount
                        .ok_or(MoldError::MissingField("coinbase.v0.amount"))?
                        .value;
                    entries.push((pk, amount));
                }
                entries.sort_by_key(|(pk, _)| *pk);
                if entries.windows(2).any(|w| w[0].0 == w[1].0) {
                    return Err(MoldError::DuplicateEntry("coinbase.v0.pubkey"));
                }
                CoinbaseSplit::V0Entries(entries)
            }
        }
        pb_pub::coinbase_split::Version::V1(v1) => {
            if v1.entries.len() > MAX_COINBASE_ENTRIES {
                return Err(MoldError::TooManyEntries("coinbase.v1.entries"));
            }
            let mut entries = Vec::with_capacity(v1.entries.len());
            for e in v1.entries {
                let lh = e
                    .lock_hash
                    .ok_or(MoldError::MissingField("coinbase.v1.lock_hash"))?;
                let digest = mold_base58_hash_str(&lh.hash, "coinbase.v1.lock_hash")?;
                let amount = e
                    .amount
                    .ok_or(MoldError::MissingField("coinbase.v1.amount"))?
                    .value;
                entries.push((digest, amount));
            }
            entries.sort_by_key(|(h, _)| *h);
            if entries.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(MoldError::DuplicateEntry("coinbase.v1.lock_hash"));
            }
            CoinbaseSplit::V1(entries)
        }
    };

    let msg = d.msg.ok_or(MoldError::MissingField("block_details.msg"))?;
    if msg.raw.len() > MAX_PAGE_MSG_BYTES {
        return Err(MoldError::FieldTooLarge("block_details.msg.raw"));
    }
    if msg.decoded.len() > MAX_PAGE_MSG_BYTES {
        return Err(MoldError::FieldTooLarge("block_details.msg.decoded"));
    }

    Ok(BlockDetailsReply {
        details: BlockDetails {
            block_id,
            height: d.height,
            parent,
            pow_present: pow.present,
            timestamp: d.timestamp,
            epoch_counter: d.epoch_counter,
            target,
            accumulated_work,
            tx_ids,
            coinbase,
            msg_raw: msg.raw,
            version: d.version,
        },
        raw_page_bytes: d.raw_page_bytes,
    })
}

fn mold_tx_block(b: pb_pub::TransactionBlockData) -> Result<TxBlockRef, MoldError> {
    let block_id = mold_hash(b.block_id, "tx_block.block_id")?;
    let parent = mold_hash(b.parent, "tx_block.parent")?;
    if b.height > 0 && block_id == parent {
        return Err(MoldError::InvalidField("tx_block.parent"));
    }
    Ok(TxBlockRef {
        block_id,
        height: b.height,
        parent,
        timestamp: b.timestamp,
    })
}

fn mold_tx_details(d: pb_pub::TransactionDetails) -> Result<TxDetails, MoldError> {
    let tx_id = mold_base58_hash_str(&d.tx_id, "tx_details.tx_id")?;
    let block_id = mold_hash(d.block_id, "tx_details.block_id")?;
    let parent = mold_hash(d.parent, "tx_details.parent")?;
    if d.height > 0 && block_id == parent {
        return Err(MoldError::InvalidField("tx_details.parent"));
    }

    let total_output = match d
        .total_output_required
        .ok_or(MoldError::MissingField("tx_details.total_output"))?
    {
        pb_pub::transaction_details::TotalOutputRequired::TotalOutput(n) => n.value,
    };
    let fee = match d
        .fee_required
        .ok_or(MoldError::MissingField("tx_details.fee"))?
    {
        pb_pub::transaction_details::FeeRequired::Fee(n) => n.value,
    };

    if d.inputs.len() > MAX_TX_IO {
        return Err(MoldError::TooManyEntries("tx_details.inputs"));
    }
    if d.outputs.len() > MAX_TX_IO {
        return Err(MoldError::TooManyEntries("tx_details.outputs"));
    }

    let mut outputs = Vec::with_capacity(d.outputs.len());
    let mut output_sum = 0u64;
    for out in d.outputs {
        let target_digest = mold_base58_hash_str(&out.note_name_b58, "tx_output.note_name_b58")?;
        let amount = match out
            .amount_required
            .ok_or(MoldError::MissingField("tx_output.amount"))?
        {
            pb_pub::transaction_output::AmountRequired::Amount(n) => n.value,
        };
        if out.lock_summary.len() > MAX_LOCK_SUMMARY_BYTES {
            return Err(MoldError::FieldTooLarge("tx_output.lock_summary"));
        }
        output_sum = output_sum
            .checked_add(amount)
            .ok_or(MoldError::InconsistentField("tx_details.total_output"))?;
        outputs.push(TxOutput {
            target_digest,
            amount,
            lock_summary: out.lock_summary,
        });
    }
    if output_sum != total_output {
        return Err(MoldError::InconsistentField("tx_details.total_output"));
    }
    outputs.sort();

    let payload = match d.version {
        0 => {
            let total_input = d
                .total_input
                .ok_or(MoldError::MissingField("tx_details.v0.total_input"))?
                .value;
            let mut inputs = Vec::with_capacity(d.inputs.len());
            let mut input_sum = 0u64;
            for inp in d.inputs {
                let note_first_name =
                    mold_base58_hash_str(&inp.note_name_b58, "tx_input.v0.note_name_b58")?;
                let amount = inp
                    .amount
                    .ok_or(MoldError::MissingField("tx_input.v0.amount"))?
                    .value;
                let source_tx_id =
                    mold_base58_hash_str(&inp.source_tx_id, "tx_input.v0.source_tx_id")?;
                input_sum = input_sum
                    .checked_add(amount)
                    .ok_or(MoldError::InconsistentField("tx_details.v0.total_input"))?;
                inputs.push(TxInputV0 {
                    note_first_name,
                    amount,
                    source_tx_id,
                    coinbase: inp.coinbase,
                });
            }
            if input_sum != total_input {
                return Err(MoldError::InconsistentField("tx_details.v0.total_input"));
            }
            inputs.sort();
            TxDetailsPayload::V0 {
                total_input,
                inputs,
            }
        }
        1 => {
            if d.total_input.is_some() {
                return Err(MoldError::InconsistentField("tx_details.v1.total_input"));
            }
            let mut inputs = Vec::with_capacity(d.inputs.len());
            for inp in d.inputs {
                if inp.amount.is_some() || !inp.source_tx_id.is_empty() || inp.coinbase {
                    return Err(MoldError::InconsistentField("tx_input.v1"));
                }
                let note_first_name =
                    mold_base58_hash_str(&inp.note_name_b58, "tx_input.v1.note_name_b58")?;
                inputs.push(TxInputV1 { note_first_name });
            }
            inputs.sort();
            TxDetailsPayload::V1 { inputs }
        }
        _ => return Err(MoldError::InvalidField("tx.version")),
    };

    Ok(TxDetails {
        tx_id,
        block_id,
        parent,
        height: d.height,
        timestamp: d.timestamp,
        size_bytes: d.size_bytes,
        total_output,
        fee,
        outputs,
        payload,
    })
}

fn encode_hash_pb(d: Digest) -> pb_v1::Hash {
    let b = d.belts();
    pb_v1::Hash {
        belt_1: Some(pb_v1::Belt { value: b[0] }),
        belt_2: Some(pb_v1::Belt { value: b[1] }),
        belt_3: Some(pb_v1::Belt { value: b[2] }),
        belt_4: Some(pb_v1::Belt { value: b[3] }),
        belt_5: Some(pb_v1::Belt { value: b[4] }),
    }
}

fn encode_six_belt_pb(belts: [u64; 6]) -> pb_v1::SixBelt {
    pb_v1::SixBelt {
        belt_1: Some(pb_v1::Belt { value: belts[0] }),
        belt_2: Some(pb_v1::Belt { value: belts[1] }),
        belt_3: Some(pb_v1::Belt { value: belts[2] }),
        belt_4: Some(pb_v1::Belt { value: belts[3] }),
        belt_5: Some(pb_v1::Belt { value: belts[4] }),
        belt_6: Some(pb_v1::Belt { value: belts[5] }),
    }
}

fn encode_name_pb(name: NoteName) -> pb_v1::Name {
    pb_v1::Name {
        first: Some(encode_hash_pb(name.first)),
        last: Some(encode_hash_pb(name.last)),
    }
}

fn encode_timelock_abs_pb(t: TimeLockRangeAbsolute) -> pb_v1::TimeLockRangeAbsolute {
    pb_v1::TimeLockRangeAbsolute {
        min: t.min.map(|value| pb_v1::BlockHeight { value }),
        max: t.max.map(|value| pb_v1::BlockHeight { value }),
    }
}

fn encode_timelock_rel_pb(t: TimeLockRangeRelative) -> pb_v1::TimeLockRangeRelative {
    pb_v1::TimeLockRangeRelative {
        min: t.min.map(|value| pb_v1::BlockHeightDelta { value }),
        max: t.max.map(|value| pb_v1::BlockHeightDelta { value }),
    }
}

fn encode_timelock_intent_pb(intent: TimeLockIntent) -> pb_v1::TimeLockIntent {
    let value = match intent {
        TimeLockIntent::Absolute(a) => {
            pb_v1::time_lock_intent::Value::Absolute(encode_timelock_abs_pb(a))
        }
        TimeLockIntent::Relative(r) => {
            pb_v1::time_lock_intent::Value::Relative(encode_timelock_rel_pb(r))
        }
        TimeLockIntent::AbsoluteAndRelative { absolute, relative } => {
            pb_v1::time_lock_intent::Value::AbsoluteAndRelative(
                pb_v1::TimeLockRangeAbsoluteAndRelative {
                    absolute: Some(encode_timelock_abs_pb(absolute)),
                    relative: Some(encode_timelock_rel_pb(relative)),
                },
            )
        }
        TimeLockIntent::Neither => {
            pb_v1::time_lock_intent::Value::Neither(pb_v1::TimeLockRangeNeither {})
        }
    };
    pb_v1::TimeLockIntent { value: Some(value) }
}

fn validate_strict_single_varint_wrapper(
    bytes: &[u8],
    field: &'static str,
) -> Result<(), MoldError> {
    let mut pos = 0usize;
    let end = bytes.len();
    let mut seen_value = false;
    while pos < end {
        let tag = read_varint(bytes, &mut pos, end)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num != 1 || wire_type != 0 {
            return Err(MoldError::InvalidField(field));
        }
        if seen_value {
            return Err(MoldError::DuplicateEntry(field));
        }
        seen_value = true;
        let _ = read_varint(bytes, &mut pos, end)?;
    }
    Ok(())
}

fn validate_strict_hash_wire(bytes: &[u8], field: &'static str) -> Result<(), MoldError> {
    let mut pos = 0usize;
    let end = bytes.len();
    let mut seen = [false; 5];
    while pos < end {
        let tag = read_varint(bytes, &mut pos, end)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if !(1..=5).contains(&field_num) || wire_type != 2 {
            return Err(MoldError::InvalidField(field));
        }
        let idx = (field_num - 1) as usize;
        if seen[idx] {
            return Err(MoldError::DuplicateEntry(field));
        }
        seen[idx] = true;
        let raw_len = read_varint(bytes, &mut pos, end)?;
        let len = usize::try_from(raw_len).map_err(|_| MoldError::WireDecode)?;
        let child_end = pos
            .checked_add(len)
            .filter(|&p| p <= end)
            .ok_or(MoldError::WireDecode)?;
        validate_strict_single_varint_wrapper(&bytes[pos..child_end], field)?;
        pos = child_end;
    }
    if !seen.iter().all(|&s| s) {
        return Err(MoldError::MissingField(field));
    }
    Ok(())
}

/// Anti-smuggling top-level `RawTransaction` wire validator (`SEC-02`):
/// requires `version` (field 1) and `id` (field 2) to appear exactly once each with strict
/// wire types and zero unknown/duplicate fields inside `id` (`Hash` / `Belt`) or `version`,
/// preventing protobuf merge-semantics smuggling while preserving forward-compatible unknown
/// top-level fields verbatim.
fn validate_raw_tx_wire(bytes: &[u8]) -> Result<(), MoldError> {
    let mut pos = 0usize;
    let end = bytes.len();
    let mut version_count = 0usize;
    let mut id_count = 0usize;

    while pos < end {
        let tag = read_varint(bytes, &mut pos, end)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 {
            return Err(MoldError::WireDecode);
        }

        match (field_num, wire_type) {
            (1, 2) => {
                version_count += 1;
                if version_count > 1 {
                    return Err(MoldError::DuplicateEntry("raw_tx.version"));
                }
                let raw_len = read_varint(bytes, &mut pos, end)?;
                let len = usize::try_from(raw_len).map_err(|_| MoldError::WireDecode)?;
                let child_end = pos
                    .checked_add(len)
                    .filter(|&p| p <= end)
                    .ok_or(MoldError::WireDecode)?;
                validate_strict_single_varint_wrapper(&bytes[pos..child_end], "raw_tx.version")?;
                pos = child_end;
            }
            (1, _) => return Err(MoldError::WireDecode),
            (2, 2) => {
                id_count += 1;
                if id_count > 1 {
                    return Err(MoldError::DuplicateEntry("raw_tx.id"));
                }
                let raw_len = read_varint(bytes, &mut pos, end)?;
                let len = usize::try_from(raw_len).map_err(|_| MoldError::WireDecode)?;
                let child_end = pos
                    .checked_add(len)
                    .filter(|&p| p <= end)
                    .ok_or(MoldError::WireDecode)?;
                validate_strict_hash_wire(&bytes[pos..child_end], "raw_tx.id")?;
                pos = child_end;
            }
            (2, _) => return Err(MoldError::WireDecode),
            (3, 2) => {
                let raw_len = read_varint(bytes, &mut pos, end)?;
                let len = usize::try_from(raw_len).map_err(|_| MoldError::WireDecode)?;
                pos = pos
                    .checked_add(len)
                    .filter(|&p| p <= end)
                    .ok_or(MoldError::WireDecode)?;
            }
            (3, _) => return Err(MoldError::WireDecode),
            (_, 0) => {
                let _ = read_varint(bytes, &mut pos, end)?;
            }
            (_, 1) => {
                pos = pos
                    .checked_add(8)
                    .filter(|&p| p <= end)
                    .ok_or(MoldError::WireDecode)?;
            }
            (_, 5) => {
                pos = pos
                    .checked_add(4)
                    .filter(|&p| p <= end)
                    .ok_or(MoldError::WireDecode)?;
            }
            (_, 2) => {
                let raw_len = read_varint(bytes, &mut pos, end)?;
                let len = usize::try_from(raw_len).map_err(|_| MoldError::WireDecode)?;
                pos = pos
                    .checked_add(len)
                    .filter(|&p| p <= end)
                    .ok_or(MoldError::WireDecode)?;
            }
            _ => return Err(MoldError::WireDecode),
        }
    }

    if version_count != 1 {
        return Err(MoldError::MissingField("raw_tx.version"));
    }
    if id_count != 1 {
        return Err(MoldError::MissingField("raw_tx.id"));
    }
    Ok(())
}

pub(crate) fn encode_wallet_get_balance_request(
    selector: Identity,
    page_limit: u32,
    page_token: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, MoldError> {
    selector.validate()?;
    if page_token.len() > MAX_PAGE_TOKEN_BYTES {
        return Err(MoldError::FieldTooLarge("page.page_token"));
    }
    if usize::try_from(page_limit).map_or(true, |n| n > MAX_NOTES_PER_PAGE) {
        return Err(MoldError::InvalidField("page.client_page_items_limit"));
    }
    let pb_selector = match selector {
        Identity::FirstName(digest) => {
            pb_pub::wallet_get_balance_request::Selector::FirstName(pb_v1::Base58Hash {
                hash: digest.to_base58(),
            })
        }
        Identity::LegacyPubkey(pk) => {
            pb_pub::wallet_get_balance_request::Selector::Address(pb_v1::Base58Pubkey {
                key: pk.to_base58(),
            })
        }
    };
    let req = pb_pub::WalletGetBalanceRequest {
        selector: Some(pb_selector),
        page: Some(pb_v1::PageRequest {
            client_page_items_limit: page_limit,
            page_token: String::from(page_token),
            max_bytes,
        }),
    };
    Ok(req.encode_to_vec())
}

pub(crate) fn encode_wallet_send_transaction_request(
    tx_id: Digest,
    raw_tx_bytes: &[u8],
) -> Result<Vec<u8>, MoldError> {
    if raw_tx_bytes.is_empty() {
        return Err(MoldError::MissingField("raw_tx"));
    }
    if raw_tx_bytes.len() > MAX_RAW_TX_BYTES {
        return Err(MoldError::PayloadTooLarge);
    }
    prescan_wire(ProtoFrame::RawTransaction, raw_tx_bytes)?;
    validate_raw_tx_wire(raw_tx_bytes)?;

    let raw_tx = pb_v2::RawTransaction::decode(raw_tx_bytes).map_err(|_| MoldError::WireDecode)?;
    let version = raw_tx
        .version
        .ok_or(MoldError::MissingField("raw_tx.version"))?
        .value;
    if version > 1 {
        return Err(MoldError::InvalidField("raw_tx.version"));
    }
    if raw_tx.spends.is_empty() {
        return Err(MoldError::MissingField("raw_tx.spends"));
    }
    if raw_tx.spends.len() > MAX_TX_IO {
        return Err(MoldError::TooManyEntries("raw_tx.spends"));
    }
    let decoded_id = mold_hash(raw_tx.id, "raw_tx.id")?;
    if decoded_id != tx_id {
        return Err(MoldError::InconsistentField("raw_tx.id"));
    }

    let tx_id_bytes = encode_hash_pb(tx_id).encode_to_vec();
    let mut out = Vec::with_capacity(1 + 10 + tx_id_bytes.len() + 1 + 10 + raw_tx_bytes.len());
    // Field 1 (`common.v1.Hash tx_id = 1`), wire type 2 (length-delimited).
    out.push(0x0a);
    prost::encoding::encode_varint(tx_id_bytes.len() as u64, &mut out);
    out.extend_from_slice(&tx_id_bytes);
    // Field 2 (`common.v2.RawTransaction raw_tx = 2`), wire type 2 (verbatim, zero clone).
    out.push(0x12);
    prost::encoding::encode_varint(raw_tx_bytes.len() as u64, &mut out);
    out.extend_from_slice(raw_tx_bytes);
    Ok(out)
}

pub(crate) fn encode_transaction_accepted_request(tx_id: Digest) -> Vec<u8> {
    let req = pb_pub::TransactionAcceptedRequest {
        tx_id: Some(pb_v1::Base58Hash {
            hash: tx_id.to_base58(),
        }),
    };
    req.encode_to_vec()
}

pub(crate) fn encode_note_v2_proto(note: &Note) -> Result<Vec<u8>, MoldError> {
    let note_version = match &note.payload {
        NotePayload::V0 {
            lock,
            source,
            timelock,
        } => {
            if lock.schnorr_pubkeys.len() > MAX_LOCK_PUBKEYS {
                return Err(MoldError::TooManyEntries("note.v0.lock.schnorr_pubkeys"));
            }
            let req = usize::try_from(lock.keys_required)
                .map_err(|_| MoldError::InvalidField("note.v0.lock.keys_required"))?;
            if lock.keys_required == 0 || req > lock.schnorr_pubkeys.len() {
                return Err(MoldError::InvalidField("note.v0.lock.keys_required"));
            }
            let mut pb_pubkeys = Vec::with_capacity(lock.schnorr_pubkeys.len());
            let mut prev_pk: Option<SchnorrPubkey> = None;
            for &pk in &lock.schnorr_pubkeys {
                let validated = SchnorrPubkey::from_belts(pk.x, pk.y)?;
                if let Some(prev) = prev_pk {
                    if prev == validated {
                        return Err(MoldError::DuplicateEntry("note.v0.lock.schnorr_pubkeys"));
                    }
                    if prev > validated {
                        return Err(MoldError::InvalidField("note.v0.lock.schnorr_pubkeys"));
                    }
                }
                prev_pk = Some(validated);
                pb_pubkeys.push(pb_v1::SchnorrPubkey {
                    value: Some(pb_v1::CheetahPoint {
                        x: Some(encode_six_belt_pb(validated.x)),
                        y: Some(encode_six_belt_pb(validated.y)),
                        inf: false,
                    }),
                });
            }
            pb_v2::note::NoteVersion::Legacy(Box::new(pb_v1::Note {
                origin_page: Some(pb_v1::BlockHeight {
                    value: note.origin_page,
                }),
                timelock: timelock.map(encode_timelock_intent_pb),
                name: Some(encode_name_pb(note.name)),
                lock: Some(pb_v1::Lock {
                    keys_required: lock.keys_required,
                    schnorr_pubkeys: pb_pubkeys,
                }),
                source: Some(pb_v1::Source {
                    hash: Some(encode_hash_pb(source.hash)),
                    coinbase: source.coinbase,
                }),
                assets: Some(pb_v1::Nicks { value: note.assets }),
                version: Some(pb_v1::NoteVersion { value: 0 }),
            }))
        }
        NotePayload::V1 { note_data } => {
            if note_data.len() > MAX_NOTE_DATA_ENTRIES_PER_NOTE {
                return Err(MoldError::TooManyEntries("note.v1.note_data.entries"));
            }
            let mut pb_entries = Vec::with_capacity(note_data.len());
            let mut total_bytes = 0usize;
            let mut prev_key: Option<&str> = None;
            for entry in note_data {
                if entry.key.len() > MAX_NOTE_DATA_KEY_BYTES {
                    return Err(MoldError::FieldTooLarge("note_data.key"));
                }
                if entry.blob.len() > MAX_NOTE_DATA_BLOB_BYTES {
                    return Err(MoldError::FieldTooLarge("note_data.blob"));
                }
                total_bytes = total_bytes
                    .checked_add(entry.key.len())
                    .and_then(|n| n.checked_add(entry.blob.len()))
                    .ok_or(MoldError::FieldTooLarge("balance.note_data.bytes"))?;
                if total_bytes > MAX_TOTAL_NOTE_DATA_BYTES_PER_PAGE {
                    return Err(MoldError::FieldTooLarge("balance.note_data.bytes"));
                }
                if let Some(prev) = prev_key {
                    if prev == entry.key.as_str() {
                        return Err(MoldError::DuplicateEntry("note.v1.note_data.key"));
                    }
                    if prev > entry.key.as_str() {
                        return Err(MoldError::InvalidField("note.v1.note_data.key"));
                    }
                }
                prev_key = Some(entry.key.as_str());
                pb_entries.push(pb_v2::NoteDataEntry {
                    key: entry.key.clone(),
                    blob: entry.blob.clone(),
                });
            }
            pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
                version: Some(pb_v1::NoteVersion { value: 1 }),
                origin_page: Some(pb_v1::BlockHeight {
                    value: note.origin_page,
                }),
                name: Some(encode_name_pb(note.name)),
                note_data: Some(pb_v2::NoteData {
                    entries: pb_entries,
                }),
                assets: Some(pb_v1::Nicks { value: note.assets }),
            })
        }
    };

    let pb_note = pb_v2::Note {
        note_version: Some(note_version),
    };
    Ok(pb_note.encode_to_vec())
}
