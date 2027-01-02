//! Strict field-for-field domain -> wallet protobuf re-encoding vane (`TC-08`).
//!
//! Security & architecture invariants:
//! - Every gRPC response returned by `nocket serve` is constructed strictly from a quorum-verified
//!   `nocket-core` domain noun — zero raw-bytes passthrough from untrusted upstreams.
//! - Zero defaulted consensus fields and zero silently dropped fields: any unrepresentable or
//!   invariant-violating domain state fails closed with [`ReencodeError`].
//! - Every encoded response round-trips cleanly back through `nocket_core::rpc::decode_rpc_reply`.

use std::fmt;

use nocket_core::rpc::{
    BalanceSnapshot, BlockDetails, BlocksSnapshot, CoinbaseSplit, LegacyLock, Note, NoteName,
    NotePayload, SchnorrPubkey, TimeLockIntent, TimeLockRangeAbsolute, TimeLockRangeRelative,
    TxBlockRef, TxDetails, TxDetailsPayload, TxLookup,
};
use nocket_core::{BigNum, Digest};
use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
use nocket_proto::public::v2 as pb_pub;

/// Closed fail-closed error enum when a domain noun cannot be faithfully encoded into wallet proto.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReencodeError {
    InvalidLegacyLock,
    InvalidPubkeyBelt,
    InvalidBlockVersion(u32),
    TxCountOverflow,
    EmptyV0CoinbaseEntries,
    CoinbaseEntryCountOverflow,
    EmptyPageWithCursor,
}

impl fmt::Display for ReencodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLegacyLock => write!(f, "legacy v0 lock invariants violated"),
            Self::InvalidPubkeyBelt => write!(f, "Schnorr pubkey belt is out of Goldilocks field"),
            Self::InvalidBlockVersion(v) => write!(f, "unsupported block version: {v}"),
            Self::TxCountOverflow => write!(f, "block transaction count exceeds u32"),
            Self::EmptyV0CoinbaseEntries => {
                write!(f, "CoinbaseSplit::V0Entries must be non-empty")
            }
            Self::CoinbaseEntryCountOverflow => write!(f, "coinbase entry count exceeds u32"),
            Self::EmptyPageWithCursor => {
                write!(f, "empty page cannot carry a non-empty next_page_token")
            }
        }
    }
}

impl std::error::Error for ReencodeError {}

/// Encode a canonical 5-belt Tip5 [`Digest`] into `nockchain.common.v1.Hash`.
pub fn encode_hash(d: Digest) -> pb_v1::Hash {
    let b = d.belts();
    pb_v1::Hash {
        belt_1: Some(pb_v1::Belt { value: b[0] }),
        belt_2: Some(pb_v1::Belt { value: b[1] }),
        belt_3: Some(pb_v1::Belt { value: b[2] }),
        belt_4: Some(pb_v1::Belt { value: b[3] }),
        belt_5: Some(pb_v1::Belt { value: b[4] }),
    }
}

fn encode_six_belt(belts: [u64; 6]) -> pb_v1::SixBelt {
    pb_v1::SixBelt {
        belt_1: Some(pb_v1::Belt { value: belts[0] }),
        belt_2: Some(pb_v1::Belt { value: belts[1] }),
        belt_3: Some(pb_v1::Belt { value: belts[2] }),
        belt_4: Some(pb_v1::Belt { value: belts[3] }),
        belt_5: Some(pb_v1::Belt { value: belts[4] }),
        belt_6: Some(pb_v1::Belt { value: belts[5] }),
    }
}

/// Validate all 12 belts `< GOLDILOCKS_P` and encode [`SchnorrPubkey`] into `common.v1.SchnorrPubkey`.
pub fn encode_pubkey(pk: SchnorrPubkey) -> Result<pb_v1::SchnorrPubkey, ReencodeError> {
    let validated =
        SchnorrPubkey::from_belts(pk.x, pk.y).map_err(|_| ReencodeError::InvalidPubkeyBelt)?;
    Ok(pb_v1::SchnorrPubkey {
        value: Some(pb_v1::CheetahPoint {
            x: Some(encode_six_belt(validated.x)),
            y: Some(encode_six_belt(validated.y)),
            inf: false,
        }),
    })
}

fn encode_name(name: NoteName) -> pb_v1::Name {
    pb_v1::Name {
        first: Some(encode_hash(name.first)),
        last: Some(encode_hash(name.last)),
    }
}

fn encode_timelock_abs(t: TimeLockRangeAbsolute) -> pb_v1::TimeLockRangeAbsolute {
    pb_v1::TimeLockRangeAbsolute {
        min: t.min.map(|value| pb_v1::BlockHeight { value }),
        max: t.max.map(|value| pb_v1::BlockHeight { value }),
    }
}

fn encode_timelock_rel(t: TimeLockRangeRelative) -> pb_v1::TimeLockRangeRelative {
    pb_v1::TimeLockRangeRelative {
        min: t.min.map(|value| pb_v1::BlockHeightDelta { value }),
        max: t.max.map(|value| pb_v1::BlockHeightDelta { value }),
    }
}

fn encode_timelock_intent(intent: TimeLockIntent) -> pb_v1::TimeLockIntent {
    let value = match intent {
        TimeLockIntent::Absolute(a) => {
            pb_v1::time_lock_intent::Value::Absolute(encode_timelock_abs(a))
        }
        TimeLockIntent::Relative(r) => {
            pb_v1::time_lock_intent::Value::Relative(encode_timelock_rel(r))
        }
        TimeLockIntent::AbsoluteAndRelative { absolute, relative } => {
            pb_v1::time_lock_intent::Value::AbsoluteAndRelative(
                pb_v1::TimeLockRangeAbsoluteAndRelative {
                    absolute: Some(encode_timelock_abs(absolute)),
                    relative: Some(encode_timelock_rel(relative)),
                },
            )
        }
        TimeLockIntent::Neither => {
            pb_v1::time_lock_intent::Value::Neither(pb_v1::TimeLockRangeNeither {})
        }
    };
    pb_v1::TimeLockIntent { value: Some(value) }
}

fn encode_legacy_lock(lock: &LegacyLock) -> Result<pb_v1::Lock, ReencodeError> {
    if lock.keys_required == 0
        || lock.schnorr_pubkeys.is_empty()
        || usize::try_from(lock.keys_required).map_or(true, |req| req > lock.schnorr_pubkeys.len())
    {
        return Err(ReencodeError::InvalidLegacyLock);
    }
    let mut pubkeys = Vec::with_capacity(lock.schnorr_pubkeys.len());
    for &pk in &lock.schnorr_pubkeys {
        pubkeys.push(encode_pubkey(pk)?);
    }
    Ok(pb_v1::Lock {
        keys_required: lock.keys_required,
        schnorr_pubkeys: pubkeys,
    })
}

/// Encode a canonical [`BigNum`] into `nockchain.public.v2.BigNum`, matching upstream
/// `block_explorer.rs` (`raw_bytes` LE, exact decimal `display`, and `"0x0"` / `"0x<le_hex>"`).
pub fn encode_bignum(bn: &BigNum) -> pb_pub::BigNum {
    let le = bn.as_le_bytes();
    let is_zero = le.len() == 1 && le[0] == 0;
    let display = if is_zero {
        "0".to_owned()
    } else {
        // Repeated base-10 divmod over big-endian copy of the canonical little-endian bytes.
        let mut cur: Vec<u8> = le.iter().copied().rev().collect();
        let mut digits = Vec::new();
        while !cur.is_empty() {
            let mut rem = 0u16;
            let mut next = Vec::with_capacity(cur.len());
            for &b in &cur {
                let acc = (rem << 8) | u16::from(b);
                let q = (acc / 10) as u8;
                rem = acc % 10;
                if !next.is_empty() || q != 0 {
                    next.push(q);
                }
            }
            digits.push(b'0' + (rem as u8));
            cur = next;
        }
        let mut out = String::with_capacity(digits.len());
        for &ch in digits.iter().rev() {
            out.push(ch as char);
        }
        out
    };

    let hex = if is_zero {
        "0x0".to_owned()
    } else {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(2 + le.len() * 2);
        out.push_str("0x");
        for &b in le {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
        out
    };

    pb_pub::BigNum {
        display,
        raw_bytes: le.to_vec(),
        hex,
    }
}

/// Total projection of raw block page-message bytes onto `PageMsg.decoded`,
/// matching upstream `block_explorer.rs:3373-3379`.
pub fn valid_utf8_or_empty(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => String::new(),
    }
}

/// Encode a verified domain [`Note`] into `nockchain.common.v2.BalanceEntry`.
pub fn encode_note(note: &Note) -> Result<pb_v2::BalanceEntry, ReencodeError> {
    let pb_name = encode_name(note.name);
    let note_version = match &note.payload {
        NotePayload::V0 {
            lock,
            source,
            timelock,
        } => pb_v2::note::NoteVersion::Legacy(Box::new(pb_v1::Note {
            origin_page: Some(pb_v1::BlockHeight {
                value: note.origin_page,
            }),
            timelock: timelock.map(encode_timelock_intent),
            name: Some(pb_name),
            lock: Some(encode_legacy_lock(lock)?),
            source: Some(pb_v1::Source {
                hash: Some(encode_hash(source.hash)),
                coinbase: source.coinbase,
            }),
            assets: Some(pb_v1::Nicks { value: note.assets }),
            version: Some(pb_v1::NoteVersion { value: 0 }),
        })),
        NotePayload::V1 { note_data } => pb_v2::note::NoteVersion::V1(pb_v2::NoteV1 {
            version: Some(pb_v1::NoteVersion { value: 1 }),
            origin_page: Some(pb_v1::BlockHeight {
                value: note.origin_page,
            }),
            name: Some(pb_name),
            note_data: Some(pb_v2::NoteData {
                entries: note_data
                    .iter()
                    .map(|e| pb_v2::NoteDataEntry {
                        key: e.key.clone(),
                        blob: e.blob.clone(),
                    })
                    .collect(),
            }),
            assets: Some(pb_v1::Nicks { value: note.assets }),
        }),
    };

    Ok(pb_v2::BalanceEntry {
        name: Some(pb_name),
        note: Some(pb_v2::Note {
            note_version: Some(note_version),
        }),
    })
}

/// Encode a verified [`BalanceSnapshot`] and client cursor into `WalletGetBalanceResponse`.
pub fn encode_balance_response(
    snapshot: &BalanceSnapshot,
    next_page_token: String,
) -> Result<pb_pub::WalletGetBalanceResponse, ReencodeError> {
    if snapshot.notes.is_empty() && !next_page_token.is_empty() {
        return Err(ReencodeError::EmptyPageWithCursor);
    }
    let mut notes = Vec::with_capacity(snapshot.notes.len());
    for note in &snapshot.notes {
        notes.push(encode_note(note)?);
    }
    Ok(pb_pub::WalletGetBalanceResponse {
        result: Some(pb_pub::wallet_get_balance_response::Result::Balance(
            pb_v2::Balance {
                notes,
                height: Some(pb_v1::BlockHeight {
                    value: snapshot.height,
                }),
                block_id: Some(encode_hash(snapshot.block_id)),
                page: Some(pb_v1::PageResponse { next_page_token }),
            },
        )),
    })
}

/// Encode a verified [`BlocksSnapshot`] and client cursor into `GetBlocksResponse`.
pub fn encode_blocks_response(
    snapshot: &BlocksSnapshot,
    next_page_token: String,
) -> Result<pb_pub::GetBlocksResponse, ReencodeError> {
    if snapshot.blocks.is_empty() && !next_page_token.is_empty() {
        return Err(ReencodeError::EmptyPageWithCursor);
    }
    let blocks = snapshot
        .blocks
        .iter()
        .map(|b| pb_pub::BlockEntry {
            block_id: Some(encode_hash(b.block_id)),
            height: b.height,
            parent: Some(encode_hash(b.parent)),
            timestamp: b.timestamp,
            tx_ids: b
                .tx_ids
                .iter()
                .map(|id| pb_v1::Base58Hash {
                    hash: id.to_base58(),
                })
                .collect(),
        })
        .collect();
    Ok(pb_pub::GetBlocksResponse {
        result: Some(pb_pub::get_blocks_response::Result::Blocks(
            pb_pub::BlocksData {
                blocks,
                current_height: snapshot.current_height,
                page: Some(pb_v1::PageResponse { next_page_token }),
            },
        )),
    })
}

/// Encode verified [`BlockDetails`] (plus optional consensus-agreed `raw_page_bytes`) into
/// `GetBlockDetailsResponse`.
pub fn encode_block_details_response(
    details: &BlockDetails,
    raw_page_bytes: Option<u64>,
) -> Result<pb_pub::GetBlockDetailsResponse, ReencodeError> {
    if details.version > 1 {
        return Err(ReencodeError::InvalidBlockVersion(details.version));
    }
    let tx_count =
        u32::try_from(details.tx_ids.len()).map_err(|_| ReencodeError::TxCountOverflow)?;

    let coinbase_version = match &details.coinbase {
        CoinbaseSplit::V0Entries(entries) => {
            if entries.is_empty() {
                return Err(ReencodeError::EmptyV0CoinbaseEntries);
            }
            let entry_count = u32::try_from(entries.len())
                .map_err(|_| ReencodeError::CoinbaseEntryCountOverflow)?;
            let mut pb_entries = Vec::with_capacity(entries.len());
            for &(pk, amount) in entries {
                let validated = SchnorrPubkey::from_belts(pk.x, pk.y)
                    .map_err(|_| ReencodeError::InvalidPubkeyBelt)?;
                pb_entries.push(pb_pub::CoinbaseSplitV0Entry {
                    pubkey: Some(pb_v1::Base58Pubkey {
                        key: validated.to_base58(),
                    }),
                    amount: Some(pb_v1::Nicks { value: amount }),
                });
            }
            pb_pub::coinbase_split::Version::V0(pb_pub::CoinbaseSplitV0 {
                entries: pb_entries,
                entry_count,
                note: String::new(),
            })
        }
        CoinbaseSplit::V0Summary { entry_count, note } => {
            pb_pub::coinbase_split::Version::V0(pb_pub::CoinbaseSplitV0 {
                entries: Vec::new(),
                entry_count: *entry_count,
                note: note.clone(),
            })
        }
        CoinbaseSplit::V1(entries) => {
            pb_pub::coinbase_split::Version::V1(pb_pub::CoinbaseSplitV1 {
                entries: entries
                    .iter()
                    .map(|&(lock_hash, amount)| pb_pub::CoinbaseSplitV1Entry {
                        lock_hash: Some(pb_v1::Base58Hash {
                            hash: lock_hash.to_base58(),
                        }),
                        amount: Some(pb_v1::Nicks { value: amount }),
                    })
                    .collect(),
            })
        }
    };

    let pb_details = pb_pub::BlockDetails {
        block_id: Some(encode_hash(details.block_id)),
        height: details.height,
        parent: Some(encode_hash(details.parent)),
        pow: Some(pb_pub::ProofOfWork {
            present: details.pow_present,
            raw_proof: None,
        }),
        timestamp: details.timestamp,
        epoch_counter: details.epoch_counter,
        target: Some(encode_bignum(details.target.as_bignum())),
        accumulated_work: Some(encode_bignum(details.accumulated_work.as_bignum())),
        tx_ids: details
            .tx_ids
            .iter()
            .map(|id| pb_v1::Base58Hash {
                hash: id.to_base58(),
            })
            .collect(),
        coinbase: Some(pb_pub::CoinbaseSplit {
            version: Some(coinbase_version),
        }),
        msg: Some(pb_pub::PageMsg {
            raw: details.msg_raw.clone(),
            decoded: valid_utf8_or_empty(&details.msg_raw),
        }),
        tx_count,
        has_pow: details.pow_present,
        version: details.version,
        raw_page_bytes,
    };

    Ok(pb_pub::GetBlockDetailsResponse {
        result: Some(pb_pub::get_block_details_response::Result::Details(
            pb_details,
        )),
    })
}

/// Encode a verified [`TxLookup<TxBlockRef>`] into `GetTransactionBlockResponse`.
pub fn encode_tx_block_response(
    lookup: &TxLookup<TxBlockRef>,
) -> pb_pub::GetTransactionBlockResponse {
    let result = match lookup {
        TxLookup::Pending => {
            pb_pub::get_transaction_block_response::Result::Pending(pb_pub::TransactionPending {})
        }
        TxLookup::Confirmed(b) => {
            pb_pub::get_transaction_block_response::Result::Block(pb_pub::TransactionBlockData {
                block_id: Some(encode_hash(b.block_id)),
                height: b.height,
                parent: Some(encode_hash(b.parent)),
                timestamp: b.timestamp,
            })
        }
    };
    pb_pub::GetTransactionBlockResponse {
        result: Some(result),
    }
}

/// Encode a verified [`TxLookup<TxDetails>`] into `GetTransactionDetailsResponse`.
pub fn encode_tx_details_response(
    lookup: &TxLookup<TxDetails>,
) -> Result<pb_pub::GetTransactionDetailsResponse, ReencodeError> {
    let result = match lookup {
        TxLookup::Pending => {
            pb_pub::get_transaction_details_response::Result::Pending(pb_pub::TransactionPending {})
        }
        TxLookup::Confirmed(tx) => {
            let (version, total_input, inputs) = match &tx.payload {
                TxDetailsPayload::V0 {
                    total_input,
                    inputs,
                } => (
                    0u64,
                    Some(pb_v1::Nicks {
                        value: *total_input,
                    }),
                    inputs
                        .iter()
                        .map(|inp| pb_pub::TransactionInput {
                            note_name_b58: inp.note_first_name.to_base58(),
                            amount: Some(pb_v1::Nicks { value: inp.amount }),
                            source_tx_id: inp.source_tx_id.to_base58(),
                            coinbase: inp.coinbase,
                        })
                        .collect(),
                ),
                // Shared wallet proto skin for v1 inputs (`wire.rs:1022-1035`).
                TxDetailsPayload::V1 { inputs } => (
                    1u64,
                    None,
                    inputs
                        .iter()
                        .map(|inp| pb_pub::TransactionInput {
                            note_name_b58: inp.note_first_name.to_base58(),
                            amount: None,
                            source_tx_id: String::new(),
                            coinbase: false,
                        })
                        .collect(),
                ),
            };

            let outputs = tx
                .outputs
                .iter()
                .map(|o| pb_pub::TransactionOutput {
                    note_name_b58: o.target_digest.to_base58(),
                    amount_required: Some(pb_pub::transaction_output::AmountRequired::Amount(
                        pb_v1::Nicks { value: o.amount },
                    )),
                    lock_summary: o.lock_summary.clone(),
                })
                .collect();

            pb_pub::get_transaction_details_response::Result::Details(pb_pub::TransactionDetails {
                tx_id: tx.tx_id.to_base58(),
                block_id: Some(encode_hash(tx.block_id)),
                height: tx.height,
                timestamp: tx.timestamp,
                version,
                size_bytes: tx.size_bytes,
                total_input,
                total_output_required: Some(
                    pb_pub::transaction_details::TotalOutputRequired::TotalOutput(pb_v1::Nicks {
                        value: tx.total_output,
                    }),
                ),
                fee_required: Some(pb_pub::transaction_details::FeeRequired::Fee(
                    pb_v1::Nicks { value: tx.fee },
                )),
                inputs,
                outputs,
                parent: Some(encode_hash(tx.parent)),
            })
        }
    };

    Ok(pb_pub::GetTransactionDetailsResponse {
        result: Some(result),
    })
}

/// Encode a quorum-verified `TransactionAccepted` boolean.
pub fn encode_tx_accepted_response(accepted: bool) -> pb_pub::TransactionAcceptedResponse {
    pb_pub::TransactionAcceptedResponse {
        result: Some(pb_pub::transaction_accepted_response::Result::Accepted(
            accepted,
        )),
    }
}

/// Encode a quorum-acknowledged `WalletSendTransactionResponse`.
pub fn encode_send_tx_ack() -> pb_pub::WalletSendTransactionResponse {
    pb_pub::WalletSendTransactionResponse {
        result: Some(pb_pub::wallet_send_transaction_response::Result::Ack(
            pb_v1::Acknowledged {},
        )),
    }
}

#[cfg(test)]
mod tests {
    use nocket_core::rpc::{
        decode_rpc_reply, BlockDetailsReply, BlockSummary, NoteDataEntry, NoteSource, RpcKind,
        RpcReply, TxInputV0, TxInputV1, TxOutput,
    };
    use nocket_core::{Target, Work};
    use prost::Message as _;

    use super::*;

    fn must<T, E: fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    fn d(seed: u64) -> Digest {
        must(
            Digest::from_belts([seed, seed + 1, seed + 2, seed + 3, seed + 4]),
            "valid digest",
        )
    }

    fn pk(seed: u64) -> SchnorrPubkey {
        must(
            SchnorrPubkey::from_belts(
                [seed, seed + 1, seed + 2, seed + 3, seed + 4, seed + 5],
                [
                    seed + 10,
                    seed + 11,
                    seed + 12,
                    seed + 13,
                    seed + 14,
                    seed + 15,
                ],
            ),
            "valid pubkey",
        )
    }

    fn bn(bytes: &[u8]) -> BigNum {
        must(BigNum::from_le_bytes(bytes), "valid BigNum")
    }

    fn sample_balance() -> BalanceSnapshot {
        let mut pks = vec![pk(100), pk(200)];
        pks.sort();
        let mut notes = vec![
            Note {
                origin_page: 100,
                name: NoteName {
                    first: d(1),
                    last: d(2),
                },
                assets: 50_000,
                payload: NotePayload::V0 {
                    lock: LegacyLock {
                        keys_required: 1,
                        schnorr_pubkeys: pks.clone(),
                    },
                    source: NoteSource {
                        hash: d(3),
                        coinbase: true,
                    },
                    timelock: Some(TimeLockIntent::Absolute(TimeLockRangeAbsolute {
                        min: Some(10),
                        max: Some(200),
                    })),
                },
            },
            Note {
                origin_page: 101,
                name: NoteName {
                    first: d(4),
                    last: d(5),
                },
                assets: 60_000,
                payload: NotePayload::V0 {
                    lock: LegacyLock {
                        keys_required: 2,
                        schnorr_pubkeys: pks.clone(),
                    },
                    source: NoteSource {
                        hash: d(6),
                        coinbase: false,
                    },
                    timelock: Some(TimeLockIntent::Relative(TimeLockRangeRelative {
                        min: Some(5),
                        max: None,
                    })),
                },
            },
            Note {
                origin_page: 102,
                name: NoteName {
                    first: d(7),
                    last: d(8),
                },
                assets: 70_000,
                payload: NotePayload::V0 {
                    lock: LegacyLock {
                        keys_required: 1,
                        schnorr_pubkeys: pks.clone(),
                    },
                    source: NoteSource {
                        hash: d(9),
                        coinbase: false,
                    },
                    timelock: Some(TimeLockIntent::AbsoluteAndRelative {
                        absolute: TimeLockRangeAbsolute {
                            min: Some(1),
                            max: Some(999),
                        },
                        relative: TimeLockRangeRelative {
                            min: None,
                            max: Some(50),
                        },
                    }),
                },
            },
            Note {
                origin_page: 103,
                name: NoteName {
                    first: d(10),
                    last: d(11),
                },
                assets: 80_000,
                payload: NotePayload::V0 {
                    lock: LegacyLock {
                        keys_required: 1,
                        schnorr_pubkeys: pks,
                    },
                    source: NoteSource {
                        hash: d(12),
                        coinbase: false,
                    },
                    timelock: Some(TimeLockIntent::Neither),
                },
            },
            Note {
                origin_page: 200,
                name: NoteName {
                    first: d(20),
                    last: d(21),
                },
                assets: 90_000,
                payload: NotePayload::V1 {
                    note_data: vec![
                        NoteDataEntry {
                            key: "alpha".to_owned(),
                            blob: vec![0x01, 0x02],
                        },
                        NoteDataEntry {
                            key: "beta".to_owned(),
                            blob: vec![0xff],
                        },
                    ],
                },
            },
        ];
        notes.sort_by_key(|n| n.name);
        BalanceSnapshot {
            height: 205_500,
            block_id: d(500),
            notes,
        }
    }

    fn sample_blocks() -> BlocksSnapshot {
        let mut tx_ids = vec![d(900), d(901)];
        tx_ids.sort();
        BlocksSnapshot {
            current_height: 205_500,
            blocks: vec![
                BlockSummary {
                    block_id: d(500),
                    height: 205_500,
                    parent: d(499),
                    timestamp: 1_750_000_000,
                    tx_ids,
                },
                BlockSummary {
                    block_id: d(499),
                    height: 205_499,
                    parent: d(498),
                    timestamp: 1_749_999_900,
                    tx_ids: Vec::new(),
                },
            ],
        }
    }

    fn sample_block_details(coinbase: CoinbaseSplit) -> BlockDetails {
        let mut tx_ids = vec![d(900)];
        tx_ids.sort();
        BlockDetails {
            block_id: d(500),
            height: 205_500,
            parent: d(499),
            pow_present: true,
            timestamp: 1_750_000_000,
            epoch_counter: 42,
            target: Target::new(bn(&[0x34, 0x12])),
            accumulated_work: Work::new(bn(&[0x00])),
            tx_ids,
            coinbase,
            msg_raw: b"nockchain-test".to_vec(),
            version: 1,
        }
    }

    fn sample_tx_v0() -> TxDetails {
        let mut inputs = vec![TxInputV0 {
            note_first_name: d(10),
            amount: 100_000,
            source_tx_id: d(800),
            coinbase: true,
        }];
        inputs.sort();
        let mut outputs = vec![TxOutput {
            target_digest: d(30),
            amount: 99_000,
            lock_summary: "pkh(1/1)".to_owned(),
        }];
        outputs.sort();
        TxDetails {
            tx_id: d(900),
            block_id: d(500),
            parent: d(499),
            height: 205_500,
            timestamp: 1_750_000_000,
            size_bytes: 512,
            total_output: 99_000,
            fee: 1_000,
            outputs,
            payload: TxDetailsPayload::V0 {
                total_input: 100_000,
                inputs,
            },
        }
    }

    fn sample_tx_v1() -> TxDetails {
        let mut inputs = vec![TxInputV1 {
            note_first_name: d(15),
        }];
        inputs.sort();
        let mut outputs = vec![TxOutput {
            target_digest: d(35),
            amount: 65_536,
            lock_summary: "v1-lock".to_owned(),
        }];
        outputs.sort();
        TxDetails {
            tx_id: d(901),
            block_id: d(500),
            parent: d(499),
            height: 205_500,
            timestamp: 1_750_000_000,
            size_bytes: 777,
            total_output: 65_536,
            fee: 2_000,
            outputs,
            payload: TxDetailsPayload::V1 { inputs },
        }
    }

    #[test]
    fn all_seven_rpc_responses_roundtrip_through_core_wire_mold() {
        // 1. WalletGetBalance (v0 all 4 timelock variants + v1)
        let bal = sample_balance();
        let pb_bal = must(
            encode_balance_response(&bal, "nkt1:0000000000000001:7".to_owned()),
            "encode balance",
        );
        let dec_bal = must(
            decode_rpc_reply(RpcKind::WalletGetBalance, &pb_bal.encode_to_vec()),
            "decode balance",
        );
        match dec_bal {
            RpcReply::Balance(Ok(r)) => {
                assert_eq!(r.snapshot, bal);
                assert_eq!(r.next_page_token, "nkt1:0000000000000001:7");
            }
            other => panic!("unexpected reply: {other:?}"),
        }

        // 2. GetBlocks
        let blks = sample_blocks();
        let pb_blks = must(
            encode_blocks_response(&blks, String::new()),
            "encode blocks",
        );
        let dec_blks = must(
            decode_rpc_reply(RpcKind::GetBlocks, &pb_blks.encode_to_vec()),
            "decode blocks",
        );
        match dec_blks {
            RpcReply::Blocks(Ok(r)) => {
                assert_eq!(r.page, blks);
                assert!(r.next_page_token.is_empty());
            }
            other => panic!("unexpected reply: {other:?}"),
        }

        // 3. GetBlockDetails (V1, V0Entries, V0Summary, plus zero & multi-limb BigNum)
        let mut v0_entries = vec![(pk(50), 1_000), (pk(60), 2_000)];
        v0_entries.sort_by_key(|(k, _)| *k);
        let mut v1_entries = vec![(d(70), 3_000), (d(71), 4_000)];
        v1_entries.sort_by_key(|(k, _)| *k);
        for (cb, raw_bytes) in [
            (CoinbaseSplit::V1(v1_entries), Some(147_408)),
            (CoinbaseSplit::V0Entries(v0_entries), None),
            (
                CoinbaseSplit::V0Summary {
                    entry_count: 3,
                    note: "summary".to_owned(),
                },
                Some(8_192),
            ),
        ] {
            let det = sample_block_details(cb);
            let pb_det = must(
                encode_block_details_response(&det, raw_bytes),
                "encode block details",
            );
            let dec_det = must(
                decode_rpc_reply(RpcKind::GetBlockDetails, &pb_det.encode_to_vec()),
                "decode block details",
            );
            assert_eq!(
                dec_det,
                RpcReply::BlockDetails(Ok(BlockDetailsReply {
                    details: det,
                    raw_page_bytes: raw_bytes,
                }))
            );
        }

        // Verify BigNum formatting matches upstream block_explorer.rs
        let bn_zero = encode_bignum(&bn(&[0]));
        assert_eq!(bn_zero.display, "0");
        assert_eq!(bn_zero.hex, "0x0");
        let bn_val = encode_bignum(&bn(&[0x34, 0x12]));
        assert_eq!(bn_val.display, "4660");
        assert_eq!(bn_val.hex, "0x3412");

        // 4. GetTransactionBlock (Confirmed + Pending)
        let confirmed_blk = TxLookup::Confirmed(TxBlockRef {
            block_id: d(500),
            height: 205_500,
            parent: d(499),
            timestamp: 1_750_000_000,
        });
        for lookup in [confirmed_blk, TxLookup::Pending] {
            let pb = encode_tx_block_response(&lookup);
            let dec = must(
                decode_rpc_reply(RpcKind::GetTransactionBlock, &pb.encode_to_vec()),
                "decode tx block",
            );
            assert_eq!(dec, RpcReply::TransactionBlock(Ok(lookup)));
        }

        // 5. GetTransactionDetails (V0, V1, Pending)
        for lookup in [
            TxLookup::Confirmed(sample_tx_v0()),
            TxLookup::Confirmed(sample_tx_v1()),
            TxLookup::Pending,
        ] {
            let pb = must(encode_tx_details_response(&lookup), "encode tx details");
            let dec = must(
                decode_rpc_reply(RpcKind::GetTransactionDetails, &pb.encode_to_vec()),
                "decode tx details",
            );
            assert_eq!(dec, RpcReply::TransactionDetails(Ok(lookup)));
        }

        // 6. TransactionAccepted
        for accepted in [true, false] {
            let pb = encode_tx_accepted_response(accepted);
            let dec = must(
                decode_rpc_reply(RpcKind::TransactionAccepted, &pb.encode_to_vec()),
                "decode tx accepted",
            );
            assert_eq!(dec, RpcReply::TransactionAccepted(Ok(accepted)));
        }

        // 7. WalletSendTransaction Ack
        let pb_ack = encode_send_tx_ack();
        let dec_ack = must(
            decode_rpc_reply(RpcKind::WalletSendTransaction, &pb_ack.encode_to_vec()),
            "decode send tx ack",
        );
        assert_eq!(dec_ack, RpcReply::SendTransaction(Ok(())));
    }

    #[test]
    fn mutating_any_individual_domain_field_changes_reencoded_protobuf() {
        // BalanceSnapshot mutations
        let base_bal = sample_balance();
        let base_bytes = must(
            encode_balance_response(&base_bal, String::new()),
            "base bal",
        )
        .encode_to_vec();

        let mut b = base_bal.clone();
        b.height += 1;
        assert_ne!(
            must(encode_balance_response(&b, String::new()), "h").encode_to_vec(),
            base_bytes
        );

        let mut b = base_bal.clone();
        b.block_id = d(501);
        assert_ne!(
            must(encode_balance_response(&b, String::new()), "bid").encode_to_vec(),
            base_bytes
        );

        let mut b = base_bal.clone();
        b.notes[0].origin_page += 1;
        assert_ne!(
            must(encode_balance_response(&b, String::new()), "origin").encode_to_vec(),
            base_bytes
        );

        let mut b = base_bal.clone();
        b.notes[0].name.last = d(999);
        assert_ne!(
            must(encode_balance_response(&b, String::new()), "name").encode_to_vec(),
            base_bytes
        );

        let mut b = base_bal.clone();
        b.notes[0].assets += 1;
        assert_ne!(
            must(encode_balance_response(&b, String::new()), "assets").encode_to_vec(),
            base_bytes
        );

        // Mutate v0 lock, source, timelock, and v1 note_data
        for idx in 0..base_bal.notes.len() {
            match &base_bal.notes[idx].payload {
                NotePayload::V0 { .. } => {
                    let mut b = base_bal.clone();
                    if let NotePayload::V0 { source, .. } = &mut b.notes[idx].payload {
                        source.coinbase = !source.coinbase;
                    }
                    assert_ne!(
                        must(encode_balance_response(&b, String::new()), "v0 src").encode_to_vec(),
                        base_bytes
                    );
                    let mut b = base_bal.clone();
                    if let NotePayload::V0 { timelock, .. } = &mut b.notes[idx].payload {
                        *timelock = None;
                    }
                    assert_ne!(
                        must(encode_balance_response(&b, String::new()), "v0 tl").encode_to_vec(),
                        base_bytes
                    );
                }
                NotePayload::V1 { .. } => {
                    let mut b = base_bal.clone();
                    if let NotePayload::V1 { note_data } = &mut b.notes[idx].payload {
                        note_data[0].blob.push(0x42);
                    }
                    assert_ne!(
                        must(encode_balance_response(&b, String::new()), "v1 nd").encode_to_vec(),
                        base_bytes
                    );
                }
            }
        }

        // BlocksSnapshot mutations
        let base_blks = sample_blocks();
        let base_blks_bytes = must(
            encode_blocks_response(&base_blks, String::new()),
            "base blks",
        )
        .encode_to_vec();
        let mut m = base_blks.clone();
        m.current_height += 1;
        assert_ne!(
            must(encode_blocks_response(&m, String::new()), "ch").encode_to_vec(),
            base_blks_bytes
        );
        let mut m = base_blks.clone();
        m.blocks[0].timestamp += 1;
        assert_ne!(
            must(encode_blocks_response(&m, String::new()), "ts").encode_to_vec(),
            base_blks_bytes
        );

        // BlockDetails mutations
        let base_det = sample_block_details(CoinbaseSplit::V1(vec![(d(70), 3_000)]));
        let base_det_bytes = must(
            encode_block_details_response(&base_det, Some(100)),
            "base det",
        )
        .encode_to_vec();

        let mut m = base_det.clone();
        m.pow_present = false;
        assert_ne!(
            must(encode_block_details_response(&m, Some(100)), "pow").encode_to_vec(),
            base_det_bytes
        );
        let mut m = base_det.clone();
        m.target = Target::new(bn(&[0x35, 0x12]));
        assert_ne!(
            must(encode_block_details_response(&m, Some(100)), "target").encode_to_vec(),
            base_det_bytes
        );
        let mut m = base_det.clone();
        m.accumulated_work = Work::new(bn(&[0x01]));
        assert_ne!(
            must(encode_block_details_response(&m, Some(100)), "work").encode_to_vec(),
            base_det_bytes
        );
        let mut m = base_det.clone();
        m.msg_raw.push(b'!');
        assert_ne!(
            must(encode_block_details_response(&m, Some(100)), "msg").encode_to_vec(),
            base_det_bytes
        );
        assert_ne!(
            must(
                encode_block_details_response(&base_det, Some(101)),
                "raw_len"
            )
            .encode_to_vec(),
            base_det_bytes
        );

        // TxBlockRef mutations
        let base_tbr = TxLookup::Confirmed(TxBlockRef {
            block_id: d(500),
            height: 205_500,
            parent: d(499),
            timestamp: 100,
        });
        let base_tbr_bytes = encode_tx_block_response(&base_tbr).encode_to_vec();
        let mod_tbr = TxLookup::Confirmed(TxBlockRef {
            block_id: d(500),
            height: 205_501,
            parent: d(499),
            timestamp: 100,
        });
        assert_ne!(
            encode_tx_block_response(&mod_tbr).encode_to_vec(),
            base_tbr_bytes
        );

        // TxDetails mutations
        let base_tx = sample_tx_v0();
        let base_tx_bytes = must(
            encode_tx_details_response(&TxLookup::Confirmed(base_tx.clone())),
            "base tx",
        )
        .encode_to_vec();
        let mut m = base_tx.clone();
        m.fee += 1;
        assert_ne!(
            must(encode_tx_details_response(&TxLookup::Confirmed(m)), "fee").encode_to_vec(),
            base_tx_bytes
        );
        let mut m = base_tx.clone();
        m.total_output += 1;
        assert_ne!(
            must(encode_tx_details_response(&TxLookup::Confirmed(m)), "out").encode_to_vec(),
            base_tx_bytes
        );
        let mut m = base_tx.clone();
        m.outputs[0].lock_summary.push('x');
        assert_ne!(
            must(encode_tx_details_response(&TxLookup::Confirmed(m)), "lock").encode_to_vec(),
            base_tx_bytes
        );
        let mut m = base_tx;
        if let TxDetailsPayload::V0 { inputs, .. } = &mut m.payload {
            inputs[0].coinbase = !inputs[0].coinbase;
        }
        assert_ne!(
            must(encode_tx_details_response(&TxLookup::Confirmed(m)), "inp").encode_to_vec(),
            base_tx_bytes
        );
    }

    #[test]
    fn reencode_fails_closed_on_unrepresentable_domain_states() {
        let mut bad_ver = sample_block_details(CoinbaseSplit::V1(vec![]));
        bad_ver.version = 2;
        assert_eq!(
            encode_block_details_response(&bad_ver, None),
            Err(ReencodeError::InvalidBlockVersion(2))
        );

        let empty_v0_cb = sample_block_details(CoinbaseSplit::V0Entries(Vec::new()));
        assert_eq!(
            encode_block_details_response(&empty_v0_cb, None),
            Err(ReencodeError::EmptyV0CoinbaseEntries)
        );

        let empty_bal = BalanceSnapshot {
            height: 10,
            block_id: d(1),
            notes: Vec::new(),
        };
        assert_eq!(
            encode_balance_response(&empty_bal, "cursor".to_owned()),
            Err(ReencodeError::EmptyPageWithCursor)
        );

        let empty_blks = BlocksSnapshot {
            current_height: 10,
            blocks: Vec::new(),
        };
        assert_eq!(
            encode_blocks_response(&empty_blks, "cursor".to_owned()),
            Err(ReencodeError::EmptyPageWithCursor)
        );

        let bad_lock_note = Note {
            origin_page: 1,
            name: NoteName {
                first: d(1),
                last: d(2),
            },
            assets: 10,
            payload: NotePayload::V0 {
                lock: LegacyLock {
                    keys_required: 0,
                    schnorr_pubkeys: vec![pk(1)],
                },
                source: NoteSource {
                    hash: d(3),
                    coinbase: false,
                },
                timelock: None,
            },
        };
        assert_eq!(
            encode_note(&bad_lock_note),
            Err(ReencodeError::InvalidLegacyLock)
        );

        let bad_belt_pk = SchnorrPubkey {
            x: [u64::MAX, 0, 0, 0, 0, 0],
            y: [0; 6],
        };
        assert_eq!(
            encode_pubkey(bad_belt_pk),
            Err(ReencodeError::InvalidPubkeyBelt)
        );
    }
}
