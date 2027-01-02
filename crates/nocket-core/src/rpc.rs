//! Public domain nouns for the 7 allowlisted `nockchain.public.v2` RPCs and wire mold entrypoint.
//!
//! Workspace Laws:
//! - Operator-local metadata (`next_page_token`, `raw_page_bytes`) lives ONLY on reply envelopes
//!   ([`BalanceReply`], [`BlocksReply`], [`BlockDetailsReply`]), NEVER on consensus nouns.
//!   Therefore `Eq` on every consensus noun IS consensus equality.
//! - `prost` and `nocket_proto` types never appear in this module's public surface.
//! - [`SchnorrPubkey`] is the single pubkey noun across both v0 notes and v0 coinbase splits.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use nocket_pow::{Digest, Target, Work};

/// Goldilocks field prime `P = 2^64 - 2^32 + 1`.
pub(crate) const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const PUBKEY_BYTES: usize = 97;
const MAX_PUBKEY_BASE58_LEN: usize = 133;
const PUBKEY_FORMAT_PREFIX: u8 = 0x01;

/// Canonical base-unit divisor (`1 NOCK = 65_536 nicks`, matching upstream `nockchain-wallet`).
pub const NICKS_PER_NOCK: u64 = 1 << 16;

/// Maximum raw protobuf response payload bytes accepted before decode (4 MiB).
pub const MAX_RPC_REPLY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw transaction payload bytes accepted on broadcast/request encode (1 MiB).
pub const MAX_RAW_TX_BYTES: usize = 1024 * 1024;
/// Maximum protobuf message nesting depth enforced by the pre-decode scanner.
pub const MAX_WIRE_DEPTH: usize = 32;
/// Maximum total protobuf wire fields/tags across one response tree before prost allocates.
pub const MAX_WIRE_FIELDS: usize = 350_000;

/// Maximum notes per `WalletGetBalance` page.
pub const MAX_NOTES_PER_PAGE: usize = 2_000;
/// Maximum `WalletGetBalance` pages fetched in one balance query session.
pub const MAX_BALANCE_PAGES: usize = 64;
/// Maximum cumulative notes accumulated across all pages of one balance query session.
pub const MAX_BALANCE_NOTES: usize = 20_000;
/// Default empty pagination token for the first page of a paginated RPC.
pub const EMPTY_PAGE_TOKEN: &str = "";
/// Default page item limit (`0` = server default hint).
pub const DEFAULT_PAGE_LIMIT: u32 = 0;
/// Maximum `NoteDataEntry` items on a single v1 note.
pub const MAX_NOTE_DATA_ENTRIES_PER_NOTE: usize = 256;
/// Cumulative maximum `NoteDataEntry` items across one balance page.
pub const MAX_TOTAL_NOTE_DATA_ENTRIES_PER_PAGE: usize = 8_192;
/// Cumulative maximum `NoteDataEntry` key+blob bytes across one balance page (2 MiB).
pub const MAX_TOTAL_NOTE_DATA_BYTES_PER_PAGE: usize = 2 * 1024 * 1024;
/// Maximum byte length of a single `NoteDataEntry.key`.
pub const MAX_NOTE_DATA_KEY_BYTES: usize = 256;
/// Maximum byte length of a single `NoteDataEntry.blob`.
pub const MAX_NOTE_DATA_BLOB_BYTES: usize = 262_144;
/// Maximum `SchnorrPubkey`s on a single legacy v0 `Lock`.
pub const MAX_LOCK_PUBKEYS: usize = 64;
/// Cumulative maximum `SchnorrPubkey`s across all legacy v0 `Lock`s in one balance page.
pub const MAX_TOTAL_LOCK_PUBKEYS_PER_PAGE: usize = 8_192;

/// Maximum blocks per `GetBlocks` page.
pub const MAX_BLOCKS_PER_PAGE: usize = 1_000;
/// Single-owner block tx_ids and coinbase split limits shared with `nocket-pow`.
pub use nocket_pow::{MAX_COINBASE_ENTRIES, MAX_TXS_PER_BLOCK};
/// Cumulative maximum transaction IDs across all blocks in one `GetBlocks` page.
pub const MAX_TOTAL_TX_IDS_PER_BLOCKS_PAGE: usize = 50_000;
/// Maximum inputs or outputs on a single `TransactionDetails`.
pub const MAX_TX_IO: usize = 4_096;
/// Exact architectural upper bound for a `u64` Merkle tree axis (`MerkleProof.path`).
pub const MAX_MERKLE_PATH_LEN: usize = 64;
/// Cumulative ceiling per auxiliary repeated field across a `RawTransaction` before decode.
pub const MAX_RAW_TX_AUX_ENTRIES: usize = MAX_TX_IO;
/// Maximum byte length of `PageMsg.raw` or `PageMsg.decoded`.
pub const MAX_PAGE_MSG_BYTES: usize = 65_536;
/// Maximum byte length of dropped display/hex strings on `BigNum`.
pub const MAX_BIGNUM_TEXT_BYTES: usize = 256;
/// Maximum byte length of `PageResponse.next_page_token`.
pub const MAX_PAGE_TOKEN_BYTES: usize = 1_024;
/// Maximum byte length of `ErrorStatus.message` or `ErrorStatus.details`.
pub const MAX_ERROR_TEXT_BYTES: usize = 2_048;
/// Maximum byte length of `CoinbaseSplitV0.note`.
pub const MAX_NOTE_TEXT_BYTES: usize = 256;
/// Maximum byte length of `TransactionOutput.lock_summary`.
pub const MAX_LOCK_SUMMARY_BYTES: usize = 256;

/// Closed enum of the 7 allowlisted `nockchain.public.v2` unary RPCs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RpcKind {
    WalletGetBalance,
    WalletSendTransaction,
    TransactionAccepted,
    GetBlocks,
    GetBlockDetails,
    GetTransactionBlock,
    GetTransactionDetails,
}

impl RpcKind {
    /// Single authoritative full gRPC method path derived from [`nocket_proto::rpc_paths`].
    pub const fn grpc_path(self) -> &'static str {
        use nocket_proto::rpc_paths;
        match self {
            Self::WalletGetBalance => rpc_paths::WALLET_GET_BALANCE,
            Self::WalletSendTransaction => rpc_paths::WALLET_SEND_TRANSACTION,
            Self::TransactionAccepted => rpc_paths::TRANSACTION_ACCEPTED,
            Self::GetBlocks => rpc_paths::GET_BLOCKS,
            Self::GetBlockDetails => rpc_paths::GET_BLOCK_DETAILS,
            Self::GetTransactionBlock => rpc_paths::GET_TRANSACTION_BLOCK,
            Self::GetTransactionDetails => rpc_paths::GET_TRANSACTION_DETAILS,
        }
    }
}

/// Closed domain mirror of `nockchain.common.v1.ErrorCode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RpcErrorCode {
    Unspecified,
    InvalidRequest,
    PeekFailed,
    PeekReturnedNoData,
    PokeFailed,
    NackAppError,
    Timeout,
    InternalError,
    NotFound,
    PermissionDenied,
    InvalidWire,
    KernelError,
}

/// Closed domain mirror of `nockchain.common.v1.ErrorStatus`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorRpcError {
    pub code: RpcErrorCode,
    /// Bounded `<= MAX_ERROR_TEXT_BYTES`.
    pub message: String,
    /// Optional additional context, bounded `<= MAX_ERROR_TEXT_BYTES`.
    pub details: Option<String>,
}

/// Canonical non-infinity Cheetah curve Schnorr public key (12 Goldilocks belts `< P`).
///
/// Sole pubkey domain noun shared across legacy v0 `Lock`s and v0 `CoinbaseSplit` entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SchnorrPubkey {
    pub x: [u64; 6],
    pub y: [u64; 6],
}

impl SchnorrPubkey {
    /// Canonical little-endian wire width (12 Goldilocks belts × 8 bytes).
    pub const LE_BYTES_LEN: usize = 96;

    /// Construct from validated Goldilocks `x` and `y` coordinates, refusing any belt `>= P`.
    pub fn from_belts(x: [u64; 6], y: [u64; 6]) -> Result<Self, MoldError> {
        for belt in x.iter().chain(y.iter()) {
            if *belt >= GOLDILOCKS_P {
                return Err(MoldError::BeltOutOfField(*belt));
            }
        }
        Ok(Self { x, y })
    }

    /// Canonical 96-byte little-endian encoding (6 `x` belts LE followed by 6 `y` belts LE).
    pub fn to_le_bytes(&self) -> [u8; Self::LE_BYTES_LEN] {
        let mut out = [0u8; Self::LE_BYTES_LEN];
        for (i, &belt) in self.x.iter().chain(self.y.iter()).enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&belt.to_le_bytes());
        }
        out
    }

    /// Canonical 96-byte little-endian decoder, refusing any belt `>= GOLDILOCKS_P`.
    pub fn from_le_bytes(bytes: &[u8; Self::LE_BYTES_LEN]) -> Result<Self, MoldError> {
        let mut x = [0u64; 6];
        let mut y = [0u64; 6];
        for (i, slot) in x.iter_mut().enumerate() {
            let chunk: [u8; 8] = bytes[i * 8..i * 8 + 8]
                .try_into()
                .map_err(|_| MoldError::InvalidField("schnorr_pubkey.x"))?;
            *slot = u64::from_le_bytes(chunk);
        }
        for (i, slot) in y.iter_mut().enumerate() {
            let off = (6 + i) * 8;
            let chunk: [u8; 8] = bytes[off..off + 8]
                .try_into()
                .map_err(|_| MoldError::InvalidField("schnorr_pubkey.y"))?;
            *slot = u64::from_le_bytes(chunk);
        }
        Self::from_belts(x, y)
    }

    /// Canonical base58 encoding matching `nockchain-math::crypto::cheetah::CheetahPoint::into_base58`:
    /// `bs58([0x01, y[5]..y[0], x[5]..x[0]])` (97 bytes, big-endian belts).
    pub fn to_base58(&self) -> String {
        let mut bytes = [0u8; PUBKEY_BYTES];
        bytes[0] = PUBKEY_FORMAT_PREFIX;
        let mut offset = 1usize;
        for &belt in self.y.iter().rev().chain(self.x.iter().rev()) {
            bytes[offset..offset + 8].copy_from_slice(&belt.to_be_bytes());
            offset += 8;
        }
        // `bytes[0] == 0x01`, so there are zero leading zero bytes.
        let mut current = bytes.to_vec();
        let mut digits = Vec::with_capacity(MAX_PUBKEY_BASE58_LEN);
        while !current.is_empty() {
            let mut rem = 0u32;
            let mut next = Vec::with_capacity(current.len());
            for &b in &current {
                let acc = (rem << 8) | u32::from(b);
                let q = (acc / 58) as u8;
                rem = acc % 58;
                if !next.is_empty() || q != 0 {
                    next.push(q);
                }
            }
            digits.push(BASE58_ALPHABET[rem as usize]);
            current = next;
        }
        let mut out = String::with_capacity(digits.len());
        for &ch in digits.iter().rev() {
            out.push(ch as char);
        }
        out
    }

    /// Canonical base58 decoder matching `nockchain-math::crypto::cheetah::CheetahPoint::from_base58`.
    ///
    /// Refuses empty/overlong (`> 133`) inputs, non-base58 chars, leading `'1'`, decoded byte
    /// length `!= 97`, prefix byte `!= 0x01`, any belt `>= GOLDILOCKS_P`, and any non-canonical
    /// spelling where `pk.to_base58() != s`.
    pub fn from_base58(s: &str) -> Result<Self, MoldError> {
        Self::from_base58_for_field(s, "schnorr_pubkey")
    }

    pub(crate) fn from_base58_for_field(s: &str, field: &'static str) -> Result<Self, MoldError> {
        if s.is_empty() || s.len() > MAX_PUBKEY_BASE58_LEN {
            return Err(MoldError::InvalidBase58Pubkey(field));
        }
        if s.as_bytes()[0] == b'1' {
            return Err(MoldError::InvalidBase58Pubkey(field));
        }

        // Accumulate decoded value in little-endian bytes up to PUBKEY_BYTES (97).
        let mut le = [0u8; PUBKEY_BYTES];
        let mut len = 0usize;
        for &ch in s.as_bytes() {
            let digit = base58_digit(ch).ok_or(MoldError::InvalidBase58Pubkey(field))?;
            let mut carry = u32::from(digit);
            for byte in &mut le[..len] {
                let acc = u32::from(*byte) * 58 + carry;
                *byte = (acc & 0xff) as u8;
                carry = acc >> 8;
            }
            while carry > 0 {
                if len >= PUBKEY_BYTES {
                    return Err(MoldError::InvalidBase58Pubkey(field));
                }
                le[len] = (carry & 0xff) as u8;
                carry >>= 8;
                len += 1;
            }
        }
        if len != PUBKEY_BYTES {
            return Err(MoldError::InvalidBase58Pubkey(field));
        }
        le.reverse();
        if le[0] != PUBKEY_FORMAT_PREFIX {
            return Err(MoldError::InvalidBase58Pubkey(field));
        }

        let mut words = [0u64; 12];
        for (idx, chunk) in le[1..].chunks_exact(8).enumerate() {
            let arr =
                <[u8; 8]>::try_from(chunk).map_err(|_| MoldError::InvalidBase58Pubkey(field))?;
            let word = u64::from_be_bytes(arr);
            if word >= GOLDILOCKS_P {
                return Err(MoldError::BeltOutOfField(word));
            }
            words[idx] = word;
        }
        words.reverse();

        let x = [words[0], words[1], words[2], words[3], words[4], words[5]];
        let y = [words[6], words[7], words[8], words[9], words[10], words[11]];
        let pk = Self { x, y };
        if pk.to_base58() != s {
            return Err(MoldError::InvalidBase58Pubkey(field));
        }
        Ok(pk)
    }
}

/// Single closed identity noun matching `nockchain.public.v2.WalletGetBalanceRequest.selector`.
///
/// Sole owner across `KernelState.watchlist`, `ReadRpc::WalletGetBalance`, GCS filter hashing,
/// and `NKS1` persistence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Identity {
    /// v1 note first-name / lock root digest.
    FirstName(Digest),
    /// Legacy v0 Cheetah Schnorr public key.
    LegacyPubkey(SchnorrPubkey),
}

impl Identity {
    /// Canonical byte width of a 5-belt Tip5 `Digest` (`Digest::to_le_bytes`).
    pub const DIGEST_BYTES_LEN: usize = 40;
    /// Authoritative wire tag for [`Identity::FirstName`] shared by GCS hashing and `NKS1`.
    pub const TAG_FIRST_NAME: u8 = 0x01;
    /// Authoritative wire tag for [`Identity::LegacyPubkey`] shared by GCS hashing and `NKS1`.
    pub const TAG_LEGACY_PUBKEY: u8 = 0x02;

    pub const fn tag(&self) -> u8 {
        match self {
            Self::FirstName(_) => Self::TAG_FIRST_NAME,
            Self::LegacyPubkey(_) => Self::TAG_LEGACY_PUBKEY,
        }
    }

    /// Validate belts on caller-constructed `Identity` (`SchnorrPubkey.{x, y}` fields are public).
    pub fn validate(&self) -> Result<(), MoldError> {
        match self {
            Self::FirstName(_) => Ok(()),
            Self::LegacyPubkey(pk) => {
                let _ = SchnorrPubkey::from_belts(pk.x, pk.y)?;
                Ok(())
            }
        }
    }
}

/// Selector for `GetBlockDetails`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BlockSelector {
    Height(u64),
    BlockId(Digest),
}

/// Single closed read-RPC request noun shared by `Event::StartQuery` (`P = Option<PageCursorId>`)
/// and `Card::CallRpc` (`P = String` opaque per-upstream `page_token`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadRpc<P> {
    WalletGetBalance {
        selector: Identity,
        limit: u32,
        max_bytes: u64,
        page: P,
    },
    GetBlocks {
        limit: u32,
        max_bytes: u64,
        page: P,
    },
    GetBlockDetails {
        selector: BlockSelector,
    },
    GetTransactionBlock {
        tx_id: Digest,
    },
    GetTransactionDetails {
        tx_id: Digest,
    },
    TransactionAccepted {
        tx_id: Digest,
    },
}

impl<P> ReadRpc<P> {
    /// Single authoritative mapping from [`ReadRpc`] to [`RpcKind`].
    pub const fn rpc_kind(&self) -> RpcKind {
        match self {
            Self::WalletGetBalance { .. } => RpcKind::WalletGetBalance,
            Self::GetBlocks { .. } => RpcKind::GetBlocks,
            Self::GetBlockDetails { .. } => RpcKind::GetBlockDetails,
            Self::GetTransactionBlock { .. } => RpcKind::GetTransactionBlock,
            Self::GetTransactionDetails { .. } => RpcKind::GetTransactionDetails,
            Self::TransactionAccepted { .. } => RpcKind::TransactionAccepted,
        }
    }
}

fn base58_digit(ch: u8) -> Option<u8> {
    BASE58_ALPHABET
        .iter()
        .position(|&c| c == ch)
        .map(|idx| idx as u8)
}

/// Canonical `(first, last)` note name pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NoteName {
    pub first: Digest,
    pub last: Digest,
}

/// Absolute block-height timelock bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TimeLockRangeAbsolute {
    pub min: Option<u64>,
    pub max: Option<u64>,
}

/// Relative block-height delta timelock bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TimeLockRangeRelative {
    pub min: Option<u64>,
    pub max: Option<u64>,
}

/// Legacy v0 note timelock intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TimeLockIntent {
    Absolute(TimeLockRangeAbsolute),
    Relative(TimeLockRangeRelative),
    AbsoluteAndRelative {
        absolute: TimeLockRangeAbsolute,
        relative: TimeLockRangeRelative,
    },
    Neither,
}

/// Legacy v0 multisig spending lock (`1 <= keys_required <= schnorr_pubkeys.len()`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct LegacyLock {
    pub keys_required: u32,
    /// Canonically sorted unique public keys.
    pub schnorr_pubkeys: Vec<SchnorrPubkey>,
}

/// Legacy v0 note provenance commitment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NoteSource {
    pub hash: Digest,
    pub coinbase: bool,
}

/// Single key/blob entry on a v1 note's `note_data`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct NoteDataEntry {
    pub key: String,
    pub blob: Vec<u8>,
}

/// Collapsed v0 / v1 note payload (eliminates duplicate wire `version` fields).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum NotePayload {
    V0 {
        lock: LegacyLock,
        source: NoteSource,
        timelock: Option<TimeLockIntent>,
    },
    V1 {
        /// Canonically sorted by `key` with unique keys.
        note_data: Vec<NoteDataEntry>,
    },
}

/// Canonical domain note (collapsed from `common.v1.Note` and `common.v2.NoteV1`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Note {
    pub origin_page: u64,
    pub name: NoteName,
    pub assets: u64,
    pub payload: NotePayload,
}

/// Consensus balance snapshot (operator-local `next_page_token` lives on [`BalanceReply`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BalanceSnapshot {
    pub height: u64,
    pub block_id: Digest,
    /// Canonically sorted by `note.name` with unique names.
    pub notes: Vec<Note>,
}

/// Wire reply envelope for `WalletGetBalance`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BalanceReply {
    pub snapshot: BalanceSnapshot,
    /// Opaque per-upstream pagination cursor. Empty string means snapshot is complete.
    pub next_page_token: String,
}

/// Unverified RPC block summary (distinct from PoW-verified [`nocket_pow::Header`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockSummary {
    pub block_id: Digest,
    pub height: u64,
    pub parent: Digest,
    pub timestamp: u64,
    /// Canonically sorted unique tx digests.
    pub tx_ids: Vec<Digest>,
}

/// Consensus block-page snapshot (operator-local `next_page_token` lives on [`BlocksReply`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlocksSnapshot {
    pub current_height: u64,
    /// Strictly contiguous descending heights (`blocks[i].height == blocks[i + 1].height + 1`),
    /// with `blocks[i].height <= current_height` and `blocks[i].parent == blocks[i + 1].block_id`.
    pub blocks: Vec<BlockSummary>,
}

/// Wire reply envelope for `GetBlocks`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlocksReply {
    pub page: BlocksSnapshot,
    /// Opaque per-upstream pagination cursor.
    pub next_page_token: String,
}

/// Closed union for `BlockDetails.coinbase`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoinbaseSplit {
    /// Populated v0 entries (sorted by [`SchnorrPubkey`], unique; `entry_count == entries.len()`).
    V0Entries(Vec<(SchnorrPubkey, u64)>),
    /// Unexpanded v0 summary as emitted by upstream `block_explorer.rs` when `entries.is_empty()`.
    V0Summary { entry_count: u32, note: String },
    /// v1 lock-hash split (sorted by `lock_hash`, unique).
    V1(Vec<(Digest, u64)>),
}

/// Consensus block details (operator-local `raw_page_bytes` lives on [`BlockDetailsReply`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockDetails {
    pub block_id: Digest,
    pub height: u64,
    pub parent: Digest,
    pub pow_present: bool,
    pub timestamp: u64,
    pub epoch_counter: u64,
    pub target: Target,
    pub accumulated_work: Work,
    /// Canonically sorted unique tx digests (`len == wire tx_count`).
    pub tx_ids: Vec<Digest>,
    pub coinbase: CoinbaseSplit,
    pub msg_raw: Vec<u8>,
    pub version: u32,
}

/// Wire reply envelope for `GetBlockDetails`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockDetailsReply {
    pub details: BlockDetails,
    /// Optional node-local cache stat (`raw_page_bytes`), carried beside the consensus noun.
    pub raw_page_bytes: Option<u64>,
}

/// Transaction confirmation lookup outcome (`Confirmed` vs mempool `Pending`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TxLookup<T> {
    Confirmed(T),
    Pending,
}

/// Confirmed block location for a transaction (`GetTransactionBlock`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TxBlockRef {
    pub block_id: Digest,
    pub height: u64,
    pub parent: Digest,
    pub timestamp: u64,
}

/// Legacy v0 transaction input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TxInputV0 {
    pub note_first_name: Digest,
    pub amount: u64,
    pub source_tx_id: Digest,
    pub coinbase: bool,
}

/// v1 transaction input (no wire amount/source_tx_id/coinbase fields).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TxInputV1 {
    pub note_first_name: Digest,
}

/// Transaction output (shared by v0 and v1).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct TxOutput {
    /// Note first-name (v0) or lock_root (v1), both canonical Tip5 [`Digest`]s.
    pub target_digest: Digest,
    pub amount: u64,
    /// Deterministic lock description emitted by `block_explorer.rs`.
    pub lock_summary: String,
}

/// Closed v0 / v1 transaction payload union.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TxDetailsPayload {
    V0 {
        total_input: u64,
        /// Canonically sorted.
        inputs: Vec<TxInputV0>,
    },
    V1 {
        /// Canonically sorted.
        inputs: Vec<TxInputV1>,
    },
}

/// Confirmed transaction details (`GetTransactionDetails`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxDetails {
    pub tx_id: Digest,
    pub block_id: Digest,
    pub parent: Digest,
    pub height: u64,
    pub timestamp: u64,
    pub size_bytes: u64,
    pub total_output: u64,
    pub fee: u64,
    /// Canonically sorted.
    pub outputs: Vec<TxOutput>,
    pub payload: TxDetailsPayload,
}

/// Closed tagged union of molded replies for the 7 allowlisted `nockchain.public.v2` RPCs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RpcReply {
    Balance(Result<BalanceReply, OperatorRpcError>),
    SendTransaction(Result<(), OperatorRpcError>),
    TransactionAccepted(Result<bool, OperatorRpcError>),
    Blocks(Result<BlocksReply, OperatorRpcError>),
    BlockDetails(Result<BlockDetailsReply, OperatorRpcError>),
    TransactionBlock(Result<TxLookup<TxBlockRef>, OperatorRpcError>),
    TransactionDetails(Result<TxLookup<TxDetails>, OperatorRpcError>),
}

/// Closed fail-closed error enum returned by [`decode_rpc_reply`] and wire molds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MoldError {
    PayloadTooLarge,
    WireDecode,
    MissingField(&'static str),
    InvalidField(&'static str),
    FieldTooLarge(&'static str),
    InvalidEnumValue(&'static str, i32),
    InvalidBase58Hash(&'static str),
    InvalidBase58Pubkey(&'static str),
    BeltOutOfField(u64),
    NonCanonicalBigNum,
    InconsistentField(&'static str),
    DuplicateEntry(&'static str),
    TooManyEntries(&'static str),
}

impl fmt::Display for MoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "RPC payload exceeds MAX_RPC_REPLY_BYTES"),
            Self::WireDecode => write!(f, "malformed protobuf wire framing"),
            Self::MissingField(name) => write!(f, "missing required wire field: {name}"),
            Self::InvalidField(name) => write!(f, "invalid wire field value: {name}"),
            Self::FieldTooLarge(name) => write!(f, "wire field exceeds byte ceiling: {name}"),
            Self::InvalidEnumValue(name, raw) => {
                write!(f, "unknown enum discriminant {raw} for {name}")
            }
            Self::InvalidBase58Hash(name) => write!(f, "invalid base58 Tip5 digest: {name}"),
            Self::InvalidBase58Pubkey(name) => write!(f, "invalid base58 Schnorr pubkey: {name}"),
            Self::BeltOutOfField(val) => {
                write!(f, "belt value {val} is not strictly below Goldilocks prime")
            }
            Self::NonCanonicalBigNum => write!(f, "non-canonical BigNum wire encoding"),
            Self::InconsistentField(name) => write!(f, "inconsistent wire fields: {name}"),
            Self::DuplicateEntry(name) => write!(f, "duplicate entry in wire collection: {name}"),
            Self::TooManyEntries(name) => {
                write!(f, "wire collection exceeds ceiling: {name}")
            }
        }
    }
}

impl core::error::Error for MoldError {}

/// Decode and strictly mold raw protobuf response bytes for an allowlisted `nockchain.public.v2` RPC.
pub fn decode_rpc_reply(rpc: RpcKind, bytes: &[u8]) -> Result<RpcReply, MoldError> {
    crate::wire::decode_rpc_reply(rpc, bytes)
}

/// Encode a canonical `nockchain.public.v2.WalletGetBalanceRequest` protobuf payload.
pub fn encode_wallet_get_balance_request(
    selector: Identity,
    page_limit: u32,
    page_token: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, MoldError> {
    crate::wire::encode_wallet_get_balance_request(selector, page_limit, page_token, max_bytes)
}

/// Validate `raw_tx_bytes` (`<= MAX_RAW_TX_BYTES`, full 21-frame prescan, anti-smuggling `id` /
/// `version` wire checks, `version in {0, 1}`, `1 <= spends.len() <= MAX_TX_IO`, and
/// `raw_tx.id == tx_id`) and encode a canonical `nockchain.public.v2.WalletSendTransactionRequest`
/// preserving `raw_tx_bytes` verbatim in field 2.
pub fn encode_wallet_send_transaction_request(
    tx_id: Digest,
    raw_tx_bytes: &[u8],
) -> Result<Vec<u8>, MoldError> {
    crate::wire::encode_wallet_send_transaction_request(tx_id, raw_tx_bytes)
}

/// Encode a canonical `nockchain.public.v2.TransactionAcceptedRequest` protobuf payload.
pub fn encode_transaction_accepted_request(tx_id: Digest) -> Vec<u8> {
    crate::wire::encode_transaction_accepted_request(tx_id)
}

/// Validate all domain invariants on [`Note`] and encode a canonical `nockchain.common.v2.Note`
/// protobuf payload (used for lossless consensus-derived note re-encoding, never raw echo).
pub fn encode_note_v2_proto(note: &Note) -> Result<Vec<u8>, MoldError> {
    crate::wire::encode_note_v2_proto(note)
}
