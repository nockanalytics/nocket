use core::fmt;

use crate::epoch::ProofVersion;

/// Closed fail-closed error enum returned by all consensus verification entrypoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifyError {
    /// Belt value is not strictly below the Goldilocks prime `P`.
    BeltOutOfField(u64),
    /// Base58 digest string is malformed, non-canonical, or outside the 5-belt Tip5 domain.
    InvalidBase58Digest,
    /// Non-canonical `BigNum` byte encoding (empty, overlong, or trailing zero byte).
    NonCanonicalBigNum,
    /// `Target` is zero (invalid consensus difficulty target).
    TargetIsZero,
    /// `Target` exceeds the consensus target ceiling (`AI_POW_MAX_CONSENSUS_TARGET` or `MAX_TIP5_ATOM`).
    TargetAboveMax,
    /// Header `epoch_counter` is not strictly below `BLOCKS_PER_EPOCH` (`2016`).
    InvalidEpochCounter(u64),
    /// Consecutive header `epoch_counter` is not `(prev.epoch_counter + 1) % BLOCKS_PER_EPOCH`.
    ContinuityEpochCounterMismatch,
    /// Header `timestamp` is strictly below the consensus `MTP_11` median-time-past bound.
    TimestampBelowMedian,
    /// Header `timestamp` exceeds wall-clock `now + MAX_FUTURE_TIMESTAMP_SECS`.
    TimestampTooFarInFuture,
    /// Header `target` violates consensus `aserti3-2d` difficulty bounds or exact regime anchor target.
    TargetOutOfAsertBounds,
    /// Block work dropped below the anti-forgery cross-lane window bound (`> MAX_CROSS_LANE_WORK_DROP`).
    WorkCollapseDetected,
    /// `T * F` overflowed 256 bits.
    ThresholdOverflow,
    /// Degenerate or zero-rank Pearl matrix shape.
    InvalidShape,
    /// Bounded Nock `cue`/`jam` failure (malformed bitstream, invalid backref, or resource limit).
    JamDecode(&'static str),
    /// Page noun does not match expected Nockchain v1 page structure.
    InvalidPageStructure(&'static str),
    /// Block page carries no proof (`pow == ~`).
    MissingProof,
    /// `ProofKind::AiPow` block claims a height strictly below `AI_POW_ACTIVATION_HEIGHT`.
    AiPowBeforeActivation(u64),
    /// Unknown `NPK1` `pow_kind` discriminant.
    InvalidProofKind(u8),
    /// Declared `block_id` disagrees with Tip5-recomputed digest.
    BlockIdMismatch,
    /// `NPK1` pack is empty (`count == 0`).
    EmptyPack,
    /// `NPK1` pack has malformed framing or truncated bytes.
    InvalidPackFormat(&'static str),
    /// `NPK1` pack has unconsumed trailing bytes.
    TrailingBytes,
    /// Encoded `NPK1` pack byte length exceeds the caller-supplied maximum byte ceiling.
    PackExceedsLimit,
    /// Consecutive header `parent` disagrees with previous `block_id`.
    ContinuityParentMismatch,
    /// Consecutive header `height` is not `prev.height + 1`.
    ContinuityHeightMismatch,
    /// Consecutive header `accumulated_work` disagrees with `prev.work + block_work`.
    ContinuityWorkMismatch,
    /// Compact certificate exceeds `MAX_COMPACT_CERTIFICATE_BYTES` or fails canonical `postcard` round-trip.
    NonCanonicalCertificate,
    /// Artifact noun or nonce binary framing is malformed.
    InvalidArtifact(&'static str),
    /// Aux `nock_block_commitment` does not match the block's `BLAKE3(jam(block_commitment))`.
    CommitMismatch,
    /// Aux coinbase inclusion or Merkle branch verification failed.
    InvalidAuxInclusion(&'static str),
    /// MoE routing commitment, outer indices, or `ConsensusBatch` multiplicity check failed.
    InvalidMoeRouting(&'static str),
    /// Jackpot hash exceeds effective threshold `Θ = T * F` (or Pearl nbits target).
    JackpotAboveTarget,
    /// Certificate metadata or `CompositePublicInputs` disagree with statement-derived values.
    StatementBindingMismatch(&'static str),
    /// No embedded `ctx-v4` setup row exists for `(setup, trace_height, sx_bound)`.
    UnknownSetupShape,
    /// Embedded `ctx-v4` setup failed decode, binding validation, or table fingerprint check.
    InvalidSetupTable(&'static str),
    /// Layer-2 compact batch-STARK cryptographic verification failed.
    StarkVerificationFailed,
    /// Attempted to invert or divide by zero in the Goldilocks base or extension field.
    DivisionByZero,
    /// Invalid NTT or multiplicative subgroup domain order (zero, non-power-of-two, or above limit).
    InvalidDomainOrder(u64),
    /// Invalid bounds or shape passed to a ZkPow mathematical primitive.
    InvalidZkMathInput(&'static str),
    /// ZkPow Merkle inclusion proof verification failed.
    MerkleVerificationFailed,
    /// ZkPow proof noun has malformed cell, atom, or Hoon-list framing.
    InvalidZkProofStructure,
    /// ZkPow proof carries an unknown proof version discriminant (e.g. `4` or `>= 6`).
    InvalidZkProofVersion(u64),
    /// ZkPow proof version does not match the consensus version required at `height`.
    InvalidProofVersionForHeight { version: ProofVersion, height: u64 },
    /// ZkPow proof object carries an unrecognized tag.
    UnknownProofDataTag,
    /// Polynomial array noun fails hardened exact-shape or legacy indirect-atom rules.
    NoncanonicalPolyArrayShape,
    /// Polynomial object fails canonical `bpcan` rules at `height >= CANONICAL_POW_POLYNOMIAL_HEIGHT`.
    NoncanonicalPolyInProof,
    /// ZkPow proof exceeds an anti-DoS object, path, height, array, word, or DFS node ceiling.
    ZkProofLimitExceeded,
    /// ZkPow proof carries fewer objects than `version.pow_prefix_len()`.
    ZkProofPrefixTooShort,
    /// ZkPow object 0 is not a `Puzzle` bound to `(block_commitment, POW_LEN)`.
    PuzzleMismatch,
    /// ZkPow proof stream must be fresh (`hashes.is_empty()` and `read_index == 0`).
    FreshStreamRequired,
    /// ZkPow `proof_to_pow` hash atom exceeds the block's consensus target.
    ZkPowTargetNotMet,
    /// `ZKC1` constraint table bytes do not match the pinned BLAKE3 digest.
    ZkConstraintTableDigestMismatch,
    /// `ZKC1` constraint table fails canonical framing, ordering, invariant, or resource checks.
    InvalidZkConstraintTable,
    /// STARK/FRI parameters or trace heights are invalid or overflow checked degree arithmetic.
    InvalidStarkParams,
    /// Packed `MegaFactor` word has an invalid type tag, non-zero upper bits, or is not `< P`.
    InvalidMegaFactor(u64),
    /// ZkPow proof version is not supported by the hardened STARK verifier (`V3`/`V5` only).
    UnsupportedZkProofVersion(ProofVersion),
    /// ZkPow proof stream object count, tag sequence, or opening shape is invalid.
    InvalidZkProofStream,
    /// ZkPow puzzle metadata or product `(leaf, dyck)` witness is malformed.
    InvalidPuzzleWitness,
    /// ZkPow terminal table values fail puzzle/multiset linking checks.
    ZkLinkingMismatch,
    /// ZkPow extra or main composition polynomial check failed.
    ZkCompositionMismatch,
    /// ZkPow FRI low-degree, sampling, opening shape, or folding consistency check failed.
    ZkFriVerificationFailed,
    /// ZkPow DEEP composition or trace degree-normalization spot check failed.
    ZkDeepVerificationFailed,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeltOutOfField(v) => write!(f, "belt value {v} is not below Goldilocks prime"),
            Self::InvalidBase58Digest => {
                write!(f, "invalid or non-canonical base58 Tip5 digest")
            }
            Self::NonCanonicalBigNum => write!(f, "non-canonical little-endian bignum encoding"),
            Self::TargetIsZero => write!(f, "consensus target must be non-zero"),
            Self::TargetAboveMax => write!(f, "target exceeds maximum consensus target"),
            Self::InvalidEpochCounter(ep) => {
                write!(
                    f,
                    "epoch_counter {ep} is not below BLOCKS_PER_EPOCH ({})",
                    crate::asert::BLOCKS_PER_EPOCH
                )
            }
            Self::ContinuityEpochCounterMismatch => {
                write!(
                    f,
                    "header epoch_counter does not match (previous + 1) % BLOCKS_PER_EPOCH"
                )
            }
            Self::TimestampBelowMedian => {
                write!(
                    f,
                    "header timestamp is strictly below median-time-past (MTP-11)"
                )
            }
            Self::TimestampTooFarInFuture => {
                write!(
                    f,
                    "header timestamp exceeds wall clock + MAX_FUTURE_TIMESTAMP_SECS"
                )
            }
            Self::TargetOutOfAsertBounds => {
                write!(f, "header target violates consensus aserti3-2d bounds")
            }
            Self::WorkCollapseDetected => {
                write!(
                    f,
                    "block work collapsed beyond cross-lane anti-forgery threshold"
                )
            }
            Self::ThresholdOverflow => {
                write!(f, "effective jackpot threshold T * F overflowed u256")
            }
            Self::InvalidShape => write!(f, "invalid AI-PoW matrix shape"),
            Self::JamDecode(msg) => write!(f, "jam decode failed: {msg}"),
            Self::InvalidPageStructure(msg) => write!(f, "invalid page structure: {msg}"),
            Self::MissingProof => write!(f, "block page carries no proof-of-work"),
            Self::AiPowBeforeActivation(height) => {
                write!(
                    f,
                    "AI-PoW block at height {height} is below AI_POW_ACTIVATION_HEIGHT"
                )
            }
            Self::InvalidProofKind(tag) => write!(f, "unknown NPK1 pow_kind discriminant: {tag}"),
            Self::BlockIdMismatch => write!(f, "declared block_id does not match Tip5 digest"),
            Self::EmptyPack => write!(f, "NPK1 header pack must contain at least one entry"),
            Self::InvalidPackFormat(msg) => write!(f, "invalid NPK1 pack format: {msg}"),
            Self::TrailingBytes => write!(f, "trailing bytes after NPK1 pack"),
            Self::PackExceedsLimit => {
                write!(f, "encoded NPK1 proof pack exceeds maximum byte limit")
            }
            Self::ContinuityParentMismatch => {
                write!(f, "header parent does not match previous block_id")
            }
            Self::ContinuityHeightMismatch => {
                write!(f, "header height is not previous height + 1")
            }
            Self::ContinuityWorkMismatch => {
                write!(
                    f,
                    "header accumulated_work does not equal previous + block_work"
                )
            }
            Self::NonCanonicalCertificate => {
                write!(
                    f,
                    "compact certificate exceeds byte ceiling or is non-canonical postcard"
                )
            }
            Self::InvalidArtifact(msg) => write!(f, "invalid AI-PoW artifact: {msg}"),
            Self::CommitMismatch => write!(f, "AI-PoW aux commitment does not match block commit"),
            Self::InvalidAuxInclusion(msg) => write!(f, "invalid Pearl aux inclusion: {msg}"),
            Self::InvalidMoeRouting(msg) => write!(f, "invalid MoE routing: {msg}"),
            Self::JackpotAboveTarget => write!(f, "jackpot hash exceeds effective target"),
            Self::StatementBindingMismatch(msg) => {
                write!(f, "AI-PoW statement binding mismatch: {msg}")
            }
            Self::UnknownSetupShape => write!(f, "no embedded ctx-v4 verifier setup for shape"),
            Self::InvalidSetupTable(msg) => write!(f, "verifier setup table invalid: {msg}"),
            Self::StarkVerificationFailed => {
                write!(f, "Layer-2 compact batch-STARK verification failed")
            }
            Self::DivisionByZero => {
                write!(f, "division by zero in Goldilocks field")
            }
            Self::InvalidDomainOrder(order) => {
                write!(f, "invalid NTT or subgroup domain order: {order}")
            }
            Self::InvalidZkMathInput(msg) => {
                write!(f, "invalid ZkPow math input: {msg}")
            }
            Self::MerkleVerificationFailed => {
                write!(f, "ZkPow Merkle proof verification failed")
            }
            Self::InvalidZkProofStructure => {
                write!(f, "malformed ZkPow proof noun structure")
            }
            Self::InvalidZkProofVersion(v) => {
                write!(f, "unknown ZkPow proof version: {v}")
            }
            Self::InvalidProofVersionForHeight { version, height } => {
                write!(
                    f,
                    "ZkPow proof version {version:?} is invalid for height {height}"
                )
            }
            Self::UnknownProofDataTag => write!(f, "unknown ZkPow proof data tag"),
            Self::NoncanonicalPolyArrayShape => {
                write!(f, "non-canonical polynomial array noun shape")
            }
            Self::NoncanonicalPolyInProof => {
                write!(
                    f,
                    "non-canonical polynomial coefficient or backing shape in proof"
                )
            }
            Self::ZkProofLimitExceeded => write!(f, "ZkPow proof exceeds resource limit"),
            Self::ZkProofPrefixTooShort => {
                write!(f, "ZkPow proof has fewer objects than required PoW prefix")
            }
            Self::PuzzleMismatch => {
                write!(
                    f,
                    "ZkPow puzzle object does not match block commitment or POW_LEN"
                )
            }
            Self::FreshStreamRequired => {
                write!(
                    f,
                    "ZkPow proof stream must have empty hashes and read_index == 0"
                )
            }
            Self::ZkPowTargetNotMet => {
                write!(f, "ZkPow proof-to-pow digest exceeds block target")
            }
            Self::ZkConstraintTableDigestMismatch => {
                write!(f, "ZKC1 constraint table BLAKE3 digest mismatch")
            }
            Self::InvalidZkConstraintTable => {
                write!(f, "malformed or non-canonical ZKC1 constraint table")
            }
            Self::InvalidStarkParams => {
                write!(f, "invalid ZkPow STARK/FRI parameters or trace heights")
            }
            Self::InvalidMegaFactor(raw) => {
                write!(f, "invalid ZkPow MegaFactor word: {raw:#x}")
            }
            Self::UnsupportedZkProofVersion(version) => {
                write!(
                    f,
                    "ZkPow proof version {version:?} is not supported by hardened STARK verifier"
                )
            }
            Self::InvalidZkProofStream => {
                write!(
                    f,
                    "invalid ZkPow proof stream object count, tag, or opening shape"
                )
            }
            Self::InvalidPuzzleWitness => {
                write!(f, "invalid ZkPow puzzle metadata or leaf/dyck witness")
            }
            Self::ZkLinkingMismatch => {
                write!(f, "ZkPow terminal table linking check failed")
            }
            Self::ZkCompositionMismatch => {
                write!(f, "ZkPow composition polynomial verification failed")
            }
            Self::ZkFriVerificationFailed => {
                write!(f, "ZkPow FRI verification failed")
            }
            Self::ZkDeepVerificationFailed => {
                write!(f, "ZkPow DEEP or trace degree-normalization check failed")
            }
        }
    }
}

impl core::error::Error for VerifyError {}

/// Closed error enum for encoding `NPK1` header packs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackError {
    /// Cannot encode an empty pack.
    EmptyEntries,
    /// Field length exceeds `NPK1` wire integer width.
    FieldTooLarge(&'static str),
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyEntries => write!(f, "cannot encode an empty NPK1 pack"),
            Self::FieldTooLarge(field) => {
                write!(f, "NPK1 field exceeds wire length limit: {field}")
            }
        }
    }
}

impl core::error::Error for PackError {}
