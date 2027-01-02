/// First block height requiring `ProofVersion::V1` (`consensus.hoon:116-182`).
pub const PROOF_VERSION_1_START: u64 = 6_750;
/// First block height requiring `ProofVersion::V2`.
pub const PROOF_VERSION_2_START: u64 = 12_000;
/// First block height activating ZK-only ASERT difficulty adjustment (`tx-engine-1.hoon:415`).
pub const ZK_ASERT_ACTIVATION_HEIGHT: u64 = 65_500;
/// First block height enforcing `canonical-pow-proof` (`types.hoon:673`).
pub const CANONICAL_POW_POLYNOMIAL_HEIGHT: u64 = 112_500;
/// First block height requiring `ProofVersion::V3` (hardened array shapes & tagged `zkpow-v3`).
pub const PROOF_VERSION_3_START: u64 = 119_400;
/// First block height where `%ai-pow` dual-puzzle mining activates (`tx-engine.hoon:450-458`).
pub const AI_POW_ACTIVATION_HEIGHT: u64 = 126_000;
/// First block height requiring `ProofVersion::V5` and activating the `147_500` AI-PoW epoch.
pub const ZK_POW_V5_PHASE: u64 = 147_500;
/// First block height activating AI-PoW hardening & ASERT reset (`tx-engine.hoon:456-458`).
pub const HARDEN_PHASE: u64 = 154_500;
/// First block height activating MoE consensus-batch rules & ASERT reset (`tx-engine.hoon:481-483`).
pub const CONSENSUS_BATCH_PHASE: u64 = 170_000;
/// Required `Puzzle.len` for consensus Nockchain ZkPow proofs (`ztd/eight.hoon:893`).
pub const POW_LEN: u64 = 64;
/// Number of proof objects committed by PoW before `ProofVersion::V5` (`ztd/four.hoon:105`).
pub(crate) const POW_ITEMS: usize = 7;

/// Consensus ZkPow proof version (`ztd/four.hoon:105-167`, `zkvm-jetpack/src/form/proof.rs:64-77`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ProofVersion {
    V0,
    V1,
    V2,
    V3,
    V5,
}

impl ProofVersion {
    /// Required ZkPow proof version for consensus block `height`.
    pub const fn for_height(height: u64) -> Self {
        if height < PROOF_VERSION_1_START {
            Self::V0
        } else if height < PROOF_VERSION_2_START {
            Self::V1
        } else if height < PROOF_VERSION_3_START {
            Self::V2
        } else if height < ZK_POW_V5_PHASE {
            Self::V3
        } else {
            Self::V5
        }
    }

    /// Whether hardened exact polynomial array shapes and tagged digests apply (`V3` / `V5`).
    pub const fn uses_hardened_rules(self) -> bool {
        matches!(self, Self::V3 | Self::V5)
    }

    /// Exact number of leading proof objects committed by PoW (`V5 => 1`, `V0..=V3 => POW_ITEMS`).
    pub const fn pow_prefix_len(self) -> usize {
        match self {
            Self::V5 => 1,
            Self::V0 | Self::V1 | Self::V2 | Self::V3 => POW_ITEMS,
        }
    }

    /// Canonical wire discriminant atom (`0`, `1`, `2`, `3`, or `5`).
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::V0 => 0,
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
            Self::V5 => 5,
        }
    }
}

/// Embedded `ctx-v4` verifier setup tier.
///
/// The 28-key production verifier table is keyed by `(SetupTier, trace_height, sx_bound)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SetupTier {
    /// Pre-hardening setup tier (`height < 154_500`).
    Legacy,
    /// Hardened setup tier (`height >= 154_500`).
    Hardened,
}

impl SetupTier {
    /// Wire byte used in `TABLE_DIGEST_DOMAIN_V1` (`ai-pow-jets/src/table_digest.rs:86-89`).
    pub(crate) const fn digest_tag(self) -> u8 {
        match self {
            Self::Legacy => 0,
            Self::Hardened => 1,
        }
    }
}

/// Unified AI-PoW consensus rules active at a block height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusRules {
    /// Selects the embedded `ctx-v4` setup tier and hardened Tip5 / PoW-witness checks.
    pub setup: SetupTier,
    /// Enforces strict MoE routing multiplicity checks outside the AIR (`height >= 170_000`).
    pub moe_multiplicity: bool,
    /// MAC-equivalents per ZK work unit used by `ai_pow_block_work`.
    pub exchange_rate: u64,
}

/// Single-owner height-gated consensus epoch row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochEntry {
    /// First block height (inclusive) at which `rules` take effect.
    pub height_lo: u64,
    /// Consensus rules active from `height_lo` until the next entry.
    pub rules: ConsensusRules,
}

/// Authoritative Nockchain AI-PoW consensus epoch table (sorted ascending by `height_lo`).
///
/// Sole owner of all height cuts, setup tiers, MoE multiplicity activation, and
/// `exchange_rate` constants (`hoon/common/tx-engine.hoon:402-449`,
/// `ai-pow-zk/src/proof_rules.rs`).
pub const EPOCH_TABLE: &[EpochEntry] = &[
    EpochEntry {
        height_lo: 0,
        rules: ConsensusRules {
            setup: SetupTier::Legacy,
            moe_multiplicity: false,
            exchange_rate: 25_750_000_000,
        },
    },
    EpochEntry {
        height_lo: ZK_POW_V5_PHASE,
        rules: ConsensusRules {
            setup: SetupTier::Legacy,
            moe_multiplicity: false,
            exchange_rate: 1_028_807,
        },
    },
    EpochEntry {
        height_lo: HARDEN_PHASE,
        rules: ConsensusRules {
            setup: SetupTier::Hardened,
            moe_multiplicity: false,
            exchange_rate: 14_285_714,
        },
    },
    EpochEntry {
        height_lo: CONSENSUS_BATCH_PHASE,
        rules: ConsensusRules {
            setup: SetupTier::Hardened,
            moe_multiplicity: true,
            exchange_rate: 14_285_714,
        },
    },
];

/// Return the consensus epoch active at `height`.
pub const fn epoch_for_height(height: u64) -> &'static EpochEntry {
    let mut idx = EPOCH_TABLE.len() - 1;
    while idx > 0 {
        if height >= EPOCH_TABLE[idx].height_lo {
            return &EPOCH_TABLE[idx];
        }
        idx -= 1;
    }
    &EPOCH_TABLE[0]
}
