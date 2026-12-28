#![cfg_attr(not(feature = "native-tonic"), no_std)]

//! Vendored `nockchain.public.v2` and `nockchain.common.{v1,v2}` protobuf wire types.
//!
//! Wire serialization only — zero domain types, zero `Header` constructors, zero verification.

extern crate alloc;

macro_rules! protocol_package {
    () => {
        "nockchain.public.v2"
    };
}

/// Canonical Nockchain public v2 gRPC protobuf package.
pub const PROTOCOL_PACKAGE: &str = protocol_package!();

/// Authoritative full gRPC method paths for the 7 allowlisted `nockchain.public.v2` unary RPCs.
pub mod rpc_paths {
    pub const WALLET_GET_BALANCE: &str = concat!(
        "/",
        protocol_package!(),
        ".NockchainService/WalletGetBalance"
    );
    pub const WALLET_SEND_TRANSACTION: &str = concat!(
        "/",
        protocol_package!(),
        ".NockchainService/WalletSendTransaction"
    );
    pub const TRANSACTION_ACCEPTED: &str = concat!(
        "/",
        protocol_package!(),
        ".NockchainService/TransactionAccepted"
    );
    pub const GET_BLOCKS: &str =
        concat!("/", protocol_package!(), ".NockchainBlockService/GetBlocks");
    pub const GET_BLOCK_DETAILS: &str = concat!(
        "/",
        protocol_package!(),
        ".NockchainBlockService/GetBlockDetails"
    );
    pub const GET_TRANSACTION_BLOCK: &str = concat!(
        "/",
        protocol_package!(),
        ".NockchainBlockService/GetTransactionBlock"
    );
    pub const GET_TRANSACTION_DETAILS: &str = concat!(
        "/",
        protocol_package!(),
        ".NockchainBlockService/GetTransactionDetails"
    );
}

pub mod common {
    #[allow(clippy::all)]
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/nockchain.common.v1.rs"));
    }

    #[allow(clippy::all)]
    pub mod v2 {
        include!(concat!(env!("OUT_DIR"), "/nockchain.common.v2.rs"));
    }
}

pub mod public {
    #[allow(clippy::all)]
    pub mod v2 {
        include!(concat!(env!("OUT_DIR"), "/nockchain.public.v2.rs"));
    }
}
