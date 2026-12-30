//! Thin native shell vane, local verifying gRPC server, and CLI for Nocket multi-RPC verification.
//!
//! Workspace Laws:
//! - Interprets [`nocket_core::reducer::Card`] effects over `tonic` + `rustls` (`ring` + `webpki-roots`).
//! - Zero verification logic, zero quorum logic, and zero response protobuf decoding in this crate.
//! - Every inbound upstream gRPC body is read as raw bytes and poked verbatim into
//!   [`nocket_core::reducer::Event::ProtoFrame`].
//! - Local verifying proxy responses are constructed field-for-field from verified domain nouns
//!   in [`reencode`] (zero raw-bytes passthrough).
//! - Depends on `nocket-core` and `nocket-proto` only; never imports `nocket-pow` directly.

pub mod checkpoints;
pub mod config;
pub mod driver;
pub mod filter_mirror;
pub mod filters;
pub mod fs_io;
pub mod mirror_http;
pub mod privacy;
pub mod reencode;
pub mod scan;
pub mod server;
pub mod transport;
