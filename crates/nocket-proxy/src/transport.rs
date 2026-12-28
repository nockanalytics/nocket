//! Raw-bytes gRPC transport over `tonic` + `rustls` (`ring` + `webpki-roots`).
//!
//! Security invariants:
//! - [`RawBytesCodec`] never calls `prost::Message::decode` on responses; raw protobuf bytes
//!   flow untouched into `nocket_core::reducer::Event::ProtoFrame` so `nocket-core`'s schema-aware
//!   pre-scanner and wire mold run ONCE as the sole trust boundary.
//! - gRPC compression is strictly disabled (zero `gzip`/`zstd`/`deflate` features).
//! - Both `grpc.ready().await` and `grpc.unary(...).await` are bounded by a single
//!   `tokio::time::timeout(rpc_timeout, ...)` deadline (avoiding a racing `Endpoint::timeout`
//!   layer that `tonic` reports as `Code::Cancelled` rather than `Code::DeadlineExceeded`).
//! - Full gRPC method paths are sourced strictly from [`RpcKind::grpc_path`].

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use bytes::{Buf, BufMut};
use http::uri::{PathAndQuery, Uri};
use nocket_core::reducer::{TransportFailure, MAX_RAW_TX_BYTES};
use nocket_core::rpc::{BlockSelector, Identity, ReadRpc, RpcKind, MAX_RPC_REPLY_BYTES};
use nocket_core::Digest;
use nocket_proto::common::v1::{Base58Hash, Base58Pubkey, PageRequest};
use nocket_proto::public::v2::{
    get_block_details_request, wallet_get_balance_request, GetBlockDetailsRequest,
    GetBlocksRequest, GetTransactionBlockRequest, GetTransactionDetailsRequest,
    TransactionAcceptedRequest, WalletGetBalanceRequest,
};
use prost::Message;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::{Code, Request, Status};

use crate::config::EndpointUrl;
use crate::reencode::encode_hash;

/// Maximum encoded outbound gRPC request body size (`MAX_RAW_TX_BYTES` + 1 KiB framing headroom).
pub const MAX_RPC_REQUEST_BYTES: usize = MAX_RAW_TX_BYTES + 1024;

/// Raw-bytes `tonic` codec: passes outbound/inbound protobuf bytes verbatim while enforcing
/// strict length ceilings before allocation.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawBytesCodec;

#[derive(Clone, Copy, Debug, Default)]
pub struct RawBytesEncoder;

#[derive(Clone, Copy, Debug, Default)]
pub struct RawBytesDecoder;

impl Codec for RawBytesCodec {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = RawBytesEncoder;
    type Decoder = RawBytesDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        RawBytesEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RawBytesDecoder
    }
}

fn encode_raw_bytes_checked<B: BufMut>(item: &[u8], dst: &mut B) -> Result<(), Status> {
    if item.len() > MAX_RPC_REQUEST_BYTES {
        return Err(Status::invalid_argument(
            "outbound gRPC request exceeds MAX_RPC_REQUEST_BYTES",
        ));
    }
    dst.put_slice(item);
    Ok(())
}

fn decode_raw_bytes_checked<B: Buf>(src: &mut B) -> Result<Vec<u8>, Status> {
    let len = src.remaining();
    if len > MAX_RPC_REPLY_BYTES {
        return Err(Status::resource_exhausted(
            "inbound gRPC reply exceeds MAX_RPC_REPLY_BYTES",
        ));
    }
    let mut out = vec![0u8; len];
    src.copy_to_slice(&mut out);
    Ok(out)
}

impl Encoder for RawBytesEncoder {
    type Item = Vec<u8>;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        if item.len() <= MAX_RPC_REQUEST_BYTES {
            dst.reserve(item.len());
        }
        encode_raw_bytes_checked(&item, dst)
    }
}

impl Decoder for RawBytesDecoder {
    type Item = Vec<u8>;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        decode_raw_bytes_checked(src).map(Some)
    }
}

/// Encode a `nocket-core` [`ReadRpc`] request noun into raw protobuf wire bytes.
pub fn encode_read_rpc_request(call: &ReadRpc<String>) -> Vec<u8> {
    match call {
        ReadRpc::WalletGetBalance {
            selector,
            limit,
            max_bytes,
            page,
        } => {
            let wire_selector = match selector {
                Identity::FirstName(digest) => {
                    wallet_get_balance_request::Selector::FirstName(Base58Hash {
                        hash: digest.to_base58(),
                    })
                }
                Identity::LegacyPubkey(pk) => {
                    wallet_get_balance_request::Selector::Address(Base58Pubkey {
                        key: pk.to_base58(),
                    })
                }
            };
            let req = WalletGetBalanceRequest {
                selector: Some(wire_selector),
                page: Some(PageRequest {
                    client_page_items_limit: *limit,
                    page_token: page.clone(),
                    max_bytes: *max_bytes,
                }),
            };
            req.encode_to_vec()
        }
        ReadRpc::GetBlocks {
            limit,
            max_bytes,
            page,
        } => {
            let req = GetBlocksRequest {
                page: Some(PageRequest {
                    client_page_items_limit: *limit,
                    page_token: page.clone(),
                    max_bytes: *max_bytes,
                }),
            };
            req.encode_to_vec()
        }
        ReadRpc::GetBlockDetails { selector } => {
            let wire_selector = match selector {
                BlockSelector::Height(h) => get_block_details_request::Selector::Height(*h),
                BlockSelector::BlockId(d) => {
                    get_block_details_request::Selector::BlockId(Base58Hash {
                        hash: d.to_base58(),
                    })
                }
            };
            let req = GetBlockDetailsRequest {
                selector: Some(wire_selector),
            };
            req.encode_to_vec()
        }
        ReadRpc::GetTransactionBlock { tx_id } => {
            let req = GetTransactionBlockRequest {
                tx_id: Some(Base58Hash {
                    hash: tx_id.to_base58(),
                }),
            };
            req.encode_to_vec()
        }
        ReadRpc::GetTransactionDetails { tx_id } => {
            let req = GetTransactionDetailsRequest {
                tx_id: Some(Base58Hash {
                    hash: tx_id.to_base58(),
                }),
            };
            req.encode_to_vec()
        }
        ReadRpc::TransactionAccepted { tx_id } => {
            let req = TransactionAcceptedRequest {
                tx_id: Some(Base58Hash {
                    hash: tx_id.to_base58(),
                }),
            };
            req.encode_to_vec()
        }
    }
}

/// Encode a `WalletSendTransactionRequest` protobuf message directly from a validated domain
/// `tx_id` (field 1: `common.v1.Hash`) and preserved `raw_tx_bytes` (field 2: `common.v2.RawTransaction`),
/// enforcing `1 <= raw_tx_bytes.len() <= MAX_RAW_TX_BYTES` and `encoded.len() <= MAX_RPC_REQUEST_BYTES`.
pub fn encode_broadcast_request(
    tx_id: Digest,
    raw_tx_bytes: &[u8],
) -> Result<Vec<u8>, TransportFailure> {
    if raw_tx_bytes.is_empty() || raw_tx_bytes.len() > MAX_RAW_TX_BYTES {
        return Err(TransportFailure::Transport);
    }
    let tx_id_bytes = encode_hash(tx_id).encode_to_vec();
    let mut out = Vec::with_capacity(tx_id_bytes.len() + raw_tx_bytes.len() + 16);
    prost::encoding::bytes::encode(1, &tx_id_bytes, &mut out);
    prost::encoding::bytes::encode(2, &raw_tx_bytes.to_vec(), &mut out);
    if out.len() > MAX_RPC_REQUEST_BYTES {
        return Err(TransportFailure::Transport);
    }
    Ok(out)
}

/// Redacted error constructing an [`UpstreamClient`] channel or TLS configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportConfigError {
    InvalidEndpoint,
    TlsSetupFailed,
}

impl fmt::Display for TransportConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint => write!(f, "failed to construct gRPC transport endpoint"),
            Self::TlsSetupFailed => {
                write!(f, "failed to initialize rustls TLS client configuration")
            }
        }
    }
}

impl std::error::Error for TransportConfigError {}

/// Single-upstream lazy HTTP/2 gRPC client using [`RawBytesCodec`].
#[derive(Clone, Debug)]
pub struct UpstreamClient {
    channel: Channel,
    origin: Uri,
    rpc_timeout: Duration,
    tls_enabled: bool,
}

impl UpstreamClient {
    /// Build a lazy HTTP/2 channel for a validated [`EndpointUrl`].
    ///
    /// Applies `ClientTlsConfig::new().with_webpki_roots().domain_name(canonical_host)` on all
    /// `https://` endpoints.
    pub fn new(
        url: &EndpointUrl,
        connect_timeout: Duration,
        rpc_timeout: Duration,
    ) -> Result<Self, TransportConfigError> {
        let canonical_uri = url.canonical_uri();
        let origin =
            Uri::from_str(&canonical_uri).map_err(|_| TransportConfigError::InvalidEndpoint)?;

        let mut endpoint = Endpoint::from_shared(canonical_uri)
            .map_err(|_| TransportConfigError::InvalidEndpoint)?
            .connect_timeout(connect_timeout);

        let tls_enabled = url.is_https();
        if tls_enabled {
            let tls = ClientTlsConfig::new()
                .with_webpki_roots()
                .domain_name(url.canonical_host());
            endpoint = endpoint
                .tls_config(tls)
                .map_err(|_| TransportConfigError::TlsSetupFailed)?;
        }

        let channel = endpoint.connect_lazy();
        Ok(Self {
            channel,
            origin,
            rpc_timeout,
            tls_enabled,
        })
    }

    pub const fn tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    /// Execute one unary gRPC call and return raw, undecoded protobuf reply bytes.
    pub async fn call_raw(
        &self,
        rpc: RpcKind,
        request_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, TransportFailure> {
        let path = PathAndQuery::from_static(rpc.grpc_path());
        let mut grpc = tonic::client::Grpc::with_origin(self.channel.clone(), self.origin.clone())
            .max_decoding_message_size(MAX_RPC_REPLY_BYTES)
            .max_encoding_message_size(MAX_RPC_REQUEST_BYTES);

        let fut = async {
            grpc.ready()
                .await
                .map_err(|_| TransportFailure::Transport)?;
            let resp = grpc
                .unary(Request::new(request_bytes), path, RawBytesCodec)
                .await
                .map_err(|status| {
                    if status.code() == Code::DeadlineExceeded {
                        TransportFailure::Timeout
                    } else {
                        TransportFailure::Transport
                    }
                })?;
            Ok(resp.into_inner())
        };

        match tokio::time::timeout(self.rpc_timeout, fut).await {
            Ok(result) => result,
            Err(_) => Err(TransportFailure::Timeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;

    #[test]
    fn raw_bytes_decoder_rejects_over_ceiling_before_allocation() {
        let mut over = BytesMut::zeroed(MAX_RPC_REPLY_BYTES + 1);
        let status = match decode_raw_bytes_checked(&mut over) {
            Ok(v) => panic!(
                "reply exceeding MAX_RPC_REPLY_BYTES must be rejected, got {}B",
                v.len()
            ),
            Err(s) => s,
        };
        assert_eq!(status.code(), Code::ResourceExhausted);

        let mut exact = BytesMut::from(&b"hello"[..]);
        let decoded = match decode_raw_bytes_checked(&mut exact) {
            Ok(v) => v,
            Err(s) => panic!("small reply must decode verbatim: {s}"),
        };
        assert_eq!(decoded, b"hello");
    }

    #[test]
    fn raw_bytes_encoder_rejects_over_request_ceiling() {
        let over = vec![0u8; MAX_RPC_REQUEST_BYTES + 1];
        let mut dst = BytesMut::new();
        let status = match encode_raw_bytes_checked(&over, &mut dst) {
            Ok(()) => panic!("request exceeding MAX_RPC_REQUEST_BYTES must be rejected"),
            Err(s) => s,
        };
        assert_eq!(status.code(), Code::InvalidArgument);
        assert!(dst.is_empty());
    }

    #[test]
    fn encode_broadcast_request_roundtrips_through_wallet_send_transaction_request() {
        use nocket_proto::common::{v1 as pb_v1, v2 as pb_v2};
        use nocket_proto::public::v2::WalletSendTransactionRequest;

        let tx_id = match Digest::from_belts([11, 22, 33, 44, 55]) {
            Ok(d) => d,
            Err(e) => panic!("valid digest: {e}"),
        };
        let raw_tx = pb_v2::RawTransaction {
            version: Some(pb_v1::NoteVersion { value: 1 }),
            id: Some(encode_hash(tx_id)),
            spends: vec![pb_v2::SpendEntry {
                name: Some(pb_v1::Name {
                    first: Some(encode_hash(tx_id)),
                    last: Some(encode_hash(tx_id)),
                }),
                spend: None,
            }],
        };
        let raw_bytes = raw_tx.encode_to_vec();
        let encoded = match encode_broadcast_request(tx_id, &raw_bytes) {
            Ok(b) => b,
            Err(e) => panic!("encode_broadcast_request failed: {e:?}"),
        };
        let decoded = match WalletSendTransactionRequest::decode(encoded.as_slice()) {
            Ok(req) => req,
            Err(e) => panic!("decode WalletSendTransactionRequest failed: {e}"),
        };
        assert_eq!(decoded.tx_id, Some(encode_hash(tx_id)));
        assert_eq!(decoded.raw_tx, Some(raw_tx));

        assert_eq!(
            encode_broadcast_request(tx_id, &[]),
            Err(TransportFailure::Transport)
        );
    }
}
