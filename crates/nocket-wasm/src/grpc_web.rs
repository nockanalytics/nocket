//! Single-owner `#![no_std] + alloc`, `#[forbid(unsafe_code)]` gRPC-Web unary framing boundary.
//!
//! Shared across [`crate::filters`] and [`crate::wallet_vane`]:
//! - Zero `fetch`, zero I/O, zero `prost` dependency.
//! - Unwraps strictly uncompressed `application/grpc-web+proto` responses (`0x00` data + optional
//!   `0x80` trailers frame), validating `grpc-status: 0`, RFC 9110 header tokens, and byte caps.
//! - Frames unary protobuf request payloads into a `0x00` data frame bounded by
//!   `MAX_GRPC_WEB_REQUEST_BYTES` using checked arithmetic.

use alloc::vec::Vec;

use nocket_core::quorum::UpstreamFailure;
use nocket_core::rpc::{MoldError, MAX_RAW_TX_BYTES, MAX_RPC_REPLY_BYTES};

/// Maximum uncompressed gRPC-Web trailers frame size (`0x80` frame, 8 KiB).
pub const MAX_GRPC_WEB_TRAILERS_BYTES: usize = 8_192;
/// Maximum total gRPC-Web unary response payload bytes (`data header(5) + data + trailer header(5) + trailers`).
pub const MAX_GRPC_WEB_RESPONSE_BYTES: usize =
    MAX_RPC_REPLY_BYTES + 5 + 5 + MAX_GRPC_WEB_TRAILERS_BYTES;
/// Maximum uncompressed protobuf request payload bytes accepted by [`frame_grpc_web_data`].
pub const MAX_GRPC_WEB_REQUEST_BYTES: usize = MAX_RAW_TX_BYTES + 1_024;

const GRPC_WEB_DATA_FLAG: u8 = 0x00;
const GRPC_WEB_TRAILERS_FLAG: u8 = 0x80;
const GRPC_WEB_COMPRESSED_MASK: u8 = 0x01;

/// Closed 3-state representation of the HTTP response `grpc-status` header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpGrpcStatus {
    /// No `grpc-status` HTTP response header was present (status must arrive in `0x80` trailers).
    Absent,
    /// HTTP response carried `grpc-status: 0`.
    Ok,
    /// HTTP response carried a present non-zero or malformed `grpc-status` header.
    Error,
}

impl HttpGrpcStatus {
    /// Strict closed-tag parser for the JS/WASM boundary (`"absent" | "ok" | "error"`).
    pub fn parse_tag(tag: &str) -> Result<Self, GrpcWebError> {
        match tag {
            "absent" => Ok(Self::Absent),
            "ok" => Ok(Self::Ok),
            "error" => Ok(Self::Error),
            _ => Err(GrpcWebError::MalformedFrame),
        }
    }
}

/// Closed fail-closed error enum for unary gRPC-Web request framing and response unwrapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcWebError {
    FrameTooLarge,
    MalformedFrame,
    UnsupportedCompression,
    MissingStatus,
    ErrorStatus,
}

error_code_table!(pub(crate) GRPC_WEB_ERROR_CODES, pub(crate) grpc_web_error_code, GrpcWebError => {
    GrpcWebError::FrameTooLarge => "grpc_web_frame_too_large",
    GrpcWebError::MalformedFrame => "grpc_web_malformed_frame",
    GrpcWebError::UnsupportedCompression => "grpc_web_unsupported_compression",
    GrpcWebError::MissingStatus => "grpc_web_missing_status",
    GrpcWebError::ErrorStatus => "grpc_web_error_status",
});

pub(crate) fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Frame an uncompressed unary protobuf request payload as a 5-byte gRPC-Web `0x00` data frame.
pub fn frame_grpc_web_data(proto: &[u8]) -> Result<Vec<u8>, GrpcWebError> {
    if proto.len() > MAX_GRPC_WEB_REQUEST_BYTES {
        return Err(GrpcWebError::FrameTooLarge);
    }
    let len_u32 = u32::try_from(proto.len()).map_err(|_| GrpcWebError::FrameTooLarge)?;
    let cap = proto
        .len()
        .checked_add(5)
        .ok_or(GrpcWebError::FrameTooLarge)?;
    let mut framed = Vec::with_capacity(cap);
    framed.push(GRPC_WEB_DATA_FLAG);
    framed.extend_from_slice(&len_u32.to_be_bytes());
    framed.extend_from_slice(proto);
    Ok(framed)
}

fn is_rfc9110_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn trim_http_ows(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &s[start..end]
}

fn parse_grpc_web_trailers(payload: &[u8]) -> Result<bool, GrpcWebError> {
    let text = core::str::from_utf8(payload).map_err(|_| GrpcWebError::MalformedFrame)?;
    let mut saw_empty_line = false;
    let mut status_ok = false;
    let mut saw_status = false;

    for raw_line in text.split('\n') {
        let line = match raw_line.strip_suffix('\r') {
            Some(stripped) => stripped,
            None => raw_line,
        };
        if line.is_empty() {
            saw_empty_line = true;
            continue;
        }
        if saw_empty_line {
            return Err(GrpcWebError::MalformedFrame);
        }
        for &b in line.as_bytes() {
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return Err(GrpcWebError::MalformedFrame);
            }
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(GrpcWebError::MalformedFrame);
        };
        if name.is_empty() || !name.as_bytes().iter().all(|&b| is_rfc9110_tchar(b)) {
            return Err(GrpcWebError::MalformedFrame);
        }
        if name.eq_ignore_ascii_case("grpc-status") {
            if saw_status {
                return Err(GrpcWebError::MalformedFrame);
            }
            saw_status = true;
            let val = trim_http_ows(raw_val);
            if val == "0" {
                status_ok = true;
            } else {
                return Err(GrpcWebError::ErrorStatus);
            }
        }
    }

    Ok(status_ok)
}

/// Strictly unwrap a unary `application/grpc-web+proto` response body into a zero-copy protobuf
/// message slice, validating uncompressed framing, bounds, trailing bytes, and `grpc-status: 0`.
///
/// Fails closed immediately on [`HttpGrpcStatus::Error`] even if a `0x80` trailers frame also
/// claims `grpc-status: 0`.
pub fn unwrap_grpc_web_unary(
    raw_bytes: &[u8],
    http_status: HttpGrpcStatus,
) -> Result<&[u8], GrpcWebError> {
    if http_status == HttpGrpcStatus::Error {
        return Err(GrpcWebError::ErrorStatus);
    }
    if raw_bytes.len() > MAX_GRPC_WEB_RESPONSE_BYTES {
        return Err(GrpcWebError::FrameTooLarge);
    }
    let mut off = 0usize;
    let mut data_span: Option<(usize, usize)> = None;
    let mut saw_trailers = false;
    let mut trailers_status_ok = false;

    while off < raw_bytes.len() {
        let header_end = off
            .checked_add(5)
            .filter(|&end| end <= raw_bytes.len())
            .ok_or(GrpcWebError::MalformedFrame)?;
        let flag = raw_bytes[off];
        let len_arr: [u8; 4] = raw_bytes[off + 1..header_end]
            .try_into()
            .map_err(|_| GrpcWebError::MalformedFrame)?;
        let frame_len = usize::try_from(u32::from_be_bytes(len_arr))
            .map_err(|_| GrpcWebError::FrameTooLarge)?;
        off = header_end;

        if (flag & GRPC_WEB_COMPRESSED_MASK) != 0 {
            return Err(GrpcWebError::UnsupportedCompression);
        }

        let payload_end = off
            .checked_add(frame_len)
            .filter(|&end| end <= raw_bytes.len())
            .ok_or(GrpcWebError::MalformedFrame)?;

        match flag {
            GRPC_WEB_DATA_FLAG => {
                if saw_trailers || data_span.is_some() {
                    return Err(GrpcWebError::MalformedFrame);
                }
                if frame_len > MAX_RPC_REPLY_BYTES {
                    return Err(GrpcWebError::FrameTooLarge);
                }
                data_span = Some((off, payload_end));
            }
            GRPC_WEB_TRAILERS_FLAG => {
                if saw_trailers {
                    return Err(GrpcWebError::MalformedFrame);
                }
                if frame_len > MAX_GRPC_WEB_TRAILERS_BYTES {
                    return Err(GrpcWebError::FrameTooLarge);
                }
                saw_trailers = true;
                trailers_status_ok = parse_grpc_web_trailers(&raw_bytes[off..payload_end])?;
            }
            _ => return Err(GrpcWebError::MalformedFrame),
        }

        off = payload_end;
    }

    if saw_trailers {
        if !trailers_status_ok {
            return Err(GrpcWebError::MissingStatus);
        }
    } else if http_status != HttpGrpcStatus::Ok {
        return Err(GrpcWebError::MissingStatus);
    }

    let Some((start, end)) = data_span else {
        return Err(GrpcWebError::MalformedFrame);
    };
    Ok(&raw_bytes[start..end])
}

/// Map a per-upstream gRPC-Web framing error into [`UpstreamFailure`] so one broken upstream
/// never aborts a `k-of-n` quorum round.
pub(crate) fn grpc_web_error_to_upstream_failure(err: GrpcWebError) -> UpstreamFailure {
    match err {
        GrpcWebError::ErrorStatus => UpstreamFailure::Transport,
        GrpcWebError::FrameTooLarge => UpstreamFailure::Mold(MoldError::PayloadTooLarge),
        GrpcWebError::MalformedFrame
        | GrpcWebError::UnsupportedCompression
        | GrpcWebError::MissingStatus => UpstreamFailure::Mold(MoldError::WireDecode),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{
        frame_grpc_web_data, grpc_web_error_code, unwrap_grpc_web_unary, GrpcWebError,
        HttpGrpcStatus, MAX_GRPC_WEB_REQUEST_BYTES,
    };

    #[test]
    fn frame_grpc_web_data_enforces_request_ceiling() {
        let ok = match frame_grpc_web_data(b"abc") {
            Ok(f) => f,
            Err(e) => panic!("small payload must frame: {e:?}"),
        };
        assert_eq!(ok, vec![0x00, 0x00, 0x00, 0x00, 0x03, b'a', b'b', b'c']);
        assert_eq!(
            unwrap_grpc_web_unary(&ok, HttpGrpcStatus::Ok),
            Ok(&b"abc"[..])
        );
        assert_eq!(
            unwrap_grpc_web_unary(&ok, HttpGrpcStatus::Absent),
            Err(GrpcWebError::MissingStatus)
        );
        // HttpGrpcStatus::Error fails closed even when 0x80 trailers carry grpc-status: 0!
        let mut ok_with_trailers = ok.clone();
        let tr = b"grpc-status: 0\r\n";
        ok_with_trailers.push(0x80);
        ok_with_trailers.extend_from_slice(&(tr.len() as u32).to_be_bytes());
        ok_with_trailers.extend_from_slice(tr);
        assert_eq!(
            unwrap_grpc_web_unary(&ok_with_trailers, HttpGrpcStatus::Absent),
            Ok(&b"abc"[..])
        );
        assert_eq!(
            unwrap_grpc_web_unary(&ok_with_trailers, HttpGrpcStatus::Error),
            Err(GrpcWebError::ErrorStatus)
        );
        assert_eq!(
            HttpGrpcStatus::parse_tag("absent"),
            Ok(HttpGrpcStatus::Absent)
        );
        assert_eq!(HttpGrpcStatus::parse_tag("ok"), Ok(HttpGrpcStatus::Ok));
        assert_eq!(
            HttpGrpcStatus::parse_tag("error"),
            Ok(HttpGrpcStatus::Error)
        );
        assert_eq!(
            HttpGrpcStatus::parse_tag("invalid"),
            Err(GrpcWebError::MalformedFrame)
        );

        let oversized = vec![0u8; MAX_GRPC_WEB_REQUEST_BYTES + 1];
        let err = frame_grpc_web_data(&oversized);
        assert_eq!(err, Err(GrpcWebError::FrameTooLarge));
        assert_eq!(
            grpc_web_error_code(&GrpcWebError::FrameTooLarge),
            "grpc_web_frame_too_large"
        );
    }
}
