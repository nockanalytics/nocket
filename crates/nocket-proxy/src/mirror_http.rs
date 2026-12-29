//! Bounded static HTTP/HTTPS mirror client over `hyper` + `tokio-rustls` (`ring` + `webpki-roots`).
//!
//! Security invariants:
//! - Accepts typed [`MirrorObject`] ONLY (no arbitrary path strings).
//! - Sends `GET` with `Accept-Encoding: identity` and `User-Agent` only — never sends cookies,
//!   credentials, query strings, or watched identities (`PRIV-01`).
//! - Refuses all HTTP `3xx` redirects fail-closed.
//! - Iterates ALL `Content-Encoding` headers (refusing any non-`"identity"` value) and ALL
//!   `Content-Length` headers (refusing unparseable, conflicting, or `> max_bytes` values).
//! - Sets explicit `hyper` header/window limits and enforces streaming body byte ceilings BEFORE
//!   extending buffers, under bounded `connect_timeout` and `request_timeout` deadlines.
//! - Aborts spawned connection drivers on drop/error/timeout via [`TaskAbortGuard`].
//! - Redacts all error messages (never echoes raw URLs or untrusted server bodies).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use http::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, HOST, RETRY_AFTER, USER_AGENT,
};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::config::EndpointUrl;
use crate::filter_mirror::MirrorObject;

const MAX_HTTP1_HEADERS: usize = 64;
const MAX_HTTP1_BUF_BYTES: usize = 64 * 1024;
const MAX_HTTP2_HEADER_LIST_BYTES: u32 = 16 * 1024;
const HTTP2_STREAM_WINDOW_BYTES: u32 = 256 * 1024;
const HTTP2_CONN_WINDOW_BYTES: u32 = 512 * 1024;
const MAX_INITIAL_BODY_ALLOC: usize = 64 * 1024;
const MAX_RATE_LIMIT_RETRIES: u32 = 3;

/// Closed, strictly redacted error enum for static mirror HTTP fetches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MirrorHttpError {
    TlsConfigFailed,
    CeilingExceeded,
    Timeout,
    ConnectFailed,
    HandshakeFailed,
    RequestFailed,
    RedirectRefused { status: u16 },
    HttpStatus { status: u16 },
    UnsupportedContentEncoding,
    InvalidContentLength,
    ResponseTooLarge { max_bytes: usize },
    BodyReadFailed,
}

impl fmt::Display for MirrorHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsConfigFailed => write!(f, "failed to initialize mirror TLS configuration"),
            Self::CeilingExceeded => {
                write!(f, "requested mirror fetch exceeds specification ceiling")
            }
            Self::Timeout => write!(f, "filter mirror HTTP request timed out"),
            Self::ConnectFailed => write!(f, "failed to connect to filter mirror"),
            Self::HandshakeFailed => write!(f, "filter mirror TLS/HTTP handshake failed"),
            Self::RequestFailed => write!(f, "filter mirror HTTP request failed"),
            Self::RedirectRefused { status } => {
                write!(
                    f,
                    "filter mirror returned HTTP redirect {status} (redirects refused)"
                )
            }
            Self::HttpStatus { status } => {
                write!(f, "filter mirror returned unexpected HTTP status {status}")
            }
            Self::UnsupportedContentEncoding => write!(
                f,
                "filter mirror returned unsupported Content-Encoding (expected identity)"
            ),
            Self::InvalidContentLength => {
                write!(
                    f,
                    "filter mirror returned invalid or conflicting Content-Length"
                )
            }
            Self::ResponseTooLarge { max_bytes } => {
                write!(
                    f,
                    "filter mirror response exceeded ceiling ({max_bytes} bytes)"
                )
            }
            Self::BodyReadFailed => write!(f, "failed reading filter mirror response body"),
        }
    }
}

impl std::error::Error for MirrorHttpError {}

/// Typed fetch abstraction over a static `filters/v1/` mirror.
pub trait MirrorFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        object: MirrorObject,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, MirrorHttpError>> + Send + 'a>>;
}

struct TaskAbortGuard {
    handle: JoinHandle<()>,
}

impl TaskAbortGuard {
    fn new(handle: JoinHandle<()>) -> Self {
        Self { handle }
    }
}

impl Drop for TaskAbortGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Bounded HTTP/1.1 + HTTP/2 static mirror client built on `hyper` + `rustls` (`ring`).
#[derive(Clone)]
pub struct HyperMirrorClient {
    origin: EndpointUrl,
    tls_connector: Option<TlsConnector>,
    connect_timeout: Duration,
    request_timeout: Duration,
    user_agent: String,
}

impl HyperMirrorClient {
    /// Construct a new client for a validated [`EndpointUrl`].
    pub fn new(
        origin: EndpointUrl,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, MirrorHttpError> {
        let tls_connector = if origin.is_https() {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            // Workspace pins `ring` (matching `tonic`'s `tls-ring` feature) for portable
            // deterministic builds across Linux and macOS cross-targets without `aws-lc-rs`.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut tls_cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|_| MirrorHttpError::TlsConfigFailed)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Some(TlsConnector::from(Arc::new(tls_cfg)))
        } else {
            None
        };

        Ok(Self {
            origin,
            tls_connector,
            connect_timeout,
            request_timeout,
            user_agent: format!("nocket/{}", env!("CARGO_PKG_VERSION")),
        })
    }

    pub fn origin(&self) -> &EndpointUrl {
        &self.origin
    }

    async fn fetch_inner(
        &self,
        object: MirrorObject,
        max_bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, FetchOutcomeErr> {
        if max_bytes == 0 || max_bytes > object.default_ceiling() {
            return Err(FetchOutcomeErr::Fatal(MirrorHttpError::CeilingExceeded));
        }
        let wire_path = object.as_wire_path();
        let host = self.origin.canonical_host();
        let port = self.origin.port();

        // Single shared connect+TLS deadline capped by overall request deadline.
        let connect_deadline = (tokio::time::Instant::now() + self.connect_timeout).min(deadline);
        let tcp =
            tokio::time::timeout_at(connect_deadline, TcpStream::connect((host.as_str(), port)))
                .await
                .map_err(|_| FetchOutcomeErr::Fatal(MirrorHttpError::Timeout))?
                .map_err(|_| FetchOutcomeErr::Fatal(MirrorHttpError::ConnectFailed))?;
        let _ = tcp.set_nodelay(true);

        let (resp, _driver_guard) = if let Some(connector) = &self.tls_connector {
            let server_name = ServerName::try_from(host)
                .map_err(|_| FetchOutcomeErr::Fatal(MirrorHttpError::TlsConfigFailed))?;
            let tls_stream =
                tokio::time::timeout_at(connect_deadline, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| FetchOutcomeErr::Fatal(MirrorHttpError::Timeout))?
                    .map_err(|_| FetchOutcomeErr::Fatal(MirrorHttpError::HandshakeFailed))?;

            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if negotiated_h2 {
                self.send_http2(tls_stream, &wire_path)
                    .await
                    .map_err(FetchOutcomeErr::Fatal)?
            } else {
                self.send_http1(tls_stream, &wire_path)
                    .await
                    .map_err(FetchOutcomeErr::Fatal)?
            }
        } else {
            self.send_http1(tcp, &wire_path)
                .await
                .map_err(FetchOutcomeErr::Fatal)?
        };

        read_checked_response(resp, max_bytes).await
    }

    async fn fetch_with_rate_limit_retry(
        &self,
        object: MirrorObject,
        max_bytes: usize,
    ) -> Result<Vec<u8>, MirrorHttpError> {
        let deadline = tokio::time::Instant::now() + self.request_timeout;
        let mut attempt = 0u32;
        loop {
            match tokio::time::timeout_at(deadline, self.fetch_inner(object, max_bytes, deadline))
                .await
                .map_err(|_| MirrorHttpError::Timeout)?
            {
                Ok(bytes) => return Ok(bytes),
                Err(FetchOutcomeErr::RateLimited(Some(delay)))
                    if attempt < MAX_RATE_LIMIT_RETRIES =>
                {
                    let now = tokio::time::Instant::now();
                    if now.checked_add(delay).is_none_or(|wake| wake >= deadline) {
                        return Err(MirrorHttpError::HttpStatus { status: 429 });
                    }
                    attempt += 1;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
                Err(FetchOutcomeErr::RateLimited(_)) => {
                    return Err(MirrorHttpError::HttpStatus { status: 429 });
                }
                Err(FetchOutcomeErr::Fatal(err)) => return Err(err),
            }
        }
    }

    async fn send_http1<IO>(
        &self,
        io: IO,
        wire_path: &str,
    ) -> Result<(http::Response<Incoming>, TaskAbortGuard), MirrorHttpError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::Builder::new()
            .max_headers(MAX_HTTP1_HEADERS)
            .max_buf_size(MAX_HTTP1_BUF_BYTES)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|_| MirrorHttpError::HandshakeFailed)?;
        let guard = TaskAbortGuard::new(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let uri: Uri = format!("/{wire_path}")
            .parse()
            .map_err(|_| MirrorHttpError::RequestFailed)?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(HOST, self.origin.authority_without_default_port())
            .header(ACCEPT_ENCODING, "identity")
            .header(USER_AGENT, &self.user_agent)
            .body(Empty::<Bytes>::new())
            .map_err(|_| MirrorHttpError::RequestFailed)?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|_| MirrorHttpError::RequestFailed)?;
        Ok((resp, guard))
    }

    async fn send_http2<IO>(
        &self,
        io: IO,
        wire_path: &str,
    ) -> Result<(http::Response<Incoming>, TaskAbortGuard), MirrorHttpError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(MAX_HTTP2_HEADER_LIST_BYTES)
            .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|_| MirrorHttpError::HandshakeFailed)?;
        let guard = TaskAbortGuard::new(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let uri: Uri = format!("{}/{wire_path}", self.origin.origin_for_http2())
            .parse()
            .map_err(|_| MirrorHttpError::RequestFailed)?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(ACCEPT_ENCODING, "identity")
            .header(USER_AGENT, &self.user_agent)
            .body(Empty::<Bytes>::new())
            .map_err(|_| MirrorHttpError::RequestFailed)?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|_| MirrorHttpError::RequestFailed)?;
        Ok((resp, guard))
    }
}

impl MirrorFetcher for HyperMirrorClient {
    fn fetch<'a>(
        &'a self,
        object: MirrorObject,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, MirrorHttpError>> + Send + 'a>> {
        Box::pin(async move { self.fetch_with_rate_limit_retry(object, max_bytes).await })
    }
}

enum FetchOutcomeErr {
    RateLimited(Option<Duration>),
    Fatal(MirrorHttpError),
}

/// Strict RFC 9110 `delta-seconds` (`1*DIGIT`) parser; returns `None` on missing or non-numeric
/// values so callers fail closed without inventing a silent default sleep.
fn parse_retry_after_delay(headers: &http::HeaderMap) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs))
}

/// Strict RFC 9110 §8.6 `Content-Length` parser (`1*DIGIT`, rejects `+5`, `-1`, etc.).
fn parse_ascii_decimal_usize(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

async fn read_checked_response(
    resp: http::Response<Incoming>,
    max_bytes: usize,
) -> Result<Vec<u8>, FetchOutcomeErr> {
    let status = resp.status();
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Err(FetchOutcomeErr::RateLimited(parse_retry_after_delay(
            resp.headers(),
        )));
    }
    if status.is_redirection() {
        return Err(FetchOutcomeErr::Fatal(MirrorHttpError::RedirectRefused {
            status: status.as_u16(),
        }));
    }
    if status != StatusCode::OK {
        return Err(FetchOutcomeErr::Fatal(MirrorHttpError::HttpStatus {
            status: status.as_u16(),
        }));
    }

    // Check EVERY Content-Encoding header (refuse multi-header bypasses & non-UTF8).
    for val in resp.headers().get_all(CONTENT_ENCODING) {
        let Ok(s) = val.to_str() else {
            return Err(FetchOutcomeErr::Fatal(
                MirrorHttpError::UnsupportedContentEncoding,
            ));
        };
        if !s.trim().eq_ignore_ascii_case("identity") {
            return Err(FetchOutcomeErr::Fatal(
                MirrorHttpError::UnsupportedContentEncoding,
            ));
        }
    }

    // Check EVERY Content-Length header (RFC 9110 `1*DIGIT`; refuse conflicting or over-ceiling).
    let mut declared_len: Option<usize> = None;
    for val in resp.headers().get_all(CONTENT_LENGTH) {
        let Ok(s) = val.to_str() else {
            return Err(FetchOutcomeErr::Fatal(
                MirrorHttpError::InvalidContentLength,
            ));
        };
        let Some(parsed) = parse_ascii_decimal_usize(s) else {
            return Err(FetchOutcomeErr::Fatal(
                MirrorHttpError::InvalidContentLength,
            ));
        };
        if parsed > max_bytes {
            return Err(FetchOutcomeErr::Fatal(MirrorHttpError::ResponseTooLarge {
                max_bytes,
            }));
        }
        if let Some(prev) = declared_len {
            if prev != parsed {
                return Err(FetchOutcomeErr::Fatal(
                    MirrorHttpError::InvalidContentLength,
                ));
            }
        } else {
            declared_len = Some(parsed);
        }
    }

    let init_cap = declared_len
        .unwrap_or(0)
        .min(max_bytes)
        .min(MAX_INITIAL_BODY_ALLOC);
    let mut out = Vec::with_capacity(init_cap);
    let mut body = resp.into_body();
    while let Some(frame_res) = body.frame().await {
        let frame =
            frame_res.map_err(|_| FetchOutcomeErr::Fatal(MirrorHttpError::BodyReadFailed))?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(FetchOutcomeErr::Fatal(MirrorHttpError::ResponseTooLarge {
                    max_bytes,
                }));
            }
            out.extend_from_slice(chunk);
        }
    }
    if let Some(expected) = declared_len {
        if out.len() != expected {
            return Err(FetchOutcomeErr::Fatal(
                MirrorHttpError::InvalidContentLength,
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::filter_mirror::MAX_FILTER_HEAD_JSON_BYTES;

    async fn serve_one_raw_response(raw_response: Vec<u8>) -> (EndpointUrl, JoinHandle<String>) {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind loopback: {e}"),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("local_addr: {e}"),
        };
        let handle = tokio::spawn(async move {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return String::new(),
            };
            let mut req_buf = vec![0u8; 4096];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let _ = sock.write_all(&raw_response).await;
            let _ = sock.shutdown().await;
            String::from_utf8_lossy(&req_buf[..n]).into_owned()
        });
        let origin = match EndpointUrl::parse(&format!("http://{addr}")) {
            Ok(u) => u,
            Err(e) => panic!("parse url: {e}"),
        };
        (origin, handle)
    }

    #[tokio::test]
    async fn mirror_http_enforces_headers_redirects_encoding_streaming_ceiling_and_timeout() {
        // 1. 200 OK exact bytes + verifies outbound Accept-Encoding: identity and minimal headers.
        let (origin, req_task) = serve_one_raw_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
        )
        .await;
        let client =
            match HyperMirrorClient::new(origin, Duration::from_secs(2), Duration::from_secs(2)) {
                Ok(c) => c,
                Err(e) => panic!("client: {e}"),
            };
        let got = match client
            .fetch(MirrorObject::Head, MAX_FILTER_HEAD_JSON_BYTES)
            .await
        {
            Ok(b) => b,
            Err(e) => panic!("200 OK fetch: {e}"),
        };
        assert_eq!(got, b"hello");
        let raw_req = match req_task.await {
            Ok(s) => s,
            Err(e) => panic!("join: {e}"),
        };
        assert!(raw_req.starts_with("GET /filters/v1/head.json HTTP/1.1\r\n"));
        assert!(raw_req
            .to_ascii_lowercase()
            .contains("accept-encoding: identity\r\n"));

        // 2. 302 redirect refused fail-closed.
        let (origin, _) = serve_one_raw_response(
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let client =
            match HyperMirrorClient::new(origin, Duration::from_secs(2), Duration::from_secs(2)) {
                Ok(c) => c,
                Err(e) => panic!("{e}"),
            };
        assert_eq!(
            client.fetch(MirrorObject::Head, 1024).await,
            Err(MirrorHttpError::RedirectRefused { status: 302 })
        );

        // 3. Multi-header Content-Encoding bypass (identity + gzip) refused fail-closed.
        let (origin, _) = serve_one_raw_response(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nhi"
                .to_vec(),
        )
        .await;
        let client =
            match HyperMirrorClient::new(origin, Duration::from_secs(2), Duration::from_secs(2)) {
                Ok(c) => c,
                Err(e) => panic!("{e}"),
            };
        assert_eq!(
            client.fetch(MirrorObject::Head, 1024).await,
            Err(MirrorHttpError::UnsupportedContentEncoding)
        );

        // 4. Streaming chunked body exceeding max_bytes (no Content-Length) refused fail-closed.
        let (origin, _) = serve_one_raw_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n123456\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let client =
            match HyperMirrorClient::new(origin, Duration::from_secs(2), Duration::from_secs(2)) {
                Ok(c) => c,
                Err(e) => panic!("{e}"),
            };
        assert_eq!(
            client.fetch(MirrorObject::Head, 5).await,
            Err(MirrorHttpError::ResponseTooLarge { max_bytes: 5 })
        );

        // 5. Stalled socket hits request timeout.
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("{e}"),
        };
        let stall_addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("{e}"),
        };
        let _stall_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let origin = match EndpointUrl::parse(&format!("http://{stall_addr}")) {
            Ok(u) => u,
            Err(e) => panic!("{e}"),
        };
        let client = match HyperMirrorClient::new(
            origin,
            Duration::from_millis(150),
            Duration::from_millis(150),
        ) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(
            client.fetch(MirrorObject::Head, 1024).await,
            Err(MirrorHttpError::Timeout)
        );

        // 6. HTTP 429 Retry-After backoff retries once and succeeds on 200 OK.
        let rl_listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("{e}"),
        };
        let rl_addr = match rl_listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("{e}"),
        };
        let _rl_task = tokio::spawn(async move {
            for attempt in 0u8..2 {
                if let Ok((mut sock, _)) = rl_listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp: &[u8] = if attempt == 0 {
                        b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    };
                    let _ = sock.write_all(resp).await;
                    let _ = sock.shutdown().await;
                }
            }
        });
        let rl_origin = match EndpointUrl::parse(&format!("http://{rl_addr}")) {
            Ok(u) => u,
            Err(e) => panic!("{e}"),
        };
        let rl_client =
            match HyperMirrorClient::new(rl_origin, Duration::from_secs(2), Duration::from_secs(5))
            {
                Ok(c) => c,
                Err(e) => panic!("{e}"),
            };
        assert_eq!(
            rl_client.fetch(MirrorObject::Head, 1024).await,
            Ok(b"ok".to_vec())
        );

        // 7. Signed Content-Length (`+5`) refused fail-closed per RFC 9110 `1*DIGIT`, and
        //    truncated body shorter than declared Content-Length fails closed.
        assert_eq!(parse_ascii_decimal_usize("+5"), None);
        assert_eq!(parse_ascii_decimal_usize("-1"), None);
        assert_eq!(parse_ascii_decimal_usize("5"), Some(5));

        let (origin_trunc, _) = serve_one_raw_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhi".to_vec(),
        )
        .await;
        let client_trunc = match HyperMirrorClient::new(
            origin_trunc,
            Duration::from_secs(2),
            Duration::from_secs(2),
        ) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert!(matches!(
            client_trunc.fetch(MirrorObject::Head, 1024).await,
            Err(MirrorHttpError::BodyReadFailed | MirrorHttpError::InvalidContentLength)
        ));

        // 8. HTTP 429 missing Retry-After OR Retry-After exceeding request_timeout fails closed
        //    immediately (zero silent 2s sleep, strictly bounded by `--timeout-secs`).
        let (origin_no_hdr, _) = serve_one_raw_response(
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        )
        .await;
        let client_no_hdr = match HyperMirrorClient::new(
            origin_no_hdr,
            Duration::from_secs(2),
            Duration::from_secs(5),
        ) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(
            client_no_hdr.fetch(MirrorObject::Head, 1024).await,
            Err(MirrorHttpError::HttpStatus { status: 429 })
        );

        let (origin_over_budget, _) = serve_one_raw_response(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 10\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        )
        .await;
        let client_short = match HyperMirrorClient::new(
            origin_over_budget,
            Duration::from_secs(1),
            Duration::from_secs(2),
        ) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        let started = tokio::time::Instant::now();
        assert_eq!(
            client_short.fetch(MirrorObject::Head, 1024).await,
            Err(MirrorHttpError::HttpStatus { status: 429 })
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "over-budget Retry-After must fail fast without sleeping"
        );
    }
}
