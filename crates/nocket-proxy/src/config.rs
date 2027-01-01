//! Endpoint URL validation, TLS policy, and `VaneConfig` construction.
//!
//! Security invariants:
//! - `https://` is required for all non-loopback endpoints.
//! - Plaintext `http://` is permitted ONLY for numeric IP loopback literals (`127.0.0.1`, `[::1]`,
//!   or IPv4-mapped loopback); `http://localhost` is strictly refused (`PlaintextRemoteEndpoint`).
//! - Embedded credentials (`user:pass@`), port `0`, trailing DNS dots, query strings, fragments,
//!   and non-root paths are rejected with redacted error messages that never echo raw URLs.
//! - Canonical deduplication folds scheme/host case, default ports, IPv6 spellings, and
//!   IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` == `127.0.0.1`).

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use http::Uri;
use nocket_core::quorum::{
    KofN, KofNError, SkewPolicy, UpstreamId, DEFAULT_MAX_HEIGHT_SKEW, MAX_UPSTREAMS,
};
use nocket_core::reducer::MAX_IN_FLIGHT_REQUESTS;

/// Default independent mainnet Nockchain public gRPC endpoints (`2-of-2`).
pub const DEFAULT_ENDPOINTS: [&str; 2] =
    ["https://grpc.nockanalytics.com", "https://api.nockscan.com"];
/// Default TCP/TLS connection timeout (seconds).
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 5;
/// Default per-RPC unary timeout (seconds).
pub const DEFAULT_RPC_TIMEOUT_SECS: u64 = 15;
/// Minimum allowed per-RPC timeout (seconds).
pub const MIN_RPC_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed per-RPC timeout (seconds).
pub const MAX_RPC_TIMEOUT_SECS: u64 = 120;
/// Default number of retries on transient `HeightSkew` across independent upstreams.
pub const DEFAULT_MAX_SKEW_RETRIES: usize = 3;
/// Maximum cumulative notes accumulated in one CLI `balance` command.
pub use nocket_core::rpc::MAX_BALANCE_NOTES as MAX_CLI_BALANCE_NOTES;
/// Maximum balance pages fetched in one CLI `balance` command.
pub use nocket_core::rpc::MAX_BALANCE_PAGES as MAX_CLI_BALANCE_PAGES;
/// Number of recent blocks requested by `status`.
pub const STATUS_BLOCKS_LIMIT: u32 = 5;
/// Default loopback bind address for `nocket serve`.
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:50051";
/// Maximum concurrent unary RPCs served by `nocket serve` (strictly below `MAX_IN_FLIGHT_REQUESTS`).
pub const MAX_CONCURRENT_SERVER_RPCS: usize = 64;

const _: () = assert!(MAX_CONCURRENT_SERVER_RPCS < MAX_IN_FLIGHT_REQUESTS);

/// Strictly validated loopback-only socket address (`127.0.0.1` or `[::1]`, non-zero port)
/// for `nocket serve`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ListenAddr(SocketAddr);

impl ListenAddr {
    /// Parse a loopback bind address, refusing non-loopback IPs (`0.0.0.0`, `[::]`,
    /// IPv4-mapped IPv6, LAN/public IPs) and port `0`.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let addr = SocketAddr::from_str(raw).map_err(|_| ConfigError::InvalidListenAddr)?;
        if addr.port() == 0 {
            return Err(ConfigError::InvalidPort);
        }
        let is_pure_loopback = match addr.ip() {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback() && v6.to_ipv4_mapped().is_none(),
        };
        if !is_pure_loopback {
            return Err(ConfigError::NonLoopbackBindAddress);
        }
        Ok(Self(addr))
    }

    pub const fn socket_addr(self) -> SocketAddr {
        self.0
    }
}

/// Validated transport scheme.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Canonicalized endpoint host (IP literal or normalized lowercase DNS name).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CanonicalHost {
    Ip(IpAddr),
    Dns(String),
}

/// Strictly validated, canonicalized gRPC endpoint URL.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct EndpointUrl {
    scheme: Scheme,
    host: CanonicalHost,
    port: u16,
}

impl EndpointUrl {
    /// Parse and validate a raw endpoint URL string, failing closed on any policy violation.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        if raw.is_empty() {
            return Err(ConfigError::InvalidUrl);
        }
        if raw.contains('#') {
            return Err(ConfigError::InvalidPathOrQuery);
        }

        let uri = Uri::from_str(raw).map_err(|_| ConfigError::InvalidUrl)?;
        let scheme = match uri.scheme_str() {
            Some(s) if s.eq_ignore_ascii_case("https") => Scheme::Https,
            Some(s) if s.eq_ignore_ascii_case("http") => Scheme::Http,
            Some(_) => return Err(ConfigError::UnsupportedScheme),
            None => return Err(ConfigError::InvalidUrl),
        };

        let authority = uri.authority().ok_or(ConfigError::InvalidUrl)?;
        if authority.as_str().contains('@') {
            return Err(ConfigError::EmbeddedCredentials);
        }

        if uri.query().is_some() || !matches!(uri.path(), "" | "/") {
            return Err(ConfigError::InvalidPathOrQuery);
        }

        let (raw_host, port_opt) = split_authority_host_port(authority.as_str())?;
        let port = match port_opt {
            Some(0) => return Err(ConfigError::InvalidPort),
            Some(p) => p,
            None => scheme.default_port(),
        };

        let host = parse_canonical_host(raw_host)?;

        if scheme == Scheme::Http {
            match host {
                CanonicalHost::Ip(ip) if ip.is_loopback() => {}
                _ => return Err(ConfigError::PlaintextRemoteEndpoint),
            }
        }

        Ok(Self { scheme, host, port })
    }

    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub const fn is_https(&self) -> bool {
        matches!(self.scheme, Scheme::Https)
    }

    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Canonical host without IPv6 brackets (safe for `rustls` `ServerName` / `domain_name`).
    pub fn canonical_host(&self) -> String {
        match &self.host {
            CanonicalHost::Ip(ip) => ip.to_string(),
            CanonicalHost::Dns(name) => name.clone(),
        }
    }

    /// Canonical HTTP `Host` / HTTP/2 `:authority` value omitting default scheme ports (`80`/`443`).
    pub fn authority_without_default_port(&self) -> String {
        let omit_port = self.port == self.scheme.default_port();
        match (&self.host, omit_port) {
            (CanonicalHost::Ip(IpAddr::V6(v6)), true) => format!("[{v6}]"),
            (CanonicalHost::Ip(IpAddr::V6(v6)), false) => format!("[{v6}]:{}", self.port),
            (CanonicalHost::Ip(IpAddr::V4(v4)), true) => v4.to_string(),
            (CanonicalHost::Ip(IpAddr::V4(v4)), false) => format!("{v4}:{}", self.port),
            (CanonicalHost::Dns(name), true) => name.clone(),
            (CanonicalHost::Dns(name), false) => format!("{name}:{}", self.port),
        }
    }

    /// Canonical `scheme://authority` origin omitting default scheme ports (for HTTP/2 request URIs).
    pub fn origin_for_http2(&self) -> String {
        format!(
            "{}://{}",
            self.scheme.as_str(),
            self.authority_without_default_port()
        )
    }

    /// Canonical `scheme://host:port` URI (with IPv6 brackets when applicable).
    pub fn canonical_uri(&self) -> String {
        match &self.host {
            CanonicalHost::Ip(IpAddr::V6(v6)) => {
                format!("{}://[{v6}]:{}", self.scheme.as_str(), self.port)
            }
            CanonicalHost::Ip(IpAddr::V4(v4)) => {
                format!("{}://{v4}:{}", self.scheme.as_str(), self.port)
            }
            CanonicalHost::Dns(name) => {
                format!("{}://{name}:{}", self.scheme.as_str(), self.port)
            }
        }
    }
}

fn split_authority_host_port(auth: &str) -> Result<(&str, Option<u16>), ConfigError> {
    if auth.is_empty() {
        return Err(ConfigError::InvalidHost);
    }
    if auth.starts_with('[') {
        let close = auth.find(']').ok_or(ConfigError::InvalidHost)?;
        let host = &auth[..=close];
        let rest = &auth[close + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        let port_str = rest.strip_prefix(':').ok_or(ConfigError::InvalidHost)?;
        if port_str.is_empty() {
            return Err(ConfigError::InvalidPort);
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ConfigError::InvalidPort)?;
        return Ok((host, Some(port)));
    }

    let mut parts = auth.split(':');
    let host = parts.next().ok_or(ConfigError::InvalidHost)?;
    match (parts.next(), parts.next()) {
        (None, None) => Ok((host, None)),
        (Some(port_str), None) => {
            if port_str.is_empty() {
                return Err(ConfigError::InvalidPort);
            }
            let port = port_str
                .parse::<u16>()
                .map_err(|_| ConfigError::InvalidPort)?;
            Ok((host, Some(port)))
        }
        (_, Some(_)) => Err(ConfigError::InvalidHost),
    }
}

fn parse_canonical_host(raw_host: &str) -> Result<CanonicalHost, ConfigError> {
    if raw_host.is_empty() {
        return Err(ConfigError::InvalidHost);
    }

    if let Some(bracketed) = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let v6 = Ipv6Addr::from_str(bracketed).map_err(|_| ConfigError::InvalidHost)?;
        return Ok(match v6.to_ipv4_mapped() {
            Some(v4) => CanonicalHost::Ip(IpAddr::V4(v4)),
            None => CanonicalHost::Ip(IpAddr::V6(v6)),
        });
    }

    if let Ok(v4) = Ipv4Addr::from_str(raw_host) {
        return Ok(CanonicalHost::Ip(IpAddr::V4(v4)));
    }

    if raw_host.len() > 253 || raw_host.starts_with('.') || raw_host.ends_with('.') {
        return Err(ConfigError::InvalidHost);
    }

    for label in raw_host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ConfigError::InvalidHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ConfigError::InvalidHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ConfigError::InvalidHost);
        }
    }

    Ok(CanonicalHost::Dns(raw_host.to_ascii_lowercase()))
}

/// Closed, strictly redacted error enum for endpoint and vane configuration.
///
/// `Display` intentionally omits raw input URLs so embedded credentials or ANSI sequences
/// can never be echoed to terminal logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    InvalidUrl,
    UnsupportedScheme,
    EmbeddedCredentials,
    InvalidPathOrQuery,
    InvalidPort,
    InvalidHost,
    PlaintextRemoteEndpoint,
    InvalidListenAddr,
    NonLoopbackBindAddress,
    DuplicateEndpoint { index: usize },
    InvalidTimeout,
    InvalidQuorum(KofNError),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => write!(f, "invalid endpoint URL syntax (redacted)"),
            Self::UnsupportedScheme => {
                write!(f, "unsupported endpoint scheme (expected https or loopback http)")
            }
            Self::EmbeddedCredentials => {
                write!(f, "endpoint URL must not contain embedded credentials (redacted)")
            }
            Self::InvalidPathOrQuery => {
                write!(f, "endpoint URL must not contain a non-root path, query, or fragment")
            }
            Self::InvalidPort => write!(f, "endpoint URL contains an invalid or zero port"),
            Self::InvalidHost => write!(f, "endpoint URL contains an invalid host"),
            Self::PlaintextRemoteEndpoint => write!(
                f,
                "plaintext http:// is permitted only for numeric loopback IP literals (127.0.0.1 or [::1])"
            ),
            Self::InvalidListenAddr => {
                write!(f, "invalid listen address (expected loopback IP:PORT)")
            }
            Self::NonLoopbackBindAddress => write!(
                f,
                "nocket serve refuses non-loopback bind addresses (use 127.0.0.1:<port> or [::1]:<port>)"
            ),
            Self::DuplicateEndpoint { index } => {
                write!(f, "endpoint at index {index} duplicates an earlier canonical endpoint")
            }
            Self::InvalidTimeout => write!(
                f,
                "RPC timeout must be between {MIN_RPC_TIMEOUT_SECS}s and {MAX_RPC_TIMEOUT_SECS}s"
            ),
            Self::InvalidQuorum(err) => write!(f, "invalid quorum policy: {err}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Validated runtime configuration for [`crate::driver::VaneDriver`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaneConfig {
    endpoints: Vec<EndpointUrl>,
    k_of_n: KofN,
    skew_policy: SkewPolicy,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    skew_retries: usize,
}

impl VaneConfig {
    /// Construct a validated vane configuration from raw endpoint URL strings.
    pub fn new(
        raw_endpoints: &[String],
        quorum: Option<usize>,
        max_height_skew: u64,
        connect_timeout: Duration,
        rpc_timeout: Duration,
        skew_retries: usize,
    ) -> Result<Self, ConfigError> {
        if raw_endpoints.is_empty() {
            return Err(ConfigError::InvalidQuorum(KofNError::EmptyUpstreams));
        }
        if raw_endpoints.len() > MAX_UPSTREAMS {
            return Err(ConfigError::InvalidQuorum(KofNError::TooManyUpstreams));
        }
        let min_rpc = Duration::from_secs(MIN_RPC_TIMEOUT_SECS);
        let max_rpc = Duration::from_secs(MAX_RPC_TIMEOUT_SECS);
        if rpc_timeout < min_rpc || rpc_timeout > max_rpc {
            return Err(ConfigError::InvalidTimeout);
        }
        if connect_timeout.is_zero() || connect_timeout > rpc_timeout {
            return Err(ConfigError::InvalidTimeout);
        }

        let mut endpoints = Vec::with_capacity(raw_endpoints.len());
        let mut seen = BTreeSet::new();
        for (index, raw) in raw_endpoints.iter().enumerate() {
            let parsed = EndpointUrl::parse(raw)?;
            if !seen.insert(parsed.clone()) {
                return Err(ConfigError::DuplicateEndpoint { index });
            }
            endpoints.push(parsed);
        }

        let ids: Vec<UpstreamId> = (0..endpoints.len())
            .map(|idx| UpstreamId(idx as u16))
            .collect();
        let k = quorum.unwrap_or(endpoints.len());
        let k_of_n = KofN::new(k, ids).map_err(ConfigError::InvalidQuorum)?;

        Ok(Self {
            endpoints,
            k_of_n,
            skew_policy: SkewPolicy { max_height_skew },
            connect_timeout,
            rpc_timeout,
            skew_retries,
        })
    }

    /// Build the default mainnet `2-of-2` configuration (`DEFAULT_ENDPOINTS`).
    pub fn default_mainnet() -> Result<Self, ConfigError> {
        let raw: Vec<String> = DEFAULT_ENDPOINTS.iter().map(|s| (*s).to_owned()).collect();
        Self::new(
            &raw,
            None,
            DEFAULT_MAX_HEIGHT_SKEW,
            Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            Duration::from_secs(DEFAULT_RPC_TIMEOUT_SECS),
            DEFAULT_MAX_SKEW_RETRIES,
        )
    }

    pub fn endpoints(&self) -> &[EndpointUrl] {
        &self.endpoints
    }

    pub fn k_of_n(&self) -> &KofN {
        &self.k_of_n
    }

    pub const fn skew_policy(&self) -> SkewPolicy {
        self.skew_policy
    }

    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub const fn rpc_timeout(&self) -> Duration {
        self.rpc_timeout
    }

    pub const fn skew_retries(&self) -> usize {
        self.skew_retries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        v.to_owned()
    }

    fn must<T, E: fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("{ctx}: {e:?}"),
        }
    }

    #[test]
    fn default_mainnet_is_two_of_two_https() {
        let cfg = must(VaneConfig::default_mainnet(), "default mainnet config");
        assert_eq!(cfg.k_of_n().k(), 2);
        assert_eq!(cfg.k_of_n().n(), 2);
        assert!(cfg.endpoints().iter().all(EndpointUrl::is_https));
        assert_eq!(
            cfg.endpoints()[0].canonical_uri(),
            "https://grpc.nockanalytics.com:443"
        );
        assert_eq!(
            cfg.endpoints()[1].canonical_uri(),
            "https://api.nockscan.com:443"
        );
    }

    #[test]
    fn allows_numeric_loopback_http_and_refuses_localhost_or_remote_http() {
        let v4 = must(EndpointUrl::parse("http://127.0.0.1:50051"), "v4 loopback");
        assert!(!v4.is_https());
        assert_eq!(v4.canonical_host(), "127.0.0.1");
        assert_eq!(v4.canonical_uri(), "http://127.0.0.1:50051");

        let v6 = must(EndpointUrl::parse("http://[::1]:50051"), "v6 loopback");
        assert!(!v6.is_https());
        assert_eq!(v6.canonical_host(), "::1");
        assert_eq!(v6.canonical_uri(), "http://[::1]:50051");

        assert_eq!(
            EndpointUrl::parse("http://localhost:50051"),
            Err(ConfigError::PlaintextRemoteEndpoint)
        );
        assert_eq!(
            EndpointUrl::parse("http://grpc.nockanalytics.com"),
            Err(ConfigError::PlaintextRemoteEndpoint)
        );
    }

    #[test]
    fn refuses_trailing_dot_port_zero_query_path_and_redacts_credentials() {
        assert_eq!(
            EndpointUrl::parse("https://grpc.nockanalytics.com."),
            Err(ConfigError::InvalidHost)
        );
        assert_eq!(
            EndpointUrl::parse("https://grpc.nockanalytics.com:0"),
            Err(ConfigError::InvalidPort)
        );
        assert_eq!(
            EndpointUrl::parse("https://grpc.nockanalytics.com/extra"),
            Err(ConfigError::InvalidPathOrQuery)
        );
        assert_eq!(
            EndpointUrl::parse("https://grpc.nockanalytics.com/?foo=bar"),
            Err(ConfigError::InvalidPathOrQuery)
        );
        assert_eq!(
            EndpointUrl::parse("https://grpc.nockanalytics.com/#frag"),
            Err(ConfigError::InvalidPathOrQuery)
        );

        let err = match EndpointUrl::parse("https://user:supersecret@grpc.nockanalytics.com") {
            Ok(v) => panic!("embedded credentials must be refused, got {v:?}"),
            Err(e) => e,
        };
        assert_eq!(err, ConfigError::EmbeddedCredentials);
        let msg = err.to_string();
        assert!(!msg.contains("supersecret"));
        assert!(!msg.contains("user"));
        assert!(!msg.contains("grpc.nockanalytics.com"));
    }

    #[test]
    fn canonical_dedup_catches_case_default_port_ipv6_and_ipv4_mapped_aliases() {
        let dur = Duration::from_secs(5);
        assert_eq!(
            VaneConfig::new(
                &[
                    s("https://grpc.nockanalytics.com"),
                    s("https://GRPC.NOCKANALYTICS.COM:443/"),
                ],
                None,
                DEFAULT_MAX_HEIGHT_SKEW,
                dur,
                dur,
                DEFAULT_MAX_SKEW_RETRIES,
            ),
            Err(ConfigError::DuplicateEndpoint { index: 1 })
        );

        assert_eq!(
            VaneConfig::new(
                &[s("http://[::1]:50051"), s("http://[0:0:0:0:0:0:0:1]:50051"),],
                None,
                DEFAULT_MAX_HEIGHT_SKEW,
                dur,
                dur,
                DEFAULT_MAX_SKEW_RETRIES,
            ),
            Err(ConfigError::DuplicateEndpoint { index: 1 })
        );

        assert_eq!(
            VaneConfig::new(
                &[
                    s("http://127.0.0.1:50051"),
                    s("http://[::ffff:127.0.0.1]:50051"),
                ],
                None,
                DEFAULT_MAX_HEIGHT_SKEW,
                dur,
                dur,
                DEFAULT_MAX_SKEW_RETRIES,
            ),
            Err(ConfigError::DuplicateEndpoint { index: 1 })
        );
    }

    #[test]
    fn https_ipv6_keeps_unbracketed_domain_name_and_bracketed_uri() {
        let ep = must(EndpointUrl::parse("https://[::1]"), "https ipv6");
        assert_eq!(ep.canonical_host(), "::1");
        assert_eq!(ep.canonical_uri(), "https://[::1]:443");
        assert_eq!(ep.authority_without_default_port(), "[::1]");
        assert_eq!(ep.origin_for_http2(), "https://[::1]");

        let ep_port = must(EndpointUrl::parse("https://[::1]:8443"), "https ipv6 port");
        assert_eq!(ep_port.authority_without_default_port(), "[::1]:8443");
        assert_eq!(ep_port.origin_for_http2(), "https://[::1]:8443");

        let ep_dns = must(
            EndpointUrl::parse("https://snapshots.nockanalytics.com"),
            "https dns default port",
        );
        assert_eq!(
            ep_dns.authority_without_default_port(),
            "snapshots.nockanalytics.com"
        );
        assert_eq!(
            ep_dns.origin_for_http2(),
            "https://snapshots.nockanalytics.com"
        );

        let ep_http = must(EndpointUrl::parse("http://127.0.0.1:8080"), "http v4 port");
        assert_eq!(ep_http.authority_without_default_port(), "127.0.0.1:8080");
        assert_eq!(ep_http.origin_for_http2(), "http://127.0.0.1:8080");
    }

    #[test]
    fn listen_addr_allows_loopback_and_refuses_wildcard_remote_mapped_and_port_zero() {
        let v4 = must(ListenAddr::parse("127.0.0.1:50051"), "loopback v4");
        assert_eq!(v4.socket_addr().port(), 50051);
        let v6 = must(ListenAddr::parse("[::1]:50051"), "loopback v6");
        assert_eq!(v6.socket_addr().port(), 50051);

        assert_eq!(
            ListenAddr::parse("0.0.0.0:50051"),
            Err(ConfigError::NonLoopbackBindAddress)
        );
        assert_eq!(
            ListenAddr::parse("[::]:50051"),
            Err(ConfigError::NonLoopbackBindAddress)
        );
        assert_eq!(
            ListenAddr::parse("[::ffff:127.0.0.1]:50051"),
            Err(ConfigError::NonLoopbackBindAddress)
        );
        assert_eq!(
            ListenAddr::parse("192.168.1.10:50051"),
            Err(ConfigError::NonLoopbackBindAddress)
        );
        assert_eq!(
            ListenAddr::parse("127.0.0.1:0"),
            Err(ConfigError::InvalidPort)
        );
        assert_eq!(
            ListenAddr::parse("localhost:50051"),
            Err(ConfigError::InvalidListenAddr)
        );
    }
}
