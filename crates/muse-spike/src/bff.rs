//! HTTPS BFF client + pinned web identity (cycle 16, blocker 1+3).
//!
//! The live BFF leg (`muse.ai/api/*`, inventory §6.1) is a browser
//! `fetch(..., {credentials: "include"})` in the original web client:
//! POSTs without browser Sec-Fetch headers get 403, and the TLS
//! fingerprint matters (inventory §6.1, PROJECT §3 — first gate of
//! the port). This module is the honest offline half of that leg:
//!
//! - rustls (ring provider, webpki roots, ALPN `http/1.1`) — a plain
//!   rustls ClientHello, NO impersonation. Whether Meta accepts it
//!   is exactly the live gate; a 403 classifies as
//!   `tls_or_secfetch_403` and stops for an owner decision
//!   (`live_plan::classify`), it is never retried or worked around.
//! - Sec-Fetch headers exactly as a same-origin browser fetch sends
//!   them (`same-origin` / `cors` / `empty`), plus the `Origin` a
//!   browser adds to non-GET fetches and a `Referer` of the origin
//!   root. Header *acceptance* by Meta stays UNVERIFIED until the
//!   live gate; the mock pins the shape server-side.
//! - One pinned identity: web (`app_id=hatch-web`, `app_version=2`,
//!   PrimaryWeb dial, web register body — inventory §5.1). The
//!   Windows identity exists as a named value only so mixing can be
//!   refused by name; the spike chain refuses to run with it and
//!   never falls back to it automatically (LIVE-SPIKE-PLAN §0.3).
//!
//! No live login happens here: `https_request` is only reachable
//! from the spike chain when `bff_base` is an `https://` URL, and
//! the binary still refuses `--live` (see main.rs).

use crate::http::{self, HttpError, HttpResponse, HttpResult};
use muse_proto::handshake::DialKind;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// The one identity a run is pinned to. Mixing identities mid-chain
/// (web session + Windows app_id, the cycle-15 mock bug) is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIdentity {
    /// Web session path: imported `hatch_sess`, `hatch-web`/`2`.
    HatchWeb,
    /// Windows app identity (`1831149514895559`/`7.19.0.0`). Named
    /// for refusal only: this spike imports a web session and
    /// registers a web body, so running as Windows would mix
    /// identities. A Windows-identity run is a separate owner word.
    Windows,
}

impl ClientIdentity {
    pub fn app_id(&self) -> &'static str {
        match self {
            ClientIdentity::HatchWeb => "hatch-web",
            ClientIdentity::Windows => muse_proto::ws::APP_ID_WINDOWS,
        }
    }
    pub fn app_version(&self) -> &'static str {
        match self {
            ClientIdentity::HatchWeb => "2",
            ClientIdentity::Windows => "7.19.0.0",
        }
    }
    pub fn dial(&self) -> DialKind {
        match self {
            ClientIdentity::HatchWeb => DialKind::PrimaryWeb,
            ClientIdentity::Windows => DialKind::LegacyWindows,
        }
    }
    /// `client.register_capabilities` platform for this identity.
    pub fn register_platform(&self) -> &'static str {
        match self {
            ClientIdentity::HatchWeb => "web",
            ClientIdentity::Windows => "windows",
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            ClientIdentity::HatchWeb => "hatch-web",
            ClientIdentity::Windows => "windows",
        }
    }
    /// The spike chain (web session import + web register body) may
    /// only run pinned to the web identity.
    pub fn spike_runnable(&self) -> bool {
        matches!(self, ClientIdentity::HatchWeb)
    }
}

/// BFF request headers as the original browser fetch sends them.
/// Order is pinned (mock + cases): JSON content type only when a
/// body rides along, cookie, Sec-Fetch trio, Origin on non-GET,
/// Referer at the origin root.
pub fn bff_headers(
    method: &str,
    origin: &str,
    session_cookie: &str,
    has_body: bool,
) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    if has_body {
        headers.push(("Content-Type".into(), "application/json".into()));
    }
    headers.push(("Cookie".into(), format!("hatch_sess={session_cookie}")));
    headers.push(("Sec-Fetch-Site".into(), "same-origin".into()));
    headers.push(("Sec-Fetch-Mode".into(), "cors".into()));
    headers.push(("Sec-Fetch-Dest".into(), "empty".into()));
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        headers.push(("Origin".into(), origin.to_string()));
    }
    headers.push(("Referer".into(), format!("{}/", origin.trim_end_matches('/'))));
    headers
}

/// `scheme://authority` of a BFF base URL, for Origin/Referer.
pub fn origin_of(base: &str) -> String {
    let base = base.trim_end_matches('/');
    match base.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split('/').next().unwrap_or(rest);
            format!("{scheme}://{authority}")
        }
        None => base.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsUrl {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
}

/// Parse the only HTTPS shape the BFF leg uses. Userinfo, fragments
/// and non-https schemes are refused — credentials ride in the
/// Cookie header, never in the URL.
pub fn parse_https_url(url: &str) -> HttpResult<HttpsUrl> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| HttpError::BadUrl(format!("not an https url: {url}")))?;
    if rest.contains('#') {
        return Err(HttpError::BadUrl(format!("fragment in https url: {url}")));
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err(HttpError::BadUrl(format!("userinfo refused in https url: {url}")));
    }
    if authority.is_empty() || authority.chars().any(|c| c.is_control() || c == ' ') {
        return Err(HttpError::BadUrl(format!("bad authority in https url: {url}")));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, tail) = v6
            .split_once(']')
            .ok_or_else(|| HttpError::BadUrl(format!("bad ipv6 authority: {url}")))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| HttpError::BadUrl(format!("bad port in https url: {url}")))?,
            None if tail.is_empty() => 443,
            None => return Err(HttpError::BadUrl(format!("bad authority tail: {url}"))),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (
                h.to_string(),
                p.parse()
                    .map_err(|_| HttpError::BadUrl(format!("bad port in https url: {url}")))?,
            ),
            _ => (authority.to_string(), 443),
        }
    };
    if host.is_empty() {
        return Err(HttpError::BadUrl(format!("empty host in https url: {url}")));
    }
    Ok(HttpsUrl { host, port, authority: authority.to_string(), path })
}

/// rustls client config: webpki roots, ALPN http/1.1 only (the BFF
/// leg speaks HTTP/1.1; offering h2 we cannot speak would be a lie
/// on the wire). Built per call — the spike makes a handful of BFF
/// requests, connection reuse is not modelled.
// ring is the provider tungstenite already uses for wss in this
// workspace; rustls marks it deprecated only for lacking
// post-quantum key exchange, which the BFF leg does not require.
// Switching providers is a fingerprint change — owner-visible,
// not a silent upgrade.
#[allow(deprecated)]
pub fn tls_client_config() -> Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring provider supports default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// One HTTPS request. No redirects, no retry: the caller classifies
/// the status (`live_plan::classify`) and stops where the plan says.
pub fn https_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
) -> HttpResult<HttpResponse> {
    https_request_with_config(method, url, headers, body, timeout, tls_client_config(), None)
}

pub(crate) fn https_request_with_config(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
    config: Arc<rustls::ClientConfig>,
    connect_override: Option<SocketAddr>,
) -> HttpResult<HttpResponse> {
    let parsed = parse_https_url(url)?;
    let server_name = rustls_pki_types::ServerName::try_from(parsed.host.clone())
        .map_err(|_| HttpError::BadUrl(format!("bad TLS server name: {}", parsed.host)))?;
    let addr = match connect_override {
        Some(addr) => addr,
        None => (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|e| HttpError::Io(format!("resolve {}: {e}", parsed.host)))?
            .next()
            .ok_or_else(|| HttpError::Io(format!("resolve {}: no addresses", parsed.host)))?,
    };
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| HttpError::Io(format!("connect {addr}: {e}")))?;
    tcp.set_read_timeout(Some(timeout))
        .and_then(|_| tcp.set_write_timeout(Some(timeout)))
        .map_err(|e| HttpError::Io(e.to_string()))?;

    let conn = rustls::ClientConnection::new(config, server_name)
        .map_err(|e| HttpError::Io(format!("tls config: {e}")))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    let head = http::build_request_head(method, &parsed.authority, &parsed.path, headers, body.len())?;
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| HttpError::Io(format!("tls write: {e}")))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 16_384];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            // Servers that close without close_notify: what arrived
            // is still a complete response under Connection: close
            // framing; parse it instead of failing the leg.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(e) => return Err(HttpError::Io(format!("tls read: {e}"))),
        }
    }
    http::parse_response(&raw)
}

/// Dispatch one BFF request by base scheme: `https://` via rustls,
/// `http://` plain loopback only (mock; enforced in `http::request`).
pub fn bff_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
) -> HttpResult<HttpResponse> {
    if url.starts_with("https://") {
        https_request(method, url, headers, body, timeout)
    } else if url.starts_with("http://") {
        http::request(method, url, headers, body, timeout)
    } else {
        Err(HttpError::BadUrl(format!("unsupported bff url scheme: {url}")))
    }
}
