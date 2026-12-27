//! WebSocket client layer for the Noise gateway.
//!
//! VERIFIED 2026-12-25 against decompiled Muse.Core 7.19
//! (`Muse.Core.Noise.NoiseUrl`, `ClientWebSocketChannel`,
//! `NoiseGatewayConnection`, `CredentialPolicy`, `GatewayRejectedException`,
//! `GatewayClosedException`, `ResolutionStatus`) and inventory §5.1/§5.2.
//!
//! Windows shape (exact):
//! - URL: endpoint normalized (https->wss, http->ws, bare host gets wss),
//!   credential refused when the endpoint carries userinfo, or (unless
//!   any-host) scheme is not wss/https or host is not `metaaivm.com` /
//!   `*.metaaivm.com`. A `<uuid>.metaaivm.com` host (optionally
//!   `<uuid>.test-only.metaaivm.com`) is rewritten to the ingress host
//!   `hatch.metaaivm.com` with the uuid moved to `vm_id`; non-default
//!   port is kept. Path: trailing `/gateway` or `/ws` stripped, then
//!   `/v1/noise` appended unless already ending with it. Query params
//!   appended only when absent, in order: vm_id, auth_token,
//!   notary_token (dropped entirely for private-auth dials), app_id
//!   (Windows `1831149514895559`), app_version (trimmed), request_id
//!   (fresh UUID "D" format per connect). Query escaping: unreserved
//!   `A-Za-z0-9-_.~` literal, space -> `+`, everything else `%xx`
//!   lowercase hex over UTF-8 bytes.
//! - Channel: binary messages only (a text frame is a protocol error),
//!   receive reassembles fragments up to a caller cap (gateway uses
//!   65_535 = `TigonNoiseLimits.MaxWebSocketPayloadSize`; over-cap is a
//!   protocol error), KeepAliveInterval 10 s (WS ping), close is
//!   NormalClosure with a 2 s timeout, no cookies / no redirect /
//!   system proxy on Windows (authority-only proxy; the port takes the
//!   direct route and leaves proxying to the caller — UNVERIFIED
//!   against a proxied original). Upgrade HTTP status is captured;
//!   401/403 become a credential rejection, `X-Hatch-Resolution-Status`
//!   is parsed (<=64 chars of `[a-z0-9_]`, else "invalid").
//! - Handshake deadline covers connect + Noise handshake: 20 s Windows,
//!   10 s web bundle; one connection object connects once.
//!
//! Web bundle numbers (inventory §5.1/§5.2, in `policy`): WS open
//! timeout 15 s, one retry with force_refresh of the token, upgrade
//! 502/503/504 = sleeping VM (wake, retry 2/3/5 s), inbound frame
//! >4 MiB closes 4004, heartbeat `connection.ping` 30 s / timeout 10 s /
//! close 4002, reconnect budget 50 primary / 10 auxiliary with the
//! `policy::reconnect_delay` schedule then 30 s slow retry. The
//! `ReconnectPlanner` below sequences those decisions; it does not
//! sleep or dial by itself.

use crate::policy::{self, WAKE_RETRY_DELAYS};
use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub const APP_ID_WINDOWS: &str = "1831149514895559";
pub const GATEWAY_DOMAIN: &str = "metaaivm.com";
pub const INGRESS_HOST: &str = "hatch.metaaivm.com";
pub const NOISE_PATH: &str = "/v1/noise";
/// .NET ClientWebSocket KeepAliveInterval on Windows.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
pub const RECEIVE_BUFFER_BYTES: usize = 16_384;
/// Gateway receive cap per WS message (`ReceiveAsync(65535)`).
pub const MAX_WS_PAYLOAD: usize = 65_535;
pub const HANDSHAKE_TIMEOUT_WINDOWS: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    /// CredentialPolicy refusal reason, verbatim shape.
    Refused(String),
    /// Upgrade answered 401/403 (`GatewayRejectedException`).
    Rejected(u16),
    /// Upgrade answered another non-101 status.
    Upgrade { status: u16, resolution: Option<String> },
    /// Peer closed (`GatewayClosedException`); description sanitized to
    /// 64 printable ASCII chars as in the original.
    Closed { status: Option<u16>, description: Option<String> },
    Protocol(String),
    Io(String),
    Timeout,
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsError::Refused(r) => write!(f, "refused the gateway endpoint: {r}"),
            WsError::Rejected(s) => write!(f, "the gateway rejected the credential ({s})"),
            WsError::Upgrade { status, .. } => write!(f, "websocket upgrade failed: HTTP {status}"),
            WsError::Closed { status, description } => {
                let s = status.map(|c| c.to_string()).unwrap_or_else(|| "no status".into());
                match description {
                    Some(d) if !d.is_empty() => {
                        write!(f, "the gateway closed the connection ({s}: {d})")
                    }
                    _ => write!(f, "the gateway closed the connection ({s})"),
                }
            }
            WsError::Protocol(m) => write!(f, "noise protocol error: {m}"),
            WsError::Io(m) => write!(f, "websocket io error: {m}"),
            WsError::Timeout => write!(f, "websocket operation timed out"),
        }
    }
}
impl std::error::Error for WsError {}

pub type WsResult<T> = Result<T, WsError>;

/// `ResolutionStatus.Parse`: <=64 chars of `[a-z0-9_]`, else "invalid".
pub fn parse_resolution_status(value: &str) -> String {
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        "invalid".to_string()
    } else {
        value.to_string()
    }
}

pub const RESOLUTION_STATUS_HEADER: &str = "X-Hatch-Resolution-Status";
pub const RESOLUTION_VM_NOT_REGISTERED: &str = "fail_ip_registry_not_found";

fn sanitize_close_description(d: &str) -> String {
    d.chars().filter(|c| (' '..='~').contains(c)).take(64).collect()
}

/// `NoiseUrl.EscapeQuery`.
pub fn escape_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else if c == ' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

fn normalize_endpoint(endpoint: &str) -> String {
    let t = endpoint.trim();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("wss://") || lower.starts_with("ws://") {
        t.to_string()
    } else if lower.starts_with("https://") {
        format!("wss://{}", &t["https://".len()..])
    } else if lower.starts_with("http://") {
        format!("ws://{}", &t["http://".len()..])
    } else {
        format!("wss://{t}")
    }
}

struct ParsedEndpoint {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
    query: String,
    userinfo: bool,
}

fn parse_endpoint(url: &str) -> Option<ParsedEndpoint> {
    // Whitespace/control anywhere makes it not a URL (the
    // original Uri parse rejects it; a raw space in the host used
    // to flow into the built URL verbatim, cycle 17C).
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.') {
        return None;
    }
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // Any '@' in the authority is userinfo, even empty ("@host"):
    // the credential refusal must not be bypassed by an empty
    // userinfo that the builder then silently drops (17C).
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((_, h)) => (true, h),
        None => (false, authority),
    };
    // A present port must be a valid u16: ":99999" or ":abc" is
    // not a URL, not a port to silently drop (17C).
    let parse_port = |p: &str| -> Option<Option<u16>> {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u16>().ok().map(Some)
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let (h, p) = stripped.split_once(']')?;
        let port = if p.is_empty() {
            None
        } else {
            parse_port(p.strip_prefix(':')?)?
        };
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), parse_port(p)?),
            None => (hostport.to_string(), None),
        }
    };
    if host.is_empty() {
        return None;
    }
    // Fragment first: "#frag?x" has no query (17C).
    let tail = tail.split('#').next().unwrap_or("");
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (tail.to_string(), String::new()),
    };
    Some(ParsedEndpoint { scheme, host, port, path, query, userinfo })
}

/// `CredentialPolicy.RefuseEndpoint`: Some(reason) when refused.
/// Note the original checks the endpoint as given (before wss
/// normalization), so a bare host without scheme is "not a URL" here
/// even though `NormalizeEndpoint` would have fixed it — `Build` calls
/// Refuse on the normalized text; see `build_noise_url`.
pub fn refuse_endpoint(endpoint: &str, any_host: bool) -> Option<String> {
    let parsed = match parse_endpoint(endpoint.trim()) {
        Some(p) => p,
        None => return Some("the endpoint is not a URL".to_string()),
    };
    if parsed.userinfo {
        return Some("the endpoint carries userinfo".to_string());
    }
    if any_host {
        return None;
    }
    if parsed.scheme != "wss" && parsed.scheme != "https" {
        return Some(format!("the endpoint is {}://, not encrypted", parsed.scheme));
    }
    let host = parsed.host.trim_end_matches('.');
    if !host.eq_ignore_ascii_case(GATEWAY_DOMAIN)
        && !host.to_ascii_lowercase().ends_with(&format!(".{GATEWAY_DOMAIN}"))
    {
        return Some(format!("{host} is not a gateway host"));
    }
    None
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

/// `NoiseUrl.VmId`: uuid label of `<uuid>[.test-only].metaaivm.com`.
fn vm_id(host: &str) -> Option<String> {
    let prefix = host.strip_suffix(".metaaivm.com")?;
    let prefix = prefix.strip_suffix(".test-only").unwrap_or(prefix);
    if is_uuid(prefix) {
        Some(prefix.to_string())
    } else {
        None
    }
}

fn normalize_path(path: &str) -> String {
    let mut text = path.trim_end_matches('/').to_string();
    if text.ends_with(NOISE_PATH) {
        return text;
    }
    for suffix in ["/gateway", "/ws"] {
        if let Some(stripped) = text.strip_suffix(suffix) {
            text = stripped.to_string();
            break;
        }
    }
    format!("{}{}", text.trim_end_matches('/'), NOISE_PATH)
}

fn has_param(query: &str, name: &str) -> bool {
    query.split('&').any(|pair| pair.split('=').next().unwrap_or("") == name)
}

fn append_unless_present(query: String, name: &str, value: Option<&str>) -> String {
    match value {
        Some(v) if !v.is_empty() && !has_param(&query, name) => {
            let pair = format!("{name}={}", escape_query(v));
            if query.is_empty() {
                pair
            } else {
                format!("{query}&{pair}")
            }
        }
        _ => query,
    }
}

pub struct NoiseUrlParams<'a> {
    pub endpoint: &'a str,
    pub auth_token: &'a str,
    pub any_host: bool,
    pub notary_token: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub app_id: Option<&'a str>,
    /// Private-auth dial: strip notary_token from the query entirely.
    pub drop_notary: bool,
    pub app_version: Option<&'a str>,
}

/// `NoiseUrl.Build`, exact.
pub fn build_noise_url(p: &NoiseUrlParams<'_>) -> WsResult<String> {
    let normalized = normalize_endpoint(p.endpoint);
    if let Some(reason) = refuse_endpoint(&normalized, p.any_host) {
        return Err(WsError::Refused(reason));
    }
    let uri = parse_endpoint(&normalized)
        .ok_or_else(|| WsError::Refused("the endpoint is not a URL".into()))?;
    let host = uri.host.to_ascii_lowercase().trim_end_matches('.').to_string();
    let vm = vm_id(&host);
    // IPv6 literal hosts keep their brackets in the authority
    // (parse stripped them; the builder used to emit a bare
    // "::1" authority, 17C).
    let mut authority = if vm.is_some() {
        INGRESS_HOST.to_string()
    } else if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let default_port = if uri.scheme == "wss" { 443 } else { 80 };
    if let Some(port) = uri.port {
        if port != default_port {
            authority.push_str(&format!(":{port}"));
        }
    }
    let mut query = uri.query.clone();
    if p.drop_notary {
        query = query
            .split('&')
            .filter(|pair| !pair.is_empty() && pair.split('=').next().unwrap_or("") != "notary_token")
            .collect::<Vec<_>>()
            .join("&");
    }
    query = append_unless_present(query, "vm_id", vm.as_deref());
    query = append_unless_present(query, "auth_token", Some(p.auth_token));
    query = append_unless_present(query, "notary_token", p.notary_token);
    query = append_unless_present(query, "app_id", p.app_id);
    query = append_unless_present(query, "app_version", p.app_version.map(str::trim));
    query = append_unless_present(query, "request_id", p.request_id);
    let mut out = format!("{}://{}{}", uri.scheme, authority, normalize_path(&uri.path));
    if !query.is_empty() {
        out.push('?');
        out.push_str(&query);
    }
    Ok(out)
}

/// What the reconnect loop should do next after a failed attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconnectAction {
    /// Sleeping VM (upgrade 502/503/504): call wake, retry after delay.
    WakeAndRetry(Duration),
    /// One force_refresh token retry (web bundle WS-open failure).
    ForceRefreshRetry,
    /// Backoff per `policy::reconnect_delay`, then redial.
    RetryAfter(Duration),
    /// Fast budget exhausted: slow-retry cadence.
    SlowRetry(Duration),
    /// Credential rejected (401/403): do not loop.
    GiveUpRejected(u16),
}

/// Sequences reconnect decisions with the recorded budgets. Jitter is
/// injected (`jitter_frac` in [0,1]) so replay cases stay exact.
pub struct ReconnectPlanner {
    auxiliary: bool,
    attempt: u32,
    wake_step: usize,
    force_refresh_used: bool,
}

impl ReconnectPlanner {
    pub fn new(auxiliary: bool) -> Self {
        ReconnectPlanner { auxiliary, attempt: 0, wake_step: 0, force_refresh_used: false }
    }
    pub fn attempt(&self) -> u32 {
        self.attempt
    }
    /// A successful connect resets every budget.
    pub fn on_connected(&mut self) {
        self.attempt = 0;
        self.wake_step = 0;
        self.force_refresh_used = false;
    }

    /// Failure before/at upgrade with an HTTP status (None = no status,
    /// e.g. TCP/TLS failure).
    pub fn on_upgrade_failure(&mut self, status: Option<u16>, jitter_frac: f64) -> ReconnectAction {
        if let Some(s) = status {
            if s == 401 || s == 403 {
                return ReconnectAction::GiveUpRejected(s);
            }
            if policy::is_sleeping_vm_upgrade(s) && self.wake_step < WAKE_RETRY_DELAYS.len() {
                let delay = WAKE_RETRY_DELAYS[self.wake_step];
                self.wake_step += 1;
                return ReconnectAction::WakeAndRetry(delay);
            }
        }
        if !self.force_refresh_used {
            self.force_refresh_used = true;
            return ReconnectAction::ForceRefreshRetry;
        }
        self.next_backoff(jitter_frac)
    }

    /// Failure after a live connection dropped.
    pub fn on_drop(&mut self, jitter_frac: f64) -> ReconnectAction {
        self.next_backoff(jitter_frac)
    }

    fn next_backoff(&mut self, jitter_frac: f64) -> ReconnectAction {
        self.attempt = self.attempt.saturating_add(1);
        match policy::reconnect_delay(self.attempt, self.auxiliary, jitter_frac) {
            Some(d) => ReconnectAction::RetryAfter(d),
            None => ReconnectAction::SlowRetry(policy::SLOW_RETRY),
        }
    }
}

/// Blocking WS client channel (the port's `ClientWebSocketChannel`).
/// `wss://` goes through rustls with webpki roots; `ws://` is plain
/// (only reachable with any_host, e.g. the local mock server in tests —
/// production endpoints are refused unless wss metaaivm).
pub struct WsChannel {
    socket: tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<TcpStream>>,
    pub upgrade_status: Option<u16>,
    last_ping: Instant,
    keepalive: Duration,
}

impl WsChannel {
    pub fn connect(url: &str, headers: &[(String, String)]) -> WsResult<Self> {
        Self::connect_with_keepalive(url, headers, KEEPALIVE_INTERVAL)
    }

    pub fn connect_with_keepalive(
        url: &str,
        headers: &[(String, String)],
        keepalive: Duration,
    ) -> WsResult<Self> {
        use tungstenite::client::IntoClientRequest;
        let mut request = url
            .into_client_request()
            .map_err(|e| WsError::Protocol(format!("bad websocket request: {e}")))?;
        for (name, value) in headers {
            let name = tungstenite::http::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| WsError::Protocol(format!("bad header name: {e}")))?;
            let value = tungstenite::http::HeaderValue::from_str(value)
                .map_err(|e| WsError::Protocol(format!("bad header value: {e}")))?;
            request.headers_mut().insert(name, value);
        }
        match tungstenite::connect(request) {
            Ok((socket, _response)) => Ok(WsChannel {
                socket,
                upgrade_status: Some(101),
                last_ping: Instant::now(),
                keepalive,
            }),
            Err(tungstenite::Error::Http(response)) => {
                let status = response.status().as_u16();
                if status == 401 || status == 403 {
                    Err(WsError::Rejected(status))
                } else {
                    let resolution = response
                        .headers()
                        .get(RESOLUTION_STATUS_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(parse_resolution_status);
                    Err(WsError::Upgrade { status, resolution })
                }
            }
            Err(e) => Err(WsError::Io(e.to_string())),
        }
    }

    pub fn send_binary(&mut self, message: &[u8]) -> WsResult<()> {
        self.socket
            .send(tungstenite::Message::Binary(message.to_vec().into()))
            .map_err(map_tungstenite_error)
    }

    /// Send a keepalive ping when due (10 s Windows). Returns true when
    /// a ping went out. Pongs are consumed inside `receive_binary`.
    pub fn poll_keepalive(&mut self) -> WsResult<bool> {
        if self.last_ping.elapsed() >= self.keepalive {
            self.socket
                .send(tungstenite::Message::Ping(Vec::new().into()))
                .map_err(map_tungstenite_error)?;
            self.last_ping = Instant::now();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// One whole binary message, reassembled from fragments, capped at
    /// `max_bytes`. Text frame -> protocol error; close -> Closed;
    /// ping is answered with pong and skipped, as is pong.
    pub fn receive_binary(&mut self, max_bytes: usize) -> WsResult<Vec<u8>> {
        loop {
            match self.socket.read() {
                Ok(tungstenite::Message::Binary(data)) => {
                    if data.len() > max_bytes {
                        return Err(WsError::Protocol(format!(
                            "A gateway message is over {max_bytes} bytes."
                        )));
                    }
                    return Ok(data.to_vec());
                }
                Ok(tungstenite::Message::Text(_)) => {
                    return Err(WsError::Protocol(
                        "The gateway sent a text frame; this channel is binary only.".into(),
                    ));
                }
                Ok(tungstenite::Message::Ping(payload)) => {
                    self.socket
                        .send(tungstenite::Message::Pong(payload))
                        .map_err(map_tungstenite_error)?;
                }
                Ok(tungstenite::Message::Pong(_)) => {}
                Ok(tungstenite::Message::Close(frame)) => {
                    return Err(closed_error(frame));
                }
                Ok(tungstenite::Message::Frame(_)) => {}
                Err(tungstenite::Error::ConnectionClosed) => {
                    return Err(WsError::Closed { status: None, description: None });
                }
                Err(e) => return Err(map_tungstenite_error(e)),
            }
        }
    }

    /// NormalClosure close (2 s budget in the original; tungstenite
    /// close is a single frame write + flush here).
    pub fn close(&mut self) {
        let _ = self.socket.close(None);
        let _ = self.socket.flush();
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> WsResult<()> {
        match self.socket.get_mut() {
            tungstenite::stream::MaybeTlsStream::Plain(s) => s
                .set_read_timeout(timeout)
                .map_err(|e| WsError::Io(e.to_string())),
            tungstenite::stream::MaybeTlsStream::Rustls(s) => s
                .sock
                .set_read_timeout(timeout)
                .map_err(|e| WsError::Io(e.to_string())),
            _ => Ok(()),
        }
    }
}

fn closed_error(frame: Option<tungstenite::protocol::CloseFrame>) -> WsError {
    match frame {
        Some(f) => WsError::Closed {
            status: Some(f.code.into()),
            description: Some(sanitize_close_description(&f.reason)),
        },
        None => WsError::Closed { status: None, description: None },
    }
}

fn map_tungstenite_error(e: tungstenite::Error) -> WsError {
    match e {
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            WsError::Closed { status: None, description: None }
        }
        tungstenite::Error::Io(io)
            if io.kind() == std::io::ErrorKind::WouldBlock
                || io.kind() == std::io::ErrorKind::TimedOut =>
        {
            WsError::Timeout
        }
        other => WsError::Io(other.to_string()),
    }
}

/// Read/write halves are not split in this layer; the gateway
/// connection serializes sends (original `_sendLock`) and reads on one
/// task. These traits are re-exported for the mock server in tests.
pub trait MockStream: Read + Write {}
impl<T: Read + Write> MockStream for T {}
