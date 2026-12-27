//! Minimal blocking HTTP/1.1 shared by the BFF leg of the spike.
//!
//! Plain HTTP here is loopback-only (the mock): a session cookie must
//! never ride plaintext off this machine, so non-loopback `http://`
//! is refused before any socket opens. The live BFF leg is HTTPS via
//! rustls in [`crate::bff`], reusing this module's request-head
//! builder and response parser (Content-Length and chunked bodies).
//! No redirects: a 3xx is surfaced to the caller as-is.

use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Debug)]
pub enum HttpError {
    BadUrl(String),
    Io(String),
    Malformed(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::BadUrl(u) => write!(f, "unsupported http url: {u}"),
            HttpError::Io(m) => write!(f, "http io: {m}"),
            HttpError::Malformed(m) => write!(f, "malformed http: {m}"),
        }
    }
}
impl std::error::Error for HttpError {}

pub type HttpResult<T> = Result<T, HttpError>;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    /// Lower-cased header names, duplicates preserved (Set-Cookie).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
    pub fn json(&self) -> HttpResult<serde_json::Value> {
        serde_json::from_slice(&self.body)
            .map_err(|e| HttpError::Malformed(format!("json body: {e}")))
    }
}

/// Split `http://host:port/path` (the only shape the mock uses).
/// Userinfo, fragments, spaces/controls and an empty authority
/// are refused (cycle 18D): the authority is later compared
/// against the loopback gate and handed to `TcpStream::connect`,
/// and the three must read the same host — `localhost:9@evil`
/// must not pass the gate as `localhost` while meaning
/// something else to the socket layer.
pub fn split_http_url(url: &str) -> HttpResult<(String, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| HttpError::BadUrl(url.to_string()))?;
    if rest.is_empty()
        || rest.chars().any(|c| c.is_control() || c == ' ' || c == '#')
    {
        return Err(HttpError::BadUrl(url.to_string()));
    }
    // The authority ends at the first `/` or `?` (a query with
    // no path still belongs to the request target, not the
    // host the loopback gate compares).
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let path = if tail.is_empty() {
        "/".to_string()
    } else if let Some(query) = tail.strip_prefix('?') {
        format!("/?{query}")
    } else {
        tail.to_string()
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(HttpError::BadUrl(url.to_string()));
    }
    Ok((authority.to_string(), path))
}

/// True for `127.0.0.0/8`, `[::1]` and `localhost` authorities,
/// with an optional numeric port. Anything the socket layer
/// would read differently — userinfo (`@`), a non-numeric or
/// out-of-range port, an unclosed bracket, trailing junk after
/// `]`, a bare unbracketed IPv6 — is not loopback (cycle 18D).
pub fn authority_is_loopback(authority: &str) -> bool {
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_control() || c == ' ' || c == '@')
    {
        return false;
    }
    let valid_port = |port: &str| {
        !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|n| n <= 65535)
    };
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return false;
        };
        match tail.strip_prefix(':') {
            Some(port) if valid_port(port) => {}
            _ if tail.is_empty() => {}
            _ => return false,
        }
        host
    } else {
        match authority.split_once(':') {
            Some((host, port)) => {
                // A second colon is a bare IPv6 or junk.
                if port.contains(':') || !valid_port(port) {
                    return false;
                }
                host
            }
            None => authority,
        }
    };
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Request head shared by plain loopback HTTP and HTTPS (`bff`).
/// Header names/values with CR/LF or control bytes are refused:
/// a pasted cookie must never become header injection.
pub fn build_request_head(
    method: &str,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    body_len: usize,
) -> HttpResult<String> {
    let clean = |s: &str| !s.chars().any(|c| c.is_control());
    if !clean(method)
        || method.is_empty()
        || method.contains(' ')
        || !clean(authority)
        || authority.contains(' ')
        || !clean(path)
        || path.contains(' ')
    {
        return Err(HttpError::Malformed("request line contains control/space".into()));
    }
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nContent-Length: {body_len}\r\n"
    );
    for (k, v) in headers {
        let token = |s: &str| {
            !s.is_empty()
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*'
                            | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
                })
        };
        if !token(k) || !clean(v) {
            return Err(HttpError::Malformed(format!("bad header name/value: {k:?}")));
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    Ok(head)
}

/// One plain-HTTP request, loopback only (mock). `Connection: close`,
/// Content-Length request body; response may be chunked.
pub fn request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
) -> HttpResult<HttpResponse> {
    let (authority, path) = split_http_url(url)?;
    if !authority_is_loopback(&authority) {
        return Err(HttpError::BadUrl(format!(
            "plain http refused off-loopback (cookie would ride plaintext): {url}"
        )));
    }
    let mut stream = TcpStream::connect(&authority)
        .map_err(|e| HttpError::Io(format!("connect {authority}: {e}")))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| HttpError::Io(e.to_string()))?;

    let head = build_request_head(method, &authority, &path, headers, body.len())?;
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|e| HttpError::Io(e.to_string()))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| HttpError::Io(e.to_string()))?;
    parse_response(&raw)
}

pub fn parse_response(raw: &[u8]) -> HttpResult<HttpResponse> {
    let split = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| HttpError::Malformed("no header terminator".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| HttpError::Malformed("headers not utf-8".into()))?;
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    // `HTTP/x.y NNN ...` with a three-digit status (cycle 18D:
    // `XYZ 200`, `HTTP/1.1 2000` and `HTTP/1.1 99` used to
    // parse as a status).
    let mut status_parts = status_line.split_whitespace();
    let version_ok = status_parts
        .next()
        .is_some_and(|v| v.starts_with("HTTP/") && v.len() > 5);
    let status: u16 = status_parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|_| version_ok)
        .ok_or_else(|| HttpError::Malformed(format!("status line: {status_line}")))?;
    let mut headers = Vec::new();
    for line in lines {
        // A header line without a colon, an empty/space-bearing
        // name, or an obs-fold continuation is malformed, not
        // silently dropped (cycle 18D).
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| HttpError::Malformed(format!("header line: {line}")))?;
        let name = k.trim();
        if name.is_empty()
            || name.len() != k.len()
            || name.chars().any(|c| c.is_control() || c == ' ')
        {
            return Err(HttpError::Malformed(format!("header line: {line}")));
        }
        headers.push((name.to_ascii_lowercase(), v.trim().to_string()));
    }
    let raw_body = &raw[split + 4..];
    // `chunked` as a transfer-coding token, not a substring
    // (`chunked2` is not chunked).
    let chunked = headers.iter().any(|(k, v)| {
        k == "transfer-encoding"
            && v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
    });
    let body = if chunked {
        decode_chunked(raw_body)?
    } else if headers.iter().any(|(k, _)| k == "content-length") {
        // Every Content-Length must agree and parse; an invalid
        // or conflicting one is malformed rather than a silent
        // fall-back to EOF framing, and a body shorter than the
        // declared length is truncated, not complete (18D).
        let mut declared: Option<usize> = None;
        for (_, v) in headers.iter().filter(|(k, _)| k == "content-length") {
            for part in v.split(',') {
                let len: usize = part
                    .trim()
                    .parse()
                    .map_err(|_| HttpError::Malformed(format!("content-length: {v}")))?;
                match declared {
                    Some(prev) if prev != len => {
                        return Err(HttpError::Malformed(format!(
                            "conflicting content-length: {prev} vs {len}"
                        )));
                    }
                    _ => declared = Some(len),
                }
            }
        }
        let len = declared.unwrap_or(0);
        if raw_body.len() < len {
            return Err(HttpError::Malformed(format!(
                "truncated body: content-length {len}, got {}",
                raw_body.len()
            )));
        }
        raw_body[..len].to_vec()
    } else {
        // Connection: close framing — body is everything until EOF.
        raw_body.to_vec()
    };
    Ok(HttpResponse { status, headers, body })
}

/// `Transfer-Encoding: chunked` decoder (live HTTPS servers chunk;
/// the mock does not). Trailers after the 0-chunk are ignored.
pub fn decode_chunked(raw: &[u8]) -> HttpResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let line_end = find_subslice(rest, b"\r\n")
            .ok_or_else(|| HttpError::Malformed("chunked: no size line".into()))?;
        let size_text = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| HttpError::Malformed("chunked: size not utf-8".into()))?;
        // 1*HEXDIG only: `from_str_radix` alone would accept a
        // leading `+` (cycle 18D).
        let size_part = size_text.split(';').next().unwrap_or("").trim();
        if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpError::Malformed(format!(
                "chunked: bad size {size_text:?}"
            )));
        }
        let size = usize::from_str_radix(size_part, 16)
            .map_err(|_| HttpError::Malformed(format!("chunked: bad size {size_text:?}")))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        // Checked: a size near usize::MAX must be a truncated
        // chunk, not an overflowing `size + 2` (cycle 18D).
        let need = size
            .checked_add(2)
            .ok_or_else(|| HttpError::Malformed("chunked: size overflow".into()))?;
        if rest.len() < need {
            return Err(HttpError::Malformed("chunked: truncated chunk".into()));
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err(HttpError::Malformed("chunked: missing chunk CRLF".into()));
        }
        rest = &rest[size + 2..];
    }
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    // An empty needle matches at 0; `windows(0)` would panic
    // (cycle 18D).
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}
