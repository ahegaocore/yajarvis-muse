//! Typed request building over the 519-method registry ([`crate::registry`]).
//!
//! Semantics are the bundle's own resolver/builder, read statically from
//! client 7.19 (`xE` route resolve, `Ytn`/`Xtn` request build, `Jtn`
//! headers, `fOe`/`vOe` query encoding in the endo-initial chunk):
//!
//! - `{param}` path templates are substituted from params and removed
//!   from the remaining params; `{*path}` substitutes segment by segment
//!   (slashes kept, each segment `encodeURIComponent`-encoded), a plain
//!   `{param}` is encoded whole. A missing/null template param is an
//!   error, never an empty substitution.
//! - Remaining params: GET goes to the query string
//!   (`URLSearchParams` encoding: nulls skipped, arrays repeat the key,
//!   objects JSON-stringified), every other verb goes to a JSON body —
//!   except the 28 `requestBody:"empty"` methods, which send no body
//!   and no JSON content type.
//! - Headers, in bundle order: `Content-Type: application/json` (JSON
//!   bodies only), `x-request-id`, `x-app-id`, `Accept-Language`
//!   (`es-la` normalises to `es-419`), then caller extra headers with
//!   any caller `Accept-Language` dropped. The bundle generates the
//!   request id itself (`crypto.randomUUID()`); this layer takes it
//!   from the caller so building stays deterministic and testable.
//!
//! Routing (`noiseOnly` vs plain HTTP): a `noise_only` method, and any
//! streaming (`subscription`/`records`) method, refuses the plain-HTTP
//! choice — those only ever ride Noise (auxiliary channel when the
//! registry says `channel:"media"`/`"main"`). A non-noiseOnly unary
//! method may be built for plain HTTP with the same verb/path/body;
//! the plain gateway base URL is the caller's, not recorded in the
//! inventories, so this layer builds the request but does not invent
//! an endpoint (UNVERIFIED live). Noise is the default and the only
//! route the original bundle's `sendRequest` uses.
//!
//! Response unwrapping follows the bundle's `$tn`/`bg`: `{ok:true,
//! result}` unwraps to `result`, legacy `{type:"res",status:"ok",
//! payload}` to `payload`, a bare JSON value passes through, and
//! `{ok:false,code,message,retryable?}` / `{error:{...}|"..."}` /
//! `{type:"res",status:"err"}` become a typed [`ApiError::Remote`].

use crate::options::options_for;
use crate::registry::{lookup, Method};
use serde_json::{Map, Value};
use std::fmt;

/// Which transport a built request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportChoice {
    /// HTTP-over-Noise ApplicationRequest (the bundle's only route).
    Noise,
    /// Plain HTTP gateway route; refused for noiseOnly/streaming.
    PlainHttp,
}

impl TransportChoice {
    pub fn name(self) -> &'static str {
        match self {
            TransportChoice::Noise => "noise",
            TransportChoice::PlainHttp => "plain_http",
        }
    }
}

/// Routing facts for one registry method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteDecision {
    pub noise_only: bool,
    /// Plain HTTP may carry this method (unary and not noiseOnly).
    pub plain_http_allowed: bool,
    /// `subscription` / `records` when streaming.
    pub stream_mode: Option<&'static str>,
    /// Auxiliary Noise channel (`media` / `main`) when set.
    pub channel: Option<&'static str>,
    /// VM service name (`daemon` when the registry leaves it default).
    pub service: &'static str,
    pub binary: bool,
    pub empty_body: bool,
    /// Effective registry-option limits (bundle defaults applied).
    pub limits: RequestLimits,
}

/// Effective per-request limits from the registry options
/// ([`crate::options`], cycle 28) with bundle defaults applied:
/// request timeout 60 s (`requestTimeoutMs ?? 6e4` in the transport
/// constructor and the auxiliary-channel `cOe=6e4`), response cap
/// 16 MiB JSON / 64 MiB binary (`kKe`), subscription record cap
/// `max(4 MiB, maxSubscriptionRecordBytes)`. A `Range: bytes=a-b`
/// extra header narrows the response cap to
/// `min(cap, max(range_len, 16 MiB))` — including the unlimited
/// (`1/0`) routes, which become finite under Range, as in `kKe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLimits {
    pub request_timeout_ms: u64,
    /// `None` = unlimited (`maxResponseBytes:1/0`, no Range header).
    pub max_response_bytes: Option<u64>,
    pub max_subscription_record_bytes: u64,
    pub response_idle_timeout_ms: Option<u64>,
    pub connection_class: Option<&'static str>,
    pub resets_stream_on_record_overflow: bool,
    pub shrinks_limit_on_byte_limit: bool,
}

pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_MAX_RESPONSE_BYTES_JSON: u64 = 16_777_216;
pub const DEFAULT_MAX_RESPONSE_BYTES_BINARY: u64 = 67_108_864;
pub const DEFAULT_MAX_SUBSCRIPTION_RECORD_BYTES: u64 = 4_194_304;
/// Floor in the bundle's Range narrowing (`kb=16*1024*1024`).
pub const RANGE_LIMIT_FLOOR_BYTES: u64 = 16_777_216;
/// Stream idle timeout default (`lnn`/`Inn=300*1e3`).
pub const DEFAULT_STREAM_IDLE_TIMEOUT_MS: u64 = 300_000;

/// Buffered-response budget per Noise channel (`jKe`): media
/// 256 MiB, main/default 64 MiB.
pub fn channel_response_budget(channel: Option<&str>) -> u64 {
    match channel {
        Some("media") => 256 * 1024 * 1024,
        _ => 64 * 1024 * 1024,
    }
}

fn range_len(headers: &[(String, String)]) -> Option<u64> {
    let value = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("range"))?
        .1
        .trim()
        .to_ascii_lowercase();
    let rest = value.strip_prefix("bytes=")?;
    let (start, end) = rest.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    let end: u64 = end.parse().ok()?;
    if end < start {
        return None;
    }
    end.checked_sub(start)?.checked_add(1)
}

/// Effective limits for a method; `extra_headers` only matter for the
/// Range narrowing above.
pub fn request_limits(method: &Method, extra_headers: &[(String, String)]) -> RequestLimits {
    // The dynamic rv_migration factory outside the registry carries
    // its own options in the bundle (`zo`: maxResponseBytes 48 KiB,
    // requestTimeoutMs 120 s).
    if method.name.starts_with("rv_migration.client_") {
        return RequestLimits {
            request_timeout_ms: 120_000,
            max_response_bytes: Some(48 * 1024),
            max_subscription_record_bytes: DEFAULT_MAX_SUBSCRIPTION_RECORD_BYTES,
            response_idle_timeout_ms: None,
            connection_class: None,
            resets_stream_on_record_overflow: false,
            shrinks_limit_on_byte_limit: false,
        };
    }
    let o = options_for(method.name);
    let base: Option<u64> = if o.max_response_unlimited {
        None
    } else if let Some(n) = o.max_response_bytes {
        Some(n)
    } else if method.binary {
        Some(DEFAULT_MAX_RESPONSE_BYTES_BINARY)
    } else {
        Some(DEFAULT_MAX_RESPONSE_BYTES_JSON)
    };
    let max_response_bytes = match range_len(extra_headers) {
        Some(len) => {
            let narrowed = len.max(RANGE_LIMIT_FLOOR_BYTES);
            Some(base.map_or(narrowed, |cap| cap.min(narrowed)))
        }
        None => base,
    };
    RequestLimits {
        request_timeout_ms: o.request_timeout_ms.unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS),
        max_response_bytes,
        max_subscription_record_bytes: o
            .max_subscription_record_bytes
            .unwrap_or(0)
            .max(DEFAULT_MAX_SUBSCRIPTION_RECORD_BYTES),
        response_idle_timeout_ms: o.response_idle_timeout_ms,
        connection_class: o.connection_class,
        resets_stream_on_record_overflow: o.resets_stream_on_record_overflow,
        shrinks_limit_on_byte_limit: o.shrinks_limit_on_byte_limit,
    }
}

pub fn route_decision(method: &Method) -> RouteDecision {
    RouteDecision {
        noise_only: method.noise_only,
        plain_http_allowed: !method.noise_only && method.stream_mode.is_none(),
        stream_mode: method.stream_mode,
        channel: method.channel,
        service: method.service.unwrap_or("daemon"),
        binary: method.binary,
        empty_body: method.empty_body,
        limits: request_limits(method, &[]),
    }
}

/// Caller-supplied build inputs the bundle would generate or read from
/// the page (request id, app id, locale, extra headers like `Range`).
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub transport: TransportChoice,
    /// `x-request-id`; omitted from headers when `None` (the bundle
    /// always generates one — supply it for wire fidelity).
    pub request_id: Option<String>,
    /// `x-app-id` value.
    pub app_id: String,
    /// `Accept-Language`; `es-la` normalises to `es-419` (bundle).
    pub locale: Option<String>,
    pub extra_headers: Vec<(String, String)>,
}

impl Default for BuildOptions {
    fn default() -> Self {
        BuildOptions {
            transport: TransportChoice::Noise,
            request_id: None,
            app_id: "hatch-web".to_string(),
            locale: None,
            extra_headers: Vec::new(),
        }
    }
}

impl BuildOptions {
    pub fn plain_http() -> Self {
        BuildOptions { transport: TransportChoice::PlainHttp, ..Self::default() }
    }
    pub fn with_request_id(mut self, id: impl Into<String>) -> Self {
        self.request_id = Some(id.into());
        self
    }
    pub fn with_extra_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((key.into(), value.into()));
        self
    }
}

/// One fully built request: everything a transport needs, nothing it
/// must re-derive from the registry.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltRequest {
    pub method: &'static Method,
    pub transport: TransportChoice,
    pub verb: &'static str,
    /// Resolved path, query string included for GET.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub service: &'static str,
    pub channel: Option<&'static str>,
    pub stream_mode: Option<&'static str>,
    pub binary: bool,
    /// Effective limits for this exact request (Range applied).
    pub limits: RequestLimits,
}

impl BuiltRequest {
    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
    pub fn body_json(&self) -> Option<Value> {
        if self.body.is_empty() {
            None
        } else {
            serde_json::from_slice(&self.body).ok()
        }
    }
    /// Append a query pair the registry path does not carry (recorded
    /// live example: `chat.subscribe?idle_timeout=300`).
    pub fn with_query_pair(mut self, key: &str, value: &str) -> Self {
        let sep = if self.path.contains('?') { '&' } else { '?' };
        self.path = format!("{}{}{}={}", self.path, sep, form_encode(key), form_encode(value));
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ApiError {
    /// No registry route (bundle: `No noise route for "<name>"`).
    UnknownMethod { name: String },
    /// Template param absent or null (bundle throws on `== null`).
    MissingPathParam { method: &'static str, param: String },
    /// Template param is an object/array; JS would stringify it to
    /// `[object Object]` — the typed layer refuses instead.
    InvalidPathParam { method: &'static str, param: String },
    ParamsNotObject { method: String },
    /// Plain HTTP asked for a noiseOnly or streaming method.
    PlainHttpRefused { method: &'static str, reason: &'static str },
    /// A typed group builder got an empty required field.
    EmptyField { method: &'static str, field: &'static str },
    InvalidField { method: &'static str, field: &'static str, reason: &'static str },
    /// Server-side error shape (`{ok:false,...}` / `{error:...}`).
    Remote { code: Option<String>, message: String, retryable: Option<bool>, status: i32 },
    /// Non-2xx without a parseable error shape.
    HttpStatus { status: i32, body_len: usize },
    /// Response body over the method's effective byte cap.
    ResponseTooLarge { method: &'static str, limit_bytes: u64, received_bytes: usize },
}

impl ApiError {
    /// Stable machine-readable kind for replay cases.
    pub fn kind(&self) -> &'static str {
        match self {
            ApiError::UnknownMethod { .. } => "unknown_method",
            ApiError::MissingPathParam { .. } => "missing_path_param",
            ApiError::InvalidPathParam { .. } => "invalid_path_param",
            ApiError::ParamsNotObject { .. } => "params_not_object",
            ApiError::PlainHttpRefused { .. } => "plain_http_refused",
            ApiError::EmptyField { .. } => "empty_field",
            ApiError::InvalidField { .. } => "invalid_field",
            ApiError::Remote { .. } => "remote",
            ApiError::HttpStatus { .. } => "http_status",
            ApiError::ResponseTooLarge { .. } => "response_too_large",
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::UnknownMethod { name } => write!(f, "No noise route for \"{name}\""),
            ApiError::MissingPathParam { method, param } => {
                write!(f, "{method}: missing path param {param}")
            }
            ApiError::InvalidPathParam { method, param } => {
                write!(f, "{method}: path param {param} is not a scalar")
            }
            ApiError::ParamsNotObject { method } => write!(f, "{method}: params not an object"),
            ApiError::PlainHttpRefused { method, reason } => {
                write!(f, "{method}: plain HTTP refused ({reason})")
            }
            ApiError::EmptyField { method, field } => write!(f, "{method}: empty {field}"),
            ApiError::InvalidField { method, field, reason } => {
                write!(f, "{method}: invalid {field} ({reason})")
            }
            ApiError::Remote { code, message, status, .. } => {
                write!(f, "remote status {status} code {:?}: {message}", code.as_deref())
            }
            ApiError::HttpStatus { status, body_len } => {
                write!(f, "http status {status} with {body_len} unparsed body bytes")
            }
            ApiError::ResponseTooLarge { method, limit_bytes, received_bytes } => {
                write!(f, "{method}: response {received_bytes} bytes over cap {limit_bytes}")
            }
        }
    }
}
impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

/// JS `encodeURIComponent`: unreserved plus `!~*'()` stay literal.
pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~'
            | b'*' | b'\'' | b'(' | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `URLSearchParams` serialisation of one component (space is `+`).
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn scalar_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Resolve `{param}` / `{*path}` templates against params, consuming
/// the used keys (bundle `xE`). Returns (path, remaining params).
pub fn resolve_path(
    method: &'static Method,
    params: &Map<String, Value>,
) -> ApiResult<(String, Map<String, Value>)> {
    let mut remaining = params.clone();
    let template = method.path;
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        let close = open + close;
        out.push_str(&rest[..open]);
        let inner = &rest[open + 1..close];
        let (wildcard, name) = match inner.strip_prefix('*') {
            Some(stripped) => (true, stripped),
            None => (false, inner),
        };
        let value = remaining.remove(name);
        let value = match value {
            None | Some(Value::Null) => {
                return Err(ApiError::MissingPathParam {
                    method: method.name,
                    param: name.to_string(),
                })
            }
            Some(v) => v,
        };
        let text = scalar_string(&value).ok_or_else(|| ApiError::InvalidPathParam {
            method: method.name,
            param: name.to_string(),
        })?;
        if wildcard {
            let joined = text
                .split('/')
                .map(encode_uri_component)
                .collect::<Vec<_>>()
                .join("/");
            out.push_str(&joined);
        } else {
            out.push_str(&encode_uri_component(&text));
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Ok((out, remaining))
}

/// GET query string from remaining params (bundle `fOe`/`vOe`): nulls
/// skipped, arrays repeat the key, objects JSON-stringified. Note the
/// bundle appends `?` even when the resolved path already carries a
/// query (templated `?reason={reason}` routes) — replicated as-is.
fn query_string(params: &Map<String, Value>) -> String {
    let mut pairs: Vec<String> = Vec::new();
    let mut push = |key: &str, value: &Value| match value {
        Value::Null => {}
        Value::Array(items) => {
            for item in items {
                if !item.is_null() {
                    pairs.push(format!(
                        "{}={}",
                        form_encode(key),
                        form_encode(&query_value(item))
                    ));
                }
            }
        }
        other => pairs.push(format!("{}={}", form_encode(key), form_encode(&query_value(other)))),
    };
    for (key, value) in params {
        push(key, value);
    }
    pairs.join("&")
}

fn query_value(v: &Value) -> String {
    match scalar_string(v) {
        Some(s) => s,
        None => serde_json::to_string(v).unwrap_or_default(),
    }
}

fn build_headers(opts: &BuildOptions, json_body: bool) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    if json_body {
        headers.push(("Content-Type".into(), "application/json".into()));
    }
    let extra: Vec<&(String, String)> = opts
        .extra_headers
        .iter()
        .filter(|(k, _)| !k.trim().eq_ignore_ascii_case("accept-language"))
        .collect();
    let has_request_id =
        extra.iter().any(|(k, _)| k.trim().eq_ignore_ascii_case("x-request-id"));
    if !has_request_id {
        if let Some(id) = &opts.request_id {
            headers.push(("x-request-id".into(), id.clone()));
        }
    }
    headers.push(("x-app-id".into(), opts.app_id.clone()));
    // Bundle qtn: empty/absent locale -> en-US (Htn), es-la -> es-419.
    let locale = crate::i18n::accept_language(opts.locale.as_deref(), None);
    headers.push(("Accept-Language".into(), locale));
    for (k, v) in extra {
        headers.push((k.clone(), v.clone()));
    }
    headers
}

/// Build a request for a registry method entry.
pub fn build_method(
    method: &'static Method,
    params: &Map<String, Value>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    let decision = route_decision(method);
    if opts.transport == TransportChoice::PlainHttp && !decision.plain_http_allowed {
        let reason = if method.noise_only {
            "noiseOnly"
        } else {
            "streaming route"
        };
        return Err(ApiError::PlainHttpRefused { method: method.name, reason });
    }
    let (resolved, remaining) = resolve_path(method, params)?;
    let is_get = method.http_method == "GET";
    let json_body = !is_get && !method.empty_body;
    let (path, body) = if is_get {
        let query = query_string(&remaining);
        let path = if query.is_empty() {
            resolved
        } else {
            format!("{resolved}?{query}")
        };
        (path, Vec::new())
    } else if method.empty_body {
        (resolved, Vec::new())
    } else {
        (resolved, serde_json::to_vec(&Value::Object(remaining)).unwrap_or_default())
    };
    Ok(BuiltRequest {
        method,
        transport: opts.transport,
        verb: method.http_method,
        path,
        headers: build_headers(opts, json_body),
        body,
        service: decision.service,
        channel: method.channel,
        stream_mode: method.stream_mode,
        binary: method.binary,
        limits: request_limits(method, &opts.extra_headers),
    })
}

/// Build a request by method name or alias (bundle lookup resolves
/// both; unknown names fail with the bundle's own message).
pub fn build(name: &str, params: Value, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    let method = lookup(name)
        .ok_or_else(|| ApiError::UnknownMethod { name: name.to_string() })?;
    let params = match params {
        Value::Object(map) => map,
        Value::Null => Map::new(),
        _ => return Err(ApiError::ParamsNotObject { method: name.to_string() }),
    };
    build_method(method, &params, opts)
}

/// The dynamic factory outside the 519 registry (bundle `zo`):
/// `rv_migration.client_import` / `client_export`, both POST, daemon,
/// noiseOnly, binary. Body is the caller's params as JSON.
pub fn build_rv_migration_client(
    which: &str,
    params: Value,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    let (name, path) = match which {
        "import" => ("rv_migration.client_import", "/api/migration/import"),
        "export" => ("rv_migration.client_export", "/api/migration/export"),
        other => return Err(ApiError::UnknownMethod { name: format!("rv_migration.client_{other}") }),
    };
    if opts.transport == TransportChoice::PlainHttp {
        return Err(ApiError::PlainHttpRefused { method: "rv_migration.client_*", reason: "noiseOnly" });
    }
    let params = match params {
        Value::Object(map) => map,
        Value::Null => Map::new(),
        _ => return Err(ApiError::ParamsNotObject { method: name.to_string() }),
    };
    // A leaked-once static keeps BuiltRequest.method uniform; the two
    // factory routes are fixed, so this is bounded to two entries.
    let method: &'static Method = Box::leak(Box::new(Method {
        name,
        http_method: "POST",
        path,
        noise_only: true,
        service: Some("daemon"),
        stream_mode: None,
        channel: None,
        binary: true,
        empty_body: false,
        aliases: &[],
    }));
    build_method(method, &params, opts)
}

/// Unwrap a unary JSON response (bundle `$tn`/`bg` shapes). Binary
/// routes must not come through here — their body is not JSON.
pub fn unwrap_result(status: i32, body: &[u8]) -> ApiResult<Value> {
    if body.is_empty() {
        return if (200..300).contains(&status) {
            Ok(Value::Null)
        } else {
            Err(ApiError::HttpStatus { status, body_len: 0 })
        };
    }
    let value: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return Err(ApiError::HttpStatus { status, body_len: body.len() }),
    };
    unwrap_value(status, value)
}

pub fn unwrap_value(status: i32, value: Value) -> ApiResult<Value> {
    let ok_status = (200..300).contains(&status);
    if let Some(obj) = value.as_object() {
        match obj.get("ok").and_then(|v| v.as_bool()) {
            Some(true) => {
                return Ok(obj.get("result").cloned().unwrap_or(Value::Null));
            }
            Some(false) => return Err(remote_error(status, obj)),
            None => {}
        }
        if obj.get("type").and_then(|v| v.as_str()) == Some("res") {
            match obj.get("status").and_then(|v| v.as_str()) {
                Some("ok") => return Ok(obj.get("payload").cloned().unwrap_or(Value::Null)),
                Some("err") => return Err(remote_error(status, obj)),
                _ => {}
            }
        }
        if obj.contains_key("error") {
            return Err(remote_error(status, obj));
        }
    }
    if ok_status {
        Ok(value)
    } else {
        Err(ApiError::HttpStatus { status, body_len: 0 })
    }
}

fn remote_error(status: i32, obj: &Map<String, Value>) -> ApiError {
    // Bundle bg(): error may be a string, an object {code,message,
    // retryable}, or the envelope itself may carry code/message.
    let (code, message, retryable) = match obj.get("error") {
        Some(Value::String(s)) => (None, s.clone(), None),
        Some(Value::Object(e)) => (
            e.get("code").and_then(|v| v.as_str()).map(str::to_string),
            e.get("message").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            e.get("retryable").and_then(|v| v.as_bool()),
        ),
        _ => (
            obj.get("code").and_then(|v| v.as_str()).map(str::to_string),
            obj.get("message").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            obj.get("retryable").and_then(|v| v.as_bool()),
        ),
    };
    ApiError::Remote { code, message, retryable, status }
}

/// Response kind of a registry method, from its recorded options:
/// streaming routes never unwrap as unary, binary routes keep bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseKind {
    Json,
    Binary,
    Subscription,
    Records,
}

impl ResponseKind {
    pub fn name(self) -> &'static str {
        match self {
            ResponseKind::Json => "json",
            ResponseKind::Binary => "binary",
            ResponseKind::Subscription => "subscription",
            ResponseKind::Records => "records",
        }
    }
}

pub fn response_kind(method: &Method) -> ResponseKind {
    match method.stream_mode {
        Some("subscription") => ResponseKind::Subscription,
        Some("records") => ResponseKind::Records,
        Some(_) => ResponseKind::Subscription,
        None if method.binary => ResponseKind::Binary,
        None => ResponseKind::Json,
    }
}

/// A unary response after the method's own kind/limit rules.
#[derive(Debug, Clone, PartialEq)]
pub enum TypedResponse {
    Json(Value),
    Binary(Vec<u8>),
}

/// Typed response unwrapping (cycle 28): refuses streaming methods,
/// enforces the effective `maxResponseBytes` cap, keeps binary bodies
/// as bytes (a parseable error shape on non-2xx still becomes
/// [`ApiError::Remote`]), and JSON-unwraps the rest exactly like
/// [`unwrap_result`]. Response *shapes* per method are not recorded
/// in the inventories beyond the few in [`crate::responses`]; this
/// layer does not invent them.
pub fn unwrap_typed(method: &Method, status: i32, body: &[u8]) -> ApiResult<TypedResponse> {
    match response_kind(method) {
        ResponseKind::Subscription | ResponseKind::Records => {
            return Err(ApiError::InvalidField {
                method: method.name,
                field: "stream_mode",
                reason: "streaming route has no unary response",
            });
        }
        ResponseKind::Binary => {
            if let Some(limit) = request_limits(method, &[]).max_response_bytes {
                if body.len() as u64 > limit {
                    return Err(ApiError::ResponseTooLarge {
                        method: method.name,
                        limit_bytes: limit,
                        received_bytes: body.len(),
                    });
                }
            }
            if (200..300).contains(&status) {
                return Ok(TypedResponse::Binary(body.to_vec()));
            }
            // Non-2xx: surface a JSON error shape when present.
            return match unwrap_result(status, body) {
                Err(e) => Err(e),
                Ok(_) => Err(ApiError::HttpStatus { status, body_len: body.len() }),
            };
        }
        ResponseKind::Json => {
            if let Some(limit) = request_limits(method, &[]).max_response_bytes {
                if body.len() as u64 > limit {
                    return Err(ApiError::ResponseTooLarge {
                        method: method.name,
                        limit_bytes: limit,
                        received_bytes: body.len(),
                    });
                }
            }
            Ok(TypedResponse::Json(unwrap_result(status, body)?))
        }
    }
}

/// [`unwrap_typed`] by method name or alias.
pub fn unwrap_typed_by_name(name: &str, status: i32, body: &[u8]) -> ApiResult<TypedResponse> {
    let method = lookup(name)
        .ok_or_else(|| ApiError::UnknownMethod { name: name.to_string() })?;
    unwrap_typed(method, status, body)
}
