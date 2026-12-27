//! zstd content-encoding for Noise ApplicationRequest/Response bodies.
//!
//! VERIFIED 2026-12-25 against the 7.19.0.0 bundle (`NoiseRequestCodec` /
//! `NoiseResponseCodec` / frame validator `jtn` in
//! `pkg/client-7.19/unpacked/Embed/hatch/index.html`) and inventory §5.2.
//! The managed Windows code has NO zstd (grep of decompiled Muse.Core
//! 7.19: only SpaceProxy dropping `content-encoding`); this is the web
//! bundle path the port must speak to the same gateway.
//!
//! Request side (exact bundle numbers):
//! - level 3, WASM codec; without the codec everything stays identity.
//! - Eligibility: service must be `daemon`, verb != GET, requestBody !=
//!   "empty", method not `browser_task.clipboard.*`, path not matching
//!   `/(webhooks?|uploads?)(/|?|$)` (case-insensitive), no caller
//!   `Content-Encoding` header, and a caller `Content-Type` if present
//!   must be `application/json` (parameters allowed).
//! - Size gate: body < 1024 or > 64 MiB stays identity; encoded form is
//!   used only when `encoded_len + 32 < body_len` (the 32 is the
//!   bundle's `xnn` savings margin). Headers: `content-length` dropped,
//!   `Content-Encoding: zstd` appended.
//! - Per-connection probe before first use: `fs.stat` with body
//!   `{"path":""}` sent identity, then zstd; compression enables only
//!   when both return status 200, `kind:"dir"` and the same `path`.
//! - A rejection with HTTP 415 or code `unsupported_content_encoding` /
//!   `invalid_compressed_body` disables request compression for the
//!   connection; a codec failure also falls back to identity for good.
//!
//! Response side:
//! - `Accept-Encoding: zstd` is offered only for daemon/sentinel, and
//!   only when the caller did not already set accept-encoding; a single
//!   caller `identity`, a `Range` header, or no codec forces
//!   `Accept-Encoding: identity` (replacing any caller values).
//! - A response head with more than one `content-encoding` header, or a
//!   value other than identity/zstd, is a codec failure
//!   (`unsupported_encoding`); empty-body heads with status <200 or
//!   204/205/304 pass through untouched. Only daemon/sentinel streams
//!   are decoded; other services pass through as-is.
//! - Frame validator (own JS in the bundle, ported below): standard
//!   magic 0xFD2FB528 or skippable frames 0x184D2A50..=0x184D2A5F,
//!   reserved descriptor bit rejected, dictionary IDs rejected
//!   (non-zero dictionary field bytes), window (from FCS or window
//!   descriptor) must be <= 8 MiB, block type 3 reserved rejected,
//!   block size <= 128 KiB, content-checksum flag adds 4 trailing bytes
//!   to the last block. Incomplete frame at end-of-body is
//!   `frame_incomplete`.
//! - Budgets: retained encoded bytes 64 MiB aggregate, window budget
//!   64 MiB aggregate (per-frame window <= 8 MiB by the validator).

use crate::envelope::{Header, ServiceType};
use std::fmt;

pub const ZSTD_LEVEL: i32 = 3;
pub const MIN_COMPRESS_BYTES: usize = 1024;
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const SAVINGS_MARGIN_BYTES: usize = 32;
pub const MAX_WINDOW_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_BLOCK_BYTES: u32 = 128 * 1024;
pub const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_WINDOW_BUDGET_BYTES: usize = 64 * 1024 * 1024;
pub const PROBE_BODY: &[u8] = b"{\"path\":\"\"}";
pub const FRAME_MAGIC: u32 = 0xFD2F_B528;
pub const SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
pub const SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;

/// Codec failure kinds, named exactly as the bundle's `failure` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecFailure {
    FrameInvalid,
    FrameIncomplete,
    WindowTooLarge,
    UnsupportedEncoding,
    DuplicateHead,
    BodyAfterEnd,
    BufferLimit,
    WindowBudget,
    DecoderUnavailable,
    AllocationFailed,
    DecodeFailed,
    Other,
}

impl CodecFailure {
    pub fn name(self) -> &'static str {
        match self {
            CodecFailure::FrameInvalid => "frame_invalid",
            CodecFailure::FrameIncomplete => "frame_incomplete",
            CodecFailure::WindowTooLarge => "window_too_large",
            CodecFailure::UnsupportedEncoding => "unsupported_encoding",
            CodecFailure::DuplicateHead => "duplicate_head",
            CodecFailure::BodyAfterEnd => "body_after_end",
            CodecFailure::BufferLimit => "buffer_limit",
            CodecFailure::WindowBudget => "window_budget",
            CodecFailure::DecoderUnavailable => "decoder_unavailable",
            CodecFailure::AllocationFailed => "allocation_failed",
            CodecFailure::DecodeFailed => "decode_failed",
            CodecFailure::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError {
    pub failure: CodecFailure,
    pub message: String,
}

impl CodecError {
    fn new(failure: CodecFailure, message: impl Into<String>) -> Self {
        CodecError { failure, message: message.into() }
    }
}
impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "zstd codec {}: {}", self.failure.name(), self.message)
    }
}
impl std::error::Error for CodecError {}

/// Streaming frame validator, a direct port of the bundle's `jtn` class.
/// Feed encoded bytes in any chunking; `on_window` reports each frame's
/// window size (the bundle reserves it against the window budget).
pub struct FrameValidator {
    max_window_bytes: u64,
    buf: [u8; 18],
    state: State,
    have: usize,
    need: usize,
    skip: usize,
    after_skip: State,
    after_skip_need: usize,
    frames: u64,
    checksum: bool,
    pub windows: Vec<u64>,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Magic,
    Header,
    SkipSize,
    Block,
}

impl FrameValidator {
    pub fn new() -> Self {
        Self::with_max_window(MAX_WINDOW_BYTES)
    }
    pub fn with_max_window(max_window_bytes: u64) -> Self {
        FrameValidator {
            max_window_bytes,
            buf: [0; 18],
            state: State::Magic,
            have: 0,
            need: 4,
            skip: 0,
            after_skip: State::Magic,
            after_skip_need: 4,
            frames: 0,
            checksum: false,
            windows: Vec::new(),
        }
    }

    pub fn push(&mut self, mut data: &[u8]) -> Result<(), CodecError> {
        while !data.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(data.len());
                data = &data[n..];
                self.skip -= n;
                if self.skip == 0 {
                    self.goto(self.after_skip, self.after_skip_need);
                }
                continue;
            }
            let n = (self.need - self.have).min(data.len());
            self.buf[self.have..self.have + n].copy_from_slice(&data[..n]);
            self.have += n;
            data = &data[n..];
            if self.have == self.need {
                self.step()?;
            }
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<(), CodecError> {
        if self.frames == 0 || self.state != State::Magic || self.have != 0 || self.skip != 0 {
            return Err(CodecError::new(
                CodecFailure::FrameIncomplete,
                "Incomplete zstd frame",
            ));
        }
        Ok(())
    }

    fn goto(&mut self, state: State, need: usize) {
        self.state = state;
        self.need = need;
        self.have = 0;
    }
    fn skip_to(&mut self, skip: usize, state: State, need: usize) {
        self.skip = skip;
        self.after_skip = state;
        self.after_skip_need = need;
        if skip == 0 {
            self.goto(state, need);
        }
    }
    fn u32le(&self) -> u32 {
        u32::from_le_bytes(self.buf[..4].try_into().unwrap())
    }

    fn step(&mut self) -> Result<(), CodecError> {
        match self.state {
            State::Magic => {
                let magic = self.u32le();
                if magic == FRAME_MAGIC {
                    self.goto(State::Header, 1);
                } else if (SKIPPABLE_MAGIC_MIN..=SKIPPABLE_MAGIC_MAX).contains(&magic) {
                    self.frames += 1;
                    self.goto(State::SkipSize, 4);
                } else {
                    return Err(CodecError::new(
                        CodecFailure::FrameInvalid,
                        "Invalid zstd frame magic",
                    ));
                }
            }
            State::SkipSize => {
                let size = self.u32le() as usize;
                self.skip_to(size, State::Magic, 4);
            }
            State::Block => {
                let v = self.buf[0] as u32 + self.buf[1] as u32 * 256 + self.buf[2] as u32 * 65536;
                let block_type = (v >> 1) & 3;
                let block_size = v >> 3;
                if block_type == 3 || block_size > MAX_BLOCK_BYTES {
                    return Err(CodecError::new(
                        CodecFailure::FrameInvalid,
                        "Invalid zstd block header",
                    ));
                }
                let last = v & 1 != 0;
                // RLE blocks carry 1 byte on the wire.
                let wire = (if block_type == 1 { 1 } else { block_size as usize })
                    + if last && self.checksum { 4 } else { 0 };
                if last {
                    self.skip_to(wire, State::Magic, 4);
                } else {
                    self.skip_to(wire, State::Block, 3);
                }
            }
            State::Header => {
                let desc = self.buf[0];
                let single_segment = desc & 32 != 0;
                let dict_flag = desc & 3;
                let dict_len = if dict_flag == 0 { 0 } else { 1usize << (dict_flag - 1) };
                let fcs_flag = desc >> 6;
                let fcs_len = if fcs_flag == 0 {
                    single_segment as usize
                } else {
                    1usize << fcs_flag
                };
                let total = 1 + (!single_segment as usize) + dict_len;
                if self.need == 1 {
                    if desc & 8 != 0 {
                        return Err(CodecError::new(
                            CodecFailure::FrameInvalid,
                            "Invalid zstd frame descriptor",
                        ));
                    }
                    self.need = total + fcs_len;
                    return Ok(());
                }
                // Dictionary ID bytes must all be zero (unsupported).
                for i in (total - dict_len)..total {
                    if self.buf[i] != 0 {
                        return Err(CodecError::new(
                            CodecFailure::FrameInvalid,
                            "Zstd dictionaries are unsupported",
                        ));
                    }
                }
                let window = if single_segment {
                    let mut v: u64 = 0;
                    for i in (total..total + fcs_len).rev() {
                        v = v * 256 + self.buf[i] as u64;
                    }
                    if fcs_flag == 1 {
                        v += 256;
                    }
                    if v > self.max_window_bytes {
                        return Err(CodecError::new(
                            CodecFailure::WindowTooLarge,
                            "Zstd window exceeded byte limit",
                        ));
                    }
                    v
                } else {
                    let wd = self.buf[1];
                    let base = 1u64 << (10 + (wd >> 3));
                    let v = base + base / 8 * (wd & 7) as u64;
                    if v > self.max_window_bytes {
                        return Err(CodecError::new(
                            CodecFailure::WindowTooLarge,
                            "Zstd window exceeded byte limit",
                        ));
                    }
                    v
                };
                self.windows.push(window);
                self.checksum = desc & 4 != 0;
                self.frames += 1;
                self.goto(State::Block, 3);
            }
        }
        Ok(())
    }
}

impl Default for FrameValidator {
    fn default() -> Self {
        Self::new()
    }
}

/// Compress at the bundle level and validate our own frame, exactly as
/// the bundle does before sending (`Tnn`).
pub fn compress(body: &[u8]) -> Result<Vec<u8>, CodecError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(CodecError::new(
            CodecFailure::Other,
            "Noise request exceeds the zstd input limit",
        ));
    }
    let encoded = zstd::bulk::compress(body, ZSTD_LEVEL)
        .map_err(|e| CodecError::new(CodecFailure::Other, e.to_string()))?;
    if encoded.len() > MAX_BODY_BYTES {
        return Err(CodecError::new(
            CodecFailure::Other,
            "Noise request exceeds the zstd encoded limit",
        ));
    }
    let mut v = FrameValidator::new();
    v.push(&encoded)?;
    v.finish()?;
    Ok(encoded)
}

/// Validate then decompress, capped at `max_decoded` bytes of output.
pub fn decompress(encoded: &[u8], max_decoded: usize) -> Result<Vec<u8>, CodecError> {
    let mut v = FrameValidator::new();
    v.push(encoded)?;
    v.finish()?;
    zstd::bulk::decompress(encoded, max_decoded)
        .map_err(|e| CodecError::new(CodecFailure::DecodeFailed, e.to_string()))
}

/// zstd frame magic (little-endian 0xFD2FB528).
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Incremental zstd decoder for a streamed response body (a
/// subscription whose head carries `Content-Encoding: zstd`): feed
/// body chunks as they arrive, get whatever plaintext is ready.
/// Output per push is capped; the caller caps the total.
pub struct ZstdStreamDecoder {
    inner: zstd::stream::raw::Decoder<'static>,
}

impl ZstdStreamDecoder {
    pub fn new() -> Result<Self, CodecError> {
        zstd::stream::raw::Decoder::new()
            .map(|inner| ZstdStreamDecoder { inner })
            .map_err(|e| CodecError::new(CodecFailure::DecodeFailed, e.to_string()))
    }

    pub fn push(&mut self, chunk: &[u8], max_out: usize) -> Result<Vec<u8>, CodecError> {
        use zstd::stream::raw::Operation;
        let mut out = Vec::new();
        let mut input = chunk;
        loop {
            let mut buf = vec![0u8; 64 * 1024];
            let status = self
                .inner
                .run_on_buffers(input, &mut buf)
                .map_err(|e| CodecError::new(CodecFailure::DecodeFailed, e.to_string()))?;
            out.extend_from_slice(&buf[..status.bytes_written]);
            if out.len() > max_out {
                return Err(CodecError::new(
                    CodecFailure::Other,
                    "zstd stream output exceeds cap",
                ));
            }
            input = &input[status.bytes_read..];
            if input.is_empty() && status.bytes_written < buf.len() {
                break;
            }
            if status.bytes_read == 0 && status.bytes_written == 0 {
                break;
            }
        }
        Ok(out)
    }
}

/// Incremental zstd encoder (mock/tests: produce a streamed
/// compressed body in pieces, flushing each push so a decoder on
/// the other side sees plaintext before the stream ends).
pub struct ZstdStreamEncoder {
    inner: zstd::stream::raw::Encoder<'static>,
}

impl ZstdStreamEncoder {
    pub fn new() -> Result<Self, CodecError> {
        zstd::stream::raw::Encoder::new(ZSTD_LEVEL)
            .map(|inner| ZstdStreamEncoder { inner })
            .map_err(|e| CodecError::new(CodecFailure::Other, e.to_string()))
    }

    pub fn push(&mut self, chunk: &[u8], finish: bool) -> Result<Vec<u8>, CodecError> {
        use zstd::stream::raw::Operation;
        let mut out = Vec::new();
        let mut input = chunk;
        loop {
            let mut buf = vec![0u8; 64 * 1024];
            let status = self
                .inner
                .run_on_buffers(input, &mut buf)
                .map_err(|e| CodecError::new(CodecFailure::Other, e.to_string()))?;
            out.extend_from_slice(&buf[..status.bytes_written]);
            input = &input[status.bytes_read..];
            if input.is_empty() {
                break;
            }
            if status.bytes_read == 0 && status.bytes_written == 0 {
                break;
            }
        }
        // Flush (or finish) so the peer can decode this piece now.
        loop {
            let mut buf = vec![0u8; 64 * 1024];
            let mut out_buf = zstd::stream::raw::OutBuffer::around(&mut buf);
            let remaining = if finish {
                self.inner.finish(&mut out_buf, true)
            } else {
                self.inner.flush(&mut out_buf)
            }
            .map_err(|e| CodecError::new(CodecFailure::Other, e.to_string()))?;
            let written = out_buf.pos();
            out.extend_from_slice(&buf[..written]);
            if remaining == 0 {
                break;
            }
        }
        Ok(out)
    }
}

fn header_is(h: &Header, name: &str) -> bool {
    h.key.trim().eq_ignore_ascii_case(name)
}

/// Bundle `Cnn`: may this request body be compressed at all?
pub fn request_eligible(
    service: ServiceType,
    verb: &str,
    method: &str,
    path: &str,
    request_body_empty: bool,
    headers: &[Header],
) -> bool {
    if service != ServiceType::Daemon
        || verb == "GET"
        || request_body_empty
        || method.starts_with("browser_task.clipboard.")
        || path_has_webhook_or_upload(path)
    {
        return false;
    }
    headers.iter().all(|h| {
        let key = h.key.trim().to_ascii_lowercase();
        key != "content-encoding"
            && (key != "content-type"
                || h.value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json"))
    })
}

/// `/\/(?:webhooks?|uploads?)(?:\/|\?|$)/i`
fn path_has_webhook_or_upload(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    for seg in ["webhook", "webhooks", "upload", "uploads"] {
        let needle = format!("/{seg}");
        let mut from = 0;
        while let Some(pos) = lower[from..].find(&needle) {
            let after = from + pos + needle.len();
            match lower.as_bytes().get(after) {
                None | Some(b'/') | Some(b'?') => return true,
                _ => {}
            }
            from = from + pos + 1;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestCodecState {
    /// Probe not yet confirmed on this connection: identity.
    Unconfirmed,
    Enabled,
    /// Codec failure or rejection: identity for the rest of the connection.
    Disabled,
}

/// Per-connection request codec (`NoiseRequestCodec`).
pub struct RequestCodec {
    state: RequestCodecState,
}

pub struct PreparedBody {
    pub body: Vec<u8>,
    pub headers: Vec<Header>,
    pub compressed: bool,
}

impl RequestCodec {
    pub fn new() -> Self {
        RequestCodec { state: RequestCodecState::Unconfirmed }
    }
    pub fn state(&self) -> RequestCodecState {
        self.state
    }

    /// Probe step 1: identity `fs.stat {"path":""}`.
    pub fn probe_identity() -> (Vec<u8>, Vec<Header>) {
        (
            PROBE_BODY.to_vec(),
            vec![
                Header::new("Content-Encoding", "identity"),
                Header::new("Accept-Encoding", "identity"),
            ],
        )
    }
    /// Probe step 2: the same body zstd-encoded. None = codec failure,
    /// which disables request compression (bundle `#o`).
    pub fn probe_zstd(&mut self) -> Option<(Vec<u8>, Vec<Header>)> {
        match compress(PROBE_BODY) {
            Ok(encoded) => Some((
                encoded,
                vec![
                    Header::new("Content-Encoding", "zstd"),
                    Header::new("Accept-Encoding", "identity"),
                ],
            )),
            Err(_) => {
                self.state = RequestCodecState::Disabled;
                None
            }
        }
    }
    /// Both probe answers parsed by `probe_dir_path`; equal Some paths
    /// enable compression. Anything else leaves it unconfirmed (the
    /// bundle logs "support not confirmed" and stays identity).
    pub fn probe_result(&mut self, identity: Option<&str>, zstd: Option<&str>) {
        if self.state == RequestCodecState::Disabled {
            return;
        }
        if identity.is_some() && identity == zstd {
            self.state = RequestCodecState::Enabled;
        }
    }

    /// Bundle `prepare`: identity unless enabled, eligible, in the size
    /// window, and the savings margin is met.
    pub fn prepare(
        &mut self,
        service: ServiceType,
        verb: &str,
        method: &str,
        path: &str,
        request_body_empty: bool,
        body: &[u8],
        headers: &[Header],
    ) -> PreparedBody {
        let identity = || PreparedBody {
            body: body.to_vec(),
            headers: headers.to_vec(),
            compressed: false,
        };
        if self.state != RequestCodecState::Enabled
            || !request_eligible(service, verb, method, path, request_body_empty, headers)
            || body.len() < MIN_COMPRESS_BYTES
            || body.len() > MAX_BODY_BYTES
        {
            return identity();
        }
        match compress(body) {
            Ok(encoded) => {
                if encoded.len() + SAVINGS_MARGIN_BYTES >= body.len() {
                    identity()
                } else {
                    let mut out: Vec<Header> = headers
                        .iter()
                        .filter(|h| !header_is(h, "content-length"))
                        .cloned()
                        .collect();
                    out.push(Header::new("Content-Encoding", "zstd"));
                    PreparedBody { body: encoded, headers: out, compressed: true }
                }
            }
            Err(_) => {
                self.state = RequestCodecState::Disabled;
                identity()
            }
        }
    }

    /// Bundle `observeRejection`: 415 / unsupported_content_encoding /
    /// invalid_compressed_body disables request compression.
    pub fn observe_rejection(&mut self, http_status: Option<u16>, code: Option<&str>) {
        if self.state != RequestCodecState::Enabled {
            return;
        }
        if http_status == Some(415)
            || code == Some("unsupported_content_encoding")
            || code == Some("invalid_compressed_body")
        {
            self.state = RequestCodecState::Disabled;
        }
    }
}

impl Default for RequestCodec {
    fn default() -> Self {
        Self::new()
    }
}

/// Bundle `wnn`: probe answer counts only for 200 + kind=dir + path.
pub fn probe_dir_path(status: u16, result: &serde_json::Value) -> Option<String> {
    if status != 200 {
        return None;
    }
    let obj = result.as_object()?;
    if obj.get("kind")?.as_str()? != "dir" {
        return None;
    }
    obj.get("path")?.as_str().map(str::to_string)
}

/// Bundle response `requestHeaders`: decide Accept-Encoding to send.
pub fn response_accept_encoding(
    service: ServiceType,
    headers: &[Header],
    codec_available: bool,
) -> Vec<Header> {
    if service != ServiceType::Daemon && service != ServiceType::Sentinel {
        return headers.to_vec();
    }
    let existing: Vec<&Header> =
        headers.iter().filter(|h| header_is(h, "accept-encoding")).collect();
    if existing.len() == 1 && existing[0].value.trim().eq_ignore_ascii_case("identity") {
        return headers.to_vec();
    }
    if !codec_available || headers.iter().any(|h| header_is(h, "range")) {
        let mut out: Vec<Header> = headers
            .iter()
            .filter(|h| !header_is(h, "accept-encoding"))
            .cloned()
            .collect();
        out.push(Header::new("Accept-Encoding", "identity"));
        return out;
    }
    if !existing.is_empty() {
        return headers.to_vec();
    }
    let mut out = headers.to_vec();
    out.push(Header::new("Accept-Encoding", "zstd"));
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseEncoding {
    Identity,
    Zstd,
    /// Head passes through untouched (non-daemon/sentinel service, or
    /// empty body with status <200 / 204 / 205 / 304).
    Passthrough,
}

/// Bundle response `dispatch` head classification.
pub fn classify_response_head(
    service: ServiceType,
    status: i32,
    end_body: bool,
    body_len: usize,
    headers: &[Header],
) -> Result<ResponseEncoding, CodecError> {
    if service != ServiceType::Daemon && service != ServiceType::Sentinel {
        return Ok(ResponseEncoding::Passthrough);
    }
    if end_body && body_len == 0 && (status < 200 || matches!(status, 204 | 205 | 304)) {
        return Ok(ResponseEncoding::Passthrough);
    }
    let enc: Vec<&Header> =
        headers.iter().filter(|h| h.key.eq_ignore_ascii_case("content-encoding")).collect();
    let value = enc
        .first()
        .map(|h| h.value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "identity".to_string());
    if enc.len() > 1 || (value != "identity" && value != "zstd") {
        return Err(CodecError::new(
            CodecFailure::UnsupportedEncoding,
            "Unsupported Noise response content encoding",
        ));
    }
    Ok(if value == "zstd" {
        ResponseEncoding::Zstd
    } else {
        ResponseEncoding::Identity
    })
}
