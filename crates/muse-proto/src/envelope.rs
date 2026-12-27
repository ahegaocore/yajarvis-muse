//! Inner framing layer: `noise_envelope.proto` (package `hatch.noise`,
//! proto3).
//!
//! VERIFIED 2026-12-25 against the FileDescriptorProto embedded in the
//! 7.19.0.0 bundle (`pkg/client-7.19/unpacked/Embed/hatch/index.html`,
//! base64 descriptor for `noise_envelope.proto`) and the decompiled
//! Muse.Core 7.19 (`Meta.TigonNoise.TnService` / `TnResetCode` /
//! `TnFrameKind`, `Muse.Core.Noise.NoiseServiceRouting`). Field numbers:
//!
//! ```text
//! ServiceRequest      { 1: service (enum ServiceType), 2: payload (bytes) }
//! ServiceResponse     { 1: payload (bytes) }
//! ServiceFrame        { 1: stream_id (int64), oneof kind {
//!                         2: request (ApplicationRequest),
//!                         3: response (ApplicationResponse),
//!                         4: body_chunk (BodyChunk), 5: reset (Reset) } }
//! Header              { 1: key (string), 2: value (string) }
//! ApplicationRequest  { 1: verb, 2: path, 3: headers (repeated Header),
//!                       4: body (bytes), 5: end_body (bool) }
//! ApplicationResponse { 1: status (int32), 2: headers (repeated Header),
//!                       3: body (bytes), 4: end_body (bool) }
//! BodyChunk           { 1: data (bytes), 2: end_body (bool) }
//! Reset               { 1: code (enum Reset.Code), 2: reason (string) }
//! ServiceType: SERVICE_DAEMON=0, SERVICE_SENTINEL=1, SERVICE_VAULT=2,
//!   SERVICE_AUTHD=3, SERVICE_SSH_ACCESS=4, SERVICE_YOLK=5
//! Reset.Code: CODE_UNSPECIFIED=0, CANCELLED=1, TIMEOUT=2,
//!   PROTOCOL_ERROR=3, REFUSED_STREAM=4, INTERNAL_ERROR=5,
//!   SERVICE_UNAVAILABLE=6
//! ```
//!
//! `stream_id` is a monotonic counter starting at 1 per connection
//! (bundle: `BigInt(1)`, post-increment per request). Semantics are
//! HTTP-like; there is no JSON-RPC on the wire. The native inbound kind
//! codes (`TnFrameKind`: Response=2, BodyChunk=3, Reset=4) are the
//! oneof field number minus one; requests never arrive inbound.
//! Unknown fields are preserved so a newer original degrades to a
//! detectable replay failure, not data loss.

use crate::wire::{self, Field, WireError};
use std::collections::HashMap;
use std::fmt;

pub const MAX_PENDING_REQUESTS: usize = 100;
pub const MAX_STREAMS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ServiceType {
    Daemon = 0,
    Sentinel = 1,
    Vault = 2,
    Authd = 3,
    SshAccess = 4,
    Yolk = 5,
}

impl ServiceType {
    pub const ALL: [ServiceType; 6] = [
        ServiceType::Daemon,
        ServiceType::Sentinel,
        ServiceType::Vault,
        ServiceType::Authd,
        ServiceType::SshAccess,
        ServiceType::Yolk,
    ];
    pub fn name(self) -> &'static str {
        match self {
            ServiceType::Daemon => "daemon",
            ServiceType::Sentinel => "sentinel",
            ServiceType::Vault => "vault",
            ServiceType::Authd => "authd",
            ServiceType::SshAccess => "ssh_access",
            ServiceType::Yolk => "yolk",
        }
    }
    pub fn from_u32(v: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u32 == v)
    }
    /// Enum value name in `noise_envelope.proto` (routing uses `name()`).
    pub fn proto_name(self) -> &'static str {
        match self {
            ServiceType::Daemon => "SERVICE_DAEMON",
            ServiceType::Sentinel => "SERVICE_SENTINEL",
            ServiceType::Vault => "SERVICE_VAULT",
            ServiceType::Authd => "SERVICE_AUTHD",
            ServiceType::SshAccess => "SERVICE_SSH_ACCESS",
            ServiceType::Yolk => "SERVICE_YOLK",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ResetCode {
    Unspecified = 0,
    Cancelled = 1,
    Timeout = 2,
    ProtocolError = 3,
    RefusedStream = 4,
    InternalError = 5,
    ServiceUnavailable = 6,
}

impl ResetCode {
    pub const ALL: [ResetCode; 7] = [
        ResetCode::Unspecified,
        ResetCode::Cancelled,
        ResetCode::Timeout,
        ResetCode::ProtocolError,
        ResetCode::RefusedStream,
        ResetCode::InternalError,
        ResetCode::ServiceUnavailable,
    ];
    pub fn name(self) -> &'static str {
        match self {
            ResetCode::Unspecified => "CODE_UNSPECIFIED",
            ResetCode::Cancelled => "CANCELLED",
            ResetCode::Timeout => "TIMEOUT",
            ResetCode::ProtocolError => "PROTOCOL_ERROR",
            ResetCode::RefusedStream => "REFUSED_STREAM",
            ResetCode::InternalError => "INTERNAL_ERROR",
            ResetCode::ServiceUnavailable => "SERVICE_UNAVAILABLE",
        }
    }
    pub fn from_u32(v: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|c| *c as u32 == v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Header {
    /// Proto field 1 is `key`, not `name` (verified descriptor).
    pub key: String,
    pub value: String,
    pub unknown: Vec<Field>,
}

impl Header {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Header {
            key: key.into(),
            value: value.into(),
            unknown: Vec::new(),
        }
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.key.is_empty() {
            wire::put_str_field(1, &self.key, &mut out);
        }
        if !self.value.is_empty() {
            wire::put_str_field(2, &self.value, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }
    fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        // Invalid UTF-8 in a header is an error, as in every
        // other string field — it used to be silently blanked
        // here only (cycle 17C).
        Ok(Header {
            key: get_str(&fields, 1)?,
            value: get_str(&fields, 2)?,
            unknown: wire::unknown_fields_typed(
                &fields,
                &[(1, wire::WT_LEN), (2, wire::WT_LEN)],
            ),
        })
    }
}

fn encode_headers(headers: &[Header], field: u32, out: &mut Vec<u8>) {
    for h in headers {
        wire::put_bytes_field(field, &h.encode(), out);
    }
}

fn decode_headers(fields: &[Field], field: u32) -> Result<Vec<Header>, WireError> {
    let mut out = Vec::new();
    for f in fields.iter().filter(|f| f.number == field) {
        if let Some(b) = f.as_bytes() {
            out.push(Header::decode(b)?);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationRequest {
    pub verb: String,
    pub path: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub end_body: bool,
    pub unknown: Vec<Field>,
}

impl ApplicationRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.verb.is_empty() {
            wire::put_str_field(1, &self.verb, &mut out);
        }
        if !self.path.is_empty() {
            wire::put_str_field(2, &self.path, &mut out);
        }
        encode_headers(&self.headers, 3, &mut out);
        if !self.body.is_empty() {
            wire::put_bytes_field(4, &self.body, &mut out);
        }
        if self.end_body {
            wire::put_bool_field(5, true, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        Ok(ApplicationRequest {
            verb: get_str(&fields, 1)?,
            path: get_str(&fields, 2)?,
            headers: decode_headers(&fields, 3)?,
            body: get_bytes(&fields, 4),
            end_body: get_bool(&fields, 5),
            unknown: wire::unknown_fields_typed(&fields, &[(1, wire::WT_LEN), (2, wire::WT_LEN), (3, wire::WT_LEN), (4, wire::WT_LEN), (5, wire::WT_VARINT)]),
        })
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.key.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationResponse {
    /// Proto `int32` (not uint32): negative values are 10-byte varints.
    pub status: i32,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub end_body: bool,
    pub unknown: Vec<Field>,
}

impl ApplicationResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.status != 0 {
            wire::put_int64_field(1, self.status as i64, &mut out);
        }
        encode_headers(&self.headers, 2, &mut out);
        if !self.body.is_empty() {
            wire::put_bytes_field(3, &self.body, &mut out);
        }
        if self.end_body {
            wire::put_bool_field(4, true, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        Ok(ApplicationResponse {
            status: wire::last_typed(&fields, 1, wire::WT_VARINT)
                .and_then(|f| f.as_varint())
                .unwrap_or(0) as u32 as i32,
            headers: decode_headers(&fields, 2)?,
            body: get_bytes(&fields, 3),
            end_body: get_bool(&fields, 4),
            unknown: wire::unknown_fields_typed(&fields, &[(1, wire::WT_VARINT), (2, wire::WT_LEN), (3, wire::WT_LEN), (4, wire::WT_VARINT)]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BodyChunk {
    pub data: Vec<u8>,
    pub end_body: bool,
    pub unknown: Vec<Field>,
}

impl BodyChunk {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.data.is_empty() {
            wire::put_bytes_field(1, &self.data, &mut out);
        }
        if self.end_body {
            wire::put_bool_field(2, true, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        Ok(BodyChunk {
            data: get_bytes(&fields, 1),
            end_body: get_bool(&fields, 2),
            unknown: wire::unknown_fields_typed(&fields, &[(1, wire::WT_LEN), (2, wire::WT_VARINT)]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reset {
    /// Raw code preserved even if a future original adds values past 6.
    pub code: u32,
    pub reason: String,
    pub unknown: Vec<Field>,
}

impl Reset {
    pub fn new(code: ResetCode, reason: impl Into<String>) -> Self {
        Reset {
            code: code as u32,
            reason: reason.into(),
            unknown: Vec::new(),
        }
    }
    pub fn code_enum(&self) -> Option<ResetCode> {
        ResetCode::from_u32(self.code)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.code != 0 {
            wire::put_varint_field(1, self.code as u64, &mut out);
        }
        if !self.reason.is_empty() {
            wire::put_str_field(2, &self.reason, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        Ok(Reset {
            code: wire::last_typed(&fields, 1, wire::WT_VARINT)
                .and_then(|f| f.as_varint())
                .unwrap_or(0) as u32,
            reason: get_str(&fields, 2)?,
            unknown: wire::unknown_fields_typed(&fields, &[(1, wire::WT_VARINT), (2, wire::WT_LEN)]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceFrameKind {
    Request(ApplicationRequest),
    Response(ApplicationResponse),
    BodyChunk(BodyChunk),
    Reset(Reset),
}

impl ServiceFrameKind {
    /// Oneof field number in `ServiceFrame` (verified descriptor).
    pub fn field_number(&self) -> u32 {
        match self {
            ServiceFrameKind::Request(_) => 2,
            ServiceFrameKind::Response(_) => 3,
            ServiceFrameKind::BodyChunk(_) => 4,
            ServiceFrameKind::Reset(_) => 5,
        }
    }
    /// Native inbound kind code (`Meta.TigonNoise.TnFrameKind`:
    /// Response=2, BodyChunk=3, Reset=4). Requests never arrive
    /// inbound, so they have no inbound code.
    pub fn inbound_kind_code(&self) -> Option<i32> {
        match self {
            ServiceFrameKind::Request(_) => None,
            ServiceFrameKind::Response(_) => Some(2),
            ServiceFrameKind::BodyChunk(_) => Some(3),
            ServiceFrameKind::Reset(_) => Some(4),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFrame {
    pub stream_id: i64,
    pub kind: ServiceFrameKind,
    pub unknown: Vec<Field>,
}

impl ServiceFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.stream_id != 0 {
            wire::put_int64_field(1, self.stream_id, &mut out);
        }
        match &self.kind {
            ServiceFrameKind::Request(r) => wire::put_bytes_field(2, &r.encode(), &mut out),
            ServiceFrameKind::Response(r) => wire::put_bytes_field(3, &r.encode(), &mut out),
            ServiceFrameKind::BodyChunk(c) => wire::put_bytes_field(4, &c.encode(), &mut out),
            ServiceFrameKind::Reset(r) => wire::put_bytes_field(5, &r.encode(), &mut out),
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        let stream_id = wire::last_typed(&fields, 1, wire::WT_VARINT)
            .and_then(|f| f.as_int64())
            .unwrap_or(0);
        // oneof: last present arm wins.
        let mut kind = None;
        for f in &fields {
            match f.number {
                2 => {
                    if let Some(b) = f.as_bytes() {
                        kind = Some(ServiceFrameKind::Request(ApplicationRequest::decode(b)?));
                    }
                }
                3 => {
                    if let Some(b) = f.as_bytes() {
                        kind = Some(ServiceFrameKind::Response(ApplicationResponse::decode(b)?));
                    }
                }
                4 => {
                    if let Some(b) = f.as_bytes() {
                        kind = Some(ServiceFrameKind::BodyChunk(BodyChunk::decode(b)?));
                    }
                }
                5 => {
                    if let Some(b) = f.as_bytes() {
                        kind = Some(ServiceFrameKind::Reset(Reset::decode(b)?));
                    }
                }
                _ => {}
            }
        }
        let kind = kind.ok_or(WireError::Truncated)?;
        Ok(ServiceFrame {
            stream_id,
            kind,
            unknown: wire::unknown_fields_typed(&fields, &[(1, wire::WT_VARINT), (2, wire::WT_LEN), (3, wire::WT_LEN), (4, wire::WT_LEN), (5, wire::WT_LEN)]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRequest {
    /// Raw service id preserved even if unknown to this port.
    pub service: u32,
    pub payload: Vec<u8>,
    pub unknown: Vec<Field>,
}

impl ServiceRequest {
    pub fn new(service: ServiceType, frame: &ServiceFrame) -> Self {
        ServiceRequest {
            service: service as u32,
            payload: frame.encode(),
            unknown: Vec::new(),
        }
    }
    pub fn service_enum(&self) -> Option<ServiceType> {
        ServiceType::from_u32(self.service)
    }
    pub fn frame(&self) -> Result<ServiceFrame, WireError> {
        ServiceFrame::decode(&self.payload)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.service != 0 {
            wire::put_varint_field(1, self.service as u64, &mut out);
        }
        if !self.payload.is_empty() {
            wire::put_bytes_field(2, &self.payload, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        Ok(ServiceRequest {
            service: wire::last_typed(&fields, 1, wire::WT_VARINT)
                .and_then(|f| f.as_varint())
                .unwrap_or(0) as u32,
            payload: get_bytes(&fields, 2),
            unknown: wire::unknown_fields_typed(&fields, &[(1, wire::WT_VARINT), (2, wire::WT_LEN)]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceResponse {
    pub payload: Vec<u8>,
    pub unknown: Vec<Field>,
}

impl ServiceResponse {
    pub fn frame(&self) -> Result<ServiceFrame, WireError> {
        ServiceFrame::decode(&self.payload)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.payload.is_empty() {
            wire::put_bytes_field(1, &self.payload, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        Ok(ServiceResponse {
            payload: get_bytes(&fields, 1),
            unknown: wire::unknown_fields_typed(&fields, &[(1, wire::WT_LEN)]),
        })
    }
}

fn get_str(fields: &[Field], number: u32) -> Result<String, WireError> {
    match wire::last_typed(fields, number, wire::WT_LEN) {
        Some(f) => Ok(f.as_str()?.unwrap_or("").to_string()),
        None => Ok(String::new()),
    }
}
fn get_bytes(fields: &[Field], number: u32) -> Vec<u8> {
    wire::last_typed(fields, number, wire::WT_LEN)
        .and_then(|f| f.as_bytes())
        .map(|b| b.to_vec())
        .unwrap_or_default()
}
fn get_bool(fields: &[Field], number: u32) -> bool {
    wire::last_typed(fields, number, wire::WT_VARINT)
        .and_then(|f| f.as_bool())
        .unwrap_or(false)
}

/// Monotonic stream_id allocator: starts at 1 on each connection and never
/// reuses an id within the connection.
#[derive(Debug, Clone)]
pub struct StreamIdAllocator {
    next: i64,
}

impl Default for StreamIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamIdAllocator {
    pub fn new() -> Self {
        StreamIdAllocator { next: 1 }
    }
    pub fn allocate(&mut self) -> i64 {
        let id = self.next;
        self.next = self.next.checked_add(1).expect("stream_id exhausted");
        id
    }
    pub fn peek(&self) -> i64 {
        self.next
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Unary request awaiting its response.
    Pending,
    /// Long-lived stream (subscription / body chunks).
    Open,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    TooManyPending { limit: usize },
    TooManyStreams { limit: usize },
    UnknownStream { stream_id: i64 },
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StreamError {}

/// Client-side multiplexing bookkeeping with the original limits:
/// <= 100 pending requests, <= 128 streams (inventory §5.2).
#[derive(Debug, Default)]
pub struct StreamRegistry {
    allocator: StreamIdAllocator,
    streams: HashMap<i64, StreamState>,
}

impl StreamRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn pending_count(&self) -> usize {
        self.streams
            .values()
            .filter(|s| **s == StreamState::Pending)
            .count()
    }
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }
    pub fn state(&self, stream_id: i64) -> Option<StreamState> {
        self.streams.get(&stream_id).copied()
    }

    pub fn open_request(&mut self) -> Result<i64, StreamError> {
        if self.pending_count() >= MAX_PENDING_REQUESTS {
            return Err(StreamError::TooManyPending {
                limit: MAX_PENDING_REQUESTS,
            });
        }
        self.open(StreamState::Pending)
    }

    pub fn open_stream(&mut self) -> Result<i64, StreamError> {
        self.open(StreamState::Open)
    }

    fn open(&mut self, state: StreamState) -> Result<i64, StreamError> {
        if self.streams.len() >= MAX_STREAMS {
            return Err(StreamError::TooManyStreams { limit: MAX_STREAMS });
        }
        let id = self.allocator.allocate();
        self.streams.insert(id, state);
        Ok(id)
    }

    /// A pending request that starts streaming (subscription ack / first
    /// body chunk) stops counting against the pending budget.
    pub fn promote_to_stream(&mut self, stream_id: i64) -> Result<(), StreamError> {
        match self.streams.get_mut(&stream_id) {
            Some(s) => {
                *s = StreamState::Open;
                Ok(())
            }
            None => Err(StreamError::UnknownStream { stream_id }),
        }
    }

    pub fn close(&mut self, stream_id: i64) -> Result<StreamState, StreamError> {
        self.streams
            .remove(&stream_id)
            .ok_or(StreamError::UnknownStream { stream_id })
    }
}
