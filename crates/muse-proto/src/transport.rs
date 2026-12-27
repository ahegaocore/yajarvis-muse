//! Outer framing layer: `NoiseTransportFrame` (package `ingress_rev_proxy`).
//!
//! Inventory (docs/INVENTORY-BUNDLE-PROTOCOL.md §5.2): `chunk_id` int64
//! (field 1), `chunk_index` uint32 (2), `total_chunks` uint32 (3), `payload`
//! bytes (4). Payload per chunk <= 65_489 bytes, <= 256 chunks per message
//! (~16.7 MB), chunk_id is a random int64. Reassembly: <= 16 concurrent
//! messages, <= 16 MiB total buffered, duplicates / inconsistency are a
//! fatal transport error.

use crate::wire::{self, Field, WireError};
use std::collections::HashMap;
use std::fmt;

pub const MAX_CHUNK_PAYLOAD: usize = 65_489;
pub const MAX_CHUNKS: usize = 256;
/// Largest message that fits the original chunking limits.
pub const MAX_MESSAGE_BYTES: usize = MAX_CHUNK_PAYLOAD * MAX_CHUNKS;
pub const MAX_CONCURRENT_REASSEMBLY: usize = 16;
pub const MAX_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseTransportFrame {
    pub chunk_id: i64,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub payload: Vec<u8>,
    /// Fields this port does not know yet, preserved verbatim.
    pub unknown: Vec<Field>,
}

impl NoiseTransportFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 24);
        // proto3: default-valued scalar fields are omitted on the wire.
        if self.chunk_id != 0 {
            wire::put_int64_field(1, self.chunk_id, &mut out);
        }
        if self.chunk_index != 0 {
            wire::put_varint_field(2, self.chunk_index as u64, &mut out);
        }
        if self.total_chunks != 0 {
            wire::put_varint_field(3, self.total_chunks as u64, &mut out);
        }
        if !self.payload.is_empty() {
            wire::put_bytes_field(4, &self.payload, &mut out);
        }
        for f in &self.unknown {
            wire::encode_field(f, &mut out);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let fields = wire::decode_fields(buf)?;
        let chunk_id = wire::last_typed(&fields, 1, wire::WT_VARINT).and_then(|f| f.as_int64()).unwrap_or(0);
        let chunk_index = wire::last_typed(&fields, 2, wire::WT_VARINT)
            .and_then(|f| f.as_varint())
            .unwrap_or(0) as u32;
        let total_chunks = wire::last_typed(&fields, 3, wire::WT_VARINT)
            .and_then(|f| f.as_varint())
            .unwrap_or(0) as u32;
        let payload = wire::last_typed(&fields, 4, wire::WT_LEN)
            .and_then(|f| f.as_bytes())
            .map(|b| b.to_vec())
            .unwrap_or_default();
        Ok(NoiseTransportFrame {
            chunk_id,
            chunk_index,
            total_chunks,
            payload,
            unknown: wire::unknown_fields_typed(
                &fields,
                &[(1, wire::WT_VARINT), (2, wire::WT_VARINT), (3, wire::WT_VARINT), (4, wire::WT_LEN)],
            ),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkError {
    /// Message does not fit <= 256 chunks of <= 65_489 bytes.
    MessageTooLarge { len: usize, max: usize },
}

impl fmt::Display for ChunkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChunkError::MessageTooLarge { len, max } => {
                write!(f, "message of {len} bytes exceeds original limit {max}")
            }
        }
    }
}
impl std::error::Error for ChunkError {}

/// Split one envelope message into transport frames under the original
/// limits. An empty message becomes a single empty chunk (the receiver must
/// still see a complete message boundary).
pub fn chunk_message(chunk_id: i64, data: &[u8]) -> Result<Vec<NoiseTransportFrame>, ChunkError> {
    if data.len() > MAX_MESSAGE_BYTES {
        return Err(ChunkError::MessageTooLarge {
            len: data.len(),
            max: MAX_MESSAGE_BYTES,
        });
    }
    if data.is_empty() {
        return Ok(vec![NoiseTransportFrame {
            chunk_id,
            chunk_index: 0,
            total_chunks: 1,
            payload: Vec::new(),
            unknown: Vec::new(),
        }]);
    }
    let total = data.len().div_ceil(MAX_CHUNK_PAYLOAD);
    debug_assert!(total <= MAX_CHUNKS);
    Ok(data
        .chunks(MAX_CHUNK_PAYLOAD)
        .enumerate()
        .map(|(i, part)| NoiseTransportFrame {
            chunk_id,
            chunk_index: i as u32,
            total_chunks: total as u32,
            payload: part.to_vec(),
            unknown: Vec::new(),
        })
        .collect())
}

/// Chunk sizes for a payload length, as recorded in cases/chunking.jsonl.
pub fn chunk_sizes(data_len: usize) -> Result<Vec<usize>, ChunkError> {
    if data_len > MAX_MESSAGE_BYTES {
        return Err(ChunkError::MessageTooLarge {
            len: data_len,
            max: MAX_MESSAGE_BYTES,
        });
    }
    if data_len == 0 {
        return Ok(vec![0]);
    }
    let mut out = Vec::new();
    let mut left = data_len;
    while left > 0 {
        let n = left.min(MAX_CHUNK_PAYLOAD);
        out.push(n);
        left -= n;
    }
    Ok(out)
}

/// Fatal reassembly errors: per the inventory, duplicates or inconsistent
/// chunk metadata kill the transport rather than being silently dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyError {
    DuplicateChunk { chunk_id: i64, chunk_index: u32 },
    InconsistentTotal { chunk_id: i64, expected: u32, got: u32 },
    IndexOutOfRange { chunk_id: i64, chunk_index: u32, total_chunks: u32 },
    InvalidTotalChunks { chunk_id: i64, total_chunks: u32 },
    PayloadTooLarge { chunk_id: i64, len: usize },
    TooManyConcurrent { limit: usize },
    BufferBudgetExceeded { limit: usize },
}

impl fmt::Display for ReassemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fatal transport reassembly error: {self:?}")
    }
}
impl std::error::Error for ReassemblyError {}

struct Partial {
    total_chunks: u32,
    parts: Vec<Option<Vec<u8>>>,
    received: u32,
    bytes: usize,
}

/// Reassembles chunked messages. Single-chunk messages complete immediately
/// without occupying a reassembly slot.
#[derive(Default)]
pub struct Reassembler {
    partials: HashMap<i64, Partial>,
    buffered_bytes: usize,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn in_flight(&self) -> usize {
        self.partials.len()
    }
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Feed one frame; returns the complete message when its last missing
    /// chunk arrives.
    pub fn push(
        &mut self,
        frame: NoiseTransportFrame,
    ) -> Result<Option<Vec<u8>>, ReassemblyError> {
        if frame.total_chunks == 0 || frame.total_chunks as usize > MAX_CHUNKS {
            return Err(ReassemblyError::InvalidTotalChunks {
                chunk_id: frame.chunk_id,
                total_chunks: frame.total_chunks,
            });
        }
        if frame.chunk_index >= frame.total_chunks {
            return Err(ReassemblyError::IndexOutOfRange {
                chunk_id: frame.chunk_id,
                chunk_index: frame.chunk_index,
                total_chunks: frame.total_chunks,
            });
        }
        if frame.payload.len() > MAX_CHUNK_PAYLOAD {
            return Err(ReassemblyError::PayloadTooLarge {
                chunk_id: frame.chunk_id,
                len: frame.payload.len(),
            });
        }
        if frame.total_chunks == 1 {
            // A single-chunk message must not collide with a partial one.
            if self.partials.contains_key(&frame.chunk_id) {
                return Err(ReassemblyError::InconsistentTotal {
                    chunk_id: frame.chunk_id,
                    expected: self.partials[&frame.chunk_id].total_chunks,
                    got: 1,
                });
            }
            return Ok(Some(frame.payload));
        }

        // Budget first (cycle 14D): a chunk refused for budget must
        // not occupy a concurrency slot with an empty partial.
        // Duplicate/inconsistent checks for an existing partial keep
        // priority below via the slot checks; for a new partial the
        // budget is the only refusal that can apply.
        if !self.partials.contains_key(&frame.chunk_id)
            && self.buffered_bytes.saturating_add(frame.payload.len())
                > MAX_REASSEMBLY_BYTES
        {
            return Err(ReassemblyError::BufferBudgetExceeded {
                limit: MAX_REASSEMBLY_BYTES,
            });
        }
        if !self.partials.contains_key(&frame.chunk_id) {
            if self.partials.len() >= MAX_CONCURRENT_REASSEMBLY {
                return Err(ReassemblyError::TooManyConcurrent {
                    limit: MAX_CONCURRENT_REASSEMBLY,
                });
            }
            self.partials.insert(
                frame.chunk_id,
                Partial {
                    total_chunks: frame.total_chunks,
                    parts: (0..frame.total_chunks).map(|_| None).collect(),
                    received: 0,
                    bytes: 0,
                },
            );
        }
        let partial = self.partials.get_mut(&frame.chunk_id).unwrap();
        if partial.total_chunks != frame.total_chunks {
            return Err(ReassemblyError::InconsistentTotal {
                chunk_id: frame.chunk_id,
                expected: partial.total_chunks,
                got: frame.total_chunks,
            });
        }
        let slot = &mut partial.parts[frame.chunk_index as usize];
        if slot.is_some() {
            return Err(ReassemblyError::DuplicateChunk {
                chunk_id: frame.chunk_id,
                chunk_index: frame.chunk_index,
            });
        }
        if self.buffered_bytes.saturating_add(frame.payload.len()) > MAX_REASSEMBLY_BYTES {
            return Err(ReassemblyError::BufferBudgetExceeded {
                limit: MAX_REASSEMBLY_BYTES,
            });
        }
        self.buffered_bytes += frame.payload.len();
        partial.bytes += frame.payload.len();
        partial.received += 1;
        *slot = Some(frame.payload);

        if partial.received == partial.total_chunks {
            let done = self.partials.remove(&frame.chunk_id).unwrap();
            self.buffered_bytes -= done.bytes;
            let mut message = Vec::with_capacity(done.bytes);
            for part in done.parts {
                message.extend_from_slice(&part.unwrap());
            }
            return Ok(Some(message));
        }
        Ok(None)
    }
}
