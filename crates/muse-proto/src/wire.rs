//! Minimal protobuf wire codec (proto3 semantics), hand-rolled so the exact
//! field numbers from the inventory stay visible in the types that use them
//! instead of being generated away.
//!
//! Supported wire types: 0 (varint), 1 (64-bit), 2 (length-delimited),
//! 5 (32-bit). Groups (3/4) are rejected: the original framing never uses
//! them. Unknown fields are preserved on decode so a frame from a
//! newer original survives a round-trip through this port — as a
//! field set, not byte-for-byte: non-canonical (overlong) varint
//! and length encodings decode to their value and re-encode in
//! canonical shortest form (cycle 18D pins this; protobuf
//! parsers accept overlong encodings the same way).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    VarintTooLong,
    InvalidWireType(u8),
    InvalidFieldNumber(u32),
    InvalidUtf8,
    LengthOverflow,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Truncated => write!(f, "truncated protobuf message"),
            WireError::VarintTooLong => write!(f, "varint longer than 10 bytes"),
            WireError::InvalidWireType(t) => write!(f, "invalid wire type {t}"),
            WireError::InvalidFieldNumber(n) => write!(f, "invalid field number {n}"),
            WireError::InvalidUtf8 => write!(f, "string field is not valid UTF-8"),
            WireError::LengthOverflow => write!(f, "length-delimited field overflows buffer"),
        }
    }
}
impl std::error::Error for WireError {}

pub type WireResult<T> = Result<T, WireError>;

pub const WT_VARINT: u8 = 0;
pub const WT_64BIT: u8 = 1;
pub const WT_LEN: u8 = 2;
pub const WT_32BIT: u8 = 5;

/// One decoded field. `value` holds the raw payload: for varint the decoded
/// integer, for LEN the bytes, for 32/64-bit the little-endian bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Varint(u64),
    Fixed64([u8; 8]),
    Bytes(Vec<u8>),
    Fixed32([u8; 4]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub number: u32,
    pub value: FieldValue,
}

impl Field {
    pub fn as_varint(&self) -> Option<u64> {
        match self.value {
            FieldValue::Varint(v) => Some(v),
            _ => None,
        }
    }
    /// int64 on the wire is a plain varint of the two's-complement bits.
    pub fn as_int64(&self) -> Option<i64> {
        self.as_varint().map(|v| v as i64)
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.value {
            FieldValue::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_str(&self) -> WireResult<Option<&str>> {
        match self.as_bytes() {
            Some(b) => Ok(Some(std::str::from_utf8(b).map_err(|_| WireError::InvalidUtf8)?)),
            None => Ok(None),
        }
    }
    pub fn wire_type(&self) -> u8 {
        match self.value {
            FieldValue::Varint(_) => WT_VARINT,
            FieldValue::Fixed64(_) => WT_64BIT,
            FieldValue::Bytes(_) => WT_LEN,
            FieldValue::Fixed32(_) => WT_32BIT,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        self.as_varint().map(|v| v != 0)
    }
}

pub fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

pub fn encode_tag(number: u32, wire_type: u8, out: &mut Vec<u8>) {
    encode_varint(((number as u64) << 3) | wire_type as u64, out);
}

pub fn put_varint_field(number: u32, v: u64, out: &mut Vec<u8>) {
    encode_tag(number, WT_VARINT, out);
    encode_varint(v, out);
}

/// int64: negative values sign-extend to a 10-byte varint, as protobuf does.
pub fn put_int64_field(number: u32, v: i64, out: &mut Vec<u8>) {
    put_varint_field(number, v as u64, out);
}

pub fn put_bool_field(number: u32, v: bool, out: &mut Vec<u8>) {
    put_varint_field(number, v as u64, out);
}

pub fn put_bytes_field(number: u32, data: &[u8], out: &mut Vec<u8>) {
    encode_tag(number, WT_LEN, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

pub fn put_str_field(number: u32, s: &str, out: &mut Vec<u8>) {
    put_bytes_field(number, s.as_bytes(), out);
}

pub fn encode_field(field: &Field, out: &mut Vec<u8>) {
    match &field.value {
        FieldValue::Varint(v) => put_varint_field(field.number, *v, out),
        FieldValue::Bytes(b) => put_bytes_field(field.number, b, out),
        FieldValue::Fixed64(b) => {
            encode_tag(field.number, WT_64BIT, out);
            out.extend_from_slice(b);
        }
        FieldValue::Fixed32(b) => {
            encode_tag(field.number, WT_32BIT, out);
            out.extend_from_slice(b);
        }
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn read_varint(&mut self) -> WireResult<u64> {
        let mut result: u64 = 0;
        for i in 0..10 {
            let byte = *self.buf.get(self.pos).ok_or(WireError::Truncated)?;
            self.pos += 1;
            if i == 9 && byte > 1 {
                // 10th byte may only contribute bit 63.
                return Err(WireError::VarintTooLong);
            }
            result |= ((byte & 0x7f) as u64) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(WireError::VarintTooLong)
    }

    pub fn read_field(&mut self) -> WireResult<Option<Field>> {
        if self.is_empty() {
            return Ok(None);
        }
        let tag = self.read_varint()?;
        let wire_type = (tag & 0x07) as u8;
        // Check in u64: casting first would wrap a huge field number
        // (e.g. 2^32+1) onto a small valid one (cycle 14D).
        let number64 = tag >> 3;
        if number64 == 0 || number64 > (1 << 29) - 1 {
            return Err(WireError::InvalidFieldNumber(
                number64.min(u32::MAX as u64) as u32,
            ));
        }
        let number = number64 as u32;
        let value = match wire_type {
            WT_VARINT => FieldValue::Varint(self.read_varint()?),
            WT_64BIT => {
                let end = self.pos.checked_add(8).ok_or(WireError::LengthOverflow)?;
                let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
                let mut b = [0u8; 8];
                b.copy_from_slice(slice);
                self.pos = end;
                FieldValue::Fixed64(b)
            }
            WT_LEN => {
                // Checked conversion: a length that does not fit
                // usize (32-bit targets) must not wrap onto a
                // small in-buffer length (cycle 17C).
                let len = usize::try_from(self.read_varint()?)
                    .map_err(|_| WireError::LengthOverflow)?;
                let end = self.pos.checked_add(len).ok_or(WireError::LengthOverflow)?;
                let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
                let data = slice.to_vec();
                self.pos = end;
                FieldValue::Bytes(data)
            }
            WT_32BIT => {
                let end = self.pos.checked_add(4).ok_or(WireError::LengthOverflow)?;
                let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
                let mut b = [0u8; 4];
                b.copy_from_slice(slice);
                self.pos = end;
                FieldValue::Fixed32(b)
            }
            other => return Err(WireError::InvalidWireType(other)),
        };
        Ok(Some(Field { number, value }))
    }

    pub fn read_all(&mut self) -> WireResult<Vec<Field>> {
        let mut fields = Vec::new();
        while let Some(f) = self.read_field()? {
            fields.push(f);
        }
        Ok(fields)
    }
}

pub fn decode_fields(buf: &[u8]) -> WireResult<Vec<Field>> {
    Reader::new(buf).read_all()
}

/// Last occurrence wins, matching protobuf singular-field semantics.
pub fn last<'a>(fields: &'a [Field], number: u32) -> Option<&'a Field> {
    fields.iter().rev().find(|f| f.number == number)
}

/// Last occurrence with the expected wire type. A known field
/// number arriving with the wrong wire type is not that field
/// (protobuf treats it as unknown), so it must neither shadow an
/// earlier well-typed occurrence nor vanish (cycle 17C).
pub fn last_typed<'a>(fields: &'a [Field], number: u32, wire_type: u8) -> Option<&'a Field> {
    fields
        .iter()
        .rev()
        .find(|f| f.number == number && f.wire_type() == wire_type)
}

/// Unknown = number not in the spec, or known number with a wire
/// type the spec does not declare for it. Preserved so re-encode
/// round-trips the original field set (canonical encoding).
pub fn unknown_fields_typed(fields: &[Field], known: &[(u32, u8)]) -> Vec<Field> {
    fields
        .iter()
        .filter(|f| !known.contains(&(f.number, f.wire_type())))
        .cloned()
        .collect()
}

pub fn unknown_fields(fields: &[Field], known: &[u32]) -> Vec<Field> {
    fields
        .iter()
        .filter(|f| !known.contains(&f.number))
        .cloned()
        .collect()
}
