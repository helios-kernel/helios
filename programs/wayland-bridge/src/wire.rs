#![forbid(unsafe_code)]

//! Little-endian Wayland wire protocol framing, decoding, and encoding.
//!
//! Follows the Wayland 1.22+ wire specification:
//! - Every message starts with an 8-byte header:
//!   - `object_id: u32` (little-endian)
//!   - `(size << 16) | opcode: u32` (little-endian), where `size` is the total
//!     byte length including the 8-byte header (`8 <= size <= MAX_MESSAGE_BYTES`,
//!     4-byte aligned).
//! - Arguments are 4-byte aligned (`int`, `uint`, `fixed` 24.8, `object`,
//!   `new_id`, `string`, `array`).
//! - `fd` arguments occupy 0 bytes on the wire and consume capability
//!   attachments (`SharedBuffer`, `GpuBuffer`, `GpuImage`, `Timeline`,
//!   `SignalSource`) in FIFO order.

use std::collections::VecDeque;

use crate::error::WireError;

/// Size of the Wayland message header in bytes.
pub const HEADER_BYTES: usize = 8;

/// Maximum total size of a single Wayland wire message (header + payload).
pub const MAX_MESSAGE_BYTES: u16 = 65_532;

/// Maximum buffered incoming wire bytes per client connection.
pub const MAX_RECEIVE_BUFFER_BYTES: usize = 256 * 1024;

/// Maximum queued incoming capability attachments per client connection.
pub const MAX_ATTACHMENTS_QUEUED: usize = 256;

/// Maximum byte length of a single wire string (including trailing NUL).
pub const MAX_STRING_BYTES: usize = 4096;

/// Maximum byte length of a single wire array.
pub const MAX_ARRAY_BYTES: usize = 32 * 1024;

/// Wayland 24.8 signed fixed-point coordinate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct WaylandFixed(pub i32);

impl WaylandFixed {
    #[must_use]
    pub const fn from_int(value: i32) -> Self {
        Self(value.saturating_mul(256))
    }

    #[must_use]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn to_raw(self) -> i32 {
        self.0
    }

    #[must_use]
    pub const fn to_int_trunc(self) -> i32 {
        self.0 / 256
    }
}

/// Decoded 8-byte Wayland message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    pub object_id: u32,
    pub opcode: u16,
    pub size: u16,
}

impl MessageHeader {
    pub fn decode(bytes: [u8; HEADER_BYTES]) -> Result<Self, WireError> {
        let object_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let size_and_opcode = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let opcode = (size_and_opcode & 0xffff) as u16;
        let size = (size_and_opcode >> 16) as u16;
        if usize::from(size) < HEADER_BYTES || size > MAX_MESSAGE_BYTES || !size.is_multiple_of(4) {
            return Err(WireError::InvalidMessageSize {
                size,
                max: MAX_MESSAGE_BYTES,
            });
        }
        Ok(Self {
            object_id,
            opcode,
            size,
        })
    }

    #[must_use]
    pub const fn encode(self) -> [u8; HEADER_BYTES] {
        let obj = self.object_id.to_le_bytes();
        let word = ((self.size as u32) << 16) | (self.opcode as u32);
        let tail = word.to_le_bytes();
        [
            obj[0], obj[1], obj[2], obj[3], tail[0], tail[1], tail[2], tail[3],
        ]
    }
}

/// One framed incoming Wayland wire message (without consuming fd attachments yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    pub object_id: u32,
    pub opcode: u16,
    pub payload: Vec<u8>,
}

/// Incremental bounded Wayland wire stream decoder with paired attachment FIFO.
#[derive(Debug)]
pub struct WireDecoder<B> {
    bytes: Vec<u8>,
    read_offset: usize,
    attachments: VecDeque<B>,
}

impl<B> Default for WireDecoder<B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B> WireDecoder<B> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Vec::new(),
            read_offset: 0,
            attachments: VecDeque::new(),
        }
    }

    /// Appends newly received stream bytes and attachments, enforcing strict bounds.
    pub fn push(&mut self, chunk: &[u8], attachments: Vec<B>) -> Result<(), WireError> {
        self.compact_if_needed();
        let buffered = self.buffered_len();
        if buffered.saturating_add(chunk.len()) > MAX_RECEIVE_BUFFER_BYTES {
            return Err(WireError::ReceiveBufferOverflow {
                limit: MAX_RECEIVE_BUFFER_BYTES,
            });
        }
        if self.attachments.len().saturating_add(attachments.len()) > MAX_ATTACHMENTS_QUEUED {
            return Err(WireError::AttachmentQueueOverflow {
                limit: MAX_ATTACHMENTS_QUEUED,
            });
        }
        self.bytes.extend_from_slice(chunk);
        self.attachments.extend(attachments);
        Ok(())
    }

    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.bytes.len().saturating_sub(self.read_offset)
    }

    #[must_use]
    pub fn attachments_mut(&mut self) -> &mut VecDeque<B> {
        &mut self.attachments
    }

    /// Extracts the next complete Wayland wire message if all its bytes have arrived.
    pub fn next_message(&mut self) -> Result<Option<RawMessage>, WireError> {
        let available = self.buffered_len();
        if available < HEADER_BYTES {
            return Ok(None);
        }
        let slice = &self.bytes[self.read_offset..];
        let header = MessageHeader::decode([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])?;
        let total = usize::from(header.size);
        if available < total {
            return Ok(None);
        }
        let payload = slice[HEADER_BYTES..total].to_vec();
        self.read_offset += total;
        self.compact_if_needed();
        Ok(Some(RawMessage {
            object_id: header.object_id,
            opcode: header.opcode,
            payload,
        }))
    }

    fn compact_if_needed(&mut self) {
        if self.read_offset == 0 {
            return;
        }
        if self.read_offset >= self.bytes.len() {
            self.bytes.clear();
            self.read_offset = 0;
        } else if self.read_offset >= 4096 {
            self.bytes.drain(..self.read_offset);
            self.read_offset = 0;
        }
    }
}

/// Bounds-checked Wayland argument reader for a single message payload.
pub struct ArgReader<'a, B> {
    payload: &'a [u8],
    offset: usize,
    attachments: &'a mut VecDeque<B>,
}

impl<'a, B> ArgReader<'a, B> {
    pub fn new(payload: &'a [u8], attachments: &'a mut VecDeque<B>) -> Self {
        Self {
            payload,
            offset: 0,
            attachments,
        }
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.payload.len().saturating_sub(self.offset)
    }

    fn take_bytes(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|&e| e <= self.payload.len())
            .ok_or(WireError::Truncated {
                needed: len,
                remaining: self.remaining(),
            })?;
        let slice = &self.payload[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        let bytes = self.take_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_i32(&mut self) -> Result<i32, WireError> {
        let bytes = self.take_bytes(4)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_fixed(&mut self) -> Result<WaylandFixed, WireError> {
        Ok(WaylandFixed::from_raw(self.read_i32()?))
    }

    pub fn read_object(&mut self) -> Result<u32, WireError> {
        self.read_u32()
    }

    pub fn read_new_id(&mut self) -> Result<u32, WireError> {
        self.read_u32()
    }

    /// Reads a Wayland nullable string (length 0 => `None`; length > 0 includes trailing NUL).
    pub fn read_string(&mut self) -> Result<Option<String>, WireError> {
        let len = self.read_u32()? as usize;
        if len == 0 {
            return Ok(None);
        }
        if len > MAX_STRING_BYTES {
            return Err(WireError::StringTooLong {
                len,
                max: MAX_STRING_BYTES,
            });
        }
        let padded = align4(len).ok_or(WireError::StringTooLong {
            len,
            max: MAX_STRING_BYTES,
        })?;
        let raw = self.take_bytes(padded)?;
        if raw[len - 1] != 0 {
            return Err(WireError::MissingStringNul);
        }
        let text = core::str::from_utf8(&raw[..len - 1]).map_err(|_| WireError::InvalidUtf8)?;
        Ok(Some(text.to_owned()))
    }

    pub fn read_non_null_string(&mut self) -> Result<String, WireError> {
        self.read_string()?.ok_or(WireError::UnexpectedNullString)
    }

    pub fn read_array(&mut self) -> Result<Vec<u8>, WireError> {
        let len = self.read_u32()? as usize;
        if len > MAX_ARRAY_BYTES {
            return Err(WireError::ArrayTooLong {
                len,
                max: MAX_ARRAY_BYTES,
            });
        }
        let padded = align4(len).ok_or(WireError::ArrayTooLong {
            len,
            max: MAX_ARRAY_BYTES,
        })?;
        let raw = self.take_bytes(padded)?;
        Ok(raw[..len].to_vec())
    }

    pub fn read_fd(&mut self) -> Result<B, WireError> {
        self.attachments.pop_front().ok_or(WireError::MissingFd)
    }

    pub fn finish(self) -> Result<(), WireError> {
        let trailing = self.remaining();
        if trailing != 0 {
            return Err(WireError::TrailingBytes { trailing });
        }
        Ok(())
    }
}

/// One encoded outbound Wayland wire event (bytes + optional capability attachments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage<B> {
    pub bytes: Vec<u8>,
    pub attachments: Vec<B>,
}

/// Builder for a single Wayland wire message (event or client request in tests).
#[derive(Debug)]
pub struct MessageBuilder<B> {
    object_id: u32,
    opcode: u16,
    bytes: Vec<u8>,
    attachments: Vec<B>,
}

impl<B> MessageBuilder<B> {
    #[must_use]
    pub fn new(object_id: u32, opcode: u16) -> Self {
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(&[0_u8; HEADER_BYTES]);
        Self {
            object_id,
            opcode,
            bytes,
            attachments: Vec::new(),
        }
    }

    pub fn put_u32(&mut self, value: u32) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn put_i32(&mut self, value: i32) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn put_fixed(&mut self, value: WaylandFixed) -> &mut Self {
        self.put_i32(value.to_raw())
    }

    pub fn put_string(&mut self, text: &str) -> &mut Self {
        let raw = text.as_bytes();
        let len_with_nul = raw.len() + 1;
        self.put_u32(len_with_nul as u32);
        self.bytes.extend_from_slice(raw);
        self.bytes.push(0);
        let pad = (4 - (len_with_nul % 4)) % 4;
        for _ in 0..pad {
            self.bytes.push(0);
        }
        self
    }

    pub fn put_opt_string(&mut self, text: Option<&str>) -> &mut Self {
        match text {
            Some(value) => self.put_string(value),
            None => self.put_u32(0),
        }
    }

    pub fn put_array(&mut self, data: &[u8]) -> &mut Self {
        self.put_u32(data.len() as u32);
        self.bytes.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        for _ in 0..pad {
            self.bytes.push(0);
        }
        self
    }

    pub fn put_u32_array(&mut self, values: &[u32]) -> &mut Self {
        let byte_len = values.len() * 4;
        self.put_u32(byte_len as u32);
        for &value in values {
            self.bytes.extend_from_slice(&value.to_le_bytes());
        }
        self
    }

    pub fn put_fd(&mut self, attachment: B) -> &mut Self {
        self.attachments.push(attachment);
        self
    }

    pub fn finish(mut self) -> Result<OutgoingMessage<B>, WireError> {
        let len = self.bytes.len();
        if len > usize::from(MAX_MESSAGE_BYTES) || !len.is_multiple_of(4) {
            return Err(WireError::MessageTooLarge {
                size: len,
                max: usize::from(MAX_MESSAGE_BYTES),
            });
        }
        let header = MessageHeader {
            object_id: self.object_id,
            opcode: self.opcode,
            size: len as u16,
        }
        .encode();
        self.bytes[..HEADER_BYTES].copy_from_slice(&header);
        Ok(OutgoingMessage {
            bytes: self.bytes,
            attachments: self.attachments,
        })
    }
}

#[must_use]
pub const fn align4(len: usize) -> Option<usize> {
    match len.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}
