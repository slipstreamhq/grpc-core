//! 5-byte length-prefixed gRPC message wire framing (`[compressed: u8, len: u32_be, payload]`).

use alloc::format;
use bytes::{BufMut, Bytes, BytesMut};

use crate::status::GrpcStatus;

/// Default maximum gRPC message payload size (4 MiB, matching standard gRPC defaults).
pub const DEFAULT_MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Encodes `payload` into a 5-byte length-prefixed gRPC message frame (`compressed = 0`).
pub fn encode_grpc_frame(payload: &[u8], max_bytes: usize) -> Result<Bytes, GrpcStatus> {
    if payload.len() > max_bytes {
        return Err(GrpcStatus::resource_exhausted(format!(
            "gRPC message size {} exceeds limit {}",
            payload.len(),
            max_bytes
        )));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| GrpcStatus::resource_exhausted("gRPC message length exceeds u32::MAX"))?;
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(0);
    buf.put_u32(len_u32);
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

/// Decodes a single unary gRPC frame from a complete request or response body slice.
pub fn decode_grpc_single_frame(bytes: &[u8], max_bytes: usize) -> Result<&[u8], GrpcStatus> {
    if bytes.is_empty() {
        return Err(GrpcStatus::unimplemented(
            "missing unary gRPC request message",
        ));
    }
    if bytes.len() < 5 {
        return Err(GrpcStatus::internal(
            "truncated gRPC frame header (fewer than 5 bytes)",
        ));
    }
    let compressed = bytes[0];
    if compressed != 0 {
        return Err(GrpcStatus::internal(format!(
            "compressed gRPC frame (flag={compressed}) received with identity encoding"
        )));
    }
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if len > max_bytes {
        return Err(GrpcStatus::resource_exhausted(format!(
            "gRPC frame length {len} exceeds maximum {max_bytes}"
        )));
    }
    let expected = 5usize.saturating_add(len);
    if bytes.len() < expected {
        return Err(GrpcStatus::internal("truncated gRPC frame payload"));
    }
    if bytes.len() > expected {
        if bytes.len().saturating_sub(expected) >= 5 {
            return Err(GrpcStatus::unimplemented(
                "multiple gRPC request messages received for unary RPC",
            ));
        }
        return Err(GrpcStatus::internal(
            "unexpected trailing bytes after unary gRPC frame",
        ));
    }
    Ok(&bytes[5..expected])
}

/// Incremental streaming gRPC 5-byte length-prefixed frame decoder with strict size caps.
#[derive(Debug)]
pub struct GrpcFrameDecoder {
    buf: BytesMut,
    max_message_bytes: usize,
}

impl GrpcFrameDecoder {
    /// Creates a new incremental decoder enforcing `max_message_bytes`.
    pub fn new(max_message_bytes: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_message_bytes: max_message_bytes.max(1),
        }
    }

    /// Returns the number of unconsumed bytes currently buffered inside this decoder.
    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Returns the exact maximum number of bytes needed to finish either the next 5-byte
    /// frame header or the currently buffered frame's payload without over-buffering.
    pub fn max_chunk_to_push(&self) -> usize {
        if self.buf.len() < 5 {
            return 5 - self.buf.len();
        }
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        let capped = len.min(self.max_message_bytes);
        let total = 5usize.saturating_add(capped);
        total.saturating_sub(self.buf.len()).max(1)
    }

    /// Appends raw HTTP/2 body bytes into the decoder buffer (bounded to `max + 64 KiB`).
    pub fn push_bytes(&mut self, data: &[u8]) -> Result<(), GrpcStatus> {
        let cap = self.max_message_bytes.saturating_add(64 * 1024);
        if self.buf.len().saturating_add(data.len()) > cap {
            return Err(GrpcStatus::resource_exhausted(
                "gRPC incoming stream buffer exceeded limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Pops the next complete gRPC payload frame if available.
    pub fn next_frame(&mut self) -> Result<Option<Bytes>, GrpcStatus> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let compressed = self.buf[0];
        if compressed != 0 {
            return Err(GrpcStatus::internal(format!(
                "compressed gRPC frame (flag={compressed}) received with identity encoding"
            )));
        }
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if len > self.max_message_bytes {
            return Err(GrpcStatus::resource_exhausted(format!(
                "gRPC frame length {len} exceeds maximum {}",
                self.max_message_bytes
            )));
        }
        let total = 5usize.saturating_add(len);
        if self.buf.len() < total {
            return Ok(None);
        }
        let _ = self.buf.split_to(5);
        let payload = self.buf.split_to(len).freeze();
        Ok(Some(payload))
    }

    /// Validates that no truncated partial frame remains at EOF.
    pub fn finish(&self) -> Result<(), GrpcStatus> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(GrpcStatus::internal(format!(
                "unexpected {} trailing bytes at end of gRPC stream",
                self.buf.len()
            )))
        }
    }
}
