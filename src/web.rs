//! Pure `#![no_std]` gRPC-Web media-type parsing and `0x80` trailer frame
//! encoding/decoding, plus optional `http::HeaderMap` bridge helpers.

use alloc::{borrow::ToOwned, string::String, vec::Vec};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::{BufMut, Bytes, BytesMut};
#[cfg(feature = "http")]
use http::HeaderMap;

use crate::{metadata::MetadataMap, status::GrpcStatus};

/// Binary gRPC-Web MIME type (`application/grpc-web`).
pub const GRPC_WEB_CONTENT_TYPE: &str = "application/grpc-web";

/// Binary Protobuf gRPC-Web MIME type (`application/grpc-web+proto`).
pub const GRPC_WEB_PROTO_CONTENT_TYPE: &str = "application/grpc-web+proto";

/// Base64-encoded text gRPC-Web MIME type (`application/grpc-web-text`).
pub const GRPC_WEB_TEXT_CONTENT_TYPE: &str = "application/grpc-web-text";

/// Base64-encoded text Protobuf gRPC-Web MIME type (`application/grpc-web-text+proto`).
pub const GRPC_WEB_TEXT_PROTO_CONTENT_TYPE: &str = "application/grpc-web-text+proto";

/// gRPC-Web trailer frame compression/flag byte (`0x80` per gRPC-Web protocol specification).
pub const GRPC_WEB_TRAILER_FLAG: u8 = 0x80;

/// Default maximum buffered gRPC-Web response size (16 MiB).
pub const DEFAULT_MAX_GRPC_WEB_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Parsed gRPC-Web request `Content-Type` classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebMediaType {
    /// `true` for base64-encoded `application/grpc-web-text[+subtype]`; `false` for binary.
    pub is_text: bool,
    /// Optional media subtype suffix after `+` (e.g., `"proto"`, `"json"`, or `""` when bare).
    pub subtype: String,
}

/// Parses a gRPC-Web `Content-Type` header value (`application/grpc-web[+subtype]` or
/// `application/grpc-web-text[+subtype]`, ignoring optional `; parameters`).
pub fn parse_grpc_web_content_type(content_type: &str) -> Option<GrpcWebMediaType> {
    let media = content_type.split(';').next()?.trim().to_ascii_lowercase();
    if media == GRPC_WEB_CONTENT_TYPE {
        Some(GrpcWebMediaType {
            is_text: false,
            subtype: String::new(),
        })
    } else if let Some(sub) = media.strip_prefix("application/grpc-web+")
        && !sub.is_empty()
    {
        Some(GrpcWebMediaType {
            is_text: false,
            subtype: sub.to_owned(),
        })
    } else if media == GRPC_WEB_TEXT_CONTENT_TYPE {
        Some(GrpcWebMediaType {
            is_text: true,
            subtype: String::new(),
        })
    } else if let Some(sub) = media.strip_prefix("application/grpc-web-text+")
        && !sub.is_empty()
    {
        Some(GrpcWebMediaType {
            is_text: true,
            subtype: sub.to_owned(),
        })
    } else {
        None
    }
}

/// Encodes a [`MetadataMap`] of gRPC trailers into a gRPC-Web `0x80` trailer frame
/// (`[0x80, u32_be_len, "name: value\r\n"...]`).
pub fn encode_grpc_web_trailers(trailers: &MetadataMap) -> Bytes {
    let mut payload = Vec::new();
    for (name, val) in trailers {
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(b": ");
        payload.extend_from_slice(val.as_bytes());
        payload.extend_from_slice(b"\r\n");
    }
    let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut frame = BytesMut::with_capacity(5 + payload.len());
    frame.put_u8(GRPC_WEB_TRAILER_FLAG);
    frame.put_u32(len_u32);
    frame.extend_from_slice(&payload);
    frame.freeze()
}

/// Decodes a gRPC-Web `0x80` trailer frame back into a [`MetadataMap`].
pub fn decode_grpc_web_trailers(frame: &[u8]) -> Result<MetadataMap, GrpcStatus> {
    if frame.len() < 5 {
        return Err(GrpcStatus::invalid_argument(
            "truncated gRPC-Web trailer frame",
        ));
    }
    if frame[0] != GRPC_WEB_TRAILER_FLAG {
        return Err(GrpcStatus::invalid_argument(
            "expected gRPC-Web 0x80 trailer flag byte",
        ));
    }
    let declared_len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if declared_len > 64 * 1024 || frame.len() < 5usize.saturating_add(declared_len) {
        return Err(GrpcStatus::invalid_argument(
            "invalid or truncated gRPC-Web trailer frame length",
        ));
    }
    let body = core::str::from_utf8(&frame[5..5 + declared_len])
        .map_err(|_| GrpcStatus::invalid_argument("non-UTF8 gRPC-Web trailer block"))?;
    let mut map = MetadataMap::new();
    for line in body.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        let Some((name_s, val_s)) = line.split_once(':') else {
            return Err(GrpcStatus::invalid_argument(
                "malformed gRPC-Web trailer line",
            ));
        };
        map.append(name_s.trim(), val_s.trim()).map_err(|_| {
            GrpcStatus::invalid_argument("invalid gRPC-Web trailer header name or value")
        })?;
    }
    Ok(map)
}

/// Decodes an `application/grpc-web-text` request body (ignoring ASCII whitespace)
/// from standard base64 back into raw gRPC binary frames.
pub fn decode_grpc_web_text_body(raw: &[u8]) -> Result<Bytes, GrpcStatus> {
    let compact: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    BASE64_STANDARD
        .decode(&compact)
        .map(Bytes::from)
        .map_err(|_| {
            GrpcStatus::invalid_argument(
                "invalid base64 payload in application/grpc-web-text request",
            )
        })
}

/// Streaming 3-byte-aligned base64 encoder for `application/grpc-web-text` responses.
///
/// Buffers only the `0..=2` trailing remainder bytes between body chunks so emitted
/// base64 chunks never contain premature `=` padding before the final `0x80` trailer frame.
#[derive(Debug, Default, Clone)]
pub struct GrpcWebTextEncoder {
    rem: Vec<u8>,
}

impl GrpcWebTextEncoder {
    /// Creates an empty [`GrpcWebTextEncoder`].
    #[must_use]
    pub const fn new() -> Self {
        Self { rem: Vec::new() }
    }

    /// Feeds one binary gRPC data chunk, returning a complete padding-free base64
    /// chunk whenever at least 3 bytes are available.
    pub fn push(&mut self, chunk: &[u8]) -> Option<Bytes> {
        if chunk.is_empty() {
            return None;
        }
        self.rem.extend_from_slice(chunk);
        let flush_len = (self.rem.len() / 3) * 3;
        if flush_len == 0 {
            return None;
        }
        let encoded = Bytes::from(BASE64_STANDARD.encode(&self.rem[..flush_len]));
        self.rem.drain(..flush_len);
        Some(encoded)
    }

    /// Appends the final `0x80` trailer frame (and any buffered remainder bytes)
    /// and emits the final base64-encoded chunk (with standard `=` padding if needed).
    #[must_use]
    pub fn finish(mut self, trailer_frame: &[u8]) -> Bytes {
        self.rem.extend_from_slice(trailer_frame);
        Bytes::from(BASE64_STANDARD.encode(&self.rem))
    }
}

/// Encodes an [`http::HeaderMap`] of gRPC trailers into a gRPC-Web `0x80` trailer frame.
#[cfg(feature = "http")]
pub fn encode_grpc_web_http_trailers(trailers: &HeaderMap) -> Bytes {
    encode_grpc_web_trailers(&MetadataMap::from_http_headers(trailers))
}

/// Decodes a gRPC-Web `0x80` trailer frame directly into an [`http::HeaderMap`].
#[cfg(feature = "http")]
pub fn decode_grpc_web_http_trailers(frame: &[u8]) -> Result<HeaderMap, GrpcStatus> {
    let meta = decode_grpc_web_trailers(frame)?;
    meta.to_http_headers()
        .map_err(|_| GrpcStatus::invalid_argument("invalid HTTP header in gRPC-Web trailers"))
}
