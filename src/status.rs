//! Canonical gRPC status codes, trailer/header metadata, percent-encoding,
//! `Content-Type` & `grpc-encoding` validation, and `grpc-timeout` parsing.

use alloc::{borrow::ToOwned, boxed::Box, format, string::String, vec::Vec};
use core::{fmt, time::Duration};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_NO_PAD},
};
use bytes::Bytes;
#[cfg(feature = "http")]
use http::{HeaderMap, HeaderName};

use crate::{codec::GrpcCodec, metadata::MetadataMap};

/// Standard gRPC content-type header value (`application/grpc`).
pub const GRPC_CONTENT_TYPE: &str = "application/grpc";

/// Canonical gRPC `grpc-status` header/trailer name.
pub const GRPC_STATUS_HEADER: &str = "grpc-status";

/// Canonical gRPC `grpc-message` header/trailer name.
pub const GRPC_MESSAGE_HEADER: &str = "grpc-message";

/// Canonical gRPC binary error details trailer name (`google.rpc.Status`, base64-encoded).
pub const GRPC_STATUS_DETAILS_BIN_HEADER: &str = "grpc-status-details-bin";

/// Canonical gRPC `grpc-timeout` request header name.
pub const GRPC_TIMEOUT_HEADER: &str = "grpc-timeout";

/// Canonical gRPC `grpc-encoding` compression header name.
pub const GRPC_ENCODING_HEADER: &str = "grpc-encoding";

/// Canonical gRPC `grpc-accept-encoding` advertised compression header name.
pub const GRPC_ACCEPT_ENCODING_HEADER: &str = "grpc-accept-encoding";

/// Returns `true` if `content_type` is a valid gRPC media type (`application/grpc` or
/// `application/grpc+<subtype>`, ignoring optional `; parameters`).
pub fn is_grpc_content_type(content_type: &str) -> bool {
    parse_grpc_content_type_subtype(content_type).is_some()
}

/// Parses a gRPC `Content-Type` header value into its `+subtype` suffix (`""` for bare
/// `application/grpc`, or `None` if not a valid gRPC media type).
pub fn parse_grpc_content_type_subtype(content_type: &str) -> Option<String> {
    let media = content_type.split(';').next()?.trim().to_ascii_lowercase();
    if media == GRPC_CONTENT_TYPE {
        Some(String::new())
    } else if let Some(sub) = media.strip_prefix("application/grpc+")
        && !sub.is_empty()
    {
        Some(sub.to_owned())
    } else {
        None
    }
}

/// Validates a raw `Content-Type` header value against `codec.allowed_subtypes()`.
///
/// Returns `Ok(subtype)` on match, or `Err(diagnostic_message)` suitable for an HTTP
/// `415 Unsupported Media Type` response.
pub fn validate_grpc_content_type<T, C: GrpcCodec<T>>(
    content_type: Option<&str>,
    codec: &C,
) -> Result<String, String> {
    let Some(subtype) = content_type.and_then(parse_grpc_content_type_subtype) else {
        return Err(String::from("unsupported Content-Type for gRPC endpoint"));
    };
    let allowed = codec.allowed_subtypes();
    if !allowed.is_empty() && !allowed.iter().any(|a| *a == subtype) {
        return Err(format!("unsupported gRPC media subtype '+{subtype}'"));
    }
    Ok(subtype)
}

/// Validates the request `content-type` entry in a [`MetadataMap`] against
/// `codec.allowed_subtypes()`.
pub fn validate_grpc_content_type_metadata<T, C: GrpcCodec<T>>(
    headers: &MetadataMap,
    codec: &C,
) -> Result<String, String> {
    validate_grpc_content_type(headers.get("content-type"), codec)
}

/// Validates the request `Content-Type` header in an [`http::HeaderMap`] against
/// `codec.allowed_subtypes()`.
#[cfg(feature = "http")]
pub fn validate_grpc_content_type_headers<T, C: GrpcCodec<T>>(
    headers: &HeaderMap,
    codec: &C,
) -> Result<String, String> {
    let ct = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    validate_grpc_content_type(ct, codec)
}

/// Validates that a `grpc-encoding` value is absent or `identity`, returning an
/// `UNIMPLEMENTED` [`GrpcStatus`] advertising `grpc-accept-encoding: identity` otherwise.
pub fn validate_grpc_encoding_value(encoding: Option<&str>) -> Result<(), GrpcStatus> {
    let Some(raw) = encoding else {
        return Ok(());
    };
    let enc = raw.trim();
    if enc.is_empty() || enc.eq_ignore_ascii_case("identity") {
        return Ok(());
    }
    let mut resp_headers = MetadataMap::new();
    resp_headers.insert_prevalidated(GRPC_ACCEPT_ENCODING_HEADER, String::from("identity"));
    Err(
        GrpcStatus::unimplemented(format!("unsupported grpc-encoding: {enc}"))
            .with_headers(resp_headers),
    )
}

/// Validates that `grpc-encoding` inside a [`MetadataMap`] is absent or `identity`.
pub fn validate_grpc_encoding_metadata(headers: &MetadataMap) -> Result<(), GrpcStatus> {
    validate_grpc_encoding_value(headers.get(GRPC_ENCODING_HEADER))
}

/// Validates that the request `grpc-encoding` header in an [`http::HeaderMap`] is absent
/// or `identity`, returning an `UNIMPLEMENTED` [`GrpcStatus`] advertising
/// `grpc-accept-encoding: identity` otherwise.
#[cfg(feature = "http")]
pub fn validate_grpc_encoding(headers: &HeaderMap) -> Result<(), GrpcStatus> {
    let Some(val) = headers.get(GRPC_ENCODING_HEADER) else {
        return Ok(());
    };
    let enc = val.to_str().unwrap_or("");
    validate_grpc_encoding_value(Some(enc))
}

/// Canonical 17 gRPC status codes defined by the gRPC specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GrpcCode {
    /// Success (`0`).
    Ok = 0,
    /// Operation cancelled by caller (`1`).
    Cancelled = 1,
    /// Unknown error (`2`).
    Unknown = 2,
    /// Client supplied invalid argument / malformed payload (`3`).
    InvalidArgument = 3,
    /// Deadline expired before operation completed (`4`).
    DeadlineExceeded = 4,
    /// Requested entity or route was not found (`5`).
    NotFound = 5,
    /// Entity already exists (`6`).
    AlreadyExists = 6,
    /// Caller lacks permission (`7`).
    PermissionDenied = 7,
    /// Resource exhausted / mailbox or message-size limit exceeded (`8`).
    ResourceExhausted = 8,
    /// Precondition failed (`9`).
    FailedPrecondition = 9,
    /// Concurrency conflict / operation aborted (`10`).
    Aborted = 10,
    /// Operation attempted past valid range (`11`).
    OutOfRange = 11,
    /// Method or compression encoding not implemented (`12`).
    Unimplemented = 12,
    /// Internal server or framing error (`13`).
    Internal = 13,
    /// Service or peer temporarily unavailable (`14`).
    Unavailable = 14,
    /// Unrecoverable data loss or corruption (`15`).
    DataLoss = 15,
    /// Caller lacks valid authentication credentials (`16`).
    Unauthenticated = 16,
}

impl GrpcCode {
    /// Returns the numeric gRPC status code (`0..=16`).
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Converts a numeric gRPC status code (`0..=16`) into a [`GrpcCode`].
    #[inline]
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Cancelled,
            3 => Self::InvalidArgument,
            4 => Self::DeadlineExceeded,
            5 => Self::NotFound,
            6 => Self::AlreadyExists,
            7 => Self::PermissionDenied,
            8 => Self::ResourceExhausted,
            9 => Self::FailedPrecondition,
            10 => Self::Aborted,
            11 => Self::OutOfRange,
            12 => Self::Unimplemented,
            13 => Self::Internal,
            14 => Self::Unavailable,
            15 => Self::DataLoss,
            16 => Self::Unauthenticated,
            _ => Self::Unknown,
        }
    }

    /// Parses a numeric gRPC status code string (`"0"`..=`"16"`).
    pub fn from_str_code(s: &str) -> Self {
        match s.trim() {
            "0" => Self::Ok,
            "1" => Self::Cancelled,
            "3" => Self::InvalidArgument,
            "4" => Self::DeadlineExceeded,
            "5" => Self::NotFound,
            "6" => Self::AlreadyExists,
            "7" => Self::PermissionDenied,
            "8" => Self::ResourceExhausted,
            "9" => Self::FailedPrecondition,
            "10" => Self::Aborted,
            "11" => Self::OutOfRange,
            "12" => Self::Unimplemented,
            "13" => Self::Internal,
            "14" => Self::Unavailable,
            "15" => Self::DataLoss,
            "16" => Self::Unauthenticated,
            _ => Self::Unknown,
        }
    }

    /// Returns the canonical ASCII digit string for the `grpc-status` trailer.
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Ok => "0",
            Self::Cancelled => "1",
            Self::Unknown => "2",
            Self::InvalidArgument => "3",
            Self::DeadlineExceeded => "4",
            Self::NotFound => "5",
            Self::AlreadyExists => "6",
            Self::PermissionDenied => "7",
            Self::ResourceExhausted => "8",
            Self::FailedPrecondition => "9",
            Self::Aborted => "10",
            Self::OutOfRange => "11",
            Self::Unimplemented => "12",
            Self::Internal => "13",
            Self::Unavailable => "14",
            Self::DataLoss => "15",
            Self::Unauthenticated => "16",
        }
    }
}

/// Appends all entries from `src` into `dst`, preserving duplicate keys in order.
#[cfg(feature = "http")]
pub fn append_header_map(dst: &mut HeaderMap, src: HeaderMap) {
    let mut current_name: Option<HeaderName> = None;
    for (name_opt, value) in src {
        if let Some(name) = name_opt {
            current_name = Some(name);
        }
        if let Some(ref name) = current_name {
            dst.append(name.clone(), value);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct GrpcStatusExtra {
    details: Option<Bytes>,
    headers: MetadataMap,
    trailers: MetadataMap,
}

static EMPTY_METADATA: MetadataMap = MetadataMap::new();

/// gRPC status carrying a [`GrpcCode`], human-readable message, optional serialized
/// `google.rpc.Status` details (`grpc-status-details-bin`), and optional custom response
/// headers/trailers stored in a `#![no_std]` [`MetadataMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcStatus {
    /// Canonical gRPC status code.
    pub code: GrpcCode,
    /// Human-readable diagnostic message (percent-encoded on wire trailers).
    pub message: String,
    extra: Option<Box<GrpcStatusExtra>>,
}

impl GrpcStatus {
    /// Constructs a new [`GrpcStatus`].
    pub fn new(code: GrpcCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            extra: None,
        }
    }

    fn extra_mut(&mut self) -> &mut GrpcStatusExtra {
        self.extra
            .get_or_insert_with(|| Box::new(GrpcStatusExtra::default()))
    }

    /// Attaches raw serialized `google.rpc.Status` bytes encoded as `grpc-status-details-bin`.
    #[must_use]
    pub fn with_details(mut self, details: impl Into<Bytes>) -> Self {
        let bytes = details.into();
        if !bytes.is_empty() {
            self.extra_mut().details = Some(bytes);
        } else if let Some(ref mut ex) = self.extra {
            ex.details = None;
        }
        self
    }

    /// Returns the raw `grpc-status-details-bin` bytes if present.
    #[inline]
    pub fn details(&self) -> Option<&Bytes> {
        self.extra.as_ref().and_then(|e| e.details.as_ref())
    }

    /// Attaches custom initial response metadata to send alongside this status.
    ///
    /// Accepts [`MetadataMap`] (and `http::HeaderMap` when `feature = "http"` is enabled).
    #[must_use]
    pub fn with_headers(mut self, headers: impl Into<MetadataMap>) -> Self {
        let headers = headers.into();
        if !headers.is_empty() {
            self.extra_mut().headers = headers;
        } else if let Some(ref mut ex) = self.extra {
            ex.headers.clear();
        }
        self
    }

    /// Returns custom initial response metadata attached to this status.
    #[inline]
    pub fn headers(&self) -> &MetadataMap {
        self.extra
            .as_ref()
            .map_or(&EMPTY_METADATA, |e| &e.headers)
    }

    /// Takes ownership of any custom initial response metadata attached to this status.
    pub fn take_headers(&mut self) -> MetadataMap {
        self.extra
            .as_mut()
            .map(|e| core::mem::take(&mut e.headers))
            .unwrap_or_default()
    }

    /// Attaches custom trailers to send alongside `grpc-status`.
    ///
    /// Accepts [`MetadataMap`] (and `http::HeaderMap` when `feature = "http"` is enabled).
    #[must_use]
    pub fn with_trailers(mut self, trailers: impl Into<MetadataMap>) -> Self {
        let trailers = trailers.into();
        if !trailers.is_empty() {
            self.extra_mut().trailers = trailers;
        } else if let Some(ref mut ex) = self.extra {
            ex.trailers.clear();
        }
        self
    }

    /// Returns custom trailers attached to this status.
    #[inline]
    pub fn trailers(&self) -> &MetadataMap {
        self.extra
            .as_ref()
            .map_or(&EMPTY_METADATA, |e| &e.trailers)
    }

    /// Takes ownership of any custom trailers attached to this status.
    pub fn take_trailers(&mut self) -> MetadataMap {
        self.extra
            .as_mut()
            .map(|e| core::mem::take(&mut e.trailers))
            .unwrap_or_default()
    }

    /// Consumes this status into `(initial_headers, trailers)` where `trailers` contains all
    /// custom trailers merged with canonical `grpc-status`, `grpc-message`, and
    /// `grpc-status-details-bin` entries.
    pub fn into_headers_and_trailers(mut self) -> (MetadataMap, MetadataMap) {
        let initial = self.take_headers();
        let mut trailers = self.take_trailers();
        self.write_status_trailers(&mut trailers);
        (initial, trailers)
    }

    /// Constructs `OK` (`0`).
    #[inline]
    pub fn ok() -> Self {
        Self::new(GrpcCode::Ok, "")
    }

    /// Constructs `CANCELLED` (`1`).
    pub fn cancelled(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::Cancelled, msg)
    }

    /// Constructs `INVALID_ARGUMENT` (`3`).
    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::InvalidArgument, msg)
    }

    /// Constructs `DEADLINE_EXCEEDED` (`4`).
    pub fn deadline_exceeded(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::DeadlineExceeded, msg)
    }

    /// Constructs `NOT_FOUND` (`5`).
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::NotFound, msg)
    }

    /// Constructs `ALREADY_EXISTS` (`6`).
    pub fn already_exists(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::AlreadyExists, msg)
    }

    /// Constructs `PERMISSION_DENIED` (`7`).
    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::PermissionDenied, msg)
    }

    /// Constructs `RESOURCE_EXHAUSTED` (`8`).
    pub fn resource_exhausted(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::ResourceExhausted, msg)
    }

    /// Constructs `FAILED_PRECONDITION` (`9`).
    pub fn failed_precondition(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::FailedPrecondition, msg)
    }

    /// Constructs `ABORTED` (`10`).
    pub fn aborted(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::Aborted, msg)
    }

    /// Constructs `OUT_OF_RANGE` (`11`).
    pub fn out_of_range(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::OutOfRange, msg)
    }

    /// Constructs `UNIMPLEMENTED` (`12`).
    pub fn unimplemented(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::Unimplemented, msg)
    }

    /// Constructs `INTERNAL` (`13`).
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::Internal, msg)
    }

    /// Constructs `UNAVAILABLE` (`14`).
    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::Unavailable, msg)
    }

    /// Constructs `DATA_LOSS` (`15`).
    pub fn data_loss(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::DataLoss, msg)
    }

    /// Constructs `UNAUTHENTICATED` (`16`).
    pub fn unauthenticated(msg: impl Into<String>) -> Self {
        Self::new(GrpcCode::Unauthenticated, msg)
    }

    fn write_status_trailers(&self, trailers: &mut MetadataMap) {
        trailers.insert_prevalidated(GRPC_STATUS_HEADER, self.code.as_header_str().to_owned());
        if !self.message.is_empty() {
            let encoded = encode_grpc_message(&self.message);
            trailers.insert_prevalidated(GRPC_MESSAGE_HEADER, encoded);
        }
        if let Some(details) = self.details() {
            let b64 = BASE64_NO_PAD.encode(details);
            trailers.insert_prevalidated(GRPC_STATUS_DETAILS_BIN_HEADER, b64);
        }
    }

    /// Encodes this status into a `#![no_std]` trailers [`MetadataMap`].
    pub fn to_trailers(&self) -> MetadataMap {
        let mut trailers = self
            .extra
            .as_ref()
            .map(|e| e.trailers.clone())
            .unwrap_or_default();
        self.write_status_trailers(&mut trailers);
        trailers
    }

    /// Encodes this status into an [`http::HeaderMap`] of HTTP/2 trailers.
    #[cfg(feature = "http")]
    pub fn to_http_trailers(&self) -> HeaderMap {
        self.to_trailers()
            .to_http_headers()
            .unwrap_or_default()
    }

    /// Parses a [`GrpcStatus`] from a [`MetadataMap`] of headers or trailers.
    pub fn from_metadata(map: &MetadataMap) -> Option<Self> {
        let code_str = map.get(GRPC_STATUS_HEADER)?;
        let code = GrpcCode::from_str_code(code_str);
        let message = map
            .get(GRPC_MESSAGE_HEADER)
            .map(decode_grpc_message)
            .unwrap_or_default();
        let details = map
            .get(GRPC_STATUS_DETAILS_BIN_HEADER)
            .and_then(|s| {
                let trimmed = s.trim();
                BASE64_NO_PAD
                    .decode(trimmed)
                    .or_else(|_| BASE64_STANDARD.decode(trimmed))
                    .ok()
            })
            .map(Bytes::from);
        let extra = details.map(|d| {
            Box::new(GrpcStatusExtra {
                details: Some(d),
                headers: MetadataMap::new(),
                trailers: MetadataMap::new(),
            })
        });
        Some(Self {
            code,
            message,
            extra,
        })
    }

    /// Parses a [`GrpcStatus`] from an [`http::HeaderMap`] of headers or trailers.
    #[cfg(feature = "http")]
    pub fn from_headers(map: &HeaderMap) -> Option<Self> {
        Self::from_metadata(&MetadataMap::from_http_headers(map))
    }
}

/// Maps a non-200 HTTP status code to its canonical gRPC [`GrpcCode`] per the
/// gRPC over HTTP/2 specification (`HTTP-to-gRPC Status Code Mapping`).
#[inline]
#[must_use]
pub const fn grpc_code_from_http_status(http_status: u16) -> GrpcCode {
    match http_status {
        400 => GrpcCode::Internal,
        401 => GrpcCode::Unauthenticated,
        403 => GrpcCode::PermissionDenied,
        404 => GrpcCode::Unimplemented,
        429 | 502 | 503 | 504 => GrpcCode::Unavailable,
        _ => GrpcCode::Unknown,
    }
}

/// Resolves the final [`GrpcStatus`] from an HTTP status code, initial response
/// [`MetadataMap`] headers, and trailing [`MetadataMap`] trailers.
///
/// Precedence follows the gRPC HTTP/2 specification:
/// 1. `grpc-status` in `trailers`
/// 2. `grpc-status` in initial `headers` (trailers-only responses)
/// 3. Non-200 HTTP status mapped via [`grpc_code_from_http_status`]
/// 4. `INTERNAL` when HTTP 200 completed without any `grpc-status` trailer
#[must_use]
pub fn resolve_final_grpc_status_metadata(
    http_status: u16,
    headers: &MetadataMap,
    trailers: &MetadataMap,
) -> GrpcStatus {
    if let Some(status) = GrpcStatus::from_metadata(trailers) {
        return status;
    }
    if let Some(status) = GrpcStatus::from_metadata(headers) {
        return status;
    }
    if http_status != 200 {
        let code = grpc_code_from_http_status(http_status);
        return GrpcStatus::new(code, format!("unexpected HTTP status {http_status}"));
    }
    GrpcStatus::internal("missing grpc-status trailer")
}

/// Resolves the final [`GrpcStatus`] from an [`http::StatusCode`], initial response
/// [`http::HeaderMap`], and trailing [`http::HeaderMap`].
#[cfg(feature = "http")]
#[must_use]
pub fn resolve_final_grpc_status(
    http_status: http::StatusCode,
    headers: &HeaderMap,
    trailers: &HeaderMap,
) -> GrpcStatus {
    if let Some(status) = GrpcStatus::from_headers(trailers) {
        return status;
    }
    if let Some(status) = GrpcStatus::from_headers(headers) {
        return status;
    }
    if http_status != http::StatusCode::OK {
        let code = grpc_code_from_http_status(http_status.as_u16());
        return GrpcStatus::new(code, format!("unexpected HTTP status {http_status}"));
    }
    GrpcStatus::internal("missing grpc-status trailer")
}

impl fmt::Display for GrpcStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "gRPC status {:?} ({})", self.code, self.code.as_u8())
        } else {
            write!(
                f,
                "gRPC status {:?} ({}): {}",
                self.code,
                self.code.as_u8(),
                self.message
            )
        }
    }
}

impl core::error::Error for GrpcStatus {}

/// Unary or client-streaming gRPC response carrying custom response headers and trailers.
#[derive(Debug, Clone)]
pub struct GrpcResponse<T> {
    /// Decoded response message payload.
    pub payload: T,
    /// Custom initial response headers / metadata.
    pub headers: MetadataMap,
    /// Custom response trailers appended alongside `grpc-status: 0`.
    pub trailers: MetadataMap,
}

impl<T> GrpcResponse<T> {
    /// Wraps `payload` with empty custom headers and trailers.
    pub const fn new(payload: T) -> Self {
        Self {
            payload,
            headers: MetadataMap::new(),
            trailers: MetadataMap::new(),
        }
    }

    /// Attaches custom initial response headers.
    ///
    /// Accepts [`MetadataMap`] (and `http::HeaderMap` when `feature = "http"` is enabled).
    #[must_use]
    pub fn with_headers(mut self, headers: impl Into<MetadataMap>) -> Self {
        self.headers = headers.into();
        self
    }

    /// Attaches custom trailing metadata.
    ///
    /// Accepts [`MetadataMap`] (and `http::HeaderMap` when `feature = "http"` is enabled).
    #[must_use]
    pub fn with_trailers(mut self, trailers: impl Into<MetadataMap>) -> Self {
        self.trailers = trailers.into();
        self
    }
}

/// Percent-encodes a `grpc-message` string per the gRPC over HTTP/2 specification
/// (preserving visible ASCII `0x20..=0x7E` except `%`, percent-encoding all other bytes).
pub fn encode_grpc_message(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if (0x20..=0x7E).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Decodes a percent-encoded `grpc-message` trailer value without panicking on invalid escapes.
pub fn decode_grpc_message(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a gRPC `grpc-timeout` header value (`<1..8 digits><H|M|S|m|u|n>`) safely.
///
/// Returns `None` if malformed, empty, or exceeding 8 digits per the gRPC specification.
pub fn parse_grpc_timeout(raw: &str) -> Option<Duration> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() < 2 || bytes.len() > 9 {
        return None;
    }
    let (&unit, digits) = bytes.split_last()?;
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let digits_str = core::str::from_utf8(digits).ok()?;
    let value: u64 = digits_str.parse().ok()?;
    match unit {
        b'H' => Some(Duration::from_secs(value.saturating_mul(3600))),
        b'M' => Some(Duration::from_secs(value.saturating_mul(60))),
        b'S' => Some(Duration::from_secs(value)),
        b'm' => Some(Duration::from_millis(value)),
        b'u' => Some(Duration::from_micros(value)),
        b'n' => Some(Duration::from_nanos(value)),
        _ => None,
    }
}

/// Formats a [`Duration`] into a valid gRPC `grpc-timeout` header value.
pub fn format_grpc_timeout(dur: Duration) -> String {
    let ms = dur.as_millis();
    if ms > 0 && ms <= 99_999_999 {
        format!("{ms}m")
    } else if dur.as_secs() <= 99_999_999 && dur.as_secs() > 0 {
        format!("{}S", dur.as_secs())
    } else {
        let us = dur.as_micros().min(99_999_999);
        format!("{us}u")
    }
}
