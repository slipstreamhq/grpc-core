//! Pluggable message codecs for gRPC request and response payloads.

use alloc::vec::Vec;
#[cfg(any(feature = "json", feature = "prost"))]
use alloc::format;

use crate::status::GrpcStatus;

/// Pluggable encoder/decoder trait for gRPC request and response messages.
pub trait GrpcCodec<T>: Clone + Send + Sync + 'static {
    /// Encodes `value` into raw wire bytes (without the 5-byte gRPC prefix).
    fn encode(&self, value: &T, out: &mut Vec<u8>) -> Result<(), GrpcStatus>;

    /// Decodes `bytes` (without the 5-byte gRPC prefix) into `T`.
    fn decode(&self, bytes: &[u8]) -> Result<T, GrpcStatus>;

    /// Allowed `application/grpc+<subtype>` media subformats for this codec.
    ///
    /// An empty slice accepts any `application/grpc[+<subtype>]` media type; `""` represents
    /// bare `application/grpc` without a `+subtype` suffix.
    fn allowed_subtypes(&self) -> &'static [&'static str] {
        &[]
    }
}

/// Zero-dependency pass-through gRPC codec for raw `Vec<u8>` payloads.
#[derive(Clone, Copy, Debug, Default)]
pub struct BytesGrpcCodec;

impl GrpcCodec<Vec<u8>> for BytesGrpcCodec {
    fn encode(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), GrpcStatus> {
        out.extend_from_slice(value);
        Ok(())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        Ok(bytes.to_vec())
    }
}

/// JSON-backed [`GrpcCodec`] for any `serde::Serialize + DeserializeOwned` message type
/// (opt-in `json` feature; `#![no_std]` + `alloc` compatible).
#[cfg(feature = "json")]
#[derive(Clone, Copy, Debug, Default)]
pub struct JsonGrpcCodec;

#[cfg(feature = "json")]
impl<T> GrpcCodec<T> for JsonGrpcCodec
where
    T: serde::Serialize + serde::de::DeserializeOwned + 'static,
{
    fn encode(&self, value: &T, out: &mut Vec<u8>) -> Result<(), GrpcStatus> {
        let encoded = serde_json::to_vec(value)
            .map_err(|err| GrpcStatus::internal(format!("JSON gRPC encode failed: {err}")))?;
        out.extend_from_slice(&encoded);
        Ok(())
    }

    fn decode(&self, bytes: &[u8]) -> Result<T, GrpcStatus> {
        serde_json::from_slice(bytes)
            .map_err(|err| GrpcStatus::invalid_argument(format!("JSON gRPC decode failed: {err}")))
    }

    fn allowed_subtypes(&self) -> &'static [&'static str] {
        &["", "json"]
    }
}

/// Protobuf [`GrpcCodec`] powered by `prost::Message` (opt-in `prost` feature;
/// `#![no_std]` + `alloc` compatible).
#[cfg(feature = "prost")]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProstGrpcCodec;

#[cfg(feature = "prost")]
impl<T> GrpcCodec<T> for ProstGrpcCodec
where
    T: prost::Message + Default + 'static,
{
    fn encode(&self, value: &T, out: &mut Vec<u8>) -> Result<(), GrpcStatus> {
        value
            .encode(out)
            .map_err(|err| GrpcStatus::internal(format!("protobuf encode failed: {err}")))
    }

    fn decode(&self, bytes: &[u8]) -> Result<T, GrpcStatus> {
        T::decode(bytes)
            .map_err(|err| GrpcStatus::invalid_argument(format!("protobuf decode failed: {err}")))
    }

    fn allowed_subtypes(&self) -> &'static [&'static str] {
        &["", "proto"]
    }
}
