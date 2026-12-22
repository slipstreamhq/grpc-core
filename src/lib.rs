//! Pure-Rust `#![no_std]` + `alloc`, runtime-agnostic, sans-IO gRPC, gRPC-Web,
//! and Server Reflection core.
//!
//! Provides canonical gRPC status & metadata handling ([`MetadataMap`], with
//! optional `http` crate `HeaderMap` interop behind `feature = "http"`),
//! `grpc-timeout` parsing/formatting, 5-byte length-prefixed framing, pluggable
//! codecs (`Bytes`, optional `Json` and `Prost`), gRPC-Web `0x80` trailer
//! framing, and zero-codegen protobuf Server Reflection (`v1` and `v1alpha`)
//! without any async runtime lock-in.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;

pub mod codec;
pub mod frame;
pub mod metadata;
pub mod reflection;
pub mod status;
pub mod web;

/// Re-export of the `http` crate header types when `feature = "http"` is enabled.
#[cfg(feature = "http")]
pub use http;

#[cfg(feature = "json")]
pub use crate::codec::JsonGrpcCodec;
#[cfg(feature = "prost")]
pub use crate::codec::ProstGrpcCodec;
#[cfg(feature = "http")]
pub use crate::{
    status::{
        append_header_map, resolve_final_grpc_status, validate_grpc_content_type_headers,
        validate_grpc_encoding,
    },
    web::{decode_grpc_web_http_trailers, encode_grpc_web_http_trailers},
};
pub use crate::{
    codec::{BytesGrpcCodec, GrpcCodec},
    frame::{
        DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcFrameDecoder, decode_grpc_single_frame,
        encode_grpc_frame,
    },
    metadata::{MetadataError, MetadataMap},
    reflection::{
        IndexedDescriptor, ReflectionRequest, ReflectionRequestKind,
        decode_reflection_list_services_response, decode_reflection_request,
        encode_reflection_error_response, encode_reflection_file_descriptors_response,
        encode_reflection_list_services_request, encode_reflection_list_services_response,
        handle_reflection_request,
    },
    status::{
        GRPC_ACCEPT_ENCODING_HEADER, GRPC_CONTENT_TYPE, GRPC_ENCODING_HEADER, GRPC_MESSAGE_HEADER,
        GRPC_STATUS_DETAILS_BIN_HEADER, GRPC_STATUS_HEADER, GRPC_TIMEOUT_HEADER, GrpcCode,
        GrpcResponse, GrpcStatus, decode_grpc_message, encode_grpc_message, format_grpc_timeout,
        grpc_code_from_http_status, is_grpc_content_type, parse_grpc_content_type_subtype,
        parse_grpc_timeout, resolve_final_grpc_status_metadata, validate_grpc_content_type,
        validate_grpc_content_type_metadata, validate_grpc_encoding_metadata,
        validate_grpc_encoding_value,
    },
    web::{
        DEFAULT_MAX_GRPC_WEB_RESPONSE_BYTES, GRPC_WEB_CONTENT_TYPE, GRPC_WEB_PROTO_CONTENT_TYPE,
        GRPC_WEB_TEXT_CONTENT_TYPE, GRPC_WEB_TEXT_PROTO_CONTENT_TYPE, GRPC_WEB_TRAILER_FLAG,
        GrpcWebMediaType, GrpcWebTextEncoder, decode_grpc_web_text_body, decode_grpc_web_trailers,
        encode_grpc_web_trailers, parse_grpc_web_content_type,
    },
};
