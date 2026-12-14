# `grpc-protocol`

> [!WARNING]
> **NB: Beta software — use with caution.** This crate is in beta and under active development; public APIs and interfaces may change without further notice prior to `1.0`.

Pure-Rust, runtime-agnostic, sans-IO **gRPC**, **gRPC-Web**, and **gRPC Server Reflection** (`v1` / `v1alpha`) wire core (`#![forbid(unsafe_code)]`, zero async runtime, zero `serde` in default features).

Powers [`glommio-http`](https://github.com/glommio/glommio-http) (`connectrpc/conformance` & `grpcurl` verified) and can be paired with any HTTP/2 or HTTP/1.1 transport (`glommio`, `tokio`, `hyper`, or custom clients/servers).

---

## Components

- **Canonical status, metadata & timeout codec (`status`):**
  - All 17 `GrpcCode` values, `GrpcStatus` with percent-encoded `grpc-message`, base64 `grpc-status-details-bin` (`google.rpc.Status`), custom response headers/trailers, `GrpcResponse<T>`, `grpc-timeout` parsing/formatting, `Content-Type` subtype parsing, and `grpc-encoding` validation.
- **Length-prefixed gRPC wire framing (`frame`):**
  - `encode_grpc_frame`, `decode_grpc_single_frame`, and incremental bounded `GrpcFrameDecoder` (including `max_chunk_to_push()` for zero-over-buffering streaming reads).
- **Pluggable message codecs (`codec`):**
  - `GrpcCodec<T>`, zero-dependency `BytesGrpcCodec`, opt-in `JsonGrpcCodec` (`json` feature), and opt-in `ProstGrpcCodec` (`prost` feature).
- **gRPC-Web framing (`web`):**
  - `parse_grpc_web_content_type` (`application/grpc-web[+subtype]` & `application/grpc-web-text[+subtype]`), `encode_grpc_web_trailers`, and `decode_grpc_web_trailers` (`0x80` trailer frame).
- **Zero-codegen gRPC Server Reflection (`reflection`):**
  - `ServerReflectionRequest` / `ServerReflectionResponse` wire codec, `FileDescriptorProto` symbol indexer (`IndexedDescriptor`), and one-call sans-IO dispatcher (`handle_reflection_request`).

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
