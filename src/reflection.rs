//! Zero-codegen gRPC Server Reflection (`v1` & `v1alpha`) protobuf wire codec and
//! `FileDescriptorProto` symbol indexer.

use alloc::{borrow::ToOwned, collections::BTreeSet, format, string::String, vec::Vec};

use bytes::Bytes;

use crate::status::{GrpcCode, GrpcStatus};

/// Wire-format request parsed from `grpc.reflection.v1.ServerReflectionRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReflectionRequestKind {
    /// Field 7: `list_services`.
    ListServices(String),
    /// Field 3: `file_by_filename`.
    FileByFilename(String),
    /// Field 4: `file_containing_symbol`.
    FileContainingSymbol(String),
    /// Unknown or unsupported reflection oneof variant.
    Unsupported,
}

/// Decoded `grpc.reflection.v1.ServerReflectionRequest` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectionRequest {
    /// Field 1: optional host string.
    pub host: String,
    /// Parsed `message_request` oneof variant.
    pub kind: ReflectionRequestKind,
}

/// Pre-indexed serialized `google.protobuf.FileDescriptorProto` supporting fast
/// `file_by_filename` and `file_containing_symbol` reflection lookups without codegen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedDescriptor {
    raw: Bytes,
    filename: Option<String>,
    symbols: BTreeSet<String>,
}

impl IndexedDescriptor {
    /// Indexes a raw serialized `FileDescriptorProto` message, extracting its filename and
    /// all package-qualified message, nested message, enum, service, and method symbol names.
    pub fn from_file_descriptor_proto(raw: Bytes) -> Self {
        let bytes = raw.as_ref();
        let mut pos = 0usize;
        let mut filename: Option<String> = None;
        let mut package = String::new();
        let mut msg_slices: Vec<&[u8]> = Vec::new();
        let mut enum_slices: Vec<&[u8]> = Vec::new();
        let mut svc_slices: Vec<&[u8]> = Vec::new();

        while pos < bytes.len() {
            let Some(tag) = read_varint(bytes, &mut pos) else {
                break;
            };
            let field_num = (tag >> 3) as u32;
            let wire_type = (tag & 0x07) as u8;
            if wire_type == 2 {
                let Some(len) = read_varint(bytes, &mut pos).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                if pos.saturating_add(len) > bytes.len() {
                    break;
                }
                let slice = &bytes[pos..pos + len];
                pos += len;
                match field_num {
                    1 => {
                        if let Ok(s) = core::str::from_utf8(slice) {
                            filename = Some(s.to_owned());
                        }
                    }
                    2 => {
                        if let Ok(s) = core::str::from_utf8(slice) {
                            package = s.to_owned();
                        }
                    }
                    4 => msg_slices.push(slice),
                    5 => enum_slices.push(slice),
                    6 => svc_slices.push(slice),
                    _ => {}
                }
            } else if skip_protobuf_field(bytes, &mut pos, wire_type).is_none() {
                break;
            }
        }

        let mut symbols = BTreeSet::new();
        for msg in msg_slices {
            collect_descriptor_message_symbols(msg, &package, &mut symbols, 0);
        }
        for en in enum_slices {
            collect_descriptor_named_field1(en, &package, &mut symbols);
        }
        for svc in svc_slices {
            collect_descriptor_service_symbols(svc, &package, &mut symbols);
        }
        Self {
            raw,
            filename,
            symbols,
        }
    }

    /// Returns the raw serialized `FileDescriptorProto` bytes.
    #[inline]
    pub fn raw(&self) -> &Bytes {
        &self.raw
    }

    /// Returns the `.proto` filename (`FileDescriptorProto.name`) if present.
    #[inline]
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// Returns all indexed fully qualified symbol names contained in this file descriptor.
    #[inline]
    pub fn symbols(&self) -> &BTreeSet<String> {
        &self.symbols
    }

    /// Returns `true` if `symbol` (with or without a leading `.`) is defined in this descriptor.
    #[inline]
    pub fn contains_symbol(&self, symbol: &str) -> bool {
        self.symbols.contains(symbol.trim_start_matches('.'))
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        out |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(out);
        }
        shift += 7;
    }
    None
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn write_length_delimited(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    write_varint(out, u64::from((field_num << 3) | 2));
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn skip_protobuf_field(bytes: &[u8], pos: &mut usize, wire_type: u8) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(bytes, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= bytes.len()).then_some(())
        }
        2 => {
            let len = usize::try_from(read_varint(bytes, pos)?).ok()?;
            *pos = pos.checked_add(len)?;
            (*pos <= bytes.len()).then_some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= bytes.len()).then_some(())
        }
        _ => None,
    }
}

fn qualify_symbol(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    }
}

const MAX_DESCRIPTOR_NESTING_DEPTH: usize = 32;

fn collect_descriptor_message_symbols(
    bytes: &[u8],
    prefix: &str,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_DESCRIPTOR_NESTING_DEPTH {
        return;
    }
    let mut pos = 0usize;
    let mut msg_name: Option<String> = None;
    let mut nested_msgs: Vec<&[u8]> = Vec::new();
    let mut nested_enums: Vec<&[u8]> = Vec::new();

    while pos < bytes.len() {
        let Some(tag) = read_varint(bytes, &mut pos) else {
            return;
        };
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if wire_type == 2 {
            let Some(len) = read_varint(bytes, &mut pos).and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            if pos.saturating_add(len) > bytes.len() {
                return;
            }
            let slice = &bytes[pos..pos + len];
            pos += len;
            match field_num {
                1 => {
                    if let Ok(s) = core::str::from_utf8(slice) {
                        msg_name = Some(s.to_owned());
                    }
                }
                3 => nested_msgs.push(slice),
                4 => nested_enums.push(slice),
                _ => {}
            }
        } else if skip_protobuf_field(bytes, &mut pos, wire_type).is_none() {
            return;
        }
    }

    if let Some(name) = msg_name {
        let full = qualify_symbol(prefix, &name);
        out.insert(full.clone());
        for nested in nested_msgs {
            collect_descriptor_message_symbols(nested, &full, out, depth + 1);
        }
        for nested_enum in nested_enums {
            collect_descriptor_named_field1(nested_enum, &full, out);
        }
    }
}

fn collect_descriptor_named_field1(bytes: &[u8], prefix: &str, out: &mut BTreeSet<String>) {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(tag) = read_varint(bytes, &mut pos) else {
            return;
        };
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if wire_type == 2 {
            let Some(len) = read_varint(bytes, &mut pos).and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            if pos.saturating_add(len) > bytes.len() {
                return;
            }
            let slice = &bytes[pos..pos + len];
            pos += len;
            if field_num == 1
                && let Ok(name) = core::str::from_utf8(slice)
            {
                out.insert(qualify_symbol(prefix, name));
                return;
            }
        } else if skip_protobuf_field(bytes, &mut pos, wire_type).is_none() {
            return;
        }
    }
}

fn collect_descriptor_service_symbols(bytes: &[u8], prefix: &str, out: &mut BTreeSet<String>) {
    let mut pos = 0usize;
    let mut svc_name: Option<String> = None;
    let mut methods: Vec<&[u8]> = Vec::new();
    while pos < bytes.len() {
        let Some(tag) = read_varint(bytes, &mut pos) else {
            return;
        };
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if wire_type == 2 {
            let Some(len) = read_varint(bytes, &mut pos).and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            if pos.saturating_add(len) > bytes.len() {
                return;
            }
            let slice = &bytes[pos..pos + len];
            pos += len;
            match field_num {
                1 => {
                    if let Ok(s) = core::str::from_utf8(slice) {
                        svc_name = Some(s.to_owned());
                    }
                }
                2 => methods.push(slice),
                _ => {}
            }
        } else if skip_protobuf_field(bytes, &mut pos, wire_type).is_none() {
            return;
        }
    }

    if let Some(name) = svc_name {
        let full_svc = qualify_symbol(prefix, &name);
        out.insert(full_svc.clone());
        for method in methods {
            collect_descriptor_named_field1(method, &full_svc, out);
        }
    }
}

/// Decodes a standard Protobuf `ServerReflectionRequest` message without external codegen.
pub fn decode_reflection_request(bytes: &[u8]) -> Result<ReflectionRequest, GrpcStatus> {
    let mut pos = 0usize;
    let mut host = String::new();
    let mut kind = ReflectionRequestKind::Unsupported;

    while pos < bytes.len() {
        let tag = read_varint(bytes, &mut pos).ok_or_else(|| {
            GrpcStatus::invalid_argument("truncated protobuf tag in reflection request")
        })?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match wire_type {
            0 => {
                read_varint(bytes, &mut pos).ok_or_else(|| {
                    GrpcStatus::invalid_argument("truncated protobuf varint in reflection request")
                })?;
            }
            2 => {
                let len_u64 = read_varint(bytes, &mut pos).ok_or_else(|| {
                    GrpcStatus::invalid_argument("truncated protobuf length in reflection request")
                })?;
                let len = usize::try_from(len_u64).map_err(|_| {
                    GrpcStatus::invalid_argument(
                        "out-of-bounds protobuf bytes in reflection request",
                    )
                })?;
                if pos.saturating_add(len) > bytes.len() {
                    return Err(GrpcStatus::invalid_argument(
                        "out-of-bounds protobuf bytes in reflection request",
                    ));
                }
                let slice = &bytes[pos..pos + len];
                pos += len;
                match field_num {
                    1 => host = String::from_utf8_lossy(slice).into_owned(),
                    3 => {
                        kind = ReflectionRequestKind::FileByFilename(
                            String::from_utf8_lossy(slice).into_owned(),
                        );
                    }
                    4 => {
                        kind = ReflectionRequestKind::FileContainingSymbol(
                            String::from_utf8_lossy(slice).into_owned(),
                        );
                    }
                    7 => {
                        kind = ReflectionRequestKind::ListServices(
                            String::from_utf8_lossy(slice).into_owned(),
                        );
                    }
                    _ => {}
                }
            }
            1 => {
                if pos.saturating_add(8) > bytes.len() {
                    return Err(GrpcStatus::invalid_argument(
                        "truncated 64-bit protobuf field",
                    ));
                }
                pos += 8;
            }
            5 => {
                if pos.saturating_add(4) > bytes.len() {
                    return Err(GrpcStatus::invalid_argument(
                        "truncated 32-bit protobuf field",
                    ));
                }
                pos += 4;
            }
            _ => {
                return Err(GrpcStatus::invalid_argument(
                    "unsupported protobuf wire type in reflection request",
                ));
            }
        }
    }

    Ok(ReflectionRequest { host, kind })
}

/// Encodes a standard Protobuf `ServerReflectionRequest` requesting `list_services` (field 7).
pub fn encode_reflection_list_services_request() -> Bytes {
    let mut out = Vec::new();
    write_length_delimited(&mut out, 7, b"");
    Bytes::from(out)
}

/// Encodes a standard Protobuf `ServerReflectionResponse` containing `list_services_response`
/// (field 6).
pub fn encode_reflection_list_services_response(
    host: &str,
    original_request: &[u8],
    service_names: &[String],
) -> Bytes {
    let mut list_msg = Vec::new();
    for name in service_names {
        let mut svc = Vec::new();
        write_length_delimited(&mut svc, 1, name.as_bytes());
        write_length_delimited(&mut list_msg, 1, &svc);
    }

    let mut resp = Vec::new();
    if !host.is_empty() {
        write_length_delimited(&mut resp, 1, host.as_bytes());
    }
    if !original_request.is_empty() {
        write_length_delimited(&mut resp, 2, original_request);
    }
    write_length_delimited(&mut resp, 6, &list_msg);
    Bytes::from(resp)
}

/// Encodes a standard Protobuf `ServerReflectionResponse` containing `file_descriptor_response`
/// (field 4).
pub fn encode_reflection_file_descriptors_response(
    host: &str,
    original_request: &[u8],
    descriptors: &[Bytes],
) -> Bytes {
    let mut fd_resp = Vec::new();
    for desc in descriptors {
        write_length_delimited(&mut fd_resp, 1, desc);
    }

    let mut resp = Vec::new();
    if !host.is_empty() {
        write_length_delimited(&mut resp, 1, host.as_bytes());
    }
    if !original_request.is_empty() {
        write_length_delimited(&mut resp, 2, original_request);
    }
    write_length_delimited(&mut resp, 4, &fd_resp);
    Bytes::from(resp)
}

/// Encodes a standard Protobuf `ServerReflectionResponse` containing `error_response` (field 7).
pub fn encode_reflection_error_response(
    host: &str,
    original_request: &[u8],
    code: GrpcCode,
    message: &str,
) -> Bytes {
    let mut err_msg = Vec::new();
    write_varint(&mut err_msg, 1 << 3);
    write_varint(&mut err_msg, u64::from(code.as_u8()));
    write_length_delimited(&mut err_msg, 2, message.as_bytes());

    let mut resp = Vec::new();
    if !host.is_empty() {
        write_length_delimited(&mut resp, 1, host.as_bytes());
    }
    if !original_request.is_empty() {
        write_length_delimited(&mut resp, 2, original_request);
    }
    write_length_delimited(&mut resp, 7, &err_msg);
    Bytes::from(resp)
}

/// Extracts service names from a Protobuf `ServerReflectionResponse` (`list_services_response`).
pub fn decode_reflection_list_services_response(bytes: &[u8]) -> Result<Vec<String>, GrpcStatus> {
    let mut pos = 0usize;
    let mut services = Vec::new();
    while pos < bytes.len() {
        let tag = read_varint(bytes, &mut pos)
            .ok_or_else(|| GrpcStatus::invalid_argument("truncated reflection response tag"))?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if wire_type == 2 {
            let len_u64 = read_varint(bytes, &mut pos)
                .ok_or_else(|| GrpcStatus::invalid_argument("truncated reflection response len"))?;
            let len = usize::try_from(len_u64)
                .map_err(|_| GrpcStatus::invalid_argument("reflection response out of bounds"))?;
            if pos.saturating_add(len) > bytes.len() {
                return Err(GrpcStatus::invalid_argument(
                    "reflection response out of bounds",
                ));
            }
            let slice = &bytes[pos..pos + len];
            pos += len;
            if field_num == 6 {
                let mut lpos = 0usize;
                while lpos < slice.len() {
                    let ltag = read_varint(slice, &mut lpos)
                        .ok_or_else(|| GrpcStatus::invalid_argument("truncated service tag"))?;
                    let lwire = (ltag & 0x07) as u8;
                    if lwire == 2 {
                        let llen_u64 = read_varint(slice, &mut lpos)
                            .ok_or_else(|| GrpcStatus::invalid_argument("truncated service len"))?;
                        let llen = usize::try_from(llen_u64).map_err(|_| {
                            GrpcStatus::invalid_argument("service entry out of bounds")
                        })?;
                        if lpos.saturating_add(llen) > slice.len() {
                            return Err(GrpcStatus::invalid_argument(
                                "service entry out of bounds",
                            ));
                        }
                        let svc_slice = &slice[lpos..lpos + llen];
                        lpos += llen;
                        if (ltag >> 3) == 1 {
                            let mut spos = 0usize;
                            while spos < svc_slice.len() {
                                let stag = read_varint(svc_slice, &mut spos).ok_or_else(|| {
                                    GrpcStatus::invalid_argument("truncated name tag")
                                })?;
                                let swire = (stag & 0x07) as u8;
                                if swire == 2 {
                                    let slen_u64 =
                                        read_varint(svc_slice, &mut spos).ok_or_else(|| {
                                            GrpcStatus::invalid_argument("truncated name len")
                                        })?;
                                    let slen = usize::try_from(slen_u64).map_err(|_| {
                                        GrpcStatus::invalid_argument("service name out of bounds")
                                    })?;
                                    if spos.saturating_add(slen) > svc_slice.len() {
                                        return Err(GrpcStatus::invalid_argument(
                                            "service name out of bounds",
                                        ));
                                    }
                                    if (stag >> 3) == 1 {
                                        services.push(
                                            String::from_utf8_lossy(
                                                &svc_slice[spos..spos + slen],
                                            )
                                            .into_owned(),
                                        );
                                    }
                                    spos += slen;
                                } else if skip_protobuf_field(svc_slice, &mut spos, swire).is_none()
                                {
                                    break;
                                }
                            }
                        }
                    } else if skip_protobuf_field(slice, &mut lpos, lwire).is_none() {
                        break;
                    }
                }
            }
        } else if skip_protobuf_field(bytes, &mut pos, wire_type).is_none() {
            break;
        }
    }
    Ok(services)
}

/// Pure sans-IO handler turning a raw serialized `ServerReflectionRequest` into its matching
/// serialized `ServerReflectionResponse` using `service_names` and `descriptors`.
pub fn handle_reflection_request(
    raw_request: &[u8],
    service_names: &[String],
    descriptors: &[IndexedDescriptor],
) -> Bytes {
    let parsed = match decode_reflection_request(raw_request) {
        Ok(p) => p,
        Err(err) => {
            return encode_reflection_error_response(
                "",
                raw_request,
                GrpcCode::InvalidArgument,
                &err.message,
            );
        }
    };
    match parsed.kind {
        ReflectionRequestKind::ListServices(_) => {
            encode_reflection_list_services_response(&parsed.host, raw_request, service_names)
        }
        ReflectionRequestKind::FileByFilename(ref fname) => {
            let matched: Vec<Bytes> = descriptors
                .iter()
                .filter(|d| d.filename() == Some(fname.as_str()))
                .map(|d| d.raw().clone())
                .collect();
            if matched.is_empty() {
                encode_reflection_error_response(
                    &parsed.host,
                    raw_request,
                    GrpcCode::NotFound,
                    &format!("File not found: {fname}"),
                )
            } else {
                encode_reflection_file_descriptors_response(&parsed.host, raw_request, &matched)
            }
        }
        ReflectionRequestKind::FileContainingSymbol(ref sym) => {
            let matched: Vec<Bytes> = descriptors
                .iter()
                .filter(|d| d.contains_symbol(sym))
                .map(|d| d.raw().clone())
                .collect();
            if matched.is_empty() {
                encode_reflection_error_response(
                    &parsed.host,
                    raw_request,
                    GrpcCode::NotFound,
                    &format!("Symbol not found: {sym}"),
                )
            } else {
                encode_reflection_file_descriptors_response(&parsed.host, raw_request, &matched)
            }
        }
        ReflectionRequestKind::Unsupported => encode_reflection_error_response(
            &parsed.host,
            raw_request,
            GrpcCode::Unimplemented,
            "unsupported reflection request variant",
        ),
    }
}
