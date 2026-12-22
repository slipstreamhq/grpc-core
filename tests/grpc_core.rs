//! Comprehensive status, metadata, framing, codec, gRPC-Web, Server Reflection,
//! and hostile-fuzz verification tests for `grpc-protocol` (runs under both
//! `--no-default-features` and `--all-features`).

use core::time::Duration;

use bytes::Bytes;
use grpc_protocol::{
    BytesGrpcCodec, GRPC_ACCEPT_ENCODING_HEADER, GRPC_ENCODING_HEADER, GRPC_MESSAGE_HEADER,
    GRPC_STATUS_DETAILS_BIN_HEADER, GRPC_STATUS_HEADER, GRPC_WEB_PROTO_CONTENT_TYPE,
    GRPC_WEB_TEXT_PROTO_CONTENT_TYPE, GrpcCode, GrpcCodec, GrpcFrameDecoder, GrpcResponse,
    GrpcStatus, GrpcWebMediaType, GrpcWebTextEncoder, IndexedDescriptor, MetadataError,
    MetadataMap, ReflectionRequestKind, decode_grpc_message, decode_grpc_single_frame,
    decode_grpc_web_text_body, decode_grpc_web_trailers, decode_reflection_list_services_response,
    decode_reflection_request, encode_grpc_frame, encode_grpc_message, encode_grpc_web_trailers,
    encode_reflection_list_services_request, format_grpc_timeout, grpc_code_from_http_status,
    handle_reflection_request, is_grpc_content_type, parse_grpc_content_type_subtype,
    parse_grpc_timeout, parse_grpc_web_content_type, resolve_final_grpc_status_metadata,
    validate_grpc_content_type_metadata, validate_grpc_encoding_metadata,
};

#[test]
fn canonical_codes_metadata_status_trailers_percent_encoding_and_timeouts() {
    for raw in 0u8..=16u8 {
        let code = GrpcCode::from_u8(raw);
        assert_eq!(code.as_u8(), raw);
        assert_eq!(GrpcCode::from_str_code(code.as_header_str()), code);
    }
    assert_eq!(GrpcCode::from_u8(99), GrpcCode::Unknown);
    assert_eq!(GrpcCode::from_str_code("not-a-code"), GrpcCode::Unknown);

    let msg = "bad 100% UTF-8 \u{1F680}\nline2";
    let enc = encode_grpc_message(msg);
    assert!(!enc.contains('\n'));
    assert!(enc.contains("%25"));
    assert_eq!(decode_grpc_message(&enc), msg);
    assert_eq!(decode_grpc_message("broken%ZZ%2"), "broken%ZZ%2");

    let mut custom_hdrs = MetadataMap::new();
    custom_hdrs.append("X-Hdr", "a").unwrap();
    custom_hdrs.append("x-hdr", "b").unwrap();
    assert_eq!(custom_hdrs.get("x-hdr"), Some("a"));
    assert_eq!(custom_hdrs.get_all("X-HDR").collect::<Vec<_>>(), vec!["a", "b"]);
    assert_eq!(custom_hdrs.insert("", "x"), Err(MetadataError::InvalidName));
    assert_eq!(
        custom_hdrs.insert("bad\r\nname", "x"),
        Err(MetadataError::InvalidName)
    );
    assert_eq!(
        custom_hdrs.insert("x-ok", "bad\r\nval"),
        Err(MetadataError::InvalidValue)
    );
    assert_eq!(
        custom_hdrs.insert("x-ok", "nul\0val"),
        Err(MetadataError::InvalidValue)
    );

    let mut custom_trl = MetadataMap::new();
    custom_trl.append("x-trl", "v1").unwrap();

    let status = GrpcStatus::permission_denied(msg)
        .with_details(Bytes::from_static(b"\x08\x07\x12\x04nope"))
        .with_headers(custom_hdrs)
        .with_trailers(custom_trl);
    assert_eq!(status.headers().get_all("x-hdr").count(), 2);
    assert_eq!(status.trailers().get("x-trl"), Some("v1"));

    let trailers = status.to_trailers();
    assert_eq!(trailers.get(GRPC_STATUS_HEADER), Some("7"));
    assert!(trailers.get(GRPC_MESSAGE_HEADER).is_some());
    assert!(trailers.get(GRPC_STATUS_DETAILS_BIN_HEADER).is_some());

    let parsed = GrpcStatus::from_metadata(&trailers).expect("parse status");
    assert_eq!(parsed.code, GrpcCode::PermissionDenied);
    assert_eq!(parsed.message, msg);
    assert_eq!(
        parsed.details().map(Bytes::as_ref),
        Some(b"\x08\x07\x12\x04nope".as_slice())
    );

    let (init_h, merged_t) = status.into_headers_and_trailers();
    assert_eq!(init_h.get_all("x-hdr").count(), 2);
    assert_eq!(merged_t.get("x-trl"), Some("v1"));
    assert_eq!(merged_t.get(GRPC_STATUS_HEADER), Some("7"));

    let mut dst = MetadataMap::new();
    dst.append_map(init_h);
    assert_eq!(dst.get_all("x-hdr").count(), 2);
    assert!(dst.remove("x-hdr"));
    assert!(dst.is_empty());

    assert_eq!(parse_grpc_timeout("2H"), Some(Duration::from_secs(7200)));
    assert_eq!(parse_grpc_timeout("3M"), Some(Duration::from_secs(180)));
    assert_eq!(parse_grpc_timeout("5S"), Some(Duration::from_secs(5)));
    assert_eq!(parse_grpc_timeout("250m"), Some(Duration::from_millis(250)));
    assert_eq!(parse_grpc_timeout("90u"), Some(Duration::from_micros(90)));
    assert_eq!(parse_grpc_timeout("15n"), Some(Duration::from_nanos(15)));
    assert_eq!(parse_grpc_timeout("123456789m"), None);
    assert_eq!(parse_grpc_timeout("m"), None);
    assert_eq!(parse_grpc_timeout("10X"), None);
    assert_eq!(format_grpc_timeout(Duration::from_millis(1500)), "1500m");
    assert_eq!(format_grpc_timeout(Duration::from_micros(42)), "42u");

    assert!(is_grpc_content_type("application/grpc"));
    assert!(is_grpc_content_type("application/grpc+proto; charset=utf-8"));
    assert!(!is_grpc_content_type("application/json"));
    assert_eq!(
        parse_grpc_content_type_subtype("application/grpc+json"),
        Some(String::from("json"))
    );

    let mut enc_hdrs = MetadataMap::new();
    enc_hdrs.insert(GRPC_ENCODING_HEADER, "identity").unwrap();
    assert!(validate_grpc_encoding_metadata(&enc_hdrs).is_ok());
    enc_hdrs.insert(GRPC_ENCODING_HEADER, "gzip").unwrap();
    let err = validate_grpc_encoding_metadata(&enc_hdrs).expect_err("reject gzip");
    assert_eq!(err.code, GrpcCode::Unimplemented);
    assert_eq!(err.headers().get(GRPC_ACCEPT_ENCODING_HEADER), Some("identity"));

    let resp = GrpcResponse::new(42u32)
        .with_headers(MetadataMap::new())
        .with_trailers(MetadataMap::new());
    assert_eq!(resp.payload, 42);
}

#[cfg(feature = "http")]
#[test]
fn http_header_map_lossless_bridge_and_validation() {
    use grpc_protocol::{
        append_header_map, decode_grpc_web_http_trailers, encode_grpc_web_http_trailers,
        validate_grpc_content_type_headers, validate_grpc_encoding,
    };
    use http::{HeaderMap, HeaderName, HeaderValue};

    let mut hdrs = HeaderMap::new();
    hdrs.append("x-dup", HeaderValue::from_static("first"));
    hdrs.append("x-dup", HeaderValue::from_static("second"));
    hdrs.insert(
        HeaderName::from_static(GRPC_STATUS_HEADER),
        HeaderValue::from_static("0"),
    );

    let meta = MetadataMap::from(&hdrs);
    assert_eq!(meta.get_all("x-dup").collect::<Vec<_>>(), vec!["first", "second"]);
    let back = HeaderMap::try_from(&meta).expect("convert back to HeaderMap");
    assert_eq!(back.get_all("x-dup").iter().count(), 2);

    let status = GrpcStatus::from_headers(&hdrs).expect("parse from http::HeaderMap");
    assert_eq!(status.code, GrpcCode::Ok);
    let http_trl = status.to_http_trailers();
    assert_eq!(http_trl.get(GRPC_STATUS_HEADER).unwrap(), "0");

    let mut dst = HeaderMap::new();
    append_header_map(&mut dst, back);
    assert_eq!(dst.get_all("x-dup").iter().count(), 2);

    let mut ct = HeaderMap::new();
    ct.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc+proto"),
    );
    assert_eq!(
        validate_grpc_content_type_headers(&ct, &BytesGrpcCodec).unwrap(),
        "proto"
    );

    let mut enc = HeaderMap::new();
    enc.insert(
        HeaderName::from_static(GRPC_ENCODING_HEADER),
        HeaderValue::from_static("deflate"),
    );
    assert_eq!(
        validate_grpc_encoding(&enc).unwrap_err().code,
        GrpcCode::Unimplemented
    );

    let web_frame = encode_grpc_web_http_trailers(&hdrs);
    let decoded_http = decode_grpc_web_http_trailers(&web_frame).unwrap();
    assert_eq!(decoded_http.get_all("x-dup").iter().count(), 2);
}

#[test]
fn framing_streaming_decoder_and_codecs() {
    let f1 = encode_grpc_frame(b"hello", 64).expect("encode f1");
    let f2 = encode_grpc_frame(b"world!", 64).expect("encode f2");
    assert_eq!(decode_grpc_single_frame(&f1, 64).unwrap(), b"hello");

    assert_eq!(
        decode_grpc_single_frame(&[], 64).unwrap_err().code,
        GrpcCode::Unimplemented
    );
    assert_eq!(
        decode_grpc_single_frame(&[0, 0, 0], 64).unwrap_err().code,
        GrpcCode::Internal
    );
    assert_eq!(
        decode_grpc_single_frame(&[1, 0, 0, 0, 0], 64)
            .unwrap_err()
            .code,
        GrpcCode::Internal
    );
    assert_eq!(
        decode_grpc_single_frame(&[0, 0, 0, 0, 100], 64)
            .unwrap_err()
            .code,
        GrpcCode::ResourceExhausted
    );
    let mut combined = Vec::new();
    combined.extend_from_slice(&f1);
    combined.extend_from_slice(&f2);
    assert_eq!(
        decode_grpc_single_frame(&combined, 64).unwrap_err().code,
        GrpcCode::Unimplemented
    );

    let mut dec = GrpcFrameDecoder::new(64);
    let mut decoded = Vec::new();
    for chunk in combined.chunks(2) {
        assert!(dec.max_chunk_to_push() >= 1);
        dec.push_bytes(chunk).expect("push");
        while let Some(frame) = dec.next_frame().expect("next") {
            decoded.push(frame);
        }
    }
    dec.finish().expect("clean eof");
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].as_ref(), b"hello");
    assert_eq!(decoded[1].as_ref(), b"world!");

    let mut raw_buf = Vec::new();
    BytesGrpcCodec
        .encode(&b"raw".to_vec(), &mut raw_buf)
        .expect("bytes encode");
    assert_eq!(BytesGrpcCodec.decode(&raw_buf).unwrap(), b"raw");

    let mut ct_hdrs = MetadataMap::new();
    ct_hdrs.insert("content-type", "application/grpc+proto").unwrap();
    assert_eq!(
        validate_grpc_content_type_metadata(&ct_hdrs, &BytesGrpcCodec).unwrap(),
        "proto"
    );
}

#[cfg(feature = "json")]
#[test]
fn json_codec_and_subtype_validation() {
    use std::collections::BTreeMap;

    use grpc_protocol::JsonGrpcCodec;

    let mut m = BTreeMap::new();
    m.insert(String::from("k"), String::from("v"));
    let mut buf = Vec::new();
    JsonGrpcCodec.encode(&m, &mut buf).expect("json encode");
    let back: BTreeMap<String, String> = JsonGrpcCodec.decode(&buf).expect("json decode");
    assert_eq!(back, m);

    let mut ct = MetadataMap::new();
    ct.insert("content-type", "application/grpc+proto").unwrap();
    assert!(
        validate_grpc_content_type_metadata::<BTreeMap<String, String>, _>(&ct, &JsonGrpcCodec)
            .is_err()
    );
    ct.insert("content-type", "application/grpc+json").unwrap();
    assert_eq!(
        validate_grpc_content_type_metadata::<BTreeMap<String, String>, _>(&ct, &JsonGrpcCodec)
            .unwrap(),
        "json"
    );
}

#[cfg(feature = "prost")]
#[test]
fn prost_codec_and_subtype_validation() {
    use grpc_protocol::ProstGrpcCodec;

    #[derive(Clone, PartialEq, prost::Message)]
    struct Ping {
        #[prost(string, tag = "1")]
        text: String,
    }

    let msg = Ping {
        text: String::from("pong"),
    };
    let mut buf = Vec::new();
    ProstGrpcCodec.encode(&msg, &mut buf).expect("prost encode");
    let back: Ping = ProstGrpcCodec.decode(&buf).expect("prost decode");
    assert_eq!(back, msg);

    let mut ct = MetadataMap::new();
    ct.insert("content-type", "application/grpc+json").unwrap();
    assert!(validate_grpc_content_type_metadata::<Ping, _>(&ct, &ProstGrpcCodec).is_err());
    ct.insert("content-type", "application/grpc+proto").unwrap();
    assert_eq!(
        validate_grpc_content_type_metadata::<Ping, _>(&ct, &ProstGrpcCodec).unwrap(),
        "proto"
    );
}

fn push_ld(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    let mut tag = u64::from((field << 3) | 2);
    loop {
        let mut b = (tag & 0x7F) as u8;
        tag >>= 7;
        if tag != 0 {
            b |= 0x80;
        }
        out.push(b);
        if tag == 0 {
            break;
        }
    }
    let mut len = data.len() as u64;
    loop {
        let mut b = (len & 0x7F) as u8;
        len >>= 7;
        if len != 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
}

#[test]
fn grpc_web_trailers_and_reflection_descriptor_indexing() {
    assert_eq!(
        parse_grpc_web_content_type(GRPC_WEB_PROTO_CONTENT_TYPE),
        Some(GrpcWebMediaType {
            is_text: false,
            subtype: String::from("proto"),
        })
    );
    assert_eq!(
        parse_grpc_web_content_type(GRPC_WEB_TEXT_PROTO_CONTENT_TYPE),
        Some(GrpcWebMediaType {
            is_text: true,
            subtype: String::from("proto"),
        })
    );
    assert_eq!(parse_grpc_web_content_type("application/grpc"), None);

    let mut trailers = MetadataMap::new();
    trailers.insert(GRPC_STATUS_HEADER, "0").unwrap();
    trailers.append("x-meta", "one").unwrap();
    trailers.append("x-meta", "two").unwrap();
    let frame = encode_grpc_web_trailers(&trailers);
    let back = decode_grpc_web_trailers(&frame).expect("decode grpc-web trailers");
    assert_eq!(back.get(GRPC_STATUS_HEADER), Some("0"));
    assert_eq!(back.get_all("x-meta").collect::<Vec<_>>(), vec!["one", "two"]);

    let mut method = Vec::new();
    push_ld(&mut method, 1, b"Echo");
    let mut svc = Vec::new();
    push_ld(&mut svc, 1, b"EchoService");
    push_ld(&mut svc, 2, &method);
    let mut nested = Vec::new();
    push_ld(&mut nested, 1, b"Inner");
    let mut msg = Vec::new();
    push_ld(&mut msg, 1, b"EchoReq");
    push_ld(&mut msg, 3, &nested);
    let mut fdp = Vec::new();
    push_ld(&mut fdp, 1, b"echo.proto");
    push_ld(&mut fdp, 2, b"demo.v1");
    push_ld(&mut fdp, 4, &msg);
    push_ld(&mut fdp, 6, &svc);

    let indexed = IndexedDescriptor::from_file_descriptor_proto(Bytes::from(fdp));
    assert_eq!(indexed.filename(), Some("echo.proto"));
    assert!(indexed.contains_symbol("demo.v1.EchoReq"));
    assert!(indexed.contains_symbol(".demo.v1.EchoReq.Inner"));
    assert!(indexed.contains_symbol("demo.v1.EchoService"));
    assert!(indexed.contains_symbol("demo.v1.EchoService.Echo"));

    let services = vec![String::from("demo.v1.EchoService")];
    let list_req = encode_reflection_list_services_request();
    assert!(matches!(
        decode_reflection_request(&list_req).unwrap().kind,
        ReflectionRequestKind::ListServices(_)
    ));
    let list_resp = handle_reflection_request(&list_req, &services, core::slice::from_ref(&indexed));
    assert_eq!(
        decode_reflection_list_services_response(&list_resp).unwrap(),
        services
    );

    let mut by_sym_req = Vec::new();
    push_ld(&mut by_sym_req, 4, b".demo.v1.EchoService.Echo");
    let sym_resp = handle_reflection_request(&by_sym_req, &services, &[indexed]);
    assert!(
        sym_resp
            .windows(b"echo.proto".len())
            .any(|w| w == b"echo.proto")
    );
}

#[test]
fn hostile_fuzz_all_grpc_parsers_and_metadata_never_panic() {
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_u8 = || -> u8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    for _ in 0..10_000 {
        let len = (next_u8() as usize) % 64;
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            raw.push(next_u8());
        }
        let _ = decode_grpc_single_frame(&raw, 128);
        let mut dec = GrpcFrameDecoder::new(128);
        let _ = dec.push_bytes(&raw);
        let _ = dec.next_frame();
        let _ = dec.finish();
        let _ = decode_grpc_web_trailers(&raw);
        let _ = decode_reflection_request(&raw);
        let _ = decode_reflection_list_services_response(&raw);
        let _ = IndexedDescriptor::from_file_descriptor_proto(Bytes::from(raw.clone()));
        let s = String::from_utf8_lossy(&raw);
        let _ = decode_grpc_message(&s);
        let _ = parse_grpc_timeout(&s);
        let mut m = MetadataMap::new();
        let _ = m.append(&s, &s);
        let _ = decode_grpc_web_text_body(&raw);
    }
}

#[test]
fn resolve_final_grpc_status_precedence_and_grpc_web_text_streaming_encoder() {
    let mut hdrs = MetadataMap::new();
    let mut trls = MetadataMap::new();
    // HTTP 200 without grpc-status -> INTERNAL
    assert_eq!(
        resolve_final_grpc_status_metadata(200, &hdrs, &trls).code,
        GrpcCode::Internal
    );
    // HTTP 503 -> UNAVAILABLE, 401 -> UNAUTHENTICATED, 404 -> UNIMPLEMENTED
    assert_eq!(grpc_code_from_http_status(503), GrpcCode::Unavailable);
    assert_eq!(grpc_code_from_http_status(401), GrpcCode::Unauthenticated);
    assert_eq!(grpc_code_from_http_status(404), GrpcCode::Unimplemented);
    assert_eq!(
        resolve_final_grpc_status_metadata(403, &hdrs, &trls).code,
        GrpcCode::PermissionDenied
    );
    // Trailers-only status in headers wins over HTTP status
    hdrs.append(GRPC_STATUS_HEADER, "5").unwrap();
    assert_eq!(
        resolve_final_grpc_status_metadata(200, &hdrs, &trls).code,
        GrpcCode::NotFound
    );
    // Explicit trailer overrides header
    trls.append(GRPC_STATUS_HEADER, "0").unwrap();
    assert_eq!(
        resolve_final_grpc_status_metadata(200, &hdrs, &trls).code,
        GrpcCode::Ok
    );

    // 3-byte aligned streaming gRPC-Web text base64 encoder never inserts mid-stream padding
    let mut enc = GrpcWebTextEncoder::new();
    let mut streamed = Vec::new();
    let part1 = b"A";
    let part2 = b"BCDE";
    let trailer = encode_grpc_web_trailers(&trls);
    assert!(enc.push(part1).is_none());
    let c1 = enc.push(part2).expect("3-byte aligned chunk");
    assert!(!c1.contains(&b'='));
    streamed.extend_from_slice(&c1);
    let c2 = enc.finish(&trailer);
    streamed.extend_from_slice(&c2);

    let decoded = decode_grpc_web_text_body(&streamed).expect("valid combined base64");
    let mut expected = Vec::new();
    expected.extend_from_slice(part1);
    expected.extend_from_slice(part2);
    expected.extend_from_slice(&trailer);
    assert_eq!(decoded.as_ref(), expected.as_slice());

    // Invalid base64 is rejected cleanly
    assert_eq!(
        decode_grpc_web_text_body(b"!!!not-base64!!!").unwrap_err().code,
        GrpcCode::InvalidArgument
    );
}
