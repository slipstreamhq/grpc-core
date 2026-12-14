//! Comprehensive status, framing, codec, gRPC-Web, Server Reflection, and hostile-fuzz
//! verification tests for `grpc-protocol`.

use core::time::Duration;

use bytes::Bytes;
use grpc_protocol::{
    BytesGrpcCodec, GRPC_ACCEPT_ENCODING_HEADER, GRPC_ENCODING_HEADER, GRPC_MESSAGE_HEADER,
    GRPC_STATUS_DETAILS_BIN_HEADER, GRPC_STATUS_HEADER, GRPC_WEB_PROTO_CONTENT_TYPE,
    GRPC_WEB_TEXT_PROTO_CONTENT_TYPE, GrpcCode, GrpcCodec, GrpcFrameDecoder, GrpcResponse,
    GrpcStatus, GrpcWebMediaType, IndexedDescriptor, ReflectionRequestKind, append_header_map,
    decode_grpc_message, decode_grpc_single_frame, decode_grpc_web_trailers,
    decode_reflection_list_services_response, decode_reflection_request, encode_grpc_frame,
    encode_grpc_message, encode_grpc_web_trailers, encode_reflection_list_services_request,
    format_grpc_timeout, handle_reflection_request, is_grpc_content_type,
    parse_grpc_content_type_subtype, parse_grpc_timeout, parse_grpc_web_content_type,
    validate_grpc_content_type_headers, validate_grpc_encoding,
};
use http::{HeaderMap, HeaderName, HeaderValue};

#[test]
fn canonical_codes_status_trailers_percent_encoding_and_timeouts() {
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

    let mut custom_hdrs = HeaderMap::new();
    custom_hdrs.append("x-hdr", HeaderValue::from_static("a"));
    custom_hdrs.append("x-hdr", HeaderValue::from_static("b"));
    let mut custom_trl = HeaderMap::new();
    custom_trl.append("x-trl", HeaderValue::from_static("v1"));

    let status = GrpcStatus::permission_denied(msg)
        .with_details(Bytes::from_static(b"\x08\x07\x12\x04nope"))
        .with_headers(custom_hdrs)
        .with_trailers(custom_trl);
    assert_eq!(status.headers().get_all("x-hdr").iter().count(), 2);
    assert_eq!(status.trailers().get("x-trl").unwrap(), "v1");

    let trailers = status.to_trailers();
    assert_eq!(trailers.get(GRPC_STATUS_HEADER).unwrap(), "7");
    assert!(trailers.get(GRPC_MESSAGE_HEADER).is_some());
    assert!(trailers.get(GRPC_STATUS_DETAILS_BIN_HEADER).is_some());

    let parsed = GrpcStatus::from_headers(&trailers).expect("parse status");
    assert_eq!(parsed.code, GrpcCode::PermissionDenied);
    assert_eq!(parsed.message, msg);
    assert_eq!(
        parsed.details().map(Bytes::as_ref),
        Some(b"\x08\x07\x12\x04nope".as_slice())
    );

    let (init_h, merged_t) = status.into_headers_and_trailers();
    assert_eq!(init_h.get_all("x-hdr").iter().count(), 2);
    assert_eq!(merged_t.get("x-trl").unwrap(), "v1");
    assert_eq!(merged_t.get(GRPC_STATUS_HEADER).unwrap(), "7");

    let mut dst = HeaderMap::new();
    append_header_map(&mut dst, init_h);
    assert_eq!(dst.get_all("x-hdr").iter().count(), 2);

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

    let mut enc_hdrs = HeaderMap::new();
    enc_hdrs.insert(
        HeaderName::from_static(GRPC_ENCODING_HEADER),
        HeaderValue::from_static("identity"),
    );
    assert!(validate_grpc_encoding(&enc_hdrs).is_ok());
    enc_hdrs.insert(
        HeaderName::from_static(GRPC_ENCODING_HEADER),
        HeaderValue::from_static("gzip"),
    );
    let err = validate_grpc_encoding(&enc_hdrs).expect_err("reject gzip");
    assert_eq!(err.code, GrpcCode::Unimplemented);
    assert_eq!(
        err.headers().get(GRPC_ACCEPT_ENCODING_HEADER).unwrap(),
        "identity"
    );

    let resp = GrpcResponse::new(42u32)
        .with_headers(HeaderMap::new())
        .with_trailers(HeaderMap::new());
    assert_eq!(resp.payload, 42);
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

    let mut ct_hdrs = HeaderMap::new();
    ct_hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc+proto"),
    );
    assert_eq!(
        validate_grpc_content_type_headers(&ct_hdrs, &BytesGrpcCodec).unwrap(),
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

    let mut ct = HeaderMap::new();
    ct.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc+proto"),
    );
    assert!(validate_grpc_content_type_headers::<BTreeMap<String, String>, _>(&ct, &JsonGrpcCodec).is_err());
    ct.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc+json"),
    );
    assert_eq!(
        validate_grpc_content_type_headers::<BTreeMap<String, String>, _>(&ct, &JsonGrpcCodec)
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

    let mut ct = HeaderMap::new();
    ct.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc+json"),
    );
    assert!(validate_grpc_content_type_headers::<Ping, _>(&ct, &ProstGrpcCodec).is_err());
    ct.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc+proto"),
    );
    assert_eq!(
        validate_grpc_content_type_headers::<Ping, _>(&ct, &ProstGrpcCodec).unwrap(),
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

    let mut trailers = HeaderMap::new();
    trailers.insert(
        HeaderName::from_static(GRPC_STATUS_HEADER),
        HeaderValue::from_static("0"),
    );
    trailers.append("x-meta", HeaderValue::from_static("one"));
    trailers.append("x-meta", HeaderValue::from_static("two"));
    let frame = encode_grpc_web_trailers(&trailers);
    let back = decode_grpc_web_trailers(&frame).expect("decode grpc-web trailers");
    assert_eq!(back.get(GRPC_STATUS_HEADER).unwrap(), "0");
    assert_eq!(back.get_all("x-meta").iter().count(), 2);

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
fn hostile_fuzz_all_grpc_parsers_never_panic() {
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_u8 = || -> u8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    for _ in 0..5_000 {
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
    }
}
