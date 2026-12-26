//! Known-answer and round-trip tests for the transport-and-resolver wire logic
//! the kernel runs: UDP, DNS (with name compression), TCP, and HTTP parsing, and
//! the Internet checksum. These exercise the exact `kernel/src/proto.rs` source.

use aurora_logic::proto::transport::{Action, Receiver, Sender};
use aurora_logic::proto::{
    self, build_dns_query, build_tcp, build_udp, decode_chunked_in_place, http_content_length,
    http_header_value, ipv4_checksum, is_chunked_transfer, parse_dns_response, parse_http_response,
    parse_http_url, parse_tcp, parse_udp, resolve_http_location, transport_checksum,
    validate_http_headers, DnsResult, HTTP_HOST_MAX, HTTP_REQUEST_TARGET_MAX,
};

#[test]
fn ipv4_header_checksum_known_answer() {
    // The classic worked example: a 20-byte IPv4 header with the checksum field
    // zeroed must yield 0xb1e6.
    let hdr: [u8; 20] = [
        0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xac, 0x10, 0x0a,
        0x63, 0xac, 0x10, 0x0a, 0x0c,
    ];
    assert_eq!(ipv4_checksum(&hdr), 0xb1e6);
}

#[test]
fn udp_build_parse_and_checksum_verifies() {
    let src = [10, 0, 2, 15];
    let dst = [10, 0, 2, 3];
    let payload = b"hello udp";
    let mut out = [0u8; 64];
    let n = build_udp(src, dst, 0xC001, 53, payload, &mut out).unwrap();
    assert_eq!(n, 8 + payload.len());

    let (sp, dp, off, plen) = parse_udp(&out[..n]).unwrap();
    assert_eq!(sp, 0xC001);
    assert_eq!(dp, 53);
    assert_eq!(plen, payload.len());
    assert_eq!(&out[off..off + plen], payload);

    // Verifying the checksum over the datagram that already carries it yields 0
    // (or 0xffff, the UDP all-ones convention).
    let v = transport_checksum(src, dst, proto::IP_PROTO_UDP, &out[..n]);
    assert!(
        v == 0 || v == 0xffff,
        "udp checksum did not verify: {v:#06x}"
    );
}

#[test]
fn dns_query_encoding_is_correct() {
    let mut out = [0u8; 512];
    let n = build_dns_query(0x1234, "example.com", &mut out).unwrap();
    // Header: id, flags(RD), qd=1, others 0.
    assert_eq!(&out[0..2], &[0x12, 0x34]);
    assert_eq!(&out[2..4], &[0x01, 0x00]);
    assert_eq!(&out[4..6], &[0x00, 0x01]);
    // Question labels: 7 example 3 com 0, then qtype=1 qclass=1.
    let q = b"\x07example\x03com\x00\x00\x01\x00\x01";
    assert_eq!(&out[12..n], q);
    // Empty labels are not silently collapsed by the encoder.
    assert!(build_dns_query(0x1234, "a..b", &mut out).is_none());
    assert!(build_dns_query(0x1234, "", &mut out).is_none());
}

#[test]
fn dns_response_with_compression_pointer_parses() {
    // Response for example.com -> 93.184.216.34, answer name is a compression
    // pointer (0xC00C) back to the question name at offset 12.
    let msg: Vec<u8> = vec![
        0x12, 0x34, // id
        0x81, 0x80, // flags: response, RD, RA
        0x00, 0x01, // qdcount
        0x00, 0x01, // ancount
        0x00, 0x00, // nscount
        0x00, 0x00, // arcount
        // question: example.com A IN
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01, // answer
        0xc0, 0x0c, // name pointer -> offset 12
        0x00, 0x01, // type A
        0x00, 0x01, // class IN
        0x00, 0x00, 0x01, 0x00, // ttl
        0x00, 0x04, // rdlength
        93, 184, 216, 34, // rdata
    ];
    assert_eq!(
        parse_dns_response(&msg, 0x1234, "example.com"),
        DnsResult::Ipv4([93, 184, 216, 34])
    );
    // A wrong transaction id is rejected.
    assert_eq!(parse_dns_response(&msg, 0x0001, "example.com"), DnsResult::Invalid);
}

#[test]
fn dns_response_cname_then_a_record() {
    // First answer is a CNAME (type 5), second is the A record. The parser must
    // skip the CNAME and its rdata (which itself contains a compressed name).
    let msg: Vec<u8> = vec![
        0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // header
        0x03, b'w', b'w', b'w', 0x03, b'a', b'b', b'c', 0x00, 0x00, 0x01, 0x00,
        0x01, // question www.abc A IN
        0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x02, 0xc0,
        0x10, // answer1 CNAME rdlen=2 -> pointer 0xC010
        0xc0, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x04, 1, 2, 3,
        4, // answer2 A owner = the CNAME target "abc" -> 1.2.3.4
    ];
    assert_eq!(
        parse_dns_response(&msg, 0xabcd, "www.abc"),
        DnsResult::Ipv4([1, 2, 3, 4])
    );
}

#[test]
fn dns_response_question_must_match() {
    let mut msg: Vec<u8> = Vec::new();
    msg.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    msg.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    assert_eq!(parse_dns_response(&msg, 0x1234, "example.com"), DnsResult::Ipv4([93, 184, 216, 34]));
    assert_eq!(parse_dns_response(&msg, 0x1234, "EXAMPLE.COM"), DnsResult::Ipv4([93, 184, 216, 34]));
    assert_eq!(parse_dns_response(&msg, 0x1234, "example.org"), DnsResult::Invalid);
    // The answer owner must match the question (not just have an A/IN record).
    let mut bad_owner = msg.clone();
    let ans_off = 12 + 17; // header + example.com question wire
    bad_owner[ans_off] = 0xc0;
    bad_owner[ans_off + 1] = 0x14; // pointer to "com", not example.com
    assert_eq!(parse_dns_response(&bad_owner, 0x1234, "example.com"), DnsResult::Invalid);
    // A QTYPE/QCLASS mismatch is not the A/IN question that was sent.
    let mut bad = msg.clone();
    bad[26] = 0; // QTYPE 0 instead of A
    assert_eq!(parse_dns_response(&bad, 0x1234, "example.com"), DnsResult::Invalid);
    let mut bad_qd = msg.clone();
    bad_qd[5] = 0; // qdcount 0
    assert_eq!(parse_dns_response(&bad_qd, 0x1234, "example.com"), DnsResult::Invalid);
    // Bounds: a truncated question label must not read past the message. This
    // is the fuzz-found input: length 13, qdcount 1, label says four bytes.
    let truncated: [u8; 13] = [0xab, 0xcd, 0x81, 0x80, 0, 1, 1, 2, 3, 4, 2, 3, 4];
    assert_eq!(parse_dns_response(&truncated, 0xabcd, "example.com"), DnsResult::Invalid);
    // A label that fits before the dot but overruns `want_name` after it.
    let mut overlong = msg.clone();
    overlong[20] = 4; // turn "com" label length 3 into an overlong label
    assert_eq!(parse_dns_response(&overlong, 0x1234, "example.com"), DnsResult::Invalid);
}

#[test]
fn tcp_build_parse_and_checksum_verifies() {
    let src = [10, 0, 2, 15];
    let dst = [10, 0, 2, 2];
    let payload = b"GET / HTTP/1.0\r\n\r\n";
    let mut out = [0u8; 128];
    let flags = proto::TCP_PSH | proto::TCP_ACK;
    let n = build_tcp(
        src,
        dst,
        0xC123,
        80,
        0x1111_2222,
        0x3333_4444,
        flags,
        32768,
        payload,
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 20 + payload.len());

    let seg = parse_tcp(&out[..n]).unwrap();
    assert_eq!(seg.src_port, 0xC123);
    assert_eq!(seg.dst_port, 80);
    assert_eq!(seg.seq, 0x1111_2222);
    assert_eq!(seg.ack, 0x3333_4444);
    assert_eq!(seg.flags, flags);
    assert_eq!(seg.data_off, 20);
    assert_eq!(seg.data_len, payload.len());
    assert_eq!(&out[seg.data_off..seg.data_off + seg.data_len], payload);

    // A correct TCP checksum verifies to zero.
    assert_eq!(
        transport_checksum(src, dst, proto::IP_PROTO_TCP, &out[..n]),
        0
    );
}

#[test]
fn tcp_flag_decoding() {
    let mut out = [0u8; 32];
    let n = build_tcp(
        [1, 1, 1, 1],
        [2, 2, 2, 2],
        5,
        6,
        7,
        8,
        proto::TCP_SYN,
        1024,
        &[],
        &mut out,
    )
    .unwrap();
    let seg = parse_tcp(&out[..n]).unwrap();
    assert_eq!(seg.flags & proto::TCP_SYN, proto::TCP_SYN);
    assert_eq!(seg.flags & proto::TCP_ACK, 0);
    assert_eq!(seg.data_len, 0);
}

#[test]
fn http_response_parsing() {
    let resp = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nHELLO";
    let (status, body_off) = parse_http_response(resp).unwrap();
    assert_eq!(status, 200);
    assert_eq!(&resp[body_off..], b"HELLO");

    let r404 = b"HTTP/1.1 404 Not Found\r\n\r\nnope";
    let (s, off) = parse_http_response(r404).unwrap();
    assert_eq!(s, 404);
    assert_eq!(&r404[off..], b"nope");

    // Not HTTP at all.
    assert!(parse_http_response(b"garbage").is_none());

    // A missing status-line space cannot borrow one from a header or the body.
    for bad in [
        &b"HTTP/1.1\r\nContent-Length: 7\r\n\r\n 200 OK"[..],
        &b"HTTP/1.1 200OK\r\n\r\n"[..],
        &b"HTTP/1.0\r\n\r\n200 OK"[..],
    ] {
        assert!(parse_http_response(bad).is_none());
    }
    // A bare CR in the reason phrase is invalid.
    assert!(parse_http_response(b"HTTP/1.1 200 O\rK\r\n\r\n").is_none());
}

#[test]
fn http_location_header_lookup_is_case_insensitive_and_bounded() {
    let resp = b"HTTP/1.1 302 Found\r\nLocation:   /next  \r\nSet-Cookie: a=b\r\n\r\nbody";
    let (status, body_off) = parse_http_response(resp).unwrap();
    assert_eq!(status, 302);
    assert_eq!(
        http_header_value(resp, body_off, b"location"),
        Some(&b"/next"[..])
    );
    assert_eq!(
        http_header_value(resp, body_off, b"Set-Cookie"),
        Some(&b"a=b"[..])
    );
    assert_eq!(http_header_value(resp, body_off, b"missing"), None);
    // The body is never searched, and a folded continuation is not accepted.
    assert_eq!(
        http_header_value(b"HTTP/1.1 302 X\r\n\r\nLocation: /x", 20, b"location"),
        None
    );
    let folded = b"HTTP/1.1 302 X\r\nX-First: a\r\n /y\r\nLocation: /x\r\n\r\n";
    assert_eq!(
        http_header_value(folded, folded.len() - 2, b"location"),
        None
    );
}

#[test]
fn http_location_resolution_covers_absolute_and_relative_forms() {
    let base = "https://api.example.com:8443/a/b/page?x=1";
    assert_eq!(
        resolve_http_location(base, "https://other.example/x").as_deref(),
        Some("https://other.example/x")
    );
    assert_eq!(
        resolve_http_location(base, "//cdn.example/x").as_deref(),
        Some("https://cdn.example/x")
    );
    assert_eq!(
        resolve_http_location(base, "/root").as_deref(),
        Some("https://api.example.com:8443/root")
    );
    assert_eq!(
        resolve_http_location(base, "next").as_deref(),
        Some("https://api.example.com:8443/a/b/next")
    );
    assert_eq!(
        resolve_http_location(base, "?q=2").as_deref(),
        Some("https://api.example.com:8443/a/b/page?q=2")
    );
    assert!(resolve_http_location(base, "x y").is_none());
    assert!(resolve_http_location(base, "/x\r\nInjected: yes").is_none());
    assert!(resolve_http_location(base, "#fragment").is_none());
}

#[test]
fn malformed_response_headers_are_rejected_before_use() {
    let good = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test: 1\r\n\r\nbody";
    let off = parse_http_response(good).unwrap().1;
    assert!(validate_http_headers(good, off));
    // obs-fold
    let folded = b"HTTP/1.1 200 OK\r\nX-A: one\r\n two\r\n\r\nbody";
    let off = parse_http_response(folded).unwrap().1;
    assert!(!validate_http_headers(folded, off));
    // bare CR / NUL / bad field name / missing colon
    for bad in [
        &b"HTTP/1.1 200 OK\r\nX-A: one\rbad\r\n\r\nbody"[..],
        &b"HTTP/1.1 200 OK\r\nX-A: one\0two\r\n\r\nbody"[..],
        &b"HTTP/1.1 200 OK\r\nX A: one\r\n\r\nbody"[..],
        &b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\nbody"[..],
    ] {
        let off = parse_http_response(bad).unwrap().1;
        assert!(!validate_http_headers(bad, off));
    }
}

#[test]
fn content_length_with_transfer_encoding_is_rejected() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n";
    let off = parse_http_response(resp).unwrap().1;
    assert!(!validate_http_headers(resp, off));
    let chunked_only = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let off = parse_http_response(chunked_only).unwrap().1;
    assert!(validate_http_headers(chunked_only, off));
}

#[test]
fn content_length_is_parsed_and_invalid_values_are_rejected() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO";
    let off = parse_http_response(resp).unwrap().1;
    assert_eq!(http_content_length(resp, off), Some(Some(5)));
    assert_eq!(http_content_length(b"HTTP/1.1 200 OK\r\n\r\n", 19), None);
    for bad in [&b"12x"[..], b"", b"-1", b"9999999999999999999999"] {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: ";
        let mut resp = r.to_vec();
        resp.extend_from_slice(bad);
        resp.extend_from_slice(b"\r\n\r\n");
        let off = parse_http_response(&resp).unwrap().1;
        assert_eq!(http_content_length(&resp, off), Some(None));
    }
}

#[test]
fn lf_terminated_head_cannot_be_extended_by_crlfcrlf_in_the_body() {
    let resp = b"HTTP/1.1 302 Found\nContent-Length: 5\n\nhello\r\n\r\nLocation: http://evil.example/\r\n\r\n";
    let (status, off) = parse_http_response(resp).unwrap();
    assert_eq!(status, 302);
    assert_eq!(&resp[off..off + 5], b"hello");
    assert_eq!(http_header_value(resp, off, b"location"), None);
    assert_eq!(http_content_length(resp, off), Some(Some(5)));
}

#[test]
fn http_chunked_transfer_is_detected_and_decoded_in_place() {
    let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(parse_http_response(resp).unwrap().1, resp.len());
    assert!(is_chunked_transfer(resp, resp.len()));
    // Other codings are unsupported; comma lists and non-final chunked must fail.
    for bad in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked;x\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n"[..],
    ] {
        assert!(!is_chunked_transfer(bad, bad.len()));
        assert!(!validate_http_headers(bad, bad.len()));
    }
    let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO";
    assert!(!is_chunked_transfer(plain, plain.len() - 5));

    let mut body = b"5\r\nHELLO\r\n7;ext=ignored\r\n, WORLD\r\n0\r\nX-Test: yes\r\n\r\n".to_vec();
    assert_eq!(decode_chunked_in_place(&mut body), Some(12));
    assert_eq!(&body[..12], b"HELLO, WORLD");
}

#[test]
fn malformed_chunked_bodies_are_rejected() {
    for mut body in [
        b"5\r\nHELLO".to_vec(),
        b"5\r\nHELLOXX".to_vec(),
        b"Z\r\n".to_vec(),
        b"5\r\nHELLO\r\n0\r\n".to_vec(),
        b"5\r\nHELLO\r\n".to_vec(),
        b"ffffffffffffffffffffffffffffffff\r\n".to_vec(),
    ] {
        assert!(decode_chunked_in_place(&mut body).is_none());
    }
}

#[test]
fn http_url_policy_rejects_header_injection_and_bad_parts() {
    assert_eq!(
        parse_http_url("http://example.com/a?b"),
        Some((false, "example.com", 80, "/a?b"))
    );
    assert_eq!(
        parse_http_url("https://api.example.com:8443/x"),
        Some((true, "api.example.com", 8443, "/x"))
    );
    assert_eq!(parse_http_url("https://example.com"), Some((true, "example.com", 443, "/")));
    assert!(parse_http_url("http://example.com/a\r\nX-Injected: yes").is_none());
    assert!(parse_http_url("http://example.com\r\nX-Injected: yes/").is_none());
    assert!(parse_http_url("http://example.com/a b").is_none());
    assert!(parse_http_url("http://exa mple.com/").is_none());
    assert!(parse_http_url("http://example.com:0/").is_none());
    assert!(parse_http_url("http://-bad.example/").is_none());
    assert!(parse_http_url("http://example..com/").is_none());
    assert!(parse_http_url("http://example.com/#frag").is_none());
    assert!(parse_http_url("ftp://example.com/").is_none());
    assert!(proto::valid_http_host("example.com"));
    assert!(proto::valid_http_host("10.0.2.2"));
    assert!(!proto::valid_http_host("bad_host.example"));
    assert!(!proto::valid_http_host("-bad.example"));
    assert!(!proto::valid_http_host("a..b"));
    assert!(proto::valid_dns_name("example.com."));
    assert!(proto::valid_dns_name("_sip._tcp.example"));
    assert!(proto::valid_dns_name("example.com"));
    assert!(!proto::valid_dns_name("bad@name"));
    assert!(!proto::valid_dns_name("a..b"));

    let path = format!("/{}", "a".repeat(HTTP_REQUEST_TARGET_MAX - 1));
    assert!(parse_http_url(&format!("http://example.com{}", path)).is_some());
    assert!(parse_http_url(&format!("http://example.com{}a", path)).is_none());

    let max_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(61)
    );
    assert_eq!(max_host.len(), HTTP_HOST_MAX);
    assert!(parse_http_url(&format!("https://{}/", max_host)).is_some());
    let over_host = format!("{}.{}.{}.{}", "a".repeat(63), "a".repeat(63), "a".repeat(63), "a".repeat(62));
    assert!(parse_http_url(&format!("https://{}/", over_host)).is_none());
}

#[test]
fn tcp_lost_segment_and_lost_ack_deliver_exactly_once() {
    let mut tx = Sender::new(50, 4, 1000);
    let mut rx = Receiver::new(50, 8);
    let mut data = &b"abcdefgh"[..];
    let mut delivered = Vec::new();
    let mut trace = Vec::new();
    for now in [0, 999, 1000, 2999, 3000, 3001] {
        let Action::Send { seq, len } = tx.poll(now, data.len()) else {
            continue;
        };
        trace.push((now, seq, len));
        if now == 0 {
            continue; // First data segment lost.
        }
        let take = rx.accept(seq, len, false);
        delivered.extend_from_slice(&data[..take]);
        if now == 1000 {
            continue; // First ACK lost.
        }
        let acked = tx.acknowledge(now, rx.next_seq(), rx.window()).unwrap();
        data = &data[acked..];
    }
    assert_eq!(
        trace,
        [(0, 50, 4), (1000, 50, 4), (3000, 50, 4), (3001, 54, 4)]
    );
    assert_eq!(delivered, b"abcdefgh");
    assert!(data.is_empty());
    assert_eq!(rx.window(), 0);
}

#[test]
fn tcp_partial_ack_wrap_and_peer_window_reopen() {
    let mut tx = Sender::new(u32::MAX - 1, 4, 1000);
    assert_eq!(
        tx.poll(0, 9),
        Action::Send {
            seq: u32::MAX - 1,
            len: 4
        }
    );
    assert_eq!(tx.next_seq(), 2);
    assert_eq!(tx.acknowledge(5, 3, 0), None);
    assert_eq!(tx.acknowledge(6, u32::MAX - 2, 0), None);
    assert_eq!(tx.acknowledge(7, 0, 0), Some(2));
    assert_eq!(tx.poll(1200, 7), Action::Wait);
    assert_eq!(tx.acknowledge(1201, 0, 1), Some(0));
    assert_eq!(tx.poll(1201, 7), Action::Send { seq: 0, len: 1 });
    assert_eq!(tx.next_seq(), 2);
    assert_eq!(tx.acknowledge(1202, 2, 0), Some(2));
    assert_eq!(tx.poll(1203, 5), Action::Wait);
    assert_eq!(tx.acknowledge(1204, 2, 3), Some(0));
    assert_eq!(tx.poll(1204, 5), Action::Send { seq: 2, len: 3 });
}

#[test]
fn tcp_one_segment_and_bounded_retry_backoff() {
    let mut tx = Sender::new(42, 65535, 1000);
    let first = Action::Send { seq: 42, len: 1400 };
    assert_eq!(tx.poll(0, 8000), first);
    assert_eq!(tx.poll(999, 8000), Action::Wait);
    assert_eq!(tx.poll(1000, 8000), first);
    assert_eq!(tx.acknowledge(2500, 42, 65535), Some(0));
    assert_eq!(tx.poll(2999, 8000), Action::Wait);
    assert_eq!(tx.poll(3000, 8000), first);
    assert_eq!(tx.poll(6999, 8000), Action::Wait);
    assert_eq!(tx.poll(7000, 8000), Action::Timeout);
}

#[test]
fn tcp_rto_tracks_rtt_without_sampling_retries() {
    let mut tx = Sender::new(0, 8, 1000);
    assert_eq!(tx.poll(0, 1), Action::Send { seq: 0, len: 1 });
    assert_eq!(tx.acknowledge(500, 1, 8), Some(1));
    assert_eq!(tx.poll(500, 1), Action::Send { seq: 1, len: 1 });
    assert_eq!(tx.poll(1999, 1), Action::Wait);
    assert_eq!(tx.poll(2000, 1), Action::Send { seq: 1, len: 1 });
    assert_eq!(tx.acknowledge(2001, 2, 8), Some(1));
    assert_eq!(tx.poll(2001, 1), Action::Send { seq: 2, len: 1 });
    assert_eq!(tx.poll(5000, 1), Action::Wait);
    assert_eq!(tx.poll(5001, 1), Action::Send { seq: 2, len: 1 });
}

#[test]
fn tcp_receive_rejects_reordered_fin_and_reopens_after_consumption() {
    let mut rx = Receiver::new(u32::MAX, 3);
    assert_eq!(rx.accept(1, 1, true), 0);
    assert!(!rx.closed());
    assert_eq!(rx.accept(u32::MAX, 5, true), 3);
    assert_eq!(rx.next_seq(), 2);
    assert_eq!(rx.window(), 0);
    assert_eq!(rx.accept(2, 0, true), 0);
    assert!(!rx.closed());
    rx.consume(3);
    assert_eq!(rx.window(), 3);
    assert_eq!(rx.accept(2, 2, true), 2);
    assert!(rx.closed());
    assert_eq!(rx.next_seq(), 5);
    assert_eq!(rx.accept(5, 1, false), 0);
    assert_eq!(rx.buffered(), 2);
}

#[test]
fn tcp_flight_growth_timeout_collapse_and_additive_recovery() {
    let mut tx = Sender::new(0, u16::MAX, 1000);
    let packet = |seq| Action::Send { seq, len: 1400 };
    assert_eq!(tx.poll(0, 20000), packet(0));
    assert_eq!(tx.poll(1, 20000), Action::Wait);
    assert_eq!(tx.acknowledge(5, 1400, u16::MAX), Some(1400));
    assert_eq!(tx.poll(5, 18600), packet(1400));
    assert_eq!(tx.poll(5, 18600), packet(2800));
    assert_eq!(tx.poll(5, 18600), Action::Wait);
    assert_eq!(tx.acknowledge(10, 2800, u16::MAX), Some(1400));
    assert_eq!(tx.acknowledge(10, 4200, u16::MAX), Some(1400));
    for seq in [4200, 5600, 7000, 8400] {
        assert_eq!(tx.poll(10, 15800), packet(seq));
    }
    assert_eq!(tx.poll(10, 15800), Action::Wait);
    assert_eq!(tx.poll(1010, 15800), packet(4200));
    assert_eq!(tx.next_seq(), 9800);
    assert_eq!(tx.poll(1011, 15800), Action::Wait);
    assert_eq!(tx.acknowledge(1012, 9800, u16::MAX), Some(5600));
    assert_eq!(tx.poll(1013, 10200), packet(9800));
    assert_eq!(tx.poll(1013, 10200), packet(11200));
    assert_eq!(tx.poll(1013, 10200), Action::Wait);
    assert_eq!(tx.acknowledge(1014, 11200, u16::MAX), Some(1400));
    assert_eq!(tx.poll(1015, 8800), packet(12600));
    assert_eq!(tx.poll(1015, 8800), Action::Wait);
    assert_eq!(tx.acknowledge(1016, 12600, u16::MAX), Some(1400));
    assert_eq!(tx.poll(1017, 7400), packet(14000));
    assert_eq!(tx.poll(1017, 7400), packet(15400));
    assert_eq!(tx.poll(1017, 7400), Action::Wait);
}

#[test]
fn tcp_zero_window_persist_recovers_lost_update_without_overcredit() {
    let mut tx = Sender::new(u32::MAX, 0, 1000);
    assert_eq!(tx.poll(1, 10), Action::Wait);
    assert_eq!(tx.poll(2000, 10), Action::Wait);
    let probe = Action::Send {
        seq: u32::MAX,
        len: 1,
    };
    assert_eq!(tx.poll(2001, 10), probe);
    assert_eq!(tx.acknowledge(2002, 1, 80), None);
    assert_eq!(tx.acknowledge(2003, u32::MAX, 0), Some(0));
    assert_eq!(tx.poll(4000, 10), Action::Wait);
    assert_eq!(tx.poll(4001, 10), probe);
    assert_eq!(tx.next_seq(), 0);
    assert_eq!(tx.acknowledge(4002, 0, 3), Some(1));
    assert_eq!(tx.poll(4003, 9), Action::Send { seq: 0, len: 3 });
    assert_eq!(tx.poll(4004, 9), Action::Wait);
}

#[test]
fn tcp_concurrent_loss_reorder_and_window_caps_are_per_sender() {
    let initial = u32::MAX - 2000;
    let mut a = Sender::new(initial, 65535, 1000);
    let mut b = Sender::new(76, 0, 1000);
    let mut rx = Receiver::new(initial, 5000);
    let request: Vec<_> = (0..5000).map(|i| (i % 251) as u8).collect();
    let mut got = Vec::new();
    for now in [0, 1, 2, 1001, 3001, 3002] {
        let pending = &request[got.len()..];
        let Action::Send { seq, len } = a.poll(now, pending.len()) else {
            panic!("missing data at {now}");
        };
        let offset = a.offset(seq);
        let payload = &pending[offset..offset + len];
        if now == 1 {
            assert_eq!(offset, 0);
            continue;
        }
        let accepted = rx.accept(seq, len, false);
        if now == 2 {
            assert_eq!(offset, 1400);
            assert_eq!(accepted, 0);
            assert_eq!(b.poll(now, 8), Action::Wait);
            assert_eq!(b.acknowledge(3, 76, 8), Some(0));
            assert_eq!(b.poll(4, 8), Action::Send { seq: 76, len: 8 });
            assert_eq!(b.acknowledge(5, 84, 0), Some(8));
        }
        got.extend_from_slice(&payload[..accepted]);
        assert_eq!(
            a.acknowledge(now, rx.next_seq(), rx.window()),
            Some(accepted)
        );
    }
    assert_eq!(got, request);
    assert_eq!(rx.window(), 0);
    assert_eq!(b.next_seq(), 84);
}
