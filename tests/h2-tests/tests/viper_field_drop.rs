// VIPER-PATCH(h2-field-drop): a field of a response whose value has a control
// character other than NUL, CR and LF is dropped alone (RFC 9110 section
// 5.5). A field that makes the message malformed fails its stream and never
// the connection (RFC 9113 sections 8.1.1 and 8.2.1), and the dynamic table
// stays the peer's either way (RFC 7541 section 2.3.2).

use h2_support::prelude::*;

const HEADERS: u8 = 1;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
/// `:status: 200`, from the static table.
const OK: u8 = 0x88;

/// A frame as sent.
fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let head = [0, 0, payload.len() as u8, kind, flags, 0, 0, 0, stream];
    [&head[..], payload].concat()
}

/// A literal field the receiver adds to its dynamic table (RFC 7541 section
/// 6.2.1).
fn indexed(name: &[u8], value: &[u8]) -> Vec<u8> {
    let (name_len, value_len) = (name.len() as u8, value.len() as u8);
    [&[0x40, name_len][..], name, &[value_len], value].concat()
}

/// A whole response head on `stream`: status 200, then `fields`.
fn head(stream: u8, fields: &[u8]) -> Vec<u8> {
    let block = [&[OK][..], fields].concat();
    frame(HEADERS, END_HEADERS | END_STREAM, stream, &block)
}

fn get() -> Request<()> {
    Request::get("https://example.com/").body(()).unwrap()
}

fn asked(stream: u32) -> Mock<h2::frame::Headers> {
    frames::headers(stream)
        .request("GET", "https://example.com/")
        .eos()
}

#[tokio::test]
async fn each_control_character_drops_its_field_alone() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();
    let controls = (1..=0x1f_u8)
        .chain([0x7f])
        .filter(|b| !matches!(b, b'\t' | b'\n' | b'\r'));
    let controls: Vec<u8> = controls.collect();
    let count = controls.len();

    let srv = async move {
        let _ = srv.assert_client_handshake().await;
        for (i, byte) in controls.into_iter().enumerate() {
            let stream = 2 * i as u32 + 1;
            srv.recv_frame(asked(stream)).await;
            let bad = indexed(b"set-cookie", &[b'a', b'=', byte, b'b']);
            let fields = [bad, indexed(b"x-ok", b"1")].concat();
            srv.send_bytes(&head(stream as u8, &fields)).await;
        }
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");
        for i in 0..count {
            let (response, _) = client.send_request(get(), true).unwrap();
            let response = conn.drive(response).await.expect("response");
            assert_eq!(response.status(), StatusCode::OK, "{i}");
            assert_eq!(response.headers().len(), 1, "{i}");
            assert_eq!(response.headers()["x-ok"], "1", "{i}");
        }
    };

    join(srv, client).await;
}

#[tokio::test]
async fn a_dropped_field_keeps_its_place_in_the_table() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let _ = srv.assert_client_handshake().await;
        srv.recv_frame(asked(1)).await;
        let fields = [indexed(b"x-bad", b"a\x01"), indexed(b"x-ok", b"1")].concat();
        srv.send_bytes(&head(1, &fields)).await;
        srv.recv_frame(asked(3)).await;
        // Entry 62 is `x-ok` and 63 the dropped field: both by index, then
        // 63's name with a value that can be read.
        let fields = [&[0x80 | 62, 0x80 | 63, 0x0f, 63 - 15, 4][..], b"good"].concat();
        srv.send_bytes(&head(3, &fields)).await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");
        let (response, _) = client.send_request(get(), true).unwrap();
        let response = conn.drive(response).await.expect("first");
        assert_eq!(response.headers().len(), 1);
        let (response, _) = client.send_request(get(), true).unwrap();
        let response = conn.drive(response).await.expect("second");
        assert_eq!(response.headers().len(), 2);
        assert_eq!(response.headers()["x-ok"], "1");
        assert_eq!(response.headers()["x-bad"], "good");
    };

    join(srv, client).await;
}

#[tokio::test]
async fn a_trailer_is_dropped_alone() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let _ = srv.assert_client_handshake().await;
        srv.recv_frame(asked(1)).await;
        srv.send_frame(frames::headers(1).response(200)).await;
        srv.send_frame(frames::data(1, "body")).await;
        let fields = [indexed(b"x-bad", b"\x7f"), indexed(b"x-ok", b"1")].concat();
        let flags = END_HEADERS | END_STREAM;
        srv.send_bytes(&frame(HEADERS, flags, 1, &fields)).await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");
        let (response, _) = client.send_request(get(), true).unwrap();
        let mut body = conn.drive(response).await.expect("response").into_body();
        let chunk = conn.drive(body.data()).await.expect("a chunk");
        assert_eq!(&chunk.expect("data")[..], b"body");
        let trailers = conn.drive(body.trailers()).await.expect("trailers");
        let trailers = trailers.expect("some");
        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers["x-ok"], "1");
    };

    join(srv, client).await;
}

#[tokio::test]
async fn a_malformed_field_fails_its_stream_alone() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();
    let malformed: Vec<Vec<u8>> = vec![
        indexed(b"x-bad", b"a\0b"),
        indexed(b"x-bad", b"a\rb"),
        indexed(b"x-bad", b"a\nb"),
        indexed(b"content-length", b"5\x01"),
        indexed(b"transfer-encoding", b"chunked\x01"),
        indexed(b"te", b"\x01"),
        indexed(b"X-Upper", b"1"),
        indexed(b"x\x01bad", b"1"),
        indexed(b":unknown", b"1"),
        indexed(b":status", b"\x01"),
    ];
    let count = malformed.len();

    let srv = async move {
        let _ = srv.assert_client_handshake().await;
        let mut stream = 1;
        for fields in malformed {
            srv.recv_frame(asked(stream)).await;
            let block = [&[OK][..], &fields].concat();
            let sent = frame(HEADERS, END_HEADERS, stream as u8, &block);
            srv.send_bytes(&sent).await;
            srv.recv_frame(frames::reset(stream).protocol_error()).await;
            stream += 2;
        }
        srv.recv_frame(asked(stream)).await;
        srv.send_bytes(&head(stream as u8, &[])).await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");
        for i in 0..count {
            let (response, _) = client.send_request(get(), true).unwrap();
            let error = conn.drive(response).await.expect_err("malformed");
            assert_eq!(error.reason(), Some(Reason::PROTOCOL_ERROR), "{i}");
            assert!(!error.is_go_away(), "{i}");
        }
        let (response, _) = client.send_request(get(), true).unwrap();
        let response = conn.drive(response).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    };

    join(srv, client).await;
}

#[tokio::test]
async fn a_malformed_field_before_a_continuation_fails_its_stream_alone() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let _ = srv.assert_client_handshake().await;
        srv.recv_frame(asked(1)).await;
        // The HEADERS frame ends inside `x-ok`.
        let ok = indexed(b"x-ok", b"1");
        let (start, end) = ok.split_at(4);
        let block = [&[OK][..], &indexed(b"x-bad", b"\0"), start].concat();
        srv.send_bytes(&frame(HEADERS, 0, 1, &block)).await;
        srv.send_bytes(&frame(CONTINUATION, END_HEADERS, 1, end))
            .await;
        srv.recv_frame(frames::reset(1).protocol_error()).await;
        srv.recv_frame(asked(3)).await;
        srv.send_bytes(&head(3, &[0x80 | 62])).await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");
        let (response, _) = client.send_request(get(), true).unwrap();
        let error = conn.drive(response).await.expect_err("malformed");
        assert_eq!(error.reason(), Some(Reason::PROTOCOL_ERROR));
        let (response, _) = client.send_request(get(), true).unwrap();
        let response = conn.drive(response).await.expect("response");
        assert_eq!(response.headers()["x-ok"], "1");
    };

    join(srv, client).await;
}

#[tokio::test]
async fn a_request_with_such_a_field_is_refused_alone() {
    h2_support::trace_init!();
    let (io, mut client) = mock::new();

    let client = async move {
        let _ = client.assert_server_handshake().await;
        // GET, https, `/` and an authority from the static table's names.
        let request = [&[0x82, 0x87, 0x84, 0x41, 1, b'a'][..]].concat();
        let bad = [&request[..], &indexed(b"x-bad", b"\x01")].concat();
        let flags = END_HEADERS | END_STREAM;
        client.send_bytes(&frame(HEADERS, flags, 1, &bad)).await;
        client.recv_frame(frames::reset(1).protocol_error()).await;
        client.send_bytes(&frame(HEADERS, flags, 3, &request)).await;
        client.recv_frame(frames::headers(3).response(200).eos()).await;
    };

    let srv = async move {
        let mut srv = server::handshake(io).await.expect("handshake");
        let (request, mut stream) = srv.next().await.unwrap().unwrap();
        assert_eq!(request.uri().host(), Some("a"));
        let response = http::Response::builder().status(200).body(()).unwrap();
        stream.send_response(response, true).unwrap();
        assert!(srv.next().await.is_none());
    };

    join(client, srv).await;
}
