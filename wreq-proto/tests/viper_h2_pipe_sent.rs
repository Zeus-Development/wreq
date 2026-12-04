// VIPER-PATCH(h2-pipe-sent): the HTTP/2 client pipes each request it sends
// at once, even when http2's handle is not ready for another (with
// `urgency_priorities`, http2's `h2-open-at-slot` holds it until the
// server's concurrent stream limit leaves a slot), so a request that takes
// the last slot sends its body, and gets its response or its connection's
// error, while the requests after it wait to be resent.

mod support;

use std::error::Error as _;
use std::io;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use support::rt::TokioExecutor;
use tokio::io::DuplexStream;
use wreq_proto::conn::http2;
use wreq_proto::http2::{Http2Options, Urgency, UrgencyParent, UrgencyPriorities};

type Client = http2::SendRequest<Full<Bytes>>;

fn post(path: &str, body: &'static [u8]) -> Request<Full<Bytes>> {
    let uri = format!("http://example.test{path}");
    let mut request = Request::post(uri)
        .body(Full::new(Bytes::from_static(body)))
        .unwrap();
    request.extensions_mut().insert(Urgency::new(3).unwrap());
    request
}

/// A client with per-request priorities, whose connection runs on its own.
async fn connect(io: DuplexStream) -> Client {
    let options = Http2Options::builder()
        .urgency_priorities(UrgencyPriorities {
            weights: [255, 219, 182, 146, 109, 73, 36, 0],
            exclusive: true,
            parent: UrgencyParent::NearestOpen,
        })
        .build();
    let (client, conn) = http2::Builder::new(TokioExecutor::new())
        .options(options)
        .handshake::<_, Full<Bytes>>(io)
        .await
        .unwrap();
    tokio::spawn(conn);
    client
}

/// A server of one stream at a time that answers each request once it has
/// read its whole body.
async fn read_then_answer(io: DuplexStream) {
    let mut builder = ::http2::server::Builder::new();
    builder.max_concurrent_streams(1);
    let mut conn = builder.handshake::<_, Bytes>(io).await.unwrap();
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        tokio::spawn(async move {
            let mut body = request.into_body();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            let ok = Response::builder().status(StatusCode::OK).body(()).unwrap();
            respond.send_response(ok, true).unwrap();
        });
    }
}

#[tokio::test]
async fn h2_a_request_taking_the_last_slot_sends_its_body() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(read_then_answer(server_io));
    let mut client = connect(client_io).await;
    // The first answer brings the server's SETTINGS, its limit of 1.
    let first = client.try_send_request(post("/first", b"one")).await;
    assert_eq!(first.unwrap().status(), StatusCode::OK);
    // This request takes the one slot; the server answers it only once its
    // body has arrived.
    let second = client.try_send_request(post("/second", b"two"));
    let response = tokio::time::timeout(Duration::from_secs(2), second).await;
    assert_eq!(
        response.expect("an answer").unwrap().status(),
        StatusCode::OK
    );
}

/// A server of one stream at a time that answers `/first`, holds the next
/// request, and drops the connection without GOAWAY 100 ms later.
async fn drop_while_holding(io: DuplexStream) {
    let mut builder = ::http2::server::Builder::new();
    builder.max_concurrent_streams(1);
    let mut conn = builder.handshake::<_, Bytes>(io).await.unwrap();
    let (_first, mut respond) = conn.accept().await.unwrap().unwrap();
    let ok = Response::builder().status(StatusCode::OK).body(()).unwrap();
    respond.send_response(ok, true).unwrap();
    let _held = conn.accept().await.unwrap().unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(100), conn.accept()).await;
}

#[tokio::test]
async fn h2_a_dropped_connection_fails_its_stream_and_returns_the_waiting_request() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(drop_while_holding(server_io));
    let mut client = connect(client_io).await;
    let first = client.try_send_request(post("/first", b"")).await;
    assert_eq!(first.unwrap().status(), StatusCode::OK);
    let held = client.try_send_request(post("/held", b""));
    tokio::time::sleep(Duration::from_millis(20)).await;
    // No slot is free: `/waiting` stays with the client, without a stream.
    let waiting = client.try_send_request(post("/waiting", b""));
    // The open stream fails with the connection's own I/O error, so a
    // caller can tell the connection closed before any response byte.
    let error = held.await.expect_err("the connection dropped").into_error();
    let io_error = error
        .source()
        .and_then(|cause| cause.downcast_ref::<io::Error>());
    assert_eq!(
        io_error.map(io::Error::kind),
        Some(io::ErrorKind::BrokenPipe)
    );
    // The waiting one comes back with its message, to be sent again.
    let mut error = waiting.await.expect_err("the connection dropped");
    let returned = error.take_message().map(|request| request.uri().path().to_owned());
    assert_eq!(returned.as_deref(), Some("/waiting"));
}

/// Basic (no `urgency_priorities`): http2 queues a stream to open at the
/// limit, so a POST piped at once has its body's sender waiting on a stream
/// the dispatch waits on too (http2's `h2-open-at-slot` keeps their wakes
/// apart, hyperium/hyper#3041).
async fn connect_basic(io: DuplexStream) -> Client {
    let (client, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(io)
        .await
        .unwrap();
    tokio::spawn(conn);
    client
}

/// A server of one stream at a time that answers `/held` 300 ms late and
/// every request once its whole body has arrived.
async fn hold_then_answer(io: DuplexStream) {
    let mut builder = ::http2::server::Builder::new();
    builder.max_concurrent_streams(1);
    let mut conn = builder.handshake::<_, Bytes>(io).await.unwrap();
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        tokio::spawn(async move {
            let late = request.uri().path() == "/held";
            let mut body = request.into_body();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            if late {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let ok = Response::builder().status(StatusCode::OK).body(()).unwrap();
            respond.send_response(ok, true).unwrap();
        });
    }
}

fn basic(method: &str, path: &str, body: &'static [u8]) -> Request<Full<Bytes>> {
    Request::builder()
        .method(method)
        .uri(format!("http://example.test{path}"))
        .body(Full::new(Bytes::from_static(body)))
        .unwrap()
}

/// `/held` takes the one slot, then a POST waits to open behind it and a
/// GET follows `gap` later; all three are answered.
async fn behind_a_waiting_post(gap: Duration) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(hold_then_answer(server_io));
    let mut client = connect_basic(client_io).await;
    let first = client.try_send_request(basic("GET", "/first", b"")).await;
    assert_eq!(first.unwrap().status(), StatusCode::OK);
    let held = client.try_send_request(basic("GET", "/held", b""));
    tokio::time::sleep(Duration::from_millis(20)).await;
    let post = client.try_send_request(basic("POST", "/post", b"body"));
    tokio::time::sleep(gap).await;
    let after = client.try_send_request(basic("GET", "/after", b""));
    let all = async { (held.await.is_ok(), post.await.is_ok(), after.await.is_ok()) };
    let done = tokio::time::timeout(Duration::from_secs(3), all).await;
    assert_eq!(done.expect("all three answered within 3 s"), (true, true, true));
}

#[tokio::test]
async fn h2_under_basic_a_request_queued_behind_a_waiting_post_is_sent() {
    behind_a_waiting_post(Duration::ZERO).await;
}

#[tokio::test]
async fn h2_under_basic_a_waiting_post_sends_its_body_when_a_request_follows() {
    behind_a_waiting_post(Duration::from_millis(20)).await;
}
