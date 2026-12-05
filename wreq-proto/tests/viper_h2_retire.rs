// VIPER-PATCH(h2-retire): `SendRequest::retire` passes http2's
// `retire-quiet` on: a retired connection closes without a GOAWAY once its
// requests are done and its handles dropped; one not retired still sends
// its GOAWAY (RFC 9113 section 6.8).

mod support;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Empty;
use support::rt::TokioExecutor;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use wreq_proto::conn::http2;

/// The client connection preface (RFC 9113 section 3.4).
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// An empty SETTINGS frame, the server's preface.
const SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];
/// The GOAWAY frame type.
const GOAWAY: u8 = 7;

/// The types of the frames the client wrote, read until it closed.
async fn client_frames(mut server: DuplexStream) -> Vec<u8> {
    server.write_all(&SETTINGS).await.expect("server preface");
    let mut bytes = Vec::new();
    server
        .read_to_end(&mut bytes)
        .await
        .expect("read to the end");
    let mut rest = bytes.strip_prefix(PREFACE).expect("the client preface");
    let mut types = Vec::new();
    while rest.len() >= 9 {
        let length = usize::from(rest[0]) << 16 | usize::from(rest[1]) << 8 | usize::from(rest[2]);
        types.push(rest[3]);
        rest = &rest[(9 + length).min(rest.len())..];
    }
    types
}

/// A client on a new connection, its connection driven, and the frames
/// the server will have read once the client closes.
async fn client() -> (
    http2::SendRequest<Empty<Bytes>>,
    tokio::task::JoinHandle<Vec<u8>>,
) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let frames = tokio::spawn(client_frames(server_io));
    let (client, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Empty<Bytes>>(client_io)
        .await
        .expect("client handshake");
    tokio::spawn(conn);
    (client, frames)
}

#[tokio::test]
async fn h2_a_retired_connection_closes_without_a_goaway() {
    let (client, frames) = client().await;
    let other = client.clone();
    client.retire();
    drop((client, other));
    let frames = frames.await.expect("server task");
    assert!(!frames.is_empty(), "the client's SETTINGS");
    assert!(!frames.contains(&GOAWAY), "no GOAWAY: {frames:?}");
}

#[tokio::test]
async fn h2_a_connection_not_retired_closes_with_a_goaway() {
    let (client, frames) = client().await;
    drop(client);
    let frames = frames.await.expect("server task");
    assert_eq!(frames.last(), Some(&GOAWAY), "{frames:?}");
}

#[tokio::test]
async fn h2_a_retired_connections_request_completes_first() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut conn = ::http2::server::handshake(server_io)
            .await
            .expect("server handshake");
        let (_, mut respond) = conn.accept().await.expect("a GET").expect("its headers");
        let ok = http::Response::builder()
            .status(200)
            .body(())
            .expect("a 200");
        let mut body = respond.send_response(ok, false).expect("200 sent");
        body.send_data(Bytes::from_static(b"body"), true)
            .expect("its body");
        // The connection ends with no further request.
        assert!(conn.accept().await.is_none());
    });
    let (mut client, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Empty<Bytes>>(client_io)
        .await
        .expect("client handshake");
    let conn = tokio::spawn(conn);
    let request = Request::get("https://origin.test/")
        .body(Empty::new())
        .expect("a GET");
    let response = client.try_send_request(request);
    client.retire();
    drop(client);
    let response = response.await.expect("the response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .expect("its body")
        .to_bytes();
    assert_eq!(&body[..], b"body");
    // The connection task has ended; its own outcome is not this test's.
    let _closed = conn.await.expect("connection task");
    server.await.expect("server task");
}
