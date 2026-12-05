// VIPER-PATCH(h2-connect-refused-stream): an HTTP/2 `CONNECT` the server
// answers with a status other than 200 hands its stream to the caller in
// the response's extensions: cancelling it resets the stream with
// `RST_STREAM` `CANCEL`; ending it closes the client's half with an empty
// `DATA` frame carrying `END_STREAM`, and no reset follows; neither, the
// stream stays as before, unreset while the response or the handle is kept,
// and reset with `CANCEL` once both are dropped.

mod support;

use std::{future::poll_fn, task::Poll};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Empty;
use support::rt::TokioExecutor;
use tokio::{io::DuplexStream, sync::oneshot};
use wreq_proto::{conn::http2, ext::RefusedConnect};

/// What the server saw of the refused `CONNECT`'s stream: its reset's
/// reason, or `None` when it was not reset by the time a later request on
/// the connection arrived.
type Seen = oneshot::Receiver<Option<::http2::Reason>>;

/// A server that answers the first request, a `CONNECT`, with a 407 that
/// ends the stream, then reports its stream's reset: once one comes, or,
/// when the client sends another request first, whether one had come
/// before it (that request is answered 200).
async fn serve(io: DuplexStream, seen: oneshot::Sender<Option<::http2::Reason>>) {
    let mut conn = ::http2::server::handshake(io)
        .await
        .expect("server handshake");
    let (request, mut respond) = conn
        .accept()
        .await
        .expect("a CONNECT")
        .expect("its headers");
    assert_eq!(request.method(), Method::CONNECT);
    let refused = Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .body(())
        .expect("a 407");
    respond.send_response(refused, true).expect("407 sent");
    let reset = poll_fn(|cx| respond.poll_reset(cx));
    tokio::select! {
        reason = reset => drop(seen.send(reason.ok())),
        next = conn.accept() => {
            let reset = poll_fn(|cx| Poll::Ready(respond.poll_reset(cx)));
            let reason = match reset.await {
                Poll::Ready(reason) => reason.ok(),
                Poll::Pending => None,
            };
            let _ = seen.send(reason);
            let (_, mut respond) = next.expect("a GET").expect("its headers");
            let ok = Response::builder().status(StatusCode::OK).body(()).expect("a 200");
            respond.send_response(ok, true).expect("200 sent");
        }
    }
    // Drive the connection until the client closes it.
    while conn.accept().await.is_some() {}
}

/// How the client's half of the refused stream ended, as [`serve_ending`]
/// saw it: `Ok` for `END_STREAM`, else the reset's reason.
type Ended = oneshot::Receiver<Result<(), Option<::http2::Reason>>>;

/// A server that answers a `CONNECT` with a 407 that ends the stream, then
/// reports how the client's half of it ends: `END_STREAM` or a reset.
async fn serve_ending(
    io: DuplexStream,
    ended: oneshot::Sender<Result<(), Option<::http2::Reason>>>,
) {
    let mut conn = ::http2::server::handshake(io)
        .await
        .expect("server handshake");
    let (request, mut respond) = conn
        .accept()
        .await
        .expect("a CONNECT")
        .expect("its headers");
    assert_eq!(request.method(), Method::CONNECT);
    let refused = Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .body(())
        .expect("a 407");
    respond.send_response(refused, true).expect("407 sent");
    let mut body = request.into_body();
    tokio::spawn(async move {
        let end = loop {
            match poll_fn(|cx| body.poll_data(cx)).await {
                None => break Ok(()),
                Some(Err(error)) => break Err(error.reason()),
                Some(Ok(_)) => {}
            }
        };
        let _ = ended.send(end);
    });
    // Drive the connection until the client closes it.
    while conn.accept().await.is_some() {}
}

/// A client on a new connection to [`serve`], and what the server sees.
async fn client() -> (http2::SendRequest<Empty<Bytes>>, Seen) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (seen, report) = oneshot::channel();
    tokio::spawn(serve(server_io, seen));
    (handshake(client_io).await, report)
}

/// A client on a new connection to [`serve_ending`], and what it sees.
async fn ending_client() -> (http2::SendRequest<Empty<Bytes>>, Ended) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (ended, report) = oneshot::channel();
    tokio::spawn(serve_ending(server_io, ended));
    (handshake(client_io).await, report)
}

/// The client's handshake on `client_io`, its connection driven.
async fn handshake(client_io: DuplexStream) -> http2::SendRequest<Empty<Bytes>> {
    let (client, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Empty<Bytes>>(client_io)
        .await
        .expect("client handshake");
    tokio::spawn(conn);
    client
}

fn connect() -> Request<Empty<Bytes>> {
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri("origin.test:443");
    request.body(Empty::new()).expect("a CONNECT")
}

#[tokio::test]
async fn h2_a_refused_connects_stream_is_reset_with_cancel_when_cancelled() {
    let (mut client, seen) = client().await;
    let response = client
        .try_send_request(connect())
        .await
        .expect("a response");
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let refused = response
        .extensions()
        .get::<RefusedConnect>()
        .expect("the stream");
    let twice = refused.clone();
    refused.cancel();
    twice.cancel();
    assert_eq!(seen.await.expect("a report"), Some(::http2::Reason::CANCEL));
}

/// Uncancelled, the stream stays open while its response is kept, as
/// before; a request sent after it finds it unreset.
#[tokio::test]
async fn h2_a_refused_connects_stream_kept_uncancelled_is_not_reset() {
    let (mut client, seen) = client().await;
    let response = client
        .try_send_request(connect())
        .await
        .expect("a response");
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert!(response.extensions().get::<RefusedConnect>().is_some());
    let get = Request::get("http://origin.test/")
        .body(Empty::new())
        .expect("a GET");
    let ok = client.try_send_request(get).await.expect("a response");
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(ok.extensions().get::<RefusedConnect>().is_none());
    assert_eq!(seen.await.expect("a report"), None);
    drop(response);
}

/// Ended, the stream's client half closes with `END_STREAM` and no reset
/// follows, even with the response and every handle dropped at once; a
/// cancel after the end does nothing.
#[tokio::test]
async fn h2_a_refused_connects_stream_ended_closes_with_end_stream_not_a_reset() {
    let (mut client, ended) = ending_client().await;
    let response = client
        .try_send_request(connect())
        .await
        .expect("a response");
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let refused = response
        .extensions()
        .get::<RefusedConnect>()
        .cloned()
        .expect("the stream");
    refused.end();
    refused.cancel();
    drop((response, refused));
    assert_eq!(ended.await.expect("a report"), Ok(()));
}

/// Neither ended nor cancelled, the stream is reset with `CANCEL` once the
/// response and its handle are dropped, as before the patch.
#[tokio::test]
async fn h2_a_refused_connects_stream_dropped_is_reset_with_cancel() {
    let (mut client, ended) = ending_client().await;
    let response = client
        .try_send_request(connect())
        .await
        .expect("a response");
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    drop(response);
    let reset = ended.await.expect("a report");
    assert_eq!(reset, Err(Some(::http2::Reason::CANCEL)));
}
