// VIPER-PATCH(retire-quiet): a connection its client retired closes its
// transport without a GOAWAY once no stream and no handle is left; streams
// open when it was retired go on to their end. A connection not retired
// still closes with a GOAWAY (RFC 9113 section 6.8).

use h2_support::prelude::*;

#[tokio::test]
async fn an_idle_retired_connection_closes_without_a_goaway() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let settings = srv.assert_client_handshake().await;
        assert_default_settings!(settings);
        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://example.com/")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;
        // No GOAWAY: the next thing the server reads is the end of stream.
        srv.recv_eof().await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");
        let request = Request::get("https://example.com/").body(()).unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        let response = conn.drive(response).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        // Its stream is done once the response is dropped.
        drop(response);
        client.retire_handle().retire();
        drop(client);
        conn.await.expect("closed");
    };

    join(srv, client).await;
}

#[tokio::test]
async fn a_retired_connections_open_stream_ends_then_it_closes_without_a_goaway() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let settings = srv.assert_client_handshake().await;
        assert_default_settings!(settings);
        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://example.com/")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(1).response(200)).await;
        srv.send_frame(frames::data(1, "body").eos()).await;
        srv.recv_eof().await;
    };

    let client = async move {
        let (mut client, conn) = client::handshake(io).await.expect("handshake");
        let retire = client.retire_handle();
        let request = Request::get("https://example.com/").body(()).unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        // Retired with its stream open and its last handle gone: the stream
        // still delivers its whole body.
        retire.retire();
        drop(client);
        let read = async move {
            let mut body = response.await.expect("response").into_body();
            let chunk = body.data().await.expect("a chunk").expect("data");
            assert_eq!(&chunk[..], b"body");
            assert!(body.data().await.is_none());
        };
        let (closed, ()) = join(conn, read).await;
        closed.expect("closed");
    };

    join(srv, client).await;
}

#[tokio::test]
async fn a_connection_not_retired_still_closes_with_a_goaway() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    // The client sends no request, so it never acks the server's SETTINGS:
    // read its preface and SETTINGS only, as upstream's tests do.
    let srv = async move {
        srv.read_preface().await.unwrap();
        srv.recv_frame(frames::settings()).await;
        srv.recv_frame(frames::go_away(0)).await;
        srv.recv_eof().await;
    };

    let client = async move {
        let (client, conn) = client::handshake(io).await.expect("handshake");
        // A handle taken but never used retires nothing.
        let _unused = client.retire_handle();
        drop(client);
        conn.await.expect("closed");
    };

    join(srv, client).await;
}

#[tokio::test]
async fn retiring_a_closed_connection_does_nothing() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    // The client sends no request, so it never acks the server's SETTINGS:
    // read its preface and SETTINGS only, as upstream's tests do.
    let srv = async move {
        srv.read_preface().await.unwrap();
        srv.recv_frame(frames::settings()).await;
        srv.recv_frame(frames::go_away(0)).await;
        srv.recv_eof().await;
    };

    let client = async move {
        let (client, conn) = client::handshake(io).await.expect("handshake");
        let retire = client.retire_handle();
        drop(client);
        conn.await.expect("closed");
        retire.retire();
        retire.retire();
    };

    join(srv, client).await;
}
