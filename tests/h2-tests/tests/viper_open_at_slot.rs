// VIPER-PATCH(h2-open-at-slot): with `urgency_priorities`, a request waits
// with its caller for a free slot under the server's concurrent stream limit
// (RFC 9113 section 5.1.2), so the caller may hand over its most urgent one
// first, and each HEADERS carries the parent chosen when it is written, as
// Chrome creates a stream only once it has a slot. Before the server's
// SETTINGS no limit applies, and below the limit nothing changes.

use std::task::{Context, Poll};

use h2::ext::{Urgency, UrgencyParent, UrgencyPriorities};
use h2::frame::{Frame, StreamDependency, StreamId};
use h2_support::prelude::*;

const WEIGHTS: [u8; 8] = [255, 219, 182, 146, 109, 73, 36, 0];

const PRIORITIES: UrgencyPriorities = UrgencyPriorities {
    weights: WEIGHTS,
    exclusive: true,
    parent: UrgencyParent::NearestOpen,
};

/// Every stream on the root, so the parent can't depend on when each opens.
const ROOT: UrgencyPriorities = UrgencyPriorities {
    weights: WEIGHTS,
    exclusive: true,
    parent: UrgencyParent::Root,
};

fn request(urgency: u8) -> Request<()> {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .body(())
        .unwrap();
    let urgency = Urgency::new(urgency).unwrap();
    request.extensions_mut().insert(urgency);
    request
}

/// The GET on `id` of `urgency`, depending exclusively on `parent`.
fn get(id: u32, urgency: u8, parent: u32) -> frame::Headers {
    let Frame::Headers(mut headers) = frames::headers(id)
        .request("GET", "https://example.com/")
        .into()
    else {
        unreachable!()
    };
    let weight = WEIGHTS[usize::from(urgency)];
    let dependency = StreamDependency::new(StreamId::from(parent), weight, true);
    headers.set_stream_dependency(dependency);
    headers.set_end_stream();
    headers
}

/// Whether the handle takes a new request now.
fn is_ready(client: &mut client::SendRequest<Bytes>) -> bool {
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    matches!(client.poll_ready(&mut cx), Poll::Ready(Ok(())))
}

async fn handshake(
    io: mock::Mock,
    priorities: UrgencyPriorities,
) -> (
    client::SendRequest<Bytes>,
    client::Connection<mock::Mock, Bytes>,
) {
    client::Builder::new()
        .urgency_priorities(priorities)
        .handshake::<_, Bytes>(io)
        .await
        .unwrap()
}

#[tokio::test]
async fn at_a_limit_of_one_the_late_urgent_request_takes_the_free_slot() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let settings = srv
            .assert_client_handshake_with_settings(frames::settings().max_concurrent_streams(1))
            .await;
        assert_default_settings!(settings);
        srv.recv_frame(get(1, 0, 0)).await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;
        srv.recv_frame(get(3, 5, 0)).await;
        idle_ms(20).await;
        srv.send_frame(frames::headers(3).response(200).eos()).await;
        // The urgent request, handed over after the image, opens first; the
        // stream it would have depended on when handed over has closed.
        srv.recv_frame(get(5, 0, 0)).await;
        srv.send_frame(frames::headers(5).response(200).eos()).await;
        srv.recv_frame(get(7, 5, 0)).await;
        srv.send_frame(frames::headers(7).response(200).eos()).await;
        idle_ms(10).await;
    };

    let h2 = async move {
        let (mut client, mut h2) = handshake(io, PRIORITIES).await;
        // The first answer brings the server's SETTINGS, its limit of 1.
        let (first, _) = client.send_request(request(0), true).unwrap();
        h2.drive(first).await.unwrap();
        let (image, _) = client.send_request(request(5), true).unwrap();
        h2.drive(idle_ms(10)).await;
        // The image holds the one slot: no new request is taken.
        assert!(!is_ready(&mut client));
        h2.drive(image).await.unwrap();
        h2.drive(poll_fn(|cx| client.poll_ready(cx))).await.unwrap();
        let (urgent, _) = client.send_request(request(0), true).unwrap();
        h2.drive(urgent).await.unwrap();
        let (later, _) = client.send_request(request(5), true).unwrap();
        h2.drive(later).await.unwrap();
        drop(client);
        h2.await.unwrap();
    };

    join(srv, h2).await;
}

#[tokio::test]
async fn at_a_limit_of_two_parents_are_the_streams_open_when_written() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let settings = srv
            .assert_client_handshake_with_settings(frames::settings().max_concurrent_streams(2))
            .await;
        assert_default_settings!(settings);
        srv.recv_frame(get(1, 0, 0)).await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;
        srv.recv_frame(get(3, 5, 0)).await;
        srv.recv_frame(get(5, 5, 3)).await;
        idle_ms(20).await;
        srv.send_frame(frames::headers(3).response(200).eos()).await;
        // Nothing more urgent is open: the root.
        srv.recv_frame(get(7, 0, 0)).await;
        idle_ms(20).await;
        srv.send_frame(frames::headers(5).response(200).eos()).await;
        // Stream 5 has closed: the newest open at the nearest urgency above
        // is the urgent stream 7.
        srv.recv_frame(get(9, 5, 7)).await;
        srv.send_frame(frames::headers(7).response(200).eos()).await;
        srv.send_frame(frames::headers(9).response(200).eos()).await;
        idle_ms(10).await;
    };

    let h2 = async move {
        let (mut client, mut h2) = handshake(io, PRIORITIES).await;
        let (first, _) = client.send_request(request(0), true).unwrap();
        h2.drive(first).await.unwrap();
        let (one, _) = client.send_request(request(5), true).unwrap();
        assert!(is_ready(&mut client));
        let (two, _) = client.send_request(request(5), true).unwrap();
        h2.drive(idle_ms(10)).await;
        assert!(!is_ready(&mut client));
        h2.drive(one).await.unwrap();
        h2.drive(poll_fn(|cx| client.poll_ready(cx))).await.unwrap();
        let (urgent, _) = client.send_request(request(0), true).unwrap();
        h2.drive(idle_ms(10)).await;
        assert!(!is_ready(&mut client));
        h2.drive(two).await.unwrap();
        h2.drive(poll_fn(|cx| client.poll_ready(cx))).await.unwrap();
        let (image, _) = client.send_request(request(5), true).unwrap();
        h2.drive(urgent).await.unwrap();
        h2.drive(image).await.unwrap();
        drop(client);
        h2.await.unwrap();
    };

    join(srv, h2).await;
}

#[tokio::test]
async fn before_the_servers_settings_no_limit_applies() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let settings = srv
            .assert_client_handshake_with_settings(frames::settings().max_concurrent_streams(1))
            .await;
        assert_default_settings!(settings);
        srv.recv_frame(get(1, 5, 0)).await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;
        srv.recv_frame(get(3, 5, 0)).await;
        srv.send_frame(frames::headers(3).response(200).eos()).await;
        srv.recv_frame(get(5, 5, 0)).await;
        srv.send_frame(frames::headers(5).response(200).eos()).await;
        idle_ms(10).await;
    };

    let h2 = async move {
        let (mut client, mut h2) = handshake(io, ROOT).await;
        // The connection has not read the server's SETTINGS: the handle
        // takes every request, and they wait inside with their ids.
        let mut responses = Vec::new();
        for _ in 0..3 {
            assert!(is_ready(&mut client));
            responses.push(client.send_request(request(5), true).unwrap().0);
        }
        for response in responses {
            h2.drive(response).await.unwrap();
        }
        drop(client);
        h2.await.unwrap();
    };

    join(srv, h2).await;
}

#[tokio::test]
async fn below_the_limit_nothing_changes() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let settings = srv
            .assert_client_handshake_with_settings(frames::settings().max_concurrent_streams(100))
            .await;
        assert_default_settings!(settings);
        srv.recv_frame(get(1, 0, 0)).await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;
        srv.recv_frame(get(3, 5, 0)).await;
        srv.recv_frame(get(5, 5, 3)).await;
        srv.recv_frame(get(7, 0, 0)).await;
        srv.recv_frame(get(9, 2, 7)).await;
        for id in [3, 5, 7, 9] {
            srv.send_frame(frames::headers(id).response(200).eos())
                .await;
        }
        idle_ms(10).await;
    };

    let h2 = async move {
        let (mut client, mut h2) = handshake(io, PRIORITIES).await;
        let (first, _) = client.send_request(request(0), true).unwrap();
        h2.drive(first).await.unwrap();
        // All four are handed over at once, before the connection runs.
        let mut responses = Vec::new();
        for urgency in [5, 5, 0, 2] {
            assert!(is_ready(&mut client));
            responses.push(client.send_request(request(urgency), true).unwrap().0);
        }
        for response in responses {
            h2.drive(response).await.unwrap();
        }
        drop(client);
        h2.await.unwrap();
    };

    join(srv, h2).await;
}

#[tokio::test]
async fn a_request_waiting_for_a_slot_learns_the_connection_ended() {
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let srv = async move {
        let settings = srv
            .assert_client_handshake_with_settings(frames::settings().max_concurrent_streams(1))
            .await;
        assert_default_settings!(settings);
        srv.recv_frame(get(1, 0, 0)).await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;
        srv.recv_frame(get(3, 5, 0)).await;
        idle_ms(20).await;
        srv.send_frame(frames::go_away(3)).await;
        idle_ms(10).await;
    };

    let h2 = async move {
        let (mut client, mut h2) = handshake(io, PRIORITIES).await;
        let (first, _) = client.send_request(request(0), true).unwrap();
        h2.drive(first).await.unwrap();
        let (_image, _) = client.send_request(request(5), true).unwrap();
        h2.drive(idle_ms(10)).await;
        assert!(!is_ready(&mut client));
        let waiting = poll_fn(|cx| client.poll_ready(cx));
        let error = h2.drive(waiting).await.unwrap_err();
        assert_eq!(error.reason(), Some(Reason::NO_ERROR));
    };

    join(srv, h2).await;
}
