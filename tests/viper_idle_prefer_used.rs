//! VIPER-PATCH(idle-prefer-used): fork tests. A loopback HTTP/1.1 server
//! answers every request with the index of the connection it came on (from
//! 0, in accept order), its body a moment after its head, and counts the
//! connections it accepted. A request takes the idle connection that has
//! carried a request, the most recently idled of those, before one opened
//! ahead (`pool-preconnect`) that has carried none, even when that one went
//! idle later; it takes the one opened ahead when no used one is idle.

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use wreq::Client;

/// A server's base URL and the count of connections it accepted.
async fn server() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(serve(stream, count.fetch_add(1, Ordering::SeqCst)));
        }
    });
    (url, accepted)
}

async fn serve(mut stream: TcpStream, index: usize) {
    let body = index.to_string();
    let head_answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while stream.read(&mut byte).await.unwrap_or(0) == 1 {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            head.clear();
            stream.write_all(head_answer.as_bytes()).await.unwrap();
            // The connection stays busy until the body is read.
            tokio::time::sleep(Duration::from_millis(100)).await;
            stream.write_all(body.as_bytes()).await.unwrap();
        }
    }
}

/// The index of the connection that served one request to `url`, once its
/// connection is back in the pool.
async fn served(client: &Client, url: &str) -> String {
    let body = client.get(url).send().await.unwrap().text().await.unwrap();
    settle().await;
    body
}

/// Lets a connection whose response was read go back to the pool.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// `count` connections opened ahead to `url`, all of them made.
async fn preconnect(client: &Client, url: &str, count: usize) {
    let outcomes = client.preconnect(url.parse().unwrap(), count, None).await;
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    settle().await;
}

/// A connection opened ahead after the first request's went idle stays
/// idle: the next request takes the used one (most recently idled first
/// would take the new one).
#[tokio::test]
async fn a_request_takes_the_used_connection_before_one_opened_ahead_later() {
    let (url, accepted) = server().await;
    let client = Client::builder().no_proxy().build().unwrap();
    assert_eq!(served(&client, &url).await, "0");
    preconnect(&client, &url, 1).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert_eq!(served(&client, &url).await, "0");
    assert_eq!(served(&client, &url).await, "0");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// A connection opened ahead before the first request also stays idle once
/// the request's connection is back: the first request takes it, then
/// every later one takes the same.
#[tokio::test]
async fn the_connection_that_carried_the_first_request_serves_the_next() {
    let (url, accepted) = server().await;
    let client = Client::builder().no_proxy().build().unwrap();
    preconnect(&client, &url, 2).await;
    let first = served(&client, &url).await;
    assert_eq!(served(&client, &url).await, first);
    assert_eq!(served(&client, &url).await, first);
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// While the used connection is busy, a request takes the one opened ahead
/// rather than opening another.
#[tokio::test]
async fn a_request_takes_the_connection_opened_ahead_while_the_used_one_is_busy() {
    let (url, accepted) = server().await;
    let client = Client::builder().no_proxy().build().unwrap();
    assert_eq!(served(&client, &url).await, "0");
    preconnect(&client, &url, 1).await;
    let busy = client.get(&url).send().await.unwrap();
    assert_eq!(served(&client, &url).await, "1");
    assert_eq!(busy.text().await.unwrap(), "0");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// Among used connections the most recently idled one is taken, as before
/// the patch, and a connection opened ahead later is still passed over.
#[tokio::test]
async fn among_used_connections_the_most_recently_idled_is_taken() {
    let (url, accepted) = server().await;
    let client = Client::builder().no_proxy().build().unwrap();
    let a = client.get(&url).send().await.unwrap();
    let b = client.get(&url).send().await.unwrap();
    assert_eq!(a.text().await.unwrap(), "0");
    settle().await;
    assert_eq!(b.text().await.unwrap(), "1");
    settle().await;
    preconnect(&client, &url, 1).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
    assert_eq!(served(&client, &url).await, "1");
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}
