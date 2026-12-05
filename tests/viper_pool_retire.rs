//! VIPER-PATCH(pool-retire): fork tests. `Client::retire_pooled` drops the
//! idle connections at once, keeps a request in flight to its end on a
//! connection that is then not reused, closes an HTTP/2 connection without a
//! GOAWAY (a client dropped without a retire still sends one), and makes a
//! connect in progress again; later requests open new connections.

use std::{
    convert::Infallible,
    future::Future,
    io,
    net::Ipv4Addr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, mpsc},
};
use tower::{BoxError, Layer, Service};
use wreq::{Body, Client, Conn, Unnameable};

const WAIT: Duration = Duration::from_secs(10);
/// The HTTP/2 client connection preface (RFC 9113 section 3.4).
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// The GOAWAY frame type.
const GOAWAY: u8 = 7;

/// A loopback HTTP/1.1 server: its base URL, the count of connections it
/// accepted, and the index of each connection as it ends. Each answer is
/// the index of its connection, its body `delay` after its head.
async fn h1_server(delay: Duration) -> (String, Arc<AtomicUsize>, mpsc::UnboundedReceiver<usize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let (ended, ends) = mpsc::unbounded_channel();
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let index = count.fetch_add(1, Ordering::SeqCst);
            let ended = ended.clone();
            tokio::spawn(async move {
                serve_h1(stream, index, delay).await;
                let _ = ended.send(index);
            });
        }
    });
    (url, accepted, ends)
}

async fn serve_h1(mut stream: TcpStream, index: usize, delay: Duration) {
    let body = index.to_string();
    let head_answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while stream.read(&mut byte).await.unwrap_or(0) == 1 {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            head.clear();
            stream.write_all(head_answer.as_bytes()).await.unwrap();
            tokio::time::sleep(delay).await;
            stream.write_all(body.as_bytes()).await.unwrap();
        }
    }
}

/// A stream that keeps a copy of every byte read from it.
struct Tap(TcpStream, Arc<Mutex<Vec<u8>>>);

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.0).poll_read(cx, buf);
        let new = buf.filled()[before..].to_vec();
        self.1.lock().unwrap().extend_from_slice(&new);
        read
    }
}

impl AsyncWrite for Tap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The frame types in the bytes an HTTP/2 client sent.
fn frame_types(bytes: &[u8]) -> Vec<u8> {
    let mut rest = bytes.strip_prefix(PREFACE).unwrap_or(bytes);
    let mut types = Vec::new();
    while rest.len() >= 9 {
        let length = usize::from(rest[0]) << 16 | usize::from(rest[1]) << 8 | usize::from(rest[2]);
        types.push(rest[3]);
        rest = &rest[(9 + length).min(rest.len())..];
    }
    types
}

/// A loopback h2c server answering with the index of each connection; as
/// each connection ends, the frame types its client sent.
async fn h2_server() -> (String, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let (ended, ends) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut index = 0usize;
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (this, ended) = (index, ended.clone());
            index += 1;
            tokio::spawn(async move {
                let read = Arc::new(Mutex::new(Vec::new()));
                let answer = hyper::service::service_fn(move |_| async move {
                    Ok::<_, Infallible>(http::Response::new(Body::from(this.to_string())))
                });
                let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                let tap = TokioIo::new(Tap(stream, Arc::clone(&read)));
                let _ = builder.serve_connection(tap, answer).await;
                let bytes = read.lock().unwrap().clone();
                let _ = ended.send(frame_types(&bytes));
            });
        }
    });
    (url, ends)
}

async fn answered_on(client: &Client, url: &str) -> String {
    client.get(url).send().await.unwrap().text().await.unwrap()
}

/// The idle HTTP/1.1 connection closes at the retire; the next request
/// opens a new one.
#[tokio::test]
async fn an_idle_http1_connection_closes_at_the_retire() {
    let (url, accepted, mut ends) = h1_server(Duration::ZERO).await;
    let client = Client::builder().no_proxy().build().unwrap();
    assert_eq!(answered_on(&client, &url).await, "0");
    assert_eq!(client.retire_pooled(), 1);
    let ended = tokio::time::timeout(WAIT, ends.recv())
        .await
        .expect("closed");
    assert_eq!(ended, Some(0));
    assert_eq!(answered_on(&client, &url).await, "1");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// A request in flight at the retire completes; its connection then closes
/// rather than serving the next request.
#[tokio::test]
async fn a_request_in_flight_at_the_retire_completes_on_a_connection_not_reused() {
    let (url, accepted, mut ends) = h1_server(Duration::from_millis(300)).await;
    let client = Client::builder().no_proxy().build().unwrap();
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(
        client.retire_pooled(),
        0,
        "nothing idle: the request holds it"
    );
    assert_eq!(response.text().await.unwrap(), "0");
    let ended = tokio::time::timeout(WAIT, ends.recv())
        .await
        .expect("closed");
    assert_eq!(ended, Some(0));
    assert_eq!(answered_on(&client, &url).await, "1");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// A retired HTTP/2 connection closes with no GOAWAY, and the next request
/// opens a new one; dropping a client without a retire still sends one.
#[tokio::test]
async fn a_retired_http2_connection_closes_without_a_goaway() {
    let (url, mut ends) = h2_server().await;
    let client = Client::builder().http2_only().no_proxy().build().unwrap();
    assert_eq!(answered_on(&client, &url).await, "0");
    assert_eq!(client.retire_pooled(), 1);
    let retired = tokio::time::timeout(WAIT, ends.recv())
        .await
        .expect("closed")
        .unwrap();
    assert!(!retired.is_empty(), "the client's frames");
    assert!(!retired.contains(&GOAWAY), "no GOAWAY: {retired:?}");
    assert_eq!(answered_on(&client, &url).await, "1");
    drop(client);
    let dropped = tokio::time::timeout(WAIT, ends.recv())
        .await
        .expect("closed")
        .unwrap();
    assert_eq!(dropped.last(), Some(&GOAWAY), "{dropped:?}");
}

/// A connector layer whose first connect waits for `gate` before it
/// starts, and that counts its calls.
#[derive(Clone)]
struct Gated(Arc<Notify>, Arc<Notify>, Arc<AtomicUsize>);

#[derive(Clone)]
struct GatedService<S>(S, Gated);

impl<S> Layer<S> for Gated {
    type Service = GatedService<S>;
    fn layer(&self, inner: S) -> GatedService<S> {
        GatedService(inner, self.clone())
    }
}

impl<S> Service<Unnameable> for GatedService<S>
where
    S: Service<Unnameable, Response = Conn, Error = BoxError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Conn;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: Unnameable) -> Self::Future {
        let Gated(started, gate, calls) = self.1.clone();
        let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
        let connecting = self.0.call(target);
        Box::pin(async move {
            if first {
                started.notify_one();
                gate.notified().await;
            }
            connecting.await
        })
    }
}

/// A connect in progress at the retire is dropped and made again: the
/// request completes on the second, and the first never reached the server.
#[tokio::test]
async fn a_connect_in_progress_at_the_retire_is_made_again() {
    let (url, accepted, _ends) = h1_server(Duration::ZERO).await;
    let gated = Gated(Arc::default(), Arc::default(), Arc::default());
    let client = Client::builder()
        .no_proxy()
        .connector_layer(gated.clone())
        .build()
        .unwrap();
    let request = tokio::spawn({
        let (client, url) = (client.clone(), url.clone());
        async move { answered_on(&client, &url).await }
    });
    tokio::time::timeout(WAIT, gated.0.notified())
        .await
        .expect("connect started");
    assert_eq!(client.retire_pooled(), 0);
    let answered = tokio::time::timeout(WAIT, request).await.expect("answered");
    assert_eq!(answered.unwrap(), "0");
    assert_eq!(
        gated.2.load(Ordering::SeqCst),
        2,
        "the connect was made again"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
