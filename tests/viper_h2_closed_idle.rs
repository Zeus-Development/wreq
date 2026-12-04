//! VIPER-PATCH(h2-closed-idle): fork tests. A loopback h2c server answers
//! every request with the index of the connection it came on (from 0, in
//! accept order) and closes its connections on demand, with no GOAWAY; a
//! connector layer tells when the client dropped each connection. A new
//! HTTP/2 connection made after the pooled one closed joins the pool, so
//! the next request takes it and no third connection is made.

use std::{
    convert::Infallible,
    future::Future,
    net::Ipv4Addr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
};
use tower::{BoxError, Layer, Service};
use wreq::{Body, Client, Conn, Unnameable};

/// A loopback h2c server: its base URL, the count of connections it
/// accepted, and a sender whose every send closes the connections open.
async fn server() -> (String, Arc<AtomicUsize>, watch::Sender<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let (close, closing) = watch::channel(());
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let index = count.fetch_add(1, Ordering::SeqCst);
            let mut closing = closing.clone();
            closing.mark_unchanged();
            tokio::spawn(async move {
                let answer = hyper::service::service_fn(move |_| async move {
                    Ok::<_, Infallible>(http::Response::new(Body::from(index.to_string())))
                });
                let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                let serving = builder.serve_connection(TokioIo::new(stream), answer);
                // Dropping the connection closes its socket, with no GOAWAY.
                tokio::select! {
                    _ = serving => {}
                    _ = closing.changed() => {}
                }
            });
        }
    });
    (url, accepted, close)
}

/// A connector layer giving each connection a guard that notifies when
/// the client drops it.
#[derive(Clone, Default)]
struct Dropped(Arc<Notify>);

/// Notifies once its connection is dropped.
struct Guard(Arc<Notify>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[derive(Clone)]
struct Guarding<S>(S, Dropped);

impl<S> Layer<S> for Dropped {
    type Service = Guarding<S>;
    fn layer(&self, inner: S) -> Guarding<S> {
        Guarding(inner, self.clone())
    }
}

impl<S> Service<Unnameable> for Guarding<S>
where
    S: Service<Unnameable, Response = Conn, Error = BoxError>,
    S::Future: Send + 'static,
{
    type Response = Conn;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: Unnameable) -> Self::Future {
        let notify = Arc::clone(&(self.1).0);
        let connecting = self.0.call(target);
        Box::pin(async move {
            let conn = connecting.await?;
            Ok(conn.with_guard(Box::new(Guard(notify))))
        })
    }
}

/// An h2c client with the guarding layer.
fn client(dropped: &Dropped) -> Client {
    Client::builder()
        .http2_only()
        .no_proxy()
        .connector_layer(dropped.clone())
        .build()
        .unwrap()
}

/// The index of the connection that answered a request to `url`.
async fn answered_on(client: &Client, url: &str) -> String {
    client.get(url).send().await.unwrap().text().await.unwrap()
}

/// The server closes the pooled connection; once the client dropped it, a
/// preconnect's connection joins the pool and serves the next request. The
/// guard drops with the closed connection's I/O, which wakes its dispatch
/// task; on the current-thread runtime that task has run, and the entry
/// reads closed, by the time the preconnect, which awaits its own connect
/// first, pools its connection.
#[tokio::test]
async fn a_preconnect_after_the_peer_closed_the_pooled_connection_serves_the_next_request() {
    let (url, accepted, close) = server().await;
    let dropped = Dropped::default();
    let client = client(&dropped);
    assert_eq!(answered_on(&client, &url).await, "0");
    close.send(()).unwrap();
    let wait = tokio::time::timeout(Duration::from_secs(10), dropped.0.notified());
    wait.await.expect("the client drops the closed connection");
    let uri: http::Uri = url.parse().unwrap();
    let opened = client.preconnect(uri, 1, None).await;
    assert!(opened.iter().all(Result::is_ok), "{opened:?}");
    assert_eq!(
        answered_on(&client, &url).await,
        "1",
        "the preconnected one"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2, "no third connection");
}

/// An open pooled HTTP/2 connection still keeps a second one out of the
/// pool: the next request takes the first.
#[tokio::test]
async fn an_open_pooled_connection_still_keeps_a_second_out() {
    let (url, accepted, _close) = server().await;
    let client = client(&Dropped::default());
    assert_eq!(answered_on(&client, &url).await, "0");
    let uri: http::Uri = url.parse().unwrap();
    let opened = client.preconnect(uri, 1, None).await;
    assert!(opened.iter().all(Result::is_ok), "{opened:?}");
    assert_eq!(answered_on(&client, &url).await, "0", "the first one");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}
