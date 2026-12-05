//! VIPER-PATCH(h2-ip-pool): fork tests. A loopback h2c server answers every
//! request with the index of the connection it came on (from 0, in accept
//! order) and the request's authority, and closes its connections on
//! demand. A connector layer coalesces each attempt for `b.test` into the
//! HTTP/2 connection it saw made first, as a browser pools a session by IP
//! address: the request goes on that connection, and with that connection
//! closed it connects, the layer told not to coalesce it again. The layer
//! also reads each connection's peer certificate.

use std::{
    convert::Infallible,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use btls::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    ssl::{Ssl, SslContext, SslMethod},
    x509::{X509, X509Builder, X509NameBuilder},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Notify, watch},
};
use tokio_btls::SslStream;
use tower::{BoxError, Layer, Service};
use wreq::{Body, Client, Coalesced, Conn, PoolKey, Unnameable};

/// A loopback h2c server: its address, the count of connections it
/// accepted, and a sender whose every send closes the connections open.
async fn server() -> (SocketAddr, Arc<Mutex<usize>>, watch::Sender<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(Mutex::new(0));
    let (close, closing) = watch::channel(());
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let index = {
                let mut count = count.lock().unwrap();
                *count += 1;
                *count - 1
            };
            let mut closing = closing.clone();
            closing.mark_unchanged();
            tokio::spawn(async move {
                let answer = hyper::service::service_fn(move |request: http::Request<_>| {
                    let authority = request.uri().authority().map(|a| a.host().to_owned());
                    let body = format!("{index} {}", authority.unwrap_or_default());
                    async move { Ok::<_, Infallible>(http::Response::new(Body::from(body))) }
                });
                let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                let serving = builder.serve_connection(TokioIo::new(stream), answer);
                tokio::select! {
                    _ = serving => {}
                    _ = closing.changed() => {}
                }
            });
        }
    });
    (addr, accepted, close)
}

/// What the layer saw: the key of the first HTTP/2 connection made, each
/// attempt's host and whether it could be coalesced, the peer certificates
/// of the connections made, and a notice when one is dropped.
#[derive(Clone, Default)]
struct Pooling {
    first: Arc<Mutex<Option<PoolKey>>>,
    attempts: Arc<Mutex<Vec<(String, bool)>>>,
    certificates: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    dropped: Arc<Notify>,
}

/// Notifies once its connection is dropped.
struct Guard(Arc<Notify>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[derive(Clone)]
struct Coalescing<S>(S, Pooling);

impl<S> Layer<S> for Pooling {
    type Service = Coalescing<S>;
    fn layer(&self, inner: S) -> Coalescing<S> {
        Coalescing(inner, self.clone())
    }
}

impl<S> Service<Unnameable> for Coalescing<S>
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
        let seen = self.1.clone();
        let host = target.uri().host().unwrap_or_default().to_owned();
        let coalescing = target.coalescing();
        seen.attempts
            .lock()
            .unwrap()
            .push((host.clone(), coalescing));
        let first = seen.first.lock().unwrap().clone();
        if let Some(first) = first.filter(|_| coalescing && host == "b.test") {
            return Box::pin(async move { Err(Coalesced(first).into()) });
        }
        let key = target.pool_key();
        let connecting = self.0.call(target);
        Box::pin(async move {
            let conn = connecting.await?;
            let certificate = conn.peer_certificate().map(|der| der.to_vec());
            seen.certificates.lock().unwrap().push(certificate);
            seen.first.lock().unwrap().get_or_insert(key);
            Ok(conn.with_guard(Box::new(Guard(Arc::clone(&seen.dropped)))))
        })
    }
}

/// An h2c client with the coalescing layer, `b.test` resolving to `addr`.
fn client(pooling: &Pooling, addr: SocketAddr) -> Client {
    Client::builder()
        .http2_only()
        .no_proxy()
        .resolve("b.test", addr)
        .connector_layer(pooling.clone())
        .build()
        .unwrap()
}

/// The connection index and authority host that answered `url`.
async fn answered(client: &Client, url: &str) -> String {
    client.get(url).send().await.unwrap().text().await.unwrap()
}

/// `b.test`'s request goes on the connection made for `127.0.0.1`: one
/// connection, two authorities.
#[tokio::test]
async fn a_coalesced_request_goes_on_the_other_keys_connection() {
    let (addr, accepted, _close) = server().await;
    let pooling = Pooling::default();
    let client = client(&pooling, addr);
    assert_eq!(
        answered(&client, &format!("http://{addr}/")).await,
        "0 127.0.0.1"
    );
    let b = format!("http://b.test:{}/", addr.port());
    assert_eq!(answered(&client, &b).await, "0 b.test");
    assert_eq!(answered(&client, &b).await, "0 b.test", "again");
    assert_eq!(*accepted.lock().unwrap(), 1);
}

/// With the first connection closed, the coalesced request finds no open
/// connection of that key and connects, its second attempt not coalescing.
#[tokio::test]
async fn with_that_connection_closed_the_request_connects() {
    let (addr, accepted, close) = server().await;
    let pooling = Pooling::default();
    let client = client(&pooling, addr);
    assert_eq!(
        answered(&client, &format!("http://{addr}/")).await,
        "0 127.0.0.1"
    );
    close.send(()).unwrap();
    let wait = tokio::time::timeout(Duration::from_secs(10), pooling.dropped.notified());
    wait.await.expect("the client drops the closed connection");
    let b = format!("http://b.test:{}/", addr.port());
    assert_eq!(answered(&client, &b).await, "1 b.test");
    assert_eq!(*accepted.lock().unwrap(), 2);
    let attempts = pooling.attempts.lock().unwrap().clone();
    let b_attempts: Vec<bool> = attempts
        .iter()
        .filter(|(host, _)| host == "b.test")
        .map(|(_, coalescing)| *coalescing)
        .collect();
    assert_eq!(b_attempts, [true, false]);
}

/// A preconnect the layer coalesces opens nothing and succeeds.
#[tokio::test]
async fn a_coalesced_preconnect_opens_nothing() {
    let (addr, accepted, _close) = server().await;
    let pooling = Pooling::default();
    let client = client(&pooling, addr);
    assert_eq!(
        answered(&client, &format!("http://{addr}/")).await,
        "0 127.0.0.1"
    );
    let uri: http::Uri = format!("http://b.test:{}/", addr.port()).parse().unwrap();
    let opened = client.preconnect(uri, 1, None).await;
    assert!(opened.iter().all(Result::is_ok), "{opened:?}");
    assert_eq!(*accepted.lock().unwrap(), 1);
}

/// A self-signed P-256 certificate and its key.
fn certificate() -> (X509, PKey<btls::pkey::Private>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "origin").unwrap();
    let name = name.build();
    let mut cert = X509Builder::new().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    (cert.build(), key)
}

/// The layer reads the certificate a TLS origin presented, and none on a
/// plain-text connection.
#[tokio::test]
async fn a_layer_reads_the_peer_certificate() {
    let (cert, key) = certificate();
    let der = cert.to_der().unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_private_key(&key).unwrap();
    context.set_certificate(&cert).unwrap();
    let context = context.build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = SslStream::new(Ssl::new(&context).unwrap(), stream).unwrap();
        Pin::new(&mut tls).accept().await.unwrap();
        let (mut head, mut buffer) = (Vec::new(), [0_u8; 1024]);
        while let Ok(read @ 1..) = tls.read(&mut buffer).await {
            head.extend_from_slice(&buffer[..read]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                let response = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                tls.write_all(response).await.ok();
                break;
            }
        }
    });
    let pooling = Pooling::default();
    let tls = Client::builder()
        .no_proxy()
        .tls_cert_verification(false)
        .connector_layer(pooling.clone())
        .build()
        .unwrap();
    tls.get(format!("https://127.0.0.1:{port}/"))
        .send()
        .await
        .unwrap();
    let (addr, _, _close) = server().await;
    let plain = client(&pooling, addr);
    answered(&plain, &format!("http://{addr}/")).await;
    let certificates = pooling.certificates.lock().unwrap().clone();
    assert_eq!(certificates, [Some(der), None]);
}
