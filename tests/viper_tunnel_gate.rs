//! VIPER-PATCH(preconnect-tunnel-gate): fork tests. A connector layer sets
//! a gate on each attempt. Shut when the attempt starts, it opens no
//! socket. Shut once it has started (open at the first ask, shut at the
//! next), the attempt's socket is dropped before its first committing byte,
//! on every route: a direct connection's TLS ClientHello, an HTTP proxy's
//! `CONNECT`, a SOCKS5 proxy's greeting, and a `CONNECT` stream on an
//! HTTP/2 proxy's session. Open, each writes as before. A preconnect a shut
//! gate stopped takes the HTTP/2 connection of its key when there is one,
//! and ends after its one attempt when there is none.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use btls::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    ssl::{AlpnError, Ssl, SslContext, SslMethod, select_next_proto},
    x509::{X509Builder, X509NameBuilder},
};
use bytes::Bytes;
use http::Uri;
use http_body_util::{Empty, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_btls::SslStream;
use tower::{BoxError, Layer, Service};
use wreq::{Client, Conn, Unnameable, tls::AlpnProtocol};

const H2: &[u8] = b"\x02h2";
const H2_AND_HTTP1: &[u8] = b"\x02h2\x08http/1.1";
const BOTH: &[AlpnProtocol] = &[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1];
/// The HTTP/2 client preface's length (RFC 9113 section 3.4).
const PREFACE: usize = 24;
const HEADERS: u8 = 1;

/// The gate every attempt gets: how many times any was asked, and the ask
/// from which on it is shut ([`OPEN`] never, [`SHUT`] always); and how many
/// attempts the layer saw.
#[derive(Clone)]
struct Gate {
    asks: Arc<AtomicUsize>,
    shut_from: Arc<AtomicUsize>,
    attempts: Arc<AtomicUsize>,
}

const OPEN: usize = usize::MAX;
const SHUT: usize = 0;
/// Open when the attempt starts, shut at its first committing byte: a
/// session of its key came up while it connected.
const AFTER_START: usize = 1;

#[derive(Clone)]
struct Gating<S>(S, Gate);

impl<S> Layer<S> for Gate {
    type Service = Gating<S>;
    fn layer(&self, inner: S) -> Gating<S> {
        Gating(inner, self.clone())
    }
}

impl<S> Service<Unnameable> for Gating<S>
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

    fn call(&mut self, mut target: Unnameable) -> Self::Future {
        let gate = self.1.clone();
        gate.attempts.fetch_add(1, Ordering::SeqCst);
        target.set_gate(move || {
            let ask = gate.asks.fetch_add(1, Ordering::SeqCst);
            ask < gate.shut_from.load(Ordering::SeqCst)
        });
        Box::pin(self.0.call(target))
    }
}

fn gate(shut_from: usize) -> Gate {
    Gate {
        asks: Arc::default(),
        shut_from: Arc::new(AtomicUsize::new(shut_from)),
        attempts: Arc::default(),
    }
}

/// A loopback listener that reads what each connection writes first (up to
/// 4 KiB, or nothing when the client closes first), keeps its length, and
/// closes it.
struct Listener {
    port: u16,
    read: Arc<Mutex<Vec<usize>>>,
}

async fn listener() -> Listener {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let read = Arc::<Mutex<Vec<usize>>>::default();
    let kept = Arc::clone(&read);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let kept = Arc::clone(&kept);
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                kept.lock().unwrap().push(n);
            });
        }
    });
    Listener { port, read }
}

impl Listener {
    /// The first read of each connection, once `count` have ended.
    async fn reads(&self, count: usize) -> Vec<usize> {
        for _ in 0..500 {
            if self.read.lock().unwrap().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.read.lock().unwrap().clone()
    }
}

fn client(gate: &Gate, proxy: Option<wreq::Proxy>) -> Client {
    let builder = Client::builder()
        .connector_layer(gate.clone())
        .tls_cert_verification(false);
    let builder = match proxy {
        Some(proxy) => builder.proxy(proxy),
        None => builder.no_proxy(),
    };
    builder.build().unwrap()
}

fn target(port: u16) -> Uri {
    format!("https://127.0.0.1:{port}/").parse().unwrap()
}

/// One preconnect's outcome, which must come within 5 seconds: a shut gate
/// never starts the attempt again.
async fn preconnect(client: &Client, uri: Uri) -> wreq::Result<()> {
    let outcomes = tokio::time::timeout(Duration::from_secs(5), client.preconnect(uri, 1, None));
    let mut outcomes = outcomes.await.expect("the preconnect ends");
    outcomes.pop().unwrap()
}

/// Shut when the attempt starts, the gate opens no socket; with no
/// connection of its key to take, the preconnect ends after that one
/// attempt and one ask, never starting again.
#[tokio::test]
async fn a_gate_shut_at_the_start_opens_no_socket_and_ends_after_one_attempt() {
    let origin = listener().await;
    let shut = gate(SHUT);
    let client = client(&shut, None);
    assert!(preconnect(&client, target(origin.port)).await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(origin.read.lock().unwrap().is_empty(), "no TCP connection");
    assert_eq!(shut.attempts.load(Ordering::SeqCst), 1, "one attempt");
    assert_eq!(shut.asks.load(Ordering::SeqCst), 1, "one ask");
}

#[tokio::test]
async fn a_shut_gate_stops_a_direct_connection_before_its_client_hello() {
    let origin = listener().await;
    let shut = client(&gate(AFTER_START), None);
    assert!(preconnect(&shut, target(origin.port)).await.is_err());
    assert_eq!(origin.reads(1).await, [0], "no ClientHello");
    let open = client(&gate(OPEN), None);
    let _failed = preconnect(&open, target(origin.port)).await;
    let reads = origin.reads(2).await;
    assert!(reads[1] > 0, "an open gate's ClientHello: {reads:?}");
}

#[tokio::test]
async fn a_shut_gate_stops_an_http_proxy_tunnel_before_its_connect() {
    let proxy = listener().await;
    let url = format!("http://127.0.0.1:{}", proxy.port);
    let route = || Some(wreq::Proxy::all(&url).unwrap());
    let shut = client(&gate(AFTER_START), route());
    assert!(preconnect(&shut, target(1)).await.is_err());
    assert_eq!(proxy.reads(1).await, [0], "no CONNECT");
    let open = client(&gate(OPEN), route());
    let _failed = preconnect(&open, target(1)).await;
    let reads = proxy.reads(2).await;
    assert!(reads[1] > 0, "an open gate's CONNECT: {reads:?}");
}

#[cfg(feature = "socks")]
#[tokio::test]
async fn a_shut_gate_stops_a_socks5_tunnel_before_its_greeting() {
    let proxy = listener().await;
    let url = format!("socks5://127.0.0.1:{}", proxy.port);
    let route = || Some(wreq::Proxy::all(&url).unwrap());
    let shut = client(&gate(AFTER_START), route());
    assert!(preconnect(&shut, target(1)).await.is_err());
    assert_eq!(proxy.reads(1).await, [0], "no greeting, so no connect request");
    let open = client(&gate(OPEN), route());
    let _failed = preconnect(&open, target(1)).await;
    let reads = proxy.reads(2).await;
    assert!(reads[1] > 0, "an open gate's greeting: {reads:?}");
}

#[tokio::test]
async fn a_shut_gate_opens_no_connect_stream_on_an_http2_proxys_session() {
    let (origin, proxy) = (http1_origin().await, h2_proxy().await);
    let route = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(BOTH);
    let open = gate(AFTER_START);
    let client = client(&open, Some(route));
    assert!(preconnect(&client, target(origin)).await.is_err());
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.streams(0).await, 0, "the session, but no CONNECT stream");
    open.shut_from.store(OPEN, Ordering::SeqCst);
    preconnect(&client, target(origin)).await.unwrap();
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1, "the same session");
    assert_eq!(proxy.streams(1).await, 1, "an open gate's CONNECT stream");
}

/// Resolves every name to loopback; the first lookup waits until
/// `released`, so the attempt that made it dials once the test says.
#[derive(Clone)]
struct HeldFirst {
    calls: Arc<AtomicUsize>,
    released: Arc<watch::Sender<bool>>,
}

impl wreq::dns::Resolve for HeldFirst {
    fn resolve(&self, _: wreq::dns::Name) -> wreq::dns::Resolving {
        let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
        let mut released = self.released.subscribe();
        Box::pin(async move {
            if first {
                let _released = released.wait_for(|released| *released).await;
            }
            let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
            let addrs: wreq::dns::Addrs = Box::new(std::iter::once(loopback));
            Ok(addrs)
        })
    }
}

/// A preconnect whose dial started before its key had a connection, and
/// whose gate is shut by the time it would send its ClientHello, takes the
/// HTTP/2 connection made meanwhile: one TLS connection, and the request
/// rides it.
#[tokio::test]
async fn a_preconnect_a_shut_gate_stopped_takes_its_keys_http2_connection() {
    let origin = h2_origin().await;
    let open = gate(OPEN);
    let resolver = HeldFirst {
        calls: Arc::default(),
        released: Arc::new(watch::channel(false).0),
    };
    let client = Client::builder()
        .connector_layer(open.clone())
        .tls_cert_verification(false)
        .no_proxy()
        .dns_resolver(resolver.clone())
        .build()
        .unwrap();
    let uri: Uri = format!("https://gate.test:{}/", origin.port).parse().unwrap();
    let later = tokio::spawn(client.preconnect(uri.clone(), 1, None));
    while resolver.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    preconnect(&client, uri.clone()).await.unwrap();
    open.shut_from.store(SHUT, Ordering::SeqCst);
    resolver.released.send_replace(true);
    let later = tokio::time::timeout(Duration::from_secs(5), later).await;
    later.expect("the later preconnect ends").unwrap().pop().unwrap().unwrap();
    for _ in 0..100 {
        if origin.accepted.load(Ordering::SeqCst) == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(origin.accepted.load(Ordering::SeqCst), 2, "the later one dialled");
    assert_eq!(origin.handshakes.load(Ordering::SeqCst), 1, "one TLS connection");
    let body = client.get(uri).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
    assert_eq!(origin.handshakes.load(Ordering::SeqCst), 1);
}

/// A self-signed TLS context selecting from `select`; the client in these
/// tests does not verify.
fn context(select: &'static [u8]) -> SslContext {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key: PKey<Private> = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "loopback")
        .unwrap();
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
    let mut builder = SslContext::builder(SslMethod::tls()).unwrap();
    builder.set_private_key(&key).unwrap();
    builder.set_certificate(&cert.build()).unwrap();
    builder.set_alpn_select_callback(move |_, client| {
        select_next_proto(select, client).ok_or(AlpnError::NOACK)
    });
    builder.build()
}

async fn accept_tls(context: &SslContext, stream: TcpStream) -> Option<SslStream<TcpStream>> {
    let mut tls = SslStream::new(Ssl::new(context).unwrap(), stream).unwrap();
    Pin::new(&mut tls).accept().await.ok()?;
    Some(tls)
}

fn ok(_: Request<Incoming>) -> impl Future<Output = io::Result<Response<Full<Bytes>>>> {
    std::future::ready(Ok(Response::new(Full::new(Bytes::from_static(b"ok")))))
}

/// A TLS origin speaking HTTP/1.1, answering `ok`.
async fn http1_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let context = context(b"\x08http/1.1");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Some(tls) = accept_tls(&context, stream).await else {
                continue;
            };
            let conn = hyper::server::conn::http1::Builder::new();
            tokio::spawn(conn.serve_connection(TokioIo::new(tls), service_fn(ok)));
        }
    });
    port
}

/// A TLS origin selecting `h2`, answering `ok`: its TCP connections and its
/// completed TLS handshakes.
struct H2Origin {
    port: u16,
    accepted: Arc<AtomicUsize>,
    handshakes: Arc<AtomicUsize>,
}

async fn h2_origin() -> H2Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted, handshakes) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
    let (count, shaken) = (Arc::clone(&accepted), Arc::clone(&handshakes));
    let context = context(H2);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let (context, shaken) = (context.clone(), Arc::clone(&shaken));
            tokio::spawn(async move {
                let Some(tls) = accept_tls(&context, stream).await else {
                    return;
                };
                shaken.fetch_add(1, Ordering::SeqCst);
                let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                drop(conn.serve_connection(TokioIo::new(tls), service_fn(ok)).await);
            });
        }
    });
    H2Origin {
        port,
        accepted,
        handshakes,
    }
}

/// The bytes one proxy connection read from the client.
type Tap = Arc<Mutex<Vec<u8>>>;

/// A proxy connection's TLS stream, keeping what it reads in its tap.
struct Tapped(SslStream<TcpStream>, Tap);

impl AsyncRead for Tapped {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.0).poll_read(cx, buf);
        let new = buf.filled()[before..].to_vec();
        self.1.lock().unwrap().extend(new);
        read
    }
}

impl AsyncWrite for Tapped {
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

/// A loopback HTTPS proxy selecting `h2`, each `CONNECT` answered 200 and
/// relayed to the target port: its TCP connections and each one's tap.
struct H2Proxy {
    url: String,
    accepted: Arc<AtomicUsize>,
    taps: Arc<Mutex<Vec<Tap>>>,
}

async fn h2_proxy() -> H2Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let accepted = Arc::<AtomicUsize>::default();
    let taps = Arc::<Mutex<Vec<Tap>>>::default();
    let (count, kept) = (Arc::clone(&accepted), Arc::clone(&taps));
    let context = context(H2_AND_HTTP1);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let tap = Tap::default();
            kept.lock().unwrap().push(Arc::clone(&tap));
            let context = context.clone();
            tokio::spawn(async move {
                let Some(tls) = accept_tls(&context, stream).await else {
                    return;
                };
                let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                let io = TokioIo::new(Tapped(tls, tap));
                drop(conn.serve_connection(io, service_fn(connect)).await);
            });
        }
    });
    H2Proxy {
        url,
        accepted,
        taps,
    }
}

/// One `CONNECT`, answered 200 and relayed to the target port.
async fn connect(request: Request<Incoming>) -> io::Result<Response<Empty<Bytes>>> {
    let port = request.uri().port_u16().unwrap();
    tokio::spawn(async move {
        let mut tunnel = TokioIo::new(hyper::upgrade::on(request).await.unwrap());
        let mut target = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        drop(copy_bidirectional(&mut tunnel, &mut target).await);
    });
    Ok(Response::new(Empty::new()))
}

impl H2Proxy {
    /// The HEADERS frames the client sent on the proxy's first connection,
    /// waiting up to a second for `count` of them: the `CONNECT` streams.
    async fn streams(&self, count: usize) -> usize {
        let mut found = 0;
        for _ in 0..100 {
            found = self.headers();
            if found >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        found
    }

    fn headers(&self) -> usize {
        let bytes = self.taps.lock().unwrap()[0].lock().unwrap().clone();
        let mut rest = bytes.get(PREFACE..).unwrap_or_default();
        let mut found = 0;
        while rest.len() >= 9 {
            let length = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
            if rest.len() < 9 + length {
                break;
            }
            found += usize::from(rest[3] == HEADERS);
            rest = &rest[9 + length..];
        }
        found
    }
}
