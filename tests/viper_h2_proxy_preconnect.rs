//! VIPER-PATCH(h2-proxy-coalesce): fork tests. A loopback HTTPS proxy
//! selects `h2` and records the bytes each of its connections read from the
//! client, so the tests read the client's HTTP/2 frames per connection: a
//! second TLS connection to the proxy that completes once a session to it
//! exists is dropped unused and its `CONNECT` goes on that session.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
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
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_btls::SslStream;
use wreq::{Client, tls::AlpnProtocol};

const H2_AND_HTTP1: &[u8] = b"\x02h2\x08http/1.1";
const HTTP1_ONLY: &[u8] = b"\x08http/1.1";
const BOTH: &[AlpnProtocol] = &[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1];
/// The HTTP/2 client preface's length (RFC 9113 section 3.4).
const PREFACE: usize = 24;
const HEADERS: u8 = 1;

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

async fn accept_tls(context: &SslContext, stream: TcpStream) -> SslStream<TcpStream> {
    let mut tls = SslStream::new(Ssl::new(context).unwrap(), stream).unwrap();
    Pin::new(&mut tls).accept().await.unwrap();
    tls
}

/// A TLS origin answering every request with `ok`.
async fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let context = context(HTTP1_ONLY);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = accept_tls(&context, stream).await;
            let answer = service_fn(|_: Request<Incoming>| async {
                Ok::<_, io::Error>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            });
            let conn = hyper::server::conn::http1::Builder::new();
            tokio::spawn(conn.serve_connection(TokioIo::new(tls), answer));
        }
    });
    port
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

/// A loopback HTTPS proxy selecting `h2`: its TCP connections in accept
/// order, each with its tap; each `CONNECT` is answered 200 and relayed to
/// the target port.
struct Proxy {
    url: String,
    accepted: Arc<AtomicUsize>,
    taps: Arc<Mutex<Vec<Tap>>>,
}

/// Starts the proxy. With `hold`, a connection after the first finishes its
/// TLS handshake only once the first has carried a `CONNECT`, so the
/// client's session to the proxy exists by then.
async fn proxy(hold: bool) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let taps = Arc::<Mutex<Vec<Tap>>>::default();
    let (count, kept) = (Arc::clone(&accepted), Arc::clone(&taps));
    let connected = Arc::new(watch::channel(false).0);
    let context = context(H2_AND_HTTP1);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let index = count.fetch_add(1, Ordering::SeqCst);
            let tap = Tap::default();
            kept.lock().unwrap().push(Arc::clone(&tap));
            let (context, connected) = (context.clone(), Arc::clone(&connected));
            let mut first = connected.subscribe();
            tokio::spawn(async move {
                if hold && index > 0 {
                    first.wait_for(|seen| *seen).await.unwrap();
                }
                let tls = accept_tls(&context, stream).await;
                let serve = service_fn(move |request: Request<Incoming>| {
                    connected.send_replace(true);
                    connect(request)
                });
                let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                let io = TokioIo::new(Tapped(tls, tap));
                drop(conn.serve_connection(io, serve).await);
            });
        }
    });
    Proxy {
        url,
        accepted,
        taps,
    }
}

/// One `CONNECT`, answered 200 and relayed to the target port.
async fn connect(request: Request<Incoming>) -> io::Result<Response<Empty<Bytes>>> {
    let response = Response::new(Empty::new());
    let port = request.uri().port_u16().unwrap();
    tokio::spawn(async move {
        let mut tunnel = TokioIo::new(hyper::upgrade::on(request).await.unwrap());
        let mut target = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        drop(copy_bidirectional(&mut tunnel, &mut target).await);
    });
    Ok(response)
}

/// A frame the client sent: type, stream and payload.
type Frame = (u8, u32, Vec<u8>);

impl Proxy {
    /// The client's frames on connection `index`, after its preface; none
    /// when it sent no preface.
    fn frames(&self, index: usize) -> Vec<Frame> {
        let bytes = self.taps.lock().unwrap()[index].lock().unwrap().clone();
        let mut rest = bytes.get(PREFACE..).unwrap_or_default();
        let mut frames = Vec::new();
        while rest.len() >= 9 {
            let length = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
            if rest.len() < 9 + length {
                break;
            }
            let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff;
            frames.push((rest[3], stream, rest[9..9 + length].to_vec()));
            rest = &rest[9 + length..];
        }
        frames
    }

    /// The bytes connection `index` read from the client.
    fn read(&self, index: usize) -> usize {
        self.taps.lock().unwrap()[index].lock().unwrap().len()
    }

    /// The streams of connection `index` that carried a HEADERS frame, in
    /// order.
    fn opened(&self, index: usize) -> Vec<u32> {
        let frames = self.frames(index).into_iter();
        frames.filter(|f| f.0 == HEADERS).map(|f| f.1).collect()
    }
}

fn client(proxy: &Proxy) -> Client {
    let config = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(BOTH);
    Client::builder()
        .proxy(config)
        .tls_cert_verification(false)
        .build()
        .unwrap()
}

fn target(port: u16) -> Uri {
    format!("https://127.0.0.1:{port}/").parse().unwrap()
}

/// VIPER-PATCH(h2-proxy-coalesce): two preconnects dial the proxy at once;
/// the second's TLS connection completes once the first's session carries a
/// `CONNECT`, so it is dropped before its preface and its `CONNECT` is
/// stream 3 of that session.
#[tokio::test]
async fn a_second_connection_finding_the_proxys_session_is_dropped_unused() {
    let (port, proxy) = (origin().await, proxy(true).await);
    let client = client(&proxy);
    let outcomes = client.preconnect(target(port), 2, None).await;
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(proxy.opened(0), [1, 3]);
    assert_eq!(proxy.read(1), 0, "no preface on the dropped connection");
    let url = format!("https://127.0.0.1:{port}/");
    let body = client.get(url).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 2);
}
