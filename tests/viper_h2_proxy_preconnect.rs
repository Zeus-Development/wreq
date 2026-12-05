//! VIPER-PATCH(h2-proxy-coalesce) and VIPER-PATCH(h2-request-407-end):
//! fork tests. A loopback HTTPS proxy selects `h2` and records the bytes each
//! of its connections read from the client, so the tests read the client's
//! HTTP/2 frames per connection: a second TLS connection to the proxy that
//! completes once a session to it exists is dropped unused and its `CONNECT`
//! goes on that session; a preconnect's `CONNECT` stream answered 407 is
//! reset with `CANCEL`, a request's is ended with an empty `DATA` frame
//! carrying `END_STREAM`, with no reset. VIPER-PATCH(h2-proxy-partition):
//! the session is one per request group, so two groups' tunnels, requests
//! or preconnects, go on two connections to the proxy.

use std::{
    io,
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
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_btls::SslStream;
use wreq::{Client, Group, ProxyFailure, ProxyFailureKind, tls::AlpnProtocol};

const H2_AND_HTTP1: &[u8] = b"\x02h2\x08http/1.1";
const HTTP1_ONLY: &[u8] = b"\x08http/1.1";
const BOTH: &[AlpnProtocol] = &[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1];
/// The HTTP/2 client preface's length (RFC 9113 section 3.4).
const PREFACE: usize = 24;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const DATA: u8 = 0;
/// RST_STREAM's `CANCEL` error code (RFC 9113 section 7).
const CANCEL: u32 = 8;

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
/// the target port (hyper), or, with `auth`, 407 by http2's server (a
/// HEADERS frame ending the stream), the stream kept until the client ends
/// it, as a recording proxy keeps it: hyper's server resets a `CONNECT` it
/// answered with another status itself (`NO_ERROR`), before any client
/// reset.
struct Proxy {
    url: String,
    accepted: Arc<AtomicUsize>,
    taps: Arc<Mutex<Vec<Tap>>>,
}

/// Starts the proxy. With `hold`, a connection after the first finishes its
/// TLS handshake only once the first has carried a `CONNECT`, so the
/// client's session to the proxy exists by then.
async fn proxy(auth: bool, hold: bool) -> Proxy {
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
                if auth {
                    connected.send_replace(true);
                    return challenge(Tapped(tls, tap)).await;
                }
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

/// Answers every stream of `io` 407, ending it, and keeps each until the
/// client ends or resets it.
async fn challenge(io: Tapped) {
    let mut conn = http2::server::handshake(io).await.unwrap();
    let mut kept = Vec::new();
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        let challenge = Response::builder()
            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
            .header("proxy-authenticate", "Basic realm=\"h2\"")
            .body(())
            .unwrap();
        respond.send_response(challenge, true).unwrap();
        kept.push((request, respond));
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

/// A frame the client sent: type, stream, payload and flags.
type Frame = (u8, u32, Vec<u8>, u8);

/// The `END_STREAM` flag (RFC 9113 section 6.1).
const END_STREAM: u8 = 0x1;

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
            frames.push((rest[3], stream, rest[9..9 + length].to_vec(), rest[4]));
            rest = &rest[9 + length..];
        }
        frames
    }

    /// The streams on connection `index` whose client half an empty `DATA`
    /// frame with `END_STREAM` ended, in order.
    fn ended(&self, index: usize) -> Vec<u32> {
        let frames = self.frames(index).into_iter();
        let ends = |f: &Frame| f.0 == DATA && f.3 & END_STREAM != 0 && f.2.is_empty();
        frames.filter(ends).map(|f| f.1).collect()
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

    /// The `RST_STREAM`s on connection `index`: stream and error code.
    fn resets(&self, index: usize) -> Vec<(u32, u32)> {
        let frames = self.frames(index).into_iter().filter(|f| f.0 == RST_STREAM);
        let code = |payload: &[u8]| u32::from_be_bytes(payload[..4].try_into().unwrap());
        frames.map(|f| (f.1, code(&f.2))).collect()
    }

    /// Waits up to 5 seconds for a reset of `stream` on connection `index`.
    async fn reset_of(&self, index: usize, stream: u32) -> Option<u32> {
        for _ in 0..500 {
            let found = self.resets(index).into_iter().find(|r| r.0 == stream);
            if let Some((_, code)) = found {
                return Some(code);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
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

fn failure(error: &wreq::Error) -> ProxyFailureKind {
    let top: &(dyn std::error::Error + 'static) = error;
    let mut chain = std::iter::successors(Some(top), |&e| e.source());
    let found = chain.find_map(|e| e.downcast_ref::<ProxyFailure>());
    found.expect("a ProxyFailure in the chain").kind()
}

const REQUIRED: ProxyFailureKind =
    ProxyFailureKind::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);

/// VIPER-PATCH(h2-proxy-coalesce): two preconnects dial the proxy at once;
/// the second's TLS connection completes once the first's session carries a
/// `CONNECT`, so it is dropped before its preface and its `CONNECT` is
/// stream 3 of that session.
#[tokio::test]
async fn a_second_connection_finding_the_proxys_session_is_dropped_unused() {
    let (port, proxy) = (origin().await, proxy(false, true).await);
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

/// VIPER-PATCH(h2-request-407-end): a preconnect's `CONNECT` stream
/// answered 407 is reset with `CANCEL`, as no request is bound to it.
#[tokio::test]
async fn a_preconnects_407_stream_is_reset_with_cancel() {
    let (port, proxy) = (origin().await, proxy(true, false).await);
    let client = client(&proxy);
    let outcomes = client.preconnect(target(port), 1, None).await;
    let error = outcomes[0].as_ref().unwrap_err();
    assert_eq!(failure(error), REQUIRED);
    assert_eq!(proxy.reset_of(0, 1).await, Some(CANCEL));
}

/// VIPER-PATCH(h2-request-407-end): a request's `CONNECT` stream answered
/// 407 is ended with an empty `DATA` frame carrying `END_STREAM`, its half
/// closed with no reset, as its retry goes on a new stream. A preconnect's
/// stream after it is reset with `CANCEL`, and is the only reset. Before
/// the patch, both were reset with `CANCEL`.
#[tokio::test]
async fn a_requests_407_stream_is_ended_with_end_stream_not_reset() {
    let (port, proxy) = (origin().await, proxy(true, false).await);
    let client = client(&proxy);
    let url = format!("https://127.0.0.1:{port}/");
    let error = client.get(url).send().await.unwrap_err();
    assert_eq!(failure(&error), REQUIRED);
    let outcomes = client.preconnect(target(port), 1, None).await;
    assert_eq!(failure(outcomes[0].as_ref().unwrap_err()), REQUIRED);
    assert_eq!(proxy.reset_of(0, 3).await, Some(CANCEL));
    assert_eq!(proxy.opened(0), [1, 3]);
    assert_eq!(proxy.ended(0), [1]);
    assert_eq!(proxy.resets(0), [(3, CANCEL)]);
}

/// A `GET` of `port`'s origin in `group`, which must answer `ok`.
async fn get_in(client: &Client, port: u16, group: &str) {
    let url = format!("https://127.0.0.1:{port}/");
    let request = client.get(url).group(Group::new(group.to_owned()));
    let body = request.send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
}

/// VIPER-PATCH(h2-proxy-partition): a request of group `b` gets its own
/// connection to the proxy and is stream 1 of it, while group `a`'s
/// tunnels to two origins are streams 1 and 3 of the first. Before the
/// patch, `b`'s tunnel was stream 5 of `a`'s session, on one connection.
#[tokio::test]
async fn two_groups_requests_open_two_sessions_to_the_proxy() {
    let (one, two, proxy) = (origin().await, origin().await, proxy(false, false).await);
    let client = client(&proxy);
    get_in(&client, one, "a").await;
    get_in(&client, two, "a").await;
    get_in(&client, one, "b").await;
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(proxy.opened(0), [1, 3]);
    assert_eq!(proxy.opened(1), [1]);
}

/// VIPER-PATCH(h2-proxy-partition): a preconnect in group `b` opens its own
/// session to the proxy, and group `a`'s request after them goes on the
/// session `a`'s preconnect opened. Before the patch, both preconnects were
/// streams of one session.
#[tokio::test]
async fn two_groups_preconnects_open_two_sessions_to_the_proxy() {
    let (port, proxy) = (origin().await, proxy(false, false).await);
    let client = client(&proxy);
    for group in ["a", "b"] {
        let group = Some(Group::new(group.to_owned()));
        let outcomes = client.preconnect(target(port), 1, group).await;
        assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    }
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 2);
    get_in(&client, port, "a").await;
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(proxy.opened(0), [1]);
    assert_eq!(proxy.opened(1), [1]);
}
