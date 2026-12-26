//! VIPER-PATCH(h2-proxy-connect): fork tests, with VIPER-PATCH(proxy-alpn).
//! A loopback HTTPS proxy selects `h2` or `http/1.1` from the client's ALPN
//! list and tunnels to loopback TLS origins: over HTTP/2, each tunnel is a
//! `CONNECT` stream of one shared connection (RFC 9113 section 8.5).

use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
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
use http_body_util::{Empty, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
};
use tokio_btls::SslStream;
use wreq::{Client, ProxyFailure, ProxyFailureKind, tls::AlpnProtocol};

/// The ALPN wire lists a proxy may select from.
const H2_AND_HTTP1: &[u8] = b"\x02h2\x08http/1.1";
const HTTP1_ONLY: &[u8] = b"\x08http/1.1";

/// A self-signed TLS context; the client in these tests does not verify.
fn context(select: &'static [u8], offers: Arc<Mutex<Vec<Vec<u8>>>>) -> SslContext {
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
        offers.lock().unwrap().push(client.to_vec());
        select_next_proto(select, client).ok_or(AlpnError::NOACK)
    });
    builder.build()
}

async fn accept_tls(context: &SslContext, stream: TcpStream) -> SslStream<TcpStream> {
    let mut tls = SslStream::new(Ssl::new(context).unwrap(), stream).unwrap();
    Pin::new(&mut tls).accept().await.unwrap();
    tls
}

/// A TLS origin answering every request with its port as the body.
async fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let context = context(HTTP1_ONLY, Arc::default());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = accept_tls(&context, stream).await;
            let answer = service_fn(move |_: Request<Incoming>| async move {
                Ok::<_, io::Error>(Response::new(Full::new(Bytes::from(port.to_string()))))
            });
            let conn = hyper::server::conn::http1::Builder::new();
            tokio::spawn(conn.serve_connection(TokioIo::new(tls), answer));
        }
    });
    port
}

/// What the proxy answers a `CONNECT` to the refused port.
#[derive(Clone, Copy)]
enum Refusal {
    ResetStream,
    Status(StatusCode),
}

/// A loopback HTTPS proxy: its TCP connections, the ALPN lists offered and
/// each `CONNECT`'s `Proxy-Authorization`.
struct Proxy {
    url: String,
    accepted: Arc<AtomicUsize>,
    offers: Arc<Mutex<Vec<Vec<u8>>>>,
    // VIPER-PATCH(request-connect-fields): what each `CONNECT` carried.
    connects: Connects,
    // VIPER-PATCH(connect-head-fields): each `CONNECT`'s field names.
    names: Names,
}

/// Each `CONNECT`'s field names, in order.
type Names = Arc<Mutex<Vec<Vec<String>>>>;

/// Each `CONNECT`'s `Proxy-Authorization` value, in order.
type Connects = Arc<Mutex<Vec<Option<String>>>>;

async fn proxy(select: &'static [u8], refused: Option<(u16, Refusal)>) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (accepted, offers) = (Arc::new(AtomicUsize::new(0)), Arc::default());
    let context = context(select, Arc::clone(&offers));
    let count = Arc::clone(&accepted);
    let connects = Connects::default();
    let seen = Arc::clone(&connects);
    let names = Names::default();
    let named = Arc::clone(&names);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let tls = accept_tls(&context, stream).await;
            let (seen, named) = (Arc::clone(&seen), Arc::clone(&named));
            if tls.ssl().selected_alpn_protocol() == Some(b"h2".as_slice()) {
                let serve = service_fn(move |request: Request<Incoming>| {
                    let field = request.headers().get("proxy-authorization");
                    let field = field.map(|value| value.to_str().unwrap().to_owned());
                    seen.lock().unwrap().push(field);
                    let keys = request.headers().keys().map(|name| name.to_string());
                    named.lock().unwrap().push(keys.collect());
                    connect(request, refused)
                });
                let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                tokio::spawn(conn.serve_connection(TokioIo::new(tls), serve));
            } else {
                tokio::spawn(connect_http1(tls, seen, named));
            }
        }
    });
    Proxy {
        url,
        accepted,
        offers,
        connects,
        names,
    }
}

/// One HTTP/2 `CONNECT`: a reset (the service's error), a status, or 200
/// and the stream relayed to the target port.
async fn connect(
    request: Request<Incoming>,
    refused: Option<(u16, Refusal)>,
) -> Result<Response<Empty<Bytes>>, io::Error> {
    assert_eq!(request.method(), hyper::Method::CONNECT);
    let port = request.uri().port_u16().unwrap();
    match refused {
        Some((at, Refusal::ResetStream)) if at == port => Err(io::Error::other("refused")),
        Some((at, Refusal::Status(status))) if at == port => {
            let mut response = Response::new(Empty::new());
            *response.status_mut() = status;
            // VIPER-PATCH(connect-challenge-fields): a 407's challenge.
            let challenge = hyper::header::HeaderValue::from_static("Basic realm=\"h2\"");
            response
                .headers_mut()
                .insert("proxy-authenticate", challenge);
            Ok(response)
        }
        _ => {
            tokio::spawn(async move {
                let mut tunnel = TokioIo::new(hyper::upgrade::on(request).await.unwrap());
                let mut target = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                drop(copy_bidirectional(&mut tunnel, &mut target).await);
            });
            Ok(Response::new(Empty::new()))
        }
    }
}

/// One HTTP/1.1 `CONNECT`, answered 200 and relayed.
async fn connect_http1(mut tls: SslStream<TcpStream>, seen: Connects, named: Names) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tls.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let field = head.lines().find_map(|line| {
        let (name, value) = line.split_once(": ")?;
        name.eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.to_owned())
    });
    seen.lock().unwrap().push(field);
    let lines = head.lines().skip(1).filter_map(|line| line.split_once(": "));
    named.lock().unwrap().push(lines.map(|(name, _)| name.to_owned()).collect());
    let target = head
        .strip_prefix("CONNECT ")
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    let mut target = TcpStream::connect(target).await.unwrap();
    tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    drop(copy_bidirectional(&mut tls, &mut target).await);
}

fn client(proxy: &Proxy, alpn: Option<&[AlpnProtocol]>) -> Client {
    let mut config = wreq::Proxy::all(&proxy.url).unwrap();
    if let Some(alpn) = alpn {
        config = config.alpn_protocols(alpn);
    }
    Client::builder()
        .proxy(config)
        .tls_cert_verification(false)
        .build()
        .unwrap()
}

async fn get(client: &Client, port: u16) -> Result<String, wreq::Error> {
    let url = format!("https://127.0.0.1:{port}/");
    client.get(url).send().await?.text().await
}

fn failure(error: &wreq::Error) -> ProxyFailureKind {
    proxy_failure(error).kind()
}

fn proxy_failure(error: &wreq::Error) -> &ProxyFailure {
    let top: &(dyn std::error::Error + 'static) = error;
    let mut chain = std::iter::successors(Some(top), |&e| e.source());
    let found = chain.find_map(|e| e.downcast_ref::<ProxyFailure>());
    found.expect("a ProxyFailure in the chain")
}

/// VIPER-PATCH(connect-challenge-fields): the challenge a 407 kept.
fn challenge(error: &wreq::Error) -> Option<&str> {
    let fields = proxy_failure(error).headers()?;
    fields.get("proxy-authenticate")?.to_str().ok()
}

const BOTH: &[AlpnProtocol] = &[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1];

#[tokio::test]
async fn two_tunnels_are_streams_of_one_http2_connection() {
    let (first, second) = (origin().await, origin().await);
    let proxy = proxy(H2_AND_HTTP1, None).await;
    let client = client(&proxy, Some(BOTH));
    assert_eq!(get(&client, first).await.unwrap(), first.to_string());
    assert_eq!(get(&client, second).await.unwrap(), second.to_string());
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(*proxy.offers.lock().unwrap(), [H2_AND_HTTP1.to_vec()]);
}

#[tokio::test]
async fn a_reset_stream_or_a_status_fails_that_tunnel_only() {
    let (first, refused, last) = (origin().await, origin().await, origin().await);
    for (refusal, kind) in [
        (Refusal::ResetStream, ProxyFailureKind::Handshake),
        (
            Refusal::Status(StatusCode::FORBIDDEN),
            ProxyFailureKind::Status(StatusCode::FORBIDDEN),
        ),
        (
            Refusal::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED),
            ProxyFailureKind::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED),
        ),
    ] {
        let proxy = proxy(H2_AND_HTTP1, Some((refused, refusal))).await;
        let client = client(&proxy, Some(BOTH));
        assert!(get(&client, first).await.is_ok());
        let error = get(&client, refused).await.unwrap_err();
        assert!(error.is_proxy_connect(), "{error:?}");
        assert_eq!(failure(&error), kind);
        let is_407 = kind == ProxyFailureKind::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        let kept = is_407.then_some("Basic realm=\"h2\"");
        assert_eq!(challenge(&error), kept);
        assert_eq!(get(&client, last).await.unwrap(), last.to_string());
        assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn a_proxy_that_refuses_h2_gets_an_http1_connect() {
    let (first, second) = (origin().await, origin().await);
    let proxy = proxy(HTTP1_ONLY, None).await;
    let client = client(&proxy, Some(BOTH));
    assert_eq!(get(&client, first).await.unwrap(), first.to_string());
    assert_eq!(get(&client, second).await.unwrap(), second.to_string());
    // One connection per HTTP/1.1 tunnel, each offering the list.
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(*proxy.offers.lock().unwrap(), [H2_AND_HTTP1, H2_AND_HTTP1]);
}

#[tokio::test]
async fn without_a_list_no_alpn_is_offered_and_http1_one_is() {
    let first = origin().await;
    let proxy = proxy(H2_AND_HTTP1, None).await;
    assert_eq!(
        get(&client(&proxy, None), first).await.unwrap(),
        first.to_string()
    );
    assert!(proxy.offers.lock().unwrap().is_empty());
    let first = origin().await;
    let only = &[AlpnProtocol::HTTP1];
    assert_eq!(
        get(&client(&proxy, Some(only)), first).await.unwrap(),
        first.to_string()
    );
    assert_eq!(*proxy.offers.lock().unwrap(), [HTTP1_ONLY.to_vec()]);
}

// VIPER-PATCH(request-connect-fields): a request's own `CONNECT` fields
// replace the proxy's credentials on its tunnel only, which serves only
// requests with the same fields, over HTTP/2 and HTTP/1.1 alike.
#[tokio::test]
async fn a_requests_connect_fields_go_on_its_own_tunnel_only() {
    for (select, alpn) in [(H2_AND_HTTP1, BOTH), (HTTP1_ONLY, &[AlpnProtocol::HTTP1][..])] {
        let origin = origin().await;
        let proxy = proxy(select, None).await;
        let config = wreq::Proxy::all(&proxy.url).unwrap();
        let client = Client::builder()
            .proxy(config.basic_auth("route", "own").alpn_protocols(alpn))
            .tls_cert_verification(false)
            .build()
            .unwrap();
        let url = format!("https://127.0.0.1:{origin}/");
        let mut fields = http::HeaderMap::new();
        let answer = http::HeaderValue::from_static("Basic YW5zd2VyOmdpdmVu");
        fields.insert("proxy-authorization", answer);
        for given in [None, Some(&fields), None, Some(&fields)] {
            let request = client.get(&url);
            let request = match given {
                Some(fields) => request.connect_headers(fields.clone()),
                None => request,
            };
            let body = request.send().await.unwrap().text().await.unwrap();
            assert_eq!(body, origin.to_string());
        }
        let route = Some("Basic cm91dGU6b3du".to_owned());
        let given = Some("Basic YW5zd2VyOmdpdmVu".to_owned());
        // Two tunnels, each reused by the later request with its fields.
        assert_eq!(*proxy.connects.lock().unwrap(), [route, given]);
    }
}

// VIPER-PATCH(shared-fields): requests given one shared map of `CONNECT`
// fields take one tunnel, as does a request whose equal map was made apart;
// a caller that changes its map gets a tunnel with the changed fields, and
// the requests sharing the first map keep theirs.
#[tokio::test]
async fn a_shared_map_of_connect_fields_keys_a_tunnel_by_its_values() {
    let origin = origin().await;
    let proxy = proxy(HTTP1_ONLY, None).await;
    let client = client(&proxy, Some(&[AlpnProtocol::HTTP1]));
    let url = format!("https://127.0.0.1:{origin}/");
    let made = |value: &'static str| {
        let mut fields = http::HeaderMap::new();
        let value = http::HeaderValue::from_static(value);
        fields.insert("proxy-authorization", value);
        fields
    };
    let shared = Arc::new(made("Basic b25l"));
    let mut changed = Arc::clone(&shared);
    let other = http::HeaderValue::from_static("Basic dHdv");
    Arc::make_mut(&mut changed).insert("proxy-authorization", other);
    let send = |request: wreq::RequestBuilder| async move {
        let body = request.send().await.unwrap().text().await.unwrap();
        assert_eq!(body, origin.to_string());
    };
    for fields in [&shared, &shared, &changed, &shared, &changed] {
        let request = client.get(&url).connect_headers(Arc::clone(fields));
        send(request).await;
    }
    send(client.get(&url).connect_headers(made("Basic b25l"))).await;
    let connects = ["Basic b25l", "Basic dHdv"].map(|value| Some(value.to_owned()));
    assert_eq!(*proxy.connects.lock().unwrap(), connects);
}

// VIPER-PATCH(connect-head-fields): a request's `CONNECT` order holds over
// HTTP/2 (names in lower case, RFC 9113 section 8.2.1) and HTTP/1.1, and is
// part of the tunnel's key. (A connection-specific field such as
// `Proxy-Connection` never goes on an HTTP/2 stream: wreq-proto's client
// strips it, RFC 9113 section 8.2.2.)
#[tokio::test]
async fn a_requests_connect_order_holds_and_keys_its_tunnel() {
    let http2 = (H2_AND_HTTP1, BOTH, ["user-agent", "x-order"]);
    let http1 = (HTTP1_ONLY, &[AlpnProtocol::HTTP1][..], ["User-Agent", "X-Order"]);
    for (select, alpn, written) in [http2, http1] {
        let origin = origin().await;
        let proxy = proxy(select, None).await;
        let config = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(alpn);
        let client = Client::builder()
            .proxy(config)
            .tls_cert_verification(false)
            .build()
            .unwrap();
        let url = format!("https://127.0.0.1:{origin}/");
        let mut fields = http::HeaderMap::new();
        fields.insert("x-order", http::HeaderValue::from_static("second"));
        fields.insert("user-agent", http::HeaderValue::from_static("Agent/1"));
        let mut order = wreq::header::OrigHeaderMap::new();
        order.insert("User-Agent");
        order.insert("X-Order");
        let mut reversed = wreq::header::OrigHeaderMap::new();
        reversed.insert("X-Order");
        reversed.insert("User-Agent");
        for given in [Some(&order), None, Some(&order), Some(&reversed)] {
            let request = client.get(&url).connect_headers(fields.clone());
            let request = match given {
                Some(order) => request.connect_order(order.clone()),
                None => request,
            };
            let body = request.send().await.unwrap().text().await.unwrap();
            assert_eq!(body, origin.to_string());
        }
        // Three tunnels: the third request reuses the first's, and the
        // same names in another order open their own.
        // Over HTTP/1.1 the tunnel writes `Host` first, the order not
        // naming it.
        let host: &[&str] = if select == HTTP1_ONLY { &["Host"] } else { &[] };
        let lower = ["x-order", "user-agent"];
        let reversed = [written[1], written[0]];
        let expected = [
            [host, &written[..]].concat(),
            [host, &lower[..]].concat(),
            [host, &reversed[..]].concat(),
        ];
        assert_eq!(*proxy.names.lock().unwrap(), expected);
    }
}

// VIPER-PATCH(h2-connect-order): an order naming a field HTTP/2 strips
// (`Proxy-Connection`) holds for the rest, `Proxy-Authorization` included,
// as a browser writes its `CONNECT` (without the connection's fields on
// HTTP/2). Sorted before the strip, the credentials
// took the stripped field's place, ahead of `user-agent`.
#[tokio::test]
async fn an_order_naming_a_stripped_field_holds_for_the_credentials() {
    let http2 = (H2_AND_HTTP1, BOTH, &["user-agent", "proxy-authorization"][..]);
    let http1 = (
        HTTP1_ONLY,
        &[AlpnProtocol::HTTP1][..],
        &["Host", "Proxy-Connection", "User-Agent", "Proxy-Authorization"][..],
    );
    for (select, alpn, written) in [http2, http1] {
        let origin = origin().await;
        let proxy = proxy(select, None).await;
        let url = proxy.url.replacen("https://", "https://user:pass@", 1);
        let config = wreq::Proxy::all(&url).unwrap().alpn_protocols(alpn);
        let client = Client::builder()
            .proxy(config)
            .tls_cert_verification(false)
            .build()
            .unwrap();
        let mut fields = http::HeaderMap::new();
        fields.insert("proxy-connection", http::HeaderValue::from_static("keep-alive"));
        fields.insert("user-agent", http::HeaderValue::from_static("Agent/1"));
        let mut order = wreq::header::OrigHeaderMap::new();
        for name in ["Host", "Proxy-Connection", "User-Agent", "Proxy-Authorization"] {
            order.insert(name);
        }
        let request = client.get(format!("https://127.0.0.1:{origin}/"));
        let request = request.connect_headers(fields).connect_order(order);
        let body = request.send().await.unwrap().text().await.unwrap();
        assert_eq!(body, origin.to_string());
        assert_eq!(*proxy.names.lock().unwrap(), [written]);
        let basic = "Basic dXNlcjpwYXNz";
        assert_eq!(*proxy.connects.lock().unwrap(), [Some(basic.to_owned())]);
    }
}

// VIPER-PATCH(h2-connect-order): an h2 origin's request inside an HTTP/2
// tunnel keeps its own order, as before: its fields are sorted after the
// strip already, so a stripped field named first moves nothing.
#[tokio::test]
async fn an_origin_requests_order_inside_an_http2_tunnel_is_unchanged() {
    let named = Names::default();
    let origin = origin_naming(Arc::clone(&named)).await;
    let proxy = proxy(H2_AND_HTTP1, None).await;
    let config = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(BOTH);
    let client = Client::builder()
        .proxy(config)
        .tls_cert_verification(false)
        .build()
        .unwrap();
    let mut order = wreq::header::OrigHeaderMap::new();
    for name in ["Proxy-Connection", "User-Agent", "X-First"] {
        order.insert(name);
    }
    let request = client.get(format!("https://127.0.0.1:{origin}/"));
    let request = request
        .header("x-first", "1")
        .header("proxy-connection", "keep-alive")
        .header("user-agent", "Agent/1")
        .orig_headers(order);
    assert_eq!(request.send().await.unwrap().text().await.unwrap(), "ok");
    let ours = ["proxy-connection", "user-agent", "x-first"];
    let names = named.lock().unwrap();
    let sent: Vec<&str> = (names.iter().flatten())
        .map(String::as_str)
        .filter(|name| ours.contains(name))
        .collect();
    assert_eq!(sent, ["user-agent", "x-first"]);
}

/// An h2-only TLS origin answering `ok`, keeping each request's field names
/// in `named`.
async fn origin_naming(named: Names) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let context = context(b"\x02h2", Arc::default());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = accept_tls(&context, stream).await;
            let named = Arc::clone(&named);
            let answer = service_fn(move |request: Request<Incoming>| {
                let keys = request.headers().keys().map(|name| name.to_string());
                named.lock().unwrap().push(keys.collect());
                async { Ok::<_, io::Error>(Response::new(Full::new(Bytes::from("ok")))) }
            });
            let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            tokio::spawn(conn.serve_connection(TokioIo::new(tls), answer));
        }
    });
    port
}

// VIPER-PATCH(preconnect-connect-fields): a tunnel opened ahead with a
// request's `CONNECT` fields and order is keyed as that request's, so the
// request takes it (one `CONNECT` in all), over HTTP/2 and HTTP/1.1; a
// request without them opens its own.
#[tokio::test]
async fn a_preconnect_with_connect_fields_serves_the_request_with_them() {
    for (select, alpn) in [
        (H2_AND_HTTP1, BOTH),
        (HTTP1_ONLY, &[AlpnProtocol::HTTP1][..]),
    ] {
        let origin = origin().await;
        let proxy = proxy(select, None).await;
        let config = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(alpn);
        let client = Client::builder()
            .proxy(config)
            .tls_cert_verification(false)
            .build()
            .unwrap();
        let url = format!("https://127.0.0.1:{origin}/");
        let mut fields = http::HeaderMap::new();
        fields.insert("user-agent", http::HeaderValue::from_static("Agent/1"));
        let mut order = wreq::header::OrigHeaderMap::new();
        order.insert("User-Agent");
        let uri: http::Uri = url.parse().unwrap();
        let opened = client
            .preconnect_with_connect_fields(uri, 1, None, fields.clone(), Some(order.clone()))
            .await;
        assert!(opened.iter().all(Result::is_ok), "{opened:?}");
        let request = client
            .get(&url)
            .connect_headers(fields)
            .connect_order(order);
        let body = request.send().await.unwrap().text().await.unwrap();
        assert_eq!(body, origin.to_string());
        assert_eq!(
            proxy.names.lock().unwrap().len(),
            1,
            "the preconnected tunnel served it"
        );
        let body = client.get(&url).send().await.unwrap().text().await.unwrap();
        assert_eq!(body, origin.to_string());
        assert_eq!(
            proxy.names.lock().unwrap().len(),
            2,
            "no fields, another key"
        );
    }
}

// VIPER-PATCH(negotiated-alpn): a connector layer reads whether each
// connection it made negotiated HTTP/2.
#[derive(Clone, Default)]
struct Negotiated(Arc<Mutex<Vec<bool>>>);

impl<S> tower::Layer<S> for Negotiated {
    type Service = NegotiatedService<S>;
    fn layer(&self, inner: S) -> NegotiatedService<S> {
        NegotiatedService(inner, self.clone())
    }
}

#[derive(Clone)]
struct NegotiatedService<S>(S, Negotiated);

type Connecting =
    Pin<Box<dyn std::future::Future<Output = Result<wreq::Conn, tower::BoxError>> + Send>>;

impl<S> tower::Service<wreq::Unnameable> for NegotiatedService<S>
where
    S: tower::Service<wreq::Unnameable, Response = wreq::Conn, Error = tower::BoxError>,
    S::Future: Send + 'static,
{
    type Response = wreq::Conn;
    type Error = tower::BoxError;
    type Future = Connecting;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), tower::BoxError>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: wreq::Unnameable) -> Connecting {
        let (connecting, seen) = (self.0.call(target), self.1.clone());
        Box::pin(async move {
            let conn = connecting.await?;
            seen.0.lock().unwrap().push(conn.negotiated_h2());
            Ok(conn)
        })
    }
}

/// A TLS origin selecting from `select` and serving HTTP/2 or HTTP/1.1.
async fn origin_selecting(select: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let context = context(select, Arc::default());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = accept_tls(&context, stream).await;
            let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2".as_slice());
            let answer = service_fn(|_: Request<Incoming>| async {
                Ok::<_, io::Error>(Response::new(Full::new(Bytes::from("ok"))))
            });
            let io = TokioIo::new(tls);
            if h2 {
                let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                tokio::spawn(conn.serve_connection(io, answer));
            } else {
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new().serve_connection(io, answer),
                );
            }
        }
    });
    port
}

#[tokio::test]
async fn a_connector_layer_reads_whether_http2_was_negotiated() {
    let mut seen = Vec::new();
    for select in [H2_AND_HTTP1, HTTP1_ONLY] {
        let origin = origin_selecting(select).await;
        let negotiated = Negotiated::default();
        let client = Client::builder()
            .no_proxy()
            .connector_layer(negotiated.clone())
            .tls_cert_verification(false)
            .build()
            .unwrap();
        let body = client
            .get(format!("https://127.0.0.1:{origin}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(body.text().await.unwrap(), "ok");
        seen.extend(negotiated.0.lock().unwrap().iter().copied());
    }
    // A plain-text connection negotiated nothing.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { drop(listener.accept().await) });
    let plain = Negotiated::default();
    let client = Client::builder()
        .no_proxy()
        .connector_layer(plain.clone())
        .build()
        .unwrap();
    client
        .get(format!("http://127.0.0.1:{port}/"))
        .send()
        .await
        .unwrap_err();
    seen.extend(plain.0.lock().unwrap().iter().copied());
    assert_eq!(seen, [true, false, false]);
}

// VIPER-PATCH(ws-tunnel), the follow-up of WREQ-FORK-3's review: a forced
// tunnel to an `http` destination through an HTTPS proxy that negotiates
// HTTP/2 is a `CONNECT` stream too, with no TLS inside it, and carries the
// request in origin form, as a `ws:` handshake goes.
#[tokio::test]
async fn a_forced_tunnel_to_an_http_destination_is_an_http2_connect_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        seen.lock().unwrap().push(String::from_utf8(head).unwrap());
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        stream.write_all(answer).await.unwrap();
    });
    let proxy = proxy(H2_AND_HTTP1, None).await;
    let client = client(&proxy, Some(BOTH));
    let url = format!("http://127.0.0.1:{port}/chat");
    let response = client.get(url).force_tunnel(true).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(*proxy.offers.lock().unwrap(), [H2_AND_HTTP1.to_vec()]);
    assert_eq!(proxy.connects.lock().unwrap().len(), 1, "one CONNECT stream");
    let heads = heads.lock().unwrap();
    assert!(heads[0].starts_with("GET /chat HTTP/1.1\r\n"), "{heads:?}");
}

// VIPER-PATCH(connect-superseded): a connector layer gives up an attempt
// once another with the same pool key negotiated HTTP/2, and the request
// takes that connection from the pool instead of failing.
#[derive(Clone)]
struct Superseding {
    /// Each attempt's pool key, in the order the layer was called.
    keys: Arc<Mutex<Vec<wreq::PoolKey>>>,
    /// The connections the layer let the transport make.
    made: Arc<AtomicUsize>,
    /// Set once the first attempt negotiated HTTP/2.
    won: Arc<tokio::sync::watch::Sender<bool>>,
    /// Set once the second attempt started.
    second: Arc<tokio::sync::Notify>,
    /// Whether the first attempt is given up at once, with nothing won.
    give_up_first: bool,
}

impl Superseding {
    fn new(give_up_first: bool) -> Self {
        Superseding {
            keys: Arc::default(),
            made: Arc::default(),
            won: Arc::new(tokio::sync::watch::Sender::new(false)),
            second: Arc::default(),
            give_up_first,
        }
    }

    fn keys(&self) -> Vec<wreq::PoolKey> {
        self.keys.lock().unwrap().clone()
    }
}

impl<S> tower::Layer<S> for Superseding {
    type Service = SupersedingService<S>;
    fn layer(&self, inner: S) -> SupersedingService<S> {
        SupersedingService(inner, self.clone())
    }
}

#[derive(Clone)]
struct SupersedingService<S>(S, Superseding);

impl<S> tower::Service<wreq::Unnameable> for SupersedingService<S>
where
    S: tower::Service<wreq::Unnameable, Response = wreq::Conn, Error = tower::BoxError>,
    S::Future: Send + 'static,
{
    type Response = wreq::Conn;
    type Error = tower::BoxError;
    type Future = Connecting;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), tower::BoxError>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: wreq::Unnameable) -> Connecting {
        let script = self.1.clone();
        let index = {
            let mut keys = script.keys.lock().unwrap();
            keys.push(target.pool_key());
            keys.len() - 1
        };
        if index == 0 && script.give_up_first {
            return Box::pin(async { Err(wreq::Superseded.into()) });
        }
        if index == 1 && !script.give_up_first {
            script.second.notify_one();
            let mut won = script.won.subscribe();
            return Box::pin(async move {
                won.wait_for(|won| *won).await.unwrap();
                Err(wreq::Superseded.into())
            });
        }
        let connecting = self.0.call(target);
        Box::pin(async move {
            if index == 0 {
                script.second.notified().await;
            }
            let conn = connecting.await?;
            script.made.fetch_add(1, Ordering::SeqCst);
            if conn.negotiated_h2() {
                script.won.send_replace(true);
            }
            Ok(conn)
        })
    }
}

fn superseding_client(layer: &Superseding) -> Client {
    Client::builder()
        .no_proxy()
        .connector_layer(layer.clone())
        .tls_cert_verification(false)
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_superseded_attempts_request_takes_the_connection_that_won() {
    let origin = origin_selecting(H2_AND_HTTP1).await;
    let layer = Superseding::new(false);
    let client = superseding_client(&layer);
    let url = format!("https://127.0.0.1:{origin}/");
    let (first, second) = tokio::join!(client.get(&url).send(), client.get(&url).send());
    for response in [first.unwrap(), second.unwrap()] {
        assert_eq!(response.version(), http::Version::HTTP_2);
        assert_eq!(response.text().await.unwrap(), "ok");
    }
    assert_eq!(layer.made.load(Ordering::SeqCst), 1, "one connection");
    // A request pooled apart (over HTTP/1.1 only) has another key.
    let other = client.get(&url).version(http::Version::HTTP_11);
    assert_eq!(other.send().await.unwrap().text().await.unwrap(), "ok");
    let keys = layer.keys();
    assert_eq!(keys.len(), 3, "{keys:?}");
    assert_eq!(keys[0], keys[1]);
    assert_ne!(keys[0], keys[2]);
}

#[tokio::test]
async fn a_superseded_preconnect_takes_the_connection_that_won() {
    let origin = origin_selecting(H2_AND_HTTP1).await;
    let layer = Superseding::new(false);
    let client = superseding_client(&layer);
    let uri = format!("https://127.0.0.1:{origin}/").parse().unwrap();
    let outcomes = client.preconnect(uri, 2, None).await;
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(layer.made.load(Ordering::SeqCst), 1, "one connection");
    assert_eq!(layer.keys().len(), 2);
}

#[tokio::test]
async fn a_superseded_attempt_with_nothing_won_starts_again() {
    let origin = origin_selecting(H2_AND_HTTP1).await;
    let layer = Superseding::new(true);
    let client = superseding_client(&layer);
    let response = client.get(format!("https://127.0.0.1:{origin}/")).send();
    assert_eq!(response.await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(layer.made.load(Ordering::SeqCst), 1);
    let keys = layer.keys();
    assert_eq!(keys.len(), 2, "{keys:?}");
    assert_eq!(keys[0], keys[1]);
}

// VIPER-PATCH(h2-lock-notice): a connector layer's notice on the connection
// it made, called once the pool's HTTP/2 lock of its key is the
// connection's, after the layer returned; never for HTTP/1.1.
#[derive(Clone, Default)]
struct Noticing(Arc<Mutex<Vec<&'static str>>>);

impl<S> tower::Layer<S> for Noticing {
    type Service = NoticingService<S>;
    fn layer(&self, inner: S) -> NoticingService<S> {
        NoticingService(inner, self.clone())
    }
}

#[derive(Clone)]
struct NoticingService<S>(S, Noticing);

impl<S> tower::Service<wreq::Unnameable> for NoticingService<S>
where
    S: tower::Service<wreq::Unnameable, Response = wreq::Conn, Error = tower::BoxError>,
    S::Future: Send + 'static,
{
    type Response = wreq::Conn;
    type Error = tower::BoxError;
    type Future = Connecting;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), tower::BoxError>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: wreq::Unnameable) -> Connecting {
        let (connecting, log) = (self.0.call(target), self.1.0.clone());
        Box::pin(async move {
            let notice = Arc::clone(&log);
            let conn = connecting.await?;
            let conn = conn.on_h2_lock(move || notice.lock().unwrap().push("locked"));
            log.lock().unwrap().push("returned");
            Ok(conn)
        })
    }
}

#[tokio::test]
async fn a_layers_notice_comes_once_the_http2_lock_is_the_connections() {
    let mut logs = Vec::new();
    for select in [H2_AND_HTTP1, HTTP1_ONLY] {
        let origin = origin_selecting(select).await;
        let noticing = Noticing::default();
        let client = Client::builder()
            .no_proxy()
            .connector_layer(noticing.clone())
            .tls_cert_verification(false)
            .build()
            .unwrap();
        let url = format!("https://127.0.0.1:{origin}/");
        for _ in 0..2 {
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.text().await.unwrap(), "ok");
        }
        logs.push(noticing.0.lock().unwrap().clone());
    }
    assert_eq!(logs, [vec!["returned", "locked"], vec!["returned"]]);
}

// VIPER-PATCH(h2-proxy-profile): a proxy that records the client's frames up
// to its first HEADERS (type, flags, stream, payload), then closes.
type Frames = Vec<(u8, u8, u32, Vec<u8>)>;

async fn recording_proxy() -> (String, tokio::sync::oneshot::Receiver<Frames>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (sender, frames) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = accept_tls(&context(H2_AND_HTTP1, Arc::default()), stream).await;
        let mut preface = [0; 24];
        tls.read_exact(&mut preface).await.unwrap();
        let mut seen = Frames::new();
        while seen.last().is_none_or(|frame| frame.0 != 1) {
            let mut head = [0; 9];
            tls.read_exact(&mut head).await.unwrap();
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            let mut payload = vec![0; length as usize];
            tls.read_exact(&mut payload).await.unwrap();
            seen.push((head[3], head[4], stream, payload));
        }
        drop(sender.send(seen));
    });
    (url, frames)
}

// VIPER-PATCH(h2-proxy-profile): a SETTINGS payload's (id, value) pairs.
fn settings(payload: &[u8]) -> Vec<(u16, u32)> {
    let pair = |chunk: &[u8]| {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        (id, u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]))
    };
    payload.chunks(6).map(pair).collect()
}

/// VIPER-PATCH(h2-proxy-profile): the connection to a proxy that selects
/// `h2` opens with the client's HTTP/2 options, as a browser's does with its
/// origin profile: SETTINGS in their order, the connection window and the
/// HEADERS priority.
#[tokio::test]
async fn an_http2_proxy_connection_opens_with_the_clients_options() {
    use wreq::http2::{
        Http2Options, PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId,
    };
    let (url, frames) = recording_proxy().await;
    let order = [
        SettingId::HeaderTableSize,
        SettingId::EnablePush,
        SettingId::InitialWindowSize,
        SettingId::MaxHeaderListSize,
    ];
    let options = Http2Options::builder()
        .header_table_size(65_536)
        .enable_push(false)
        .initial_window_size(6_291_456)
        .max_header_list_size(262_144)
        .initial_connection_window_size(15_728_640)
        .settings_order(SettingsOrder::builder().extend(order).build())
        .headers_stream_dependency(StreamDependency::new(StreamId::from(0), 146, true))
        .headers_pseudo_order(
            PseudoOrder::builder()
                .extend([PseudoId::Authority, PseudoId::Method])
                .build(),
        )
        .build();
    let config = wreq::Proxy::all(&url).unwrap().alpn_protocols(BOTH);
    let client = Client::builder()
        .proxy(config)
        .http2_options(options)
        .tls_cert_verification(false)
        .build()
        .unwrap();
    let sending = tokio::spawn(async move { get(&client, 9).await });
    let frames = frames.await.unwrap();
    sending.abort();
    let (kind, _, stream, payload) = &frames[0];
    assert_eq!((*kind, *stream), (4, 0), "SETTINGS first");
    let expected = [(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)];
    assert_eq!(settings(payload), expected);
    let update = frames.iter().find(|frame| frame.0 == 8).expect("WINDOW_UPDATE");
    assert_eq!(update.2, 0);
    assert_eq!(update.3, 15_663_105_u32.to_be_bytes());
    let headers = frames.last().unwrap();
    assert_eq!(headers.1 & 0x20, 0x20, "with a priority");
    assert_eq!(headers.3[..5], [0x80, 0, 0, 0, 146], "exclusive on 0, weight 147");
    // The first field names HPACK's static entry 1, `:authority`, not 2,
    // `:method` (RFC 7541 appendix A), in any literal or indexed form.
    assert_eq!(headers.3[5] & 0x0f, 1, "the options' pseudo-header order");
}

// VIPER-PATCH(h2-proxy-addresses): what a connector layer reads of each
// connection made: its addresses and whether it negotiated HTTP/2.
type Read = Arc<Mutex<Vec<(Option<(std::net::SocketAddr, std::net::SocketAddr)>, bool)>>>;

#[derive(Clone, Default)]
struct Reading(Read);

impl<S> tower::Layer<S> for Reading {
    type Service = ReadingService<S>;
    fn layer(&self, inner: S) -> ReadingService<S> {
        ReadingService(inner, self.0.clone())
    }
}

#[derive(Clone)]
struct ReadingService<S>(S, Read);

impl<S> tower::Service<wreq::Unnameable> for ReadingService<S>
where
    S: tower::Service<wreq::Unnameable, Response = wreq::Conn, Error = tower::BoxError>,
    S::Future: Send + 'static,
{
    type Response = wreq::Conn;
    type Error = tower::BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<wreq::Conn, tower::BoxError>> + Send>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), tower::BoxError>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: wreq::Unnameable) -> Self::Future {
        let read = self.1.clone();
        let connecting = self.0.call(target);
        Box::pin(async move {
            let conn = connecting.await?;
            read.lock().unwrap().push((conn.addresses(), conn.negotiated_h2()));
            Ok(conn)
        })
    }
}

/// VIPER-PATCH(h2-proxy-addresses): each tunnel over the shared HTTP/2
/// connection gives that connection's socket addresses, as an HTTP/1.1
/// tunnel gives its own, and not the proxy's `h2`.
#[tokio::test]
async fn tunnels_over_an_http2_proxy_give_its_sockets_addresses() {
    let (first, second) = (origin().await, origin().await);
    let proxy = proxy(H2_AND_HTTP1, None).await;
    let reading = Reading::default();
    let config = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(BOTH);
    let client = Client::builder()
        .proxy(config)
        .connector_layer(reading.clone())
        .tls_cert_verification(false)
        .build()
        .unwrap();
    assert_eq!(get(&client, first).await.unwrap(), first.to_string());
    assert_eq!(get(&client, second).await.unwrap(), second.to_string());
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
    let read = reading.0.lock().unwrap().clone();
    let peer: std::net::SocketAddr = proxy.url["https://".len()..].parse().unwrap();
    assert_eq!(read.len(), 2);
    for (addresses, h2) in &read {
        let (_, to) = addresses.expect("the socket's addresses");
        assert_eq!((to, *h2), (peer, false));
    }
    assert_eq!(read[0].0, read[1].0, "one socket");
}

// VIPER-PATCH(proxy-guard-slot): the shared HTTP/2 connection's slot, read
// from each tunnel made over it or from a failed stream's failure, holds a
// guard until that connection closes.
type Slots = Arc<Mutex<Vec<Option<wreq::GuardSlot>>>>;

#[derive(Clone, Default)]
struct Slotting(Slots);

impl<S> tower::Layer<S> for Slotting {
    type Service = SlottingService<S>;
    fn layer(&self, inner: S) -> SlottingService<S> {
        SlottingService(inner, self.0.clone())
    }
}

#[derive(Clone)]
struct SlottingService<S>(S, Slots);

impl<S> tower::Service<wreq::Unnameable> for SlottingService<S>
where
    S: tower::Service<wreq::Unnameable, Response = wreq::Conn, Error = tower::BoxError>,
    S::Future: Send + 'static,
{
    type Response = wreq::Conn;
    type Error = tower::BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<wreq::Conn, tower::BoxError>> + Send>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), tower::BoxError>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: wreq::Unnameable) -> Self::Future {
        let slots = self.1.clone();
        let connecting = self.0.call(target);
        Box::pin(async move {
            let conn = connecting.await?;
            slots.lock().unwrap().push(conn.guard_slot());
            Ok(conn)
        })
    }
}

/// Counts its drops.
struct Dropped(Arc<AtomicUsize>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn slotting_client(proxy: &Proxy, slotting: &Slotting) -> Client {
    let config = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(BOTH);
    Client::builder()
        .proxy(config)
        .connector_layer(slotting.clone())
        .tls_cert_verification(false)
        .build()
        .unwrap()
}

/// Waits up to 10 seconds for `drops` to reach 1.
async fn dropped_once(drops: &AtomicUsize) {
    let waiting = async {
        while drops.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let waited = tokio::time::timeout(std::time::Duration::from_secs(10), waiting);
    waited.await.unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn tunnels_over_an_http2_proxy_share_its_sockets_slot_until_it_closes() {
    let (first, second) = (origin().await, origin().await);
    let proxy = proxy(H2_AND_HTTP1, None).await;
    let slotting = Slotting::default();
    let client = slotting_client(&proxy, &slotting);
    assert_eq!(get(&client, first).await.unwrap(), first.to_string());
    let slot = slotting.0.lock().unwrap()[0]
        .clone()
        .expect("the shared slot");
    let drops = Arc::new(AtomicUsize::new(0));
    slot.hold(Box::new(Dropped(Arc::clone(&drops))));
    assert_eq!(get(&client, second).await.unwrap(), second.to_string());
    let slots = slotting.0.lock().unwrap().clone();
    assert_eq!(slots.len(), 2);
    let second_slot = slots[1].clone().expect("the same slot");
    assert_eq!(second_slot.addresses(), slot.addresses(), "one socket");
    let peer: std::net::SocketAddr = proxy.url["https://".len()..].parse().unwrap();
    assert_eq!(slot.addresses().map(|(_, to)| to), Some(peer));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(drops.load(Ordering::SeqCst), 0, "the connection is open");
    drop(client);
    dropped_once(&drops).await;
}

#[tokio::test]
async fn a_failed_stream_leaves_the_shared_connections_slot_on_its_failure() {
    let (first, second) = (origin().await, origin().await);
    let refusal = Refusal::Status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let proxy = proxy(H2_AND_HTTP1, Some((first, refusal))).await;
    let slotting = Slotting::default();
    let client = slotting_client(&proxy, &slotting);
    let error = get(&client, first).await.unwrap_err();
    let slot = proxy_failure(&error).guard_slot().expect("the shared slot");
    let drops = Arc::new(AtomicUsize::new(0));
    slot.hold(Box::new(Dropped(Arc::clone(&drops))));
    assert_eq!(get(&client, second).await.unwrap(), second.to_string());
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
    let made = slotting.0.lock().unwrap()[0].clone().unwrap();
    assert_eq!(made.addresses(), slot.addresses());
    assert_eq!(drops.load(Ordering::SeqCst), 0, "the connection is open");
    drop(client);
    dropped_once(&drops).await;
}

// VIPER-PATCH(connect-auth-hook): each `CONNECT` stream asks the hook and
// carries its value; a pooled tunnel asks nothing.
#[tokio::test]
async fn each_connect_stream_asks_the_hook_once() {
    let (first, second) = (origin().await, origin().await);
    let proxy = proxy(H2_AND_HTTP1, None).await;
    let client = client(&proxy, Some(BOTH));
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let hook: Arc<dyn Fn() -> Option<hyper::header::HeaderValue> + Send + Sync> =
        Arc::new(move || {
            let call = counted.fetch_add(1, Ordering::SeqCst) + 1;
            hyper::header::HeaderValue::from_str(&format!("Digest nc={call}")).ok()
        });
    for port in [first, second, first] {
        let url = format!("https://127.0.0.1:{port}/");
        let sent = client.get(url).connect_auth(Arc::clone(&hook)).send().await;
        assert_eq!(sent.unwrap().text().await.unwrap(), port.to_string());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the third is pooled");
    let seen = proxy.connects.lock().unwrap().clone();
    let values = [
        Some("Digest nc=1".to_owned()),
        Some("Digest nc=2".to_owned()),
    ];
    assert_eq!(seen, values);
    assert_eq!(proxy.accepted.load(Ordering::SeqCst), 1);
}
