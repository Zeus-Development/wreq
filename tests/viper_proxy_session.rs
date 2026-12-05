//! VIPER-PATCH(proxy-session-resume): fork tests. A loopback HTTPS proxy,
//! selecting `http/1.1` or `h2`, records for each TLS handshake whether the
//! client's hello offered a session (`pre_shared_key`, RFC 8446 section
//! 4.2.11) and whether the handshake resumed one, and tunnels each
//! `CONNECT` to a TLS origin. A connection to the proxy offers a session of
//! the proxy kept from an earlier connection in the request's group, each
//! taken once, from the proxies' own store, never the origins'.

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
    ssl::{AlpnError, ExtensionType, Ssl, SslContext, SslMethod, select_next_proto},
    x509::{X509Builder, X509NameBuilder},
};
use bytes::Bytes;
use http_body_util::{Empty, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
};
use tokio_btls::SslStream;
use wreq::{
    Client, Group,
    tls::{
        AlpnProtocol, TlsOptions,
        session::{Key, LruTlsSessionCache, TlsSession, TlsSessionCache},
    },
};

const HTTP1: &[u8] = b"\x08http/1.1";
const H2: &[u8] = b"\x02h2";
/// The `pre_shared_key` extension (RFC 8446 section 4.2).
const PRE_SHARED_KEY: u16 = 41;

/// Per handshake: whether the hello offered a session, and whether the
/// handshake resumed it.
type Handshakes = Arc<Mutex<Vec<(bool, bool)>>>;

/// A self-signed TLS context selecting from `select`, noting each hello's
/// offer in `offers`; the client in these tests does not verify.
fn context(select: &'static [u8], offers: Option<Arc<Mutex<Vec<bool>>>>) -> SslContext {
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
    if let Some(offers) = offers {
        builder.set_select_certificate_callback(move |hello| {
            let offered = hello.get_extension(ExtensionType::from(PRE_SHARED_KEY));
            offers.lock().unwrap().push(offered.is_some());
            Ok(())
        });
    }
    builder.build()
}

/// A TLS origin answering every request with `ok`.
async fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let context = context(HTTP1, None);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut tls = SslStream::new(Ssl::new(&context).unwrap(), stream).unwrap();
            if Pin::new(&mut tls).accept().await.is_err() {
                continue;
            }
            let answer = service_fn(|_: Request<Incoming>| async {
                Ok::<_, io::Error>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            });
            let conn = hyper::server::conn::http1::Builder::new();
            tokio::spawn(conn.serve_connection(TokioIo::new(tls), answer));
        }
    });
    port
}

/// The proxy: its URL and its handshakes in the order they completed.
struct Proxy {
    url: String,
    handshakes: Handshakes,
}

/// Starts a loopback HTTPS proxy selecting from `select`, tunnelling each
/// `CONNECT` to the target port on 127.0.0.1, over HTTP/1.1 or HTTP/2.
async fn proxy(select: &'static [u8]) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let handshakes = Handshakes::default();
    let offers = Arc::<Mutex<Vec<bool>>>::default();
    let context = context(select, Some(Arc::clone(&offers)));
    let kept = Arc::clone(&handshakes);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (context, kept, offers) = (context.clone(), Arc::clone(&kept), Arc::clone(&offers));
            tokio::spawn(async move {
                let mut tls = SslStream::new(Ssl::new(&context).unwrap(), stream).unwrap();
                if Pin::new(&mut tls).accept().await.is_err() {
                    return;
                }
                let offered = offers.lock().unwrap().pop().unwrap();
                kept.lock()
                    .unwrap()
                    .push((offered, tls.ssl().session_reused()));
                let conn = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                let io = TokioIo::new(tls);
                drop(conn.serve_connection_with_upgrades(io, service_fn(connect)).await);
            });
        }
    });
    Proxy { url, handshakes }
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

/// A store counting the sessions asked of it, over wreq's LRU store.
#[derive(Clone)]
struct Counted(Arc<(AtomicUsize, LruTlsSessionCache)>);

impl Default for Counted {
    fn default() -> Self {
        Counted(Arc::new((AtomicUsize::new(0), LruTlsSessionCache::new(8))))
    }
}

impl Counted {
    fn asked(&self) -> usize {
        self.0.0.load(Ordering::SeqCst)
    }
}

impl TlsSessionCache for Counted {
    fn put(&self, key: Key, session: TlsSession) {
        self.0.1.put(key, session);
    }

    fn pop(&self, key: &Key) -> Option<TlsSession> {
        self.0.0.fetch_add(1, Ordering::SeqCst);
        self.0.1.pop(key)
    }
}

/// A client through `proxy`, its sessions to origins kept in `origins`,
/// and its proxies' sessions in `proxies` when given, with `psk` as
/// `TlsOptions`' `pre_shared_key`.
fn client(proxy: &Proxy, origins: &Counted, proxies: Option<&Counted>, psk: bool) -> Client {
    let both = [AlpnProtocol::HTTP2, AlpnProtocol::HTTP1];
    let config = wreq::Proxy::all(&proxy.url).unwrap().alpn_protocols(&both);
    let builder = Client::builder()
        .proxy(config)
        .tls_cert_verification(false)
        .tls_options(TlsOptions::builder().pre_shared_key(psk).build())
        .tls_session_cache(origins.clone());
    match proxies {
        Some(proxies) => builder.tls_proxy_session_cache(proxies.clone()),
        None => builder,
    }
    .build()
    .unwrap()
}

/// A request to the origin at `port` in `group` (none: the client's own).
async fn get(client: &Client, port: u16, group: Option<&str>) {
    let request = client.get(format!("https://127.0.0.1:{port}/"));
    let request = match group {
        Some(name) => request.group(Group::new(name.to_owned())),
        None => request,
    };
    let response = request.send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");
}

/// The handshakes of `proxy` after one request to each of `ports` in turn
/// in `groups`, each a new tunnel and, over HTTP/1.1, a new connection.
async fn in_turn(client: &Client, proxy: &Proxy, ports: &[u16], groups: &[Option<&str>]) {
    for (port, group) in ports.iter().zip(groups) {
        get(client, *port, *group).await;
    }
    assert_eq!(proxy.handshakes.lock().unwrap().len(), ports.len());
}

async fn origins(count: usize) -> Vec<u16> {
    let mut ports = Vec::new();
    for _ in 0..count {
        ports.push(origin().await);
    }
    ports
}

#[tokio::test]
async fn a_later_connection_to_the_proxy_resumes_its_session() {
    let proxy = proxy(HTTP1).await;
    let (origins_store, proxies) = (Counted::default(), Counted::default());
    let client = client(&proxy, &origins_store, Some(&proxies), true);
    let ports = origins(3).await;
    in_turn(&client, &proxy, &ports, &[None, None, None]).await;
    let handshakes = proxy.handshakes.lock().unwrap().clone();
    assert_eq!(handshakes, [(false, false), (true, true), (true, true)]);
    // Each store was asked once per handshake of its own kind.
    assert_eq!((origins_store.asked(), proxies.asked()), (3, 3));
}

#[tokio::test]
async fn an_http2_proxys_later_connection_resumes_its_session() {
    let proxy = proxy(H2).await;
    let (origins_store, proxies) = (Counted::default(), Counted::default());
    let first = client(&proxy, &origins_store, Some(&proxies), true);
    let ports = origins(1).await;
    get(&first, ports[0], None).await;
    // A second client sharing the stores has no session to the proxy of
    // its own, so it opens a new connection.
    let second = client(&proxy, &origins_store, Some(&proxies), true);
    get(&second, ports[0], None).await;
    let handshakes = proxy.handshakes.lock().unwrap().clone();
    assert_eq!(handshakes, [(false, false), (true, true)]);
}

#[tokio::test]
async fn connections_started_together_offer_no_session() {
    let proxy = proxy(HTTP1).await;
    let (origins_store, proxies) = (Counted::default(), Counted::default());
    let client = client(&proxy, &origins_store, Some(&proxies), true);
    let ports = origins(2).await;
    let together =
        futures::future::join(get(&client, ports[0], None), get(&client, ports[1], None));
    together.await;
    let handshakes = proxy.handshakes.lock().unwrap().clone();
    assert_eq!(handshakes, [(false, false), (false, false)]);
}

#[tokio::test]
async fn a_proxys_session_resumes_only_in_its_group() {
    let proxy = proxy(HTTP1).await;
    let (origins_store, proxies) = (Counted::default(), Counted::default());
    let client = client(&proxy, &origins_store, Some(&proxies), true);
    let ports = origins(3).await;
    let groups = [Some("a.test"), Some("b.test"), Some("a.test")];
    in_turn(&client, &proxy, &ports, &groups).await;
    let handshakes = proxy.handshakes.lock().unwrap().clone();
    assert_eq!(handshakes, [(false, false), (false, false), (true, true)]);
}

#[tokio::test]
async fn without_a_proxy_store_no_connection_to_the_proxy_offers_a_session() {
    let proxy = proxy(HTTP1).await;
    let origins_store = Counted::default();
    let client = client(&proxy, &origins_store, None, true);
    let ports = origins(2).await;
    in_turn(&client, &proxy, &ports, &[None, None]).await;
    let handshakes = proxy.handshakes.lock().unwrap().clone();
    assert_eq!(handshakes, [(false, false), (false, false)]);
    assert_eq!(origins_store.asked(), 2);
}

#[tokio::test]
async fn with_pre_shared_key_off_no_store_is_asked() {
    let proxy = proxy(HTTP1).await;
    let (origins_store, proxies) = (Counted::default(), Counted::default());
    let client = client(&proxy, &origins_store, Some(&proxies), false);
    let ports = origins(2).await;
    in_turn(&client, &proxy, &ports, &[None, None]).await;
    let handshakes = proxy.handshakes.lock().unwrap().clone();
    assert_eq!(handshakes, [(false, false), (false, false)]);
    assert_eq!((origins_store.asked(), proxies.asked()), (0, 0));
}
