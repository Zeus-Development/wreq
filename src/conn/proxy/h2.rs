//! VIPER-PATCH(h2-proxy-connect): tunnels through an HTTPS proxy that
//! selected `h2` through ALPN, as `CONNECT` streams of one HTTP/2 connection
//! (RFC 9113 section 8.5), shared by the tunnels to that proxy while it stays
//! open. A proxy that selects another protocol, or none, gets an HTTP/1.1
//! `CONNECT` on the connection just made.

use std::{
    fmt, io,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode, Uri, header::PROXY_AUTHORIZATION};
use http_body_util::Empty;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower::{BoxError, Service};
use wreq_proto::{
    conn::http2::{Builder, SendRequest},
    // VIPER-PATCH(h2-request-407-end): a refused `CONNECT`'s stream.
    ext::RefusedConnect,
    // VIPER-PATCH(connect-head-fields): sorts the `CONNECT` stream's fields.
    // VIPER-PATCH(h2-connect-order): as the stream is written.
    ext::on_preserve_header,
    // VIPER-PATCH(h2-proxy-profile): the client's options.
    http2::Http2Options,
    rt::Executor as _,
    upgrade::{self, Upgraded},
};

use super::tunnel::TunnelError;
// VIPER-PATCH(preconnect-tunnel-gate): a connector layer's gate.
use crate::conn::descriptor::Gate;
// VIPER-PATCH(proxy-guard-slot): the shared socket's slot, and a failure
// after the connection is made carrying it.
use super::{
    failure::ProxyFailure,
    slot::{GuardSlot, SlotCloser},
};
use crate::{
    // VIPER-PATCH(connect-auth-hook): the `CONNECT`'s credentials hook.
    client::layer::config::ConnectAuth,
    // VIPER-PATCH(h2-proxy-addresses): the socket's addresses.
    conn::{Connected, Connection, TlsConn, http::HttpInfo, tls_info::TlsInfoFactory},
    ext::UriExt,
    // VIPER-PATCH(h2-proxy-partition): a request's group.
    group::Group,
    // VIPER-PATCH(connect-head-fields): the `CONNECT` head's order.
    header::OrigHeaderMap,
    proxy::matcher::Intercept,
    rt::Executor,
    tls::{
        AlpnProtocol,
        conn::{HttpsConnector, MaybeHttpsStream},
    },
};

/// The open HTTP/2 connections to proxies, one per proxy (its URI,
/// credentials, headers and ALPN list); a closed one is dropped when the
/// next tunnel looks for its proxy.
// VIPER-PATCH(h2-proxy-profile): with the options they open with.
// VIPER-PATCH(h2-proxy-addresses): each with its socket's addresses.
// VIPER-PATCH(h2-proxy-partition): one per proxy and request group (the
// partition), so two partitions' tunnels never share a session.
#[derive(Clone, Default)]
pub(crate) struct Shared {
    open: Arc<Mutex<Vec<Open>>>,
    /// The HTTP/2 options each connection to a proxy opens with: the
    /// client's own, as its connections to origins do; `None` for
    /// wreq-proto's defaults.
    pub(crate) options: Option<Http2Options>,
}

// VIPER-PATCH(h2-proxy-addresses): an open connection: its proxy, its
// sender and its socket's addresses.
// VIPER-PATCH(proxy-guard-slot): and its socket's slot.
// VIPER-PATCH(h2-proxy-partition): and the request group it was opened for.
type Open = (
    Intercept,
    Group,
    SendRequest<Empty<Bytes>>,
    Option<HttpInfo>,
    GuardSlot,
);

// VIPER-PATCH(pool-retire): the client's open HTTP/2 connections to
// proxies are retired with its pool.
impl Shared {
    /// Forgets the open connections, so the next tunnel opens a new one;
    /// each closes once its tunnels have ended. Returns how many there were.
    pub(crate) fn retire(&self) -> usize {
        let mut list = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let open = std::mem::take(&mut *list);
        // Each closes without a GOAWAY once its tunnels end (wreq-proto's
        // `h2-retire`); a dropped idle tunnel resets its stream.
        open.iter().for_each(|(_, _, sender, _, _)| sender.retire());
        open.len()
    }
}

/// A tunnel's first leg: a `CONNECT` stream, or a connection to the proxy
/// that did not select `h2`, for an HTTP/1.1 `CONNECT`.
pub(crate) enum Opened<T> {
    Stream(H2Tunnel),
    Http1(T),
    // VIPER-PATCH(preconnect-tunnel-gate): the gate was shut, so no stream
    // was opened.
    Gated,
}

/// VIPER-PATCH(request-connect-fields): `fields` are the request's own
/// `CONNECT` fields, in place of the proxy's of their names.
///
/// The tunnel through `proxy` to `dst`'s authority: a stream of the proxy's
/// shared HTTP/2 connection, opened with the proxy's ALPN list if none is
/// open. An error is a [`TunnelError`], as for an HTTP/1.1 tunnel: the
/// connection to the proxy failed, the proxy answered with a status other
/// than 200, or the stream or connection failed (`Io`), for example when the
/// proxy reset the stream.
// VIPER-PATCH(proxy-guard-slot): as a `ProxyFailure`, with the shared
// connection's slot once it is made.
// VIPER-PATCH(h2-proxy-partition): the shared connection is the one opened
// for the request's group (`partition`), else a new one is opened for it.
pub(crate) async fn open<S, T>(
    shared: &Shared,
    (proxy, partition): (&Intercept, &Group),
    // VIPER-PATCH(connect-head-fields): the head's order too.
    // VIPER-PATCH(connect-auth-hook): and the credentials hook.
    (alpn, fields, order, auth): (
        &[AlpnProtocol],
        Option<&HeaderMap>,
        Option<&OrigHeaderMap>,
        Option<&ConnectAuth>,
    ),
    // VIPER-PATCH(h2-request-407-end): whether no request is bound to
    // the tunnel.
    preconnect: bool,
    mut connector: HttpsConnector<S>,
    dst: &Uri,
    // VIPER-PATCH(preconnect-tunnel-gate): asked before the stream.
    gate: Option<&Gate>,
) -> Result<Opened<MaybeHttpsStream<T>>, ProxyFailure>
where
    S: Service<Uri, Response = T> + Send,
    S::Error: Into<BoxError>,
    S::Future: Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Connection + Unpin + fmt::Debug + Sync + Send + 'static,
{
    let host = dst.host().ok_or(TunnelError::MissingHost)?;
    let authority = format!("{host}:{}", dst.port_or_default());
    // VIPER-PATCH(h2-proxy-addresses): with the socket's addresses.
    // VIPER-PATCH(proxy-guard-slot): and its slot.
    // VIPER-PATCH(h2-proxy-partition): in the request's group.
    let key = (proxy, partition);
    let (sender, info, slot) = match find(shared, key) {
        Some(found) => found,
        None => {
            connector.proxy_alpn(alpn);
            let io = connector
                .call(proxy.uri().clone())
                .await
                .map_err(TunnelError::ConnectFailed)?;
            let MaybeHttpsStream::Https(stream) = io else {
                return Ok(Opened::Http1(io));
            };
            if stream.ssl().selected_alpn_protocol() != Some(b"h2".as_slice()) {
                return Ok(Opened::Http1(MaybeHttpsStream::Https(stream)));
            }
            // VIPER-PATCH(h2-proxy-coalesce): a connection to the proxy made
            // beside another that has since opened its session is dropped
            // before its preface, unused, and the tunnel is a stream of that
            // session.
            match find(shared, key) {
                Some(found) => found,
                None => session(shared, key, stream).await?,
            }
        }
    };
    // VIPER-PATCH(preconnect-tunnel-gate): no `CONNECT` stream once the
    // gate is shut; a session just opened stays for later tunnels.
    if Gate::ask(gate).is_err() {
        return Ok(Opened::Gated);
    }
    // VIPER-PATCH(proxy-guard-slot): the stream's failure with the slot.
    // VIPER-PATCH(h2-request-407-end): and whether it is a preconnect.
    let head = (authority, fields, order, auth);
    let streamed = stream(sender, proxy, head, preconnect).await;
    let upgraded =
        streamed.map_err(|error| ProxyFailure::from(error).with_slot(Some(slot.clone())))?;
    // VIPER-PATCH(h2-proxy-addresses): with the socket's addresses.
    Ok(Opened::Stream(H2Tunnel(Mutex::new(upgraded), info, slot)))
}

// VIPER-PATCH(h2-proxy-coalesce): the session opened on `stream`, the TLS
// connection to `proxy` that selected `h2`, kept in `shared` for the
// proxy's later tunnels; moved here from `open` unchanged.
// VIPER-PATCH(h2-proxy-partition): kept for `partition`'s tunnels only.
async fn session<T>(
    shared: &Shared,
    (proxy, partition): (&Intercept, &Group),
    stream: tokio_btls::SslStream<T>,
) -> Result<(SendRequest<Empty<Bytes>>, Option<HttpInfo>, GuardSlot), TunnelError>
where
    T: AsyncRead + AsyncWrite + Connection + Unpin + fmt::Debug + Sync + Send + 'static,
{
    // VIPER-PATCH(h2-proxy-addresses): the TCP socket's, below TLS.
    let info = http_info(stream.get_ref());
    // VIPER-PATCH(proxy-guard-slot): closed with the connection.
    let addresses = info
        .as_ref()
        .map(|info| (info.local_addr, info.remote_addr));
    let closer = SlotCloser::new(addresses);
    let slot = closer.slot();
    // VIPER-PATCH(h2-proxy-profile): with the client's options.
    let io = TlsConn { stream };
    let sender = handshake(io, shared.options.clone(), closer).await?;
    let mut list = shared.open.lock().unwrap_or_else(PoisonError::into_inner);
    // VIPER-PATCH(h2-proxy-partition): with the group it is opened for.
    let group = partition.clone();
    let open = (
        proxy.clone(),
        group,
        sender.clone(),
        info.clone(),
        slot.clone(),
    );
    list.push(open);
    Ok((sender, info, slot))
}

// VIPER-PATCH(proxy-guard-slot): the `CONNECT` stream to `authority` on
// `sender`, as before, apart from the connection.
async fn stream(
    mut sender: SendRequest<Empty<Bytes>>,
    proxy: &Intercept,
    // VIPER-PATCH(connect-auth-hook): with the credentials hook.
    (authority, fields, order, auth): (
        String,
        Option<&HeaderMap>,
        Option<&OrigHeaderMap>,
        Option<&ConnectAuth>,
    ),
    // VIPER-PATCH(h2-request-407-end): whether no request is bound to
    // the tunnel.
    preconnect: bool,
) -> Result<Upgraded, TunnelError> {
    let mut request = Request::builder().method(Method::CONNECT).uri(authority);
    if let Some(auth) = proxy.basic_auth() {
        request = request.header(PROXY_AUTHORIZATION, auth.clone());
    }
    let mut request = request.body(Empty::new()).map_err(failed)?;
    if let Some(headers) = proxy.custom_headers() {
        request.headers_mut().extend(headers.clone());
    }
    // VIPER-PATCH(request-connect-fields): the request's own fields.
    if let Some(fields) = fields {
        request.headers_mut().extend(fields.clone());
    }
    // VIPER-PATCH(connect-auth-hook): the hook's value, asked as the stream's
    // `CONNECT` is written.
    if let Some(value) = auth.and_then(ConnectAuth::value) {
        request.headers_mut().insert(PROXY_AUTHORIZATION, value);
    }
    // VIPER-PATCH(connect-head-fields): in the request's order.
    // VIPER-PATCH(h2-connect-order): sorted by wreq-proto as it writes the
    // stream, after it strips the fields HTTP/2 forbids (RFC 9113 section
    // 8.2.2), as an origin request's are. Sorted before, a stripped
    // `Proxy-Connection`'s place took the last field (`HeaderMap::remove`
    // swaps it in), so `Proxy-Authorization` went ahead of `User-Agent`.
    if let Some(order) = order {
        on_preserve_header(&mut request, order.clone());
    }
    let response = sender
        .try_send_request(request)
        .await
        .map_err(|error| failed(error.into_error()))?;
    match response.status() {
        StatusCode::OK => {}
        // VIPER-PATCH(connect-challenge-fields): with the 407's fields.
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
            // VIPER-PATCH(h2-request-407-end): a request's stream is ended
            // with `END_STREAM` at once, its own half closed with no reset,
            // as its retry with credentials goes on a new stream; a
            // preconnect's has no request to answer the challenge, so it is
            // reset with `CANCEL`, as before.
            if let Some(refused) = response.extensions().get::<RefusedConnect>() {
                if preconnect {
                    refused.cancel();
                } else {
                    refused.end();
                }
            }
            let fields = Box::new(response.headers().clone());
            return Err(TunnelError::ProxyAuthRequired(fields));
        }
        status => return Err(TunnelError::TunnelUnsuccessful(Some(status))),
    }
    upgrade::on(response).await.map_err(failed)
}

/// A failure of the HTTP/2 connection or stream, after the connection to
/// the proxy was made, as an I/O error of the tunnel's handshake.
fn failed(error: impl Into<BoxError>) -> TunnelError {
    TunnelError::Io(io::Error::other(error))
}

/// A clone of `proxy`'s open connection, after dropping closed ones.
// VIPER-PATCH(h2-proxy-addresses): with its socket's addresses.
// VIPER-PATCH(proxy-guard-slot): and its slot.
// VIPER-PATCH(h2-proxy-partition): the one opened for `partition`.
fn find(
    shared: &Shared,
    (proxy, partition): (&Intercept, &Group),
) -> Option<(SendRequest<Empty<Bytes>>, Option<HttpInfo>, GuardSlot)> {
    let mut list = shared.open.lock().unwrap_or_else(PoisonError::into_inner);
    list.retain(|(_, _, sender, _, _)| !sender.is_closed());
    let same = |open: &&Open| open.0 == *proxy && open.1 == *partition;
    let found = list.iter().find(same);
    found.map(|(_, _, sender, info, slot)| (sender.clone(), info.clone(), slot.clone()))
}

// VIPER-PATCH(h2-proxy-addresses): the local and peer addresses `io`'s
// connection gives, if any.
fn http_info(io: &impl Connection) -> Option<HttpInfo> {
    let mut extensions = http::Extensions::new();
    io.connected().set_extras(&mut extensions);
    extensions.remove::<HttpInfo>()
}

/// The HTTP/2 handshake with the proxy, its connection driven on the
/// runtime's executor.
// VIPER-PATCH(h2-proxy-profile): with `options` (SETTINGS and their order,
// the connection window, the HEADERS priority and pseudo-header order), or
// wreq-proto's defaults without them.
// VIPER-PATCH(proxy-guard-slot): `closer` is dropped once the connection
// has ended and its socket closed.
async fn handshake<T>(
    io: T,
    options: Option<Http2Options>,
    closer: SlotCloser,
) -> Result<SendRequest<Empty<Bytes>>, TunnelError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let exec = Executor::default();
    // VIPER-PATCH(h2-proxy-profile): the client's options, if any.
    let mut builder = Builder::new(exec.clone());
    if let Some(options) = options {
        builder = builder.options(options);
    }
    let (mut sender, conn) = builder.handshake(io).await.map_err(failed)?;
    exec.execute(async move {
        drop(conn.await);
        drop(closer); // VIPER-PATCH(proxy-guard-slot)
    });
    sender.ready().await.map_err(failed)?;
    Ok(sender)
}

/// One `CONNECT` stream as a byte stream. The mutex only makes it `Sync`, as
/// the connector's streams must be; it is never locked, since every use
/// holds `&mut`.
// VIPER-PATCH(h2-proxy-addresses): with the addresses of the socket to the
// proxy.
// VIPER-PATCH(proxy-guard-slot): and its slot.
pub(crate) struct H2Tunnel(Mutex<Upgraded>, Option<HttpInfo>, GuardSlot);

impl H2Tunnel {
    // VIPER-PATCH(proxy-guard-slot): the shared socket's slot.
    pub(crate) fn slot(&self) -> GuardSlot {
        self.2.clone()
    }

    fn stream(self: Pin<&mut Self>) -> Pin<&mut Upgraded> {
        Pin::new(
            self.get_mut()
                .0
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }
}

impl AsyncRead for H2Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream().poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.stream().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream().poll_shutdown(cx)
    }
}

impl Connection for H2Tunnel {
    // VIPER-PATCH(h2-proxy-addresses): the addresses of the socket to the
    // proxy, as an HTTP/1.1 tunnel gives its socket's, so a caller learns
    // which source port the tunnel holds; never the proxy's ALPN, which is
    // not the tunnel's.
    fn connected(&self) -> Connected {
        // VIPER-PATCH(h2-proxy-addresses): the socket's addresses.
        match &self.1 {
            Some(info) => Connected::new().extra(info.clone()),
            None => Connected::new(),
        }
    }
}

impl TlsInfoFactory for H2Tunnel {}

impl fmt::Debug for H2Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("H2Tunnel")
    }
}
