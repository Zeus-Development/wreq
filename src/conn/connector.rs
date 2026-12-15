use std::{
    borrow::Cow,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::future::BoxFuture;
use tokio_btls::SslStream;
use tower::{
    BoxError, Layer, Service, ServiceBuilder, ServiceExt,
    util::{BoxCloneSyncService, Either, MapRequest, MapRequestLayer},
};

#[cfg(unix)]
use super::net::UnixConnector;
use super::{
    AsyncConnWithInfo, BoxedConnectorLayer, BoxedTransportConnector, Conn, Connection,
    HttpConnector, TlsConn, TlsInfoFactory, Unnameable,
    descriptor::ConnectionDescriptor,
    http::HttpConnect,
    net::TcpConnector,
    proxy,
    timeout::{Timeout, TimeoutLayer},
    verbose::Verbose,
};
// VIPER-PATCH(h2-proxy-profile): the client's HTTP/2 options.
use wreq_proto::http2::Http2Options;
// VIPER-PATCH(connect-407-retry): a connection kept after a 407.
use http::Uri;

use super::proxy::kept::{ProxyConnection, ProxyStream};
// VIPER-PATCH(proxy-guard-slot): the slot travels with a kept socket.
use super::proxy::slot::{Held, SlotCloser};
// VIPER-PATCH(connect-auth-hook): the `CONNECT`'s credentials hook.
use crate::client::layer::config::ConnectAuth;

use crate::{
    dns::DynResolver,
    error::{ProxyConnect, map_timeout_to_connector_error},
    ext::UriExt,
    proxy::{Intercepted, Matcher as ProxyMatcher, matcher::Intercept},
    rt::Timer,
    tls::{
        TlsOptions,
        conn::{
            EstablishedConn, HttpsConnector, MaybeHttpsStream, TlsConnector, TlsConnectorBuilder,
        },
    },
};

/// Client-wide connection settings retained by each transport connector.
///
/// These defaults control proxy selection, socket behavior, stream instrumentation, and TLS
/// metadata. Settings that can vary per request remain in [`ConnectionDescriptor`] and are
/// applied when a connection starts.
#[derive(Clone)]
struct Config {
    proxies: Arc<Vec<ProxyMatcher>>,
    verbose: Verbose,
    nodelay: bool,
    tls_info: bool,
    // VIPER-PATCH(h2-proxy-connect): the open HTTP/2 proxy connections.
    h2_proxies: proxy::h2::Shared,
}

/// Assembles the transport service graph used by a client.
///
/// The builder owns DNS, TCP, TLS, and timeout configuration until [`ConnectorBuilder::build`]
/// places the timeout around the concrete connector and any user-provided layers.
pub struct ConnectorBuilder {
    config: Config,
    timer: Timer,
    timeout: Option<Duration>,
    #[cfg(feature = "socks")]
    resolver: DynResolver,
    http: HttpConnector,
    builder: TlsConnectorBuilder,
}

/// Client-owned transport service selected when the connector graph is assembled.
///
/// The left branch keeps the graph concrete when no custom layers are present. The right branch
/// wraps the type-erased custom-layer graph so it also accepts [`ConnectionDescriptor`]. Both
/// branches remain with the client and create a separately timed future for each connection
/// attempt.
pub type Connector = Either<
    Timeout<TransportConnector>,
    MapRequest<BoxedTransportConnector, fn(ConnectionDescriptor) -> Unnameable>,
>;

/// Establishes the transport consumed by the HTTP protocol layer.
///
/// Each call selects the proxy path, applies request-specific socket and TLS settings, and returns
/// an established [`Conn`]. The service is cloned into each in-flight connection future, while its
/// immutable TLS builder is shared across those attempts.
#[derive(Clone)]
pub struct TransportConnector {
    config: Config,
    #[cfg(feature = "socks")]
    resolver: DynResolver,
    tls: TlsConnector,
    http: HttpConnector,
    builder: Arc<TlsConnectorBuilder>,
}

// ===== impl ConnectorBuilder =====

impl ConnectorBuilder {
    /// Creates a builder with the client's proxy and DNS configuration.
    pub(crate) fn new(proxies: Vec<ProxyMatcher>, resolver: DynResolver) -> Self {
        Self {
            config: Config {
                proxies: Arc::new(proxies),
                verbose: Verbose::OFF,
                nodelay: true,
                tls_info: false,
                // VIPER-PATCH(h2-proxy-connect): none open yet.
                h2_proxies: Default::default(),
            },
            timer: Timer::default(),
            timeout: None,
            #[cfg(feature = "socks")]
            resolver: resolver.clone(),
            http: HttpConnector::new(resolver, TcpConnector::new()),
            builder: TlsConnector::builder(),
        }
    }

    // VIPER-PATCH(pool-retire): the open HTTP/2 proxy connections, shared
    // with the client that retires them.
    pub(crate) fn h2_proxies(&self) -> proxy::h2::Shared {
        self.config.h2_proxies.clone()
    }

    // VIPER-PATCH(h2-proxy-profile): the HTTP/2 options of the client's
    // connections to proxies that select `h2`, the same as to origins.
    pub(crate) fn http2_options(mut self, options: Option<Http2Options>) -> ConnectorBuilder {
        self.config.h2_proxies.options = options;
        self
    }

    /// Set the HTTP connector to use.
    #[inline]
    pub fn with_http<F>(mut self, call: F) -> ConnectorBuilder
    where
        F: FnOnce(&mut HttpConnector),
    {
        call(&mut self.http);
        self
    }

    /// Set the TLS connector builder to use.
    #[inline]
    pub fn with_tls<F>(mut self, call: F) -> ConnectorBuilder
    where
        F: FnOnce(TlsConnectorBuilder) -> TlsConnectorBuilder,
    {
        self.builder = call(self.builder);
        self
    }

    /// Set the connect timeout.
    #[inline]
    pub fn timeout(mut self, timeout: Option<Duration>) -> ConnectorBuilder {
        self.timeout = timeout;
        self
    }

    /// Set the timer used to drive the connect timeout.
    #[inline]
    pub fn timer(mut self, timer: Timer) -> ConnectorBuilder {
        self.timer = timer;
        self
    }

    /// Set connecting verbose mode.
    #[inline]
    pub fn verbose(mut self, enabled: bool) -> ConnectorBuilder {
        self.config.verbose.0 = enabled;
        self
    }

    /// Sets the TLS info flag.
    #[inline]
    pub fn tls_info(mut self, enabled: bool) -> ConnectorBuilder {
        self.config.tls_info = enabled;
        self
    }

    /// Sets the TCP_NODELAY option for connections.
    #[inline]
    pub fn tcp_nodelay(mut self, enabled: bool) -> ConnectorBuilder {
        self.config.nodelay = enabled;
        self
    }

    /// Build a [`Connector`] with the provided layers.
    pub fn build(
        self,
        tls_options: Option<TlsOptions>,
        layers: Vec<BoxedConnectorLayer>,
    ) -> crate::Result<Connector> {
        let timeout = TimeoutLayer::new(self.timer, self.timeout);
        let service = TransportConnector {
            config: self.config,
            #[cfg(feature = "socks")]
            resolver: self.resolver.clone(),
            http: self.http,
            tls: self
                .builder
                .build(tls_options.map(Cow::Owned).unwrap_or_default())?,
            builder: Arc::new(self.builder),
        };

        // we have no user-provided layers, only use concrete types
        if layers.is_empty() {
            return Ok(Either::Left(timeout.layer(service)));
        }

        // otherwise we have user provided layers
        // so we need type erasure all the way through
        // as well as mapping the unnameable type of the layers back to ConnectionDescriptor for the
        // inner service
        let service = layers.into_iter().fold(
            BoxCloneSyncService::new(
                ServiceBuilder::new()
                    .layer(MapRequestLayer::new(|request: Unnameable| request.0))
                    .service(service),
            ),
            |service, layer| ServiceBuilder::new().layer(layer).service(service),
        );

        // Keep the built-in timeout outside user layers so it covers their work too.
        // The final mapping also handles a tower timeout supplied by the caller.
        let service = ServiceBuilder::new()
            .layer(timeout)
            .service(service)
            .map_err(map_timeout_to_connector_error);

        let service = MapRequest::new(
            BoxCloneSyncService::new(service),
            Unnameable as fn(ConnectionDescriptor) -> Unnameable,
        );

        Ok(Either::Right(service))
    }
}

// VIPER-PATCH(connect-407-retry): the tunnel's `CONNECT` on `conn`; a 407
// that leaves the connection open gives it back on the failure, kept for a
// retry through `proxy` to `dst`.
// VIPER-PATCH(proxy-guard-slot): `conn`'s slot, if it has one, goes with
// the tunnel or the kept connection; a 407 that keeps a connection without
// one gives it its slot, on the failure too.
// VIPER-PATCH(connect-auth-hook): `auth` is asked now, as the `CONNECT` is
// written.
async fn keep(
    tunnel: proxy::tunnel::TunnelConnector<HttpsConnector<HttpConnector>>,
    (conn, closer): (ProxyStream, Option<SlotCloser>),
    (dst, proxy, auth): (&Uri, &Intercept, Option<&ConnectAuth>),
) -> Result<(ProxyStream, Option<SlotCloser>), proxy::failure::ProxyFailure> {
    let tunnel = match auth.and_then(ConnectAuth::value) {
        Some(value) => tunnel.with_auth(value),
        None => tunnel,
    };
    let mut kept = None;
    let error = match tunnel.tunnel_over(conn, dst, &mut kept).await {
        Ok(tunnel) => return Ok((tunnel, closer)),
        Err(error) => error,
    };
    let kept = kept.map(|conn| {
        let closer = closer.unwrap_or_else(|| SlotCloser::new(addresses(&conn)));
        ProxyConnection::new((conn, closer), proxy, authority(dst))
    });
    let slot = kept.as_ref().map(ProxyConnection::slot);
    let failure = proxy::failure::ProxyFailure::from(error);
    Err(failure.with_connection(kept).with_slot(slot))
}

// VIPER-PATCH(proxy-guard-slot): the local and peer addresses of `conn`'s
// TCP socket, if the transport gives them.
fn addresses(conn: &impl Connection) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
    let mut extensions = ::http::Extensions::new();
    conn.connected().set_extras(&mut extensions);
    let info = extensions.get::<super::http::HttpInfo>()?;
    Some((info.local_addr, info.remote_addr))
}

// VIPER-PATCH(connect-407-retry): a `CONNECT`'s authority, `host:port`.
fn authority(dst: &Uri) -> String {
    format!(
        "{}:{}",
        dst.host().unwrap_or_default(),
        dst.port_or_default()
    )
}

// ===== impl TransportConnector =====

impl TransportConnector {
    fn build_https_connector(
        &self,
        https: bool,
        descriptor: &ConnectionDescriptor,
    ) -> Result<HttpsConnector<HttpConnector>, BoxError> {
        let mut http = self.http.clone();

        // Disable Nagle's algorithm for TLS handshake
        //
        // https://www.openssl.org/docs/man1.1.1/man3/SSL_connect.html#NOTES
        if https && !self.config.nodelay {
            http.set_nodelay(true);
        }

        // Apply TCP options if provided in metadata
        if let Some(socket_opts) = descriptor.socket_bind_options() {
            http.set_local_addresses(socket_opts.ipv4_address, socket_opts.ipv6_address);
            #[cfg(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "illumos",
                target_os = "ios",
                target_os = "linux",
                target_os = "macos",
                target_os = "solaris",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "watchos",
            ))]
            if let Some(interface) = &socket_opts.interface {
                http.set_interface(interface.clone());
            }
        }

        // Prefer TLS options from metadata, fallback to default
        let tls = descriptor
            .tls_options()
            .map(|opts| self.builder.build(Cow::Borrowed(opts)))
            .transpose()?
            .unwrap_or_else(|| self.tls.clone());

        Ok(HttpsConnector::new(http, tls))
    }

    fn tunnel_conn_from_stream<IO>(&self, io: MaybeHttpsStream<IO>) -> Result<Conn, BoxError>
    where
        IO: AsyncConnWithInfo,
        TlsConn<IO>: Connection,
        SslStream<IO>: TlsInfoFactory,
    {
        let conn = match io {
            MaybeHttpsStream::Http(stream) => Conn {
                stream: self.config.verbose.wrap(stream),
                tls_info: false,
                proxy: None,
                guard: None,      // VIPER-PATCH(connector-layer-identity)
                on_h2_lock: None, // VIPER-PATCH(h2-lock-notice)
                held: None,       // VIPER-PATCH(proxy-guard-slot)
            },
            MaybeHttpsStream::Https(stream) => Conn {
                stream: self.config.verbose.wrap(TlsConn { stream }),
                tls_info: self.config.tls_info,
                proxy: None,
                guard: None,      // VIPER-PATCH(connector-layer-identity)
                on_h2_lock: None, // VIPER-PATCH(h2-lock-notice)
                held: None,       // VIPER-PATCH(proxy-guard-slot)
            },
        };

        Ok(conn)
    }

    fn conn_from_stream<IO, P>(&self, io: MaybeHttpsStream<IO>, proxy: P) -> Result<Conn, BoxError>
    where
        IO: AsyncConnWithInfo,
        TlsConn<IO>: Connection,
        SslStream<IO>: TlsInfoFactory,
        P: Into<Option<Intercept>>,
    {
        let conn = match io {
            MaybeHttpsStream::Http(stream) => self.config.verbose.wrap(stream),
            MaybeHttpsStream::Https(stream) => self.config.verbose.wrap(TlsConn { stream }),
        };

        Ok(Conn {
            stream: conn,
            tls_info: self.config.tls_info,
            proxy: proxy.into(),
            guard: None,      // VIPER-PATCH(connector-layer-identity)
            on_h2_lock: None, // VIPER-PATCH(h2-lock-notice)
            held: None,       // VIPER-PATCH(proxy-guard-slot)
        })
    }

    async fn connect_auto_proxy<P: Into<Option<Intercept>>>(
        self,
        descriptor: ConnectionDescriptor,
        proxy: P,
    ) -> Result<Conn, BoxError> {
        let is_https = descriptor.uri().is_https();
        let proxy = proxy.into();

        trace!("connect with maybe proxy: {:?}", proxy);

        let mut connector = self.build_https_connector(is_https, &descriptor)?;

        // When using a proxy for HTTPS targets, disable ALPN to avoid protocol negotiation issues
        if proxy.is_some() && is_https {
            connector.no_alpn();
        }

        let io = connector.call(descriptor).await?;

        // Re-enable Nagle's algorithm if it was disabled earlier
        if_tokio_rt!(block:{
            if is_https && !self.config.nodelay {
                io.as_ref().set_nodelay(false)?;
            }
        });

        self.conn_from_stream(io, proxy)
    }

    async fn connect_via_proxy(
        self,
        mut descriptor: ConnectionDescriptor,
        proxy: Intercepted,
    ) -> Result<Conn, BoxError> {
        let uri = descriptor.uri().clone();

        match proxy {
            Intercepted::Proxy(proxy) => {
                let is_https = uri.is_https();
                let proxy_uri = proxy.uri().clone();

                #[cfg(feature = "socks")]
                {
                    use proxy::socks::{DnsResolve, SocksConnector, Version};

                    if let Some((version, dns_resolve)) = match proxy_uri.scheme_str() {
                        Some("socks4") => Some((Version::V4, DnsResolve::Local)),
                        Some("socks4a") => Some((Version::V4, DnsResolve::Remote)),
                        Some("socks5") => Some((Version::V5, DnsResolve::Local)),
                        Some("socks5h") => Some((Version::V5, DnsResolve::Remote)),
                        _ => None,
                    } {
                        trace!("connecting via SOCKS proxy: {:?}", proxy_uri);

                        // Connect to the proxy and establish the SOCKS connection.
                        let conn = {
                            // Build a SOCKS connector.
                            let mut socks = SocksConnector::new(
                                proxy_uri,
                                self.http.clone(),
                                self.resolver.clone(),
                            );
                            socks.set_auth(proxy.raw_auth());
                            socks.set_version(version);
                            socks.set_dns_mode(dns_resolve);
                            // VIPER-PATCH(preconnect-tunnel-gate): asked
                            // before the greeting.
                            socks.set_gate(descriptor.gate().cloned());
                            // VIPER-PATCH(typed-proxy-errors): typed.
                            // VIPER-PATCH(preconnect-tunnel-gate): a shut
                            // gate's stop is not a proxy failure.
                            socks.call(uri).await.map_err(|error| match error {
                                proxy::socks::SocksError::Gated => {
                                    BoxError::from(crate::conn::Gated)
                                }
                                error => proxy::failure::ProxyFailure::from(error).into(),
                            })?
                        };

                        // Build an HTTPS connector.
                        let mut connector = self.build_https_connector(is_https, &descriptor)?;

                        // Wrap the established SOCKS connection with TLS if needed.
                        let io = connector
                            .call(EstablishedConn::new(conn, descriptor))
                            .await?;

                        // Re-enable Nagle's algorithm if it was disabled earlier
                        if_tokio_rt!(block:{
                            if is_https && !self.config.nodelay {
                                io.as_ref().set_nodelay(false)?;
                            }
                        });

                        return self.tunnel_conn_from_stream(io);
                    }
                }

                // VIPER-PATCH(ws-tunnel): or when the request forces a
                // tunnel, with no TLS inside it for an `http` destination.
                if is_https || descriptor.force_tunnel() {
                    trace!("tunneling over HTTP(s) proxy: {:?}", proxy_uri);

                    // Build an HTTPS connector.
                    let mut connector = self.build_https_connector(is_https, &descriptor)?;
                    // VIPER-PATCH(proxy-session-resume): the proxy's sessions
                    // in the request's group, for its TLS connection.
                    connector.proxy_session(descriptor.proxy_session(&proxy_uri));

                    // VIPER-PATCH(h2-proxy-connect): an HTTPS proxy given an
                    // ALPN list may tunnel over HTTP/2.
                    let h2_alpn = proxy.alpn().filter(|_| proxy_uri.is_https());

                    // Build a tunnel connector to establish the CONNECT tunnel.
                    let tunneled = {
                        // VIPER-PATCH(connect-407-retry): the proxy's URI kept.
                        let mut tunnel = proxy::tunnel::TunnelConnector::new(
                            proxy_uri.clone(), // VIPER-PATCH(connect-407-retry)
                            connector.clone(),
                        );

                        // If the proxy requires basic authentication, add it to the tunnel.
                        if let Some(auth) = proxy.basic_auth() {
                            tunnel = tunnel.with_auth(auth.clone());
                        }

                        // If the proxy has custom headers, add them to the tunnel.
                        if let Some(headers) = proxy.custom_headers() {
                            tunnel = tunnel.with_headers(headers.clone());
                        }

                        // VIPER-PATCH(request-connect-fields): the request's
                        // own fields, in place of the proxy's of their names.
                        let fields = descriptor.connect_headers().cloned();
                        if let Some(fields) = fields.clone() {
                            tunnel = tunnel.with_headers(fields);
                        }
                        // VIPER-PATCH(connect-head-fields): the head's order.
                        let order = descriptor.connect_order().cloned();
                        tunnel = tunnel.with_order(order.clone());

                        // VIPER-PATCH(connect-407-retry): first the connection
                        // a 407 left open, if the retry goes where it was kept for.
                        // VIPER-PATCH(connect-auth-hook): asked for each
                        // `CONNECT` written.
                        let auth = descriptor.connect_auth().cloned();
                        let auth = auth.as_ref();
                        let kept = descriptor.proxy_connection();
                        let kept = kept.and_then(|kept| kept.take(&proxy, &authority(&uri)));
                        // VIPER-PATCH(h2-proxy-connect): a CONNECT stream, else
                        // HTTP/1.1 on the connection made with the list.
                        // VIPER-PATCH(connect-407-retry): the kept one first.
                        // VIPER-PATCH(proxy-guard-slot): with its slot.
                        if let Some(conn) = kept {
                            let (conn, closer) = conn;
                            // VIPER-PATCH(preconnect-tunnel-gate): before the
                            // `CONNECT`.
                            descriptor.gated()?;
                            keep(tunnel, (conn, Some(closer)), (&uri, &proxy, auth)).await?
                        } else if let Some(alpn) = h2_alpn {
                            let shared = &self.config.h2_proxies;
                            let opened = proxy::h2::open(
                                shared,
                                // VIPER-PATCH(h2-proxy-partition): in the
                                // request's group.
                                (&proxy, descriptor.partition()),
                                // VIPER-PATCH(connect-head-fields): with the order.
                                // VIPER-PATCH(connect-auth-hook): and the hook.
                                // VIPER-PATCH(h2-request-407-end): and
                                // whether a request is bound to it.
                                (alpn, fields.as_ref(), order.as_ref(), auth),
                                descriptor.preconnect(),
                                connector.clone(),
                                &uri,
                                // VIPER-PATCH(preconnect-tunnel-gate): asked
                                // before the `CONNECT` stream.
                                descriptor.gate(),
                            );
                            // VIPER-PATCH(proxy-guard-slot): a failure after the
                            // shared connection is made carries its slot.
                            match opened.await? {
                                proxy::h2::Opened::Stream(stream) => {
                                    // VIPER-PATCH(proxy-guard-slot): the
                                    // shared socket's slot.
                                    let held = Some(Held::Shared(stream.slot()));
                                    let conn = EstablishedConn::new(stream, descriptor);
                                    let io = connector.call(conn).await?;
                                    let conn = self.tunnel_conn_from_stream(io)?;
                                    return Ok(conn.held(held));
                                }
                                // VIPER-PATCH(connect-407-retry): kept on a 407.
                                proxy::h2::Opened::Http1(conn) => {
                                    // VIPER-PATCH(preconnect-tunnel-gate)
                                    descriptor.gated()?;
                                    keep(tunnel, (conn, None), (&uri, &proxy, auth)).await?
                                }
                                // VIPER-PATCH(preconnect-tunnel-gate): no
                                // stream opened.
                                proxy::h2::Opened::Gated => {
                                    return Err(Box::new(crate::conn::Gated));
                                }
                            }
                        } else {
                            // Connect to the proxy and establish the tunnel.
                            // VIPER-PATCH(typed-proxy-errors): typed.
                            // VIPER-PATCH(connect-407-retry): connected here, so
                            // that a 407 can keep the connection.
                            let connecting = connector.call(proxy_uri).await;
                            let failed = |error: BoxError| {
                                let error = proxy::tunnel::TunnelError::ConnectFailed(error);
                                proxy::failure::ProxyFailure::from(error)
                            };
                            let conn = connecting.map_err(failed)?;
                            // VIPER-PATCH(preconnect-tunnel-gate): before the
                            // `CONNECT`; shut, `conn` is dropped unwritten.
                            descriptor.gated()?;
                            keep(tunnel, (conn, None), (&uri, &proxy, auth)).await?
                        }
                    };
                    // VIPER-PATCH(proxy-guard-slot): the kept socket's slot.
                    let (tunneled, closer) = tunneled;

                    // Wrap the established tunneled stream with TLS.
                    let io = connector
                        .call(EstablishedConn::new(tunneled, descriptor))
                        .await?;

                    // Re-enable Nagle's algorithm if it was disabled earlier
                    if_tokio_rt!(block:{
                        if !self.config.nodelay {
                            io.as_ref().as_ref().set_nodelay(false)?;
                        }
                    });

                    // VIPER-PATCH(proxy-guard-slot): owning the kept socket's slot.
                    let conn = self.tunnel_conn_from_stream(io)?;
                    return Ok(conn.held(closer.map(Held::Owned)));
                }

                *descriptor.uri_mut() = proxy_uri;
                let connected = self.connect_auto_proxy(descriptor, proxy).await;
                // VIPER-PATCH(preconnect-tunnel-gate): a shut gate's stop
                // before the proxy's ClientHello is not a proxy failure.
                if let Err(error) = &connected
                    && error.is::<crate::conn::Gated>()
                {
                    return connected;
                }
                connected
                    .map_err(ProxyConnect)
                    // VIPER-PATCH(typed-proxy-errors): typed.
                    .map_err(|error| {
                        let kind = proxy::failure::ProxyFailureKind::Connect;
                        proxy::failure::ProxyFailure::new(kind, error)
                    })
                    .map_err(Into::into)
            }
            #[cfg(unix)]
            Intercepted::Unix(unix_socket) => {
                trace!("connecting via Unix socket: {:?}", unix_socket);

                // Create a Unix connector with the specified socket path.
                let mut connector =
                    HttpsConnector::new(UnixConnector::new(unix_socket), self.tls.clone());

                // If the target URI is HTTPS, establish a CONNECT tunnel over the Unix socket,
                // then upgrade the tunneled stream to TLS.
                if uri.is_https() {
                    // Use a dummy HTTP URI so the HTTPS connector works over the Unix socket.
                    let proxy_uri = http::Uri::from_static("http://localhost");

                    // The tunnel connector will first establish a CONNECT tunnel,
                    // then perform the TLS handshake over the tunneled stream.
                    let tunneled = {
                        // Create a tunnel connector using the Unix socket and the HTTPS
                        // connector.
                        let mut tunnel =
                            proxy::tunnel::TunnelConnector::new(proxy_uri, connector.clone());

                        // VIPER-PATCH(typed-proxy-errors): typed.
                        tunnel
                            .call(uri)
                            .await
                            .map_err(proxy::failure::ProxyFailure::from)?
                    };

                    // Wrap the established tunneled stream with TLS.
                    let io = connector
                        .call(EstablishedConn::new(tunneled, descriptor))
                        .await?;

                    return self.tunnel_conn_from_stream(io);
                }

                // For plain HTTP, use the Unix connector directly.
                let io = connector.call(descriptor).await?;

                self.conn_from_stream(io, None)
            }
        }
    }

    async fn connect_auto(self, req: ConnectionDescriptor) -> Result<Conn, BoxError> {
        debug!("starting new connection: {:?}", req.uri());

        // Determine if a proxy should be used for this request.
        let intercepted = req
            .proxy()
            .and_then(|prox| prox.intercept(req.uri()))
            .or_else(|| {
                self.config
                    .proxies
                    .iter()
                    .find_map(|prox| prox.intercept(req.uri()))
            });

        // If a proxy is matched, connect via proxy; otherwise, connect directly.
        if let Some(intercepted) = intercepted {
            self.connect_via_proxy(req, intercepted).await
        } else {
            self.connect_auto_proxy(req, None).await
        }
    }
}

impl Service<ConnectionDescriptor> for TransportConnector {
    type Response = Conn;
    type Error = BoxError;
    type Future = BoxFuture<'static, Result<Conn, BoxError>>;

    #[inline]
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn call(&mut self, descriptor: ConnectionDescriptor) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            // VIPER-PATCH(preconnect-tunnel-gate): asked first, when the
            // attempt starts, before any lookup or socket: shut, it opens
            // nothing.
            descriptor.gated()?;
            this.connect_auto(descriptor).await
        })
    }
}
