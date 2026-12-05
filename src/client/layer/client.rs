//! Much of this codebase is adapted and refined from [hyper](https://github.com/hyperium/hyper-util),

mod lazy;
mod pool;

use std::{
    error::Error as StdError,
    fmt,
    future::Future,
    num::NonZeroUsize,
    task::{self, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::future::{self, BoxFuture, Either, FutureExt, TryFutureExt};
use http::{
    HeaderValue, Method, Request, Response, Uri, Version,
    header::{HOST, PROXY_AUTHORIZATION},
    uri::{Authority, PathAndQuery, Scheme},
};
use http_body::Body;
use pool::Ver;
use tokio::io::{AsyncRead, AsyncWrite};
use tower::{BoxError, util::Oneshot};
use wreq_proto::{
    body::Incoming,
    conn::{self, TrySendError as ConnTrySendError},
    http1::Http1Options,
    http2::Http2Options,
    rt::Executor as _,
};
#[cfg(feature = "cookies")]
use {
    crate::cookie::{CookieStore, Cookies},
    http::header::COOKIE,
    std::sync::Arc,
};

use self::lazy::{Started as Lazy, lazy};
use crate::{
    // VIPER-PATCH(preconnect-connect-fields): a preconnect's tunnel fields.
    client::layer::config::{ConnectFields, RequestOptions, VersionFields},
    config::RequestConfig,
    conn::{
        Connected, Connection,
        descriptor::{ConnectionDescriptor, ConnectionId},
        proxy,
    },
    error::ProxyConnect,
    group::Group,
    rt::{Executor, Timer},
};

/// A HttpClient to make outgoing HTTP requests.
///
/// `HttpClient` is cheap to clone and cloning is the recommended way to share a `HttpClient`. The
/// underlying connection pool will be reused.
#[must_use]
pub(crate) struct HttpClient<C, B> {
    config: Config,
    connector: C,
    exec: Executor,
    h1_builder: conn::http1::Builder,
    h2_builder: conn::http2::Builder<Executor>,
    pool: pool::Pool<PoolClient<B>, ConnectionId>,
    #[cfg(feature = "cookies")]
    cookie_store: RequestConfig<Arc<dyn CookieStore>>,
}

#[derive(Clone, Copy)]
struct Config {
    retry_canceled_requests: bool,
    set_host: bool,
    ver: Ver,
    // VIPER-PATCH(connection-reuse): this request opens a new connection
    // instead of checking out an idle one (RFC 9112 section 9.3.1).
    new_connection: bool,
}

#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    source: Option<BoxError>,
    #[allow(unused)]
    connect_info: Option<Connected>,
    // VIPER-PATCH(connection-reuse): whether the request was sent on a
    // connection checked out of the pool.
    connection_reused: bool,
}

#[derive(Debug)]
enum ErrorKind {
    Canceled,
    ChannelClosed,
    Connect,
    ProxyConnect,
    UserUnsupportedRequestMethod,
    UserUnsupportedVersion,
    UserAbsoluteUriRequired,
    SendRequest,
}

enum ClientConnectError {
    Normal(Error),
    CheckoutIsClosed(pool::Error),
    // VIPER-PATCH(h2-ip-pool): no open HTTP/2 connection of the key a
    // connector layer coalesced the attempt into.
    Uncoalesced,
}

#[allow(clippy::large_enum_variant)]
enum TrySendError<B> {
    Retryable {
        error: Error,
        req: Request<B>,
        connection_reused: bool,
    },
    Nope(Error),
}

macro_rules! e {
    ($kind:ident) => {
        Error {
            kind: ErrorKind::$kind,
            source: None,
            connect_info: None,
            connection_reused: false, // VIPER-PATCH(connection-reuse)
        }
    };
    ($kind:ident, $src:expr) => {
        Error {
            kind: ErrorKind::$kind,
            source: Some($src.into()),
            connect_info: None,
            connection_reused: false, // VIPER-PATCH(connection-reuse)
        }
    };
}

// ===== impl HttpClient =====

impl HttpClient<(), ()> {
    /// Create a builder to configure a new [`HttpClient`].
    #[inline]
    pub fn builder(executor: Executor) -> Builder {
        Builder::new(executor)
    }
}

impl<C, B> HttpClient<C, B>
where
    C: tower::Service<ConnectionDescriptor> + Clone + Send + Sync + 'static,
    C::Response: AsyncRead + AsyncWrite + Connection + Unpin + Send + 'static,
    C::Error: Into<BoxError>,
    C::Future: Unpin + Send + 'static,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<BoxError>,
{
    fn request(
        &self,
        mut req: Request<B>,
    ) -> BoxFuture<'static, Result<Response<Incoming>, BoxError>> {
        let is_http_connect = req.method() == Method::CONNECT;
        // Validate HTTP version early
        match req.version() {
            Version::HTTP_10 if is_http_connect => {
                warn!("CONNECT is not allowed for HTTP/1.0");
                return Box::pin(future::err(e!(UserUnsupportedRequestMethod).into()));
            }
            Version::HTTP_10 | Version::HTTP_11 | Version::HTTP_2 => {}
            // completely unsupported HTTP version (like HTTP/0.9)!
            _unsupported => {
                warn!("Request has unsupported version: {:?}", _unsupported);
                return Box::pin(future::err(e!(UserUnsupportedVersion).into()));
            }
        };

        // Extract and normalize URI
        let uri = match normalize_uri(&mut req, is_http_connect) {
            Ok(uri) => uri,
            Err(err) => {
                return Box::pin(future::err(e!(UserAbsoluteUriRequired, err).into()));
            }
        };

        let mut this = self.clone();

        // Extract per-request options from the request extensions and apply them to the client.
        let descriptor = {
            let RequestOptions {
                group,
                proxy,
                version,
                tls_options,
                http1_options,
                http2_options,
                socket_bind_options,
                new_connection,   // VIPER-PATCH(connection-reuse)
                connect_fields,   // VIPER-PATCH(request-connect-fields)
                proxy_connection, // VIPER-PATCH(connect-407-retry)
                connect_auth,     // VIPER-PATCH(connect-auth-hook)
            } = RequestConfig::<RequestOptions>::remove(req.extensions_mut()).unwrap_or_default();
            this.config.new_connection = new_connection; // VIPER-PATCH(connection-reuse)

            if let Some(opts) = http1_options {
                this.h1_builder = this.h1_builder.options(opts);
            }
            if let Some(opts) = http2_options {
                this.h2_builder = this.h2_builder.options(opts);
            }

            // VIPER-PATCH(request-connect-fields): with the tunnel's fields.
            let (tls, socket) = (tls_options, socket_bind_options);
            ConnectionDescriptor::new(uri, group, proxy, version, tls, socket, connect_fields)
                .with_proxy_connection(proxy_connection) // VIPER-PATCH(connect-407-retry)
                .with_connect_auth(connect_auth) // VIPER-PATCH(connect-auth-hook)
        };

        Box::pin(this.send_request(req, descriptor).map_err(Into::into))
    }

    // VIPER-PATCH(pool-preconnect): opens a new connection to the origin of
    // `uri` through the route a request with the client's own options takes
    // (its connector, proxy tunnel and TLS), without sending a request, and
    // puts it in the pool as an idle connection, within the pool's limits,
    // for a later request to that origin to check out as any idle one. Over
    // HTTP/2 the pool keeps one connection per destination: while one is
    // being made, a second preconnect waits for it and shares it.
    // VIPER-PATCH(preconnect-connect-fields): with a request's tunnel fields.
    pub(crate) async fn preconnect(
        &self,
        uri: Uri,
        in_group: Option<Group>,
        connect_fields: Option<ConnectFields>,
    ) -> Result<(), Error> {
        let mut req = Request::new(());
        *req.uri_mut() = uri;
        let uri = normalize_uri(&mut req, false)?;
        let RequestOptions {
            mut group,
            proxy,
            version,
            tls_options,
            socket_bind_options,
            ..
        } = RequestOptions::default();
        // VIPER-PATCH(grouped-preconnect): keyed in `in_group` as a request
        // of that group is (`RequestBuilder::group`).
        if let Some(own) = in_group {
            group.request(own);
        }
        // VIPER-PATCH(preconnect-connect-fields): the fields the caller gave.
        let (tls, socket) = (tls_options, socket_bind_options);
        // VIPER-PATCH(h2-request-407-end): with no request bound to it.
        let descriptor =
            ConnectionDescriptor::new(uri, group, proxy, version, tls, socket, connect_fields)
                .with_preconnect();
        let mut this = self.clone();
        this.config.new_connection = true;
        let mut pooled = this.connection_for(descriptor).await?;
        // Ready to send, so that dropping it below puts it in the pool.
        std::future::poll_fn(|cx| pooled.poll_ready(cx)).await
    }

    async fn send_request(
        self,
        mut req: Request<B>,
        descriptor: ConnectionDescriptor,
    ) -> Result<Response<Incoming>, Error> {
        let uri = req.uri().clone();

        loop {
            req = match self.try_send_request(req, descriptor.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(TrySendError::Nope(err)) => return Err(err),
                Err(TrySendError::Retryable {
                    mut req,
                    error,
                    connection_reused,
                }) => {
                    if !self.config.retry_canceled_requests || !connection_reused {
                        // if client disabled, don't retry
                        // a fresh connection means we definitely can't retry
                        return Err(error);
                    }

                    trace!(
                        "unstarted request canceled, trying again (reason={:?})",
                        error
                    );
                    *req.uri_mut() = uri.clone();
                    req
                }
            }
        }
    }

    #[allow(clippy::result_large_err)]
    async fn try_send_request(
        &self,
        mut req: Request<B>,
        descriptor: ConnectionDescriptor,
    ) -> Result<Response<Incoming>, TrySendError<B>> {
        let mut pooled = self
            .connection_for(descriptor)
            .await
            // `connection_for` already retries checkout errors, so if
            // it returns an error, there's not much else to retry
            .map_err(TrySendError::Nope)?;

        let uri = req.uri().clone();

        if pooled.is_http1() {
            if req.version() == Version::HTTP_2 {
                warn!("Connection is HTTP/1, but request requires HTTP/2");
                return Err(TrySendError::Nope(
                    e!(UserUnsupportedVersion).with_connect_info(pooled.conn_info.clone()),
                ));
            }

            if self.config.set_host {
                req.headers_mut()
                    .entry(HOST)
                    .or_insert_with(|| generate_host_header(&uri));
            }

            // CONNECT always sends authority-form, so check it first...
            if req.method() == Method::CONNECT {
                authority_form(req.uri_mut());
            } else if pooled.conn_info.is_proxied() {
                if let Some(auth) = pooled.conn_info.proxy_auth() {
                    req.headers_mut()
                        .entry(PROXY_AUTHORIZATION)
                        .or_insert_with(|| auth.clone());
                }

                if let Some(headers) = pooled.conn_info.proxy_headers() {
                    crate::util::replace_headers(req.headers_mut(), headers.clone());
                }

                absolute_form(req.uri_mut());
            } else {
                origin_form(req.uri_mut());
            }
        } else if req.method() == Method::CONNECT && !pooled.is_http2() {
            authority_form(req.uri_mut());
        }

        // VIPER-PATCH(version-fields): the connection's version is known
        // now; fields meant for some versions only stay on a listed one's.
        if let Some(fields) = req.extensions_mut().remove::<VersionFields>() {
            let version = if pooled.is_http2() {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            };
            fields.apply(req.headers_mut(), version);
            req.extensions_mut().insert(fields);
        }

        #[cfg(feature = "cookies")]
        let cookie_store = self.cookie_store.fetch(req.extensions()).cloned();

        #[cfg(feature = "cookies")]
        if let Some(ref cookie_store) = cookie_store {
            let headers = req.headers_mut();

            if !headers.contains_key(COOKIE) {
                let version = if pooled.is_http2() {
                    Version::HTTP_2
                } else {
                    Version::HTTP_11
                };

                match cookie_store.cookies(&uri, version) {
                    Cookies::Compressed(value) => {
                        headers.insert(COOKIE, value);
                    }
                    Cookies::Uncompressed(values) => {
                        for value in values {
                            headers.append(COOKIE, value);
                        }
                    }
                    Cookies::Empty => (),
                }
            }
        }

        pooled.carry(); // VIPER-PATCH(idle-prefer-used)
        let mut res = match pooled.try_send_request(req).await {
            Ok(res) => res,
            Err(mut err) => {
                return if let Some(req) = err.take_message() {
                    Err(TrySendError::Retryable {
                        connection_reused: pooled.is_reused(),
                        error: Error::new(ErrorKind::Canceled, err.into_error())
                            // VIPER-PATCH(connection-reuse)
                            .with_connect_info(pooled.conn_info.clone())
                            .with_connection_reused(pooled.is_reused()),
                        req,
                    })
                } else {
                    Err(TrySendError::Nope(
                        Error::new(ErrorKind::SendRequest, err.into_error())
                            // VIPER-PATCH(connection-reuse)
                            .with_connect_info(pooled.conn_info.clone())
                            .with_connection_reused(pooled.is_reused()),
                    ))
                };
            }
        };

        #[cfg(feature = "cookies")]
        if let Some(cookie_store) = cookie_store {
            let mut cookies = res
                .headers()
                .get_all(http::header::SET_COOKIE)
                .iter()
                .peekable();
            if cookies.peek().is_some() {
                cookie_store.set_cookies(&mut cookies, &uri);
            }
        }

        // If the Connector included 'extra' info, add to Response...
        pooled.conn_info.set_extras(res.extensions_mut());

        // If the Connector included connection info, add to Response...
        res.extensions_mut().insert(pooled.conn_info.clone());

        // If pooled is HTTP/2, we can toss this reference immediately.
        //
        // when pooled is dropped, it will try to insert back into the
        // pool. To delay that, spawn a future that completes once the
        // sender is ready again.
        //
        // This *should* only be once the related `Connection` has polled
        // for a new request to start.
        //
        // It won't be ready if there is a body to stream.
        if pooled.is_http2() || !pooled.is_pool_enabled() || pooled.is_ready() {
            drop(pooled);
        } else {
            let on_idle = std::future::poll_fn(move |cx| pooled.poll_ready(cx)).map(|_| ());
            self.exec.execute(on_idle);
        }

        Ok(res)
    }

    async fn connection_for(
        &self,
        descriptor: ConnectionDescriptor,
    ) -> Result<pool::Pooled<PoolClient<B>, ConnectionId>, Error> {
        let mut descriptor = descriptor;
        loop {
            match self.one_connection_for(descriptor.clone()).await {
                Ok(pooled) => return Ok(pooled),
                Err(ClientConnectError::Normal(err)) => return Err(err),
                // VIPER-PATCH(h2-ip-pool): connect, never coalesced again.
                Err(ClientConnectError::Uncoalesced) => {
                    descriptor = descriptor.with_uncoalesced();
                    continue;
                }
                Err(ClientConnectError::CheckoutIsClosed(reason)) => {
                    if !self.config.retry_canceled_requests {
                        return Err(Error::new(ErrorKind::Connect, reason));
                    }

                    trace!(
                        "unstarted request canceled, trying again (reason={:?})",
                        reason,
                    );
                    continue;
                }
            };
        }
    }

    async fn one_connection_for(
        &self,
        descriptor: ConnectionDescriptor,
    ) -> Result<pool::Pooled<PoolClient<B>, ConnectionId>, ClientConnectError> {
        // Return a single connection if pooling is not enabled
        if !self.pool.is_enabled() {
            return self
                .connect_to(descriptor)
                .await
                .map_err(ClientConnectError::Normal);
        }

        // VIPER-PATCH(connection-reuse): a request that asks for a new
        // connection skips the idle ones (RFC 9112 section 9.3.1); over
        // HTTP/1 the new connection joins the pool as usual. Over HTTP/2 the
        // pool keeps one connection per destination, so it joins only when
        // none is idle, and while another HTTP/2 connection to the
        // destination is being made the request falls back to the race
        // below, which may give it that one or the pooled one (reused).
        if self.config.new_connection {
            match self.connect_to(descriptor.clone()).await {
                // VIPER-PATCH(connect-superseded): the connection that won.
                Err(err) if err.is_superseded() => return self.superseded(descriptor.id()).await,
                // VIPER-PATCH(h2-ip-pool): the other key's connection.
                Err(err) if err.coalesced().is_some() => return self.coalesced(&err).await,
                Err(err) if err.is_canceled() => {}
                connected => return connected.map_err(ClientConnectError::Normal),
            }
        }

        // This actually races 2 different futures to try to get a ready
        // connection the fastest, and to reduce connection churn.
        //
        // - If the pool has an idle connection waiting, that's used immediately.
        // - Otherwise, the Connector is asked to start connecting to the destination Uri.
        // - Meanwhile, the pool Checkout is watching to see if any other request finishes and tries
        //   to insert an idle connection.
        // - If a new connection is started, but the Checkout wins after (an idle connection became
        //   available first), the started connection future is spawned into the runtime to
        //   complete, and then be inserted into the pool as an idle connection.
        let id = descriptor.id(); // VIPER-PATCH(connect-superseded)
        let checkout = self.pool.checkout(id.clone());
        let connect = self.connect_to(descriptor);
        let is_ver_h2 = self.config.ver == Ver::Http2;

        // The order of the `select` is depended on below...

        match futures_util::future::select(checkout, connect).await {
            // Checkout won, connect future may have been started or not.
            //
            // If it has, let it finish and insert back into the pool,
            // so as to not waste the socket...
            Either::Left((Ok(checked_out), connecting)) => {
                // This depends on the `select` above having the correct
                // order, such that if the checkout future were ready
                // immediately, the connect future will never have been
                // started.
                //
                // If it *wasn't* ready yet, then the connect future will
                // have been started...
                if connecting.started() {
                    let bg = connecting
                        .map_err(|_err| {
                            trace!("background connect error: {}", _err);
                        })
                        .map(|_pooled| {
                            // dropping here should just place it in
                            // the Pool for us...
                        });
                    // An execute error here isn't important, we're just trying
                    // to prevent a waste of a socket...
                    self.exec.execute(bg);
                }
                Ok(checked_out)
            }
            // Connect won, checkout can just be dropped.
            Either::Right((Ok(connected), _checkout)) => Ok(connected),
            // Either checkout or connect could get canceled:
            //
            // 1. Connect is canceled if this is HTTP/2 and there is an outstanding HTTP/2
            //    connecting task.
            // 2. Checkout is canceled if the pool cannot deliver an idle connection reliably.
            //
            // In both cases, we should just wait for the other future.
            Either::Left((Err(err), connecting)) => {
                if err.is_canceled() {
                    connecting.await.map_err(ClientConnectError::Normal)
                } else {
                    Err(ClientConnectError::Normal(Error::new(
                        ErrorKind::Connect,
                        err,
                    )))
                }
            }
            // VIPER-PATCH(connect-superseded): a superseded attempt's request
            // waits for the connection that won, and starts again if there
            // is none or it fails.
            Either::Right((Err(err), checkout)) if err.is_superseded() => {
                drop(checkout);
                self.superseded(id).await
            }
            // VIPER-PATCH(h2-ip-pool): a coalesced attempt's request goes on
            // the open HTTP/2 connection of the key its layer named.
            Either::Right((Err(err), checkout)) if err.coalesced().is_some() => {
                drop(checkout);
                self.coalesced(&err).await
            }
            Either::Right((Err(err), checkout)) => {
                if err.is_canceled() {
                    checkout.await.map_err(move |err| {
                        if is_ver_h2 && err.is_canceled() {
                            ClientConnectError::CheckoutIsClosed(err)
                        } else {
                            ClientConnectError::Normal(Error::new(ErrorKind::Connect, err))
                        }
                    })
                } else {
                    Err(ClientConnectError::Normal(err))
                }
            }
        }
    }

    // VIPER-PATCH(connect-superseded): the checkout of a request whose
    // attempt a connector layer gave up, or a fresh start.
    async fn superseded(
        &self,
        id: ConnectionId,
    ) -> Result<pool::Pooled<PoolClient<B>, ConnectionId>, ClientConnectError> {
        let closed = ClientConnectError::CheckoutIsClosed;
        match self.pool.superseded(id) {
            Some(checkout) => checkout.await.map_err(closed),
            None => Err(closed(pool::Error::CheckoutNoLongerWanted)),
        }
    }

    // VIPER-PATCH(h2-ip-pool): the open HTTP/2 connection of the key a
    // connector layer named, or a fresh start that connects. The pool's
    // `superseded` checkout takes an open idle connection of that key, or
    // waits for the one being made; one that is not HTTP/2 goes back.
    async fn coalesced(
        &self,
        err: &Error,
    ) -> Result<pool::Pooled<PoolClient<B>, ConnectionId>, ClientConnectError> {
        let checkout = err.coalesced().and_then(|key| self.pool.superseded(key.id()));
        match checkout {
            Some(checkout) => match checkout.await {
                Ok(pooled) if pooled.is_http2() => Ok(pooled),
                _ => Err(ClientConnectError::Uncoalesced),
            },
            None => Err(ClientConnectError::Uncoalesced),
        }
    }

    fn connect_to(
        &self,
        descriptor: ConnectionDescriptor,
    ) -> impl Lazy<Output = Result<pool::Pooled<PoolClient<B>, ConnectionId>, Error>>
    + Send
    + Unpin
    + 'static {
        let executor = self.exec.clone();
        let pool = self.pool.clone();

        let h1_builder = self.h1_builder.clone();
        let h2_builder = self.h2_builder.clone();
        let ver = match descriptor.version() {
            Some(Version::HTTP_2) => Ver::Http2,
            _ => self.config.ver,
        };
        let is_ver_h2 = ver == Ver::Http2;
        let connector = self.connector.clone();
        lazy(move || {
            // Try to take a "connecting lock".
            //
            // If the pool_key is for HTTP/2, and there is already a
            // connection being established, then this can't take a
            // second lock. The "connect_to" future is Canceled.
            let connecting = match pool.connecting(descriptor.id(), ver) {
                Some(lock) => lock,
                None => {
                    // HTTP/2 connection in progress.
                    return Either::Right(futures_util::future::err(e!(Canceled)));
                }
            };
            // VIPER-PATCH(pool-retire): a connect still in progress when the
            // pool retires is dropped and made again, once.
            let retired = pool.retire_signal();
            Either::Left(
                Box::pin(connect_once_more(connector, descriptor, retired))
                    .map_err(|src| Error::new(ErrorKind::Connect, src))
                    .and_then(move |io| {
                        let connected = io.connected();
                        // If ALPN is h2 and we aren't http2_only already,
                        // then we need to convert our pool checkout into
                        // a single HTTP2 one.
                        let connecting = if connected.is_negotiated_h2() && !is_ver_h2 {
                            match connecting.alpn_h2(&pool) {
                                Some(lock) => {
                                    trace!("ALPN negotiated h2, updating pool");
                                    lock
                                }
                                None => {
                                    // Another connection has already upgraded,
                                    // the pool checkout should finish up for us.
                                    let canceled =Error::new(ErrorKind::Canceled, "ALPN upgraded to HTTP/2");
                                    return Either::Right(futures_util::future::err(canceled));
                                }
                            }
                        } else {
                            connecting
                        };

                        let is_h2 = is_ver_h2 || connected.is_negotiated_h2();
                        // VIPER-PATCH(h2-lock-notice): the lock is the connection's.
                        let mut io = io;
                        if is_h2 {
                            io.h2_locked();
                        }

                        Either::Left(Box::pin(async move {
                            let tx = if is_h2 {
                               {
                                    let (mut tx, conn) =
                                        h2_builder.handshake(io).await.map_err(Error::tx)?;

                                    trace!(
                                        "http2 handshake complete, spawning background dispatcher task"
                                    );
                                    executor.execute(
                                        conn.map_err(|_e| debug!("client connection error: {}", _e))
                                            .map(|_| ()),
                                    );

                                    // Wait for 'conn' to ready up before we
                                    // declare this tx as usable
                                    tx.ready().await.map_err(Error::tx)?;
                                    PoolTx::Http2(tx)
                                }
                            } else {
                                 {
                                    // Perform the HTTP/1.1 handshake on the provided I/O stream. More actions
                                    // Uses the h1_builder to establish a connection, returning a sender (tx) for requests
                                    // and a connection task (conn) that manages the connection lifecycle.
                                    let (mut tx, conn) =
                                        h1_builder.handshake(io).await.map_err(Error::tx)?;

                                    // Log that the HTTP/1.1 handshake has completed successfully.
                                    // This indicates the connection is established and ready for request processing.
                                    trace!(
                                        "http1 handshake complete, spawning background dispatcher task"
                                    );

                                    // Create a oneshot channel to communicate errors from the connection task.
                                    // err_tx sends errors from the connection task, and err_rx receives them
                                    // to correlate connection failures with request readiness errors.
                                    let (err_tx, err_rx) = tokio::sync::oneshot::channel();
                                    // Spawn the connection task in the background using the executor.
                                    // The task manages the HTTP/1.1 connection, including upgrades (e.g., WebSocket).
                                    // Errors are sent via err_tx to ensure they can be checked if the sender (tx) fails.
                                    executor.execute(
                                        conn.with_upgrades()
                                                .map_err(|e| {
                                                // Log the connection error at debug level for diagnostic purposes.
                                                debug!("client connection error: {:?}", e);
                                                // Log that the error is being sent to the error channel.
                                                trace!("sending connection error to error channel");
                                                // Send the error via the oneshot channel, ignoring send failures
                                                // (e.g., if the receiver is dropped, which is handled later).
                                                let _ = err_tx.send(e);
                                            })
                                            .map(|_| ()),
                                    );

                                    // Log that the client is waiting for the connection to be ready.
                                    // Readiness indicates the sender (tx) can accept a request without blocking. More actions
                                    trace!("waiting for connection to be ready");

                                    // Check if the sender is ready to accept a request.
                                    // This ensures the connection is fully established before proceeding.
                                    // Wait for 'conn' to ready up before we
                                    // declare this tx as usable
                                    match tx.ready().await {
                                        // If ready, the connection is usable for sending requests.
                                        Ok(_) => {
                                            // Log that the connection is ready for use.
                                            trace!("connection is ready");
                                            // Drop the error receiver, as it’s no longer needed since the sender is ready.
                                            // This prevents waiting for errors that won’t occur in a successful case.
                                            drop(err_rx);
                                            // Wrap the sender in PoolTx::Http1 for use in the connection pool.
                                            PoolTx::Http1(tx)
                                        }
                                        // If the sender fails with a closed channel error, check for a specific connection error.
                                        // This distinguishes between a vague ChannelClosed error and an actual connection failure.
                                        Err(e) if e.is_closed() => {
                                            // Log that the channel is closed, indicating a potential connection issue.
                                            trace!("connection channel closed, checking for connection error");
                                            // Check the oneshot channel for a specific error from the connection task.
                                            match err_rx.await {
                                                // If an error was received, it’s a specific connection failure.
                                                Ok(err) => {
                                                     // Log the specific connection error for diagnostics.
                                                    trace!("received connection error: {:?}", err);
                                                    // Return the error wrapped in Error::tx to propagate it.
                                                    return Err(Error::tx(err));
                                                }
                                                // If the error channel is closed, no specific error was sent.
                                                // Fall back to the vague ChannelClosed error.
                                                Err(_) => {
                                                    // Log that the error channel is closed, indicating no specific error.
                                                    trace!("error channel closed, returning the vague ChannelClosed error");
                                                    // Return the original error wrapped in Error::tx.
                                                    return Err(Error::tx(e));
                                                }
                                            }
                                        }
                                        // For other errors (e.g., timeout, I/O issues), propagate them directly.
                                        // These are not ChannelClosed errors and don’t require error channel checks.
                                        Err(e) => {
                                            // Log the specific readiness failure for diagnostics.
                                            trace!("connection readiness failed: {:?}", e);
                                            // Return the error wrapped in Error::tx to propagate it.
                                            return Err(Error::tx(e));
                                        }
                                    }
                                }
                            };

                            Ok(pool.pooled(
                                connecting,
                                PoolClient {
                                    conn_info: connected,
                                    tx,
                                },
                            ))
                        }))
                    }),
            )
        })
    }
}

// VIPER-PATCH(pool-retire): a connect the pool's retire interrupts is
// dropped where it stands (its socket closes, mid-handshake or not) and made
// again once, so its request goes on a connection of the new generation, as a
// browser restarts the connects its pool flushes.
async fn connect_once_more<C>(
    connector: C,
    descriptor: ConnectionDescriptor,
    retired: Option<std::sync::Arc<tokio::sync::Notify>>,
) -> Result<C::Response, C::Error>
where
    C: tower::Service<ConnectionDescriptor> + Clone,
{
    let Some(retired) = retired else {
        return Oneshot::new(connector, descriptor).await;
    };
    {
        // The first attempt and its outcome stay in this block, so neither
        // is held across the second connect.
        let notified = std::pin::pin!(retired.notified());
        let first = std::pin::pin!(Oneshot::new(connector.clone(), descriptor.clone()));
        if let Either::Right((connected, _)) = future::select(notified, first).await {
            return connected;
        }
    }
    trace!("pool retired during a connect, connecting again");
    Oneshot::new(connector, descriptor).await
}

impl<C, B> tower::Service<Request<B>> for HttpClient<C, B>
where
    C: tower::Service<ConnectionDescriptor> + Clone + Send + Sync + 'static,
    C::Response: AsyncRead + AsyncWrite + Connection + Unpin + Send + 'static,
    C::Error: Into<BoxError>,
    C::Future: Unpin + Send + 'static,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<BoxError>,
{
    type Response = Response<Incoming>;
    type Error = BoxError;
    type Future = BoxFuture<'static, Result<Response<Incoming>, Self::Error>>;

    fn poll_ready(&mut self, _: &mut task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        self.request(req)
    }
}

// VIPER-PATCH(pool-retire): `Client::retire_pooled`'s pool half.
impl<C, B> HttpClient<C, B> {
    /// Retires the pool's connections (`Pool::retire`); returns how many
    /// idle ones were dropped.
    pub(crate) fn retire(&self) -> usize
    where
        B: Send + 'static,
    {
        self.pool.retire()
    }
}

impl<C: Clone, B> Clone for HttpClient<C, B> {
    fn clone(&self) -> HttpClient<C, B> {
        HttpClient {
            config: self.config,
            exec: self.exec.clone(),
            h1_builder: self.h1_builder.clone(),
            h2_builder: self.h2_builder.clone(),
            connector: self.connector.clone(),
            pool: self.pool.clone(),
            #[cfg(feature = "cookies")]
            cookie_store: self.cookie_store.clone(),
        }
    }
}

/// A pooled HTTP connection that can send requests
struct PoolClient<B> {
    conn_info: Connected,
    tx: PoolTx<B>,
}

enum PoolTx<B> {
    Http1(conn::http1::SendRequest<B>),
    Http2(conn::http2::SendRequest<B>),
}

// ===== impl PoolClient =====

impl<B> PoolClient<B> {
    #[inline]
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), Error>> {
        match self.tx {
            PoolTx::Http1(ref mut tx) => tx.poll_ready(cx).map_err(Error::closed),
            PoolTx::Http2(_) => Poll::Ready(Ok(())),
        }
    }

    #[inline]
    fn is_http1(&self) -> bool {
        !self.is_http2()
    }

    #[inline]
    fn is_http2(&self) -> bool {
        match self.tx {
            PoolTx::Http1(_) => false,
            PoolTx::Http2(_) => true,
        }
    }

    #[inline]
    fn is_poisoned(&self) -> bool {
        self.conn_info.poisoned()
    }

    #[inline]
    fn is_ready(&self) -> bool {
        match self.tx {
            PoolTx::Http1(ref tx) => tx.is_ready(),
            PoolTx::Http2(ref tx) => tx.is_ready(),
        }
    }
}

impl<B: Body + 'static> PoolClient<B> {
    #[inline]
    #[allow(clippy::result_large_err)]
    fn try_send_request(
        &mut self,
        req: Request<B>,
    ) -> impl Future<Output = Result<Response<Incoming>, ConnTrySendError<Request<B>>>>
    where
        B: Send,
    {
        match self.tx {
            PoolTx::Http1(ref mut tx) => Either::Left(tx.try_send_request(req)),
            PoolTx::Http2(ref mut tx) => Either::Right(tx.try_send_request(req)),
        }
    }
}

impl<B> pool::Poolable for PoolClient<B>
where
    B: Send + 'static,
{
    #[inline]
    fn is_open(&self) -> bool {
        !self.is_poisoned() && self.is_ready()
    }

    fn reserve(self) -> pool::Reservation<Self> {
        match self.tx {
            PoolTx::Http1(tx) => pool::Reservation::Unique(PoolClient {
                conn_info: self.conn_info,
                tx: PoolTx::Http1(tx),
            }),

            PoolTx::Http2(tx) => {
                let b = PoolClient {
                    conn_info: self.conn_info.clone(),
                    tx: PoolTx::Http2(tx.clone()),
                };
                let a = PoolClient {
                    conn_info: self.conn_info,
                    tx: PoolTx::Http2(tx),
                };
                pool::Reservation::Shared(a, b)
            }
        }
    }

    // VIPER-PATCH(pool-retire): an HTTP/2 connection closes without a
    // GOAWAY once its streams end (wreq-proto's `h2-retire`).
    fn retire(&self) {
        if let PoolTx::Http2(ref tx) = self.tx {
            tx.retire();
        }
    }

    #[inline]
    fn can_share(&self) -> bool {
        self.is_http2()
    }
}

/// A builder to configure a new [`HttpClient`].
#[derive(Clone)]
pub struct Builder {
    config: Config,
    exec: Executor,
    h1_builder: conn::http1::Builder,
    h2_builder: conn::http2::Builder<Executor>,
    pool_config: pool::Config,
    pool_timer: Timer,
    #[cfg(feature = "cookies")]
    cookie_store: Option<Arc<dyn CookieStore>>,
}

// ===== impl Builder =====

impl Builder {
    /// Construct a new Builder.
    pub fn new(exec: Executor) -> Self {
        Self {
            config: Config {
                retry_canceled_requests: true,
                set_host: true,
                ver: Ver::Auto,
                new_connection: false, // VIPER-PATCH(connection-reuse)
            },
            exec: exec.clone(),
            h1_builder: conn::http1::Builder::default(),
            h2_builder: conn::http2::Builder::new(exec),
            pool_config: pool::Config {
                idle_timeout: Some(Duration::from_secs(90)),
                max_idle_per_host: usize::MAX,
                max_pool_size: None,
            },
            pool_timer: Timer::default(),
            #[cfg(feature = "cookies")]
            cookie_store: None,
        }
    }

    /// Set an optional timeout for idle sockets being kept-alive.
    /// A `Timer` is required for this to take effect. See `Builder::pool_timer`
    ///
    /// Pass `None` to disable timeout.
    ///
    /// Default is 90 seconds.
    #[inline]
    pub fn pool_idle_timeout<D>(mut self, val: D) -> Self
    where
        D: Into<Option<Duration>>,
    {
        self.pool_config.idle_timeout = val.into();
        self
    }

    /// Sets the maximum idle connection per host allowed in the pool.
    ///
    /// Default is `usize::MAX` (no limit).
    #[inline]
    pub fn pool_max_idle_per_host(mut self, max_idle: usize) -> Self {
        self.pool_config.max_idle_per_host = max_idle;
        self
    }

    /// Sets the maximum number of connections in the pool.
    ///
    /// Default is `None` (no limit).
    #[inline]
    pub fn pool_max_size(mut self, max_size: impl Into<Option<NonZeroUsize>>) -> Self {
        self.pool_config.max_pool_size = max_size.into();
        self
    }

    /// Set whether the connection **must** use HTTP/2.
    ///
    /// The destination must either allow HTTP2 Prior Knowledge, or the
    /// `Connect` should be configured to do use ALPN to upgrade to `h2`
    /// as part of the connection process. This will not make the `HttpClient`
    /// utilize ALPN by itself.
    ///
    /// Note that setting this to true prevents HTTP/1 from being allowed.
    ///
    /// Default is false.
    #[inline]
    pub fn http2_only(mut self, val: bool) -> Self {
        self.config.ver = if val { Ver::Http2 } else { Ver::Auto };
        self
    }

    /// Provide a timer to be used for http2
    ///
    /// See the documentation of [`http2::client::Builder::timer`] for more
    /// details.
    ///
    /// [`http2::client::Builder::timer`]: https://docs.rs/http2/latest/http2/client/struct.Builder.html#method.timer
    #[inline]
    pub fn http2_timer(mut self, timer: Timer) -> Self {
        self.h2_builder = self.h2_builder.timer(timer);
        self
    }

    /// Provide a configuration for HTTP/1.
    #[inline]
    pub fn http1_options<O>(mut self, opts: O) -> Self
    where
        O: Into<Option<Http1Options>>,
    {
        if let Some(opts) = opts.into() {
            self.h1_builder = self.h1_builder.options(opts);
        }

        self
    }

    /// Provide a configuration for HTTP/2.
    #[inline]
    pub fn http2_options<O>(mut self, opts: O) -> Self
    where
        O: Into<Option<Http2Options>>,
    {
        if let Some(opts) = opts.into() {
            self.h2_builder = self.h2_builder.options(opts);
        }
        self
    }

    /// Provide a timer to be used for timeouts and intervals in connection pools.
    #[inline]
    pub fn pool_timer(mut self, timer: Timer) -> Self {
        self.pool_timer = timer;
        self
    }

    /// Provide a cookie store for automatic cookie management.
    #[inline]
    #[cfg(feature = "cookies")]
    pub fn cookie_store(mut self, cookie_store: Option<Arc<dyn CookieStore>>) -> Self {
        self.cookie_store = cookie_store;
        self
    }

    /// Combine the configuration of this builder with a connector to create a `HttpClient`.
    pub fn build<C, B>(self, connector: C) -> HttpClient<C, B>
    where
        C: tower::Service<ConnectionDescriptor> + Clone + Send + Sync + 'static,
        C::Response: AsyncRead + AsyncWrite + Connection + Unpin + Send + 'static,
        C::Error: Into<BoxError>,
        C::Future: Unpin + Send + 'static,
        B: Body + Send,
        B::Data: Send,
    {
        let exec = self.exec.clone();
        let timer = self.pool_timer.clone();
        HttpClient {
            config: self.config,
            exec: exec.clone(),
            connector,
            h1_builder: self.h1_builder,
            h2_builder: self.h2_builder,
            pool: pool::Pool::new(self.pool_config, exec, timer),
            #[cfg(feature = "cookies")]
            cookie_store: RequestConfig::new(self.cookie_store),
        }
    }
}

// ==== impl Error ====

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "client error ({:?})", self.kind)
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source.as_ref().map(|e| &**e as _)
    }
}

impl Error {
    fn new<E>(kind: ErrorKind, error: E) -> Self
    where
        E: Into<BoxError>,
    {
        let error = error.into();
        let kind = if error.is::<proxy::tunnel::TunnelError>() || error.is::<ProxyConnect>() || {
            #[cfg(feature = "socks")]
            {
                error.is::<proxy::socks::SocksError>()
            }
            #[cfg(not(feature = "socks"))]
            {
                false
            }
        } {
            ErrorKind::ProxyConnect
        } else {
            kind
        };
        // VIPER-PATCH(typed-proxy-errors): a ProxyFailure is a proxy error.
        let kind = if error.is::<proxy::failure::ProxyFailure>() {
            ErrorKind::ProxyConnect
        } else {
            kind
        };
        // VIPER-PATCH(connect-superseded): a connector layer gave it up.
        let kind = if error.is::<crate::Superseded>() {
            ErrorKind::Canceled
        } else {
            kind
        };

        Self {
            kind,
            source: Some(error),
            connect_info: None,
            connection_reused: false, // VIPER-PATCH(connection-reuse)
        }
    }

    // VIPER-PATCH(connection-reuse): whether the request was sent on a
    // connection checked out of the pool, which a peer may have closed
    // while it was idle (RFC 9112 section 9.3.1).
    #[inline]
    pub(crate) fn is_connection_reused(&self) -> bool {
        self.connection_reused
    }

    // VIPER-PATCH(connection-reuse)
    #[inline]
    fn with_connection_reused(self, connection_reused: bool) -> Self {
        Self {
            connection_reused,
            ..self
        }
    }

    /// Returns true if this was an error from [`ErrorKind::Connect`].
    #[inline]
    pub fn is_connect(&self) -> bool {
        matches!(self.kind, ErrorKind::Connect)
    }

    /// Returns true if this was an error from [`ErrorKind::ProxyConnect`].
    #[inline]
    pub fn is_proxy_connect(&self) -> bool {
        matches!(self.kind, ErrorKind::ProxyConnect)
    }

    #[inline]
    fn with_connect_info(self, connect_info: Connected) -> Self {
        Self {
            connect_info: Some(connect_info),
            ..self
        }
    }

    #[inline]
    fn is_canceled(&self) -> bool {
        matches!(self.kind, ErrorKind::Canceled)
    }

    // VIPER-PATCH(connect-superseded): a connector layer's [`Superseded`].
    fn is_superseded(&self) -> bool {
        self.is_canceled() && self.source.as_ref().is_some_and(|e| e.is::<crate::Superseded>())
    }

    // VIPER-PATCH(h2-ip-pool): the key of a connector layer's [`Coalesced`].
    fn coalesced(&self) -> Option<&crate::PoolKey> {
        let source = self.source.as_ref()?;
        source.downcast_ref::<crate::Coalesced>().map(|c| &c.0)
    }

    #[inline]
    fn tx(src: wreq_proto::Error) -> Self {
        Self::new(ErrorKind::SendRequest, src)
    }

    #[inline]
    fn closed(src: wreq_proto::Error) -> Self {
        Self::new(ErrorKind::ChannelClosed, src)
    }
}

fn origin_form(uri: &mut Uri) {
    let path = match uri.path_and_query() {
        Some(path) if path.as_str() != "/" => {
            let mut parts = ::http::uri::Parts::default();
            parts.path_and_query.replace(path.clone());
            Uri::from_parts(parts).expect("path is valid uri")
        }
        _none_or_just_slash => {
            debug_assert!(Uri::default() == "/");
            Uri::default()
        }
    };
    *uri = path
}

fn absolute_form(uri: &mut Uri) {
    debug_assert!(uri.scheme().is_some(), "absolute_form needs a scheme");
    debug_assert!(
        uri.authority().is_some(),
        "absolute_form needs an authority"
    );
}

fn authority_form(uri: &mut Uri) {
    if let Some(path) = uri.path_and_query() {
        // `https://hyper.rs` would parse with `/` path, don't
        // annoy people about that...
        if path != "/" {
            warn!("HTTP/1.1 CONNECT request stripping path: {:?}", path);
        }
    }
    *uri = match uri.authority() {
        Some(auth) => {
            let mut parts = ::http::uri::Parts::default();
            parts.authority = Some(auth.clone());
            Uri::from_parts(parts).expect("authority is valid")
        }
        None => {
            unreachable!("authority_form with relative uri");
        }
    };
}

fn normalize_uri<B>(req: &mut Request<B>, is_http_connect: bool) -> Result<Uri, Error> {
    let uri = req.uri().clone();

    let build_base_uri = |scheme: Scheme, authority: Authority| {
        Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(PathAndQuery::from_static("/"))
            .build()
            .expect("valid base URI")
    };

    match (uri.scheme(), uri.authority()) {
        (Some(scheme), Some(auth)) => Ok(build_base_uri(scheme.clone(), auth.clone())),
        (None, Some(auth)) if is_http_connect => {
            let scheme = match auth.port_u16() {
                Some(443) => Scheme::HTTPS,
                _ => Scheme::HTTP,
            };
            set_scheme(req.uri_mut(), scheme.clone());
            Ok(build_base_uri(scheme, auth.clone()))
        }
        _ => {
            debug!("Client requires absolute-form URIs, received: {:?}", uri);
            Err(e!(UserAbsoluteUriRequired))
        }
    }
}

fn generate_host_header(uri: &Uri) -> HeaderValue {
    let hostname = uri.host().expect("authority implies host");
    let port = match (uri.port().map(|p| p.as_u16()), is_schema_secure(uri)) {
        (Some(443), true) | (Some(80), false) => None,
        _ => uri.port(),
    };
    if let Some(port) = port {
        let host = format!("{hostname}:{port}");
        HeaderValue::from_maybe_shared(Bytes::from(host))
    } else {
        HeaderValue::from_str(hostname)
    }
    .expect("uri host is valid header value")
}

fn set_scheme(uri: &mut Uri, scheme: Scheme) {
    debug_assert!(
        uri.scheme().is_none(),
        "set_scheme expects no existing scheme"
    );
    let old = std::mem::take(uri);
    let mut parts: ::http::uri::Parts = old.into();
    parts.scheme = Some(scheme);
    parts.path_and_query = Some(PathAndQuery::from_static("/"));
    *uri = Uri::from_parts(parts).expect("scheme is valid");
}

fn is_schema_secure(uri: &Uri) -> bool {
    uri.scheme_str()
        .map(|scheme_str| matches!(scheme_str, "wss" | "https"))
        .unwrap_or_default()
}
