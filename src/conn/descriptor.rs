use std::{
    hash::{BuildHasher, Hash, Hasher},
    num::NonZeroU64,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

// VIPER-PATCH(request-connect-fields): the fields' map.
use http::{HeaderMap, Uri, Version};
use lru::DefaultHasher;

use crate::{
    // VIPER-PATCH(connect-auth-hook): the `CONNECT`'s credentials hook.
    client::layer::config::{ConnectAuth, ConnectFields},
    conn::net::SocketBindOptions,
    group::Group,
    proxy::Matcher,
    tls::TlsOptions,
};
// VIPER-PATCH(proxy-session-resume): a proxy's session key.
use crate::tls::session::Key;
// VIPER-PATCH(connect-head-fields): the `CONNECT` head's order.
use crate::header::OrigHeaderMap;
// VIPER-PATCH(connect-407-retry): a connection kept after a 407.
use crate::ProxyConnection;

/// A key that uniquely identifies a group of interchangeable connections for pooling.
///
/// This ID is derived from all parameters that define a connection endpoint,
/// such as URI, proxy, and local socket bindings. Connections with the same
/// ID are considered equivalent and can be reused.
#[derive(Debug, Clone)]
pub(crate) struct ConnectionId(Arc<(Group, AtomicU64)>);

/// A blueprint for creating a new client connection, containing all necessary parameters.
///
/// This descriptor bundles the target `Uri`, HTTP version, `TlsOptions`, proxy settings,
/// and other configurations needed to establish a connection.
#[must_use]
#[derive(Clone)]
pub(crate) struct ConnectionDescriptor {
    uri: Uri,
    version: Option<Version>,
    proxy: Option<Matcher>,
    tls_options: Option<TlsOptions>,
    socket_bind: Option<SocketBindOptions>,
    // VIPER-PATCH(request-connect-fields): the tunnel's `CONNECT` fields.
    connect_fields: Option<ConnectFields>,
    // VIPER-PATCH(connect-407-retry): a retry's kept connection, not part
    // of the key.
    proxy_connection: Option<ProxyConnection>,
    // VIPER-PATCH(connect-auth-hook): the `CONNECT`'s credentials hook, not
    // part of the key.
    connect_auth: Option<ConnectAuth>,
    // VIPER-PATCH(h2-request-407-end): whether no request is bound to
    // the connection (`Client::preconnect`), not part of the key.
    preconnect: bool,
    // VIPER-PATCH(proxy-session-resume): the request's own group (its
    // partition), before the connection's destination is added.
    partition: Group,
    // VIPER-PATCH(preconnect-tunnel-gate): a connector layer's gate, asked
    // before the connection's first committing byte; not part of the key.
    gate: Option<Gate>,
    connection_id: ConnectionId,
}

// VIPER-PATCH(preconnect-tunnel-gate): a connector layer's check, asked
// right before a connection's first byte that commits it to its
// destination; `false` gives the attempt up unwritten.
#[derive(Clone)]
pub(crate) struct Gate(Arc<dyn Fn() -> bool + Send + Sync>);

// ===== impl ConnectionId =====

impl Hash for ConnectionId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let hash = self.0.1.load(Ordering::Relaxed);
        if hash != 0 {
            state.write_u64(hash);
            return;
        }

        static HASHER: LazyLock<DefaultHasher> = LazyLock::new(DefaultHasher::default);
        let computed_hash = NonZeroU64::new(HASHER.hash_one(&self.0.0))
            .map(NonZeroU64::get)
            .unwrap_or(1);

        let _ = self.0.1.compare_exchange(
            u64::MIN,
            computed_hash,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        state.write_u64(computed_hash);
    }
}

impl PartialEq for ConnectionId {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.0.eq(&other.0.0)
    }
}

impl Eq for ConnectionId {}

// ===== impl ConnectionDescriptor =====

impl ConnectionDescriptor {
    /// Create a new [`ConnectionDescriptor`].
    pub(crate) fn new(
        uri: Uri,
        mut group: Group,
        proxy: Option<Matcher>,
        version: Option<Version>,
        tls_options: Option<TlsOptions>,
        socket_bind: Option<SocketBindOptions>,
        // VIPER-PATCH(request-connect-fields): part of the key.
        connect_fields: Option<ConnectFields>,
    ) -> ConnectionDescriptor {
        let partition = group.clone(); // VIPER-PATCH(proxy-session-resume)
        let connection_id = {
            group
                .uri(uri.clone())
                .version(version)
                .proxy(proxy.clone())
                .socket_bind(socket_bind.clone())
                .connect_fields(connect_fields.clone());
            ConnectionId(Arc::new((group, AtomicU64::new(u64::MIN))))
        };

        ConnectionDescriptor {
            uri,
            proxy,
            version,
            tls_options,
            socket_bind,
            connect_fields,
            proxy_connection: None, // VIPER-PATCH(connect-407-retry)
            connect_auth: None,     // VIPER-PATCH(connect-auth-hook)
            preconnect: false,      // VIPER-PATCH(h2-request-407-end)
            partition,              // VIPER-PATCH(proxy-session-resume)
            gate: None,             // VIPER-PATCH(preconnect-tunnel-gate)
            connection_id,
        }
    }

    // VIPER-PATCH(connect-407-retry): the connection a proxy's 407 left open
    // that this connection's tunnel may take.
    pub(crate) fn with_proxy_connection(mut self, kept: Option<ProxyConnection>) -> Self {
        self.proxy_connection = kept;
        self
    }

    // VIPER-PATCH(connect-auth-hook): the hook asked for each `CONNECT`'s
    // credentials.
    pub(crate) fn with_connect_auth(mut self, hook: Option<ConnectAuth>) -> Self {
        self.connect_auth = hook;
        self
    }

    // VIPER-PATCH(h2-request-407-end): a connection opened ahead of
    // its requests, with no request bound to it.
    pub(crate) fn with_preconnect(mut self) -> Self {
        self.preconnect = true;
        self
    }

    // VIPER-PATCH(proxy-session-resume): the key of the TLS sessions of
    // the HTTPS proxy at `proxy`, kept apart from the origins': the proxy
    // and the request's group, so a session to a proxy resumes only in the
    // group (the partition) it was made in, whatever the destination.
    pub(crate) fn proxy_session(&self, proxy: &Uri) -> Key {
        let mut group = self.partition.clone();
        group.uri(proxy.clone());
        Key::new(ConnectionId(Arc::new((group, AtomicU64::new(u64::MIN)))))
    }

    // VIPER-PATCH(h2-proxy-partition): the request's own group, which an
    // HTTP/2 session to a proxy is kept for.
    #[inline]
    pub(crate) fn partition(&self) -> &Group {
        &self.partition
    }

    // VIPER-PATCH(h2-request-407-end): whether it is one.
    #[inline]
    pub(crate) fn preconnect(&self) -> bool {
        self.preconnect
    }

    // VIPER-PATCH(preconnect-tunnel-gate): a connector layer's gate.
    pub(crate) fn set_gate(&mut self, gate: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.gate = Some(Gate(gate));
    }

    // VIPER-PATCH(preconnect-tunnel-gate): that gate, if any.
    #[inline]
    pub(crate) fn gate(&self) -> Option<&Gate> {
        self.gate.as_ref()
    }

    // VIPER-PATCH(preconnect-tunnel-gate): asked now, right before the
    // first committing byte: shut, the attempt fails with `Gated`, and the
    // caller drops its socket unwritten.
    pub(crate) fn gated(&self) -> Result<(), crate::error::BoxError> {
        Gate::ask(self.gate.as_ref())
    }

    // VIPER-PATCH(connect-auth-hook): that hook, if any.
    #[inline]
    pub(crate) fn connect_auth(&self) -> Option<&ConnectAuth> {
        self.connect_auth.as_ref()
    }

    // VIPER-PATCH(connect-407-retry): that connection, if any.
    #[inline]
    pub(crate) fn proxy_connection(&self) -> Option<&ProxyConnection> {
        self.proxy_connection.as_ref()
    }

    /// Returns a [`ConnectionId`] group ID for this descriptor.
    #[inline]
    pub(crate) fn id(&self) -> ConnectionId {
        self.connection_id.clone()
    }

    /// Returns a reference to the [`Uri`].
    #[inline]
    pub(crate) fn uri(&self) -> &Uri {
        &self.uri
    }

    /// Returns a mutable reference to the [`Uri`].
    #[inline]
    pub(crate) fn uri_mut(&mut self) -> &mut Uri {
        &mut self.uri
    }

    /// Return the negotiated HTTP version, if any.
    pub(crate) fn version(&self) -> Option<Version> {
        self.version
    }

    /// Return a reference to the [`TlsOptions`].
    #[inline]
    pub(crate) fn tls_options(&self) -> Option<&TlsOptions> {
        self.tls_options.as_ref()
    }

    /// Return a reference to the [`Matcher`].
    #[inline]
    pub(crate) fn proxy(&self) -> Option<&Matcher> {
        self.proxy.as_ref()
    }

    // VIPER-PATCH(request-connect-fields): the tunnel's `CONNECT` fields.
    /// Return the fields of the tunnel's `CONNECT`, if the request set any.
    #[inline]
    pub(crate) fn connect_headers(&self) -> Option<&HeaderMap> {
        self.connect_fields.as_ref().map(|fields| &fields.0)
    }

    // VIPER-PATCH(connect-head-fields): the `CONNECT` head's order and case.
    #[inline]
    pub(crate) fn connect_order(&self) -> Option<&OrigHeaderMap> {
        self.connect_fields.as_ref().and_then(|fields| fields.1.as_ref())
    }

    // VIPER-PATCH(ws-tunnel): whether an `http` destination tunnels too.
    #[inline]
    pub(crate) fn force_tunnel(&self) -> bool {
        self.connect_fields.as_ref().is_some_and(|fields| fields.2)
    }

    /// Return a reference to the [`SocketBindOptions`].
    #[inline]
    pub(crate) fn socket_bind_options(&self) -> Option<&SocketBindOptions> {
        self.socket_bind.as_ref()
    }
}

// VIPER-PATCH(preconnect-tunnel-gate)
impl Gate {
    /// `gate`, if any, asked now: `Gated` when it is shut.
    pub(crate) fn ask(gate: Option<&Gate>) -> Result<(), crate::error::BoxError> {
        match gate {
            Some(gate) if !(gate.0)() => Err(Box::new(crate::conn::Gated)),
            _ => Ok(()),
        }
    }
}
