use std::{
    // VIPER-PATCH(request-connect-fields): the fields' hash.
    hash::{Hash, Hasher},
    sync::Arc,
    task::{Context, Poll},
};

use futures_util::future::{self, Either, Ready};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, Version};
use tower::{Layer, Service};
use wreq_proto::{http1::Http1Options, http2::Http2Options};

use crate::{
    Error, config::RequestConfig, conn::net::SocketBindOptions, ext::UriExt, group::Group,
    header::OrigHeaderMap, proxy::Matcher, tls::TlsOptions,
};

/// A marker type for the default headers configuration value.
#[derive(Clone, Copy)]
pub(crate) struct DefaultHeaders;

// VIPER-PATCH(version-fields): a request's fields that stay on its head
// only when the connection it is checked out on speaks one of `versions`;
// the version is the connection's, known only after checkout (an ALPN offer
// of several protocols is decided by the server, RFC 7301 section 3.2).
/// Fields of a request kept after checkout on a connection of the listed
/// versions only.
// VIPER-PATCH(shared-fields): a request keeps them as an `Arc`, so that a
// retry's clone of its extensions copies neither list.
#[derive(Debug)]
pub(crate) struct VersionFields {
    pub versions: Vec<Version>,
    pub headers: HeaderMap,
}

impl VersionFields {
    /// Fits `headers` to a connection of `version`: on a listed version the
    /// fields stay, or come back at the end after a retry took them out; on
    /// another their names are taken out, the other fields keeping their
    /// order.
    pub(crate) fn apply(&self, headers: &mut HeaderMap, version: Version) {
        if self.versions.contains(&version) {
            for (name, value) in &self.headers {
                if !headers.contains_key(name) {
                    headers.append(name, value.clone());
                }
            }
        } else if self.headers.keys().any(|name| headers.contains_key(name)) {
            let mut current = None;
            for (name, value) in std::mem::take(headers) {
                current = name.or(current);
                if let Some(name) = current.as_ref().filter(|n| !self.headers.contains_key(*n)) {
                    headers.append(name.clone(), value);
                }
            }
        }
    }
}

// VIPER-PATCH(request-connect-fields): the fields of the `CONNECT` that
// opens one request's tunnel through an HTTP proxy, part of its connection's
// key.
/// Fields of the `CONNECT` request of a request's tunnel.
// VIPER-PATCH(connect-head-fields): equality below; VIPER-PATCH(ws-tunnel): a default.
#[derive(Debug, Clone, Default)]
// VIPER-PATCH(connect-head-fields): and the head's order and case.
// VIPER-PATCH(ws-tunnel): and whether an `http` destination tunnels too.
// VIPER-PATCH(shared-fields): the map is shared, as the order's is: a
// request's options, its connection's key and descriptor and each retry of it
// hold a copy, and a caller gives all its requests the same fields.
pub(crate) struct ConnectFields(pub Arc<HeaderMap>, pub Option<OrigHeaderMap>, pub bool);

// VIPER-PATCH(connect-head-fields): `OrigHeaderMap`'s own equality ignores
// the order of its names, which is the head's order here: two orders are
// the same only name by name, in order and spelling, as `Hash` takes them.
impl PartialEq for ConnectFields {
    fn eq(&self, other: &Self) -> bool {
        let same = match (&self.1, &other.1) {
            (Some(mine), Some(theirs)) => {
                // VIPER-PATCH(shared-fields): one map is equal to itself; two
                // maps are compared by value. `Arc`'s equality does the same
                // for the fields below.
                let names = theirs.iter().map(|(_, case)| case);
                mine.shares(theirs) || mine.iter().map(|(_, case)| case).eq(names)
            }
            (mine, theirs) => mine.is_none() && theirs.is_none(),
        };
        // VIPER-PATCH(ws-tunnel): a forced tunnel is keyed apart.
        self.0 == other.0 && same && self.2 == other.2
    }
}

impl Eq for ConnectFields {}

impl Hash for ConnectFields {
    /// By name, in sorted order, then each name's values in order, as
    /// `HeaderMap`'s equality compares them.
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut names: Vec<&HeaderName> = self.0.keys().collect();
        names.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        for name in names {
            name.as_str().hash(state);
            for value in self.0.get_all(name) {
                value.as_bytes().hash(state);
            }
        }
        // VIPER-PATCH(connect-head-fields): the head's order and case.
        for (_, case) in self.1.iter().flat_map(OrigHeaderMap::iter) {
            case.hash(state);
        }
        // VIPER-PATCH(ws-tunnel): a forced tunnel is keyed apart.
        self.2.hash(state);
    }
}

/// Per-request configuration for proxy, protocol, and transport options.
/// Overrides client defaults for a single request.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub(crate) struct RequestOptions {
    pub group: Group,
    pub proxy: Option<Matcher>,
    pub version: Option<Version>,
    pub tls_options: Option<TlsOptions>,
    pub http1_options: Option<Http1Options>,
    pub http2_options: Option<Http2Options>,
    pub socket_bind_options: Option<SocketBindOptions>,
    // VIPER-PATCH(connection-reuse): open a new connection instead of
    // checking out an idle one.
    pub new_connection: bool,
    // VIPER-PATCH(request-connect-fields): the tunnel's `CONNECT` fields.
    pub connect_fields: Option<ConnectFields>,
    // VIPER-PATCH(connect-407-retry): a connection a 407 left open.
    pub proxy_connection: Option<crate::ProxyConnection>,
    // VIPER-PATCH(connect-auth-hook): asked for a `CONNECT`'s credentials.
    pub connect_auth: Option<ConnectAuth>,
}

// VIPER-PATCH(connect-auth-hook): a browser answers a proxy's challenge
// with a value made for each `CONNECT` it writes (a Digest nonce count,
// RFC 7616 section 3.4), while its tunnels stay pooled by the proxy alone.
/// The caller's hook giving a tunnel's `Proxy-Authorization` each time a
/// `CONNECT` is written; not part of the pool key.
#[derive(Clone)]
pub(crate) struct ConnectAuth(pub Arc<dyn Fn() -> Option<HeaderValue> + Send + Sync>);

impl ConnectAuth {
    /// The hook's value for the `CONNECT` being written, if any.
    pub(crate) fn value(&self) -> Option<HeaderValue> {
        (self.0)()
    }
}

impl std::fmt::Debug for ConnectAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectAuth")
    }
}

/// Configuration for the [`ConfigService`].
struct Config {
    https_only: bool,
    headers: HeaderMap,
    orig_headers: RequestConfig<OrigHeaderMap>,
    default_headers: RequestConfig<DefaultHeaders>,
}

/// Middleware layer to use [`ConfigService`].
pub struct ConfigServiceLayer {
    config: Arc<Config>,
}

/// Middleware service to use [`Config`].
#[derive(Clone)]
pub struct ConfigService<S> {
    inner: S,
    config: Arc<Config>,
}

// ===== impl DefaultHeaders =====

impl_request_config_value!(DefaultHeaders, bool);

// ===== impl RequestOptions =====

impl_request_config_value!(RequestOptions);

// ===== impl ConfigServiceLayer =====

impl ConfigServiceLayer {
    /// Creates a new [`ConfigServiceLayer`].
    pub fn new(https_only: bool, headers: HeaderMap, orig_headers: OrigHeaderMap) -> Self {
        let org_headers = (!orig_headers.is_empty()).then_some(orig_headers);
        ConfigServiceLayer {
            config: Arc::new(Config {
                https_only,
                headers,
                orig_headers: RequestConfig::new(org_headers),
                default_headers: RequestConfig::new(Some(true)),
            }),
        }
    }
}

impl<S> Layer<S> for ConfigServiceLayer {
    type Service = ConfigService<S>;

    #[inline(always)]
    fn layer(&self, inner: S) -> Self::Service {
        ConfigService {
            inner,
            config: self.config.clone(),
        }
    }
}

// ===== impl ConfigService =====

impl<ReqBody, ResBody, S> Service<Request<ReqBody>> for ConfigService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    S::Error: From<Error>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<S::Future, Ready<Result<Self::Response, Self::Error>>>;

    #[inline(always)]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let uri = req.uri().clone();

        // check if the request URI scheme is valid.
        if !(uri.is_http() || uri.is_https()) || (self.config.https_only && !uri.is_https()) {
            return Either::Right(future::err(Error::uri_bad_scheme(uri.clone()).into()));
        }

        // check if the request ignores the default headers.
        if self
            .config
            .default_headers
            .fetch(req.extensions())
            .copied()
            .unwrap_or_default()
        {
            // insert default headers in the request headers
            // without overwriting already appended headers.
            let mut dest = self.config.headers.clone();
            crate::util::replace_headers(&mut dest, std::mem::take(req.headers_mut()));
            std::mem::swap(req.headers_mut(), &mut dest);
        }

        // store the original headers in request extensions
        if let Some(orig_headers) = self.config.orig_headers.take(req.extensions_mut()) {
            wreq_proto::ext::on_preserve_header(&mut req, orig_headers);
        }

        Either::Left(self.inner.call(req))
    }
}

// VIPER-PATCH(shared-fields): the pool key keeps its meaning.
#[cfg(test)]
mod tests {
    use std::hash::DefaultHasher;

    use super::*;

    /// The fields `user-agent: agent` in an order of `names`.
    fn fields(agent: &'static str, names: &[&'static str]) -> ConnectFields {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", HeaderValue::from_static(agent));
        let mut order = OrigHeaderMap::new();
        for name in names {
            order.insert(*name);
        }
        ConnectFields(headers.into(), Some(order), false)
    }

    fn hash_of(fields: &ConnectFields) -> u64 {
        let mut hasher = DefaultHasher::new();
        fields.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn tunnel_fields_are_one_key_by_value_and_shared_by_clones() {
        const ORDER: &[&str] = &["Host", "User-Agent"];
        let own = fields("a", ORDER);
        let clone = own.clone();
        assert!(Arc::ptr_eq(&own.0, &clone.0), "a clone copies nothing");
        assert!(matches!((&own.1, &clone.1), (Some(a), Some(b)) if a.shares(b)));

        // Made apart, equal by value: the same key.
        let apart = fields("a", ORDER);
        assert!(!Arc::ptr_eq(&own.0, &apart.0));
        for same in [&clone, &apart] {
            assert_eq!(&own, same);
            assert_eq!(hash_of(&own), hash_of(same));
        }

        // Another value, order, spelling or tunnel: another key.
        let forced = ConnectFields(Arc::clone(&own.0), own.1.clone(), true);
        let unordered = ConnectFields(Arc::clone(&own.0), None, false);
        for other in [
            fields("b", ORDER),
            fields("a", &["User-Agent", "Host"]),
            fields("a", &["Host", "user-agent"]),
            forced,
            unordered,
        ] {
            assert_ne!(own, other);
        }
    }
}
