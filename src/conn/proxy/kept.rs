//! VIPER-PATCH(connect-407-retry): a connection to an HTTP proxy kept open
//! after its 407 answer to a tunnel's `CONNECT`, so that the caller's retry
//! with credentials goes on the same connection, as a browser's does: RFC
//! 9110 section 15.5.8 lets a client repeat the request with
//! `Proxy-Authorization`, and an HTTP/1.1 connection stays open after a
//! response unless it says otherwise (RFC 9112 section 9.3).

use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use http::Uri;
use tower::Service;
use wreq_proto::rt::{Executor as _, Timer as _};

// VIPER-PATCH(proxy-guard-slot): the socket's slot travels with it.
use super::slot::{GuardSlot, SlotCloser};
use crate::{
    conn::HttpConnector,
    proxy::matcher::Intercept,
    rt::{Executor, Timer},
    tls::conn::MaybeHttpsStream,
};

/// How long a kept connection waits for the retry before it is closed: 30
/// s, under common proxies' idle timeouts (75 s and 120 s), so the proxy
/// rarely closes it first, and far more than a caller answering a challenge
/// at once needs.
pub(crate) const KEPT_FOR: Duration = Duration::from_secs(30);

/// A connection to a proxy, plain or TLS, that a `CONNECT` is written on.
pub(crate) type ProxyStream = MaybeHttpsStream<<HttpConnector as Service<Uri>>::Response>;

/// A connection to an HTTP proxy kept open after the proxy answered a
/// tunnel's `CONNECT` with 407 over HTTP/1.1, taken from the failure
/// ([`ProxyFailure::connection`](crate::ProxyFailure::connection)) and given
/// to the retry ([`RequestBuilder::proxy_connection`](crate::RequestBuilder::proxy_connection)),
/// which writes its `CONNECT` on it when it goes to the same proxy, with the
/// same credentials and fields, for the same authority. Clones share the one
/// connection, which the first such retry takes. It is closed when the last
/// clone is dropped, or 30 seconds after the 407.
#[derive(Clone)]
pub struct ProxyConnection(Arc<Kept>);

/// The stream, and the proxy and `CONNECT` authority it was kept for.
// VIPER-PATCH(proxy-guard-slot): with the socket's slot, whose closer goes
// with the stream.
struct Kept {
    proxy: Intercept,
    authority: String,
    stream: Mutex<Option<(ProxyStream, SlotCloser)>>,
    slot: GuardSlot,
}

fn held(kept: &Kept) -> MutexGuard<'_, Option<(ProxyStream, SlotCloser)>> {
    kept.stream.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ProxyConnection {
    /// Keeps `stream`, a connection to `proxy` that a `CONNECT` to
    /// `authority` was answered on, closing it [`KEPT_FOR`] from now if no
    /// retry took it.
    // VIPER-PATCH(proxy-guard-slot): with `closer`, its socket's.
    pub(crate) fn new(
        (stream, closer): (ProxyStream, SlotCloser),
        proxy: &Intercept,
        authority: String,
    ) -> Self {
        let slot = closer.slot();
        let stream = Mutex::new(Some((stream, closer)));
        let kept = Arc::new(Kept {
            proxy: proxy.clone(),
            authority,
            stream,
            slot,
        });
        let expiring = Arc::downgrade(&kept);
        Executor::default().execute(async move {
            Timer::default().sleep(KEPT_FOR).await;
            if let Some(kept) = expiring.upgrade() {
                drop(held(&kept).take());
            }
        });
        Self(kept)
    }

    /// The kept stream, at most once, for a tunnel through `proxy` to
    /// `authority` only, unless the proxy has closed it or sent anything
    /// since its 407.
    // VIPER-PATCH(proxy-guard-slot): with its socket's closer.
    pub(crate) fn take(
        &self,
        proxy: &Intercept,
        authority: &str,
    ) -> Option<(ProxyStream, SlotCloser)> {
        let kept = &self.0;
        if kept.proxy != *proxy || kept.authority != authority {
            return None;
        }
        let (stream, closer) = held(kept).take()?;
        idle(&stream).then_some((stream, closer))
    }

    // VIPER-PATCH(proxy-guard-slot): the kept socket's slot.
    pub(crate) fn slot(&self) -> GuardSlot {
        self.0.slot.clone()
    }
}

// VIPER-PATCH(kept-407-liveness): a connection reused for the retry must be
// open with nothing unread, as a browser checks a socket before it reuses
// it; the socket itself is asked (`recv` with `MSG_PEEK`), not the runtime's
// cached readiness, which lags a close the reactor has not seen yet.
/// Whether `stream` is still open with no byte unread: no plaintext held in
/// its TLS layer, and a peek of its socket finds neither the end of the
/// stream nor a byte, only that a read would block.
#[cfg(feature = "tokio-rt")]
fn idle(stream: &ProxyStream) -> bool {
    use std::mem::MaybeUninit;

    if let MaybeHttpsStream::Https(tls) = stream
        && tls.ssl().pending() > 0
    {
        return false;
    }
    let mut byte = [MaybeUninit::uninit(); 1];
    let peeked = socket2::SockRef::from(stream.as_ref()).peek(&mut byte);
    matches!(peeked, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
}

// VIPER-PATCH(kept-407-liveness): without tokio's sockets, the stream is
// reused as before the check.
#[cfg(not(feature = "tokio-rt"))]
fn idle(_stream: &ProxyStream) -> bool {
    true
}

impl fmt::Debug for ProxyConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyConnection")
    }
}

// VIPER-PATCH(kept-407-liveness): the check reads the socket, not the
// runtime's readiness.
#[cfg(all(test, feature = "tokio-rt"))]
mod tests {
    use std::{
        io::Write,
        net::{Shutdown, TcpListener},
        time::Duration,
    };

    use tokio::{io::AsyncReadExt, net::TcpStream};

    use super::{MaybeHttpsStream, idle};

    /// A client stream and its peer, the client's readiness cleared by a
    /// short read, as after a 407.
    async fn read_once() -> (MaybeHttpsStream<TcpStream>, std::net::TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(b"407").unwrap();
        let mut buf = [0; 64];
        assert_eq!(client.read(&mut buf).await.unwrap(), 3);
        (MaybeHttpsStream::Http(client), peer)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_open_quiet_connection_is_idle() {
        let (client, _peer) = read_once().await;
        assert!(idle(&client));
    }

    // The close reaches the socket while the runtime's reactor does not run
    // (a blocking sleep on its only thread), so only a peek sees it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_close_the_reactor_has_not_seen_is_not_idle() {
        let (client, peer) = read_once().await;
        peer.shutdown(Shutdown::Both).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(!idle(&client));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_byte_after_the_answer_is_not_idle() {
        let (client, mut peer) = read_once().await;
        peer.write_all(b"X").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(!idle(&client));
    }
}
