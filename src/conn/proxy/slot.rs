//! VIPER-PATCH(proxy-guard-slot): a connection to a proxy that outlives the
//! connect that made it (kept open after a 407 for the retry, or an HTTP/2
//! connection shared by the tunnels over it) holds a caller's guard until
//! its socket really closes, so that a connector layer counting sockets (a
//! source port given back when its socket closes) sees the close and not
//! the end of one connect or one tunnel.

use std::{
    any::Any,
    fmt,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
};

type Guard = Box<dyn Any + Send + Sync>;

/// A slot on a connection to a proxy that outlives the connect that made
/// it: one an HTTP/1.1 proxy's 407 left open for the retry, or an HTTP/2
/// proxy's connection, which every tunnel to that proxy shares. Each guard
/// given to it is dropped when the connection's socket closes, whichever
/// connect or tunnel uses it then. Read it from the failure of the connect
/// that left the connection open ([`ProxyFailure::guard_slot`](crate::ProxyFailure::guard_slot))
/// or from a connection made over it ([`Conn::guard_slot`](crate::Conn::guard_slot)).
#[derive(Clone)]
pub struct GuardSlot(Arc<Slot>);

/// The socket's addresses, and the guards held until it closes; `None`
/// once it has.
struct Slot {
    addresses: Option<(SocketAddr, SocketAddr)>,
    guards: Mutex<Option<Vec<Guard>>>,
}

impl GuardSlot {
    /// The local and peer addresses of the connection's TCP socket, if the
    /// transport gives them, as [`Conn::addresses`](crate::Conn::addresses)
    /// reads them.
    pub fn addresses(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.0.addresses
    }

    /// Keeps `guard` until the connection's socket closes, beside any guard
    /// already held; dropped at once when it has closed.
    pub fn hold(&self, guard: Guard) {
        let mut guards = self.0.guards.lock().unwrap_or_else(PoisonError::into_inner);
        match guards.as_mut() {
            Some(held) => held.push(guard),
            None => {
                drop(guards);
                drop(guard);
            }
        }
    }
}

impl fmt::Debug for GuardSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("GuardSlot").field(&self.0.addresses).finish()
    }
}

/// The owner of a [`GuardSlot`], kept with the socket: dropping it, when
/// the socket closes, drops every guard held, and later ones at once.
pub(crate) struct SlotCloser(GuardSlot);

impl SlotCloser {
    /// A slot for a socket of `addresses`.
    pub(crate) fn new(addresses: Option<(SocketAddr, SocketAddr)>) -> Self {
        let guards = Mutex::new(Some(Vec::new()));
        Self(GuardSlot(Arc::new(Slot { addresses, guards })))
    }

    /// The slot it closes.
    pub(crate) fn slot(&self) -> GuardSlot {
        self.0.clone()
    }
}

impl Drop for SlotCloser {
    fn drop(&mut self) {
        let guards = self
            .0
            .0
            .guards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(guards);
    }
}

/// The slot of a connection made over a proxy connection that outlives it:
/// the closer itself when the connection owns the socket (a kept 407
/// connection's retry), else the shared socket's slot.
pub(crate) enum Held {
    Owned(SlotCloser),
    Shared(GuardSlot),
}

impl Held {
    /// The slot.
    pub(crate) fn slot(&self) -> GuardSlot {
        match self {
            Held::Owned(closer) => closer.slot(),
            Held::Shared(slot) => slot.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::SlotCloser;

    /// Counts its drops.
    struct Counted(Arc<AtomicUsize>);

    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn guards_drop_once_at_the_close_and_later_ones_at_once() {
        let drops = Arc::new(AtomicUsize::new(0));
        let closer = SlotCloser::new(None);
        let slot = closer.slot();
        slot.hold(Box::new(Counted(Arc::clone(&drops))));
        slot.clone().hold(Box::new(Counted(Arc::clone(&drops))));
        assert_eq!(drops.load(Ordering::SeqCst), 0, "held while open");
        drop(closer);
        assert_eq!(drops.load(Ordering::SeqCst), 2, "dropped at the close");
        slot.hold(Box::new(Counted(Arc::clone(&drops))));
        assert_eq!(drops.load(Ordering::SeqCst), 3, "after it, at once");
        drop(slot);
        assert_eq!(drops.load(Ordering::SeqCst), 3);
    }
}
