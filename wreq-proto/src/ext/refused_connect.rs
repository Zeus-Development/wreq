//! VIPER-PATCH(h2-connect-refused-stream): the stream of an HTTP/2
//! `CONNECT` the server refused, kept for its caller to cancel.

use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError},
};

/// The stream of an HTTP/2 `CONNECT` answered with a status other than 200
/// (RFC 9113 section 8.5), in the response's extensions. The server's
/// answer may end its half of the stream; the client's half stays open, as
/// before, until [`RefusedConnect::cancel`] resets the stream with
/// `RST_STREAM` `CANCEL` (RFC 9113 section 7), for a caller that has no use
/// left for it. Uncancelled, the stream is as before: open while the
/// response or a clone of this is kept, and reset by http2 once nothing
/// refers to it, as any stream is.
#[derive(Clone)]
pub struct RefusedConnect(Arc<Mutex<Option<Reset>>>);

/// Resets the stream with `CANCEL`.
type Reset = Box<dyn FnOnce() + Send>;

impl RefusedConnect {
    pub(crate) fn new(reset: impl FnOnce() + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Some(Box::new(reset)))))
    }

    /// Resets the stream with `CANCEL`, once, whichever clone calls it.
    pub fn cancel(&self) {
        let reset = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(reset) = reset {
            reset();
        }
    }
}

impl fmt::Debug for RefusedConnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefusedConnect")
    }
}
