//! VIPER-PATCH(h2-connect-refused-stream): the stream of an HTTP/2
//! `CONNECT` the server refused, kept for its caller to cancel or end.

use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError},
};

/// The stream of an HTTP/2 `CONNECT` answered with a status other than 200
/// (RFC 9113 section 8.5), in the response's extensions. The server's
/// answer may end its half of the stream; the client's half stays open, as
/// before, until [`RefusedConnect::cancel`] resets the stream with
/// `RST_STREAM` `CANCEL` (RFC 9113 section 7), for a caller that has no use
/// left for it, or [`RefusedConnect::end`] ends the client's half with an
/// empty `DATA` frame carrying `END_STREAM` (RFC 9113 section 5.1), which
/// closes a stream the server already ended without a reset. Neither
/// called, the stream is as before: open while the response or a clone of
/// this is kept, and reset by http2 once nothing refers to it, as any
/// stream is.
#[derive(Clone)]
pub struct RefusedConnect(Arc<Mutex<Option<Closer>>>);

/// How the caller closes the stream.
pub(crate) enum Close {
    /// `RST_STREAM` `CANCEL`.
    Cancel,
    /// An empty `DATA` frame with `END_STREAM`.
    End,
}

/// Closes the stream as asked.
type Closer = Box<dyn FnOnce(Close) + Send>;

impl RefusedConnect {
    pub(crate) fn new(close: impl FnOnce(Close) + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Some(Box::new(close)))))
    }

    /// Resets the stream with `CANCEL`, unless any clone already closed it.
    pub fn cancel(&self) {
        self.close(Close::Cancel);
    }

    /// Ends the client's half of the stream with an empty `DATA` frame
    /// carrying `END_STREAM`, unless any clone already closed it.
    pub fn end(&self) {
        self.close(Close::End);
    }

    fn close(&self, how: Close) {
        let close = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(close) = close {
            close(how);
        }
    }
}

impl fmt::Debug for RefusedConnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefusedConnect")
    }
}
