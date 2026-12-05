use std::{
    // VIPER-PATCH(h2-priority-order): the requests held in urgency order.
    collections::VecDeque,
    convert::Infallible,
    future::Future,
    marker::PhantomData,
    pin::Pin,
    task::{ready, Context, Poll},
};

use bytes::Bytes;
use futures_channel::{
    mpsc,
    mpsc::{Receiver, Sender},
    oneshot,
};
use futures_util::{
    future::{Either, FusedFuture},
    stream::{FusedStream, Stream},
};
use http::{Method, Request, Response, StatusCode};
use http2::{
    client::{Builder, Connection, ResponseFuture, SendRequest},
    // VIPER-PATCH(h2-priority-order): a request's RFC 9218 urgency.
    ext::Urgency,
    SendStream,
};
use http_body::Body;
use pin_project_lite::pin_project;
// VIPER-PATCH(h2-connect-refused-stream): a refused `CONNECT`'s stream.
use crate::ext::{refused_connect::Close, RefusedConnect};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{
    ping,
    ping::{Ponger, Recorder},
    H2Upgraded, PipeToSendStream, SendBuf,
};
use crate::{
    body::{self, Incoming},
    dispatch::{self, Callback, SendWhen, TrySendError},
    error::BoxError,
    // VIPER-PATCH(h2-informational): a request's 1xx callback.
    ext::{OnInformational, OnPreserveHeader},
    proto::{headers, Dispatched},
    rt::{bounds::Http2ClientConnExec, Time},
    upgrade::{self, Upgraded},
    Error, Result,
};

/// Receiver for HTTP/2 client requests
type ClientRx<B> = dispatch::Receiver<Request<B>, Response<Incoming>>;

// VIPER-PATCH(h2-priority-order): a request taken from the channel, with
// its callback, and its urgency.
type Queued<B> = (Request<B>, Callback<Request<B>, Response<Incoming>>);
type Held<B> = (Urgency, Queued<B>);

// VIPER-PATCH(h2-priority-order): a request held but not sent comes back
// with its message when the dispatch ends, as one left in the channel does
// (the channel's envelope), so the client may send it again elsewhere.
struct HeldQueue<B>(VecDeque<Held<B>>);

impl<B> Drop for HeldQueue<B> {
    fn drop(&mut self) {
        for (_, (request, cb)) in self.0.drain(..) {
            cb.send(Err(TrySendError {
                error: Error::new_canceled().with("connection closed"),
                message: Some(request),
            }));
        }
    }
}

///// An mpsc channel is used to help notify the `Connection` task when *all*
///// other handles to it have been dropped, so that it can shutdown.
type ConnDropRef = mpsc::Sender<Infallible>;

///// A oneshot channel watches the `Connection` task, and when it completes,
///// the "dispatch" task will be notified and can shutdown sooner.
type ConnEof = oneshot::Receiver<Infallible>;

pub(crate) async fn handshake<T, B, E>(
    io: T,
    req_rx: ClientRx<B>,
    builder: Builder,
    ping_config: ping::Config,
    mut exec: E,
    timer: Time,
) -> Result<ClientTask<B, E, T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
    B: Body + 'static,
    B::Data: Send + 'static,
    E: Http2ClientConnExec<B, T> + Unpin,
    B::Error: Into<BoxError>,
{
    let (h2_tx, mut conn) = builder
        .handshake::<_, SendBuf<B::Data>>(io)
        .await
        .map_err(Error::new_h2)?;

    // An mpsc channel is used entirely to detect when the
    // 'Client' has been dropped. This is to get around a bug
    // in h2 where dropping all SendRequests won't notify a
    // parked Connection.
    let (conn_drop_ref, conn_drop_rx) = mpsc::channel(1);
    let (cancel_tx, conn_eof) = oneshot::channel();

    let (conn, ping) = if ping_config.is_enabled() {
        let pp = conn.ping_pong().expect("conn.ping_pong");
        let (recorder, ponger) = ping::channel(pp, ping_config, timer);

        let conn: Conn<_, B> = Conn { ponger, conn };
        (Either::Left(conn), recorder)
    } else {
        (Either::Right(conn), ping::Recorder::disabled())
    };
    let conn: ConnMapErr<T, B> = ConnMapErr {
        conn,
        is_terminated: false,
    };

    exec.execute_h2_future(H2ClientFuture::Task {
        task: ConnTask::new(conn, conn_drop_rx, cancel_tx),
    });

    Ok(ClientTask {
        ping,
        conn_drop_ref,
        conn_eof,
        executor: exec,
        h2_tx,
        req_rx,
        // VIPER-PATCH(h2-priority-order): the requests held in urgency order.
        held: HeldQueue(VecDeque::new()),
        fut_ctx: None,
        marker: PhantomData,
    })
}

pin_project! {
    struct Conn<T, B>
    where
        B: Body,
    {
        #[pin]
        ponger: Ponger,
        #[pin]
        conn: Connection<T, SendBuf<<B as Body>::Data>>,
    }
}

impl<T, B> Future for Conn<T, B>
where
    B: Body,
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), http2::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        match this.ponger.poll(cx) {
            Poll::Ready(ping::Ponged::SizeUpdate(wnd)) => {
                this.conn.set_target_window_size(wnd);
                this.conn.set_initial_window_size(wnd)?;
            }
            Poll::Ready(ping::Ponged::KeepAliveTimedOut) => {
                debug!("connection keep-alive timed out");
                return Poll::Ready(Ok(()));
            }
            Poll::Pending => {}
        }

        Pin::new(&mut this.conn).poll(cx)
    }
}

pin_project! {
    struct ConnMapErr<T, B>
    where
        B: Body,
        T: AsyncRead,
        T: AsyncWrite,
        T: Unpin,
    {
        #[pin]
        conn: Either<Conn<T, B>, Connection<T, SendBuf<<B as Body>::Data>>>,
        #[pin]
        is_terminated: bool,
    }
}

impl<T, B> Future for ConnMapErr<T, B>
where
    B: Body,
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();

        if *this.is_terminated {
            return Poll::Pending;
        }
        let polled = this.conn.poll(cx);
        if polled.is_ready() {
            *this.is_terminated = true;
        }
        polled.map_err(|_e| {
            debug!(error = %_e, "connection error");
        })
    }
}

impl<T, B> FusedFuture for ConnMapErr<T, B>
where
    B: Body,
    T: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn is_terminated(&self) -> bool {
        self.is_terminated
    }
}

pin_project! {
    pub struct ConnTask<T, B>
    where
        B: Body,
        T: AsyncRead,
        T: AsyncWrite,
        T: Unpin,
    {
        #[pin]
        drop_rx: Receiver<Infallible>,
        #[pin]
        cancel_tx: Option<oneshot::Sender<Infallible>>,
        #[pin]
        conn: ConnMapErr<T, B>,
    }
}

impl<T, B> ConnTask<T, B>
where
    B: Body,
    T: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn new(
        conn: ConnMapErr<T, B>,
        drop_rx: Receiver<Infallible>,
        cancel_tx: oneshot::Sender<Infallible>,
    ) -> Self {
        Self {
            drop_rx,
            cancel_tx: Some(cancel_tx),
            conn,
        }
    }
}

impl<T, B> Future for ConnTask<T, B>
where
    B: Body,
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();

        if !this.conn.is_terminated() && Pin::new(&mut this.conn).poll(cx).is_ready() {
            // ok or err, the `conn` has finished.
            return Poll::Ready(());
        }

        if !this.drop_rx.is_terminated() && Pin::new(&mut this.drop_rx).poll_next(cx).is_ready() {
            // mpsc has been dropped, hopefully polling
            // the connection some more should start shutdown
            // and then close.
            trace!("send_request dropped, starting conn shutdown");
            drop(this.cancel_tx.take().expect("ConnTask Future polled twice"));
        }

        Poll::Pending
    }
}

pin_project! {
    #[project = H2ClientFutureProject]
    pub enum H2ClientFuture<B, T>
    where
        B: http_body::Body,
        B: 'static,
        B::Error: Into<BoxError>,
        T: AsyncRead,
        T: AsyncWrite,
        T: Unpin,
    {
        Pipe {
            #[pin]
            pipe: PipeMap<B>,
        },
        Send {
            #[pin]
            send_when: SendWhen<B>,
        },
        Task {
            #[pin]
            task: ConnTask<T, B>,
        },
    }
}

impl<B, T> Future for H2ClientFuture<B, T>
where
    B: Body + 'static,
    B::Data: Send,
    B::Error: Into<BoxError>,
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
        let this = self.project();

        match this {
            H2ClientFutureProject::Pipe { pipe } => pipe.poll(cx),
            H2ClientFutureProject::Send { send_when } => send_when.poll(cx),
            H2ClientFutureProject::Task { task } => task.poll(cx),
        }
    }
}

struct FutCtx<B>
where
    B: Body,
{
    is_connect: bool,
    eos: bool,
    fut: ResponseFuture,
    body_tx: SendStream<SendBuf<B::Data>>,
    body: B,
    cb: Callback<Request<B>, Response<Incoming>>,
    // VIPER-PATCH(h2-informational): the request's 1xx callback.
    on_informational: Option<OnInformational>,
}

impl<B: Body> Unpin for FutCtx<B> {}

pub(crate) struct ClientTask<B, E, T>
where
    B: Body,
    E: Unpin,
{
    ping: ping::Recorder,
    conn_drop_ref: ConnDropRef,
    conn_eof: ConnEof,
    executor: E,
    h2_tx: SendRequest<SendBuf<B::Data>>,
    req_rx: ClientRx<B>,
    // VIPER-PATCH(h2-priority-order): the requests held in urgency order.
    held: HeldQueue<B>,
    fut_ctx: Option<FutCtx<B>>,
    marker: PhantomData<T>,
}

// VIPER-PATCH(h2-priority-order): http2 gives a stream its id when the
// request is sent, and a client opens its streams in ascending id order
// (RFC 9113 section 5.1.1), so the order in which requests open streams is
// the order of the dispatch's sends. Each poll takes every request the
// channel holds and keeps it after those of the same or a lower urgency
// value (RFC 9218 section 4.1; the default urgency, 3, for one with none),
// so the most urgent is sent first, in the order sent within an urgency.
// While a stream waits to open (at the server's concurrent stream limit),
// the requests sent after it wait, held or in the channel, and are ordered
// with the held ones when it opens.
fn poll_held<B: Body>(
    req_rx: &mut ClientRx<B>,
    held: &mut VecDeque<Held<B>>,
    cx: &mut Context<'_>,
) -> Poll<Option<Queued<B>>> {
    let mut closed = false;
    loop {
        match req_rx.poll_recv(cx) {
            Poll::Ready(Some(request)) => {
                let urgency = request.0.extensions().get::<Urgency>().copied();
                let urgency = urgency.unwrap_or_default();
                let at = held.partition_point(|(other, _)| *other <= urgency);
                held.insert(at, (urgency, request));
            }
            Poll::Ready(None) => {
                closed = true;
                break;
            }
            Poll::Pending => break,
        }
    }
    match held.pop_front() {
        Some((_, request)) => Poll::Ready(Some(request)),
        None if closed => Poll::Ready(None),
        None => Poll::Pending,
    }
}

pin_project! {
    pub struct PipeMap<S>
    where
        S: Body,
    {
        #[pin]
        pipe: PipeToSendStream<S>,
        #[pin]
        conn_drop_ref: Option<Sender<Infallible>>,
        #[pin]
        ping: Option<Recorder>,
        cancel_rx: Option<oneshot::Receiver<()>>,
    }
}

impl<B> Future for PipeMap<B>
where
    B: http_body::Body,
    B::Error: Into<BoxError>,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
        const EXPECT_TAKEN_ONCE_MSG: &str = "Future polled twice";

        let mut this = self.project();

        // Check if the client cancelled the request (e.g. dropped the
        // response future due to a timeout). If so, reset the h2 stream
        // so that a RST_STREAM is sent and flow-control capacity is freed.
        match this.cancel_rx.as_mut().map(|rx| Pin::new(rx).poll(cx)) {
            Some(Poll::Ready(Ok(()))) => {
                debug!("client request body send cancelled, resetting stream");
                this.pipe.as_mut().send_reset(http2::Reason::CANCEL);
                this.conn_drop_ref.take().expect(EXPECT_TAKEN_ONCE_MSG);
                this.ping.take().expect(EXPECT_TAKEN_ONCE_MSG);
                return Poll::Ready(());
            }
            Some(Poll::Ready(Err(_))) => {
                // Sender dropped without cancelling (normal response or error).
                // Stop polling the receiver.
                *this.cancel_rx = None;
            }
            Some(Poll::Pending) | None => {}
        }

        match Pin::new(&mut this.pipe).poll(cx) {
            Poll::Ready(result) => {
                if let Err(_e) = result {
                    debug!("client request body error: {}", _e);
                }
                drop(this.conn_drop_ref.take().expect(EXPECT_TAKEN_ONCE_MSG));
                drop(this.ping.take().expect(EXPECT_TAKEN_ONCE_MSG));
                return Poll::Ready(());
            }
            Poll::Pending => (),
        };
        Poll::Pending
    }
}

impl<B, E, T> ClientTask<B, E, T>
where
    B: Body + 'static + Unpin,
    B::Data: Send,
    E: Http2ClientConnExec<B, T> + Unpin,
    B::Error: Into<BoxError>,
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_pipe(&mut self, f: FutCtx<B>, cx: &mut Context<'_>) {
        let ping = self.ping.clone();

        // A one-shot channel so that send_task can tell pipe_task to
        // reset the stream when the client cancels the request.
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();

        let send_stream = if !f.is_connect {
            if !f.eos {
                let mut pipe = PipeToSendStream::new(f.body, f.body_tx);

                // eagerly see if the body pipe is ready and
                // can thus skip allocating in the executor
                match Pin::new(&mut pipe).poll(cx) {
                    Poll::Ready(_) => (),
                    Poll::Pending => {
                        let conn_drop_ref = self.conn_drop_ref.clone();
                        // keep the ping recorder's knowledge of an
                        // "open stream" alive while this body is
                        // still sending...
                        let ping = ping.clone();

                        let pipe = PipeMap {
                            pipe,
                            conn_drop_ref: Some(conn_drop_ref),
                            ping: Some(ping),
                            cancel_rx: Some(cancel_rx),
                        };
                        // Clear send task
                        self.executor
                            .execute_h2_future(H2ClientFuture::Pipe { pipe });
                    }
                }
            }

            None
        } else {
            Some(f.body_tx)
        };

        self.executor.execute_h2_future(H2ClientFuture::Send {
            send_when: SendWhen {
                when: ResponseFutMap {
                    fut: f.fut,
                    ping: Some(ping),
                    send_stream: Some(send_stream),
                    cancel_tx: Some(cancel_tx),
                    on_informational: f.on_informational,
                },
                call_back: Some(f.cb),
            },
        });
    }
}

impl<B, E, T> ClientTask<B, E, T>
where
    B: Body + 'static,
    E: Http2ClientConnExec<B, T> + Unpin,
    B::Error: Into<BoxError>,
    T: AsyncRead + AsyncWrite + Unpin,
{
    pub(crate) fn current_max_send_streams(&self) -> usize {
        self.h2_tx.current_max_send_streams()
    }

    pub(crate) fn current_max_recv_streams(&self) -> usize {
        self.h2_tx.current_max_recv_streams()
    }

    // VIPER-PATCH(h2-retire): http2's handle that retires this connection.
    pub(crate) fn retire_handle(&self) -> http2::client::Retire {
        self.h2_tx.retire_handle()
    }
}

pin_project! {
    pub(crate) struct ResponseFutMap<B>
    where
        B: Body,
        B: 'static,
    {
        #[pin]
        fut: ResponseFuture,
        #[pin]
        ping: Option<Recorder>,
        #[pin]
        send_stream: Option<Option<SendStream<SendBuf<<B as Body>::Data>>>>,
        cancel_tx: Option<oneshot::Sender<()>>,
        // VIPER-PATCH(h2-informational): called with each 1xx response
        // that comes before the final one.
        on_informational: Option<OnInformational>,
    }
}

impl<B: Body + 'static> ResponseFutMap<B> {
    /// Signal the pipe_task to reset the stream (e.g. on client cancellation).
    pub(crate) fn cancel(self: Pin<&mut Self>) {
        if let Some(cancel_tx) = self.project().cancel_tx.take() {
            let _ = cancel_tx.send(());
        }
    }
}

impl<B> Future for ResponseFutMap<B>
where
    B: Body + 'static,
    B::Data: Send,
{
    type Output = Result<Response<body::Incoming>, (Error, Option<Request<B>>)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();

        // VIPER-PATCH(h2-informational): each interim (1xx) response that
        // came before the final one goes to the request's callback, in the
        // order received, as the HTTP/1 client does (RFC 9110 section 15.2,
        // RFC 9113 section 8.1). The final head is polled only once
        // `poll_informational` is `Ready(None)` (that head at the front, or
        // the stream closed): http2's `poll_response` drops interim heads it
        // finds first, so an interim head the connection queued between the
        // two calls would be lost. An error is left to `poll` to report.
        // Without a callback they are skipped, as before.
        if let Some(callback) = this.on_informational.as_ref() {
            loop {
                match this.fut.as_mut().poll_informational(cx) {
                    Poll::Ready(Some(Ok(res))) => callback.call(res),
                    Poll::Ready(None) | Poll::Ready(Some(Err(_))) => break,
                    // Nothing queued yet; the stream's waker is registered.
                    Poll::Pending => return Poll::Pending,
                }
            }
        }

        let result = ready!(this.fut.poll(cx));

        let ping = this.ping.take().expect("Future polled twice");
        let send_stream = this.send_stream.take().expect("Future polled twice");

        match result {
            Ok(res) => {
                // record that we got the response headers
                ping.record_non_data();

                let content_length = headers::content_length_parse_all(res.headers());
                // VIPER-PATCH(h2-connect-refused-stream): a refused `CONNECT`'s
                // stream goes with its response, for its caller to cancel.
                let (send_stream, refused) = refused(send_stream, res.status());
                if let (Some(mut send_stream), StatusCode::OK) = (send_stream, res.status()) {
                    if content_length.is_some_and(|len| len != 0) {
                        warn!("h2 connect response with non-zero body not supported");

                        send_stream.send_reset(http2::Reason::INTERNAL_ERROR);
                        return Poll::Ready(Err((
                            Error::new_h2(http2::Reason::INTERNAL_ERROR.into()),
                            None::<Request<B>>,
                        )));
                    }
                    let (parts, recv_stream) = res.into_parts();
                    let mut res = Response::from_parts(parts, Incoming::empty());

                    let (pending, on_upgrade) = upgrade::pending();
                    let io = H2Upgraded {
                        ping,
                        send_stream,
                        recv_stream,
                        buf: Bytes::new(),
                    };
                    let upgraded = Upgraded::new(io, Bytes::new());

                    pending.fulfill(upgraded);
                    res.extensions_mut().insert(on_upgrade);

                    Poll::Ready(Ok(res))
                } else {
                    let mut res = res.map(|stream| {
                        let ping = ping.for_stream(&stream);
                        Incoming::h2(stream, content_length.into(), ping)
                    });
                    // VIPER-PATCH(h2-connect-refused-stream)
                    if let Some(refused) = refused {
                        res.extensions_mut().insert(refused);
                    }
                    Poll::Ready(Ok(res))
                }
            }
            Err(err) => {
                ping.ensure_not_timed_out().map_err(|e| (e, None))?;

                debug!("client response error: {}", err);
                Poll::Ready(Err((Error::new_h2(err), None::<Request<B>>)))
            }
        }
    }
}

/// VIPER-PATCH(h2-connect-refused-stream): the stream of a `CONNECT` the
/// server answered with a status other than 200, as a [`RefusedConnect`];
/// `send_stream` as it was otherwise. Upstream dropped it, which leaves the
/// stream's half open; its caller may now reset it, as a client with no
/// request left for a refused tunnel does, or end its half, as a client
/// whose request goes on (on a new stream) does.
fn refused<D: bytes::Buf + Send + 'static>(
    send_stream: Option<SendStream<SendBuf<D>>>,
    status: StatusCode,
) -> (Option<SendStream<SendBuf<D>>>, Option<RefusedConnect>) {
    match send_stream {
        Some(mut send_stream) if status != StatusCode::OK => {
            let close = move |how| match how {
                Close::Cancel => send_stream.send_reset(http2::Reason::CANCEL),
                // A reset stream (by the server, or the connection gone)
                // takes no frame; nothing is left to close then.
                Close::End => drop(send_stream.send_data(SendBuf::None, true)),
            };
            (None, Some(RefusedConnect::new(close)))
        }
        send_stream => (send_stream, None),
    }
}

impl<B, E, T> Future for ClientTask<B, E, T>
where
    B: Body + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<BoxError>,
    E: Http2ClientConnExec<B, T> + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<Dispatched>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match ready!(self.h2_tx.poll_ready(cx)) {
                Ok(()) => (),
                Err(err) => {
                    self.ping.ensure_not_timed_out()?;
                    return if err.reason() == Some(::http2::Reason::NO_ERROR) {
                        trace!("connection gracefully shutdown");
                        Poll::Ready(Ok(Dispatched::Shutdown))
                    } else {
                        Poll::Ready(Err(Error::new_h2(err)))
                    };
                }
            };

            // If we were waiting on pending open
            // continue where we left off.
            if let Some(f) = self.fut_ctx.take() {
                self.poll_pipe(f, cx);
                continue;
            }

            // VIPER-PATCH(h2-priority-order): the most urgent request held.
            let this = &mut *self;
            match poll_held(&mut this.req_rx, &mut this.held.0, cx) {
                Poll::Ready(Some((req, cb))) => {
                    // Check that future hasn't been canceled already
                    if cb.is_canceled() {
                        trace!("request callback is canceled");
                        continue;
                    }
                    let (head, body) = req.into_parts();
                    let mut req = ::http::Request::from_parts(head, ());
                    super::strip_connection_headers(req.headers_mut(), true);
                    if let Some(len) = body.size_hint().exact() {
                        if len != 0 || headers::method_has_defined_payload_semantics(req.method()) {
                            headers::set_content_length_if_missing(req.headers_mut(), len);
                        }
                    }

                    // VIPER-PATCH(h2-informational): taken as the HTTP/1 client does.
                    let on_informational = req.extensions_mut().remove::<OnInformational>();

                    // Sort headers
                    if let Some(header_sort) = req.extensions_mut().remove::<OnPreserveHeader>() {
                        header_sort.call(req.headers_mut());
                    }

                    let is_connect = req.method() == Method::CONNECT;
                    let eos = body.is_end_stream();

                    if is_connect
                        && headers::content_length_parse_all(req.headers())
                            .is_some_and(|len| len != 0)
                    {
                        debug!("h2 connect request with non-zero body not supported");
                        cb.send(Err(TrySendError {
                            error: Error::new_user_invalid_connect(),
                            message: None,
                        }));
                        continue;
                    }

                    let (fut, body_tx) = match self.h2_tx.send_request(req, !is_connect && eos) {
                        Ok(ok) => ok,
                        Err(err) => {
                            debug!("client send request error: {}", err);
                            cb.send(Err(TrySendError {
                                error: Error::new_h2(err),
                                message: None,
                            }));
                            continue;
                        }
                    };

                    let f = FutCtx {
                        is_connect,
                        eos,
                        fut,
                        body_tx,
                        body,
                        cb,
                        on_informational,
                    };

                    // Check poll_ready() again.
                    // If the call to send_request() resulted in the new stream being pending open
                    // we have to wait for the open to complete before accepting new requests.
                    match self.h2_tx.poll_ready(cx) {
                        Poll::Pending => {
                            // VIPER-PATCH(h2-pipe-sent): the request just
                            // sent is piped at once (its body goes once its
                            // stream has capacity; its response, or its
                            // error, is delivered), even when the handle is
                            // not ready for another: with http2's
                            // `h2-open-at-slot` that waits for a free slot,
                            // which the request's own body, or the end of
                            // its connection, may never bring.
                            self.poll_pipe(f, cx);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(())) => (),
                        Poll::Ready(Err(err)) => {
                            f.cb.send(Err(TrySendError {
                                error: Error::new_h2(err),
                                message: None,
                            }));
                            continue;
                        }
                    }
                    self.poll_pipe(f, cx);
                    continue;
                }

                Poll::Ready(None) => {
                    trace!("client::dispatch::Sender dropped");
                    return Poll::Ready(Ok(Dispatched::Shutdown));
                }

                Poll::Pending => match ready!(Pin::new(&mut self.conn_eof).poll(cx)) {
                    // As of Rust 1.82, this pattern is no longer needed, and emits a warning.
                    // But we cannot remove it as long as MSRV is less than that.
                    Ok(never) => match never {},
                    Err(_conn_is_eof) => {
                        trace!("connection task is closed, closing dispatch task");
                        return Poll::Ready(Ok(Dispatched::Shutdown));
                    }
                },
            }
        }
    }
}
