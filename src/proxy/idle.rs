//! A response body wrapper that gives up when the upstream stops sending.

use super::upstream::UpstreamConnection;
use crate::policy::Host;
use rama::{
    bytes::Bytes,
    error::BoxError,
    http::{
        Body,
        body::{Frame, SizeHint, StreamingBody},
    },
};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use thiserror::Error;
use tokio::time::{Instant, Sleep, sleep};

/// The error an upstream response body ends with when it stalls.
#[derive(Debug, Error)]
#[error("upstream sent no response body data for {0:?}")]
pub struct BodyIdleTimeout(pub Duration);

/// A streaming body that fails once its upstream has sent nothing for too long.
///
/// Without it, a response whose upstream stops sending in the middle of the body
/// keeps the client waiting until the client itself gives up, which many never
/// do. The timer runs only while the body waits for upstream data, so neither a
/// slow but steady download nor a client that stops reading for a while is cut
/// off. On timeout the stall is logged with the domain and upstream address,
/// the connection is kept out of the pool, and the body ends with an error, which
/// aborts the response to the client.
pub struct IdleBody {
    /// The forwarded upstream body.
    inner: Body,
    /// How long the upstream may stay silent.
    timeout: Duration,
    /// When the current wait for upstream data exceeds the timeout.
    deadline: Pin<Box<Sleep>>,
    /// Whether the body is waiting for upstream data, with `deadline` running.
    waiting: bool,
    /// The authorized host the response came from, for the warning.
    host: Host,
    /// The upstream connection the body arrives on.
    connection: UpstreamConnection,
    /// Whether the timeout has already fired and been reported.
    expired: bool,
}

impl IdleBody {
    /// Wrap `inner` so it fails after `timeout` without a frame from `connection`.
    pub fn wrap(
        inner: Body,
        timeout: Duration,
        host: Host,
        connection: UpstreamConnection,
    ) -> Body {
        Body::new(Self {
            inner,
            timeout,
            deadline: Box::pin(sleep(timeout)),
            waiting: false,
            host,
            connection,
            expired: false,
        })
    }

    /// Report the stall once and keep the connection out of the pool.
    fn expire(&mut self) {
        if self.expired {
            return;
        }
        self.expired = true;
        self.connection.discard();
        let upstream = self.connection.peer().map(|peer| peer.to_string());
        tracing::warn!(
            domain = %self.host,
            upstream = upstream.as_deref().unwrap_or("unknown"),
            timeout = ?self.timeout,
            "upstream response body stalled, aborting the response",
        );
    }
}

impl StreamingBody for IdleBody {
    type Data = Bytes;
    type Error = BoxError;

    /// Forward the next frame, restarting the timer, or fail once the timer fires.
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        if this.expired {
            return Poll::Ready(Some(Err(BodyIdleTimeout(this.timeout).into())));
        }
        if let Poll::Ready(polled) = Pin::new(&mut this.inner).poll_frame(cx) {
            this.waiting = false;
            return Poll::Ready(polled);
        }
        // Time only the wait for upstream data, not the time the client takes to
        // ask for the next frame.
        if !this.waiting {
            this.waiting = true;
            let deadline = Instant::now() + this.timeout;
            this.deadline.as_mut().reset(deadline);
        }
        if this.deadline.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        this.expire();
        Poll::Ready(Some(Err(BodyIdleTimeout(this.timeout).into())))
    }

    /// Report the wrapped body's size hint.
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    /// Report whether the wrapped body has ended.
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::{futures::StreamExt, http::body::util::BodyExt};

    /// A body that sends one frame, then nothing, never ending.
    fn stalling_body() -> Body {
        let frames = rama::futures::stream::once(async {
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"first")))
        })
        .chain(rama::futures::stream::pending());
        Body::new(rama::http::body::util::StreamBody::new(frames))
    }

    /// A stalled body fails after the timeout instead of waiting forever.
    #[tokio::test(start_paused = true)]
    async fn fails_a_stalled_body() {
        let host = Host::new("stalled.test");
        let mut body = IdleBody::wrap(
            stalling_body(),
            Duration::from_secs(30),
            host,
            UpstreamConnection::default(),
        );
        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap(), "first");
        let started = Instant::now();
        let error = body.frame().await.unwrap().unwrap_err();
        assert!(error.is::<BodyIdleTimeout>(), "{error}");
        assert_eq!(started.elapsed(), Duration::from_secs(30));
    }

    /// A client that stops reading for longer than the timeout does not count as
    /// upstream silence.
    #[tokio::test(start_paused = true)]
    async fn ignores_time_the_client_stops_reading() {
        let frames = rama::futures::stream::iter(["first", "second"]).then(|chunk| async move {
            if chunk == "second" {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(chunk.as_bytes())))
        });
        let mut body = IdleBody::wrap(
            Body::new(rama::http::body::util::StreamBody::new(frames)),
            Duration::from_secs(30),
            Host::new("paused.test"),
            UpstreamConnection::default(),
        );
        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap(), "first");
        tokio::time::sleep(Duration::from_secs(60)).await;
        let second = body.frame().await.unwrap().unwrap();
        assert_eq!(second.into_data().unwrap(), "second");
    }

    /// Frames arriving within the timeout keep restarting it.
    #[tokio::test(start_paused = true)]
    async fn keeps_a_steady_body() {
        let frames = rama::futures::stream::iter(0..5).then(|_| async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"x")))
        });
        let body = IdleBody::wrap(
            Body::new(rama::http::body::util::StreamBody::new(frames)),
            Duration::from_secs(30),
            Host::new("steady.test"),
            UpstreamConnection::default(),
        );
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"xxxxx");
    }
}
