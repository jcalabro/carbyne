//! Unified plain-TCP / PQ-TLS 1.3 async transport for HTTP/1.1, HTTP/2, and WebSocket.
//!
//! Keeps [`HttpTransport`] tiny (~24 bytes) by holding a borrowed [`TlsStream`] whose [`TlsConn`]
//! lives in an arena or [`carbyne_alloc::Pool`].

use carbyne_io::{IoPool, ShutdownHow, StreamBuf, TcpConn};
use carbyne_ops::semconv::ErrorType;
use carbyne_runtime::ShardCtx;
use carbyne_sys::OsError;
use carbyne_time::Deadline;
use carbyne_tls::{HandshakeInfo, TlsError, TlsStream, TlsStreamError};

/// Unified transport error across plain TCP (`ws://`/`http://`) and PQ TLS 1.3 (`wss://`/`https://`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    Io(OsError),
    Tls(TlsError),
    UnexpectedEof,
    PoolExhausted,
    BufferFull,
}

impl TransportError {
    /// What a metric reports for this error.
    #[must_use]
    pub const fn error_type(&self) -> ErrorType {
        match self {
            Self::Io(e) => ErrorType::from_os(e.kind()),
            Self::Tls(e) => e.error_type(),
            Self::UnexpectedEof => ErrorType::ConnectionLost,
            Self::PoolExhausted | Self::BufferFull => ErrorType::Capacity,
        }
    }
}

impl From<OsError> for TransportError {
    #[inline]
    fn from(e: OsError) -> Self {
        Self::Io(e)
    }
}

impl From<TlsStreamError> for TransportError {
    #[inline]
    fn from(e: TlsStreamError) -> Self {
        match e {
            TlsStreamError::Tls(t) => Self::Tls(t),
            TlsStreamError::Io(io) => Self::Io(io),
            TlsStreamError::UnexpectedEof => Self::UnexpectedEof,
            TlsStreamError::PoolExhausted | TlsStreamError::HandshakePoolExhausted => {
                Self::PoolExhausted
            }
            TlsStreamError::BufferFull => Self::BufferFull,
        }
    }
}

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "transport I/O error: {e:?}"),
            Self::Tls(e) => write!(f, "transport TLS error: {e}"),
            Self::UnexpectedEof => f.write_str("unexpected transport EOF"),
            Self::PoolExhausted => f.write_str("transport I/O buffer pool exhausted"),
            Self::BufferFull => f.write_str("transport buffer full"),
        }
    }
}

impl core::error::Error for TransportError {}

/// Async transport abstraction over plain [`TcpConn`] or PQ-first [`TlsStream`].
#[derive(Debug)]
pub enum HttpTransport<'t> {
    Plain(TcpConn),
    Tls(TlsStream<'t>),
}

impl HttpTransport<'_> {
    #[must_use]
    #[inline]
    pub const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    #[must_use]
    #[inline]
    pub fn handshake_info(&self) -> Option<HandshakeInfo> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(s) => s.handshake_info(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn tcp(&self) -> &TcpConn {
        match self {
            Self::Plain(c) => c,
            Self::Tls(s) => s.tcp(),
        }
    }

    /// Reads bytes into `stream` (`Ok(0)` on clean EOF / TLS `close_notify`).
    pub async fn recv_into_stream<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        stream: &mut StreamBuf<'rt>,
        deadline: Option<Deadline>,
    ) -> Result<usize, TransportError> {
        match self {
            Self::Plain(conn) => ctx
                .recv_into_stream(conn, stream, deadline)
                .await
                .map_err(TransportError::Io),
            Self::Tls(tls) => tls
                .read_into_stream(ctx, io_pool, stream, deadline)
                .await
                .map_err(TransportError::from),
        }
    }

    /// Writes all bytes in `data` onto the transport.
    pub async fn write_all<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        mut data: &[u8],
        deadline: Option<Deadline>,
    ) -> Result<(), TransportError> {
        match self {
            Self::Plain(conn) => {
                while !data.is_empty() {
                    let mut buf = io_pool.acquire_one().ok_or(TransportError::PoolExhausted)?;
                    let take = data.len().min(buf.capacity());
                    let Some(chunk) = data.get(..take) else {
                        break;
                    };

                    if buf.put_slice(chunk).is_err() {
                        return Err(TransportError::BufferFull);
                    }

                    let (res, _buf) = ctx.send_all(conn, buf, deadline).await;
                    if let Err(err) = res {
                        return Err(TransportError::Io(err.err));
                    }

                    data = data.get(take..).unwrap_or(&[]);
                }

                Ok(())
            }
            Self::Tls(tls) => tls
                .write_all(ctx, io_pool, data, deadline)
                .await
                .map_err(TransportError::from),
        }
    }

    /// Cleanly shuts down the write half (sending TLS `close_notify` if TLS) and closes the socket.
    pub async fn shutdown_and_close<'rt>(
        mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        deadline: Option<Deadline>,
    ) {
        match self {
            Self::Plain(conn) => {
                let _ = ctx.shutdown(&conn, ShutdownHow::Write, None).await;
                let _ = ctx.close_raw(conn.into_raw(), None).await;
            }
            Self::Tls(ref mut tls) => {
                let _ = tls.shutdown(ctx, io_pool, deadline).await;
                let (conn, _) = match self {
                    Self::Tls(s) => s.into_inner(),
                    Self::Plain(_) => return,
                };

                let _ = ctx.shutdown(&conn, ShutdownHow::Write, None).await;
                let _ = ctx.close_raw(conn.into_raw(), None).await;
            }
        }
    }
}
