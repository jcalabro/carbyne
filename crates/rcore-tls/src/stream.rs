//! Async TLS 1.3 stream (`TlsStream`) over `rcore-io::TcpConn` and `rcore-runtime::ShardCtx`.
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocation, works identically over Linux `io_uring`
//! and `rcore-sim::SimEngine`. Keeps [`TlsConn`] borrowed from an arena or [`rcore_alloc::Pool`]
//! so async state machines stay tiny (`<= 512` bytes).

use core::fmt;

use rcore_io::{IoPool, StreamBuf, TcpConn};
use rcore_rand::Rng;
use rcore_runtime::ShardCtx;
use rcore_sys::Errno;
use rcore_time::{Deadline, UnixTimestamp};

use crate::handshake::{ClientConfig, HandshakeInfo, ServerConfig, TlsConn, TlsError};
use crate::x509::ServerName;

/// Errors returned by async [`TlsStream`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsStreamError {
    Tls(TlsError),
    Io(Errno),
    UnexpectedEof,
    PoolExhausted,
    BufferFull,
}

impl From<TlsError> for TlsStreamError {
    #[inline]
    fn from(e: TlsError) -> Self {
        Self::Tls(e)
    }
}

impl From<Errno> for TlsStreamError {
    #[inline]
    fn from(e: Errno) -> Self {
        Self::Io(e)
    }
}

impl fmt::Display for TlsStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(e) => write!(f, "tls error: {e}"),
            Self::Io(e) => write!(f, "io error: {e:?}"),
            Self::UnexpectedEof => f.write_str("unexpected eof on tls stream"),
            Self::PoolExhausted => f.write_str("io buffer pool exhausted"),
            Self::BufferFull => f.write_str("stream buffer full"),
        }
    }
}

impl core::error::Error for TlsStreamError {}

/// Async TLS 1.3 stream pairing a [`TcpConn`] with a borrowed arena/pool-allocated [`TlsConn`].
#[derive(Debug)]
pub struct TlsStream<'t> {
    conn: TcpConn,
    tls: &'t mut TlsConn,
}

impl<'t> TlsStream<'t> {
    /// Drives a full PQ-first TLS 1.3 client handshake on `conn` using `tls`.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect<'rt>(
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        conn: TcpConn,
        tls: &'t mut TlsConn,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<Self, TlsStreamError> {
        tls.reset_client(cfg, server_name, rng)?;
        let mut stream = Self { conn, tls };
        stream.flush(ctx, io_pool, deadline).await?;

        while !stream.tls.is_connected() {
            let max_rx = stream.tls.rx_wire_space();
            if max_rx == 0 {
                return Err(TlsStreamError::BufferFull);
            }
            let buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
            let (res, buf) = ctx.recv_up_to(&stream.conn, buf, max_rx, deadline).await;
            let n = match res {
                Ok(0) => return Err(TlsStreamError::UnexpectedEof),
                Ok(n) => n,
                Err(e) => return Err(TlsStreamError::Io(e)),
            };
            let feed_res =
                stream.feed_client_slice(buf.as_slice().get(..n).unwrap_or(&[]), cfg, now, rng);
            drop(buf);
            if let Err(err) = feed_res {
                let _ = stream.flush(ctx, io_pool, deadline).await;
                return Err(TlsStreamError::Tls(err));
            }
            stream.flush(ctx, io_pool, deadline).await?;
        }
        Ok(stream)
    }

    /// Drives a full PQ-first TLS 1.3 server handshake on `conn` using `tls`.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept<'rt>(
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        conn: TcpConn,
        tls: &'t mut TlsConn,
        cfg: &ServerConfig<'_>,
        now: UnixTimestamp,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<Self, TlsStreamError> {
        tls.reset_server(cfg);
        let mut stream = Self { conn, tls };

        while !stream.tls.is_connected() {
            let max_rx = stream.tls.rx_wire_space();
            if max_rx == 0 {
                return Err(TlsStreamError::BufferFull);
            }
            let buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
            let (res, buf) = ctx.recv_up_to(&stream.conn, buf, max_rx, deadline).await;
            let n = match res {
                Ok(0) => return Err(TlsStreamError::UnexpectedEof),
                Ok(n) => n,
                Err(e) => return Err(TlsStreamError::Io(e)),
            };
            let feed_res =
                stream.feed_server_slice(buf.as_slice().get(..n).unwrap_or(&[]), cfg, now, rng);
            drop(buf);
            if let Err(err) = feed_res {
                let _ = stream.flush(ctx, io_pool, deadline).await;
                return Err(TlsStreamError::Tls(err));
            }
            stream.flush(ctx, io_pool, deadline).await?;
        }
        Ok(stream)
    }

    fn feed_client_slice(
        &mut self,
        mut bytes: &[u8],
        cfg: &ClientConfig<'_>,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        while !bytes.is_empty() {
            let consumed = self.tls.feed_client(bytes, cfg, now, rng)?;
            if consumed == 0 {
                return Err(TlsError::BufferFull);
            }
            bytes = bytes.get(consumed..).unwrap_or(&[]);
        }
        Ok(())
    }

    fn feed_server_slice(
        &mut self,
        mut bytes: &[u8],
        cfg: &ServerConfig<'_>,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        while !bytes.is_empty() {
            let consumed = self.tls.feed_server(bytes, cfg, now, rng)?;
            if consumed == 0 {
                return Err(TlsError::BufferFull);
            }
            bytes = bytes.get(consumed..).unwrap_or(&[]);
        }
        Ok(())
    }

    /// Negotiated TLS 1.3 handshake metadata (cipher suite, PQ group, ALPN, SNI, mTLS).
    #[must_use]
    #[inline]
    pub fn handshake_info(&self) -> Option<HandshakeInfo> {
        self.tls.handshake_info()
    }

    /// Borrows the underlying [`TcpConn`].
    #[must_use]
    #[inline]
    pub const fn tcp(&self) -> &TcpConn {
        &self.conn
    }

    /// Consumes the stream and returns the underlying `(TcpConn, &mut TlsConn)`.
    #[must_use]
    #[inline]
    pub const fn into_inner(self) -> (TcpConn, &'t mut TlsConn) {
        (self.conn, self.tls)
    }

    /// Re-attaches an already-connected `(TcpConn, &mut TlsConn)` (e.g. from an idle connection pool).
    ///
    /// Returns `Err(TlsStreamError::Tls(TlsError::HandshakeNotComplete))` if `tls` has not
    /// completed a valid TLS 1.3 handshake.
    #[inline]
    pub const fn from_established(
        conn: TcpConn,
        tls: &'t mut TlsConn,
    ) -> Result<Self, TlsStreamError> {
        if !tls.is_connected() {
            return Err(TlsStreamError::Tls(TlsError::HandshakeNotComplete));
        }
        Ok(Self { conn, tls })
    }

    /// Flushes all pending encrypted TLS records to the underlying TCP socket.
    pub async fn flush<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        deadline: Option<Deadline>,
    ) -> Result<(), TlsStreamError> {
        while !self.tls.pending_tx().is_empty() {
            let mut buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
            let take = self.tls.pending_tx().len().min(buf.capacity());
            let Some(chunk) = self.tls.pending_tx().get(..take) else {
                break;
            };
            if buf.put_slice(chunk).is_err() {
                return Err(TlsStreamError::BufferFull);
            }
            let (res, _buf) = ctx.send_some(&self.conn, buf, deadline, false).await;
            let sent = match res {
                Ok(0) => return Err(TlsStreamError::UnexpectedEof),
                Ok(n) => n,
                Err(e) => return Err(TlsStreamError::Io(e)),
            };
            self.tls.advance_tx(sent);
        }
        Ok(())
    }

    /// Encrypts and writes all bytes in `data`, flushing them onto the TCP socket.
    pub async fn write_all<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        mut data: &[u8],
        deadline: Option<Deadline>,
    ) -> Result<(), TlsStreamError> {
        while !data.is_empty() {
            let accepted = self.tls.write_app_data(data)?;
            if accepted > 0 {
                data = data.get(accepted..).unwrap_or(&[]);
            }
            self.flush(ctx, io_pool, deadline).await?;
            if accepted == 0 && self.tls.pending_tx().is_empty() {
                return Err(TlsStreamError::BufferFull);
            }
        }
        Ok(())
    }

    /// Reads decrypted plaintext into `dst`.
    ///
    /// Returns `Ok(0)` only after the peer sends an authenticated TLS `close_notify` alert and
    /// buffered plaintext is drained. Raw TCP EOF without `close_notify` returns
    /// [`TlsStreamError::UnexpectedEof`] (RFC 8446 §6.1 truncation defense).
    pub async fn read_some<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        dst: &mut [u8],
        deadline: Option<Deadline>,
    ) -> Result<usize, TlsStreamError> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.tls.read_app_data(dst);
            if n > 0 {
                return Ok(n);
            }
            if self.tls.has_pending_rx_wire() {
                if let Err(err) = self.tls.feed_connected(&[]) {
                    let _ = self.flush(ctx, io_pool, deadline).await;
                    return Err(TlsStreamError::Tls(err));
                }
                if !self.tls.pending_tx().is_empty() {
                    self.flush(ctx, io_pool, deadline).await?;
                }
                let n2 = self.tls.read_app_data(dst);
                if n2 > 0 {
                    return Ok(n2);
                }
            }
            if self.tls.is_peer_closed() {
                return Ok(0);
            }
            let max_rx = self.tls.rx_wire_space();
            if max_rx == 0 {
                return Err(TlsStreamError::BufferFull);
            }
            let buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
            let (res, buf) = ctx.recv_up_to(&self.conn, buf, max_rx, deadline).await;
            let got = match res {
                Ok(0) => {
                    return if self.tls.is_peer_closed() && !self.tls.has_pending_rx_wire() {
                        Ok(0)
                    } else {
                        Err(TlsStreamError::UnexpectedEof)
                    };
                }
                Ok(n) => n,
                Err(e) => return Err(TlsStreamError::Io(e)),
            };
            let feed_res = self.feed_connected_slice(buf.as_slice().get(..got).unwrap_or(&[]));
            drop(buf);
            if let Err(err) = feed_res {
                let _ = self.flush(ctx, io_pool, deadline).await;
                return Err(TlsStreamError::Tls(err));
            }
            if !self.tls.pending_tx().is_empty() {
                self.flush(ctx, io_pool, deadline).await?;
            }
        }
    }

    /// Reads decrypted plaintext directly into a caller-managed [`StreamBuf`].
    ///
    /// Returns `Ok(0)` only on authenticated peer `close_notify`; raw TCP EOF without
    /// `close_notify` returns [`TlsStreamError::UnexpectedEof`] (RFC 8446 §6.1 truncation defense).
    pub async fn read_into_stream<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        out: &mut StreamBuf<'_>,
        deadline: Option<Deadline>,
    ) -> Result<usize, TlsStreamError> {
        loop {
            if !self.tls.pending_app_rx().is_empty() {
                out.compact();
                let avail = self.tls.pending_app_rx().len();
                let space = out.spare_tail();
                if space == 0 {
                    return Err(TlsStreamError::BufferFull);
                }
                let take = avail.min(space);
                let Some(src) = self.tls.pending_app_rx().get(..take) else {
                    return Ok(0);
                };
                if out.push_slice(src).is_err() {
                    return Err(TlsStreamError::BufferFull);
                }
                self.tls.consume_app_rx(take);
                return Ok(take);
            }
            if self.tls.has_pending_rx_wire() {
                if let Err(err) = self.tls.feed_connected(&[]) {
                    let _ = self.flush(ctx, io_pool, deadline).await;
                    return Err(TlsStreamError::Tls(err));
                }
                if !self.tls.pending_tx().is_empty() {
                    self.flush(ctx, io_pool, deadline).await?;
                }
                if !self.tls.pending_app_rx().is_empty() {
                    continue;
                }
            }
            if self.tls.is_peer_closed() {
                return Ok(0);
            }
            let max_rx = self.tls.rx_wire_space();
            if max_rx == 0 {
                return Err(TlsStreamError::BufferFull);
            }
            let buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
            let (res, buf) = ctx.recv_up_to(&self.conn, buf, max_rx, deadline).await;
            let got = match res {
                Ok(0) => {
                    return if self.tls.is_peer_closed() && !self.tls.has_pending_rx_wire() {
                        Ok(0)
                    } else {
                        Err(TlsStreamError::UnexpectedEof)
                    };
                }
                Ok(n) => n,
                Err(e) => return Err(TlsStreamError::Io(e)),
            };
            let feed_res = self.feed_connected_slice(buf.as_slice().get(..got).unwrap_or(&[]));
            drop(buf);
            if let Err(err) = feed_res {
                let _ = self.flush(ctx, io_pool, deadline).await;
                return Err(TlsStreamError::Tls(err));
            }
            if !self.tls.pending_tx().is_empty() {
                self.flush(ctx, io_pool, deadline).await?;
            }
        }
    }

    fn feed_connected_slice(&mut self, mut bytes: &[u8]) -> Result<(), TlsError> {
        while !bytes.is_empty() {
            let consumed = self.tls.feed_connected(bytes)?;
            if consumed == 0 {
                return Err(TlsError::BufferFull);
            }
            bytes = bytes.get(consumed..).unwrap_or(&[]);
        }
        Ok(())
    }

    /// Initiates an RFC 8446 §4.6.3 `KeyUpdate`, flushing the message immediately.
    pub async fn key_update<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        request_peer: bool,
        deadline: Option<Deadline>,
    ) -> Result<(), TlsStreamError> {
        self.tls.initiate_key_update(request_peer)?;
        self.flush(ctx, io_pool, deadline).await
    }

    /// Sends an encrypted TLS `close_notify` alert and flushes it to the peer.
    pub async fn shutdown<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        deadline: Option<Deadline>,
    ) -> Result<(), TlsStreamError> {
        self.tls.queue_close_notify()?;
        self.flush(ctx, io_pool, deadline).await
    }
}
