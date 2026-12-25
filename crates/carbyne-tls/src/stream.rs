//! Async TLS 1.3 stream (`TlsStream`) over `carbyne-io::TcpConn` and `carbyne-runtime::ShardCtx`.
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocation, works identically over Linux `io_uring`
//! and `carbyne-sim::SimEngine`:
//! - Handshakes lease a transient [`TlsHandshakeScratch`] from a bounded pool and release + zeroize
//!   it immediately before `connect_pooled` / `accept_pooled` returns.
//! - Steady-state writes seal TLS 1.3 records directly inside leased [`IoPool`] DMA buffers.
//! - Steady-state reads decrypt complete records directly in-place inside [`IoPool`] DMA buffers,
//!   leasing a [`TlsRxScratch`] slot only while a split record or unread tail remains buffered
//!   (`0` scratch buffers held by idle connections).

use core::fmt;

use carbyne_alloc::{Lease, Pool};
#[cfg(feature = "native-crypto")]
use carbyne_crypto::NativeCrypto;
use carbyne_crypto::provider::CryptoProvider;
use carbyne_io::{IoBuf, IoPool, IoRole, StreamBuf, TcpConn};
use carbyne_ops::semconv::{ErrorType, TLS_HANDSHAKE_DURATION};
use carbyne_ops::{ShardTelemetry, SpanKind, SpanRecord, TraceContext};
use carbyne_rand::SecureRng;
use carbyne_runtime::ShardCtx;
use carbyne_sys::OsError;
use carbyne_time::{Deadline, Instant, UnixTimestamp};

use crate::TlsPoolsWith;
use crate::handshake::{
    ClientConfig, ConnectedRecord, HandshakeInfo, RX_WIRE_CAP, ServerConfigWith, TlsConnWith,
    TlsError, TlsHandshakeScratchWith, TlsRxScratch,
};
use crate::resumption::SessionTicketStore;
use crate::wire::{AEAD_TAG_LEN, MAX_PLAINTEXT_LEN, RECORD_HEADER_LEN};
use crate::x509::ServerName;

/// Errors returned by async [`TlsStream`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsStreamError {
    Tls(TlsError),
    Io(OsError),
    UnexpectedEof,
    PoolExhausted,
    HandshakePoolExhausted,
    BufferFull,
}

impl From<TlsError> for TlsStreamError {
    #[inline]
    fn from(e: TlsError) -> Self {
        Self::Tls(e)
    }
}

impl From<OsError> for TlsStreamError {
    #[inline]
    fn from(e: OsError) -> Self {
        Self::Io(e)
    }
}

impl fmt::Display for TlsStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(e) => write!(f, "tls error: {e}"),
            Self::Io(e) => write!(f, "io error: {e:?}"),
            Self::UnexpectedEof => f.write_str("unexpected eof on tls stream"),
            Self::PoolExhausted => f.write_str("io or rx scratch buffer pool exhausted"),
            Self::HandshakePoolExhausted => f.write_str("tls handshake scratch pool exhausted"),
            Self::BufferFull => f.write_str("stream buffer full"),
        }
    }
}

impl core::error::Error for TlsStreamError {}

impl TlsStreamError {
    /// What a metric reports for this error.
    #[must_use]
    pub const fn error_type(&self) -> ErrorType {
        match self {
            Self::Tls(e) => e.error_type(),
            Self::Io(e) => ErrorType::from_os(e.kind()),
            Self::UnexpectedEof => ErrorType::ConnectionLost,
            Self::PoolExhausted | Self::HandshakePoolExhausted | Self::BufferFull => {
                ErrorType::Capacity
            }
        }
    }
}

enum RxBacking<'t> {
    Pooled {
        pool: &'t Pool<'t, TlsRxScratch>,
        lease: Option<Lease<'t, TlsRxScratch>>,
    },

    Borrowed(&'t mut TlsRxScratch),
}

impl fmt::Debug for RxBacking<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pooled { lease, .. } => f
                .debug_struct("Pooled")
                .field("active_lease", &lease.is_some())
                .finish(),
            Self::Borrowed(rx) => f.debug_tuple("Borrowed").field(rx).finish(),
        }
    }
}

#[inline(never)]
fn acquire_hs_lease<'hs, C: CryptoProvider>(
    pool: &'hs Pool<'hs, TlsHandshakeScratchWith<C>>,
) -> Result<Lease<'hs, TlsHandshakeScratchWith<C>>, TlsStreamError> {
    pool.acquire_one_with(TlsHandshakeScratchWith::<C>::new_uninit)
        .ok_or(TlsStreamError::HandshakePoolExhausted)
}

#[inline(never)]
fn acquire_rx_lease<'t>(
    pool: &'t Pool<'t, TlsRxScratch>,
) -> Result<Lease<'t, TlsRxScratch>, TlsStreamError> {
    pool.acquire_one_with(TlsRxScratch::new_uninit)
        .ok_or(TlsStreamError::PoolExhausted)
}

/// `true` when received `wire` may leave bytes behind for receive scratch: it does not end on
/// a record boundary, or holds more than the `space` left for plaintext.
fn may_need_scratch(wire: &[u8], space: usize) -> bool {
    if wire.len() > space {
        return true;
    }

    let mut rest = wire;
    while let Some(&[_, _, _, l0, l1]) = rest.first_chunk::<RECORD_HEADER_LEN>() {
        let total = RECORD_HEADER_LEN + usize::from(u16::from_be_bytes([l0, l1]));
        let Some(next) = rest.get(total..) else {
            return true;
        };

        rest = next;
    }

    !rest.is_empty()
}

/// Lets other tasks run until `ready` holds or `deadline` passes, so an operation waits for a
/// buffer instead of failing. Without a deadline it does not wait.
async fn wait_until(ctx: ShardCtx<'_>, deadline: Option<Deadline>, ready: impl Fn() -> bool) {
    while !ready() && deadline.is_some_and(|dl| !dl.is_expired(ctx.now())) {
        ctx.yield_now().await;
    }
}

impl RxBacking<'_> {
    /// `true` when receive scratch is already held or the pool has a free slot.
    #[inline]
    const fn can_lease(&self) -> bool {
        match self {
            Self::Pooled { pool, lease } => lease.is_some() || pool.in_use() < pool.capacity(),
            Self::Borrowed(_) => true,
        }
    }

    #[inline]
    fn active_mut(&mut self) -> Option<&mut TlsRxScratch> {
        match self {
            Self::Pooled { lease, .. } => lease.as_deref_mut(),
            Self::Borrowed(rx) => (!rx.is_empty()).then_some(&mut **rx),
        }
    }

    #[inline]
    fn get_or_acquire(&mut self) -> Result<&mut TlsRxScratch, TlsStreamError> {
        match self {
            Self::Pooled { pool, lease } => {
                if lease.is_none() {
                    *lease = Some(acquire_rx_lease(pool)?);
                }

                lease.as_deref_mut().ok_or(TlsStreamError::PoolExhausted)
            }
            Self::Borrowed(rx) => Ok(&mut **rx),
        }
    }

    #[inline]
    fn release_if_empty(&mut self) {
        if let Self::Pooled { lease, .. } = self
            && lease.as_ref().is_some_and(|l| l.is_empty())
        {
            *lease = None;
        }
    }

    #[inline]
    fn has_pending_data(&self) -> bool {
        match self {
            Self::Pooled { lease, .. } => lease.as_ref().is_some_and(|l| !l.is_empty()),
            Self::Borrowed(rx) => !rx.is_empty(),
        }
    }
}

#[derive(Clone, Copy)]
struct TicketSink<'t> {
    store: &'t dyn SessionTicketStore,
    packed_now_port: u64,
}

impl<'t> TicketSink<'t> {
    #[inline]
    const fn new(store: &'t dyn SessionTicketStore, now: UnixTimestamp, port: u16) -> Self {
        let secs_u64 = now.secs().cast_unsigned();
        Self {
            store,
            packed_now_port: (secs_u64 << 16) | (port as u64),
        }
    }

    #[inline]
    const fn unpack(self) -> (&'t dyn SessionTicketStore, UnixTimestamp, u16) {
        let signed_shifted = self.packed_now_port.cast_signed();
        let secs = signed_shifted >> 16;
        #[allow(clippy::cast_possible_truncation)]
        let port = (self.packed_now_port & 0xFFFF) as u16;
        (self.store, UnixTimestamp::from_secs(secs), port)
    }
}

impl fmt::Debug for TicketSink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (_, now, port) = self.unpack();
        f.debug_struct("TicketSink")
            .field("port", &port)
            .field("now", &now)
            .finish_non_exhaustive()
    }
}

#[inline(never)]
fn init_client_pooled<'t, C: CryptoProvider>(
    conn: TcpConn,
    tls: &'t mut TlsConnWith<C>,
    rx_pool: &'t Pool<'t, TlsRxScratch>,
    cfg: &ClientConfig<'t>,
    now: UnixTimestamp,
) -> TlsStreamWith<'t, C> {
    TlsStreamWith {
        conn,
        tls,
        rx: RxBacking::Pooled {
            pool: rx_pool,
            lease: None,
        },
        ticket_sink: cfg
            .session_cache
            .map(|store| TicketSink::new(store, now, cfg.session_cache_port)),
    }
}

#[inline(never)]
fn init_client_borrowed<'t, C: CryptoProvider>(
    conn: TcpConn,
    tls: &'t mut TlsConnWith<C>,
    rx: &'t mut TlsRxScratch,
    cfg: &ClientConfig<'t>,
    now: UnixTimestamp,
) -> TlsStreamWith<'t, C> {
    rx.clear();
    TlsStreamWith {
        conn,
        tls,
        rx: RxBacking::Borrowed(rx),
        ticket_sink: cfg
            .session_cache
            .map(|store| TicketSink::new(store, now, cfg.session_cache_port)),
    }
}

/// Times one handshake for `carbyne.tls.handshake.duration`. A client's handshake also gets a
/// span under the request that needs the connection. A server's belongs to no request yet.
///
/// Start it before any of the handshake functions of [`TlsStreamWith`] and give it the result. If
/// it is dropped first, the handshake counts as aborted.
pub struct HandshakeTimer<'rt, 't> {
    ctx: ShardCtx<'rt>,
    tel: ShardTelemetry<'t>,
    started: Instant,
    server: bool,
    resumed: bool,
    error: ErrorType,
    span: Option<SpanRecord<'t>>,
}

impl fmt::Debug for HandshakeTimer<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeTimer")
            .field("started", &self.started)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl<'rt, 't> HandshakeTimer<'rt, 't> {
    #[must_use]
    pub fn client(ctx: ShardCtx<'rt>, tel: ShardTelemetry<'t>, parent: TraceContext<'_>) -> Self {
        let mut timer = Self::start(ctx, tel, false);
        let (_, span) = tel.start_span(SpanKind::Internal, parent, timer.started);
        if let Some(span) = &span {
            span.mark_builtin();
            span.name(["TLS handshake"]);
        }

        timer.span = span;
        timer
    }

    #[must_use]
    pub const fn server(ctx: ShardCtx<'rt>, tel: ShardTelemetry<'t>) -> Self {
        Self::start(ctx, tel, true)
    }

    const fn start(ctx: ShardCtx<'rt>, tel: ShardTelemetry<'t>, server: bool) -> Self {
        Self {
            ctx,
            tel,
            started: ctx.now(),
            server,
            resumed: false,
            error: ErrorType::Aborted,
            span: None,
        }
    }

    pub fn finish<C: CryptoProvider>(
        mut self,
        result: &Result<TlsStreamWith<'_, C>, TlsStreamError>,
    ) {
        match result {
            Ok(stream) => {
                self.resumed = stream.handshake_info().is_some_and(|i| i.resumed);
                self.error = ErrorType::None;
            }
            Err(err) => self.error = err.error_type(),
        }
    }
}

impl Drop for HandshakeTimer<'_, '_> {
    fn drop(&mut self) {
        let labels = [
            u64::from(self.server),
            u64::from(self.resumed),
            self.error as u64,
        ];
        let now = self.ctx.now();
        self.tel
            .histogram(TLS_HANDSHAKE_DURATION, labels)
            .record(now.saturating_duration_since(self.started));
        if let Some(span) = self.span.take() {
            match self.error {
                ErrorType::None => span.add("tls.resumed", self.resumed),
                // Whoever wanted the connection gave up on it.
                ErrorType::Aborted => {}
                error => span.fail(error.as_str()),
            }

            span.end(now);
        }
    }
}

/// Ensures an owned [`TcpConn`] is closed if an in-flight TLS handshake future is dropped
/// mid-flight (cancelled) before returning `Ok(stream)` or reaching its explicit error close path.
struct HandshakeGuard<'rt, 't, C: CryptoProvider> {
    ctx: ShardCtx<'rt>,
    stream: Option<TlsStreamWith<'t, C>>,
}

impl<'rt, 't, C: CryptoProvider> HandshakeGuard<'rt, 't, C> {
    #[inline]
    const fn new(ctx: ShardCtx<'rt>, stream: TlsStreamWith<'t, C>) -> Self {
        Self {
            ctx,
            stream: Some(stream),
        }
    }

    #[inline]
    const fn stream_mut(&mut self) -> Option<&mut TlsStreamWith<'t, C>> {
        self.stream.as_mut()
    }

    #[inline]
    fn take(mut self) -> Option<TlsStreamWith<'t, C>> {
        self.stream.take()
    }
}

impl<C: CryptoProvider> Drop for HandshakeGuard<'_, '_, C> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            let (raw_conn, _) = stream.into_inner();
            let raw = raw_conn.into_raw();
            let ctx = self.ctx;
            if ctx
                .spawn(async move {
                    let _ = ctx.close_raw(raw, None).await;
                })
                .is_err()
            {
                crate::platform::close_os_fd_fallback(raw);
            }
        }
    }
}

/// Async TLS 1.3 stream pairing a [`TcpConn`] with a compact [`TlsConnWith`],
/// parameterized by [`CryptoProvider`].
#[derive(Debug)]
pub struct TlsStreamWith<'t, C: CryptoProvider> {
    conn: TcpConn,
    tls: &'t mut TlsConnWith<C>,
    rx: RxBacking<'t>,
    ticket_sink: Option<TicketSink<'t>>,
}

/// Default async TLS 1.3 stream backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type TlsStream<'t> = TlsStreamWith<'t, NativeCrypto>;

impl<'t, C: CryptoProvider> TlsStreamWith<'t, C> {
    /// Drives a full PQ-first TLS 1.3 client handshake leasing transient scratch from `pools`
    /// and releasing + zeroizing it immediately upon handshake completion.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn connect_pooled<'rt>(
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        conn: TcpConn,
        tls: &'t mut TlsConnWith<C>,
        pools: &'t TlsPoolsWith<'t, C>,
        cfg: &ClientConfig<'t>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut SecureRng,
        deadline: Option<Deadline>,
    ) -> Result<Self, TlsStreamError> {
        let mut guard = HandshakeGuard::new(
            ctx,
            init_client_pooled(conn, tls, &pools.rx_scratch, cfg, now),
        );
        let fail_err = match acquire_hs_lease(&pools.handshakes) {
            Err(e) => e,
            Ok(mut hs) => {
                let Some(stream) = guard.stream_mut() else {
                    return Err(TlsStreamError::Tls(TlsError::Internal));
                };
                if let Err(e) = stream
                    .tls
                    .reset_client_at(&mut hs, cfg, server_name, now, rng)
                {
                    TlsStreamError::Tls(e)
                } else {
                    let mut pending_err: Option<TlsStreamError> = None;
                    'hs: loop {
                        wait_until(ctx, deadline, || io_pool.available() > 0).await;
                        while let Some(tx_buf) =
                            match stream.next_hs_or_control_tx_buf(&mut hs, io_pool) {
                                Ok(opt) => opt,
                                Err(e) => break 'hs e,
                            }
                        {
                            let (res, _buf) = ctx.send_all(&stream.conn, tx_buf, deadline).await;

                            if let Err(send_err) = res {
                                break 'hs pending_err.unwrap_or(TlsStreamError::Io(send_err.err));
                            }
                        }

                        if let Some(err) = pending_err {
                            break 'hs err;
                        }

                        if stream.tls.is_connected() {
                            drop(hs);
                            if let Some(stream) = guard.take() {
                                return Ok(stream);
                            }
                            return Err(TlsStreamError::Tls(TlsError::Internal));
                        }

                        if stream.tls.needs_system_trust_verify() {
                            let res = match stream.prepare_system_trust_dispatch(
                                &hs,
                                io_pool,
                                cfg,
                                server_name,
                                now,
                            ) {
                                Ok(crate::platform::SystemTrustDispatch::Offload(eval_fn, buf)) => {
                                    let (offload_res, _buf) =
                                        ctx.offload_blocking(eval_fn, buf, deadline).await;
                                    stream.finish_system_trust_offload(
                                        &mut hs,
                                        offload_res,
                                        cfg,
                                        server_name,
                                        now,
                                        rng,
                                    )
                                }
                                Ok(crate::platform::SystemTrustDispatch::Done(verify_res)) => {
                                    stream
                                        .tls
                                        .complete_system_trust_verify(&mut hs, verify_res, cfg, rng)
                                        .map_err(TlsStreamError::Tls)
                                }
                                Err(err) => Err(err),
                            };
                            if let Err(err) = res {
                                if !hs.pending_tx().is_empty()
                                    || stream.tls.has_pending_control_tx()
                                {
                                    pending_err = Some(err);
                                } else {
                                    break 'hs err;
                                }
                            }
                            continue 'hs;
                        }

                        wait_until(ctx, deadline, || io_pool.available() > 0).await;
                        let (buf, max_rx) = match Self::prepare_hs_rx_buf(&hs, io_pool) {
                            Ok(pair) => pair,
                            Err(e) => break 'hs e,
                        };

                        let (res, buf) = ctx.recv_up_to(&stream.conn, buf, max_rx, deadline).await;
                        if matches!(res, Ok(n) if n > 0) {
                            wait_until(ctx, deadline, || stream.rx.can_lease()).await;
                        }

                        if let Err(err) =
                            stream.consume_hs_rx_client(&mut hs, res, buf, cfg, now, rng)
                        {
                            if !hs.pending_tx().is_empty() || stream.tls.has_pending_control_tx() {
                                pending_err = Some(err);
                            } else {
                                break 'hs err;
                            }
                        }
                    }
                }
            }
        };

        if let Some(stream) = guard.take() {
            let (raw_conn, _) = stream.into_inner();
            let _ = ctx.close_raw(raw_conn.into_raw(), None).await;
        }
        Err(fail_err)
    }

    /// Drives a full PQ-first TLS 1.3 server handshake leasing transient scratch from `pools`
    /// and releasing + zeroizing it immediately upon handshake completion.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_pooled<'rt>(
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        conn: TcpConn,
        tls: &'t mut TlsConnWith<C>,
        pools: &'t TlsPoolsWith<'t, C>,
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
        deadline: Option<Deadline>,
    ) -> Result<Self, TlsStreamError> {
        let mut stream = Self {
            conn,
            tls,
            rx: RxBacking::Pooled {
                pool: &pools.rx_scratch,
                lease: None,
            },
            ticket_sink: None,
        };

        let fail_err = match acquire_hs_lease(&pools.handshakes) {
            Err(e) => e,
            Ok(mut hs) => {
                stream.tls.reset_server(&mut hs, cfg);
                let mut pending_err: Option<TlsStreamError> = None;
                'hs: loop {
                    wait_until(ctx, deadline, || io_pool.available() > 0).await;
                    while let Some(tx_buf) =
                        match stream.next_hs_or_control_tx_buf(&mut hs, io_pool) {
                            Ok(opt) => opt,
                            Err(e) => break 'hs e,
                        }
                    {
                        let (res, _buf) = ctx.send_all(&stream.conn, tx_buf, deadline).await;

                        if let Err(send_err) = res {
                            break 'hs pending_err.unwrap_or(TlsStreamError::Io(send_err.err));
                        }
                    }

                    if let Some(err) = pending_err {
                        break 'hs err;
                    }

                    if stream.tls.is_connected() {
                        drop(hs);
                        return Ok(stream);
                    }

                    wait_until(ctx, deadline, || io_pool.available() > 0).await;
                    let (buf, max_rx) = match Self::prepare_hs_rx_buf(&hs, io_pool) {
                        Ok(pair) => pair,
                        Err(e) => break 'hs e,
                    };

                    let (res, buf) = ctx.recv_up_to(&stream.conn, buf, max_rx, deadline).await;
                    if matches!(res, Ok(n) if n > 0) {
                        wait_until(ctx, deadline, || stream.rx.can_lease()).await;
                    }

                    if let Err(err) = stream.consume_hs_rx_server(&mut hs, res, buf, cfg, now, rng)
                    {
                        if !hs.pending_tx().is_empty() || stream.tls.has_pending_control_tx() {
                            pending_err = Some(err);
                        } else {
                            break 'hs err;
                        }
                    }
                }
            }
        };

        let (raw_conn, _) = stream.into_inner();
        let _ = ctx.close_raw(raw_conn.into_raw(), None).await;
        Err(fail_err)
    }

    /// Drives a full PQ-first TLS 1.3 client handshake using caller-borrowed scratch workspaces.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect<'rt>(
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        conn: TcpConn,
        tls: &'t mut TlsConnWith<C>,
        hs: &mut TlsHandshakeScratchWith<C>,
        rx: &'t mut TlsRxScratch,
        cfg: &ClientConfig<'t>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut SecureRng,
        deadline: Option<Deadline>,
    ) -> Result<Self, TlsStreamError> {
        let mut guard = HandshakeGuard::new(ctx, init_client_borrowed(conn, tls, rx, cfg, now));
        let Some(stream) = guard.stream_mut() else {
            return Err(TlsStreamError::Tls(TlsError::Internal));
        };
        let fail_err = if let Err(e) = stream.tls.reset_client_at(hs, cfg, server_name, now, rng) {
            TlsStreamError::Tls(e)
        } else {
            let mut pending_err: Option<TlsStreamError> = None;
            'hs: loop {
                wait_until(ctx, deadline, || io_pool.available() > 0).await;
                while let Some(tx_buf) = match stream.next_hs_or_control_tx_buf(hs, io_pool) {
                    Ok(opt) => opt,
                    Err(e) => break 'hs e,
                } {
                    let (res, _buf) = ctx.send_all(&stream.conn, tx_buf, deadline).await;

                    if let Err(send_err) = res {
                        break 'hs pending_err.unwrap_or(TlsStreamError::Io(send_err.err));
                    }
                }

                if let Some(err) = pending_err {
                    break 'hs err;
                }

                if stream.tls.is_connected() {
                    carbyne_crypto::secret::Zeroize::zeroize(hs);
                    if let Some(stream) = guard.take() {
                        return Ok(stream);
                    }
                    return Err(TlsStreamError::Tls(TlsError::Internal));
                }

                if stream.tls.needs_system_trust_verify() {
                    let res = match stream.prepare_system_trust_dispatch(
                        hs,
                        io_pool,
                        cfg,
                        server_name,
                        now,
                    ) {
                        Ok(crate::platform::SystemTrustDispatch::Offload(eval_fn, buf)) => {
                            let (offload_res, _buf) =
                                ctx.offload_blocking(eval_fn, buf, deadline).await;
                            stream.finish_system_trust_offload(
                                hs,
                                offload_res,
                                cfg,
                                server_name,
                                now,
                                rng,
                            )
                        }
                        Ok(crate::platform::SystemTrustDispatch::Done(verify_res)) => stream
                            .tls
                            .complete_system_trust_verify(hs, verify_res, cfg, rng)
                            .map_err(TlsStreamError::Tls),
                        Err(err) => Err(err),
                    };
                    if let Err(err) = res {
                        if !hs.pending_tx().is_empty() || stream.tls.has_pending_control_tx() {
                            pending_err = Some(err);
                        } else {
                            break 'hs err;
                        }
                    }
                    continue 'hs;
                }

                wait_until(ctx, deadline, || io_pool.available() > 0).await;
                let (buf, max_rx) = match Self::prepare_hs_rx_buf(hs, io_pool) {
                    Ok(pair) => pair,
                    Err(e) => break 'hs e,
                };

                let (res, buf) = ctx.recv_up_to(&stream.conn, buf, max_rx, deadline).await;
                if matches!(res, Ok(n) if n > 0) {
                    wait_until(ctx, deadline, || stream.rx.can_lease()).await;
                }

                if let Err(err) = stream.consume_hs_rx_client(hs, res, buf, cfg, now, rng) {
                    if !hs.pending_tx().is_empty() || stream.tls.has_pending_control_tx() {
                        pending_err = Some(err);
                    } else {
                        break 'hs err;
                    }
                }
            }
        };

        carbyne_crypto::secret::Zeroize::zeroize(hs);
        if let Some(stream) = guard.take() {
            let (raw_conn, _) = stream.into_inner();
            let _ = ctx.close_raw(raw_conn.into_raw(), None).await;
        }
        Err(fail_err)
    }

    /// Drives a full PQ-first TLS 1.3 server handshake using caller-borrowed scratch workspaces.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept<'rt>(
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        conn: TcpConn,
        tls: &'t mut TlsConnWith<C>,
        hs: &mut TlsHandshakeScratchWith<C>,
        rx: &'t mut TlsRxScratch,
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
        deadline: Option<Deadline>,
    ) -> Result<Self, TlsStreamError> {
        rx.clear();
        tls.reset_server(hs, cfg);
        let mut stream = Self {
            conn,
            tls,
            rx: RxBacking::Borrowed(rx),
            ticket_sink: None,
        };

        let mut pending_err: Option<TlsStreamError> = None;

        let fail_err = 'hs: loop {
            wait_until(ctx, deadline, || io_pool.available() > 0).await;
            while let Some(tx_buf) = match stream.next_hs_or_control_tx_buf(hs, io_pool) {
                Ok(opt) => opt,
                Err(e) => break 'hs e,
            } {
                let (res, _buf) = ctx.send_all(&stream.conn, tx_buf, deadline).await;

                if let Err(send_err) = res {
                    break 'hs pending_err.unwrap_or(TlsStreamError::Io(send_err.err));
                }
            }

            if let Some(err) = pending_err {
                break 'hs err;
            }

            if stream.tls.is_connected() {
                carbyne_crypto::secret::Zeroize::zeroize(hs);
                return Ok(stream);
            }

            wait_until(ctx, deadline, || io_pool.available() > 0).await;
            let (buf, max_rx) = match Self::prepare_hs_rx_buf(hs, io_pool) {
                Ok(pair) => pair,
                Err(e) => break 'hs e,
            };

            let (res, buf) = ctx.recv_up_to(&stream.conn, buf, max_rx, deadline).await;
            if matches!(res, Ok(n) if n > 0) {
                wait_until(ctx, deadline, || stream.rx.can_lease()).await;
            }

            if let Err(err) = stream.consume_hs_rx_server(hs, res, buf, cfg, now, rng) {
                if !hs.pending_tx().is_empty() || stream.tls.has_pending_control_tx() {
                    pending_err = Some(err);
                } else {
                    break 'hs err;
                }
            }
        };

        carbyne_crypto::secret::Zeroize::zeroize(hs);
        let (raw_conn, _) = stream.into_inner();
        let _ = ctx.close_raw(raw_conn.into_raw(), None).await;
        Err(fail_err)
    }

    #[inline(never)]
    fn next_hs_or_control_tx_buf<'rt>(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        io_pool: &'rt IoPool<'rt>,
    ) -> Result<Option<IoBuf<'rt>>, TlsStreamError> {
        let pending = hs.pending_tx();
        if !pending.is_empty() {
            let mut buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
            let take = pending.len().min(buf.capacity());
            let Some(chunk) = pending.get(..take) else {
                return Ok(None);
            };

            if buf.put_slice(chunk).is_err() {
                return Err(TlsStreamError::BufferFull);
            }

            hs.advance_tx(take);
            return Ok(Some(buf));
        }

        self.prepare_control_buf(io_pool)
    }

    #[inline(never)]
    fn prepare_hs_rx_buf<'rt>(
        hs: &TlsHandshakeScratchWith<C>,
        io_pool: &'rt IoPool<'rt>,
    ) -> Result<(IoBuf<'rt>, usize), TlsStreamError> {
        let space = hs.rx_wire_space();
        if space == 0 {
            return Err(TlsStreamError::BufferFull);
        }

        let buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
        let max_rx = space.min(buf.capacity());
        Ok((buf, max_rx))
    }

    #[inline(never)]
    #[allow(clippy::needless_pass_by_value)]
    fn consume_hs_rx_client(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        res: Result<usize, OsError>,
        buf: IoBuf<'_>,
        cfg: &ClientConfig<'_>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsStreamError> {
        let n = match res {
            Ok(0) => return Err(TlsStreamError::UnexpectedEof),
            Ok(n) => n,
            Err(e) => return Err(TlsStreamError::Io(e)),
        };

        let incoming = buf.as_slice().get(..n).unwrap_or(&[]);
        let consumed = self.tls.feed_client(hs, incoming, cfg, now, rng)?;
        if (self.tls.is_connected() || self.tls.needs_system_trust_verify()) && consumed < n {
            let tail = incoming.get(consumed..).unwrap_or(&[]);
            self.buffer_coalesced_tail(tail)?;
        } else if consumed < n {
            return Err(TlsStreamError::BufferFull);
        }

        Ok(())
    }

    #[inline(never)]
    fn prepare_system_trust_dispatch<'rt>(
        &self,
        hs: &TlsHandshakeScratchWith<C>,
        io_pool: &'rt IoPool<'rt>,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
    ) -> Result<crate::platform::SystemTrustDispatch<'rt>, TlsStreamError> {
        if matches!(
            self.conn.raw_handle(),
            carbyne_io::RawIoHandle::Virtual { .. }
        ) {
            return Err(TlsStreamError::Tls(TlsError::UnsupportedSystemTrust));
        }
        let mut chain = [&[][..]; crate::x509::MAX_CHAIN_DEPTH];
        let count = hs.pending_system_cert_slices(&mut chain);
        crate::platform::prepare_system_trust::<C>(
            chain.get(..count).unwrap_or(&[]),
            io_pool,
            cfg,
            server_name,
            now,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn finish_system_trust_offload(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        offload_res: Result<u32, OsError>,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsStreamError> {
        let rc = match offload_res {
            Ok(code) => code,
            Err(io_err) => return Err(TlsStreamError::Io(io_err)),
        };
        let verify_res = {
            let mut chain = [&[][..]; crate::x509::MAX_CHAIN_DEPTH];
            let count = hs.pending_system_cert_slices(&mut chain);
            let leaf_der = chain
                .get(..count)
                .and_then(|s| s.first())
                .copied()
                .unwrap_or(&[]);
            crate::platform::classify_system_trust_offload(rc, leaf_der, server_name, now)
        };
        self.tls
            .complete_system_trust_verify(hs, verify_res, cfg, rng)
            .map_err(TlsStreamError::Tls)
    }

    #[inline(never)]
    #[allow(clippy::needless_pass_by_value)]
    fn consume_hs_rx_server(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        res: Result<usize, OsError>,
        buf: IoBuf<'_>,
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsStreamError> {
        let n = match res {
            Ok(0) => return Err(TlsStreamError::UnexpectedEof),
            Ok(n) => n,
            Err(e) => return Err(TlsStreamError::Io(e)),
        };

        let incoming = buf.as_slice().get(..n).unwrap_or(&[]);
        let consumed = self.tls.feed_server(hs, incoming, cfg, now, rng)?;
        if self.tls.is_connected() && consumed < n {
            let tail = incoming.get(consumed..).unwrap_or(&[]);
            self.buffer_coalesced_tail(tail)?;
        } else if consumed < n {
            return Err(TlsStreamError::BufferFull);
        }

        Ok(())
    }

    #[inline]
    const fn cache_ctx(&self) -> Option<(&'t dyn SessionTicketStore, UnixTimestamp, u16)> {
        match self.ticket_sink {
            Some(s) => Some(s.unpack()),
            None => None,
        }
    }

    fn buffer_coalesced_tail(&mut self, mut bytes: &[u8]) -> Result<(), TlsStreamError> {
        if bytes.is_empty() {
            return Ok(());
        }

        let cache_ctx = self.cache_ctx();
        let rx = self.rx.get_or_acquire()?;
        while !bytes.is_empty() {
            let c = self.tls.feed_connected_with_cache(rx, bytes, cache_ctx)?;
            if c == 0 {
                return Err(TlsStreamError::BufferFull);
            }

            bytes = bytes.get(c..).unwrap_or(&[]);
        }

        self.rx.release_if_empty();
        Ok(())
    }

    /// Negotiated TLS 1.3 handshake metadata (cipher suite, PQ group, ALPN, SNI, mTLS).
    #[must_use]
    #[inline]
    pub fn handshake_info(&self) -> Option<HandshakeInfo> {
        self.tls.handshake_info()
    }

    /// Read-only access to the underlying [`TlsConn`] metadata (e.g. SNI matching).
    #[must_use]
    #[inline]
    pub const fn tls_conn(&self) -> &TlsConnWith<C> {
        self.tls
    }

    /// Borrows the underlying [`TcpConn`].
    #[must_use]
    #[inline]
    pub const fn tcp(&self) -> &TcpConn {
        &self.conn
    }

    /// `true` when a read can make progress before the socket is readable: buffered records,
    /// a peer close, or control output waiting to be flushed.
    #[must_use]
    #[inline]
    pub fn has_buffered_input(&self) -> bool {
        self.rx.has_pending_data() || self.tls.is_peer_closed() || self.tls.has_pending_control_tx()
    }

    /// Consumes the stream and returns the underlying `(TcpConn, &mut TlsConn)`, releasing any
    /// pooled `TlsRxScratch` lease immediately.
    #[must_use]
    #[inline]
    pub fn into_inner(self) -> (TcpConn, &'t mut TlsConnWith<C>) {
        let Self {
            conn,
            tls,
            rx,
            ticket_sink: _,
        } = self;

        drop(rx);
        (conn, tls)
    }

    /// Attaches or updates the client [`SessionTicketStore`] sink used to cache post-handshake
    /// `NewSessionTicket` records received on this established stream.
    #[inline]
    pub fn set_ticket_sink(
        &mut self,
        store: &'t dyn SessionTicketStore,
        now: UnixTimestamp,
        port: u16,
    ) {
        self.ticket_sink = Some(TicketSink::new(store, now, port));
    }

    /// Re-attaches an already-connected `(TcpConn, &mut TlsConn)` using on-demand RX scratch pooling.
    #[inline]
    pub const fn from_established_pooled(
        conn: TcpConn,
        tls: &'t mut TlsConnWith<C>,
        rx_pool: &'t Pool<'t, TlsRxScratch>,
    ) -> Result<Self, TlsStreamError> {
        if !tls.is_connected() {
            return Err(TlsStreamError::Tls(TlsError::HandshakeNotComplete));
        }

        Ok(Self {
            conn,
            tls,
            rx: RxBacking::Pooled {
                pool: rx_pool,
                lease: None,
            },
            ticket_sink: None,
        })
    }

    /// Re-attaches an already-connected `(TcpConn, &mut TlsConn)` with a borrowed [`TlsRxScratch`].
    #[inline]
    pub const fn from_established(
        conn: TcpConn,
        tls: &'t mut TlsConnWith<C>,
        rx: &'t mut TlsRxScratch,
    ) -> Result<Self, TlsStreamError> {
        if !tls.is_connected() {
            return Err(TlsStreamError::Tls(TlsError::HandshakeNotComplete));
        }

        Ok(Self {
            conn,
            tls,
            rx: RxBacking::Borrowed(rx),
            ticket_sink: None,
        })
    }

    #[inline(never)]
    fn prepare_control_buf<'rt>(
        &mut self,
        io_pool: &'rt IoPool<'rt>,
    ) -> Result<Option<IoBuf<'rt>>, TlsStreamError> {
        if !self.tls.has_pending_control_tx() {
            return Ok(None);
        }

        let mut buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
        // Max control record is 27 bytes (KeyUpdate: 5 + 5 + 1 + 16).
        if buf.resize_zeroed(32).is_err() {
            return Err(TlsStreamError::BufferFull);
        }

        let written = self.tls.seal_pending_control(buf.as_mut_slice())?;
        if written == 0 {
            return Ok(None);
        }

        buf.truncate(written);
        Ok(Some(buf))
    }

    /// Flushes any pending encrypted TLS control records (`KeyUpdate` or `Alert`) onto the TCP socket.
    pub async fn flush<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        deadline: Option<Deadline>,
    ) -> Result<(), TlsStreamError> {
        wait_until(ctx, deadline, || io_pool.available() > 0).await;
        while let Some(buf) = self.prepare_control_buf(io_pool)? {
            let (res, _buf) = ctx.send_all(&self.conn, buf, deadline).await;

            if let Err(err) = res {
                return Err(TlsStreamError::Io(err.err));
            }
        }

        Ok(())
    }

    #[inline(never)]
    fn next_write_or_control_buf<'rt>(
        &mut self,
        io_pool: &'rt IoPool<'rt>,
        data: &[u8],
    ) -> Result<Option<(IoBuf<'rt>, usize)>, TlsStreamError> {
        if let Some(ctrl_buf) = self.prepare_control_buf(io_pool)? {
            return Ok(Some((ctrl_buf, 0)));
        }

        if data.is_empty() {
            return Ok(None);
        }

        let overhead = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
        let mut buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
        if buf.capacity() <= overhead {
            return Err(TlsStreamError::BufferFull);
        }

        let max_pt = (buf.capacity() - overhead).min(MAX_PLAINTEXT_LEN);
        let take = data.len().min(max_pt);
        let Some(chunk) = data.get(..take) else {
            return Ok(None);
        };

        if buf.put_slice(&[0u8; RECORD_HEADER_LEN]).is_err()
            || buf.put_slice(chunk).is_err()
            || buf.put_slice(&[0u8; 1 + AEAD_TAG_LEN]).is_err()
        {
            return Err(TlsStreamError::BufferFull);
        }

        match self.tls.seal_app_data_in_place(buf.as_mut_slice(), take) {
            Ok(wire_len) => {
                buf.truncate(wire_len);
                Ok(Some((buf, take)))
            }
            Err(TlsError::BufferFull) if self.tls.has_pending_control_tx() => {
                drop(buf);
                self.prepare_control_buf(io_pool)
                    .map(|opt| opt.map(|b| (b, 0)))
            }
            Err(e) => Err(TlsStreamError::Tls(e)),
        }
    }

    /// Encrypts and writes all bytes in `data` directly inside leased [`IoPool`] DMA buffers,
    /// flushing them onto the TCP socket with zero intermediate `tx_wire` copies.
    pub async fn write_all<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        mut data: &[u8],
        deadline: Option<Deadline>,
    ) -> Result<(), TlsStreamError> {
        wait_until(ctx, deadline, || io_pool.available() > 0).await;
        while let Some((buf, take)) = self.next_write_or_control_buf(io_pool, data)? {
            let (res, sent) = ctx.send_all(&self.conn, buf, deadline).await;
            // Given back before waiting, so writers cannot block each other.
            drop(sent);
            if let Err(err) = res {
                return Err(TlsStreamError::Io(err.err));
            }

            data = data.get(take..).unwrap_or(&[]);
            wait_until(ctx, deadline, || io_pool.available() > 0).await;
        }

        Ok(())
    }

    #[inline(never)]
    fn try_drain_buffered_into_slice(
        &mut self,
        dst: &mut [u8],
    ) -> Result<Option<usize>, TlsStreamError> {
        let cache_ctx = self.cache_ctx();
        if let Some(rx) = self.rx.active_mut() {
            match self.tls.read_app_data_with_cache(rx, dst, cache_ctx) {
                Ok(n) if n > 0 => {
                    self.rx.release_if_empty();
                    return Ok(Some(n));
                }
                Ok(_) => {
                    self.rx.release_if_empty();
                }
                Err(err) => {
                    self.rx.release_if_empty();
                    return Err(TlsStreamError::Tls(err));
                }
            }
        }

        if self.tls.is_peer_closed() {
            return Ok(Some(0));
        }

        Ok(None)
    }

    #[inline(never)]
    fn prepare_connected_rx_buf<'rt>(
        &mut self,
        io_pool: &'rt IoPool<'rt>,
    ) -> Result<(IoBuf<'rt>, usize, bool), TlsStreamError> {
        let into_scratch = self.rx.has_pending_data();
        let space = if into_scratch {
            self.rx
                .active_mut()
                .as_deref()
                .map_or(RX_WIRE_CAP, TlsRxScratch::wire_space)
        } else {
            RX_WIRE_CAP
        };

        if space == 0 {
            return Err(TlsStreamError::BufferFull);
        }

        let buf = io_pool.acquire_one().ok_or(TlsStreamError::PoolExhausted)?;
        let max_rx = space.min(buf.capacity());
        Ok((buf, max_rx, into_scratch))
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn consume_connected_rx_into_slice(
        &mut self,
        res: Result<usize, OsError>,
        mut buf: IoBuf<'_>,
        into_scratch: bool,
        dst: &mut [u8],
    ) -> Result<Option<usize>, TlsStreamError> {
        let got = match res {
            Ok(0) => {
                return if !into_scratch && self.tls.is_peer_closed() {
                    Ok(Some(0))
                } else {
                    Err(TlsStreamError::UnexpectedEof)
                };
            }
            Ok(n) => n,
            Err(e) => return Err(TlsStreamError::Io(e)),
        };

        if into_scratch {
            let slice = buf.as_slice().get(..got).unwrap_or(&[]);
            self.buffer_coalesced_tail(slice)?;
            return Ok(None);
        }

        let mut off = 0usize;
        let mut delivered = 0usize;
        let mut fatal_err: Option<TlsStreamError> = None;

        while off < got {
            let rem_slice = buf.as_slice().get(off..got).unwrap_or(&[]);
            let next_len = match self.tls.next_connected_record_len(rem_slice) {
                Ok(v) => v,
                Err(e) => {
                    fatal_err = Some(TlsStreamError::Tls(e));
                    break;
                }
            };

            let Some(rec_total) = next_len else {
                match self.rx.get_or_acquire() {
                    Ok(rx) => {
                        let _ = rx.append_wire(rem_slice);
                    }
                    Err(e) => fatal_err = Some(e),
                }

                break;
            };

            let Some(rec_mut) = buf.as_mut_slice().get_mut(off..off + rec_total) else {
                fatal_err = Some(TlsStreamError::Tls(TlsError::Internal));
                break;
            };

            let cache_ctx = self.cache_ctx();
            match self
                .tls
                .open_connected_record_with_cache(rec_mut, cache_ctx)
            {
                Ok(ConnectedRecord::Control) => {
                    off += rec_total;
                }
                Ok(ConnectedRecord::CloseNotify) => {
                    off += rec_total;
                    if off < got {
                        let trailing = buf.as_slice().get(off..got).unwrap_or(&[]);
                        if let Err(e) = self.tls.next_connected_record_len(trailing) {
                            fatal_err = Some(TlsStreamError::Tls(e));
                        }
                    }

                    break;
                }
                Ok(ConnectedRecord::AppData(pt)) => {
                    let space = dst.len().saturating_sub(delivered);
                    let copy_n = pt.len().min(space);
                    if copy_n > 0
                        && let (Some(src), Some(out_dst)) =
                            (pt.get(..copy_n), dst.get_mut(delivered..delivered + copy_n))
                    {
                        out_dst.copy_from_slice(src);
                        delivered += copy_n;
                    }

                    let leftover_pt = pt.len() - copy_n;
                    if leftover_pt > 0 {
                        let leftover_slice = pt.get(copy_n..pt.len()).unwrap_or(&[]);
                        match self.rx.get_or_acquire() {
                            Ok(rx) => {
                                if let Err(e) = rx.store_unread_plaintext(leftover_slice) {
                                    fatal_err = Some(TlsStreamError::Tls(e));
                                } else if off + rec_total < got {
                                    let _ = rx.append_wire(
                                        buf.as_slice().get(off + rec_total..got).unwrap_or(&[]),
                                    );
                                }
                            }
                            Err(e) => fatal_err = Some(e),
                        }

                        break;
                    }

                    off += rec_total;
                    if delivered == dst.len() && off < got {
                        let rem_after = buf.as_slice().get(off..got).unwrap_or(&[]);
                        match self.rx.get_or_acquire() {
                            Ok(rx) => {
                                let _ = rx.append_wire(rem_after);
                            }
                            Err(e) => fatal_err = Some(e),
                        }

                        break;
                    }
                }
                Err(e) => {
                    fatal_err = Some(TlsStreamError::Tls(e));
                    break;
                }
            }
        }

        drop(buf);
        if let Some(err) = fatal_err {
            self.rx.release_if_empty();
            return Err(err);
        }

        if delivered > 0 {
            return Ok(Some(delivered));
        }

        Ok(None)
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

        let mut pending_ret: Option<Result<usize, TlsStreamError>> = None;
        loop {
            wait_until(ctx, deadline, || io_pool.available() > 0).await;
            while let Some(tx_buf) = self.prepare_control_buf(io_pool)? {
                let (res, _buf) = ctx.send_all(&self.conn, tx_buf, deadline).await;

                if let Err(send_err) = res {
                    if let Some(Err(err)) = pending_ret.take() {
                        return Err(err);
                    }

                    return Err(TlsStreamError::Io(send_err.err));
                }
            }

            if let Some(ret) = pending_ret.take() {
                return ret;
            }

            match self.try_drain_buffered_into_slice(dst) {
                Ok(Some(n)) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Ok(n));
                        continue;
                    }

                    return Ok(n);
                }
                Ok(None) => {}
                Err(err) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Err(err));
                        continue;
                    }

                    return Err(err);
                }
            }

            wait_until(ctx, deadline, || io_pool.available() > 0).await;
            let (buf, max_rx, into_scratch) = self.prepare_connected_rx_buf(io_pool)?;
            let (res, buf) = ctx.recv_up_to(&self.conn, buf, max_rx, deadline).await;
            if let Ok(n) = res
                && may_need_scratch(buf.as_slice().get(..n).unwrap_or(&[]), dst.len())
            {
                wait_until(ctx, deadline, || self.rx.can_lease()).await;
            }

            match self.consume_connected_rx_into_slice(res, buf, into_scratch, dst) {
                Ok(Some(n)) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Ok(n));
                        continue;
                    }

                    return Ok(n);
                }
                Ok(None) => {}
                Err(err) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Err(err));
                        continue;
                    }

                    return Err(err);
                }
            }
        }
    }

    #[inline(never)]
    fn try_drain_buffered_into_stream(
        &mut self,
        out: &mut StreamBuf<'_>,
    ) -> Result<Option<usize>, TlsStreamError> {
        let cache_ctx = self.cache_ctx();
        if let Some(rx) = self.rx.active_mut() {
            if let Err(err) = self.tls.step_connected_rx_with_cache(rx, cache_ctx) {
                self.rx.release_if_empty();
                return Err(TlsStreamError::Tls(err));
            }

            let avail = rx.pending_plaintext();
            if !avail.is_empty() {
                out.compact();
                let s = out.spare_tail();
                if s == 0 {
                    return Err(TlsStreamError::BufferFull);
                }

                let take = avail.len().min(s);
                let Some(src) = avail.get(..take) else {
                    return Ok(Some(0));
                };

                if out.push_slice(src).is_err() {
                    return Err(TlsStreamError::BufferFull);
                }

                rx.consume_plaintext(take);
                self.rx.release_if_empty();
                return Ok(Some(take));
            }

            self.rx.release_if_empty();
        }

        if self.tls.is_peer_closed() {
            return Ok(Some(0));
        }

        Ok(None)
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn consume_connected_rx_into_stream(
        &mut self,
        res: Result<usize, OsError>,
        mut buf: IoBuf<'_>,
        into_scratch: bool,
        out: &mut StreamBuf<'_>,
    ) -> Result<Option<usize>, TlsStreamError> {
        let got = match res {
            Ok(0) => {
                return if !into_scratch && self.tls.is_peer_closed() {
                    Ok(Some(0))
                } else {
                    Err(TlsStreamError::UnexpectedEof)
                };
            }
            Ok(n) => n,
            Err(e) => return Err(TlsStreamError::Io(e)),
        };

        if into_scratch {
            let slice = buf.as_slice().get(..got).unwrap_or(&[]);
            self.buffer_coalesced_tail(slice)?;
            return Ok(None);
        }

        out.compact();
        let mut off = 0usize;
        let mut delivered = 0usize;
        let mut fatal_err: Option<TlsStreamError> = None;

        while off < got {
            let rem_slice = buf.as_slice().get(off..got).unwrap_or(&[]);
            let next_len = match self.tls.next_connected_record_len(rem_slice) {
                Ok(v) => v,
                Err(e) => {
                    fatal_err = Some(TlsStreamError::Tls(e));
                    break;
                }
            };

            let Some(rec_total) = next_len else {
                match self.rx.get_or_acquire() {
                    Ok(rx) => {
                        let _ = rx.append_wire(rem_slice);
                    }
                    Err(e) => fatal_err = Some(e),
                }

                break;
            };

            let Some(rec_mut) = buf.as_mut_slice().get_mut(off..off + rec_total) else {
                fatal_err = Some(TlsStreamError::Tls(TlsError::Internal));
                break;
            };

            let cache_ctx = self.cache_ctx();
            match self
                .tls
                .open_connected_record_with_cache(rec_mut, cache_ctx)
            {
                Ok(ConnectedRecord::Control) => {
                    off += rec_total;
                }
                Ok(ConnectedRecord::CloseNotify) => {
                    off += rec_total;
                    if off < got {
                        let trailing = buf.as_slice().get(off..got).unwrap_or(&[]);
                        if let Err(e) = self.tls.next_connected_record_len(trailing) {
                            fatal_err = Some(TlsStreamError::Tls(e));
                        }
                    }

                    break;
                }
                Ok(ConnectedRecord::AppData(pt)) => {
                    let tail_cap = out.spare_tail();
                    let copy_n = pt.len().min(tail_cap);
                    if copy_n > 0
                        && let Some(src) = pt.get(..copy_n)
                    {
                        if out.push_slice(src).is_err() {
                            fatal_err = Some(TlsStreamError::BufferFull);
                            break;
                        }

                        delivered += copy_n;
                    }

                    let leftover_pt = pt.len() - copy_n;
                    if leftover_pt > 0 {
                        let leftover_slice = pt.get(copy_n..pt.len()).unwrap_or(&[]);
                        match self.rx.get_or_acquire() {
                            Ok(rx) => {
                                if let Err(e) = rx.store_unread_plaintext(leftover_slice) {
                                    fatal_err = Some(TlsStreamError::Tls(e));
                                } else if off + rec_total < got {
                                    let _ = rx.append_wire(
                                        buf.as_slice().get(off + rec_total..got).unwrap_or(&[]),
                                    );
                                }
                            }
                            Err(e) => fatal_err = Some(e),
                        }

                        break;
                    }

                    off += rec_total;
                    if out.spare_tail() == 0 && off < got {
                        let rem_after = buf.as_slice().get(off..got).unwrap_or(&[]);
                        match self.rx.get_or_acquire() {
                            Ok(rx) => {
                                let _ = rx.append_wire(rem_after);
                            }
                            Err(e) => fatal_err = Some(e),
                        }

                        break;
                    }
                }
                Err(e) => {
                    fatal_err = Some(TlsStreamError::Tls(e));
                    break;
                }
            }
        }

        drop(buf);
        if let Some(err) = fatal_err {
            self.rx.release_if_empty();
            return Err(err);
        }

        if delivered > 0 {
            return Ok(Some(delivered));
        }

        Ok(None)
    }

    /// Reads decrypted plaintext directly into a caller-managed [`StreamBuf`].
    ///
    /// Returns `Ok(0)` only on authenticated peer `close_notify`; raw TCP EOF without
    /// `close_notify` returns [`TlsStreamError::UnexpectedEof`] (RFC 8446 §6.1 truncation defense).
    pub fn read_into_stream<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        out: &mut StreamBuf<'_>,
        deadline: Option<Deadline>,
    ) -> impl Future<Output = Result<usize, TlsStreamError>> {
        self.read_into_stream_as(ctx, io_pool, out, IoRole::Continue, deadline)
    }

    /// [`Self::read_into_stream`] whose first receive from the socket has the given `role`.
    /// Any further receive continues the read that one began.
    pub async fn read_into_stream_as<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        out: &mut StreamBuf<'_>,
        mut role: IoRole,
        deadline: Option<Deadline>,
    ) -> Result<usize, TlsStreamError> {
        out.compact();
        if out.spare_tail() == 0 {
            return Err(TlsStreamError::BufferFull);
        }

        let mut pending_ret: Option<Result<usize, TlsStreamError>> = None;
        loop {
            wait_until(ctx, deadline, || io_pool.available() > 0).await;
            while let Some(tx_buf) = self.prepare_control_buf(io_pool)? {
                let (res, _buf) = ctx.send_all(&self.conn, tx_buf, deadline).await;

                if let Err(send_err) = res {
                    if let Some(Err(err)) = pending_ret.take() {
                        return Err(err);
                    }

                    return Err(TlsStreamError::Io(send_err.err));
                }
            }

            if let Some(ret) = pending_ret.take() {
                return ret;
            }

            match self.try_drain_buffered_into_stream(out) {
                Ok(Some(n)) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Ok(n));
                        continue;
                    }

                    return Ok(n);
                }
                Ok(None) => {}
                Err(err) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Err(err));
                        continue;
                    }

                    return Err(err);
                }
            }

            wait_until(ctx, deadline, || io_pool.available() > 0).await;
            let (buf, max_rx, into_scratch) = self.prepare_connected_rx_buf(io_pool)?;
            let (res, buf) = ctx
                .recv_up_to_as(&self.conn, buf, max_rx, role, deadline)
                .await;
            role = IoRole::Continue;
            if let Ok(n) = res
                && may_need_scratch(buf.as_slice().get(..n).unwrap_or(&[]), out.spare_tail())
            {
                wait_until(ctx, deadline, || self.rx.can_lease()).await;
            }

            match self.consume_connected_rx_into_stream(res, buf, into_scratch, out) {
                Ok(Some(n)) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Ok(n));
                        continue;
                    }

                    return Ok(n);
                }
                Ok(None) => {}
                Err(err) => {
                    if self.tls.has_pending_control_tx() {
                        pending_ret = Some(Err(err));
                        continue;
                    }

                    return Err(err);
                }
            }
        }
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
