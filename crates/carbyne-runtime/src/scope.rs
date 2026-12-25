use core::fmt;
use core::future::{Future, poll_fn};
use core::marker::PhantomData;
use core::pin::{Pin, pin};
use core::task::{Context, Poll};

use carbyne_collections::{FullError, SlotKey};
use carbyne_io::{
    CancelAction, CompletionFlags, DmaResource, IoBuf, SendAllError, Submission, TcpConn,
};
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Deadline, Instant, TimerToken};

use super::debug::WaitReason;
use super::sched::SchedGroupId;
use super::task::{TaskId, TaskPool};
use super::{ScopeKey, ShardCtx, TimerClass};

/// Outcome of [`race`]: whichever branch resolved first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Either<L, R> {
    Left(L),
    Right(R),
}

/// Races two futures deterministically without macros (`a` is polled before `b` on ties).
///
/// As soon as one branch resolves, the losing future is dropped immediately before `race` returns,
/// triggering structured cancellation (`Zombie` DMA pinning, `Semaphore` permit conservation, etc.).
pub async fn race<A, B>(a: A, b: B) -> Either<A::Output, B::Output>
where
    A: Future,
    B: Future,
{
    let mut a_pin = pin!(a);
    let mut b_pin = pin!(b);
    poll_fn(|cx| {
        if let Poll::Ready(out_a) = a_pin.as_mut().poll(cx) {
            return Poll::Ready(Either::Left(out_a));
        }

        if let Poll::Ready(out_b) = b_pin.as_mut().poll(cx) {
            return Poll::Ready(Either::Right(out_b));
        }

        Poll::Pending
    })
    .await
}

/// Evaluates `fut` bounded by an optional [`Deadline`] on `ctx`'s shard `TimerWheel`.
///
/// Returns `Err(OsError::timed_out())` and drops `fut` cleanly if `deadline` expires first.
pub async fn with_deadline<F: Future>(
    ctx: ShardCtx<'_>,
    deadline: Option<Deadline>,
    fut: F,
) -> Result<F::Output, OsError> {
    let Some(dl) = deadline else {
        return Ok(fut.await);
    };

    if dl.is_expired(ctx.now()) {
        return Err(OsError::timed_out());
    }

    match race(fut, ctx.sleep_until(dl.instant())).await {
        Either::Left(val) => Ok(val),
        Either::Right(res) => match res {
            Ok(()) => Err(OsError::timed_out()),
            Err(err) => Err(err),
        },
    }
}

/// Future returned by [`ShardCtx::yield_now`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct YieldNow<'a> {
    pub(crate) ctx: ShardCtx<'a>,
    pub(crate) yielded: bool,
}

impl Future for YieldNow<'_> {
    type Output = ();

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            return Poll::Ready(());
        }

        self.yielded = true;
        if !self.ctx.schedule_current_task_yield() {
            cx.waker().wake_by_ref();
        }

        Poll::Pending
    }
}

/// Future returned by [`ShardCtx::sleep`] and [`ShardCtx::sleep_until`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct Sleep<'a> {
    pub(crate) ctx: ShardCtx<'a>,
    pub(crate) target: Instant,
    pub(crate) token: Option<TimerToken>,
    pub(crate) done: bool,
}

impl Future for Sleep<'_> {
    type Output = Result<(), OsError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Ok(()));
        }

        if self.ctx.now() >= self.target {
            if let Some(tok) = self.token.take() {
                self.ctx.cancel_timer(tok);
            }

            self.done = true;
            return Poll::Ready(Ok(()));
        }

        if let Some(tok) = self.token {
            if self.ctx.take_timer_fired(tok) {
                self.token = None;
                self.done = true;
                return Poll::Ready(Ok(()));
            }

            self.ctx
                .update_timer_waiter(tok, self.ctx.current_task_key(), cx.waker());
            self.ctx
                .set_current_wait_reason(WaitReason::timer(self.target.as_nanos()));
            return Poll::Pending;
        }

        let Some(tok) = self.ctx.register_timer(
            self.target,
            self.ctx.current_task_key(),
            Some(cx.waker()),
            TimerClass::Task,
        ) else {
            self.done = true;
            return Poll::Ready(Err(OsError::out_of_memory()));
        };

        self.token = Some(tok);
        self.ctx
            .set_current_wait_reason(WaitReason::timer(self.target.as_nanos()));
        Poll::Pending
    }
}

impl Drop for Sleep<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            self.ctx.cancel_timer(tok);
        }
    }
}

/// Handle to a spawned shard task (`!Send`).
///
/// Dropping `TaskHandle` detaches the task (to enforce structured cancellation on scope exit,
/// spawn through [`TaskScope`]). Awaiting `TaskHandle` waits until the task finishes or is cancelled.
#[derive(Debug)]
pub struct TaskHandle<'a> {
    pub(crate) ctx: ShardCtx<'a>,
    pub(crate) id: TaskId,
}

impl TaskHandle<'_> {
    #[must_use]
    #[inline]
    pub const fn task_id(&self) -> TaskId {
        self.id
    }

    #[must_use]
    #[inline]
    pub fn is_finished(&self) -> bool {
        !self.ctx.is_task_live(self.id)
    }

    /// Cancels and drops the task if it has not yet completed. Returns `true` if cancelled.
    #[must_use]
    #[inline]
    pub fn cancel(&self) -> bool {
        self.ctx.cancel_task(self.id)
    }

    /// Explicitly detaches this task handle so the task continues running independently.
    #[inline]
    pub const fn detach(self) {}
}

impl Future for TaskHandle<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if !self
            .ctx
            .register_join_waiter(self.id, self.ctx.current_task_key(), cx.waker())
        {
            return Poll::Ready(());
        }

        self.ctx
            .set_current_wait_reason(WaitReason::join_task(self.id.to_u64()));
        Poll::Pending
    }
}

/// Structured concurrency scope guaranteeing that all child tasks spawned within the scope are
/// either awaited via [`Self::join_all`] or synchronously cancelled and dropped when `TaskScope` drops.
pub struct TaskScope<'a> {
    pub(crate) ctx: ShardCtx<'a>,
    pub(crate) key: ScopeKey,
    pub(crate) closed: bool,
    pub(crate) _not_send: PhantomData<*mut ()>,
}

impl fmt::Debug for TaskScope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskScope")
            .field("active_tasks", &self.active_tasks())
            .field("closed", &self.closed)
            .finish()
    }
}

impl<'a> TaskScope<'a> {
    /// Number of unfinished child tasks currently tracked in this scope.
    #[must_use]
    #[inline]
    pub fn active_tasks(&self) -> u32 {
        self.ctx.scope_active_count(self.key)
    }

    /// Spawns `fut` into the default scheduling group attached to this structured scope.
    #[inline]
    pub fn spawn<F>(&self, fut: F) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.ctx
            .spawn_scoped_internal(SchedGroupId::DEFAULT, Some(self.key), fut)
    }

    /// Spawns `fut` into `group` attached to this structured scope.
    #[inline]
    pub fn spawn_in_group<F>(
        &self,
        group: SchedGroupId,
        fut: F,
    ) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.ctx.spawn_scoped_internal(group, Some(self.key), fut)
    }

    /// Spawns `fut` using `pool` attached to this structured scope.
    #[inline]
    pub fn spawn_from_pool<F>(
        &self,
        pool: &TaskPool<'a, F>,
        fut: F,
    ) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.ctx
            .spawn_from_pool_internal(pool, SchedGroupId::DEFAULT, Some(self.key), fut)
    }

    /// Synchronously cancels and drops all unfinished child tasks in this scope.
    #[must_use]
    pub fn cancel_all(&self) -> usize {
        self.ctx.cancel_scope_children(self.key)
    }

    /// Suspends until every child task spawned in this scope has finished.
    pub async fn join_all(&self) {
        poll_fn(|cx| {
            if self
                .ctx
                .register_scope_waiter(self.key, self.ctx.current_task_key(), cx.waker())
            {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }
}

impl Drop for TaskScope<'_> {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.ctx.destroy_scope(self.key);
        }
    }
}

/// Cancel-safe, deadline-aware completion I/O future holding only an 8-byte `SlotKey` while DMA
/// buffer ownership resides inside [`carbyne_io::InFlightTable`].
///
/// - Dropping `IoFuture` while `Submitted` transitions the reactor slot to `Zombie`, retaining the
///   buffer until the kernel posts its terminal CQE (`+ F_NOTIF` for zero-copy TX).
/// - Expiring `deadline` while `Submitted` issues `ASYNC_CANCEL` and awaits the kernel's cancellation
///   CQE before returning `(Err(OsError::timed_out()), dma)`, preventing any DMA UAF race!
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct IoFuture<'a> {
    pub(crate) ctx: ShardCtx<'a>,
    pub(crate) op_key: Option<SlotKey>,
    pub(crate) immediate: Option<(Result<u32, OsError>, DmaResource<'a>)>,
    pub(crate) deadline: Option<Deadline>,
    pub(crate) timer_token: Option<TimerToken>,
    pub(crate) cancel_requested_on_timeout: bool,
    pub(crate) io_opcode: u8,
    pub(crate) handle_id: i32,
}

impl<'a> Future for IoFuture<'a> {
    type Output = (Result<u32, OsError>, DmaResource<'a>);

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(done) = self.immediate.take() {
            let _ = self.ctx.consume_coop_budget();
            return Poll::Ready(done);
        }

        let Some(key) = self.op_key else {
            return Poll::Ready((Err(OsError::invalid_input()), DmaResource::None));
        };

        // 1. Check if the I/O operation has already completed in `InFlightTable`.
        if let Some((mut res, dma)) = self.ctx.try_take_io_completed(key) {
            self.op_key = None;
            if let Some(tok) = self.timer_token.take() {
                self.ctx.cancel_timer(tok);
            }

            if self.cancel_requested_on_timeout
                && matches!(res, Err(err) if err.kind() == ErrorKind::Canceled)
            {
                res = Err(OsError::timed_out());
            }

            self.ctx.io_finished(key, self.io_opcode, res);
            let _ = self.ctx.consume_coop_budget();
            return Poll::Ready((res, dma));
        }

        // 2. Check deadline expiry.
        if !self.cancel_requested_on_timeout
            && let Some(dl) = self.deadline
        {
            let expired = if let Some(tok) = self.timer_token {
                if self.ctx.take_timer_fired(tok) {
                    self.timer_token = None;
                    true
                } else {
                    dl.is_expired(self.ctx.now())
                }
            } else {
                dl.is_expired(self.ctx.now())
            };

            if expired {
                if let Some(tok) = self.timer_token.take() {
                    self.ctx.cancel_timer(tok);
                }

                match self.ctx.cancel_staged_or_request_async_cancel(key) {
                    Ok((opt_res, dma)) => {
                        self.op_key = None;
                        let final_res = opt_res.unwrap_or_else(|| Err(OsError::timed_out()));
                        self.ctx.io_finished(key, self.io_opcode, final_res);
                        return Poll::Ready((final_res, dma));
                    }
                    Err(()) => {
                        // `Submitted` (live DMA!): `ASYNC_CANCEL` queued; keep `waiter_task` attached
                        // until the kernel's cancellation CQE releases DMA safely!
                        self.cancel_requested_on_timeout = true;
                    }
                }
            } else if let Some(tok) = self.timer_token {
                self.ctx
                    .update_timer_waiter(tok, self.ctx.current_task_key(), cx.waker());
            } else if let Some(task) = self.ctx.current_task_key() {
                self.ctx.ensure_task_alarm(task, dl.instant(), cx.waker());
            } else {
                self.timer_token =
                    self.ctx
                        .arm_deadline(dl.instant(), None, cx.waker(), TimerClass::Io);
            }
        }

        // 3. Register waiter on `InFlightTable` slot and suspend.
        self.ctx
            .register_io_waiter(key, self.ctx.current_task_key(), cx.waker());
        self.ctx.set_current_wait_reason(WaitReason::io(
            key.to_u64(),
            self.io_opcode,
            self.handle_id,
        ));

        Poll::Pending
    }
}

impl Drop for IoFuture<'_> {
    fn drop(&mut self) {
        if let Some(tok) = self.timer_token.take() {
            self.ctx.cancel_timer(tok);
        }

        if let Some(key) = self.op_key.take() {
            let act = self.ctx.drop_io_future(key);
            let _ = act;
        }
    }
}

/// Loops `send_some` over sub-windows of `buf` until all `buf.len()` bytes are transmitted or an
/// error / `ETIMEDOUT` / `EPIPE` zero-write occurs, always returning the full `IoBuf<'a>` to the caller.
pub async fn send_all_on_conn<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    mut buf: IoBuf<'a>,
    deadline: Option<Deadline>,
    mut zero_copy: bool,
) -> (Result<(), SendAllError>, IoBuf<'a>) {
    let total = buf.len();
    let mut written = 0usize;

    while written < total {
        if let Some(dl) = deadline
            && dl.is_expired(ctx.now())
        {
            return (
                Err(SendAllError {
                    err: OsError::timed_out(),
                    bytes_sent: written,
                }),
                buf,
            );
        }

        let slice = match buf.slice(written..total) {
            Ok(s) => s,
            Err((_, orig)) => {
                return (
                    Err(SendAllError {
                        err: OsError::invalid_input(),
                        bytes_sent: written,
                    }),
                    orig,
                );
            }
        };

        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::send(conn, slice.len() as u32, 0, zero_copy);
        let (res, dma) = ctx
            .submit_io(sub, DmaResource::WriteSlice(slice), deadline)
            .await;
        let Some(recovered) = dma.into_io_buf() else {
            // Unreachable for `WriteSlice`, but handled without `unreachable!()`.
            return (
                Err(SendAllError {
                    err: OsError::io(),
                    bytes_sent: written,
                }),
                buf_fallback_unreachable(),
            );
        };

        buf = recovered;

        match res {
            Ok(0) => {
                return (
                    Err(SendAllError {
                        err: OsError::broken_pipe(),
                        bytes_sent: written,
                    }),
                    buf,
                );
            }
            Ok(n) => {
                written = written.saturating_add(n as usize);
            }
            Err(err)
                if zero_copy
                    && matches!(err.kind(), ErrorKind::OutOfMemory | ErrorKind::Unsupported) =>
            {
                zero_copy = false;
            }
            Err(err) => {
                return (
                    Err(SendAllError {
                        err,
                        bytes_sent: written,
                    }),
                    buf,
                );
            }
        }
    }

    let _ = CancelAction::NotFound;
    (Ok(()), buf)
}

#[cold]
fn buf_fallback_unreachable<'a>() -> IoBuf<'a> {
    carbyne_sys::exit(134)
}

/// Asynchronous stream handle for multishot completion operations (`Accept { multishot: true, .. }`,
/// provided-buffer `Recv { multishot: true, .. }`).
///
/// Delivers every intermediate `IORING_CQE_F_MORE` item in exact arrival order, followed by the
/// terminal completion (without `F_MORE`), and transitions the slot to `Zombie` (`ASYNC_CANCEL`) on `Drop`.
#[must_use = "dropping IoMultishot immediately cancels the multishot operation"]
pub struct IoMultishot<'a> {
    pub(crate) ctx: ShardCtx<'a>,
    pub(crate) op_key: Option<SlotKey>,
    pub(crate) immediate_err: Option<OsError>,
    pub(crate) io_opcode: u8,
    pub(crate) handle_id: i32,
}

impl fmt::Debug for IoMultishot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoMultishot")
            .field("op_key", &self.op_key)
            .finish()
    }
}

impl IoMultishot<'_> {
    /// Awaits the next multishot completion item (`Some((res, flags))`), or returns `None` once
    /// the multishot operation has terminated.
    ///
    /// If `deadline` expires before an item arrives, returns `Some((Err(OsError::timed_out()), CompletionFlags::NONE))`
    /// while leaving the multishot operation active for subsequent `next()` calls.
    pub async fn next(
        &mut self,
        deadline: Option<Deadline>,
    ) -> Option<(Result<u32, OsError>, CompletionFlags)> {
        if let Some(err) = self.immediate_err.take() {
            return Some((Err(err), CompletionFlags::NONE));
        }

        let mut timer_token: Option<TimerToken> = None;
        let out = poll_fn(|cx| {
            let Some(key) = self.op_key else {
                return Poll::Ready(None);
            };

            if let Some(item) = self.ctx.pop_io_multishot_item(key) {
                let _ = self.ctx.consume_coop_budget();
                return Poll::Ready(Some(item));
            }

            if let Some((res, _)) = self.ctx.try_take_io_completed(key) {
                self.op_key = None;
                let _ = self.ctx.consume_coop_budget();
                return Poll::Ready(Some((res, CompletionFlags::NONE)));
            }

            if let Some(dl) = deadline {
                let expired = if let Some(tok) = timer_token {
                    if self.ctx.take_timer_fired(tok) {
                        timer_token = None;
                        true
                    } else {
                        dl.is_expired(self.ctx.now())
                    }
                } else {
                    dl.is_expired(self.ctx.now())
                };

                if expired {
                    return Poll::Ready(Some((Err(OsError::timed_out()), CompletionFlags::NONE)));
                }

                if timer_token.is_none() {
                    timer_token = self.ctx.arm_deadline(
                        dl.instant(),
                        self.ctx.current_task_key(),
                        cx.waker(),
                        TimerClass::Io,
                    );
                } else if let Some(tok) = timer_token {
                    self.ctx
                        .update_timer_waiter(tok, self.ctx.current_task_key(), cx.waker());
                }
            }

            self.ctx
                .register_io_waiter(key, self.ctx.current_task_key(), cx.waker());
            self.ctx.set_current_wait_reason(WaitReason::io(
                key.to_u64(),
                self.io_opcode,
                self.handle_id,
            ));

            Poll::Pending
        })
        .await;
        if let Some(tok) = timer_token.take() {
            self.ctx.cancel_timer(tok);
        }

        out
    }
}

impl Drop for IoMultishot<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.op_key.take() {
            let _ = self.ctx.drop_io_future(key);
        }
    }
}
