#![forbid(unsafe_code)]

use core::cell::RefCell;
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use crate::{ShardCtx, TimerClass, WaitReason};
use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{SlotKey, SlotMap};
use carbyne_sys::OsError;
use carbyne_time::{Deadline, TimerToken};

const NONE_U32: u32 = u32::MAX;

fn next_sem_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaiterState {
    Waiting { needed: u32 },
    Granted { permits: u32 },
    Closed,
    Invalid,
}

struct SemWaiter<'a> {
    ctx: ShardCtx<'a>,
    state: WaiterState,
    waiter_task: Option<SlotKey>,
    ext_waker: Option<Waker>,
    prev_slot: u32,
    next_slot: u32,
}

struct SemInner<'a> {
    total_permits: u32,
    available: u32,
    active_permits: u32,
    granted_pending: u32,
    closed: bool,
    head: Option<SlotKey>,
    tail: Option<SlotKey>,
    keys_by_slot: &'a mut [Option<SlotKey>],
    waiters: SlotMap<'a, SemWaiter<'a>>,
}

/// `!Send` shard-local FIFO async semaphore (`0` atomics on acquire/release, strict permit conservation).
///
/// Enforces bounded concurrency and memory backpressure within a shard. Cancelling or timing out
/// an [`SemaphoreAcquire`] future—even *after* a `release()` already granted permits to it while
/// unpolled—never leaks permits (`available() + in_use() == total_permits()` is invariant).
#[derive(Clone, Copy)]
pub struct Semaphore<'a> {
    id: u64,
    inner: &'a RefCell<SemInner<'a>>,
    _not_send: PhantomData<*mut ()>,
}

impl fmt::Debug for Semaphore<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.inner.borrow();
        f.debug_struct("Semaphore")
            .field("id", &self.id)
            .field("total", &b.total_permits)
            .field("available", &b.available)
            .field("in_use", &(b.active_permits + b.granted_pending))
            .field("waiters", &b.waiters.len())
            .field("closed", &b.closed)
            .finish()
    }
}

impl<'a> Semaphore<'a> {
    /// Carves a bounded `Semaphore` with `initial_permits` and up to `max_waiters` queued tasks.
    pub fn new_in(
        arena: &mut Arena<'a>,
        initial_permits: u32,
        max_waiters: u32,
    ) -> Result<Self, AllocError> {
        Self::new_with_id_in(arena, next_sem_id(), initial_permits, max_waiters)
    }

    /// Upper bound on the arena bytes [`Self::new_in`] carves for `max_waiters`.
    #[must_use]
    pub const fn arena_bytes(max_waiters: u32) -> usize {
        let cap = if max_waiters == 0 {
            1
        } else {
            max_waiters as usize
        };
        let per_waiter =
            size_of::<Option<SlotKey>>() + size_of::<SemWaiter<'_>>() + 2 * size_of::<u32>();
        cap.saturating_mul(per_waiter)
            .saturating_add(size_of::<RefCell<SemInner<'_>>>())
            .saturating_add(64)
    }

    /// Carves a bounded `Semaphore` with an explicit deterministic `id` (e.g. `u64::from(ctx.alloc_sync_id())`).
    pub fn new_with_id_in(
        arena: &mut Arena<'a>,
        id: u64,
        initial_permits: u32,
        max_waiters: u32,
    ) -> Result<Self, AllocError> {
        let cap = max_waiters.max(1);
        {
            let mut probe = arena.checkpoint();
            let _ = probe.alloc_with(cap as usize, |_| None::<SlotKey>)?;
            let _ = SlotMap::<SemWaiter<'a>>::new_in(&mut probe, cap)?;
        }

        let keys_by_slot = arena.alloc_with(cap as usize, |_| None)?;
        let waiters = SlotMap::new_in(arena, cap)?;
        let inner = arena.alloc_val(RefCell::new(SemInner {
            total_permits: initial_permits,
            available: initial_permits,
            active_permits: 0,
            granted_pending: 0,
            closed: false,
            head: None,
            tail: None,
            keys_by_slot,
            waiters,
        }))?;

        Ok(Self {
            id,
            inner,
            _not_send: PhantomData,
        })
    }

    #[must_use]
    #[inline]
    pub const fn id(&self) -> u64 {
        self.id
    }

    #[must_use]
    #[inline]
    pub fn total_permits(&self) -> u32 {
        self.inner.borrow().total_permits
    }

    #[must_use]
    #[inline]
    pub fn available(&self) -> u32 {
        self.inner.borrow().available
    }

    /// Permits currently checked out by live [`SemaphorePermit`] guards or held for woken `Granted` waiters.
    #[must_use]
    #[inline]
    pub fn in_use(&self) -> u32 {
        let b = self.inner.borrow();
        b.active_permits.wrapping_add(b.granted_pending)
    }

    #[must_use]
    #[inline]
    pub fn waiter_count(&self) -> u32 {
        self.inner.borrow().waiters.len()
    }

    #[must_use]
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.inner.borrow().closed
    }

    /// Attempts immediate non-blocking acquisition of `count` permits while respecting FIFO order.
    #[must_use]
    pub fn try_acquire(self, count: u32) -> Option<SemaphorePermit<'a>> {
        let mut b = self.inner.borrow_mut();
        if b.closed || b.head.is_some() || b.available < count {
            return None;
        }

        b.available = b.available.wrapping_sub(count);
        b.active_permits = b.active_permits.wrapping_add(count);
        Some(SemaphorePermit {
            sem: self,
            ctx_opt: None,
            count,
            _not_send: PhantomData,
        })
    }

    /// Acquires `count` permits in strict FIFO order bounded by `deadline`.
    #[inline]
    pub const fn acquire(
        self,
        ctx: ShardCtx<'a>,
        count: u32,
        deadline: Option<Deadline>,
    ) -> SemaphoreAcquire<'a> {
        SemaphoreAcquire {
            sem: self,
            ctx,
            count,
            deadline,
            waiter_key: None,
            timer_token: None,
            done: false,
        }
    }

    /// Closes the semaphore and wakes all pending waiters with `Err(OsError)` (`ErrorKind::Canceled`).
    pub fn close(&self, _ctx: ShardCtx<'a>) {
        loop {
            let woken = {
                let mut b = self.inner.borrow_mut();
                b.closed = true;
                let Some(hk) = b.head else {
                    break;
                };

                let _ = Self::unlink_waiter_locked(&mut b, hk);
                b.waiters.get_mut(hk).map(|w| {
                    w.state = WaiterState::Closed;
                    (w.ctx, w.waiter_task.take(), w.ext_waker.take())
                })
            };

            if let Some((w_ctx, tk_opt, ext_opt)) = woken {
                if let Some(tk) = tk_opt {
                    let _ = w_ctx.wake_task_key(tk);
                } else if let Some(ext) = ext_opt {
                    ext.wake();
                }
            }
        }
    }

    fn release_permits(&self, count: u32) {
        if count == 0 {
            return;
        }

        {
            let mut b = self.inner.borrow_mut();
            b.available = b.available.wrapping_add(count);
        }

        self.drain_satisfiable_head();
    }

    fn drain_satisfiable_head(&self) {
        loop {
            let next_wake = {
                let mut b = self.inner.borrow_mut();
                let Some(hk) = b.head else {
                    break;
                };

                let Some(needed) = b.waiters.get(hk).and_then(|w| match w.state {
                    WaiterState::Waiting { needed } => Some(needed),
                    _ => None,
                }) else {
                    let _ = Self::unlink_waiter_locked(&mut b, hk);
                    continue;
                };

                if needed > b.total_permits {
                    let _ = Self::unlink_waiter_locked(&mut b, hk);
                    b.waiters.get_mut(hk).map(|w| {
                        w.state = WaiterState::Invalid;
                        (w.ctx, w.waiter_task.take(), w.ext_waker.take())
                    })
                } else if b.available < needed {
                    break;
                } else {
                    b.available = b.available.wrapping_sub(needed);
                    b.granted_pending = b.granted_pending.wrapping_add(needed);
                    let _ = Self::unlink_waiter_locked(&mut b, hk);

                    b.waiters.get_mut(hk).map(|w| {
                        w.state = WaiterState::Granted { permits: needed };
                        (w.ctx, w.waiter_task.take(), w.ext_waker.take())
                    })
                }
            };

            if let Some((w_ctx, tk_opt, ext_opt)) = next_wake {
                if let Some(tk) = tk_opt {
                    let _ = w_ctx.wake_task_key(tk);
                } else if let Some(ext) = ext_opt {
                    ext.wake();
                }
            }
        }
    }

    fn push_waiter_locked(b: &mut SemInner<'a>, key: SlotKey) {
        let slot_idx = key.index();
        if let Some(ks) = b.keys_by_slot.get_mut(slot_idx as usize) {
            *ks = Some(key);
        }

        let old_tail = b.tail;
        if let Some(tk) = old_tail {
            if let Some(t_node) = b.waiters.get_mut(tk) {
                t_node.next_slot = slot_idx;
            }

            if let Some(cur_node) = b.waiters.get_mut(key) {
                cur_node.prev_slot = tk.index();
                cur_node.next_slot = NONE_U32;
            }
        } else {
            if let Some(cur_node) = b.waiters.get_mut(key) {
                cur_node.prev_slot = NONE_U32;
                cur_node.next_slot = NONE_U32;
            }

            b.head = Some(key);
        }

        b.tail = Some(key);
    }

    fn unlink_waiter_locked(b: &mut SemInner<'a>, key: SlotKey) -> bool {
        let Some(node) = b.waiters.get_mut(key) else {
            return false;
        };

        let was_head = b.head == Some(key);
        let was_tail = b.tail == Some(key);
        let prev_idx = node.prev_slot;
        let next_idx = node.next_slot;
        node.prev_slot = NONE_U32;
        node.next_slot = NONE_U32;

        if !was_head && prev_idx == NONE_U32 {
            // Already unlinked.
            return false;
        }

        let prev_key = if prev_idx == NONE_U32 {
            None
        } else {
            b.keys_by_slot.get(prev_idx as usize).copied().flatten()
        };

        let next_key = if next_idx == NONE_U32 {
            None
        } else {
            b.keys_by_slot.get(next_idx as usize).copied().flatten()
        };

        if let Some(pk) = prev_key
            && let Some(p_node) = b.waiters.get_mut(pk)
        {
            p_node.next_slot = next_idx;
        }

        if let Some(nk) = next_key
            && let Some(n_node) = b.waiters.get_mut(nk)
        {
            n_node.prev_slot = prev_idx;
        }

        if was_head {
            b.head = next_key;
        }

        if was_tail {
            b.tail = prev_key;
        }

        was_head
    }
}

/// RAII permit guard returning `count` permits to its [`Semaphore`] on `Drop`.
#[derive(Debug)]
#[must_use = "dropping SemaphorePermit immediately releases its permits"]
pub struct SemaphorePermit<'a> {
    sem: Semaphore<'a>,
    ctx_opt: Option<ShardCtx<'a>>,
    count: u32,
    _not_send: PhantomData<*mut ()>,
}

impl SemaphorePermit<'_> {
    #[must_use]
    #[inline]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Explicitly consumes this guard without returning permits to the semaphore (e.g. permanent reservation).
    #[inline]
    pub fn forget_permits(mut self) {
        let c = self.count;
        self.count = 0;
        let _ = self.ctx_opt;

        let new_total = {
            let mut b = self.sem.inner.borrow_mut();
            b.active_permits = b.active_permits.wrapping_sub(c);
            b.total_permits = b.total_permits.wrapping_sub(c);
            b.total_permits
        };

        // Fail any queued waiter whose `needed > new_total` so it cannot block the queue forever!
        loop {
            let invalid_wake = {
                let mut b = self.sem.inner.borrow_mut();
                let mut cur = b.head;
                let mut found = None;

                while let Some(k) = cur {
                    let next_idx = b.waiters.get(k).map_or(NONE_U32, |w| w.next_slot);
                    if b.waiters.get(k).is_some_and(|w| {
                        matches!(w.state, WaiterState::Waiting { needed } if needed > new_total)
                    }) {
                        found = Some(k);
                        break;
                    }

                    cur = if next_idx == NONE_U32 {
                        None
                    } else {
                        b.keys_by_slot.get(next_idx as usize).copied().flatten()
                    };
                }

                let Some(bad_k) = found else {
                    break;
                };

                let _ = Semaphore::unlink_waiter_locked(&mut b, bad_k);
                b.waiters.get_mut(bad_k).map(|w| {
                    w.state = WaiterState::Invalid;
                    (w.ctx, w.waiter_task.take(), w.ext_waker.take())
                })
            };

            if let Some((w_ctx, tk_opt, ext_opt)) = invalid_wake {
                if let Some(tk) = tk_opt {
                    let _ = w_ctx.wake_task_key(tk);
                } else if let Some(ext) = ext_opt {
                    ext.wake();
                }
            }
        }

        self.sem.drain_satisfiable_head();
    }
}

impl Drop for SemaphorePermit<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.count > 0 {
            {
                let mut b = self.sem.inner.borrow_mut();
                b.active_permits = b.active_permits.wrapping_sub(self.count);
            }

            self.sem.release_permits(self.count);
        }
    }
}

/// Cancel-safe, deadline-aware future returned by [`Semaphore::acquire`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct SemaphoreAcquire<'a> {
    sem: Semaphore<'a>,
    ctx: ShardCtx<'a>,
    count: u32,
    deadline: Option<Deadline>,
    waiter_key: Option<SlotKey>,
    timer_token: Option<TimerToken>,
    done: bool,
}

impl<'a> Future for SemaphoreAcquire<'a> {
    type Output = Result<SemaphorePermit<'a>, OsError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Err(OsError::invalid_input()));
        }

        if let Some(wk) = self.waiter_key
            && let Some(res) = self.poll_queued(wk, cx)
        {
            return res;
        }

        self.poll_initial(cx)
    }
}

impl<'a> SemaphoreAcquire<'a> {
    fn poll_queued(
        &mut self,
        wk: SlotKey,
        cx: &Context<'_>,
    ) -> Option<Poll<Result<SemaphorePermit<'a>, OsError>>> {
        let status = self.sem.inner.borrow().waiters.get(wk).map(|w| w.state);
        match status {
            Some(WaiterState::Granted { permits }) => {
                {
                    let mut b = self.sem.inner.borrow_mut();
                    let _ = b.waiters.remove(wk);
                    if let Some(ks) = b.keys_by_slot.get_mut(wk.index() as usize) {
                        *ks = None;
                    }

                    b.granted_pending = b.granted_pending.wrapping_sub(permits);
                    b.active_permits = b.active_permits.wrapping_add(permits);
                }

                self.waiter_key = None;
                self.done = true;
                if let Some(tok) = self.timer_token.take() {
                    self.ctx.cancel_timer(tok);
                }

                let _ = self.ctx.consume_coop_budget();
                Some(Poll::Ready(Ok(SemaphorePermit {
                    sem: self.sem,
                    ctx_opt: Some(self.ctx),
                    count: permits,
                    _not_send: PhantomData,
                })))
            }
            Some(WaiterState::Closed) => {
                {
                    let mut b = self.sem.inner.borrow_mut();
                    let _ = b.waiters.remove(wk);
                    if let Some(ks) = b.keys_by_slot.get_mut(wk.index() as usize) {
                        *ks = None;
                    }
                }

                self.waiter_key = None;
                self.done = true;
                if let Some(tok) = self.timer_token.take() {
                    self.ctx.cancel_timer(tok);
                }

                Some(Poll::Ready(Err(OsError::canceled())))
            }
            Some(WaiterState::Invalid) => {
                {
                    let mut b = self.sem.inner.borrow_mut();
                    let _ = b.waiters.remove(wk);
                    if let Some(ks) = b.keys_by_slot.get_mut(wk.index() as usize) {
                        *ks = None;
                    }
                }

                self.waiter_key = None;
                self.done = true;
                if let Some(tok) = self.timer_token.take() {
                    self.ctx.cancel_timer(tok);
                }

                Some(Poll::Ready(Err(OsError::invalid_input())))
            }
            Some(WaiterState::Waiting { .. }) => {
                if let Some(dl) = self.deadline {
                    if self.check_deadline_expired(dl) {
                        self.cancel_waiter_cleanly();
                        self.done = true;
                        return Some(Poll::Ready(Err(OsError::timed_out())));
                    }

                    if let Some(tok) = self.timer_token {
                        self.ctx
                            .update_timer_waiter(tok, self.ctx.current_task_key(), cx.waker());
                    } else {
                        self.timer_token = self.ctx.arm_deadline(
                            dl.instant(),
                            self.ctx.current_task_key(),
                            cx.waker(),
                            TimerClass::Task,
                        );
                    }
                }

                let cur_tk = self.ctx.current_task_key();
                if let Some(w) = self.sem.inner.borrow_mut().waiters.get_mut(wk) {
                    w.waiter_task = cur_tk;
                    w.ext_waker = Some(cx.waker().clone());
                }

                self.ctx
                    .set_current_wait_reason(WaitReason::semaphore(self.sem.id, self.count));
                Some(Poll::Pending)
            }
            None => {
                self.waiter_key = None;
                None
            }
        }
    }

    fn poll_initial(&mut self, cx: &Context<'_>) -> Poll<Result<SemaphorePermit<'a>, OsError>> {
        {
            let mut b = self.sem.inner.borrow_mut();
            if b.closed {
                self.done = true;
                return Poll::Ready(Err(OsError::canceled()));
            }

            if self.count > b.total_permits {
                self.done = true;
                return Poll::Ready(Err(OsError::invalid_input()));
            }

            if let Some(dl) = self.deadline
                && dl.is_expired(self.ctx.now())
            {
                self.done = true;
                return Poll::Ready(Err(OsError::timed_out()));
            }

            if b.head.is_none() && b.available >= self.count {
                if !self.ctx.consume_coop_budget() {
                    if !self.ctx.schedule_current_task_yield() {
                        cx.waker().wake_by_ref();
                    }

                    return Poll::Pending;
                }

                b.available = b.available.wrapping_sub(self.count);
                b.active_permits = b.active_permits.wrapping_add(self.count);
                self.done = true;

                return Poll::Ready(Ok(SemaphorePermit {
                    sem: self.sem,
                    ctx_opt: Some(self.ctx),
                    count: self.count,
                    _not_send: PhantomData,
                }));
            }

            let cur_tk = self.ctx.current_task_key();
            let Ok(wk) = b.waiters.try_insert(SemWaiter {
                ctx: self.ctx,
                state: WaiterState::Waiting { needed: self.count },
                waiter_task: cur_tk,
                ext_waker: Some(cx.waker().clone()),
                prev_slot: NONE_U32,
                next_slot: NONE_U32,
            }) else {
                self.done = true;
                return Poll::Ready(Err(OsError::out_of_memory()));
            };

            Semaphore::push_waiter_locked(&mut b, wk);
            drop(b);
            self.waiter_key = Some(wk);
        }

        if let Some(dl) = self.deadline {
            self.timer_token = self.ctx.arm_deadline(
                dl.instant(),
                self.ctx.current_task_key(),
                cx.waker(),
                TimerClass::Task,
            );
        }

        self.ctx
            .set_current_wait_reason(WaitReason::semaphore(self.sem.id, self.count));
        Poll::Pending
    }

    fn check_deadline_expired(&mut self, dl: Deadline) -> bool {
        if let Some(tok) = self.timer_token
            && self.ctx.take_timer_fired(tok)
        {
            self.timer_token = None;
            return true;
        }

        dl.is_expired(self.ctx.now())
    }

    fn cancel_waiter_cleanly(&mut self) {
        if let Some(tok) = self.timer_token.take() {
            self.ctx.cancel_timer(tok);
        }

        let Some(wk) = self.waiter_key.take() else {
            return;
        };

        let mut refund = 0u32;
        let unlinked_head = {
            let mut b = self.sem.inner.borrow_mut();
            let was_head = Semaphore::unlink_waiter_locked(&mut b, wk);
            if let Some(removed) = b.waiters.remove(wk)
                && let WaiterState::Granted { permits } = removed.state
            {
                b.granted_pending = b.granted_pending.wrapping_sub(permits);
                refund = permits;
            }

            if let Some(ks) = b.keys_by_slot.get_mut(wk.index() as usize) {
                *ks = None;
            }

            was_head
        };

        if refund > 0 {
            self.sem.release_permits(refund);
        } else if unlinked_head {
            self.sem.drain_satisfiable_head();
        }
    }
}

impl Drop for SemaphoreAcquire<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.waiter_key.is_some() || self.timer_token.is_some() {
            self.cancel_waiter_cleanly();
        }
    }
}
