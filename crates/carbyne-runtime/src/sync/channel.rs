#![forbid(unsafe_code)]

use core::cell::RefCell;
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use crate::{ShardCtx, TimerClass, WaitReason};
use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{FullError, RingBuf, SlotKey, SlotMap};
use carbyne_sys::OsError;
use carbyne_time::{Deadline, TimerToken};

const NONE_U32: u32 = u32::MAX;

fn next_chan_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Error returned when an async [`LocalChannel::send`] fails, returning ownership of `T` intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelSendError<T> {
    Closed(T),
    TimedOut(T),
    WaiterCapExceeded(T),
}

impl<T> fmt::Display for ChannelSendError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed(_) => f.write_str("channel is closed"),
            Self::TimedOut(_) => f.write_str("channel send timed out"),
            Self::WaiterCapExceeded(_) => f.write_str("channel waiter capacity exceeded"),
        }
    }
}

impl<T: fmt::Debug> core::error::Error for ChannelSendError<T> {}

impl<T> ChannelSendError<T> {
    #[must_use]
    #[inline]
    pub fn into_inner(self) -> T {
        match self {
            Self::Closed(v) | Self::TimedOut(v) | Self::WaiterCapExceeded(v) => v,
        }
    }
}

struct WaiterQueue<'a> {
    head: Option<SlotKey>,
    tail: Option<SlotKey>,
    keys_by_slot: &'a mut [Option<SlotKey>],
    nodes: SlotMap<'a, ChanWaiter<'a>>,
}

struct ChanWaiter<'a> {
    ctx: ShardCtx<'a>,
    notified: bool,
    waiter_task: Option<SlotKey>,
    ext_waker: Option<Waker>,
    prev_slot: u32,
    next_slot: u32,
}

impl<'a> WaiterQueue<'a> {
    fn new_in(arena: &mut Arena<'a>, cap: u32) -> Result<Self, AllocError> {
        let keys_by_slot = arena.alloc_with(cap as usize, |_| None)?;
        let nodes = SlotMap::new_in(arena, cap)?;
        Ok(Self {
            head: None,
            tail: None,
            keys_by_slot,
            nodes,
        })
    }

    fn push(
        &mut self,
        ctx: ShardCtx<'a>,
        waiter_task: Option<SlotKey>,
        ext_waker: Waker,
    ) -> Option<SlotKey> {
        let key = self
            .nodes
            .try_insert(ChanWaiter {
                ctx,
                notified: false,
                waiter_task,
                ext_waker: Some(ext_waker),
                prev_slot: NONE_U32,
                next_slot: NONE_U32,
            })
            .ok()?;
        let slot_idx = key.index();
        if let Some(ks) = self.keys_by_slot.get_mut(slot_idx as usize) {
            *ks = Some(key);
        }

        if let Some(tk) = self.tail {
            if let Some(tn) = self.nodes.get_mut(tk) {
                tn.next_slot = slot_idx;
            }

            if let Some(cn) = self.nodes.get_mut(key) {
                cn.prev_slot = tk.index();
            }
        } else {
            self.head = Some(key);
        }

        self.tail = Some(key);
        Some(key)
    }

    fn unlink(&mut self, key: SlotKey) {
        let Some(node) = self.nodes.get_mut(key) else {
            return;
        };

        let was_head = self.head == Some(key);
        let was_tail = self.tail == Some(key);
        let prev_idx = node.prev_slot;
        let next_idx = node.next_slot;
        node.prev_slot = NONE_U32;
        node.next_slot = NONE_U32;
        if !was_head && prev_idx == NONE_U32 {
            return;
        }

        let prev_key = if prev_idx == NONE_U32 {
            None
        } else {
            self.keys_by_slot.get(prev_idx as usize).copied().flatten()
        };

        let next_key = if next_idx == NONE_U32 {
            None
        } else {
            self.keys_by_slot.get(next_idx as usize).copied().flatten()
        };

        if let Some(pk) = prev_key
            && let Some(pn) = self.nodes.get_mut(pk)
        {
            pn.next_slot = next_idx;
        }

        if let Some(nk) = next_key
            && let Some(nn) = self.nodes.get_mut(nk)
        {
            nn.prev_slot = prev_idx;
        }

        if was_head {
            self.head = next_key;
        }

        if was_tail {
            self.tail = prev_key;
        }
    }

    fn pop_notify_one(&mut self) -> Option<(ShardCtx<'a>, Option<SlotKey>, Option<Waker>)> {
        loop {
            let hk = self.head?;
            self.unlink(hk);
            if let Some(w) = self.nodes.get_mut(hk) {
                w.notified = true;
                return Some((w.ctx, w.waiter_task.take(), w.ext_waker.take()));
            }
        }
    }
}

struct ChanInner<'a, T> {
    ring: RingBuf<'a, T>,
    closed: bool,
    send_waiters: WaiterQueue<'a>,
    recv_waiters: WaiterQueue<'a>,
}

/// `!Send` bounded shard-local async FIFO channel backed by `RingBuf<'a, T>` (`0` heap allocations).
///
/// Supports single and batch operations, `Option<Deadline>` timeouts, cooperative poll-budget
/// enforcement (`64` ops/poll), and cancel-safe wakeup forwarding on waiter drop.
pub struct LocalChannel<'a, T> {
    id: u64,
    inner: &'a RefCell<ChanInner<'a, T>>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Clone for LocalChannel<'_, T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for LocalChannel<'_, T> {}

impl<T> fmt::Debug for LocalChannel<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.inner.borrow();
        f.debug_struct("LocalChannel")
            .field("id", &self.id)
            .field("len", &b.ring.len())
            .field("capacity", &b.ring.capacity())
            .field("closed", &b.closed)
            .finish()
    }
}

impl<'a, T: 'a> LocalChannel<'a, T> {
    /// Carves a bounded `LocalChannel<T>` (`ring_capacity` rounded up to a power of two) with up to
    /// `max_waiters` queued senders and `max_waiters` queued receivers.
    pub fn new_in(
        arena: &mut Arena<'a>,
        ring_capacity: usize,
        max_waiters: u32,
    ) -> Result<Self, AllocError> {
        Self::new_with_id_in(arena, next_chan_id(), ring_capacity, max_waiters)
    }

    /// Carves a bounded `LocalChannel<T>` with an explicit deterministic `id`.
    pub fn new_with_id_in(
        arena: &mut Arena<'a>,
        id: u64,
        ring_capacity: usize,
        max_waiters: u32,
    ) -> Result<Self, AllocError> {
        let ring_cap = ring_capacity
            .max(1)
            .checked_next_power_of_two()
            .ok_or(AllocError::LayoutOverflow)?;
        let w_cap = max_waiters.max(1);

        {
            let mut probe = arena.checkpoint();
            let _ = RingBuf::<T>::new_in(&mut probe, ring_cap)?;
            let _ = WaiterQueue::new_in(&mut probe, w_cap)?;
            let _ = WaiterQueue::new_in(&mut probe, w_cap)?;
        }

        let ring = RingBuf::new_in(arena, ring_cap)?;
        let send_waiters = WaiterQueue::new_in(arena, w_cap)?;
        let recv_waiters = WaiterQueue::new_in(arena, w_cap)?;

        let inner = arena.alloc_val(RefCell::new(ChanInner {
            ring,
            closed: false,
            send_waiters,
            recv_waiters,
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
    pub fn capacity(&self) -> usize {
        self.inner.borrow().ring.capacity()
    }

    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.borrow().ring.len()
    }

    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.borrow().ring.is_empty()
    }

    #[must_use]
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.inner.borrow().closed
    }

    /// Non-blocking send; wakes one waiting receiver if pushed.
    pub fn try_send(&self, item: T) -> Result<(), FullError<T>> {
        let wake_rx = {
            let mut b = self.inner.borrow_mut();
            if b.closed {
                return Err(FullError(item));
            }

            b.ring.try_push(item)?;
            b.recv_waiters.pop_notify_one()
        };

        Self::fire_wake(wake_rx);
        Ok(())
    }

    /// Batch non-blocking send consuming `Some(item)` slots in `items` until the ring fills or `items`
    /// ends, waking up to `n` waiting receivers and returning the count pushed.
    pub fn try_send_batch(&self, items: &mut [Option<T>]) -> usize {
        let pushed = {
            let mut b = self.inner.borrow_mut();
            if b.closed {
                return 0;
            }

            let mut count = 0usize;
            for slot in items.iter_mut() {
                if b.ring.is_full() {
                    break;
                }

                if let Some(val) = slot.take() {
                    if let Err(FullError(unpushed)) = b.ring.try_push(val) {
                        *slot = Some(unpushed);
                        break;
                    }

                    count = count.wrapping_add(1);
                }
            }

            count
        };

        for _ in 0..pushed {
            let wake_rx = self.inner.borrow_mut().recv_waiters.pop_notify_one();
            if wake_rx.is_none() {
                break;
            }

            Self::fire_wake(wake_rx);
        }

        pushed
    }

    /// Non-blocking receive; wakes one waiting sender if popped.
    #[must_use]
    pub fn try_recv(&self) -> Option<T> {
        let (val_opt, wake_tx) = {
            let mut b = self.inner.borrow_mut();
            let v = b.ring.pop();
            let w = if v.is_some() {
                b.send_waiters.pop_notify_one()
            } else {
                None
            };

            (v, w)
        };

        Self::fire_wake(wake_tx);
        val_opt
    }

    /// Batch non-blocking receive into `dst`, waking up to `n` waiting senders.
    pub fn try_recv_batch<'b>(&self, dst: &'b mut [MaybeUninit<T>]) -> &'b mut [T] {
        let out = {
            let mut b = self.inner.borrow_mut();
            b.ring.dequeue_uninit(dst)
        };

        let n = out.len();
        for _ in 0..n {
            let wake_tx = self.inner.borrow_mut().send_waiters.pop_notify_one();
            if wake_tx.is_none() {
                break;
            }

            Self::fire_wake(wake_tx);
        }

        out
    }

    /// Closes the channel and wakes all waiting senders and receivers.
    pub fn close(&self) {
        self.inner.borrow_mut().closed = true;
        loop {
            let w = self.inner.borrow_mut().send_waiters.pop_notify_one();
            if w.is_none() {
                break;
            }

            Self::fire_wake(w);
        }

        loop {
            let w = self.inner.borrow_mut().recv_waiters.pop_notify_one();
            if w.is_none() {
                break;
            }

            Self::fire_wake(w);
        }
    }

    /// Sends `item` bounded by `deadline`, enforcing the shard's 64-op cooperative poll budget.
    #[inline]
    pub const fn send(
        self,
        ctx: ShardCtx<'a>,
        item: T,
        deadline: Option<Deadline>,
    ) -> ChannelSendFuture<'a, T> {
        ChannelSendFuture {
            chan: self,
            ctx,
            item: Some(item),
            deadline,
            waiter_key: None,
            timer_token: None,
        }
    }

    /// Receives one item bounded by `deadline` (`Ok(None)` once closed and empty).
    #[inline]
    pub const fn recv(
        self,
        ctx: ShardCtx<'a>,
        deadline: Option<Deadline>,
    ) -> ChannelRecvFuture<'a, T> {
        ChannelRecvFuture {
            chan: self,
            ctx,
            deadline,
            waiter_key: None,
            timer_token: None,
            done: false,
        }
    }

    #[inline]
    fn fire_wake(w: Option<(ShardCtx<'a>, Option<SlotKey>, Option<Waker>)>) {
        if let Some((ctx, tk_opt, ext_opt)) = w {
            if let Some(tk) = tk_opt {
                let _ = ctx.wake_task_key(tk);
            } else if let Some(ext) = ext_opt {
                ext.wake();
            }
        }
    }
}

/// Cancel-safe future returned by [`LocalChannel::send`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct ChannelSendFuture<'a, T> {
    chan: LocalChannel<'a, T>,
    ctx: ShardCtx<'a>,
    item: Option<T>,
    deadline: Option<Deadline>,
    waiter_key: Option<SlotKey>,
    timer_token: Option<TimerToken>,
}

impl<T> Unpin for ChannelSendFuture<'_, T> {}

impl<'a, T: 'a> Future for ChannelSendFuture<'a, T> {
    type Output = Result<(), ChannelSendError<T>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let cur_tk = this.ctx.current_task_key();

        // Check `closed` first.
        if this.chan.is_closed() {
            this.cleanup_waiter(false);
            let Some(val) = this.item.take() else {
                carbyne_sys::exit(134);
            };

            return Poll::Ready(Err(ChannelSendError::Closed(val)));
        }

        // Try pushing if space is available, FIFO order allows, AND cooperative budget allows!
        let can_try_push = {
            let b = this.chan.inner.borrow();
            let is_notified = this
                .waiter_key
                .is_some_and(|wk| b.send_waiters.nodes.get(wk).is_some_and(|w| w.notified));
            !b.ring.is_full() && (is_notified || b.send_waiters.head.is_none())
        };

        if can_try_push {
            if !this.ctx.consume_coop_budget() {
                if !this.ctx.schedule_current_task_yield() {
                    cx.waker().wake_by_ref();
                }

                return Poll::Pending;
            }

            this.cleanup_waiter(false);
            let Some(val) = this.item.take() else {
                carbyne_sys::exit(134);
            };

            let wake_rx = {
                let mut b = this.chan.inner.borrow_mut();
                let _ = b.ring.try_push(val);
                b.recv_waiters.pop_notify_one()
            };

            LocalChannel::<T>::fire_wake(wake_rx);
            return Poll::Ready(Ok(()));
        }

        // Check deadline expiry before suspending.
        if let Some(dl) = this.deadline
            && check_timer_or_deadline(this.ctx, &mut this.timer_token, dl)
        {
            this.cleanup_waiter(true);
            let Some(val) = this.item.take() else {
                carbyne_sys::exit(134);
            };

            return Poll::Ready(Err(ChannelSendError::TimedOut(val)));
        }

        if !this.park_send_waiter(cur_tk, cx) {
            if let Some(tok) = this.timer_token.take() {
                this.ctx.cancel_timer(tok);
            }

            let Some(val) = this.item.take() else {
                carbyne_sys::exit(134);
            };

            return Poll::Ready(Err(ChannelSendError::WaiterCapExceeded(val)));
        }

        arm_or_update_deadline(this.ctx, &mut this.timer_token, this.deadline, cur_tk, cx);
        this.ctx
            .set_current_wait_reason(WaitReason::channel_send(this.chan.id));
        Poll::Pending
    }
}

impl<T> ChannelSendFuture<'_, T> {
    fn park_send_waiter(&mut self, cur_tk: Option<SlotKey>, cx: &Context<'_>) -> bool {
        let mut b = self.chan.inner.borrow_mut();
        let need_insert = if let Some(wk) = self.waiter_key {
            if let Some(w) = b.send_waiters.nodes.get_mut(wk) {
                if w.notified {
                    let _ = b.send_waiters.nodes.remove(wk);
                    if let Some(ks) = b.send_waiters.keys_by_slot.get_mut(wk.index() as usize) {
                        *ks = None;
                    }

                    self.waiter_key = None;
                    true
                } else {
                    w.waiter_task = cur_tk;
                    w.ext_waker = Some(cx.waker().clone());
                    false
                }
            } else {
                self.waiter_key = None;
                true
            }
        } else {
            true
        };

        if need_insert {
            let Some(wk) = b.send_waiters.push(self.ctx, cur_tk, cx.waker().clone()) else {
                return false;
            };

            self.waiter_key = Some(wk);
        }

        true
    }

    fn cleanup_waiter(&mut self, forward_notify: bool) {
        if let Some(tok) = self.timer_token.take() {
            self.ctx.cancel_timer(tok);
        }

        let Some(wk) = self.waiter_key.take() else {
            return;
        };

        let next_w = {
            let mut b = self.chan.inner.borrow_mut();
            b.send_waiters.unlink(wk);
            let was_notified = b.send_waiters.nodes.remove(wk).is_some_and(|w| w.notified);
            if let Some(ks) = b.send_waiters.keys_by_slot.get_mut(wk.index() as usize) {
                *ks = None;
            }

            if forward_notify && was_notified && !b.ring.is_full() {
                b.send_waiters.pop_notify_one()
            } else {
                None
            }
        };

        if let Some((ctx, tk_opt, ext_opt)) = next_w {
            if let Some(tk) = tk_opt {
                let _ = ctx.wake_task_key(tk);
            } else if let Some(ext) = ext_opt {
                ext.wake();
            }
        }
    }
}

impl<T> Drop for ChannelSendFuture<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if self.waiter_key.is_some() || self.timer_token.is_some() {
            self.cleanup_waiter(true);
        }
    }
}

/// Cancel-safe future returned by [`LocalChannel::recv`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct ChannelRecvFuture<'a, T> {
    chan: LocalChannel<'a, T>,
    ctx: ShardCtx<'a>,
    deadline: Option<Deadline>,
    waiter_key: Option<SlotKey>,
    timer_token: Option<TimerToken>,
    done: bool,
}

impl<'a, T: 'a> Future for ChannelRecvFuture<'a, T> {
    type Output = Result<Option<T>, OsError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Ok(None));
        }

        let cur_tk = self.ctx.current_task_key();

        let can_pop = {
            let b = self.chan.inner.borrow();
            let is_notified = self
                .waiter_key
                .is_some_and(|wk| b.recv_waiters.nodes.get(wk).is_some_and(|w| w.notified));
            !b.ring.is_empty() && (is_notified || b.recv_waiters.head.is_none())
        };

        if can_pop {
            if !self.ctx.consume_coop_budget() {
                if !self.ctx.schedule_current_task_yield() {
                    cx.waker().wake_by_ref();
                }

                return Poll::Pending;
            }

            self.cleanup_waiter(false);
            let (val_opt, wake_tx) = {
                let mut b = self.chan.inner.borrow_mut();
                let v = b.ring.pop();
                let w = if v.is_some() {
                    b.send_waiters.pop_notify_one()
                } else {
                    None
                };

                (v, w)
            };

            LocalChannel::<T>::fire_wake(wake_tx);
            if let Some(v) = val_opt {
                self.done = true;
                return Poll::Ready(Ok(Some(v)));
            }
        }

        if self.chan.is_closed() && self.chan.is_empty() {
            self.cleanup_waiter(false);
            self.done = true;
            return Poll::Ready(Ok(None));
        }

        let ctx = self.ctx;
        let deadline = self.deadline;
        if let Some(dl) = deadline
            && check_timer_or_deadline(ctx, &mut self.timer_token, dl)
        {
            self.cleanup_waiter(true);
            self.done = true;
            return Poll::Ready(Err(OsError::timed_out()));
        }

        if !self.park_recv_waiter(cur_tk, cx) {
            self.done = true;
            return Poll::Ready(Err(OsError::out_of_memory()));
        }

        arm_or_update_deadline(ctx, &mut self.timer_token, deadline, cur_tk, cx);
        self.ctx
            .set_current_wait_reason(WaitReason::channel_recv(self.chan.id));
        Poll::Pending
    }
}

fn check_timer_or_deadline(
    ctx: ShardCtx<'_>,
    timer_token: &mut Option<TimerToken>,
    dl: Deadline,
) -> bool {
    if let Some(tok) = *timer_token
        && ctx.take_timer_fired(tok)
    {
        *timer_token = None;
        return true;
    }

    dl.is_expired(ctx.now())
}

fn arm_or_update_deadline(
    ctx: ShardCtx<'_>,
    timer_token: &mut Option<TimerToken>,
    deadline: Option<Deadline>,
    cur_tk: Option<SlotKey>,
    cx: &Context<'_>,
) {
    if let Some(dl) = deadline {
        if let Some(tok) = *timer_token {
            ctx.update_timer_waiter(tok, cur_tk, cx.waker());
        } else {
            *timer_token = ctx.arm_deadline(dl.instant(), cur_tk, cx.waker(), TimerClass::Task);
        }
    }
}

impl<T> ChannelRecvFuture<'_, T> {
    fn park_recv_waiter(&mut self, cur_tk: Option<SlotKey>, cx: &Context<'_>) -> bool {
        let mut b = self.chan.inner.borrow_mut();
        let need_insert = if let Some(wk) = self.waiter_key {
            if let Some(w) = b.recv_waiters.nodes.get_mut(wk) {
                if w.notified {
                    let _ = b.recv_waiters.nodes.remove(wk);
                    if let Some(ks) = b.recv_waiters.keys_by_slot.get_mut(wk.index() as usize) {
                        *ks = None;
                    }

                    this_clear_key(&mut self.waiter_key);
                    true
                } else {
                    w.waiter_task = cur_tk;
                    w.ext_waker = Some(cx.waker().clone());
                    false
                }
            } else {
                this_clear_key(&mut self.waiter_key);
                true
            }
        } else {
            true
        };

        if need_insert {
            let Some(wk) = b.recv_waiters.push(self.ctx, cur_tk, cx.waker().clone()) else {
                return false;
            };

            self.waiter_key = Some(wk);
        }

        true
    }
}

const fn this_clear_key(slot: &mut Option<SlotKey>) {
    *slot = None;
}

impl<T> ChannelRecvFuture<'_, T> {
    fn cleanup_waiter(&mut self, forward_notify: bool) {
        if let Some(tok) = self.timer_token.take() {
            self.ctx.cancel_timer(tok);
        }

        let Some(wk) = self.waiter_key.take() else {
            return;
        };

        let next_w = {
            let mut b = self.chan.inner.borrow_mut();
            b.recv_waiters.unlink(wk);
            let was_notified = b.recv_waiters.nodes.remove(wk).is_some_and(|w| w.notified);
            if let Some(ks) = b.recv_waiters.keys_by_slot.get_mut(wk.index() as usize) {
                *ks = None;
            }

            if forward_notify && was_notified && !b.ring.is_empty() {
                b.recv_waiters.pop_notify_one()
            } else {
                None
            }
        };

        if let Some((ctx, tk_opt, ext_opt)) = next_w {
            if let Some(tk) = tk_opt {
                let _ = ctx.wake_task_key(tk);
            } else if let Some(ext) = ext_opt {
                ext.wake();
            }
        }
    }
}

impl<T> Drop for ChannelRecvFuture<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if self.waiter_key.is_some() || self.timer_token.is_some() {
            self.cleanup_waiter(true);
        }
    }
}
