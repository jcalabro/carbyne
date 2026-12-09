#![forbid(unsafe_code)]

use core::cell::{RefCell, RefMut};
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use crate::{ShardCtx, TaskId, TimerClass, WaitReason};
use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{SlotKey, SlotMap};
use carbyne_sys::OsError;
use carbyne_time::{Deadline, TimerToken};

const NONE_U32: u32 = u32::MAX;

fn next_mutex_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MutexWaiterState {
    Waiting,
    Granted,
}

struct MutexWaiter<'a> {
    ctx: ShardCtx<'a>,
    state: MutexWaiterState,
    waiter_task: Option<SlotKey>,
    ext_waker: Option<Waker>,
    prev_slot: u32,
    next_slot: u32,
}

struct MutexMeta<'a> {
    locked: bool,
    owner_task_raw: u64,
    head: Option<SlotKey>,
    tail: Option<SlotKey>,
    keys_by_slot: &'a mut [Option<SlotKey>],
    waiters: SlotMap<'a, MutexWaiter<'a>>,
}

/// `!Send` shard-local FIFO async mutex (`0` atomics on lock/unlock, deadlock-graph owner tracking).
///
/// Tracks `owner_task_raw` for `SimEngine`'s wait-graph cycle detector and preserves lock handoff
/// invariants across cancelled/timed-out `Granted` waiters.
pub struct LocalMutex<'a, T> {
    id: u64,
    meta: &'a RefCell<MutexMeta<'a>>,
    data: &'a RefCell<T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Clone for LocalMutex<'_, T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for LocalMutex<'_, T> {}

impl<T> fmt::Debug for LocalMutex<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.meta.borrow();
        f.debug_struct("LocalMutex")
            .field("id", &self.id)
            .field("locked", &m.locked)
            .field("owner_task_raw", &m.owner_task_raw)
            .field("waiters", &m.waiters.len())
            .finish()
    }
}

impl<'a, T: 'a> LocalMutex<'a, T> {
    /// Carves a `LocalMutex<T>` protecting `value` with up to `max_waiters` queued tasks.
    pub fn new_in(arena: &mut Arena<'a>, value: T, max_waiters: u32) -> Result<Self, AllocError> {
        Self::new_with_id_in(arena, next_mutex_id(), value, max_waiters)
    }

    /// Carves a `LocalMutex<T>` with an explicit deterministic `id`.
    pub fn new_with_id_in(
        arena: &mut Arena<'a>,
        id: u64,
        value: T,
        max_waiters: u32,
    ) -> Result<Self, AllocError> {
        let cap = max_waiters.max(1);
        {
            let mut probe = arena.checkpoint();
            let _ = probe.alloc_with(cap as usize, |_| None::<SlotKey>)?;
            let _ = SlotMap::<MutexWaiter<'a>>::new_in(&mut probe, cap)?;
            let _ = probe.alloc_uninit::<RefCell<MutexMeta<'a>>>(1)?;
            let _ = probe.alloc_uninit::<RefCell<T>>(1)?;
        }

        let keys_by_slot = arena.alloc_with(cap as usize, |_| None)?;
        let waiters = SlotMap::new_in(arena, cap)?;
        let meta = arena.alloc_val(RefCell::new(MutexMeta {
            locked: false,
            owner_task_raw: 0,
            head: None,
            tail: None,
            keys_by_slot,
            waiters,
        }))?;

        let data = arena.alloc_val(RefCell::new(value))?;

        Ok(Self {
            id,
            meta,
            data,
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
    pub fn is_locked(&self) -> bool {
        self.meta.borrow().locked
    }

    #[must_use]
    #[inline]
    pub fn owner_task(&self) -> Option<TaskId> {
        TaskId::from_u64(self.meta.borrow().owner_task_raw)
    }

    /// Attempts immediate non-blocking lock acquisition if unlocked and no waiters are queued.
    #[must_use]
    pub fn try_lock(self) -> Option<LocalMutexGuard<'a, T>> {
        let mut m = self.meta.borrow_mut();
        if m.locked || m.head.is_some() {
            return None;
        }

        let guard = self.data.try_borrow_mut().ok()?;
        m.locked = true;
        m.owner_task_raw = 0;

        Some(LocalMutexGuard {
            guard,
            _unlock: UnlockOnDrop { mutex: self },
            _not_send: PhantomData,
        })
    }

    /// Acquires the mutex in strict FIFO order bounded by `deadline`.
    #[inline]
    pub const fn lock(
        self,
        ctx: ShardCtx<'a>,
        deadline: Option<Deadline>,
    ) -> LocalMutexLock<'a, T> {
        LocalMutexLock {
            mutex: self,
            ctx,
            deadline,
            waiter_key: None,
            timer_token: None,
            done: false,
        }
    }

    fn unlock_or_pass(&self) {
        let next_wake = {
            let mut m = self.meta.borrow_mut();
            loop {
                let Some(hk) = m.head else {
                    m.locked = false;
                    m.owner_task_raw = 0;
                    return;
                };

                Self::unlink_locked(&mut m, hk);
                if let Some(w) = m.waiters.get_mut(hk) {
                    w.state = MutexWaiterState::Granted;
                    let w_ctx = w.ctx;
                    let w_tk = w.waiter_task.take();
                    let w_ext = w.ext_waker.take();
                    let new_owner = w_tk.map_or(0, SlotKey::to_u64);
                    m.locked = true;
                    m.owner_task_raw = new_owner;
                    break (w_ctx, w_tk, w_ext);
                }
            }
        };

        if let Some(tk) = next_wake.1 {
            let _ = next_wake.0.wake_task_key(tk);
        } else if let Some(ext) = next_wake.2 {
            ext.wake();
        }
    }

    fn push_waiter_locked(m: &mut MutexMeta<'a>, key: SlotKey) {
        let slot_idx = key.index();
        if let Some(ks) = m.keys_by_slot.get_mut(slot_idx as usize) {
            *ks = Some(key);
        }

        if let Some(tk) = m.tail {
            if let Some(t_node) = m.waiters.get_mut(tk) {
                t_node.next_slot = slot_idx;
            }

            if let Some(cur) = m.waiters.get_mut(key) {
                cur.prev_slot = tk.index();
                cur.next_slot = NONE_U32;
            }
        } else {
            if let Some(cur) = m.waiters.get_mut(key) {
                cur.prev_slot = NONE_U32;
                cur.next_slot = NONE_U32;
            }

            m.head = Some(key);
        }

        m.tail = Some(key);
    }

    fn unlink_locked(m: &mut MutexMeta<'a>, key: SlotKey) {
        let Some(node) = m.waiters.get_mut(key) else {
            return;
        };

        let was_head = m.head == Some(key);
        let was_tail = m.tail == Some(key);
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
            m.keys_by_slot.get(prev_idx as usize).copied().flatten()
        };

        let next_key = if next_idx == NONE_U32 {
            None
        } else {
            m.keys_by_slot.get(next_idx as usize).copied().flatten()
        };

        if let Some(pk) = prev_key
            && let Some(pn) = m.waiters.get_mut(pk)
        {
            pn.next_slot = next_idx;
        }

        if let Some(nk) = next_key
            && let Some(nn) = m.waiters.get_mut(nk)
        {
            nn.prev_slot = prev_idx;
        }

        if was_head {
            m.head = next_key;
        }

        if was_tail {
            m.tail = prev_key;
        }
    }
}

struct UnlockOnDrop<'a, T> {
    mutex: LocalMutex<'a, T>,
}

impl<T> Drop for UnlockOnDrop<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.mutex.unlock_or_pass();
    }
}

/// RAII guard providing exclusive `&mut T` access to a [`LocalMutex`].
///
/// Field drop order guarantees `guard` releases the `RefCell` borrow before `_unlock` hands off the lock.
pub struct LocalMutexGuard<'a, T> {
    guard: RefMut<'a, T>,
    _unlock: UnlockOnDrop<'a, T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T: fmt::Debug> fmt::Debug for LocalMutexGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LocalMutexGuard").field(&**self).finish()
    }
}

impl<T> Deref for LocalMutexGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for LocalMutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

/// Cancel-safe, deadline-aware future returned by [`LocalMutex::lock`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct LocalMutexLock<'a, T> {
    mutex: LocalMutex<'a, T>,
    ctx: ShardCtx<'a>,
    deadline: Option<Deadline>,
    waiter_key: Option<SlotKey>,
    timer_token: Option<TimerToken>,
    done: bool,
}

impl<'a, T: 'a> Future for LocalMutexLock<'a, T> {
    type Output = Result<LocalMutexGuard<'a, T>, OsError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Err(OsError::invalid_input()));
        }

        let cur_tk = self.ctx.current_task_key();
        let cur_raw = cur_tk.map_or(0, SlotKey::to_u64);

        if let Some(wk) = self.waiter_key
            && let Some(res) = self.poll_queued(wk, cur_tk, cur_raw, cx)
        {
            return res;
        }

        self.poll_initial(cur_tk, cur_raw, cx)
    }
}

impl<'a, T: 'a> LocalMutexLock<'a, T> {
    fn poll_queued(
        &mut self,
        wk: SlotKey,
        cur_tk: Option<SlotKey>,
        cur_raw: u64,
        cx: &Context<'_>,
    ) -> Option<Poll<Result<LocalMutexGuard<'a, T>, OsError>>> {
        let state_and_owner = {
            let m = self.mutex.meta.borrow();
            (m.waiters.get(wk).map(|w| w.state), m.owner_task_raw)
        };

        match state_and_owner.0 {
            Some(MutexWaiterState::Granted) => {
                {
                    let mut m = self.mutex.meta.borrow_mut();
                    let _ = m.waiters.remove(wk);
                    if let Some(ks) = m.keys_by_slot.get_mut(wk.index() as usize) {
                        *ks = None;
                    }

                    m.owner_task_raw = cur_raw;
                }

                self.waiter_key = None;
                self.done = true;
                if let Some(tok) = self.timer_token.take() {
                    self.ctx.cancel_timer(tok);
                }

                let _ = self.ctx.consume_coop_budget();
                let Ok(guard) = self.mutex.data.try_borrow_mut() else {
                    self.mutex.unlock_or_pass();
                    return Some(Poll::Ready(Err(OsError::busy())));
                };

                Some(Poll::Ready(Ok(LocalMutexGuard {
                    guard,
                    _unlock: UnlockOnDrop { mutex: self.mutex },
                    _not_send: PhantomData,
                })))
            }
            Some(MutexWaiterState::Waiting) => {
                if let Some(dl) = self.deadline {
                    let expired = if let Some(tok) = self.timer_token
                        && self.ctx.take_timer_fired(tok)
                    {
                        self.timer_token = None;
                        true
                    } else {
                        dl.is_expired(self.ctx.now())
                    };

                    if expired {
                        self.cancel_waiter();
                        self.done = true;
                        return Some(Poll::Ready(Err(OsError::timed_out())));
                    }

                    if let Some(tok) = self.timer_token {
                        self.ctx.update_timer_waiter(tok, cur_tk, cx.waker());
                    } else {
                        self.timer_token = self.ctx.arm_deadline(
                            dl.instant(),
                            cur_tk,
                            cx.waker(),
                            TimerClass::Task,
                        );
                    }
                }

                if let Some(w) = self.mutex.meta.borrow_mut().waiters.get_mut(wk) {
                    w.waiter_task = cur_tk;
                    w.ext_waker = Some(cx.waker().clone());
                }

                self.ctx
                    .set_current_wait_reason(WaitReason::mutex(self.mutex.id, state_and_owner.1));
                Some(Poll::Pending)
            }
            None => {
                self.waiter_key = None;
                None
            }
        }
    }

    fn poll_initial(
        &mut self,
        cur_tk: Option<SlotKey>,
        cur_raw: u64,
        cx: &Context<'_>,
    ) -> Poll<Result<LocalMutexGuard<'a, T>, OsError>> {
        let owner_raw = {
            let mut m = self.mutex.meta.borrow_mut();
            if let Some(dl) = self.deadline
                && dl.is_expired(self.ctx.now())
            {
                self.done = true;
                return Poll::Ready(Err(OsError::timed_out()));
            }

            if !m.locked && m.head.is_none() {
                if !self.ctx.consume_coop_budget() {
                    if !self.ctx.schedule_current_task_yield() {
                        cx.waker().wake_by_ref();
                    }

                    return Poll::Pending;
                }

                let Ok(guard) = self.mutex.data.try_borrow_mut() else {
                    self.done = true;
                    return Poll::Ready(Err(OsError::busy()));
                };

                m.locked = true;
                m.owner_task_raw = cur_raw;
                self.done = true;

                return Poll::Ready(Ok(LocalMutexGuard {
                    guard,
                    _unlock: UnlockOnDrop { mutex: self.mutex },
                    _not_send: PhantomData,
                }));
            }

            let Ok(wk) = m.waiters.try_insert(MutexWaiter {
                ctx: self.ctx,
                state: MutexWaiterState::Waiting,
                waiter_task: cur_tk,
                ext_waker: Some(cx.waker().clone()),
                prev_slot: NONE_U32,
                next_slot: NONE_U32,
            }) else {
                self.done = true;
                return Poll::Ready(Err(OsError::out_of_memory()));
            };

            LocalMutex::<T>::push_waiter_locked(&mut m, wk);
            self.waiter_key = Some(wk);
            m.owner_task_raw
        };

        if let Some(dl) = self.deadline {
            self.timer_token =
                self.ctx
                    .arm_deadline(dl.instant(), cur_tk, cx.waker(), TimerClass::Task);
        }

        self.ctx
            .set_current_wait_reason(WaitReason::mutex(self.mutex.id, owner_raw));
        Poll::Pending
    }
}

impl<T> LocalMutexLock<'_, T> {
    fn cancel_waiter(&mut self) {
        if let Some(tok) = self.timer_token.take() {
            self.ctx.cancel_timer(tok);
        }

        let Some(wk) = self.waiter_key.take() else {
            return;
        };

        let pass_lock = {
            let mut m = self.mutex.meta.borrow_mut();
            LocalMutex::<T>::unlink_locked(&mut m, wk);
            let was_granted = m
                .waiters
                .remove(wk)
                .is_some_and(|w| w.state == MutexWaiterState::Granted);
            if let Some(ks) = m.keys_by_slot.get_mut(wk.index() as usize) {
                *ks = None;
            }

            was_granted
        };

        if pass_lock {
            self.mutex.unlock_or_pass();
        }
    }
}

impl<T> Drop for LocalMutexLock<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if self.waiter_key.is_some() || self.timer_token.is_some() {
            self.cancel_waiter();
        }
    }
}
