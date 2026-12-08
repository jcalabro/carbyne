#![forbid(unsafe_code)]

use core::cell::RefCell;
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use crate::{ShardCtx, WaitReason};
use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{SlotKey, SlotMap};

fn next_gate_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Error returned by [`Gate::enter`] once [`Gate::close`] has been initiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GateClosedError;

impl fmt::Display for GateClosedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("shutdown gate is closed")
    }
}

impl core::error::Error for GateClosedError {}

struct GateCloseWaiter<'a> {
    ctx: ShardCtx<'a>,
    waiter_task: Option<SlotKey>,
    ext_waker: Option<Waker>,
}

struct GateInner<'a> {
    holders: usize,
    closing: bool,
    waiters: SlotMap<'a, GateCloseWaiter<'a>>,
    fallback_waiter: Option<GateCloseWaiter<'a>>,
}

/// `!Send` Seastar-style structured shutdown barrier (`seastar::gate`).
///
/// Request handlers call [`Self::enter`] to obtain an RAII [`GateGuard`]. During service teardown,
/// [`Self::close`] atomically rejects new `enter()` calls and suspends until all in-flight guards drop.
#[derive(Clone, Copy)]
pub struct Gate<'a> {
    id: u64,
    inner: &'a RefCell<GateInner<'a>>,
    _not_send: PhantomData<*mut ()>,
}

impl fmt::Debug for Gate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.inner.borrow();
        f.debug_struct("Gate")
            .field("id", &self.id)
            .field("holders", &b.holders)
            .field("closing", &b.closing)
            .finish()
    }
}

impl<'a> Gate<'a> {
    /// Carves a `Gate` supporting up to `max_close_waiters` concurrent `close().await` callers.
    pub fn new_in(arena: &mut Arena<'a>, max_close_waiters: u32) -> Result<Self, AllocError> {
        Self::new_with_id_in(arena, next_gate_id(), max_close_waiters)
    }

    /// Carves a `Gate` with an explicit deterministic `id`.
    pub fn new_with_id_in(
        arena: &mut Arena<'a>,
        id: u64,
        max_close_waiters: u32,
    ) -> Result<Self, AllocError> {
        let cap = max_close_waiters.max(1);
        let waiters = SlotMap::new_in(arena, cap)?;
        let inner = arena.alloc_val(RefCell::new(GateInner {
            holders: 0,
            closing: false,
            waiters,
            fallback_waiter: None,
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
    pub fn holders(&self) -> usize {
        self.inner.borrow().holders
    }

    #[must_use]
    #[inline]
    pub fn is_closing(&self) -> bool {
        self.inner.borrow().closing
    }

    /// Enters the gate if open, returning an RAII [`GateGuard`] whose drop decrements active holders.
    #[inline]
    pub fn enter(self) -> Result<GateGuard<'a>, GateClosedError> {
        let mut b = self.inner.borrow_mut();
        if b.closing {
            return Err(GateClosedError);
        }

        b.holders = b.holders.wrapping_add(1);
        Ok(GateGuard {
            gate: self,
            active: true,
            _not_send: PhantomData,
        })
    }

    /// Marks the gate closing immediately (rejecting all future [`Self::enter`] calls) and returns
    /// a future that resolves once `holders() == 0`.
    #[inline]
    pub fn close(self, ctx: ShardCtx<'a>) -> GateCloseFuture<'a> {
        self.inner.borrow_mut().closing = true;
        GateCloseFuture {
            gate: self,
            ctx,
            waiter_key: None,
        }
    }

    fn notify_all_closed(&self) {
        let fb = self.inner.borrow_mut().fallback_waiter.take();
        if let Some(mut w) = fb {
            if let Some(tk) = w.waiter_task.take() {
                let _ = w.ctx.wake_task_key(tk);
            } else if let Some(ext) = w.ext_waker.take() {
                ext.wake();
            }
        }

        loop {
            let next_w = {
                let mut b = self.inner.borrow_mut();
                let next_k = b.waiters.iter().next().map(|(k, _)| k);
                let Some(k) = next_k else {
                    break;
                };

                b.waiters.remove(k)
            };

            if let Some(mut w) = next_w {
                if let Some(tk) = w.waiter_task.take() {
                    let _ = w.ctx.wake_task_key(tk);
                } else if let Some(ext) = w.ext_waker.take() {
                    ext.wake();
                }
            }
        }
    }
}

/// RAII guard keeping a [`Gate`] open until dropped.
#[derive(Debug)]
#[must_use = "dropping GateGuard immediately releases the gate hold"]
pub struct GateGuard<'a> {
    gate: Gate<'a>,
    active: bool,
    _not_send: PhantomData<*mut ()>,
}

impl Drop for GateGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.active {
            return;
        }

        self.active = false;
        let should_notify = {
            let mut b = self.gate.inner.borrow_mut();
            b.holders = b.holders.wrapping_sub(1);
            b.closing && b.holders == 0
        };

        if should_notify {
            self.gate.notify_all_closed();
        }
    }
}

/// Future returned by [`Gate::close`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct GateCloseFuture<'a> {
    gate: Gate<'a>,
    ctx: ShardCtx<'a>,
    waiter_key: Option<SlotKey>,
}

impl Future for GateCloseFuture<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut b = self.gate.inner.borrow_mut();
        b.closing = true;
        if b.holders == 0 {
            if let Some(wk) = self.waiter_key.take() {
                let _ = b.waiters.remove(wk);
            }

            return Poll::Ready(());
        }

        let cur_tk = self.ctx.current_task_key();
        if let Some(wk) = self.waiter_key
            && let Some(w) = b.waiters.get_mut(wk)
        {
            w.waiter_task = cur_tk;
            w.ext_waker = Some(cx.waker().clone());
            drop(b);
            self.ctx
                .set_current_wait_reason(WaitReason::gate(self.gate.id));
            return Poll::Pending;
        }

        if let Ok(wk) = b.waiters.try_insert(GateCloseWaiter {
            ctx: self.ctx,
            waiter_task: cur_tk,
            ext_waker: Some(cx.waker().clone()),
        }) {
            self.waiter_key = Some(wk);
        } else {
            b.fallback_waiter = Some(GateCloseWaiter {
                ctx: self.ctx,
                waiter_task: cur_tk,
                ext_waker: Some(cx.waker().clone()),
            });
        }

        drop(b);
        self.ctx
            .set_current_wait_reason(WaitReason::gate(self.gate.id));
        Poll::Pending
    }
}

impl Drop for GateCloseFuture<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(wk) = self.waiter_key.take() {
            let _ = self.gate.inner.borrow_mut().waiters.remove(wk);
        }
    }
}
