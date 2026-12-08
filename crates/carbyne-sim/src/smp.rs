#![forbid(unsafe_code)]

use core::cell::Cell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{FullError, SlotKey};
use carbyne_io::ShardId;
use carbyne_runtime::{ShardCtx, WaitReason};

/// Hook notified by [`super::cluster::SimEngine::crash_node`] so attached SPSC meshes wipe
/// in-flight messages and parked waiters on power-cord-pull crashes (`H1`).
pub trait SimCrashListener {
    fn on_node_crash(&self, node_id: u16);
}

const MAX_CHAN_WAITERS: usize = 16;

struct WaiterQueue<'a> {
    items: [Option<(ShardCtx<'a>, SlotKey)>; MAX_CHAN_WAITERS],
    len: usize,
}

impl<'a> WaiterQueue<'a> {
    const fn new() -> Self {
        Self {
            items: [None; MAX_CHAN_WAITERS],
            len: 0,
        }
    }

    fn push_unique(&mut self, ctx: ShardCtx<'a>, key: SlotKey) {
        for slot in self.items.iter_mut().take(self.len) {
            if slot.is_some_and(|(_, k)| k == key) {
                *slot = Some((ctx, key));
                return;
            }
        }

        if let Some(dst) = self.items.get_mut(self.len) {
            *dst = Some((ctx, key));
            self.len += 1;
        }
    }

    fn pop_front(&mut self) -> Option<(ShardCtx<'a>, SlotKey)> {
        if self.len == 0 {
            return None;
        }

        let first = self.items.first().copied().flatten();
        for i in 1..self.len {
            if let Some(val) = self.items.get(i).copied()
                && let Some(dst) = self.items.get_mut(i - 1)
            {
                *dst = val;
            }
        }

        self.len -= 1;
        if let Some(last) = self.items.get_mut(self.len) {
            *last = None;
        }

        first
    }

    fn remove_key(&mut self, key: SlotKey) {
        let mut pos = None;
        for (i, slot) in self.items.iter().take(self.len).enumerate() {
            if slot.is_some_and(|(_, k)| k == key) {
                pos = Some(i);
                break;
            }
        }

        if let Some(idx) = pos {
            for i in (idx + 1)..self.len {
                if let Some(val) = self.items.get(i).copied()
                    && let Some(dst) = self.items.get_mut(i - 1)
                {
                    *dst = val;
                }
            }

            self.len -= 1;
            if let Some(last) = self.items.get_mut(self.len) {
                *last = None;
            }
        }
    }

    fn clear(&mut self) {
        self.items.fill(None);
        self.len = 0;
    }
}

/// Event emitted when a cross-shard SPSC message finishes traversing the simulated interconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmpDelivery {
    pub node_id: u16,
    pub src_shard: u16,
    pub dst_shard: u16,
    pub msg_slot: u32,
}

struct SpscSlot<T> {
    value: Option<T>,
    next: u32,
}

const NONE_SLOT: u32 = u32::MAX;

/// Multi-node × multi-shard simulated SPSC interconnect (`carbyne::sim::SimSmp`).
///
/// Mirrors hardware `SmpMesh` semantics (`!Sync` single-threaded simulation interior mutability
/// via bounded SPSC queues) while allowing `SimCluster` to inject `40 ns..250 µs` core-to-core
/// delivery skew and wipe intra-node rings on `crash_node(node_id)`.
pub struct SimSmp<'a, T> {
    num_nodes: u16,
    shards_per_node: u16,
    inner: Cell<Option<SimSmpInner<'a, T>>>,
    pending_deliveries: Cell<Option<&'a mut PendingDeliveryRing>>,
}

struct PendingDeliveryRing {
    items: [SmpDelivery; 1024],
    head: usize,
    len: usize,
    woken_senders: [(u16, u16); 256],
    woken_len: usize,
}

impl PendingDeliveryRing {
    const fn new() -> Self {
        Self {
            items: [SmpDelivery {
                node_id: 0,
                src_shard: 0,
                dst_shard: 0,
                msg_slot: 0,
            }; 1024],
            head: 0,
            len: 0,
            woken_senders: [(0, 0); 256],
            woken_len: 0,
        }
    }

    fn push_woken_sender(&mut self, node_id: u16, shard_id: u16) {
        if self
            .woken_senders
            .get(..self.woken_len)
            .is_some_and(|s| s.contains(&(node_id, shard_id)))
        {
            return;
        }

        if let Some(slot) = self.woken_senders.get_mut(self.woken_len) {
            *slot = (node_id, shard_id);
            self.woken_len += 1;
        }
    }

    fn pop_woken_sender(&mut self) -> Option<(u16, u16)> {
        if self.woken_len == 0 {
            return None;
        }

        self.woken_len -= 1;
        self.woken_senders.get(self.woken_len).copied()
    }

    fn push(&mut self, d: SmpDelivery) -> bool {
        if self.len >= self.items.len() {
            return false;
        }

        let idx = (self.head + self.len) & (self.items.len() - 1);
        if let Some(slot) = self.items.get_mut(idx) {
            *slot = d;
            self.len += 1;
            true
        } else {
            false
        }
    }

    fn pop(&mut self) -> Option<SmpDelivery> {
        if self.len == 0 {
            return None;
        }

        let item = self.items.get(self.head).copied()?;
        self.head = (self.head + 1) & (self.items.len() - 1);
        self.len -= 1;
        Some(item)
    }
}

struct SimSmpInner<'a, T> {
    channels: &'a mut [ChannelSlot<'a, T>],
    pool: &'a mut [SpscSlot<T>],
    free_head: u32,
}

struct ChannelSlot<'a, T> {
    node_id: u16,
    src_shard: u16,
    dst_shard: u16,
    transit_head: u32,
    transit_tail: u32,
    ready_head: u32,
    ready_tail: u32,
    in_use: u32,
    capacity: u32,
    last_delivery_ns: u64,
    send_waiters: WaiterQueue<'a>,
    recv_waiters: WaiterQueue<'a>,
    _marker: core::marker::PhantomData<T>,
}

impl<T> core::fmt::Debug for SimSmp<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimSmp")
            .field("num_nodes", &self.num_nodes)
            .field("shards_per_node", &self.shards_per_node)
            .finish()
    }
}

impl<'a, T: 'a> SimSmp<'a, T> {
    /// Carves a `num_nodes * shards_per_node * shards_per_node` simulated SPSC mesh from `arena`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn new_in(
        arena: &mut Arena<'a>,
        num_nodes: u16,
        shards_per_node: u16,
        ring_capacity_per_pair: u32,
    ) -> Result<Self, AllocError> {
        let nodes = (num_nodes.max(1)) as usize;
        let shards = (shards_per_node.max(1)) as usize;
        let pair_cap = ring_capacity_per_pair.max(1);
        let chan_count = nodes
            .checked_mul(shards)
            .and_then(|v| v.checked_mul(shards))
            .ok_or(AllocError::LayoutOverflow)?;
        let pool_cap = chan_count
            .checked_mul(pair_cap as usize)
            .ok_or(AllocError::LayoutOverflow)?;
        if pool_cap > (u32::MAX as usize - 1) {
            return Err(AllocError::LayoutOverflow);
        }

        let chan_bytes = chan_count
            .checked_mul(size_of::<ChannelSlot<'a, T>>())
            .ok_or(AllocError::LayoutOverflow)?;
        let pool_bytes = pool_cap
            .checked_mul(size_of::<SpscSlot<T>>())
            .ok_or(AllocError::LayoutOverflow)?;
        arena.ensure_chunks_fit(&[
            (chan_bytes, carbyne_alloc::Align::of::<ChannelSlot<'a, T>>()),
            (pool_bytes, carbyne_alloc::Align::of::<SpscSlot<T>>()),
            (
                size_of::<PendingDeliveryRing>(),
                carbyne_alloc::Align::of::<PendingDeliveryRing>(),
            ),
        ])?;

        let channels = arena.alloc_with(chan_count, |idx| {
            let per_node = shards * shards;
            let n_id = (idx / per_node) as u16;
            let rem = idx % per_node;
            let src = (rem / shards) as u16;
            let dst = (rem % shards) as u16;

            ChannelSlot {
                node_id: n_id,
                src_shard: src,
                dst_shard: dst,
                transit_head: NONE_SLOT,
                transit_tail: NONE_SLOT,
                ready_head: NONE_SLOT,
                ready_tail: NONE_SLOT,
                in_use: 0,
                capacity: pair_cap,
                last_delivery_ns: 0,
                send_waiters: WaiterQueue::new(),
                recv_waiters: WaiterQueue::new(),
                _marker: core::marker::PhantomData,
            }
        })?;

        let pool = arena.alloc_with(pool_cap, |i| SpscSlot {
            value: None,
            next: if i + 1 < pool_cap {
                (i + 1) as u32
            } else {
                NONE_SLOT
            },
        })?;

        let pending = arena.alloc_val(PendingDeliveryRing::new())?;

        Ok(Self {
            num_nodes: num_nodes.max(1),
            shards_per_node: shards_per_node.max(1),
            inner: Cell::new(Some(SimSmpInner {
                channels,
                pool,
                free_head: if pool_cap > 0 { 0 } else { NONE_SLOT },
            })),
            pending_deliveries: Cell::new(Some(pending)),
        })
    }

    #[inline]
    fn with_inner<R, F: FnOnce(&mut SimSmpInner<'a, T>) -> R>(&self, f: F) -> R {
        let Some(mut guard) = self.inner.take() else {
            carbyne_sys::exit(136);
        };

        let out = f(&mut guard);
        self.inner.set(Some(guard));
        out
    }

    #[inline]
    fn push_pending_delivery(&self, d: SmpDelivery) -> bool {
        let Some(ring) = self.pending_deliveries.take() else {
            return false;
        };

        let ok = ring.push(d);
        self.pending_deliveries.set(Some(ring));
        ok
    }

    /// Pops newly queued SPSC transit items so `SimCluster` can schedule their arrival timestamps.
    pub fn pop_staged_delivery(&self) -> Option<SmpDelivery> {
        let ring = self.pending_deliveries.take()?;
        let out = ring.pop();
        self.pending_deliveries.set(Some(ring));
        out
    }

    /// Pops `(node_id, shard_id)` pairs whose backpressured senders were woken by `try_recv`.
    pub fn pop_woken_sender_shard(&self) -> Option<(u16, u16)> {
        let ring = self.pending_deliveries.take()?;
        let out = ring.pop_woken_sender();
        self.pending_deliveries.set(Some(ring));
        out
    }

    #[inline]
    const fn chan_index(&self, node_id: u16, src: ShardId, dst: ShardId) -> Option<usize> {
        if node_id >= self.num_nodes
            || src.as_u16() >= self.shards_per_node
            || dst.as_u16() >= self.shards_per_node
        {
            return None;
        }

        let s = self.shards_per_node as usize;
        Some((node_id as usize) * s * s + (src.as_usize()) * s + dst.as_usize())
    }

    /// Non-blocking SPSC enqueue from `src_ctx` to `dst_shard` on the same virtual node.
    pub fn try_send(
        &self,
        src_ctx: ShardCtx<'a>,
        dst_shard: ShardId,
        msg: T,
    ) -> Result<(), FullError<T>> {
        let Some(c_idx) = self.chan_index(src_ctx.node_id(), src_ctx.shard_id(), dst_shard) else {
            return Err(FullError(msg));
        };

        let staged = self.with_inner(|st| {
            let can_send = st
                .channels
                .get(c_idx)
                .is_some_and(|ch| ch.in_use < ch.capacity);
            if !can_send || st.free_head == NONE_SLOT {
                return Err(msg);
            }

            let slot_idx = st.free_head;
            let next_free = st.pool.get(slot_idx as usize).map_or(NONE_SLOT, |s| s.next);
            st.free_head = next_free;

            if let Some(p_slot) = st.pool.get_mut(slot_idx as usize) {
                p_slot.value = Some(msg);
                p_slot.next = NONE_SLOT;
            }

            if let Some(ch) = st.channels.get_mut(c_idx) {
                let old_tail = ch.transit_tail;
                if old_tail == NONE_SLOT {
                    ch.transit_head = slot_idx;
                } else if let Some(prev_s) = st.pool.get_mut(old_tail as usize) {
                    prev_s.next = slot_idx;
                }

                ch.transit_tail = slot_idx;
                ch.in_use = ch.in_use.wrapping_add(1);
                Ok(SmpDelivery {
                    node_id: ch.node_id,
                    src_shard: ch.src_shard,
                    dst_shard: ch.dst_shard,
                    msg_slot: slot_idx,
                })
            } else {
                Ok(SmpDelivery {
                    node_id: 0,
                    src_shard: 0,
                    dst_shard: 0,
                    msg_slot: slot_idx,
                })
            }
        });

        match staged {
            Ok(d) => {
                if !self.push_pending_delivery(d) {
                    // Immediate fallback delivery if staging ring is saturated.
                    let _ = self.deliver_one(
                        d.node_id,
                        ShardId::new(d.src_shard),
                        ShardId::new(d.dst_shard),
                    );
                }

                Ok(())
            }
            Err(unmoved) => Err(FullError(unmoved)),
        }
    }

    /// Computes a monotonic FIFO-preserving arrival timestamp on `(node_id, src, dst)` given raw `candidate_ns`.
    pub fn reserve_delivery_time(
        &self,
        node_id: u16,
        src: ShardId,
        dst: ShardId,
        candidate_ns: u64,
    ) -> u64 {
        let Some(c_idx) = self.chan_index(node_id, src, dst) else {
            return candidate_ns;
        };

        self.with_inner(|st| {
            let Some(ch) = st.channels.get_mut(c_idx) else {
                return candidate_ns;
            };

            let deliver_ns = if candidate_ns <= ch.last_delivery_ns {
                ch.last_delivery_ns.saturating_add(1)
            } else {
                candidate_ns
            };

            ch.last_delivery_ns = deliver_ns;
            deliver_ns
        })
    }

    /// Promotes the head in-transit message on `(node_id, src, dst)` into `dst`'s ready SPSC queue
    /// and wakes `dst`'s parked receiver task if any.
    pub fn deliver_one(&self, node_id: u16, src: ShardId, dst: ShardId) -> bool {
        let Some(c_idx) = self.chan_index(node_id, src, dst) else {
            return false;
        };

        let to_wake = self.with_inner(|st| {
            let (head_slot, waiter) = {
                let ch = st.channels.get_mut(c_idx)?;
                if ch.transit_head == NONE_SLOT {
                    return None;
                }

                (ch.transit_head, ch.recv_waiters.pop_front())
            };

            let next_transit = st.pool.get_mut(head_slot as usize).map_or(NONE_SLOT, |s| {
                let n = s.next;
                s.next = NONE_SLOT;
                n
            });

            if let Some(ch) = st.channels.get_mut(c_idx) {
                ch.transit_head = next_transit;
                if next_transit == NONE_SLOT {
                    ch.transit_tail = NONE_SLOT;
                }

                let old_ready_tail = ch.ready_tail;
                if old_ready_tail == NONE_SLOT {
                    ch.ready_head = head_slot;
                } else if let Some(prev_r) = st.pool.get_mut(old_ready_tail as usize) {
                    prev_r.next = head_slot;
                }

                ch.ready_tail = head_slot;
            }

            Some(waiter)
        });

        let Some(waiter_opt) = to_wake else {
            return false;
        };

        if let Some((w_ctx, w_tk)) = waiter_opt {
            let _ = w_ctx.wake_task_key(w_tk);
        }

        true
    }

    /// Non-blocking SPSC dequeue on `dst_ctx` from `src_shard`.
    pub fn try_recv(&self, dst_ctx: ShardCtx<'a>, src_shard: ShardId) -> Option<T> {
        let c_idx = self.chan_index(dst_ctx.node_id(), src_shard, dst_ctx.shard_id())?;
        let (val_opt, send_waiter) = self.with_inner(|st| {
            let (head_slot, waiter) = {
                let Some(ch) = st.channels.get_mut(c_idx) else {
                    return (None, None);
                };

                if ch.ready_head == NONE_SLOT {
                    return (None, None);
                }

                (ch.ready_head, ch.send_waiters.pop_front())
            };

            let (val, next_ready) =
                st.pool
                    .get_mut(head_slot as usize)
                    .map_or((None, NONE_SLOT), |s| {
                        let v = s.value.take();
                        let n = s.next;
                        s.next = st.free_head;
                        (v, n)
                    });

            st.free_head = head_slot;
            if let Some(ch) = st.channels.get_mut(c_idx) {
                ch.ready_head = next_ready;
                if next_ready == NONE_SLOT {
                    ch.ready_tail = NONE_SLOT;
                }

                ch.in_use = ch.in_use.saturating_sub(1);
            }

            (val, waiter)
        });

        if val_opt.is_some()
            && let Some((s_ctx, s_tk)) = send_waiter
            && s_ctx.wake_task_key(s_tk)
            && let Some(ring) = self.pending_deliveries.take()
        {
            ring.push_woken_sender(s_ctx.node_id(), s_ctx.shard_id().as_u16());
            self.pending_deliveries.set(Some(ring));
        }

        val_opt
    }

    /// Async backpressured SPSC send from `src_ctx` to `dst_shard` (sets `WaitReason::smp_call` while full).
    #[must_use]
    pub const fn send<'op>(
        &'op self,
        src_ctx: ShardCtx<'a>,
        dst_shard: ShardId,
        msg: T,
    ) -> SmpSendFuture<'op, 'a, T> {
        SmpSendFuture {
            smp: self,
            src_ctx,
            dst_shard,
            msg: Some(msg),
            parked_key: None,
        }
    }

    /// Async SPSC receive on `dst_ctx` from `src_shard` (sets `WaitReason::smp_call` while empty).
    #[must_use]
    pub const fn recv<'op>(
        &'op self,
        dst_ctx: ShardCtx<'a>,
        src_shard: ShardId,
    ) -> SmpRecvFuture<'op, 'a, T> {
        SmpRecvFuture {
            smp: self,
            dst_ctx,
            src_shard,
            parked_key: None,
        }
    }

    /// Drops all queued/in-transit intra-node SPSC messages and clears waiters on `node_id` during a hard crash.
    pub fn crash_node(&self, node_id: u16) {
        if node_id >= self.num_nodes {
            return;
        }

        if let Some(ring) = self.pending_deliveries.take() {
            let count = ring.len;
            for _ in 0..count {
                if let Some(d) = ring.pop()
                    && d.node_id != node_id
                {
                    let _ = ring.push(d);
                }
            }

            let mut kept_woken = 0usize;
            for i in 0..ring.woken_len {
                if let Some(&(wn, ws)) = ring.woken_senders.get(i)
                    && wn != node_id
                {
                    if let Some(dst) = ring.woken_senders.get_mut(kept_woken) {
                        *dst = (wn, ws);
                    }

                    kept_woken += 1;
                }
            }

            ring.woken_len = kept_woken;
            self.pending_deliveries.set(Some(ring));
        }

        self.with_inner(|st| {
            let s = self.shards_per_node as usize;
            let start = (node_id as usize) * s * s;
            let end = start + s * s;

            for c_idx in start..end {
                let (mut t_cur, mut r_cur) = {
                    let Some(ch) = st.channels.get_mut(c_idx) else {
                        continue;
                    };

                    let th = ch.transit_head;
                    let rh = ch.ready_head;
                    ch.transit_head = NONE_SLOT;
                    ch.transit_tail = NONE_SLOT;
                    ch.ready_head = NONE_SLOT;
                    ch.ready_tail = NONE_SLOT;
                    ch.in_use = 0;
                    ch.send_waiters.clear();
                    ch.recv_waiters.clear();
                    (th, rh)
                };

                while t_cur != NONE_SLOT {
                    let next = st.pool.get_mut(t_cur as usize).map_or(NONE_SLOT, |slot| {
                        core::mem::forget(slot.value.take());
                        let n = slot.next;
                        slot.next = st.free_head;
                        n
                    });

                    st.free_head = t_cur;
                    t_cur = next;
                }

                while r_cur != NONE_SLOT {
                    let next = st.pool.get_mut(r_cur as usize).map_or(NONE_SLOT, |slot| {
                        core::mem::forget(slot.value.take());
                        let n = slot.next;
                        slot.next = st.free_head;
                        n
                    });

                    st.free_head = r_cur;
                    r_cur = next;
                }
            }
        });
    }
}

impl<'a, T: 'a> SimCrashListener for SimSmp<'a, T> {
    fn on_node_crash(&self, node_id: u16) {
        self.crash_node(node_id);
    }
}

impl<T> Drop for SimSmp<'_, T> {
    fn drop(&mut self) {
        if let Some(guard) = self.inner.take() {
            for ch in guard.channels.iter_mut() {
                ch.send_waiters.clear();
                ch.recv_waiters.clear();
                ch.transit_head = NONE_SLOT;
                ch.transit_tail = NONE_SLOT;
                ch.ready_head = NONE_SLOT;
                ch.ready_tail = NONE_SLOT;
                ch.in_use = 0;
            }

            for slot in guard.pool.iter_mut() {
                drop(slot.value.take());
            }

            self.inner.set(Some(guard));
        }
    }
}

pub struct SmpSendFuture<'op, 'a, T> {
    smp: &'op SimSmp<'a, T>,
    src_ctx: ShardCtx<'a>,
    dst_shard: ShardId,
    msg: Option<T>,
    parked_key: Option<SlotKey>,
}

impl<T> Unpin for SmpSendFuture<'_, '_, T> {}

impl<T> core::fmt::Debug for SmpSendFuture<'_, '_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SmpSendFuture")
            .field("dst_shard", &self.dst_shard)
            .finish()
    }
}

impl<'a, T: 'a> Future for SmpSendFuture<'_, 'a, T> {
    type Output = Result<(), FullError<T>>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let Some(m) = this.msg.take() else {
            return Poll::Ready(Ok(()));
        };

        match this.smp.try_send(this.src_ctx, this.dst_shard, m) {
            Ok(()) => {
                this.parked_key = None;
                this.src_ctx.set_current_wait_reason(WaitReason::NONE);
                Poll::Ready(Ok(()))
            }
            Err(FullError(unmoved)) => {
                let Some(tk) = this.src_ctx.current_task_key() else {
                    return Poll::Ready(Err(FullError(unmoved)));
                };

                let Some(c_idx) = this.smp.chan_index(
                    this.src_ctx.node_id(),
                    this.src_ctx.shard_id(),
                    this.dst_shard,
                ) else {
                    return Poll::Ready(Err(FullError(unmoved)));
                };

                this.msg = Some(unmoved);
                this.parked_key = Some(tk);
                this.smp.with_inner(|st| {
                    if let Some(ch) = st.channels.get_mut(c_idx) {
                        ch.send_waiters.push_unique(this.src_ctx, tk);
                    }
                });

                this.src_ctx
                    .set_current_wait_reason(WaitReason::smp_call(this.dst_shard.as_u16()));
                Poll::Pending
            }
        }
    }
}

impl<T> Drop for SmpSendFuture<'_, '_, T> {
    fn drop(&mut self) {
        if let Some(tk) = self.parked_key.take()
            && let Some(c_idx) = self.smp.chan_index(
                self.src_ctx.node_id(),
                self.src_ctx.shard_id(),
                self.dst_shard,
            )
        {
            self.smp.with_inner(|st| {
                if let Some(ch) = st.channels.get_mut(c_idx) {
                    ch.send_waiters.remove_key(tk);
                }
            });
        }
    }
}

pub struct SmpRecvFuture<'op, 'a, T> {
    smp: &'op SimSmp<'a, T>,
    dst_ctx: ShardCtx<'a>,
    src_shard: ShardId,
    parked_key: Option<SlotKey>,
}

impl<T> Unpin for SmpRecvFuture<'_, '_, T> {}

impl<T> core::fmt::Debug for SmpRecvFuture<'_, '_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SmpRecvFuture")
            .field("src_shard", &self.src_shard)
            .finish()
    }
}

impl<'a, T: 'a> Future for SmpRecvFuture<'_, 'a, T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(v) = this.smp.try_recv(this.dst_ctx, this.src_shard) {
            this.parked_key = None;
            this.dst_ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(v);
        }

        if let Some(tk) = this.dst_ctx.current_task_key()
            && let Some(c_idx) = this.smp.chan_index(
                this.dst_ctx.node_id(),
                this.src_shard,
                this.dst_ctx.shard_id(),
            )
        {
            this.parked_key = Some(tk);
            this.smp.with_inner(|st| {
                if let Some(ch) = st.channels.get_mut(c_idx) {
                    ch.recv_waiters.push_unique(this.dst_ctx, tk);
                }
            });

            this.dst_ctx
                .set_current_wait_reason(WaitReason::smp_call(this.src_shard.as_u16()));
        }

        Poll::Pending
    }
}

impl<T> Drop for SmpRecvFuture<'_, '_, T> {
    fn drop(&mut self) {
        if let Some(tk) = self.parked_key.take()
            && let Some(c_idx) = self.smp.chan_index(
                self.dst_ctx.node_id(),
                self.src_shard,
                self.dst_ctx.shard_id(),
            )
        {
            self.smp.with_inner(|st| {
                if let Some(ch) = st.channels.get_mut(c_idx) {
                    ch.recv_waiters.remove_key(tk);
                }
            });
        }
    }
}
