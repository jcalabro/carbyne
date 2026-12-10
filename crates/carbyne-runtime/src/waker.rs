use carbyne_sys::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering, spin_loop,
};
use core::cell::UnsafeCell;
use core::ptr::{self, NonNull};
use core::task::{Context, RawWaker, RawWakerVTable, Waker};

use carbyne_alloc::{AllocError, Arena};

/// Maximum concurrent live shards/sim-executors registered for external `core::task::Waker` dispatch.
#[cfg(target_pointer_width = "64")]
pub const MAX_WAKER_SHARDS: usize = 512;

#[cfg(target_pointer_width = "32")]
pub const MAX_WAKER_SHARDS: usize = 64;

/// Maximum `max_tasks` per shard representable in packed strict-provenance `RawWaker` words.
#[cfg(target_pointer_width = "64")]
pub const MAX_WAKER_SLOTS_PER_SHARD: u32 = 65_535;

#[cfg(target_pointer_width = "32")]
pub const MAX_WAKER_SLOTS_PER_SHARD: u32 = 4_095;

#[cfg(target_pointer_width = "64")]
const MAX_EPOCH: u32 = 0x00FF_FFFF;

#[cfg(target_pointer_width = "32")]
const MAX_EPOCH: u32 = 0x0000_00FF;

const ALIVE_BIT: usize = 1;
const READER_STRIDE: usize = 2;
const SLOT_TAG_MASK: u32 = 0x0000_FFFF;
const SLOT_WOKEN_BIT: u32 = 0x0001_0000;

/// Optional cross-thread wakeup hook invoked when an external `Waker::wake()` fires on a sleeping shard.
pub trait RemoteWakeNotify: Sync {
    fn notify(&self);
}

/// Type-erased target stored in [`WAKER_REGISTRY`] while a shard is live.
#[repr(C)]
pub(crate) struct WakerPage<'a> {
    remote_words: &'a [AtomicU64],
    slot_state: &'a [AtomicU32],
    has_pending: AtomicBool,
    ever_used: AtomicBool,
    notify_enabled: AtomicBool,
    notify: Option<&'a dyn RemoteWakeNotify>,
}

struct RegistrySlot {
    readers_alive: AtomicUsize,
    epoch: AtomicU32,
    claimed: AtomicBool,
    page: AtomicPtr<WakerPage<'static>>,
}

impl RegistrySlot {
    const fn new() -> Self {
        Self {
            readers_alive: AtomicUsize::new(0),
            epoch: AtomicU32::new(0),
            claimed: AtomicBool::new(false),
            page: AtomicPtr::new(ptr::null_mut()),
        }
    }
}

struct WakerRegistry {
    next_hint: AtomicUsize,
    slots: [RegistrySlot; MAX_WAKER_SHARDS],
}

static WAKER_REGISTRY: WakerRegistry = WakerRegistry {
    next_hint: AtomicUsize::new(0),
    slots: [const { RegistrySlot::new() }; MAX_WAKER_SHARDS],
};

impl WakerRegistry {
    fn register(&self, page: NonNull<WakerPage<'static>>) -> Option<(u16, u32)> {
        let start = self.next_hint.fetch_add(1, Ordering::Relaxed);
        for off in 0..MAX_WAKER_SHARDS {
            let idx = start.wrapping_add(off) & (MAX_WAKER_SHARDS - 1);
            let Some(slot) = self.slots.get(idx) else {
                continue;
            };

            if slot
                .claimed
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                let prev_epoch = slot.epoch.load(Ordering::Relaxed);
                if prev_epoch >= MAX_EPOCH {
                    // Permanently retired slot; leave `claimed == true` so epoch never wraps.
                    continue;
                }

                let next_epoch = prev_epoch.wrapping_add(1);
                slot.epoch.store(next_epoch, Ordering::Relaxed);
                slot.page.store(page.as_ptr(), Ordering::Release);
                slot.readers_alive.store(ALIVE_BIT, Ordering::Release);
                #[allow(clippy::cast_possible_truncation)]
                return Some((idx as u16, next_epoch));
            }
        }

        None
    }

    fn unregister(&self, reg_idx: u16) {
        let Some(slot) = self.slots.get(reg_idx as usize) else {
            return;
        };

        let prev = slot.readers_alive.fetch_and(!ALIVE_BIT, Ordering::AcqRel);
        if (prev & ALIVE_BIT) == 0 {
            return;
        }

        // Wait for any in-flight `waker_wake_by_ref` / `waker_clone` readers to exit before freeing `'a`.
        while (slot.readers_alive.load(Ordering::Acquire) & !ALIVE_BIT) != 0 {
            spin_loop();
        }

        slot.page.store(ptr::null_mut(), Ordering::Release);
        if slot.epoch.load(Ordering::Relaxed) < MAX_EPOCH {
            slot.claimed.store(false, Ordering::Release);
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn with_pinned_page<R, F: FnOnce(&WakerPage<'static>) -> R>(
        &self,
        reg_idx: usize,
        expected_epoch: u32,
        f: F,
    ) -> Option<R> {
        let slot = self.slots.get(reg_idx)?;
        let prev = slot
            .readers_alive
            .fetch_add(READER_STRIDE, Ordering::Acquire);
        if (prev & ALIVE_BIT) == 0 {
            let _ = slot
                .readers_alive
                .fetch_sub(READER_STRIDE, Ordering::Release);
            return None;
        }

        if slot.epoch.load(Ordering::Acquire) != expected_epoch {
            let _ = slot
                .readers_alive
                .fetch_sub(READER_STRIDE, Ordering::Release);
            return None;
        }

        let ptr = slot.page.load(Ordering::Acquire);
        let out = if ptr.is_null() {
            None
        } else {
            // SAFETY: `ALIVE_BIT` was set for `expected_epoch` while `readers_alive >= READER_STRIDE`,
            // which blocks `unregister` from releasing the shard `Arena` until `fetch_sub` below.
            Some(f(unsafe { &*ptr }))
        };

        let _ = slot
            .readers_alive
            .fetch_sub(READER_STRIDE, Ordering::Release);
        out
    }
}

#[cfg(target_pointer_width = "64")]
#[inline]
const fn pack_waker_word(reg_idx: u16, epoch: u32, slot_idx: u16, gen_odd_or_zero: u16) -> usize {
    let gen_tag = if gen_odd_or_zero == 0 {
        0usize
    } else {
        (((gen_odd_or_zero >> 1) & 0x3FFF) as usize).wrapping_add(1)
    };

    (reg_idx as usize)
        | ((slot_idx as usize) << 9)
        | (gen_tag << 25)
        | (((epoch & MAX_EPOCH) as usize) << 40)
}

#[cfg(target_pointer_width = "64")]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn unpack_waker_word(word: usize) -> (usize, u32, usize, u16) {
    let reg_idx = word & 0x1FF;
    let slot_idx = (word >> 9) & 0xFFFF;
    let gen_tag = ((word >> 25) & 0x7FFF) as u16;
    let epoch = ((word >> 40) & 0x00FF_FFFF) as u32;
    (reg_idx, epoch, slot_idx, gen_tag)
}

#[cfg(target_pointer_width = "64")]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn encode_slot_gen_tag(gen_u32: u32) -> u16 {
    (((gen_u32 as u16) >> 1) & 0x3FFF).wrapping_add(1)
}

#[cfg(target_pointer_width = "32")]
#[inline]
const fn pack_waker_word(reg_idx: u16, epoch: u32, slot_idx: u16, gen_odd_or_zero: u16) -> usize {
    let gen_tag = if gen_odd_or_zero == 0 {
        0usize
    } else {
        (((gen_odd_or_zero >> 1) & 0x1F) as usize).wrapping_add(1)
    };

    ((reg_idx as usize) & 0x3F)
        | (((slot_idx as usize) & 0xFFF) << 6)
        | (gen_tag << 18)
        | (((epoch & MAX_EPOCH) as usize) << 24)
}

#[cfg(target_pointer_width = "32")]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn unpack_waker_word(word: usize) -> (usize, u32, usize, u16) {
    let reg_idx = word & 0x3F;
    let slot_idx = (word >> 6) & 0xFFF;
    let gen_tag = ((word >> 18) & 0x3F) as u16;
    let epoch = ((word >> 24) & 0xFF) as u32;
    (reg_idx, epoch, slot_idx, gen_tag)
}

#[cfg(target_pointer_width = "32")]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn encode_slot_gen_tag(gen_u32: u32) -> u16 {
    (((gen_u32 as u16) >> 1) & 0x1F).wrapping_add(1)
}

static SHARD_WAKER_VTABLE: RawWakerVTable =
    RawWakerVTable::new(waker_clone, waker_wake, waker_wake_by_ref, waker_drop);

fn waker_clone(data: *const ()) -> RawWaker {
    let word = data.addr();
    let (reg_idx, epoch, slot_idx, gen_tag) = unpack_waker_word(word);
    if gen_tag != 0 {
        return RawWaker::new(data, &SHARD_WAKER_VTABLE);
    }

    // Cloning from `&Context::waker()` (`gen_tag == 0`) snapshots the live task's generation tag
    // so the cloned `Waker` can never spuriously wake a future task that reuses `slot_idx`.
    let snapped = WAKER_REGISTRY
        .with_pinned_page(reg_idx, epoch, |page| {
            if !page.ever_used.load(Ordering::Relaxed) {
                page.ever_used.store(true, Ordering::Release);
            }

            page.slot_state
                .get(slot_idx)
                .map_or(0, |s| (s.load(Ordering::Acquire) & SLOT_TAG_MASK) as u16)
        })
        .unwrap_or(0);
    #[allow(clippy::cast_possible_truncation)]
    let new_word = if snapped == 0 {
        // Mark with dead sentinel epoch `0` so waking after retirement is a guaranteed no-op.
        pack_waker_word(reg_idx as u16, 0, slot_idx as u16, 0)
    } else {
        let odd_gen = (snapped.wrapping_sub(1) << 1) | 1;
        pack_waker_word(reg_idx as u16, epoch, slot_idx as u16, odd_gen)
    };

    RawWaker::new(ptr::without_provenance(new_word), &SHARD_WAKER_VTABLE)
}

fn waker_wake(data: *const ()) {
    waker_wake_by_ref(data);
}

#[allow(clippy::cast_possible_truncation)]
fn waker_wake_by_ref(data: *const ()) {
    let word = data.addr();
    let (reg_idx, epoch, slot_idx, gen_tag) = unpack_waker_word(word);
    if epoch == 0 {
        return;
    }

    let _ = WAKER_REGISTRY.with_pinned_page(reg_idx, epoch, |page| {
        if !page.ever_used.load(Ordering::Relaxed) {
            page.ever_used.store(true, Ordering::Release);
        }

        let Some(state_cell) = page.slot_state.get(slot_idx) else {
            return;
        };

        let mut s = state_cell.load(Ordering::Relaxed);
        loop {
            let cur_tag = (s & SLOT_TAG_MASK) as u16;
            if cur_tag == 0 || (gen_tag != 0 && cur_tag != gen_tag) {
                return;
            }

            if (s & SLOT_WOKEN_BIT) != 0 {
                return;
            }

            match state_cell.compare_exchange_weak(
                s,
                s | SLOT_WOKEN_BIT,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => s = actual,
            }
        }

        let wi = slot_idx >> 6;
        let bit = 1u64 << (slot_idx & 63);
        if let Some(w_cell) = page.remote_words.get(wi) {
            let prev = w_cell.fetch_or(bit, Ordering::Release);
            page.has_pending.store(true, Ordering::Release);
            if (prev & bit) == 0
                && page.notify_enabled.load(Ordering::Acquire)
                && let Some(notify) = page.notify
            {
                notify.notify();
            }
        }
    });
}

const fn waker_drop(_data: *const ()) {}

impl WakerPage<'_> {
    #[inline]
    pub(crate) fn has_pending(&self) -> bool {
        self.has_pending.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn ever_used(&self) -> bool {
        self.ever_used.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn bind_task_slot(&self, slot_idx: u32, generation: u32) {
        if let Some(s) = self.slot_state.get(slot_idx as usize) {
            s.store(
                u32::from(encode_slot_gen_tag(generation)),
                Ordering::Release,
            );
        }
    }

    #[inline]
    pub(crate) fn clear_task_slot(&self, slot_idx: u32) {
        if let Some(s) = self.slot_state.get(slot_idx as usize) {
            s.store(0, Ordering::Release);
        }
    }

    #[inline]
    fn take_valid_woken(&self, slot_idx: u32) -> bool {
        self.slot_state.get(slot_idx as usize).is_some_and(|s| {
            (s.fetch_and(!SLOT_WOKEN_BIT, Ordering::Acquire) & SLOT_WOKEN_BIT) != 0
        })
    }

    /// Drains up to `out.len()` woken slot indices without losing any remaining set bits!
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn drain_woken_batch(&self, out: &mut [u32]) -> usize {
        if out.is_empty() || !self.has_pending.swap(false, Ordering::Acquire) {
            return 0;
        }

        let cap = out.len();
        let mut count = 0usize;
        let mut more_remain = false;

        for (wi, word) in self.remote_words.iter().enumerate() {
            if count >= cap {
                if word.load(Ordering::Relaxed) != 0 {
                    more_remain = true;
                    break;
                }

                continue;
            }

            let cur = word.load(Ordering::Relaxed);
            if cur == 0 {
                continue;
            }

            let rem_cap = cap.wrapping_sub(count);
            let base = (wi << 6) as u32;
            if (cur.count_ones() as usize) <= rem_cap {
                let mut bits = word.swap(0, Ordering::Acquire);
                while bits != 0 {
                    let tz = bits.trailing_zeros();
                    let slot_idx = base | tz;
                    if count < cap {
                        if self.take_valid_woken(slot_idx)
                            && let Some(dst) = out.get_mut(count)
                        {
                            *dst = slot_idx;
                            count = count.wrapping_add(1);
                        }
                    } else {
                        // Concurrent bit arrived between `count_ones` and `swap(0)`: re-set remaining bits!
                        let _ = word.fetch_or(bits, Ordering::Release);
                        more_remain = true;
                        break;
                    }

                    bits &= bits - 1;
                }
            } else {
                let mut mask_to_clear = 0u64;
                let mut scan = cur;
                let mut selected = 0usize;
                while scan != 0 && selected < rem_cap {
                    let tz = scan.trailing_zeros();
                    let bit = 1u64 << tz;
                    scan &= !bit;
                    mask_to_clear |= bit;
                    selected = selected.wrapping_add(1);
                }

                // Clear the selected bits in `remote_words` BEFORE clearing `SLOT_WOKEN_BIT` so a
                // concurrent `waker_wake_by_ref` cannot re-set `SLOT_WOKEN_BIT` and have its word
                // bit wiped out by a trailing `fetch_and`.
                let prev = word.fetch_and(!mask_to_clear, Ordering::Acquire);
                if (prev & !mask_to_clear) != 0 {
                    more_remain = true;
                }

                let mut taken = prev & mask_to_clear;
                while taken != 0 && count < cap {
                    let tz = taken.trailing_zeros();
                    taken &= taken - 1;
                    let slot_idx = base | tz;
                    if self.take_valid_woken(slot_idx)
                        && let Some(dst) = out.get_mut(count)
                    {
                        *dst = slot_idx;
                        count = count.wrapping_add(1);
                    }
                }
            }
        }

        if more_remain {
            self.has_pending.store(true, Ordering::Release);
        }

        count
    }
}

/// Arena-allocated table of zero-refcount [`Waker`] and [`Context`] slots for a shard executor.
pub(crate) struct WakerTable<'a> {
    page: &'a WakerPage<'a>,
    wakers: &'a [Waker],
    contexts: &'a [UnsafeCell<Context<'a>>],
    reg_idx: u16,
    registered: bool,
}

impl<'a> WakerTable<'a> {
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub(crate) fn new_in(
        arena: &mut Arena<'a>,
        max_tasks: u32,
        notify: Option<&'a dyn RemoteWakeNotify>,
    ) -> Result<Self, AllocError> {
        if max_tasks > MAX_WAKER_SLOTS_PER_SHARD {
            return Err(AllocError::LayoutOverflow);
        }

        let cap = max_tasks as usize;
        let word_count = cap.div_ceil(64);
        let notify_enabled = notify.is_some();

        {
            let mut probe = arena.checkpoint();
            let _ = probe.alloc_with(word_count, |_| AtomicU64::new(0))?;
            let _ = probe.alloc_with(cap, |_| AtomicU32::new(0))?;

            let _ = probe.alloc_val(WakerPage {
                remote_words: &[],
                slot_state: &[],
                has_pending: AtomicBool::new(false),
                ever_used: AtomicBool::new(false),
                notify_enabled: AtomicBool::new(notify_enabled),
                notify,
            })?;

            let _ = probe.alloc_uninit::<Waker>(cap)?;
            let _ = probe.alloc_uninit::<UnsafeCell<Context<'a>>>(cap)?;
        }

        let remote_words: &'a [AtomicU64] = arena.alloc_with(word_count, |_| AtomicU64::new(0))?;
        let slot_state: &'a [AtomicU32] = arena.alloc_with(cap, |_| AtomicU32::new(0))?;
        let page: &'a WakerPage<'a> = arena.alloc_val(WakerPage {
            remote_words,
            slot_state,
            has_pending: AtomicBool::new(false),
            ever_used: AtomicBool::new(false),
            notify_enabled: AtomicBool::new(notify_enabled),
            notify,
        })?;

        let page_nn: NonNull<WakerPage<'static>> = NonNull::from(page).cast();
        let Some((reg_idx, epoch)) = WAKER_REGISTRY.register(page_nn) else {
            return Err(AllocError::OutOfMemory);
        };

        let wakers: &'a [Waker] = match arena.alloc_with(cap, |i| {
            let word = pack_waker_word(reg_idx, epoch, i as u16, 0);
            let raw = RawWaker::new(ptr::without_provenance(word), &SHARD_WAKER_VTABLE);
            // SAFETY: `SHARD_WAKER_VTABLE` upholds the `RawWaker` contract via `WAKER_REGISTRY` epoch pinning.
            unsafe { Waker::from_raw(raw) }
        }) {
            Ok(w) => w,
            Err(e) => {
                WAKER_REGISTRY.unregister(reg_idx);
                return Err(e);
            }
        };

        let contexts: &'a [UnsafeCell<Context<'a>>] = if let Some(first_w) = wakers.first() {
            match arena.alloc_with(cap, |i| {
                let w = wakers.get(i).unwrap_or(first_w);
                UnsafeCell::new(Context::from_waker(w))
            }) {
                Ok(c) => c,
                Err(e) => {
                    WAKER_REGISTRY.unregister(reg_idx);
                    return Err(e);
                }
            }
        } else {
            &[]
        };

        Ok(Self {
            page,
            wakers,
            contexts,
            reg_idx,
            registered: true,
        })
    }

    #[inline]
    pub(crate) fn unregister(&mut self) {
        if self.registered {
            self.registered = false;
            WAKER_REGISTRY.unregister(self.reg_idx);
        }
    }

    #[inline]
    pub(crate) fn clear_remote_notify_and_unregister(&mut self) {
        self.page.notify_enabled.store(false, Ordering::Release);
        self.unregister();
    }

    #[must_use]
    #[inline]
    pub(crate) const fn waker_slice(&self) -> &'a [Waker] {
        self.wakers
    }

    #[must_use]
    #[inline]
    pub(crate) const fn context_slice(&self) -> &'a [UnsafeCell<Context<'a>>] {
        self.contexts
    }

    #[must_use]
    #[inline]
    pub(crate) const fn page(&self) -> &'a WakerPage<'a> {
        self.page
    }

    #[inline]
    pub(crate) fn has_pending(&self) -> bool {
        self.page.has_pending.load(Ordering::Acquire)
    }
}

impl Drop for WakerTable<'_> {
    fn drop(&mut self) {
        self.unregister();
    }
}

/// Exploration-only access to [`WakerTable`] for exhaustive interleaving tests.
#[cfg(feature = "explore")]
#[derive(Debug)]
pub struct ExploreWakerTable<'a>(WakerTable<'a>);

// SAFETY: `ExploreWakerTable` never exposes `WakerTable::contexts`; all exposed operations
// act solely on `WakerPage`'s atomic fields and `WAKER_REGISTRY`.
#[cfg(feature = "explore")]
#[allow(unsafe_code, clippy::non_send_fields_in_send_ty)]
unsafe impl Send for ExploreWakerTable<'_> {}
// SAFETY: See above.
#[cfg(feature = "explore")]
#[allow(unsafe_code)]
unsafe impl Sync for ExploreWakerTable<'_> {}

#[cfg(feature = "explore")]
impl core::fmt::Debug for WakerTable<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WakerTable")
            .field("reg_idx", &self.reg_idx)
            .field("registered", &self.registered)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "explore")]
impl<'a> ExploreWakerTable<'a> {
    pub fn new_in(
        arena: &mut Arena<'a>,
        max_tasks: u32,
        notify: Option<&'a dyn RemoteWakeNotify>,
    ) -> Result<Self, AllocError> {
        Ok(Self(WakerTable::new_in(arena, max_tasks, notify)?))
    }

    pub fn bind_task_slot(&self, slot_idx: u32, generation: u32) {
        self.0.page().bind_task_slot(slot_idx, generation);
    }

    pub fn clear_task_slot(&self, slot_idx: u32) {
        self.0.page().clear_task_slot(slot_idx);
    }

    #[must_use]
    pub fn clone_waker(&self, slot_idx: usize) -> Option<Waker> {
        self.0.waker_slice().get(slot_idx).cloned()
    }

    #[must_use]
    pub fn drain_woken_batch(&self, out: &mut [u32]) -> usize {
        self.0.page().drain_woken_batch(out)
    }

    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.0.has_pending()
    }

    pub fn unregister(&mut self) {
        self.0.unregister();
    }
}
