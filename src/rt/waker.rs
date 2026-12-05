use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, RawWaker, RawWakerVTable, Waker};

use crate::alloc::{AllocError, Arena};

/// Optional cross-thread wakeup hook invoked when an external `Waker::wake()` fires on a sleeping shard.
pub type RemoteWakeNotifyFn = fn(*const ());

/// Shared header for a shard's arena-carved [`WakerSlot`] table.
#[repr(C)]
pub(crate) struct WakerPage<'a> {
    remote_words: &'a [AtomicU64],
    has_pending: AtomicBool,
    has_notify: AtomicBool,
    notify: UnsafeCell<Option<(RemoteWakeNotifyFn, *const ())>>,
}

// SAFETY: `WakerPage` uses only `AtomicU64` and `AtomicBool` across threads; `notify_ctx` is only
// set by thread-safe Phase 6 `SmpMesh` / reactor wakeup hooks.
#[allow(unsafe_code)]
unsafe impl Send for WakerPage<'_> {}
// SAFETY: Shared references perform only atomic bitset operations.
#[allow(unsafe_code)]
unsafe impl Sync for WakerPage<'_> {}

impl WakerPage<'_> {
    #[inline]
    pub(crate) fn has_pending(&self) -> bool {
        self.has_pending.load(Ordering::Acquire)
    }
}

/// 16-byte arena-pinned waker descriptor (`1` per task slot in the shard).
///
/// Passing `&waker_slots[idx]` as `RawWaker::data` preserves full Miri strict provenance without
/// integer-to-pointer casts, makes `Waker::clone` and `Waker::drop` **zero-atomic no-ops**, and
/// keeps cross-thread `Waker: Send + Sync` 100% sound via `WakerPage`'s atomic bitset.
#[repr(C)]
pub(crate) struct WakerSlot {
    page: NonNull<WakerPage<'static>>,
    slot_index: u32,
    _pad: u32,
}

// SAFETY: `WakerSlot` is immutable after arena initialization and delegates to `Sync` `WakerPage`.
#[allow(unsafe_code)]
unsafe impl Send for WakerSlot {}
// SAFETY: `WakerSlot` is immutable after arena initialization.
#[allow(unsafe_code)]
unsafe impl Sync for WakerSlot {}

static SHARD_WAKER_VTABLE: RawWakerVTable =
    RawWakerVTable::new(waker_clone, waker_wake, waker_wake_by_ref, waker_drop);

#[allow(unsafe_code)]
unsafe fn waker_clone(data: *const ()) -> RawWaker {
    RawWaker::new(data, &SHARD_WAKER_VTABLE)
}

#[allow(unsafe_code)]
unsafe fn waker_wake(data: *const ()) {
    // SAFETY: `data` was created from a valid `&WakerSlot` in `WakerTable`.
    unsafe {
        waker_wake_by_ref(data);
    }
}

#[allow(unsafe_code)]
unsafe fn waker_wake_by_ref(data: *const ()) {
    // SAFETY: `data` points to an initialized `WakerSlot` valid for the shard's lifetime.
    let slot = unsafe { &*data.cast::<WakerSlot>() };
    // SAFETY: `slot.page` points to the owning `WakerPage` in the same shard `Arena`.
    let page = unsafe { slot.page.as_ref() };
    let idx = slot.slot_index as usize;
    let wi = idx >> 6;
    let bit = 1u64 << (idx & 63);
    if let Some(word) = page.remote_words.get(wi) {
        let prev = word.fetch_or(bit, Ordering::Release);
        if (prev & bit) == 0 {
            page.has_pending.store(true, Ordering::Release);
            if page.has_notify.load(Ordering::Acquire) {
                // SAFETY: `notify` is written once during shard setup before `has_notify` is published
                // with `Ordering::Release`, synchronizing with the `Acquire` load above.
                let hook = unsafe { *page.notify.get() };
                if let Some((notify, ctx)) = hook {
                    notify(ctx);
                }
            }
        }
    }
}

const fn waker_drop(_data: *const ()) {}

/// Arena-allocated table of zero-refcount [`Waker`] and [`Context`] slots for a shard executor.
pub(crate) struct WakerTable<'a> {
    page: &'a WakerPage<'a>,
    wakers: &'a [Waker],
    contexts: &'a [UnsafeCell<Context<'a>>],
}

impl<'a> WakerTable<'a> {
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub(crate) fn new_in(arena: &mut Arena<'a>, max_tasks: u32) -> Result<Self, AllocError> {
        let cap = max_tasks as usize;
        let word_count = cap.div_ceil(64);

        {
            let mut probe = arena.checkpoint();
            let _ = probe.alloc_with(word_count, |_| AtomicU64::new(0))?;
            let _ = probe.alloc_val(WakerPage {
                remote_words: &[],
                has_pending: AtomicBool::new(false),
                has_notify: AtomicBool::new(false),
                notify: UnsafeCell::new(None),
            })?;
            let _ = probe.alloc_uninit::<WakerSlot>(cap)?;
            let _ = probe.alloc_uninit::<Waker>(cap)?;
            let _ = probe.alloc_uninit::<UnsafeCell<Context<'a>>>(cap)?;
        }

        let remote_words: &'a [AtomicU64] = arena.alloc_with(word_count, |_| AtomicU64::new(0))?;
        let page: &'a WakerPage<'a> = arena.alloc_val(WakerPage {
            remote_words,
            has_pending: AtomicBool::new(false),
            has_notify: AtomicBool::new(false),
            notify: UnsafeCell::new(None),
        })?;
        let page_nn: NonNull<WakerPage<'static>> = NonNull::from(page).cast();
        let slots: &'a [WakerSlot] = arena.alloc_with(cap, |i| WakerSlot {
            page: page_nn,
            slot_index: i as u32,
            _pad: 0,
        })?;
        let wakers: &'a [Waker] = arena.alloc_with(cap, |i| {
            let slot_ptr = slots.get(i).map_or(core::ptr::null(), core::ptr::from_ref);
            let raw = RawWaker::new(slot_ptr.cast::<()>(), &SHARD_WAKER_VTABLE);
            // SAFETY: `SHARD_WAKER_VTABLE` upholds the `RawWaker` contract over immutable arena `WakerSlot`s.
            unsafe { Waker::from_raw(raw) }
        })?;
        let contexts: &'a [UnsafeCell<Context<'a>>] = if let Some(first_w) = wakers.first() {
            arena.alloc_with(cap, |i| {
                let w = wakers.get(i).unwrap_or(first_w);
                UnsafeCell::new(Context::from_waker(w))
            })?
        } else {
            &[]
        };

        Ok(Self {
            page,
            wakers,
            contexts,
        })
    }

    /// Configures the remote wakeup callback prior to cross-thread waker sharing.
    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn set_remote_notify(&self, notify_fn: RemoteWakeNotifyFn, ctx: *const ()) {
        self.page.has_notify.store(false, Ordering::Release);
        // SAFETY: Called on the owning shard during initialization before remote threads wake slots.
        unsafe {
            *self.page.notify.get() = Some((notify_fn, ctx));
        }
        self.page.has_notify.store(true, Ordering::Release);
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

    /// Drains all indices woken through `core::task::Waker::wake()` in deterministic ascending slot order.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn drain_woken<F: FnMut(u32)>(&self, mut on_slot: F) -> usize {
        if !self.page.has_pending.swap(false, Ordering::Acquire) {
            return 0;
        }
        let mut count = 0usize;
        for (wi, word) in self.page.remote_words.iter().enumerate() {
            if word.load(Ordering::Relaxed) == 0 {
                continue;
            }
            let mut bits = word.swap(0, Ordering::Acquire);
            let base = (wi << 6) as u32;
            while bits != 0 {
                let tz = bits.trailing_zeros();
                bits &= bits - 1;
                on_slot(base | tz);
                count = count.wrapping_add(1);
            }
        }
        count
    }
}
