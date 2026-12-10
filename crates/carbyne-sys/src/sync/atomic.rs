//! `#[repr(transparent)]` atomic wrappers over `core::sync::atomic`.
//!
//! In default builds every method is an `#[inline]` pass-through with zero overhead.
//! When `feature = "explore"` is enabled, operations remain layout-identical (preserving `128 B`
//! cache-line `const` assertions) while routing through [`crate::sync::explore::ExploreHooks`]
//! whenever a concurrency explorer is active.

use core::fmt;
#[cfg(feature = "explore")]
use core::panic::Location;
#[cfg(feature = "explore")]
use core::ptr;
use core::sync::atomic as core_atomic;

pub use core::sync::atomic::Ordering;

#[cfg(feature = "explore")]
use super::explore::{AtomicOpKind, active_hooks};

/// Executes an atomic memory fence.
#[inline]
#[track_caller]
pub fn fence(order: Ordering) {
    #[cfg(feature = "explore")]
    if let Some(h) = active_hooks() {
        let loc = Location::caller();
        (h.on_fence)(h.ctx, order, loc);
        core_atomic::fence(Ordering::SeqCst);
        return;
    }

    core_atomic::fence(order);
}

/// Signals a spin-wait loop iteration; yields to the explorer when active so spin-drains cannot
/// livelock under single-active-thread scheduling.
#[inline]
#[track_caller]
pub fn spin_loop() {
    #[cfg(feature = "explore")]
    if let Some(h) = active_hooks() {
        let loc = Location::caller();
        (h.on_spin)(h.ctx, loc);
        return;
    }

    core::hint::spin_loop();
}

/// Transparent wrapper around [`core::sync::atomic::AtomicBool`].
#[repr(transparent)]
pub struct AtomicBool(core_atomic::AtomicBool);

impl fmt::Debug for AtomicBool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl AtomicBool {
    #[must_use]
    #[inline]
    pub const fn new(v: bool) -> Self {
        Self(core_atomic::AtomicBool::new(v))
    }

    #[must_use]
    #[inline]
    pub const fn as_raw(&self) -> &core_atomic::AtomicBool {
        &self.0
    }

    #[inline]
    #[track_caller]
    pub fn load(&self, order: Ordering) -> bool {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::Load, order, loc);
            let actual = self.0.load(Ordering::SeqCst);
            let ov = (h.after_load)(h.ctx, addr, order, u64::from(actual), ptr::null_mut(), loc);
            return ov.val.map_or(actual, |v| v != 0);
        }

        self.0.load(order)
    }

    #[inline]
    #[track_caller]
    pub fn store(&self, val: bool, order: Ordering) {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::Store, order, loc);
            let old = self.0.swap(val, Ordering::SeqCst);
            (h.after_write)(
                h.ctx,
                addr,
                AtomicOpKind::Store,
                order,
                Ordering::Relaxed,
                u64::from(old),
                u64::from(val),
                ptr::null_mut(),
                true,
                loc,
            );
            return;
        }

        self.0.store(val, order);
    }

    #[inline]
    #[track_caller]
    pub fn swap(&self, val: bool, order: Ordering) -> bool {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::Swap, order, loc);
            let old = self.0.swap(val, Ordering::SeqCst);
            (h.after_write)(
                h.ctx,
                addr,
                AtomicOpKind::Swap,
                order,
                Ordering::Relaxed,
                u64::from(old),
                u64::from(val),
                ptr::null_mut(),
                true,
                loc,
            );
            return old;
        }

        self.0.swap(val, order)
    }

    #[inline]
    #[track_caller]
    pub fn compare_exchange(
        &self,
        current: bool,
        new: bool,
        success: Ordering,
        failure: Ordering,
    ) -> Result<bool, bool> {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::CompareExchange, success, loc);
            let res = self
                .0
                .compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst);
            let (old, ok) = match res {
                Ok(v) => (v, true),
                Err(v) => (v, false),
            };
            (h.after_write)(
                h.ctx,
                addr,
                AtomicOpKind::CompareExchange,
                success,
                failure,
                u64::from(old),
                u64::from(if ok { new } else { old }),
                ptr::null_mut(),
                ok,
                loc,
            );
            return res;
        }

        self.0.compare_exchange(current, new, success, failure)
    }
}

#[cfg(feature = "explore")]
#[inline]
#[allow(clippy::cast_sign_loss)]
fn i32_to_u64(v: i32) -> u64 {
    u64::from(v as u32)
}

#[cfg(feature = "explore")]
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
const fn u64_to_i32(v: u64) -> i32 {
    (v as u32) as i32
}

#[cfg(feature = "explore")]
#[inline]
fn u32_to_u64(v: u32) -> u64 {
    u64::from(v)
}

#[cfg(feature = "explore")]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn u64_to_u32(v: u64) -> u32 {
    v as u32
}

#[cfg(feature = "explore")]
#[inline]
const fn u64_id(v: u64) -> u64 {
    v
}

#[cfg(feature = "explore")]
#[inline]
const fn usize_to_u64(v: usize) -> u64 {
    v as u64
}

#[cfg(feature = "explore")]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn u64_to_usize(v: u64) -> usize {
    v as usize
}

macro_rules! impl_int_atomic {
    ($name:ident, $core_ty:ty, $prim:ty, $to_u64:ident, $from_u64:ident) => {
        #[repr(transparent)]
        pub struct $name($core_ty);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.0, f)
            }
        }

        impl $name {
            #[must_use]
            #[inline]
            pub const fn new(v: $prim) -> Self {
                Self(<$core_ty>::new(v))
            }

            #[must_use]
            #[inline]
            pub const fn as_raw(&self) -> &$core_ty {
                &self.0
            }

            #[inline]
            #[track_caller]
            pub fn load(&self, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::Load, order, loc);
                    let actual = self.0.load(Ordering::SeqCst);
                    let ov =
                        (h.after_load)(h.ctx, addr, order, $to_u64(actual), ptr::null_mut(), loc);
                    return ov.val.map_or(actual, $from_u64);
                }

                self.0.load(order)
            }

            #[inline]
            #[track_caller]
            pub fn store(&self, val: $prim, order: Ordering) {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::Store, order, loc);
                    let old = self.0.swap(val, Ordering::SeqCst);
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::Store,
                        order,
                        Ordering::Relaxed,
                        $to_u64(old),
                        $to_u64(val),
                        ptr::null_mut(),
                        true,
                        loc,
                    );
                    return;
                }

                self.0.store(val, order);
            }

            #[inline]
            #[track_caller]
            pub fn swap(&self, val: $prim, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::Swap, order, loc);
                    let old = self.0.swap(val, Ordering::SeqCst);
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::Swap,
                        order,
                        Ordering::Relaxed,
                        $to_u64(old),
                        $to_u64(val),
                        ptr::null_mut(),
                        true,
                        loc,
                    );
                    return old;
                }

                self.0.swap(val, order)
            }

            #[inline]
            #[track_caller]
            pub fn compare_exchange(
                &self,
                current: $prim,
                new: $prim,
                success: Ordering,
                failure: Ordering,
            ) -> Result<$prim, $prim> {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::CompareExchange, success, loc);
                    let res =
                        self.0
                            .compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst);
                    let (old, ok) = match res {
                        Ok(v) => (v, true),
                        Err(v) => (v, false),
                    };
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::CompareExchange,
                        success,
                        failure,
                        $to_u64(old),
                        $to_u64(if ok { new } else { old }),
                        ptr::null_mut(),
                        ok,
                        loc,
                    );
                    return res;
                }

                self.0.compare_exchange(current, new, success, failure)
            }

            #[inline]
            #[track_caller]
            pub fn compare_exchange_weak(
                &self,
                current: $prim,
                new: $prim,
                success: Ordering,
                failure: Ordering,
            ) -> Result<$prim, $prim> {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::CompareExchange, success, loc);
                    let res =
                        self.0
                            .compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst);
                    let (old, ok) = match res {
                        Ok(v) => (v, true),
                        Err(v) => (v, false),
                    };
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::CompareExchange,
                        success,
                        failure,
                        $to_u64(old),
                        $to_u64(if ok { new } else { old }),
                        ptr::null_mut(),
                        ok,
                        loc,
                    );
                    return res;
                }

                self.0.compare_exchange_weak(current, new, success, failure)
            }

            #[inline]
            #[track_caller]
            pub fn fetch_add(&self, val: $prim, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::FetchAdd, order, loc);
                    let old = self.0.fetch_add(val, Ordering::SeqCst);
                    let new = old.wrapping_add(val);
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::FetchAdd,
                        order,
                        Ordering::Relaxed,
                        $to_u64(old),
                        $to_u64(new),
                        ptr::null_mut(),
                        true,
                        loc,
                    );
                    return old;
                }

                self.0.fetch_add(val, order)
            }

            #[inline]
            #[track_caller]
            pub fn fetch_sub(&self, val: $prim, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::FetchSub, order, loc);
                    let old = self.0.fetch_sub(val, Ordering::SeqCst);
                    let new = old.wrapping_sub(val);
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::FetchSub,
                        order,
                        Ordering::Relaxed,
                        $to_u64(old),
                        $to_u64(new),
                        ptr::null_mut(),
                        true,
                        loc,
                    );
                    return old;
                }

                self.0.fetch_sub(val, order)
            }

            #[inline]
            #[track_caller]
            pub fn fetch_and(&self, val: $prim, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::FetchAnd, order, loc);
                    let old = self.0.fetch_and(val, Ordering::SeqCst);
                    let new = old & val;
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::FetchAnd,
                        order,
                        Ordering::Relaxed,
                        $to_u64(old),
                        $to_u64(new),
                        ptr::null_mut(),
                        true,
                        loc,
                    );
                    return old;
                }

                self.0.fetch_and(val, order)
            }

            #[inline]
            #[track_caller]
            pub fn fetch_or(&self, val: $prim, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = active_hooks() {
                    let loc = Location::caller();
                    let addr = ptr::from_ref(&self.0).addr();
                    (h.before_op)(h.ctx, addr, AtomicOpKind::FetchOr, order, loc);
                    let old = self.0.fetch_or(val, Ordering::SeqCst);
                    let new = old | val;
                    (h.after_write)(
                        h.ctx,
                        addr,
                        AtomicOpKind::FetchOr,
                        order,
                        Ordering::Relaxed,
                        $to_u64(old),
                        $to_u64(new),
                        ptr::null_mut(),
                        true,
                        loc,
                    );
                    return old;
                }

                self.0.fetch_or(val, order)
            }
        }
    };
}

impl_int_atomic!(
    AtomicI32,
    core_atomic::AtomicI32,
    i32,
    i32_to_u64,
    u64_to_i32
);
impl_int_atomic!(
    AtomicU32,
    core_atomic::AtomicU32,
    u32,
    u32_to_u64,
    u64_to_u32
);
impl_int_atomic!(AtomicU64, core_atomic::AtomicU64, u64, u64_id, u64_id);
impl_int_atomic!(
    AtomicUsize,
    core_atomic::AtomicUsize,
    usize,
    usize_to_u64,
    u64_to_usize
);

/// Transparent wrapper around [`core::sync::atomic::AtomicPtr`], preserving strict provenance.
#[repr(transparent)]
pub struct AtomicPtr<T>(core_atomic::AtomicPtr<T>);

impl<T> fmt::Debug for AtomicPtr<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<T> AtomicPtr<T> {
    #[must_use]
    #[inline]
    pub const fn new(p: *mut T) -> Self {
        Self(core_atomic::AtomicPtr::new(p))
    }

    #[must_use]
    #[inline]
    pub const fn as_raw(&self) -> &core_atomic::AtomicPtr<T> {
        &self.0
    }

    #[inline]
    #[track_caller]
    pub fn load(&self, order: Ordering) -> *mut T {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::Load, order, loc);
            let actual = self.0.load(Ordering::SeqCst);
            let ov = (h.after_load)(
                h.ctx,
                addr,
                order,
                actual.addr() as u64,
                actual.cast::<()>(),
                loc,
            );
            return if ov.val.is_some() {
                ov.ptr.cast::<T>()
            } else {
                actual
            };
        }

        self.0.load(order)
    }

    #[inline]
    #[track_caller]
    pub fn store(&self, val: *mut T, order: Ordering) {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::Store, order, loc);
            let old = self.0.swap(val, Ordering::SeqCst);
            (h.after_write)(
                h.ctx,
                addr,
                AtomicOpKind::Store,
                order,
                Ordering::Relaxed,
                old.addr() as u64,
                val.addr() as u64,
                val.cast::<()>(),
                true,
                loc,
            );
            return;
        }

        self.0.store(val, order);
    }

    #[inline]
    #[track_caller]
    pub fn swap(&self, val: *mut T, order: Ordering) -> *mut T {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::Swap, order, loc);
            let old = self.0.swap(val, Ordering::SeqCst);
            (h.after_write)(
                h.ctx,
                addr,
                AtomicOpKind::Swap,
                order,
                Ordering::Relaxed,
                old.addr() as u64,
                val.addr() as u64,
                val.cast::<()>(),
                true,
                loc,
            );
            return old;
        }

        self.0.swap(val, order)
    }

    #[inline]
    #[track_caller]
    pub fn compare_exchange(
        &self,
        current: *mut T,
        new: *mut T,
        success: Ordering,
        failure: Ordering,
    ) -> Result<*mut T, *mut T> {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::CompareExchange, success, loc);
            let res = self
                .0
                .compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst);
            let (old, ok) = match res {
                Ok(v) => (v, true),
                Err(v) => (v, false),
            };
            let after_p = if ok { new } else { old };
            (h.after_write)(
                h.ctx,
                addr,
                AtomicOpKind::CompareExchange,
                success,
                failure,
                old.addr() as u64,
                after_p.addr() as u64,
                after_p.cast::<()>(),
                ok,
                loc,
            );
            return res;
        }

        self.0.compare_exchange(current, new, success, failure)
    }

    #[inline]
    #[track_caller]
    pub fn compare_exchange_weak(
        &self,
        current: *mut T,
        new: *mut T,
        success: Ordering,
        failure: Ordering,
    ) -> Result<*mut T, *mut T> {
        #[cfg(feature = "explore")]
        if let Some(h) = active_hooks() {
            let loc = Location::caller();
            let addr = ptr::from_ref(&self.0).addr();
            (h.before_op)(h.ctx, addr, AtomicOpKind::CompareExchange, success, loc);
            let res = self
                .0
                .compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst);
            let (old, ok) = match res {
                Ok(v) => (v, true),
                Err(v) => (v, false),
            };
            let after_p = if ok { new } else { old };
            (h.after_write)(
                h.ctx,
                addr,
                AtomicOpKind::CompareExchange,
                success,
                failure,
                old.addr() as u64,
                after_p.addr() as u64,
                after_p.cast::<()>(),
                ok,
                loc,
            );
            return res;
        }

        self.0.compare_exchange_weak(current, new, success, failure)
    }
}
