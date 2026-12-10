//! `#[repr(transparent)]` wrappers over `core::sync::atomic`.
//!
//! Without `feature = "explore"` every method is an inlined pass-through. With it, layouts are
//! unchanged and each operation is routed to the handler installed by
//! [`crate::sync::explore::with_handler`], if any.

use core::fmt;
#[cfg(feature = "explore")]
use core::panic::Location;
use core::sync::atomic as core_atomic;

pub use core::sync::atomic::Ordering;

#[cfg(feature = "explore")]
use super::explore::{self, Op};

/// Atomic memory fence.
#[inline]
#[cfg_attr(feature = "explore", track_caller)]
pub fn fence(order: Ordering) {
    #[cfg(feature = "explore")]
    if let Some(h) = explore::active() {
        h.fence(order, Location::caller());
        return;
    }

    core_atomic::fence(order);
}

/// Spin-wait hint. Under exploration it tells the explorer the caller is waiting for another
/// thread: the caller does not run again until every other runnable thread has made a step.
#[inline]
#[cfg_attr(feature = "explore", track_caller)]
pub fn spin_loop() {
    #[cfg(feature = "explore")]
    if let Some(h) = explore::active() {
        h.spin(Location::caller());
        return;
    }

    core::hint::spin_loop();
}

/// Hooked forms of each operation. The handler lets one thread run at a time, so the real
/// update is a plain read followed by a plain write.
#[cfg(feature = "explore")]
mod hooked {
    use core::panic::Location;
    use core::ptr;
    use core::sync::atomic::{self as core_atomic, Ordering};

    use crate::sync::explore::{Access, ExploreHandler, Op, Word};

    pub(super) trait Cell {
        type Value: Copy + PartialEq;

        fn addr(&self) -> usize;
        fn get(&self) -> Self::Value;
        fn set(&self, value: Self::Value);
        fn word(value: Self::Value) -> Word;
        fn value(word: Word) -> Self::Value;
    }

    macro_rules! impl_int_cell {
        ($atomic:ty, $prim:ty, $via:ty) => {
            impl Cell for $atomic {
                type Value = $prim;

                fn addr(&self) -> usize {
                    ptr::from_ref(self).addr()
                }

                fn get(&self) -> $prim {
                    self.load(Ordering::SeqCst)
                }

                fn set(&self, value: $prim) {
                    self.store(value, Ordering::SeqCst);
                }

                #[allow(trivial_numeric_casts, clippy::cast_sign_loss, clippy::cast_lossless)]
                fn word(value: $prim) -> Word {
                    Word {
                        bits: (value as $via) as u64,
                        ptr: ptr::null_mut(),
                    }
                }

                #[allow(
                    trivial_numeric_casts,
                    clippy::cast_possible_truncation,
                    clippy::cast_possible_wrap,
                    clippy::cast_lossless
                )]
                fn value(word: Word) -> $prim {
                    (word.bits as $via) as $prim
                }
            }
        };
    }

    impl_int_cell!(core_atomic::AtomicI32, i32, u32);
    impl_int_cell!(core_atomic::AtomicU32, u32, u32);
    impl_int_cell!(core_atomic::AtomicU64, u64, u64);
    impl_int_cell!(core_atomic::AtomicUsize, usize, usize);

    impl Cell for core_atomic::AtomicBool {
        type Value = bool;

        fn addr(&self) -> usize {
            ptr::from_ref(self).addr()
        }

        fn get(&self) -> bool {
            self.load(Ordering::SeqCst)
        }

        fn set(&self, value: bool) {
            self.store(value, Ordering::SeqCst);
        }

        fn word(value: bool) -> Word {
            Word {
                bits: u64::from(value),
                ptr: ptr::null_mut(),
            }
        }

        fn value(word: Word) -> bool {
            word.bits != 0
        }
    }

    impl<T> Cell for core_atomic::AtomicPtr<T> {
        type Value = *mut T;

        fn addr(&self) -> usize {
            ptr::from_ref(self).addr()
        }

        fn get(&self) -> *mut T {
            self.load(Ordering::SeqCst)
        }

        fn set(&self, value: *mut T) {
            self.store(value, Ordering::SeqCst);
        }

        fn word(value: *mut T) -> Word {
            Word {
                bits: value.addr() as u64,
                ptr: value.cast(),
            }
        }

        fn value(word: Word) -> *mut T {
            word.ptr.cast()
        }
    }

    pub(super) fn load<C: Cell>(
        h: &dyn ExploreHandler,
        cell: &C,
        order: Ordering,
        loc: &'static Location<'static>,
    ) -> C::Value {
        h.begin(Access {
            addr: cell.addr(),
            op: Op::Load,
            order,
            failure: order,
            loc,
        });
        C::value(h.load(C::word(cell.get())))
    }

    /// Replaces the value with `f(old)` and returns `old`.
    pub(super) fn update<C: Cell>(
        h: &dyn ExploreHandler,
        cell: &C,
        op: Op,
        order: Ordering,
        loc: &'static Location<'static>,
        f: impl FnOnce(C::Value) -> C::Value,
    ) -> C::Value {
        h.begin(Access {
            addr: cell.addr(),
            op,
            order,
            failure: order,
            loc,
        });
        let old = cell.get();
        let new = f(old);
        cell.set(new);
        h.store(C::word(old), C::word(new));
        old
    }

    pub(super) fn compare_exchange<C: Cell>(
        h: &dyn ExploreHandler,
        cell: &C,
        current: C::Value,
        new: C::Value,
        success: Ordering,
        failure: Ordering,
        loc: &'static Location<'static>,
    ) -> Result<C::Value, C::Value> {
        h.begin(Access {
            addr: cell.addr(),
            op: Op::CompareExchange,
            order: success,
            failure,
            loc,
        });
        let old = cell.get();
        if old == current {
            cell.set(new);
            h.store(C::word(old), C::word(new));
            Ok(old)
        } else {
            Err(C::value(h.load(C::word(old))))
        }
    }
}

/// Defines one wrapper type with the operations every atomic supports.
macro_rules! atomic_wrapper {
    ($(#[$doc:meta])* $name:ident $(<$t:ident>)?, $core:ty, $prim:ty) => {
        $(#[$doc])*
        #[repr(transparent)]
        pub struct $name $(<$t>)? ($core);

        impl $(<$t>)? fmt::Debug for $name $(<$t>)? {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.0, f)
            }
        }

        impl $(<$t>)? $name $(<$t>)? {
            #[must_use]
            #[inline]
            pub const fn new(value: $prim) -> Self {
                Self(<$core>::new(value))
            }

            /// The underlying atomic. Operations on it bypass the explorer.
            #[must_use]
            #[inline]
            pub const fn as_raw(&self) -> &$core {
                &self.0
            }

            #[inline]
            #[cfg_attr(feature = "explore", track_caller)]
            pub fn load(&self, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = explore::active() {
                    return hooked::load(&*h, &self.0, order, Location::caller());
                }

                self.0.load(order)
            }

            #[inline]
            #[cfg_attr(feature = "explore", track_caller)]
            pub fn store(&self, value: $prim, order: Ordering) {
                #[cfg(feature = "explore")]
                if let Some(h) = explore::active() {
                    let loc = Location::caller();
                    let _ = hooked::update(&*h, &self.0, Op::Store, order, loc, |_| value);
                    return;
                }

                self.0.store(value, order);
            }

            #[inline]
            #[cfg_attr(feature = "explore", track_caller)]
            pub fn swap(&self, value: $prim, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = explore::active() {
                    let loc = Location::caller();
                    return hooked::update(&*h, &self.0, Op::Swap, order, loc, |_| value);
                }

                self.0.swap(value, order)
            }

            #[inline]
            #[cfg_attr(feature = "explore", track_caller)]
            pub fn compare_exchange(
                &self,
                current: $prim,
                new: $prim,
                success: Ordering,
                failure: Ordering,
            ) -> Result<$prim, $prim> {
                #[cfg(feature = "explore")]
                if let Some(h) = explore::active() {
                    let loc = Location::caller();
                    return hooked::compare_exchange(
                        &*h, &self.0, current, new, success, failure, loc,
                    );
                }

                self.0.compare_exchange(current, new, success, failure)
            }

            /// Under exploration this never fails spuriously.
            #[inline]
            #[cfg_attr(feature = "explore", track_caller)]
            pub fn compare_exchange_weak(
                &self,
                current: $prim,
                new: $prim,
                success: Ordering,
                failure: Ordering,
            ) -> Result<$prim, $prim> {
                #[cfg(feature = "explore")]
                if let Some(h) = explore::active() {
                    let loc = Location::caller();
                    return hooked::compare_exchange(
                        &*h, &self.0, current, new, success, failure, loc,
                    );
                }

                self.0.compare_exchange_weak(current, new, success, failure)
            }
        }
    };
}

/// Adds one `fetch_*` method to an integer wrapper.
macro_rules! atomic_fetch {
    ($name:ident, $prim:ty, $method:ident, $op:ident, $apply:expr) => {
        impl $name {
            #[inline]
            #[cfg_attr(feature = "explore", track_caller)]
            pub fn $method(&self, value: $prim, order: Ordering) -> $prim {
                #[cfg(feature = "explore")]
                if let Some(h) = explore::active() {
                    let loc = Location::caller();
                    let apply: fn($prim, $prim) -> $prim = $apply;
                    return hooked::update(&*h, &self.0, Op::$op, order, loc, |old| {
                        apply(old, value)
                    });
                }

                self.0.$method(value, order)
            }
        }
    };
}

macro_rules! atomic_int {
    ($(#[$doc:meta])* $name:ident, $core:ty, $prim:ty) => {
        atomic_wrapper!($(#[$doc])* $name, $core, $prim);
        atomic_fetch!($name, $prim, fetch_add, FetchAdd, <$prim>::wrapping_add);
        atomic_fetch!($name, $prim, fetch_sub, FetchSub, <$prim>::wrapping_sub);
        atomic_fetch!($name, $prim, fetch_and, FetchAnd, |a, b| a & b);
        atomic_fetch!($name, $prim, fetch_or, FetchOr, |a, b| a | b);
    };
}

atomic_wrapper!(
    /// Wrapper around [`core::sync::atomic::AtomicBool`].
    AtomicBool,
    core_atomic::AtomicBool,
    bool
);
atomic_wrapper!(
    /// Wrapper around [`core::sync::atomic::AtomicPtr`].
    AtomicPtr<T>,
    core_atomic::AtomicPtr<T>,
    *mut T
);
atomic_int!(
    /// Wrapper around [`core::sync::atomic::AtomicI32`].
    AtomicI32,
    core_atomic::AtomicI32,
    i32
);
atomic_int!(
    /// Wrapper around [`core::sync::atomic::AtomicU32`].
    AtomicU32,
    core_atomic::AtomicU32,
    u32
);
atomic_int!(
    /// Wrapper around [`core::sync::atomic::AtomicU64`].
    AtomicU64,
    core_atomic::AtomicU64,
    u64
);
atomic_int!(
    /// Wrapper around [`core::sync::atomic::AtomicUsize`].
    AtomicUsize,
    core_atomic::AtomicUsize,
    usize
);
