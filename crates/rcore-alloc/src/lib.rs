#![no_std]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Static OS memory reservation and zero-free `TigerStyle` allocation primitives.
//!
//! Typical lifecycle:
//! 1. Reserve and pre-fault a single `MemoryMap` from the OS once at startup.
//! 2. Obtain the root `Arena` via `MemoryMap::arena` and partition static budgets across
//!    subsystems (`Arena::split`), per-tick scratch scopes (`Scratch`), and fixed-slot
//!    reusable object pools (`Pool` / `Lease`).
//! 3. Run the application with zero runtime OS allocations and zero page faults.
//! 4. Drop or explicitly `MemoryMap::unmap` at shutdown once all borrows end.

mod arena;
mod map;
mod pool;

use core::cell::{Cell, UnsafeCell};
use core::mem::MaybeUninit;
use core::num::{
    NonZeroI8, NonZeroI16, NonZeroI32, NonZeroI64, NonZeroIsize, NonZeroU8, NonZeroU16, NonZeroU32,
    NonZeroU64, NonZeroUsize, Saturating, Wrapping,
};
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicBool, AtomicI8, AtomicI16, AtomicI32, AtomicI64, AtomicIsize, AtomicPtr, AtomicU8,
    AtomicU16, AtomicU32, AtomicU64, AtomicUsize,
};

use rcore_sys::{Errno, Fd, PageFaults, ShardId};

pub use arena::{Arena, Scratch};
pub use map::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
pub use pool::{Lease, Pool};

const MAX_ALLOC_BYTES: usize = isize::MAX as usize;

/// Validated power-of-two byte alignment (`1..=(1 << (usize::BITS - 2))`, i.e. `<= isize::MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Align(usize);

impl Align {
    pub const BYTE: Self = Self(1);
    pub const CACHE_LINE: Self = Self(64);
    pub const CACHE_LINE_128: Self = Self(128);
    pub const SECTOR_512: Self = Self(512);
    pub const PAGE_4K: Self = Self(4096);
    pub const PAGE_16K: Self = Self(16_384);
    pub const PAGE_64K: Self = Self(65_536);
    pub const HUGE_2M: Self = Self(2 * 1024 * 1024);
    pub const HUGE_1G: Self = Self(1024 * 1024 * 1024);

    /// Creates an `Align` if `bytes` is a power of two not exceeding `isize::MAX as usize`.
    #[must_use]
    pub const fn new(bytes: usize) -> Option<Self> {
        if bytes.is_power_of_two() && bytes <= MAX_ALLOC_BYTES {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// Returns the natural alignment of `T`.
    #[must_use]
    pub const fn of<T>() -> Self {
        Self(align_of::<T>())
    }

    #[must_use]
    pub const fn as_usize(self) -> usize {
        self.0
    }

    #[must_use]
    pub const fn max(self, other: Self) -> Self {
        if self.0 >= other.0 { self } else { other }
    }
}

/// Errors returned when reserving or configuring an OS `MemoryMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MapError {
    /// Requested byte size is zero or exceeds `isize::MAX` after page rounding.
    InvalidSize,
    /// Configured `page_size` is smaller than `4096` or not a power of two.
    InvalidPageSize,
    /// Incompatible configuration options (e.g. guard overflow or sub-hugepage guards on `hugetlbfs`).
    InvalidConfig,
    /// Underlying OS syscall failed with `Errno`.
    Sys(Errno),
}

/// Errors returned when slicing or allocating from an `Arena` or `Pool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllocError {
    /// Remaining capacity or available pool slots cannot satisfy the request.
    OutOfMemory,
    /// Size or alignment calculation overflowed `isize::MAX`.
    LayoutOverflow,
    /// Requested alignment exceeds the root `MemoryMap`'s guaranteed alignment.
    AlignmentExceedsBase,
}

#[must_use]
pub(crate) const fn round_up_pow2(value: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match value.checked_add(mask) {
        Some(sum) => Some(sum & !mask),
        None => None,
    }
}

/// Marker trait for types whose all-zero byte representation (`0x00` repeated `size_of::<Self>()`)
/// is a valid initialized value.
///
/// # Safety
///
/// Implementors must guarantee that `size_of::<Self>()` zero bytes satisfy both language bit
/// validity and all safety invariants of `Self` (e.g. never `NonNull<T>`, references, or `NonZero*`).
#[allow(unsafe_code)]
pub unsafe trait Zeroable: Sized {}

macro_rules! impl_zeroable_primitives {
    ($($ty:ty),* $(,)?) => {
        $(
            // SAFETY: All-zero bit patterns are valid for primitive scalar and atomic types.
            #[allow(unsafe_code)]
            unsafe impl Zeroable for $ty {}
        )*
    };
}

impl_zeroable_primitives!(
    (),
    bool,
    char,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    f32,
    f64,
    AtomicBool,
    AtomicU8,
    AtomicU16,
    AtomicU32,
    AtomicU64,
    AtomicUsize,
    AtomicI8,
    AtomicI16,
    AtomicI32,
    AtomicI64,
    AtomicIsize,
);

// SAFETY: Null raw pointers have an all-zero representation.
#[allow(unsafe_code)]
unsafe impl<T> Zeroable for *const T {}

// SAFETY: Null mutable raw pointers have an all-zero representation.
#[allow(unsafe_code)]
unsafe impl<T> Zeroable for *mut T {}

// SAFETY: `AtomicPtr<T>` has the same layout and all-zero null validity as `*mut T`.
#[allow(unsafe_code)]
unsafe impl<T> Zeroable for AtomicPtr<T> {}

/// Marker trait for types whose [`Option`] niche uses the all-zero bit pattern for `None`,
/// enabling `Option<Self>: Zeroable` across downstream crates under Rust's orphan rules.
///
/// # Safety
///
/// Implementors must guarantee that `Option<Self>` represents `None` with `size_of::<Option<Self>>()`
/// all-zero bytes (e.g. `NonNull<T>`, `NonZero*`, or `#[repr(transparent)]` wrappers over them).
#[allow(unsafe_code)]
pub unsafe trait NonZeroZeroable: Sized {}

// SAFETY: Every `NonZeroZeroable` guarantees `Option<T>::None` is represented by all-zero bytes.
#[allow(unsafe_code)]
unsafe impl<T: NonZeroZeroable> Zeroable for Option<T> {}

// SAFETY: Rust guarantees null-pointer niche optimization for `Option<NonNull<T>>`, representing `None` as all-zeros.
#[allow(unsafe_code)]
unsafe impl<T> NonZeroZeroable for NonNull<T> {}

// SAFETY: Any byte pattern (including all-zeros) is valid for `MaybeUninit<T>`.
#[allow(unsafe_code)]
unsafe impl<T> Zeroable for MaybeUninit<T> {}

// SAFETY: `Cell<T>` is `#[repr(transparent)]` over `T`.
#[allow(unsafe_code)]
unsafe impl<T: Zeroable> Zeroable for Cell<T> {}

// SAFETY: `UnsafeCell<T>` is `#[repr(transparent)]` over `T`.
#[allow(unsafe_code)]
unsafe impl<T: Zeroable> Zeroable for UnsafeCell<T> {}

// SAFETY: `Wrapping<T>` is `#[repr(transparent)]` over `T`.
#[allow(unsafe_code)]
unsafe impl<T: Zeroable> Zeroable for Wrapping<T> {}

// SAFETY: `Saturating<T>` is `#[repr(transparent)]` over `T`.
#[allow(unsafe_code)]
unsafe impl<T: Zeroable> Zeroable for Saturating<T> {}

// SAFETY: `[T; N]` is contiguous `N` instances of `T` with no extra invariants.
#[allow(unsafe_code)]
unsafe impl<T: Zeroable, const N: usize> Zeroable for [T; N] {}

// SAFETY: Single-element tuple field is `Zeroable`.
#[allow(unsafe_code)]
unsafe impl<A: Zeroable> Zeroable for (A,) {}

// SAFETY: Every tuple field is `Zeroable` and any padding bytes accept `0x00`.
#[allow(unsafe_code)]
unsafe impl<A: Zeroable, B: Zeroable> Zeroable for (A, B) {}

// SAFETY: Every tuple field is `Zeroable` and any padding bytes accept `0x00`.
#[allow(unsafe_code)]
unsafe impl<A: Zeroable, B: Zeroable, C: Zeroable> Zeroable for (A, B, C) {}

// SAFETY: Every tuple field is `Zeroable` and any padding bytes accept `0x00`.
#[allow(unsafe_code)]
unsafe impl<A: Zeroable, B: Zeroable, C: Zeroable, D: Zeroable> Zeroable for (A, B, C, D) {}

macro_rules! impl_nonzero_zeroable {
    ($($nz:ty),* $(,)?) => {
        $(
            // SAFETY: Rust guarantees niche layout for `Option<NonZero*>` with `None` as all-zeros.
            #[allow(unsafe_code)]
            unsafe impl NonZeroZeroable for $nz {}
        )*
    };
}

impl_nonzero_zeroable!(
    NonZeroU8,
    NonZeroU16,
    NonZeroU32,
    NonZeroU64,
    NonZeroUsize,
    NonZeroI8,
    NonZeroI16,
    NonZeroI32,
    NonZeroI64,
    NonZeroIsize,
);

// SAFETY: `Fd` is `#[repr(transparent)]` over `i32` (`0` = `Fd::STDIN`).
#[allow(unsafe_code)]
unsafe impl Zeroable for Fd {}

// SAFETY: `PageFaults` is `#[repr(C)]` `{ minor: u64, major: u64 }`.
#[allow(unsafe_code)]
unsafe impl Zeroable for PageFaults {}

// SAFETY: `ShardId` is `#[repr(transparent)]` over `u16` (`0` = `ShardId::ZERO`).
#[allow(unsafe_code)]
unsafe impl Zeroable for ShardId {}

// SAFETY: `FutexWord` is `#[repr(transparent)]` over `AtomicU32`, where `0u32` is valid.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
unsafe impl Zeroable for rcore_sys::sys::futex::FutexWord {}
