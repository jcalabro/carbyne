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

//! Strongly typed time primitives, explicit [`Clock`] capability, and arena-backed [`TimerWheel`].

#[forbid(unsafe_code)]
pub mod civil;
#[forbid(unsafe_code)]
mod clock;
#[forbid(unsafe_code)]
mod duration;
#[forbid(unsafe_code)]
mod instant;
#[forbid(unsafe_code)]
mod wheel;

pub use carbyne_sys::os::time::ClockId;
pub use civil::{
    Date, DateTime, HlcTimestamp, HybridLogicalClock, TimeOfDay, TimeParseError, UtcOffset,
    Weekday, format_http_date, format_http_date_into, parse_http_date, parse_http_date_with_pivot,
};
pub use clock::{Clock, ManualClock, OsClock};
pub use duration::Duration;
pub use instant::{Deadline, Instant, UnixTimestamp};
pub use wheel::{TimerToken, TimerWheel, TimerWheelError};

// SAFETY: `Duration` is `#[repr(transparent)]` over `u64` (`0` = `Duration::ZERO`).
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for Duration {}

// SAFETY: `Instant` is `#[repr(transparent)]` over `u64` (`0` = `Instant::EPOCH`).
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for Instant {}

// SAFETY: `Deadline` is `#[repr(transparent)]` over `Instant` (`0` = `Deadline::IMMEDIATE`).
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for Deadline {}

// SAFETY: `UnixTimestamp` is `#[repr(C)]` `{ secs: i64, subsec_nanos: u32 }`; all-zeros is `UNIX_EPOCH`.
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for UnixTimestamp {}

// SAFETY: `TimerToken` is `#[repr(transparent)]` over `NonZeroU64`, so `Option<TimerToken>::None` is `0`.
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::NonZeroZeroable for TimerToken {}

// SAFETY: `HlcTimestamp` is `#[repr(transparent)]` over `u64` (`0` = `HlcTimestamp::ZERO`).
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for HlcTimestamp {}

/// Extension methods on [`carbyne_alloc::Arena`] for carving timer wheels.
pub trait ArenaTimeExt<'a> {
    fn carve_timer_wheel(
        &mut self,
        capacity: u32,
        tick: Duration,
        start: Instant,
    ) -> Result<TimerWheel<'a>, TimerWheelError>;
}

impl<'a> ArenaTimeExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_timer_wheel(
        &mut self,
        capacity: u32,
        tick: Duration,
        start: Instant,
    ) -> Result<TimerWheel<'a>, TimerWheelError> {
        TimerWheel::new_in(self, capacity, tick, start)
    }
}
