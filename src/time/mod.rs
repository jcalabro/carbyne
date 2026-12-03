//! Strongly typed time primitives, explicit [`Clock`] capability, and arena-backed [`TimerWheel`].

#![forbid(unsafe_code)]

mod clock;
mod duration;
mod instant;
mod wheel;

pub use clock::{Clock, ManualClock, OsClock};
pub use duration::Duration;
pub use instant::{Deadline, Instant, UnixTimestamp};
pub use wheel::{TimerToken, TimerWheel, TimerWheelError};
