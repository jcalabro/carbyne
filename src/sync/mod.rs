//! Two-tier share-nothing synchronization primitives:
//! 1. `!Send` shard-local primitives (`Semaphore`, `Gate`, `LocalMutex`, `LocalChannel`) with zero
//!    atomics, strict FIFO fairness, and cancellation-proof permit/lock conservation.
//! 2. Cross-shard `ForeignLease` / `ForeignIoBuf` return channels (and Phase 6 `SmpMesh` 128B SPSC rings).

pub mod channel;
pub mod gate;
pub mod mutex;
pub mod sem;
#[cfg(target_os = "linux")]
pub mod smp;

pub use crate::io::{ForeignIoBuf, ForeignLease, ForeignLocalLease, ForeignPool};
pub use channel::{ChannelRecvFuture, ChannelSendError, ChannelSendFuture, LocalChannel};
pub use gate::{Gate, GateCloseFuture, GateClosedError, GateGuard};
pub use mutex::{LocalMutex, LocalMutexGuard, LocalMutexLock};
pub use sem::{Semaphore, SemaphoreAcquire, SemaphorePermit};
#[cfg(target_os = "linux")]
pub use smp::{
    SleepDecision, SmpEndpoint, SmpLocal, SmpMesh, SmpReactorBinding, SmpRecvAnyFuture,
    SmpRecvFuture, SmpSendError, SmpSendFuture,
};
