//! What a failed exploration reports.

use core::fmt;
use core::panic::Location;
use core::sync::atomic::Ordering;

use super::MemoryModel;

/// Why an exploration failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// A thread body (`thread` names it) or the scenario's final check returned an error.
    Invariant {
        message: &'static str,
        thread: Option<&'static str>,
    },
    /// No thread can run, and the threads in the `blocked` bit mask wait for a wake.
    Deadlock { blocked: u8 },
    /// One execution took more than `max_steps` steps, which usually means a livelock.
    StepLimit,
    /// The explorer could not start.
    Setup(&'static str),
}

/// One step of an execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Load,
    Store,
    Swap,
    FetchAdd,
    FetchSub,
    FetchAnd,
    FetchOr,
    CompareExchange,
    CompareExchangeFailed,
    Fence,
    SpinLoop,
    /// A wait that returned at once because the value was not the expected one.
    WaitMismatch,
    WaitBlocked,
    WaitWoken,
    WaitTimedOut,
    Wake,
}

#[derive(Debug, Clone, Copy)]
pub struct TraceEvent {
    pub thread: usize,
    pub event: Event,
    pub order: Ordering,
    pub addr: usize,
    /// Value read, or the value a write replaced.
    pub old: u64,
    /// Value written. For [`Event::Wake`], the number of threads woken.
    pub new: u64,
    /// For a load that returned an old value: the step that stored it, zero if it is the
    /// value the location started with.
    pub stale: Option<u32>,
    pub loc: &'static Location<'static>,
}

/// A failed execution: why it failed, what ran, and how to run it again.
#[derive(Debug, Clone, Copy)]
pub struct Failure<'a> {
    pub scenario: &'static str,
    pub strategy: &'static str,
    pub model: MemoryModel,
    pub kind: FailureKind,
    /// Number of the failing execution, from one.
    pub execution: u64,
    pub threads: &'a [&'static str],
    pub trace: &'a [TraceEvent],
    /// Choices that reproduce the execution through [`super::Strategy::Replay`].
    pub replay: &'a [u8],
}

/// Longest trace tail printed in a report.
const SHOWN: usize = 256;

impl Failure<'_> {
    fn thread(&self, index: usize) -> &'static str {
        self.threads.get(index).copied().unwrap_or("?")
    }

    fn write_event(&self, f: &mut fmt::Formatter<'_>, step: usize, e: &TraceEvent) -> fmt::Result {
        let name = match e.event {
            Event::Load => "load",
            Event::Store => "store",
            Event::Swap => "swap",
            Event::FetchAdd => "fetch_add",
            Event::FetchSub => "fetch_sub",
            Event::FetchAnd => "fetch_and",
            Event::FetchOr => "fetch_or",
            Event::CompareExchange | Event::CompareExchangeFailed => "compare_exchange",
            Event::Fence => "fence",
            Event::SpinLoop => "spin_loop",
            Event::WaitMismatch | Event::WaitBlocked | Event::WaitWoken | Event::WaitTimedOut => {
                "wait"
            }
            Event::Wake => "wake",
        };
        write!(f, "  {step:>5}  {:<14} {name}", self.thread(e.thread))?;
        match e.event {
            Event::SpinLoop
            | Event::WaitMismatch
            | Event::WaitBlocked
            | Event::WaitWoken
            | Event::WaitTimedOut
            | Event::Wake => {}
            _ => write!(f, "({:?})", e.order)?,
        }
        if e.addr != 0 {
            write!(f, " {:#x}", e.addr)?;
        }
        match e.event {
            Event::Load => {
                write!(f, " = {:#x}", e.old)?;
                match e.stale {
                    None => {}
                    Some(0) => write!(f, " (stale: the initial value)")?,
                    Some(step) => write!(f, " (stale: stored at step {step})")?,
                }
            }
            Event::Store
            | Event::Swap
            | Event::FetchAdd
            | Event::FetchSub
            | Event::FetchAnd
            | Event::FetchOr
            | Event::CompareExchange => write!(f, " {:#x} -> {:#x}", e.old, e.new)?,
            Event::CompareExchangeFailed => write!(f, " failed, found {:#x}", e.old)?,
            Event::WaitMismatch => write!(f, " returns, value is {:#x}", e.old)?,
            Event::WaitBlocked => write!(f, " blocks, value is {:#x}", e.old)?,
            Event::WaitWoken => write!(f, " woken")?,
            Event::WaitTimedOut => write!(f, " timed out")?,
            Event::Wake => write!(f, " woke {}", e.new)?,
            Event::Fence | Event::SpinLoop => {}
        }
        writeln!(
            f,
            "  at {}:{}:{}",
            e.loc.file(),
            e.loc.line(),
            e.loc.column()
        )
    }
}

impl fmt::Display for Failure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "explore: scenario `{}` failed ({}, {})",
            self.scenario,
            self.strategy,
            self.model.name()
        )?;
        match self.kind {
            FailureKind::Invariant {
                message,
                thread: Some(thread),
            } => writeln!(f, "  reason: thread `{thread}` reported: {message}")?,
            FailureKind::Invariant {
                message,
                thread: None,
            } => writeln!(f, "  reason: final check reported: {message}")?,
            FailureKind::Deadlock { blocked } => {
                write!(f, "  reason: deadlock, nothing can wake:")?;
                for index in 0..self.threads.len() {
                    if blocked & (1 << index) != 0 {
                        write!(f, " `{}`", self.thread(index))?;
                    }
                }
                writeln!(f)?;
            }
            FailureKind::StepLimit => writeln!(
                f,
                "  reason: step limit reached after {} steps (livelock, or raise max_steps)",
                self.trace.len()
            )?,
            FailureKind::Setup(message) => writeln!(f, "  reason: {message}")?,
        }
        writeln!(f, "  execution: {}", self.execution)?;

        write!(f, "  replay: CARBYNE_EXPLORE_REPLAY=")?;
        for (i, choice) in self.replay.iter().enumerate() {
            write!(f, "{}{choice}", if i == 0 { "" } else { "," })?;
        }
        writeln!(f)?;

        let skipped = self.trace.len().saturating_sub(SHOWN);
        if skipped != 0 {
            writeln!(f, "  ... {skipped} earlier steps not shown")?;
        }
        for (index, event) in self.trace.iter().enumerate().skip(skipped) {
            self.write_event(f, index + 1, event)?;
        }
        Ok(())
    }
}
