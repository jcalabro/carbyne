//! What an observed shard reports about its reactor and its file I/O.

use carbyne_io::{IoPool, OpCode, OpDescriptor};
use carbyne_ops::semconv::{
    ErrorType, FILE_OPERATION_DURATION, IO_ACTIVE_OPERATIONS, IO_BUFFERS, RUNTIME_POLLS,
    RUNTIME_REFUSED_TASKS, RUNTIME_TASKS, RUNTIME_TICK_DURATION,
};
use carbyne_ops::{Counter, Gauge, Histogram, ShardTelemetry};
use carbyne_sys::OsError;
use carbyne_time::{Duration, Instant};

/// Start of an operation that is not timed.
pub(crate) const UNTIMED: Instant = Instant::from_nanos(u64::MAX);

/// Whether the disk alone decides how long an operation takes.
///
/// An offset of `u64::MAX` means the current position. It is also how pipes and terminals are
/// read, where the time is spent waiting for whoever writes to them.
pub(crate) const fn is_on_file(op: &OpDescriptor) -> bool {
    match op {
        OpDescriptor::ReadAt { offset, .. } | OpDescriptor::WriteAt { offset, .. } => {
            *offset != u64::MAX
        }
        OpDescriptor::Fsync { .. }
        | OpDescriptor::Fallocate { .. }
        | OpDescriptor::Ftruncate { .. }
        | OpDescriptor::OpenAt2 { .. }
        | OpDescriptor::StatAt { .. }
        | OpDescriptor::Fstat { .. }
        | OpDescriptor::UnlinkAt { .. }
        | OpDescriptor::RenameAt { .. }
        | OpDescriptor::MkdirAt { .. } => true,
        _ => false,
    }
}

/// Place of a file operation in [`carbyne_ops::semconv::FILE_OPERATIONS`].
const fn operation_index(opcode: u8) -> u64 {
    const READ: u8 = OpCode::ReadAt as u8;
    const WRITE: u8 = OpCode::WriteAt as u8;
    const FSYNC: u8 = OpCode::Fsync as u8;
    const FDATASYNC: u8 = OpCode::Fdatasync as u8;
    const OPEN: u8 = OpCode::OpenAt2 as u8;
    match opcode {
        READ => 0,
        WRITE => 1,
        FSYNC | FDATASYNC => 2,
        OPEN => 3,
        _ => 4,
    }
}

pub(crate) struct ShardObserver<'a> {
    tel: ShardTelemetry<'a>,
    ticks: Histogram<'a, Duration>,
    polls: Counter<'a>,
    tasks: Gauge<'a>,
    refused: Counter<'a>,
    operations: Gauge<'a>,
}

impl<'a> ShardObserver<'a> {
    pub(crate) fn new(tel: ShardTelemetry<'a>) -> Self {
        Self {
            tel,
            ticks: tel.histogram(RUNTIME_TICK_DURATION, []),
            polls: tel.counter(RUNTIME_POLLS, []),
            tasks: tel.gauge(RUNTIME_TASKS, []),
            refused: tel.counter(RUNTIME_REFUSED_TASKS, []),
            operations: tel.gauge(IO_ACTIVE_OPERATIONS, []),
        }
    }

    pub(crate) fn task_refused(&self) {
        self.refused.inc();
    }

    pub(crate) fn ticked(&self, took: Duration, polls: usize) {
        self.ticks.record(took);
        self.polls.add(polls as u64);
    }

    pub(crate) fn set_load(&self, tasks: u32, operations: u32, buffers: Option<&IoPool<'_>>) {
        self.tasks.set(i64::from(tasks));
        self.operations.set(i64::from(operations));
        if let Some(pool) = buffers {
            let used = pool.in_use();
            let idle = pool.capacity().saturating_sub(used);
            for (state, count) in (0..).zip([idle, used]) {
                let count = i64::try_from(count).unwrap_or(i64::MAX);
                self.tel.gauge(IO_BUFFERS, [state]).set(count);
            }
        }
    }

    pub(crate) fn file_operation(&self, opcode: u8, took: Duration, err: Option<OsError>) {
        let error = err.map_or(ErrorType::None, |e| ErrorType::from_os(e.kind()));
        let labels = [operation_index(opcode), error as u64];
        self.tel
            .histogram(FILE_OPERATION_DURATION, labels)
            .record(took);
    }
}
