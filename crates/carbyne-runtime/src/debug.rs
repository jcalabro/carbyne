use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use carbyne_alloc::Zeroable;
use carbyne_io::InFlightOpMeta;

/// Magic header (`"CRBYNDBG"`) identifying [`DebugRoot`] in live memory or core dumps.
pub const DEBUG_ROOT_MAGIC: u64 = 0x4352_4259_4E44_4247;

/// Schema version of [`DebugRoot`], [`ShardDebugHeader`], and [`TaskHeader`].
pub const DEBUG_ROOT_VERSION: u32 = 1;

/// Maximum concurrent shards indexable through [`__CARBYNE_DEBUG_ROOT`].
pub const MAX_DEBUG_SHARDS: usize = 256;

/// Execution state of a task slot in [`TaskHeader`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskExecState {
    Free = 0,
    Runnable = 1,
    Running = 2,
    Waiting = 3,
}

/// Discriminant for [`WaitReason`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitKind {
    None = 0,
    Running = 1,
    Yielded = 2,
    Timer = 3,
    Io = 4,
    Semaphore = 5,
    Mutex = 6,
    Gate = 7,
    ChannelSend = 8,
    ChannelRecv = 9,
    SmpCall = 10,
    JoinTask = 11,
}

/// Compact 24-byte `#[repr(C)]` typed wait-edge descriptor for zero-stop `microscope` inspection
/// and `SimEngine` wait-graph deadlock cycle detection.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WaitReason {
    /// Primary target identifier (`deadline_ns`, `op_key_raw`, resource `id`, `target_task_raw`, or `dst_shard`).
    pub primary_id: u64,

    /// Secondary argument (`needed_permits`, `handle_id`, or `owner_task_raw`).
    pub secondary_arg: u64,

    /// [`WaitKind`] discriminant.
    pub kind: u8,

    /// Optional [`carbyne_io::OpCode`] byte when `kind == WaitKind::Io`.
    pub io_opcode: u8,

    pub reserved: [u8; 6],
}

const _: () = assert!(size_of::<WaitReason>() == 24);

// SAFETY: All-zero bytes represent `WaitKind::None` with zeroed integer fields.
#[allow(unsafe_code)]
unsafe impl Zeroable for WaitReason {}

impl WaitReason {
    pub const NONE: Self = Self {
        primary_id: 0,
        secondary_arg: 0,
        kind: WaitKind::None as u8,
        io_opcode: 0,
        reserved: [0; 6],
    };

    pub const RUNNING: Self = Self {
        primary_id: 0,
        secondary_arg: 0,
        kind: WaitKind::Running as u8,
        io_opcode: 0,
        reserved: [0; 6],
    };

    pub const YIELDED: Self = Self {
        primary_id: 0,
        secondary_arg: 0,
        kind: WaitKind::Yielded as u8,
        io_opcode: 0,
        reserved: [0; 6],
    };

    #[must_use]
    #[inline]
    pub const fn timer(deadline_ns: u64) -> Self {
        Self {
            primary_id: deadline_ns,
            secondary_arg: 0,
            kind: WaitKind::Timer as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn io(op_key_raw: u64, io_opcode: u8, handle_id: i32) -> Self {
        Self {
            primary_id: op_key_raw,
            secondary_arg: handle_id.cast_unsigned() as u64,
            kind: WaitKind::Io as u8,
            io_opcode,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn semaphore(sem_id: u64, needed: u32) -> Self {
        Self {
            primary_id: sem_id,
            secondary_arg: needed as u64,
            kind: WaitKind::Semaphore as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn mutex(mutex_id: u64, owner_task_raw: u64) -> Self {
        Self {
            primary_id: mutex_id,
            secondary_arg: owner_task_raw,
            kind: WaitKind::Mutex as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn gate(gate_id: u64) -> Self {
        Self {
            primary_id: gate_id,
            secondary_arg: 0,
            kind: WaitKind::Gate as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn channel_send(chan_id: u64) -> Self {
        Self {
            primary_id: chan_id,
            secondary_arg: 0,
            kind: WaitKind::ChannelSend as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn channel_recv(chan_id: u64) -> Self {
        Self {
            primary_id: chan_id,
            secondary_arg: 0,
            kind: WaitKind::ChannelRecv as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn smp_call(dst_shard: u16) -> Self {
        Self {
            primary_id: dst_shard as u64,
            secondary_arg: 0,
            kind: WaitKind::SmpCall as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn join_task(target_task_raw: u64) -> Self {
        Self {
            primary_id: target_task_raw,
            secondary_arg: 0,
            kind: WaitKind::JoinTask as u8,
            io_opcode: 0,
            reserved: [0; 6],
        }
    }

    #[must_use]
    #[inline]
    pub const fn kind(&self) -> WaitKind {
        match self.kind {
            1 => WaitKind::Running,
            2 => WaitKind::Yielded,
            3 => WaitKind::Timer,
            4 => WaitKind::Io,
            5 => WaitKind::Semaphore,
            6 => WaitKind::Mutex,
            7 => WaitKind::Gate,
            8 => WaitKind::ChannelSend,
            9 => WaitKind::ChannelRecv,
            10 => WaitKind::SmpCall,
            11 => WaitKind::JoinTask,
            _ => WaitKind::None,
        }
    }
}

/// Contiguous `#[repr(C, align(64))]` Glass-Box task descriptor (`64` bytes, exact single cache line)
/// readable externally via `process_vm_readv` without pausing shard threads.
///
/// Bytes `0..32` hold hot spawn/poll/retire fields; bytes `32..64` hold wait-edge and telemetry fields.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct TaskHeader {
    pub task_key_raw: u64,
    pub spawn_pc: usize,
    pub span_id: u64,
    pub poll_count: u32,
    pub state: u8,
    pub sched_group: u8,
    pub slab_class: u8,
    pub wait_kind: u8,
    pub wait_primary: u64,
    pub wait_secondary: u64,
    pub total_cpu_ns: u64,
    pub max_poll_ns: u32,
    pub wait_io_opcode: u8,
    pub reserved: [u8; 3],
}

const _: () = assert!(size_of::<TaskHeader>() == 64);

impl TaskHeader {
    #[must_use]
    #[inline]
    pub const fn spawned(
        task_key_raw: u64,
        sched_group: u8,
        slab_class: u8,
        spawn_pc: usize,
        span_id: u64,
    ) -> Self {
        Self {
            task_key_raw,
            spawn_pc,
            span_id,
            poll_count: 0,
            state: TaskExecState::Runnable as u8,
            sched_group,
            slab_class,
            wait_kind: WaitKind::None as u8,
            wait_primary: 0,
            wait_secondary: 0,
            total_cpu_ns: 0,
            max_poll_ns: 0,
            wait_io_opcode: 0,
            reserved: [0; 3],
        }
    }

    /// Initializes the 32-byte hot half on spawn (bytes `32..64` remain zeroed by invariant).
    #[inline]
    pub const fn init_spawned_fast(
        &mut self,
        task_key_raw: u64,
        sched_group: u8,
        slab_class: u8,
        spawn_pc: usize,
        span_id: u64,
    ) {
        self.task_key_raw = task_key_raw;
        self.spawn_pc = spawn_pc;
        self.span_id = span_id;
        self.poll_count = 0;
        self.state = TaskExecState::Runnable as u8;
        self.sched_group = sched_group;
        self.slab_class = slab_class;
        self.wait_kind = WaitKind::None as u8;
    }

    #[inline]
    pub const fn clear_wait_reason(&mut self) {
        if self.wait_kind >= WaitKind::Timer as u8 {
            self.wait_primary = 0;
            self.wait_secondary = 0;
            self.wait_io_opcode = 0;
        }

        self.wait_kind = WaitKind::None as u8;
    }

    #[inline]
    pub const fn mark_free(&mut self) {
        self.task_key_raw = 0;
        self.state = TaskExecState::Free as u8;
        if self.wait_kind >= WaitKind::Timer as u8 {
            self.wait_primary = 0;
            self.wait_secondary = 0;
            self.wait_io_opcode = 0;
        }

        self.wait_kind = WaitKind::None as u8;
    }

    #[must_use]
    #[inline]
    pub const fn wait_reason(&self) -> WaitReason {
        WaitReason {
            primary_id: self.wait_primary,
            secondary_arg: self.wait_secondary,
            kind: self.wait_kind,
            io_opcode: self.wait_io_opcode,
            reserved: [0; 6],
        }
    }

    #[inline]
    pub const fn set_wait_reason(&mut self, reason: WaitReason) {
        self.wait_primary = reason.primary_id;
        self.wait_secondary = reason.secondary_arg;
        self.wait_kind = reason.kind;
        self.wait_io_opcode = reason.io_opcode;
    }
}

// SAFETY: All-zero bytes represent a `Free` `TaskHeader`.
#[allow(unsafe_code)]
unsafe impl Zeroable for TaskHeader {}

/// Allocation-free 64-bucket base-2 logarithmic latency histogram (`O(1)` lock-free recording).
///
/// Bucket `0` counts `0`, bucket `b` (`1..=63`) counts values in `[2^(b-1), 2^b - 1]`.
#[repr(C)]
#[derive(Debug)]
pub struct Log2Hist {
    pub buckets: [AtomicU64; 64],
    pub count: AtomicU64,
}

impl Default for Log2Hist {
    fn default() -> Self {
        Self::new()
    }
}

impl Log2Hist {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; 64],
            count: AtomicU64::new(0),
        }
    }

    #[must_use]
    #[inline]
    pub const fn bucket_for(value: u64) -> usize {
        if value == 0 {
            0
        } else {
            (64 - value.leading_zeros()) as usize
        }
    }

    /// Records `value` in `O(1)` using relaxed shard-local atomic stores (`~1.5 ns`, tear-free for
    /// external `microscope` readers).
    #[inline]
    pub fn record(&self, value: u64) {
        let idx = Self::bucket_for(value).min(63);
        if let Some(cell) = self.buckets.get(idx) {
            let cur = cell.load(Ordering::Relaxed);
            cell.store(cur.wrapping_add(1), Ordering::Relaxed);
        }

        let total = self.count.load(Ordering::Relaxed);
        self.count.store(total.wrapping_add(1), Ordering::Relaxed);
    }

    #[must_use]
    #[inline]
    pub fn total_count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Returns the upper bound of the bucket containing `quantile_num / quantile_den` (e.g. `99, 100`).
    #[must_use]
    pub fn quantile_upper_bound(&self, quantile_num: u64, quantile_den: u64) -> u64 {
        let total = self.total_count();
        if total == 0 || quantile_den == 0 {
            return 0;
        }

        #[allow(clippy::cast_possible_truncation)]
        let target = ((u128::from(total) * u128::from(quantile_num.min(quantile_den)))
            .div_ceil(u128::from(quantile_den))) as u64;
        let mut acc = 0u64;
        for (b, cell) in self.buckets.iter().enumerate() {
            acc = acc.saturating_add(cell.load(Ordering::Relaxed));
            if acc >= target {
                return if b == 0 {
                    0
                } else if b >= 64 {
                    u64::MAX
                } else {
                    (1u64 << b).wrapping_sub(1)
                };
            }
        }

        u64::MAX
    }
}

/// Per-shard `#[repr(C)]` Glass-Box header registered in [`__CARBYNE_DEBUG_ROOT`].
#[repr(C)]
#[derive(Debug)]
pub struct ShardDebugHeader {
    pub magic: u64,
    pub shard_id: u16,
    pub node_id: u16,
    pub active_tasks: AtomicU32,
    pub tick_epoch: AtomicU64,
    pub poll_start_ns: AtomicU64,
    pub cached_now_ns: AtomicU64,
    pub tasks_ptr: *const TaskHeader,
    pub tasks_cap: u32,
    pub inflight_io_cap: u32,
    pub inflight_io_ptr: *const InFlightOpMeta,
    pub poll_ns_hist: Log2Hist,
    pub queue_delay_ns_hist: Log2Hist,
    pub io_latency_ns_hist: Log2Hist,
}

// SAFETY: `ShardDebugHeader` fields exposed cross-thread are atomics or immutable base/len pointers
// valid for the lifetime of the shard registration.
#[allow(unsafe_code)]
unsafe impl Send for ShardDebugHeader {}

// SAFETY: External readers inspect atomic heartbeats and contiguous `#[repr(C)]` tables.
#[allow(unsafe_code)]
unsafe impl Sync for ShardDebugHeader {}

impl ShardDebugHeader {
    #[must_use]
    pub const fn new(
        node_id: u16,
        shard_id: u16,
        tasks_ptr: *const TaskHeader,
        tasks_cap: u32,
        inflight_io_ptr: *const InFlightOpMeta,
        inflight_io_cap: u32,
    ) -> Self {
        Self {
            magic: DEBUG_ROOT_MAGIC,
            shard_id,
            node_id,
            active_tasks: AtomicU32::new(0),
            tick_epoch: AtomicU64::new(0),
            poll_start_ns: AtomicU64::new(0),
            cached_now_ns: AtomicU64::new(0),
            tasks_ptr,
            tasks_cap,
            inflight_io_cap,
            inflight_io_ptr,
            poll_ns_hist: Log2Hist::new(),
            queue_delay_ns_hist: Log2Hist::new(),
            io_latency_ns_hist: Log2Hist::new(),
        }
    }
}

/// Process-global symbol-anchored introspection table for `microscope` (`process_vm_readv`) and crash dumps.
#[repr(C)]
#[derive(Debug)]
pub struct DebugRoot {
    pub magic: u64,
    pub version: u32,
    pub max_shards: u32,
    pub registered_count: AtomicU32,
    pub reserved: u32,
    pub shards: [AtomicPtr<ShardDebugHeader>; MAX_DEBUG_SHARDS],
}

impl DebugRoot {
    #[allow(clippy::cast_possible_truncation)]
    const fn new() -> Self {
        Self {
            magic: DEBUG_ROOT_MAGIC,
            version: DEBUG_ROOT_VERSION,
            max_shards: MAX_DEBUG_SHARDS as u32,
            registered_count: AtomicU32::new(0),
            reserved: 0,
            shards: [const { AtomicPtr::new(ptr::null_mut()) }; MAX_DEBUG_SHARDS],
        }
    }

    /// Registers `header` into the first free slot (preferring `header.shard_id` when unoccupied),
    /// returning the assigned slot index for automatic deregistration on shard teardown.
    pub fn register(&self, header: &ShardDebugHeader) -> Option<usize> {
        let ptr_mut = ptr::from_ref(header).cast_mut();
        let preferred = (header.shard_id as usize) & (MAX_DEBUG_SHARDS - 1);
        if let Some(slot) = self.shards.get(preferred)
            && slot
                .compare_exchange(
                    ptr::null_mut(),
                    ptr_mut,
                    Ordering::Release,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            let _ = self.registered_count.fetch_add(1, Ordering::Relaxed);
            return Some(preferred);
        }

        for (idx, slot) in self.shards.iter().enumerate() {
            if slot
                .compare_exchange(
                    ptr::null_mut(),
                    ptr_mut,
                    Ordering::Release,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                let _ = self.registered_count.fetch_add(1, Ordering::Relaxed);
                return Some(idx);
            }
        }

        None
    }

    /// Deregisters a previously registered [`ShardDebugHeader`] before its [`carbyne_alloc::Arena`] drops.
    pub fn unregister(&self, slot_idx: usize, header: &ShardDebugHeader) {
        let ptr_mut = ptr::from_ref(header).cast_mut();
        if let Some(slot) = self.shards.get(slot_idx)
            && slot
                .compare_exchange(
                    ptr_mut,
                    ptr::null_mut(),
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            let _ = self.registered_count.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Symbol-anchored global root discoverable by `microscope` via ELF `.symtab` without DWARF unwinding.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub static __CARBYNE_DEBUG_ROOT: DebugRoot = DebugRoot::new();
