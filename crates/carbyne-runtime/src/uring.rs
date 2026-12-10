//! Freestanding zero-`libc` Linux `io_uring` completion driver (`x86_64` & `aarch64`).
//!
//! Implements progressive 3-tier capability probing, `NO_MMAP` arena-carved rings, fixed/cloned
//! DMA buffers, direct descriptors, provided buffer rings, and lossless `IORING_SQ_CQ_OVERFLOW`.

#![cfg_attr(miri, allow(dead_code, unused_variables))]

use core::cell::Cell;
use core::fmt;
use core::mem::{align_of, offset_of, size_of};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicI32, AtomicU16, AtomicU32, Ordering};

use crate::RuntimeError;
use carbyne_alloc::{Align, AllocError, Arena, Zeroable};
use carbyne_collections::{BitSet, RingBuf, SlotKey};
use carbyne_io::{
    Completion, CompletionFlags, FILE_STAT_WIRE_BYTES, Interest, IoPool, KernelIoVec, OpDescriptor,
    OrphanedOpen, RawIoHandle, StagedOpView, Submission,
};
use carbyne_net::SockAddrStorage;
use carbyne_path::{FallocateMode, OpenHow, RenameFlags, ResolveFlags, UnlinkFlags};
use carbyne_sys::os::linux::{self as os_linux, AsRawFd, FromRawFd};
use carbyne_sys::{ErrorKind, Fd, OsError};
use carbyne_time::Duration;

const LINUX_STATX_BASIC_STATS: u32 = 0x0000_07ff;
const LINUX_AT_SYMLINK_NOFOLLOW: u32 = 0x0100;
const LINUX_AT_REMOVEDIR: u32 = 0x0200;
const LINUX_AT_EMPTY_PATH: u32 = 0x1000;
const LINUX_RENAME_NOREPLACE: u32 = 1 << 0;
const LINUX_RENAME_EXCHANGE: u32 = 1 << 1;
const LINUX_FALLOC_FL_KEEP_SIZE: u32 = 0x01;
const LINUX_FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
const LINUX_SOCK_NONBLOCK: u32 = 0o0_004_000;
const LINUX_SOCK_CLOEXEC: u32 = 0o2_000_000;
const LINUX_POLLIN: u32 = 0x0001;
const LINUX_POLLPRI: u32 = 0x0002;
const LINUX_POLLOUT: u32 = 0x0004;
const LINUX_POLLERR: u32 = 0x0008;
const LINUX_POLLHUP: u32 = 0x0010;
const LINUX_EXDEV: i32 = 18;
const LINUX_ECANCELED: i32 = 125;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct LinuxOpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const _: () = assert!(size_of::<LinuxOpenHow>() == 24);

fn translate_path_open_how(
    how: OpenHow,
    direct_io: bool,
    fixed_file: bool,
) -> Result<LinuxOpenHow, OsError> {
    let eff = if direct_io {
        how.with_direct().map_err(|_| OsError::invalid_input())?
    } else {
        how
    };

    let (flags, resolve) = os_linux::translate_open_flags(
        eff.open_flags().to_os(),
        eff.resolve_flags().to_os(),
        fixed_file,
    );
    Ok(LinuxOpenHow {
        flags,
        mode: u64::from(eff.file_mode().bits()),
        resolve,
    })
}

const fn translate_fallocate_mode(mode: FallocateMode) -> u32 {
    let mut out = 0u32;
    if mode.contains(FallocateMode::KEEP_SIZE) {
        out |= LINUX_FALLOC_FL_KEEP_SIZE;
    }
    if mode.contains(FallocateMode::PUNCH_HOLE) {
        out |= LINUX_FALLOC_FL_PUNCH_HOLE | LINUX_FALLOC_FL_KEEP_SIZE;
    }
    out
}

const fn translate_unlink_flags(flags: UnlinkFlags) -> u32 {
    if flags.contains(UnlinkFlags::REMOVEDIR) {
        LINUX_AT_REMOVEDIR
    } else {
        0
    }
}

const fn translate_rename_flags(flags: RenameFlags) -> u32 {
    let mut out = 0u32;
    if flags.contains(RenameFlags::NOREPLACE) {
        out |= LINUX_RENAME_NOREPLACE;
    }
    if flags.contains(RenameFlags::EXCHANGE) {
        out |= LINUX_RENAME_EXCHANGE;
    }
    out
}

const fn translate_interest(interest: Interest) -> u32 {
    let mut out = 0u32;
    if interest.contains(Interest::READABLE) {
        out |= LINUX_POLLIN;
    }
    if interest.contains(Interest::PRIORITY) {
        out |= LINUX_POLLPRI;
    }
    if interest.contains(Interest::WRITABLE) {
        out |= LINUX_POLLOUT;
    }
    if interest.contains(Interest::ERROR) {
        out |= LINUX_POLLERR;
    }
    if interest.contains(Interest::HANGUP) {
        out |= LINUX_POLLHUP;
    }
    out
}

// ============================================================================
// Linux 7.1+ `io_uring` UAPI Constants (`include/uapi/linux/io_uring.h`)
// ============================================================================

pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IOSQE_IO_DRAIN: u8 = 1 << 1;
pub const IOSQE_IO_LINK: u8 = 1 << 2;
pub const IOSQE_IO_HARDLINK: u8 = 1 << 3;
pub const IOSQE_ASYNC: u8 = 1 << 4;
pub const IOSQE_BUFFER_SELECT: u8 = 1 << 5;
pub const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;

pub const IORING_FILE_INDEX_ALLOC: u32 = !0u32;

pub const IORING_SETUP_CQSIZE: u32 = 1 << 3;
pub const IORING_SETUP_CLAMP: u32 = 1 << 4;
pub const IORING_SETUP_SUBMIT_ALL: u32 = 1 << 7;
pub const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
pub const IORING_SETUP_TASKRUN_FLAG: u32 = 1 << 9;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;
pub const IORING_SETUP_NO_MMAP: u32 = 1 << 14;
pub const IORING_SETUP_NO_SQARRAY: u32 = 1 << 16;

pub const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
pub const IORING_FEAT_NODROP: u32 = 1 << 1;
pub const IORING_FEAT_SUBMIT_STABLE: u32 = 1 << 2;
pub const IORING_FEAT_RW_CUR_POS: u32 = 1 << 3;
pub const IORING_FEAT_FAST_POLL: u32 = 1 << 5;
pub const IORING_FEAT_EXT_ARG: u32 = 1 << 8;
pub const IORING_FEAT_CQE_SKIP: u32 = 1 << 11;
pub const IORING_FEAT_REG_REG_RING: u32 = 1 << 13;
pub const IORING_FEAT_MIN_TIMEOUT: u32 = 1 << 15;
pub const IORING_FEAT_NO_IOWAIT: u32 = 1 << 17;

pub const IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;
pub const IORING_SQ_CQ_OVERFLOW: u32 = 1 << 1;
pub const IORING_SQ_TASKRUN: u32 = 1 << 2;

pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
pub const IORING_ENTER_EXT_ARG: u32 = 1 << 3;
pub const IORING_ENTER_REGISTERED_RING: u32 = 1 << 4;
pub const IORING_ENTER_NO_IOWAIT: u32 = 1 << 7;

pub const IORING_OFF_SQ_RING: u64 = 0;
pub const IORING_OFF_CQ_RING: u64 = 0x0800_0000;
pub const IORING_OFF_SQES: u64 = 0x1000_0000;

pub const IORING_OP_NOP: u8 = 0;
pub const IORING_OP_READV: u8 = 1;
pub const IORING_OP_WRITEV: u8 = 2;
pub const IORING_OP_FSYNC: u8 = 3;
pub const IORING_OP_READ_FIXED: u8 = 4;
pub const IORING_OP_WRITE_FIXED: u8 = 5;
pub const IORING_OP_POLL_ADD: u8 = 6;
pub const IORING_OP_SENDMSG: u8 = 9;
pub const IORING_OP_RECVMSG: u8 = 10;
pub const IORING_OP_TIMEOUT: u8 = 11;
pub const IORING_OP_ACCEPT: u8 = 13;
pub const IORING_OP_ASYNC_CANCEL: u8 = 14;
pub const IORING_OP_CONNECT: u8 = 16;
pub const IORING_OP_FALLOCATE: u8 = 17;
pub const IORING_OP_CLOSE: u8 = 19;
pub const IORING_OP_STATX: u8 = 21;
pub const IORING_OP_READ: u8 = 22;
pub const IORING_OP_WRITE: u8 = 23;
pub const IORING_OP_SEND: u8 = 26;
pub const IORING_OP_RECV: u8 = 27;
pub const IORING_OP_OPENAT2: u8 = 28;
pub const IORING_OP_SHUTDOWN: u8 = 34;
pub const IORING_OP_RENAMEAT: u8 = 35;
pub const IORING_OP_UNLINKAT: u8 = 36;
pub const IORING_OP_MKDIRAT: u8 = 37;
pub const IORING_OP_MSG_RING: u8 = 40;
pub const IORING_OP_SOCKET: u8 = 45;
pub const IORING_OP_SEND_ZC: u8 = 47;
pub const IORING_OP_FIXED_FD_INSTALL: u8 = 54;
pub const IORING_OP_FTRUNCATE: u8 = 55;
pub const IORING_OP_BIND: u8 = 56;
pub const IORING_OP_LISTEN: u8 = 57;

pub const IORING_FSYNC_DATASYNC: u32 = 1 << 0;
pub const IORING_ASYNC_CANCEL_ALL: u32 = 1 << 0;
pub const IORING_ACCEPT_MULTISHOT: u16 = 1 << 0;
pub const IORING_RECV_MULTISHOT: u16 = 1 << 1;
pub const IORING_RECVSEND_FIXED_BUF: u16 = 1 << 2;
pub const IORING_MSG_DATA: u64 = 0;

pub const IORING_CQE_F_BUFFER: u32 = 1 << 0;
pub const IORING_CQE_F_MORE: u32 = 1 << 1;
pub const IORING_CQE_F_SOCK_NONEMPTY: u32 = 1 << 2;
pub const IORING_CQE_F_NOTIF: u32 = 1 << 3;
pub const IORING_CQE_F_BUF_MORE: u32 = 1 << 4;
pub const IORING_CQE_F_SKIP: u32 = 1 << 5;

pub const IORING_REGISTER_BUFFERS: u32 = 0;
pub const IORING_UNREGISTER_BUFFERS: u32 = 1;
pub const IORING_REGISTER_FILES: u32 = 2;
pub const IORING_UNREGISTER_FILES: u32 = 3;
pub const IORING_REGISTER_PROBE: u32 = 8;
pub const IORING_REGISTER_FILES2: u32 = 13;
pub const IORING_REGISTER_BUFFERS2: u32 = 15;
pub const IORING_REGISTER_RING_FDS: u32 = 20;
pub const IORING_UNREGISTER_RING_FDS: u32 = 21;
pub const IORING_REGISTER_PBUF_RING: u32 = 22;
pub const IORING_UNREGISTER_PBUF_RING: u32 = 23;
pub const IORING_REGISTER_FILE_ALLOC_RANGE: u32 = 25;
pub const IORING_REGISTER_CLONE_BUFFERS: u32 = 30;
pub const IORING_REGISTER_SEND_MSG_RING: u32 = 31;
pub const IORING_REGISTER_USE_REGISTERED_RING: u32 = 1 << 31;

pub const IORING_RSRC_REGISTER_SPARSE: u32 = 1 << 0;
pub const IO_URING_OP_SUPPORTED: u16 = 1 << 0;
pub const IOU_PBUF_RING_INC: u16 = 2;

const MSG_NOSIGNAL: u32 = 0x4000;
const PBUF_BGID_DEFAULT: u16 = 0;
const FIXED_SLAB_CHUNK_SHIFT: usize = 30;
const FIXED_SLAB_CHUNK_BYTES: usize = 1usize << FIXED_SLAB_CHUNK_SHIFT;
const MAX_FIXED_SLAB_CHUNKS: usize = 64;

// ============================================================================
// Kernel UAPI `#[repr(C)]` Structures & Compile-Time Layout Proofs
// ============================================================================

/// 64-byte `struct io_uring_sqe` submission queue entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringSqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub file_index: u32,
    pub addr3: u64,
    pub pad2: u64,
}

// SAFETY: `IoUringSqe` consists exclusively of primitive integer fields.
#[allow(unsafe_code)]
unsafe impl Zeroable for IoUringSqe {}

impl IoUringSqe {
    #[must_use]
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            opcode: 0,
            flags: 0,
            ioprio: 0,
            fd: 0,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data: 0,
            buf_index: 0,
            personality: 0,
            file_index: 0,
            addr3: 0,
            pad2: 0,
        }
    }
}

const _: () = {
    assert!(size_of::<IoUringSqe>() == 64);
    assert!(align_of::<IoUringSqe>() == 8);
    assert!(offset_of!(IoUringSqe, opcode) == 0);
    assert!(offset_of!(IoUringSqe, flags) == 1);
    assert!(offset_of!(IoUringSqe, ioprio) == 2);
    assert!(offset_of!(IoUringSqe, fd) == 4);
    assert!(offset_of!(IoUringSqe, off) == 8);
    assert!(offset_of!(IoUringSqe, addr) == 16);
    assert!(offset_of!(IoUringSqe, len) == 24);
    assert!(offset_of!(IoUringSqe, op_flags) == 28);
    assert!(offset_of!(IoUringSqe, user_data) == 32);
    assert!(offset_of!(IoUringSqe, buf_index) == 40);
    assert!(offset_of!(IoUringSqe, personality) == 42);
    assert!(offset_of!(IoUringSqe, file_index) == 44);
    assert!(offset_of!(IoUringSqe, addr3) == 48);
    assert!(offset_of!(IoUringSqe, pad2) == 56);
};

/// 16-byte `struct io_uring_cqe` completion queue entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoUringCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

// SAFETY: `IoUringCqe` consists exclusively of primitive integer fields.
#[allow(unsafe_code)]
unsafe impl Zeroable for IoUringCqe {}

const _: () = {
    assert!(size_of::<IoUringCqe>() == 16);
    assert!(align_of::<IoUringCqe>() == 8);
    assert!(offset_of!(IoUringCqe, user_data) == 0);
    assert!(offset_of!(IoUringCqe, res) == 8);
    assert!(offset_of!(IoUringCqe, flags) == 12);
};

/// 40-byte `struct io_sqring_offsets`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// 40-byte `struct io_cqring_offsets`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// 120-byte `struct io_uring_params`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: IoSqringOffsets,
    pub cq_off: IoCqringOffsets,
}

const _: () = {
    assert!(size_of::<IoSqringOffsets>() == 40);
    assert!(size_of::<IoCqringOffsets>() == 40);
    assert!(size_of::<IoUringParams>() == 120);
    assert!(offset_of!(IoUringParams, sq_off) == 40);
    assert!(offset_of!(IoUringParams, cq_off) == 80);
    assert!(offset_of!(IoUringParams, sq_off) + offset_of!(IoSqringOffsets, user_addr) == 0x48);
    assert!(offset_of!(IoUringParams, cq_off) + offset_of!(IoCqringOffsets, user_addr) == 0x70);
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringProbeOp {
    pub op: u8,
    pub resv: u8,
    pub flags: u16,
    pub resv2: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct IoUringProbe64 {
    pub last_op: u8,
    pub ops_len: u8,
    pub resv: u16,
    pub resv2: [u32; 3],
    pub ops: [IoUringProbeOp; 64],
}

const _: () = {
    assert!(size_of::<IoUringProbeOp>() == 8);
    assert!(size_of::<IoUringProbe64>() == 16 + 64 * 8);
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringGeteventsArg {
    pub sigmask: u64,
    pub sigmask_sz: u32,
    pub min_wait_usec: u32,
    pub ts: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringRsrcRegister {
    pub nr: u32,
    pub flags: u32,
    pub resv2: u64,
    pub data: u64,
    pub tags: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringRsrcUpdate {
    pub offset: u32,
    pub resv: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringCloneBuffers {
    pub src_fd: u32,
    pub flags: u32,
    pub src_off: u32,
    pub dst_off: u32,
    pub nr: u32,
    pub pad: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringFileIndexRange {
    pub off: u32,
    pub len: u32,
    pub resv: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringBuf {
    pub addr: u64,
    pub len: u32,
    pub bid: u16,
    pub resv: u16,
}

// SAFETY: `IoUringBuf` consists exclusively of primitive integer fields.
#[allow(unsafe_code)]
unsafe impl Zeroable for IoUringBuf {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringBufReg {
    pub ring_addr: u64,
    pub ring_entries: u32,
    pub bgid: u16,
    pub flags: u16,
    pub min_left: u32,
    pub resv: [u32; 5],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StatxTimestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub reserved: i32,
}

/// 256-byte `struct statx` verified against `include/uapi/linux/stat.h` AND `SimStorage`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct LinuxStatx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub spare0: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: StatxTimestamp,
    pub stx_btime: StatxTimestamp,
    pub stx_ctime: StatxTimestamp,
    pub stx_mtime: StatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    pub stx_subvol: u64,
    pub stx_atomic_write_unit_min: u32,
    pub stx_atomic_write_unit_max: u32,
    pub stx_atomic_write_segments_max: u32,
    pub stx_dio_read_offset_align: u32,
    pub stx_atomic_write_unit_max_opt: u32,
    pub spare2: [u32; 1],
    pub spare3: [u64; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct LinuxMsgHdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    pad0: u32,
    msg_iov: *mut KernelIoVec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    pad1: i32,
}

const _: () = {
    assert!(size_of::<KernelTimespec>() == 16);
    assert!(size_of::<IoUringGeteventsArg>() == 24);
    assert!(size_of::<IoUringRsrcRegister>() == 32);
    assert!(size_of::<IoUringRsrcUpdate>() == 16);
    assert!(size_of::<IoUringCloneBuffers>() == 32);
    assert!(size_of::<IoUringFileIndexRange>() == 16);
    assert!(size_of::<IoUringBuf>() == 16);
    assert!(size_of::<IoUringBufReg>() == 40);
    assert!(size_of::<LinuxStatx>() == 256);
    assert!(offset_of!(LinuxStatx, stx_blksize) == 4);
    assert!(offset_of!(LinuxStatx, stx_nlink) == 16);
    assert!(offset_of!(LinuxStatx, stx_mode) == 28);
    assert!(offset_of!(LinuxStatx, stx_size) == 40);
    assert!(offset_of!(LinuxStatx, stx_blocks) == 48);
    assert!(size_of::<LinuxMsgHdr>() == 56);
};

// ============================================================================
// 3-Tier Capability Probing & Deterministic Test Masking
// ============================================================================

/// Selected Linux `io_uring` capability tier after startup probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UringTier {
    /// Linux 6.12 – 7.3+: `NO_MMAP | NO_SQARRAY | DEFER_TASKRUN | SINGLE_ISSUER | min_wait_usec`.
    Tier1Optimal,

    /// Linux 6.1 – 6.11 LTS: `SINGLE_ISSUER | COOP_TASKRUN | DEFER_TASKRUN` + `SINGLE_MMAP` + multishot.
    Tier2ModernLts,

    /// Linux 5.10 / 5.15 LTS floor: `CQSIZE | CLAMP`, single-shot auto-rearm, `eventfd` wakeup.
    Tier3Baseline,
}

pub use crate::BufRegMode;

/// Capability mask allowing tests to force Tier 1, Tier 2, Tier 3, memlock fallback, or `ENOSYS`
/// deterministically on any host kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KernelCapMask(u32);

impl KernelCapMask {
    const ALLOW_RING_SETUP: u32 = 1 << 0;
    const ALLOW_NO_MMAP: u32 = 1 << 1;
    const ALLOW_NO_SQARRAY: u32 = 1 << 2;
    const ALLOW_SINGLE_ISSUER: u32 = 1 << 3;
    const ALLOW_DEFER_TASKRUN: u32 = 1 << 4;
    const ALLOW_COOP_TASKRUN: u32 = 1 << 5;
    const ALLOW_REGISTERED_RING: u32 = 1 << 6;
    const ALLOW_NO_IOWAIT: u32 = 1 << 7;
    const ALLOW_MIN_TIMEOUT: u32 = 1 << 8;
    const ALLOW_EXT_ARG: u32 = 1 << 9;
    const ALLOW_FIXED_BUFFERS: u32 = 1 << 10;
    const ALLOW_CLONE_BUFFERS: u32 = 1 << 11;
    const ALLOW_SPARSE_FILES: u32 = 1 << 12;
    const ALLOW_PBUF_RING: u32 = 1 << 13;
    const ALLOW_PBUF_INC: u32 = 1 << 14;
    const ALLOW_MULTISHOT_ACCEPT: u32 = 1 << 15;
    const ALLOW_MULTISHOT_RECV: u32 = 1 << 16;
    const ALLOW_RECVSEND_FIXED: u32 = 1 << 17;
    const ALLOW_SEND_ZC: u32 = 1 << 18;
    const ALLOW_MSG_RING: u32 = 1 << 19;
    const ALLOW_OP_FTRUNCATE: u32 = 1 << 20;

    /// Enables full automatic probing up to Tier 1 Optimal.
    pub const ALL: Self = Self(0x001F_FFFF);

    /// Alias for [`Self::ALL`] used when asserting Tier-1 selection on 6.12+ kernels.
    pub const TIER1_OPTIMAL: Self = Self::ALL;

    /// Masks off 6.5+/6.12+ features to exercise the exact Tier-2 Modern LTS (`SINGLE_MMAP` +
    /// standard `PBUF_RING` + `MSG_RING`) path even on 7.x hosts.
    pub const TIER2_MODERN_LTS: Self = Self(
        Self::ALLOW_RING_SETUP
            | Self::ALLOW_SINGLE_ISSUER
            | Self::ALLOW_DEFER_TASKRUN
            | Self::ALLOW_COOP_TASKRUN
            | Self::ALLOW_EXT_ARG
            | Self::ALLOW_FIXED_BUFFERS
            | Self::ALLOW_SPARSE_FILES
            | Self::ALLOW_PBUF_RING
            | Self::ALLOW_MULTISHOT_ACCEPT
            | Self::ALLOW_MULTISHOT_RECV
            | Self::ALLOW_SEND_ZC
            | Self::ALLOW_MSG_RING,
    );

    /// Masks off 5.18+/6.x features to exercise the exact Tier-3 Baseline (`CQSIZE | CLAMP`,
    /// single-shot multishot auto-rearm, `-1` file table, `eventfd` wakeup, `ftruncate` syscall
    /// fallback) even on 7.x hosts.
    pub const TIER3_BASELINE: Self =
        Self(Self::ALLOW_RING_SETUP | Self::ALLOW_EXT_ARG | Self::ALLOW_FIXED_BUFFERS);

    /// Simulates a pre-`io_uring` or seccomp-restricted kernel returning `ENOSYS`.
    pub const SIMULATE_ENOSYS: Self = Self(0);

    #[must_use]
    #[inline]
    pub const fn without_fixed_buffers(self) -> Self {
        Self(self.0 & !(Self::ALLOW_FIXED_BUFFERS | Self::ALLOW_CLONE_BUFFERS))
    }

    #[must_use]
    #[inline]
    pub const fn without_ext_arg(self) -> Self {
        Self(self.0 & !Self::ALLOW_EXT_ARG)
    }

    #[must_use]
    #[inline]
    pub const fn without_send_zc(self) -> Self {
        Self(self.0 & !Self::ALLOW_SEND_ZC)
    }

    #[must_use]
    #[inline]
    pub const fn without_ftruncate(self) -> Self {
        Self(self.0 & !Self::ALLOW_OP_FTRUNCATE)
    }

    #[inline]
    const fn allows(self, bit: u32) -> bool {
        (self.0 & bit) != 0
    }
}

impl Default for KernelCapMask {
    #[inline]
    fn default() -> Self {
        Self::ALL
    }
}

/// Concrete kernel capabilities discovered at ring initialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProbedCaps {
    pub tier: UringTier,
    pub no_mmap: bool,
    pub no_sqarray: bool,
    pub single_issuer: bool,
    pub defer_taskrun: bool,
    pub coop_taskrun: bool,
    pub registered_ring: bool,
    pub no_iowait: bool,
    pub min_timeout: bool,
    pub ext_arg: bool,
    pub pbuf_ring: bool,
    pub pbuf_inc: bool,
    pub clone_buffers: bool,
    pub sparse_files: bool,
    pub direct_descriptors: bool,
    pub multishot_accept: bool,
    pub multishot_recv: bool,
    pub recvsend_fixed_buf: bool,
    pub op_send_zc: bool,
    pub op_msg_ring: bool,
    pub cqe_skip_success: bool,
    pub op_ftruncate: bool,
    pub op_socket: bool,
    pub op_bind_listen: bool,
}

/// Configuration for carving and initializing a [`LinuxUring`] instance.
#[derive(Debug, Clone, Copy)]
pub struct UringConfig {
    /// Requested SQ ring entries (`8..=32768`, rounded up to power of two).
    pub sq_entries: u32,

    /// Requested CQ ring entries (`>= sq_entries`, rounded up to power of two; e.g. `128` for CQ overflow torture).
    pub cq_entries: u32,

    /// Maximum concurrent `InFlightTable` slots for pinned kernel `OpSidecar` descriptors.
    pub max_inflight_ops: u32,

    /// Shard-private direct descriptor table capacity (`0` disables direct descriptor table).
    pub direct_file_capacity: u32,

    /// Optional provided buffer ring entry count (`0` disables, otherwise power-of-two `<= 16384`).
    pub pbuf_entries: u16,

    /// Opt-in incremental provided-buffer consumption (`IOU_PBUF_RING_INC`, Linux 6.12+).
    /// When `false` (default), each completion consumes a whole buffer; when `true`, the kernel
    /// packs multiple receives into one buffer and sets [`CompletionFlags::BUF_MORE`] until full.
    pub pbuf_incremental: bool,

    /// Optional sub-batch coalescing wait window in microseconds on Tier 1 (`IORING_FEAT_MIN_TIMEOUT`).
    pub min_wait_usec: u32,

    /// Capability filter (`KernelCapMask::ALL` in production).
    pub cap_mask: KernelCapMask,
}

impl UringConfig {
    #[must_use]
    pub const fn new(sq_entries: u32, max_inflight_ops: u32) -> Self {
        let sq = if sq_entries < 8 { 8 } else { sq_entries };
        Self {
            sq_entries: sq,
            cq_entries: sq.saturating_mul(2),
            max_inflight_ops: if max_inflight_ops == 0 {
                256
            } else {
                max_inflight_ops
            },
            direct_file_capacity: 256,
            pbuf_entries: 0,
            pbuf_incremental: false,
            min_wait_usec: 0,
            cap_mask: KernelCapMask::ALL,
        }
    }
}

impl Default for UringConfig {
    #[inline]
    fn default() -> Self {
        Self::new(256, 256)
    }
}

// ============================================================================
// Provided Buffer Ring (`IORING_REGISTER_PBUF_RING` + Tier-3 Software Fallback)
// ============================================================================

#[derive(Clone, Copy)]
struct SwProvidedBuf {
    addr: u64,
    len: u32,
    bid: u16,
}

#[repr(C)]
struct PbufSlotShared {
    addr: Cell<u64>,
    len: Cell<u32>,
    bid: Cell<u16>,
    tail: AtomicU16,
}

// SAFETY: All-zero bytes form a valid `PbufSlotShared` (`Cell` scalars + `AtomicU16`).
#[allow(unsafe_code)]
unsafe impl Zeroable for PbufSlotShared {}

const _: () = {
    assert!(size_of::<PbufSlotShared>() == 16);
    assert!(align_of::<PbufSlotShared>() == 8);
    assert!(offset_of!(PbufSlotShared, tail) == 14);
};

/// Arena-carved provided buffer group (`bgid = 0`) supporting kernel `IOU_PBUF_RING_INC` (Tier 1),
/// standard `IORING_REGISTER_PBUF_RING` (Tier 2), and transparent userspace selection (Tier 3 / Miri).
pub struct ProvidedBufGroup<'a> {
    ring: &'a [PbufSlotShared],
    mask: u16,
    capacity: u16,
    bgid: u16,
    local_tail: u16,
    in_ring_count: u16,
    kernel_registered: bool,
    incremental: bool,
    inc_offsets: &'a mut [u32],
    sw_ring: Option<RingBuf<'a, SwProvidedBuf>>,
}

impl fmt::Debug for ProvidedBufGroup<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvidedBufGroup")
            .field("capacity", &self.capacity)
            .field("bgid", &self.bgid)
            .field("kernel_registered", &self.kernel_registered)
            .field("incremental", &self.incremental)
            .finish()
    }
}

impl<'a> ProvidedBufGroup<'a> {
    /// Carves a power-of-two `io_uring_buf_ring` from `arena` without issuing syscalls (Miri-safe!).
    pub fn new_unregistered_in(
        arena: &mut Arena<'a>,
        entries: u16,
        bgid: u16,
        with_sw_fallback: bool,
    ) -> Result<Self, AllocError> {
        if entries == 0 || !entries.is_power_of_two() || entries > 16_384 {
            return Err(AllocError::LayoutOverflow);
        }

        let ring_align = arena.base_alignment().min(Align::PAGE_64K);
        let ring = arena.alloc_zeroed_aligned::<PbufSlotShared>(entries as usize, ring_align)?;
        let inc_offsets = arena.alloc_zeroed::<u32>(entries as usize)?;

        let sw_ring = if with_sw_fallback {
            Some(RingBuf::new_in(arena, entries as usize)?)
        } else {
            None
        };

        Ok(Self {
            ring,
            mask: entries - 1,
            capacity: entries,
            bgid,
            local_tail: 0,
            in_ring_count: 0,
            kernel_registered: false,
            incremental: false,
            inc_offsets,
            sw_ring,
        })
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> u16 {
        self.capacity
    }

    #[must_use]
    #[inline]
    pub const fn bgid(&self) -> u16 {
        self.bgid
    }

    #[must_use]
    #[inline]
    pub const fn is_incremental(&self) -> bool {
        self.incremental
    }

    #[must_use]
    #[inline]
    pub const fn is_kernel_registered(&self) -> bool {
        self.kernel_registered
    }

    #[must_use]
    #[inline]
    pub const fn available_in_ring(&self) -> u16 {
        self.in_ring_count
    }

    /// Publishes one DMA buffer `(bid, ptr, len)` into the provided buffer ring without ever
    /// overwriting `bufs[0].resv` (`ring->tail` at byte offset `14`), returning `false` if the
    /// ring already holds `capacity` unconsumed buffers.
    pub fn try_publish_one(&mut self, bid: u16, ptr: *mut u8, len: u32) -> bool {
        if self.in_ring_count >= self.capacity {
            return false;
        }

        if let Some(sw) = &mut self.sw_ring
            && sw
                .try_push(SwProvidedBuf {
                    addr: ptr.addr() as u64,
                    len,
                    bid,
                })
                .is_err()
        {
            return false;
        }

        if let Some(off_slot) = self.inc_offsets.get_mut(bid as usize) {
            *off_slot = 0;
        }

        let slot = (self.local_tail & self.mask) as usize;
        if let Some(entry) = self.ring.get(slot) {
            entry.addr.set(ptr.addr() as u64);
            entry.len.set(len);
            entry.bid.set(bid);
        }

        let new_tail = self.local_tail.wrapping_add(1);
        self.local_tail = new_tail;
        self.in_ring_count = self.in_ring_count.saturating_add(1);

        if let Some(head) = self.ring.first() {
            head.tail.store(new_tail, Ordering::Release);
        }

        true
    }

    /// Publishes one DMA buffer `(bid, ptr, len)` when space is available in the ring.
    pub fn publish_one(&mut self, bid: u16, ptr: *mut u8, len: u32) {
        let _ = self.try_publish_one(bid, ptr, len);
    }

    /// Accounts an incremental or whole-buffer completion consuming `bytes` from `bid`
    /// (`buf_more = cqe.flags.has_buffer_more()`), returning `(start_offset, end_offset)` inside `bid`.
    pub fn consume_cqe_window(&mut self, bid: u16, bytes: u32, buf_more: bool) -> (usize, usize) {
        let cur_off = self.inc_offsets.get(bid as usize).copied().unwrap_or(0);
        let start = cur_off as usize;
        let end = start.saturating_add(bytes as usize);

        if buf_more && self.incremental {
            if let Some(slot) = self.inc_offsets.get_mut(bid as usize) {
                *slot = cur_off.saturating_add(bytes);
            }
        } else if let Some(slot) = self.inc_offsets.get_mut(bid as usize) {
            *slot = 0;
        }

        (start, end)
    }

    /// Retires one slot in pure-userspace/Miri tests where no kernel `reap_batch` runs.
    pub const fn retire_mock_slot(&mut self) {
        if let Some(sw) = &mut self.sw_ring {
            let _ = sw.pop();
        }

        self.in_ring_count = self.in_ring_count.saturating_sub(1);
    }

    #[inline]
    const fn on_kernel_buffer_retired(&mut self, _bid: u16, buf_more: bool) {
        if !(buf_more && self.incremental) {
            self.in_ring_count = self.in_ring_count.saturating_sub(1);
        }
    }

    /// Reads the shared `tail` word at `bufs[0].resv` (byte offset 14) and `(addr, len, bid)` at `slot`
    /// for Miri & conformance verification.
    #[must_use]
    pub fn debug_slot(&self, slot: u16) -> Option<(u16, u64, u32, u16)> {
        let tail = self.ring.first()?.tail.load(Ordering::Acquire);
        let entry = self.ring.get(slot as usize)?;
        Some((tail, entry.addr.get(), entry.len.get(), entry.bid.get()))
    }

    fn pop_sw_buf(&mut self) -> Option<SwProvidedBuf> {
        self.sw_ring.as_mut().and_then(RingBuf::pop)
    }

    fn return_unused_sw_buf(&mut self, buf: SwProvidedBuf) {
        if let Some(sw) = &mut self.sw_ring {
            let _ = sw.try_push(buf);
        }
    }
}

// ============================================================================
// Pinned Per-Slot Kernel Operation Sidecars & Tier-3 Multishot Rearm State
// ============================================================================

struct OpSidecar {
    open_how: LinuxOpenHow,
    addr: SockAddrStorage,
    addr_len: u32,
    iov: KernelIoVec,
    msg: LinuxMsgHdr,
    stat_buf_ptr: *mut u8,
    open_beneath: bool,
}

impl OpSidecar {
    const fn zeroed() -> Self {
        Self {
            open_how: LinuxOpenHow {
                flags: 0,
                mode: 0,
                resolve: 0,
            },
            addr: SockAddrStorage::zeroed(),
            addr_len: 0,
            iov: KernelIoVec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            },
            msg: LinuxMsgHdr {
                msg_name: ptr::null_mut(),
                msg_namelen: 0,
                pad0: 0,
                msg_iov: ptr::null_mut(),
                msg_iovlen: 0,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
                pad1: 0,
            },
            stat_buf_ptr: ptr::null_mut(),
            open_beneath: false,
        }
    }
}

#[derive(Clone, Copy)]
enum RearmKind {
    None,

    Accept {
        key: SlotKey,
        listener: RawIoHandle,
        allocate_direct_slot: bool,
        in_kernel: bool,
    },

    RecvProvided {
        key: SlotKey,
        sock: RawIoHandle,
        flags: u32,
        active_buf: Option<SwProvidedBuf>,
        in_kernel: bool,
    },
}

/// Thread-safe (`Sync`) wakeup descriptor carved in `Arena<'a>` so remote shard wakeups
/// (`ShardCtx::wake_by_key`) never alias `&mut LinuxUring<'a>`.
pub struct RemoteWakeHandle {
    ring_fd: AtomicI32,
    eventfd: AtomicI32,
}

impl crate::waker::RemoteWakeNotify for RemoteWakeHandle {
    #[inline]
    fn notify(&self) {
        let _ = self.wake();
    }
}

impl fmt::Debug for RemoteWakeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteWakeHandle")
            .field("ring_fd", &self.ring_fd.load(Ordering::Relaxed))
            .field("eventfd", &self.eventfd.load(Ordering::Relaxed))
            .finish()
    }
}

impl RemoteWakeHandle {
    const fn new(ring_fd: i32, eventfd: i32) -> Self {
        Self {
            ring_fd: AtomicI32::new(ring_fd),
            eventfd: AtomicI32::new(eventfd),
        }
    }

    fn disable(&self) {
        self.eventfd.store(-1, Ordering::Release);
        self.ring_fd.store(-1, Ordering::Release);
    }

    /// Wakes a sleeping target ring from any thread (`eventfd` write when configured, otherwise
    /// `IORING_REGISTER_SEND_MSG_RING`).
    pub fn wake(&self) -> Result<(), OsError> {
        let efd = self.eventfd.load(Ordering::Acquire);
        if efd >= 0 {
            let one = 1u64.to_ne_bytes();
            return match carbyne_sys::os::fs::write(Fd::from_raw_fd(efd), &one) {
                Ok(_) => Ok(()),
                Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(()),
                Err(err) => Err(err),
            };
        }

        let rfd = self.ring_fd.load(Ordering::Acquire);
        if rfd < 0 {
            return Err(OsError::bad_handle());
        }

        #[cfg(not(miri))]
        {
            let mut sqe = IoUringSqe {
                opcode: IORING_OP_MSG_RING,
                fd: rfd,
                addr: IORING_MSG_DATA,
                off: Completion::INTERNAL_WAKEUP_USER_DATA,
                ..IoUringSqe::zeroed()
            };

            let _ = LinuxUring::raw_register(
                u32::MAX,
                IORING_REGISTER_SEND_MSG_RING,
                (&raw mut sqe).cast::<u8>(),
                1,
            )?;

            Ok(())
        }

        #[cfg(miri)]
        {
            Err(OsError::unsupported())
        }
    }
}

// ============================================================================
// Shared-Memory SQ/CQ Ring Pointers (Identical for `NO_MMAP`, `MMAP`, & Miri!)
// ============================================================================

struct RingPointers {
    sq_head: *const AtomicU32,
    sq_tail: *const AtomicU32,
    sq_flags: *const AtomicU32,
    sq_array: Option<*mut u32>,
    sqes: *mut IoUringSqe,
    sq_mask: u32,
    sq_entries: u32,
    local_sq_tail: u32,
    cached_sq_head: u32,
    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cq_overflow: *const AtomicU32,
    cqes: *mut IoUringCqe,
    cq_mask: u32,
    cq_entries: u32,
}

impl RingPointers {
    #[inline]
    #[allow(unsafe_code)]
    fn unsubmitted_sqes(&self) -> u32 {
        // SAFETY: `sq_head` points to live shared ring header `AtomicU32`.
        let head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
        self.local_sq_tail.wrapping_sub(head)
    }

    #[inline]
    fn sq_space(&self) -> u32 {
        self.sq_entries.saturating_sub(self.unsubmitted_sqes())
    }

    #[inline]
    #[allow(unsafe_code)]
    fn has_sq_space(&mut self) -> bool {
        if self.local_sq_tail.wrapping_sub(self.cached_sq_head) < self.sq_entries {
            return true;
        }

        // SAFETY: `sq_head` points to live shared ring header `AtomicU32`.
        self.cached_sq_head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
        self.local_sq_tail.wrapping_sub(self.cached_sq_head) < self.sq_entries
    }

    #[inline]
    #[allow(unsafe_code)]
    fn push_sqe(&mut self, sqe: IoUringSqe) -> bool {
        if !self.has_sq_space() {
            return false;
        }

        let idx = (self.local_sq_tail & self.sq_mask) as usize;
        // SAFETY: `idx < self.sq_entries` within `self.sqes`; `cached_sq_head` Acquire load proved slot is free.
        let dst = unsafe { self.sqes.add(idx) };
        // SAFETY: Exclusive userspace write to unsubmitted SQE slot before `sq_tail` Release store;
        // `sq_array` (when present) is pre-initialized to the identity map `array[i] = i` once at setup.
        unsafe {
            ptr::write(dst, sqe);
        }

        self.local_sq_tail = self.local_sq_tail.wrapping_add(1);
        true
    }

    #[inline]
    #[allow(unsafe_code)]
    fn flush_sq_tail(&mut self) -> u32 {
        // SAFETY: `sq_tail` points to live shared ring `AtomicU32`.
        let ktail_ref = unsafe { &*self.sq_tail };
        let prev_ktail = ktail_ref.load(Ordering::Relaxed);
        if prev_ktail != self.local_sq_tail {
            ktail_ref.store(self.local_sq_tail, Ordering::Release);
        }

        // SAFETY: `sq_head` points to live shared ring `AtomicU32`.
        let khead = unsafe { (*self.sq_head).load(Ordering::Acquire) };
        self.cached_sq_head = khead;
        self.local_sq_tail.wrapping_sub(khead)
    }

    #[inline]
    #[allow(unsafe_code)]
    fn sq_flags_bits(&self) -> u32 {
        // SAFETY: `sq_flags` points to live shared ring `AtomicU32`.
        unsafe { (*self.sq_flags).load(Ordering::Acquire) }
    }

    /// Clears `IORING_SQ_TASKRUN` prior to issuing `io_uring_enter(..., IORING_ENTER_GETEVENTS)` so
    /// a cross-core `io_req_local_work_add` (`llist_add` -> `atomic_or(IORING_SQ_TASKRUN)`) racing
    /// with `io_run_local_work` (`llist_del_all` -> `atomic_andnot`) never strands `IORING_SQ_TASKRUN`
    /// set on an already-drained `work_llist`.
    #[inline]
    #[allow(unsafe_code)]
    fn clear_taskrun_flag(&self) {
        // SAFETY: `sq_flags` points to live shared ring `AtomicU32` in writable ring memory.
        let _ = unsafe { (*self.sq_flags).fetch_and(!IORING_SQ_TASKRUN, Ordering::AcqRel) };
    }

    #[inline]
    #[allow(unsafe_code)]
    fn cq_ready(&self) -> u32 {
        // SAFETY: `cq_head` points to live shared ring `AtomicU32`.
        let head = unsafe { (*self.cq_head).load(Ordering::Relaxed) };
        // SAFETY: `cq_tail` points to live shared ring `AtomicU32`.
        let tail = unsafe { (*self.cq_tail).load(Ordering::Acquire) };
        tail.wrapping_sub(head)
    }

    #[inline]
    #[allow(unsafe_code)]
    fn cq_overflow_count(&self) -> u32 {
        // SAFETY: `cq_overflow` points to live shared ring `AtomicU32`.
        unsafe { (*self.cq_overflow).load(Ordering::Relaxed) }
    }

    /// Batch-amortized CQ drain: one `Acquire` load of `cq_tail` and one `Release` store to `cq_head`.
    /// Stops early when `on_cqe(raw)` returns `false`.
    #[inline]
    #[allow(unsafe_code)]
    fn drain_cqes<F: FnMut(IoUringCqe) -> bool>(&self, mut on_cqe: F) {
        // SAFETY: `cq_head` points to live shared ring `AtomicU32`.
        let head_ref = unsafe { &*self.cq_head };
        // SAFETY: `cq_tail` points to live shared ring `AtomicU32`.
        let tail_ref = unsafe { &*self.cq_tail };
        let start_head = head_ref.load(Ordering::Relaxed);
        let tail = tail_ref.load(Ordering::Acquire);
        let mut head = start_head;
        let mask = self.cq_mask;
        let cqes_base = self.cqes;

        while head != tail {
            let idx = (head & mask) as usize;
            // SAFETY: `idx < self.cq_entries` within `self.cqes`, published before `tail` Acquire load.
            let cqe_ptr = unsafe { cqes_base.add(idx) };
            // SAFETY: Kernel initialized `cqe_ptr` prior to advancing `cq_tail`.
            let raw_cqe = unsafe { ptr::read(cqe_ptr) };
            head = head.wrapping_add(1);
            if !on_cqe(raw_cqe) {
                break;
            }
        }

        if head != start_head {
            head_ref.store(head, Ordering::Release);
        }
    }

    #[inline]
    fn pop_raw_cqe(&self) -> Option<IoUringCqe> {
        let mut found = None;
        self.drain_cqes(|cqe| {
            if (cqe.flags & IORING_CQE_F_SKIP) != 0 {
                true
            } else {
                found = Some(cqe);
                false
            }
        });

        found
    }
}

#[derive(Clone, Copy)]
struct MappedRegion {
    ptr: NonNull<u8>,
    len: usize,
}

impl MappedRegion {
    #[cfg(not(miri))]
    #[allow(unsafe_code)]
    fn unmap(self) {
        // SAFETY: `self` is an exclusively owned `io_uring` mmap region being released once.
        let _ = unsafe { carbyne_sys::os::mem::unmap(self.ptr, self.len) };
    }
}

/// Miri-verifiable pure-memory mock ring harness exercising the exact `RingPointers` SQ/CQ
/// shared-memory head/tail/mask/SQE/CQE protocol over `Arena` memory without OS syscalls.
pub struct MockSharedRing<'a> {
    ptrs: RingPointers,
    _marker: core::marker::PhantomData<&'a mut [u8]>,
}

impl fmt::Debug for MockSharedRing<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockSharedRing")
            .field("sq_entries", &self.ptrs.sq_entries)
            .field("cq_entries", &self.ptrs.cq_entries)
            .finish()
    }
}

impl<'a> MockSharedRing<'a> {
    /// Carves a mock `NO_MMAP` ring layout (`64B` header + `IoUringCqe`s + `IoUringSqe`s) from `arena`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        sq_entries: u32,
        cq_entries: u32,
        with_sq_array: bool,
    ) -> Result<Self, AllocError> {
        if !sq_entries.is_power_of_two() || !cq_entries.is_power_of_two() {
            return Err(AllocError::LayoutOverflow);
        }

        let sqes = arena.alloc_zeroed::<IoUringSqe>(sq_entries as usize)?;
        let hdr_u32 = arena.alloc_zeroed::<AtomicU32>(16)?;
        let cqes = arena.alloc_zeroed::<IoUringCqe>(cq_entries as usize)?;

        let sq_arr = if with_sq_array {
            let arr = arena.alloc_zeroed::<u32>(sq_entries as usize)?;
            for (i, slot) in arr.iter_mut().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = i as u32;
                }
            }

            Some(arr.as_mut_ptr())
        } else {
            None
        };

        let [
            sq_head,
            sq_tail,
            sq_flags,
            _,
            cq_head,
            cq_tail,
            cq_overflow,
            ..,
        ] = &*hdr_u32
        else {
            return Err(AllocError::LayoutOverflow);
        };

        Ok(Self {
            ptrs: RingPointers {
                sq_head: ptr::from_ref(sq_head),
                sq_tail: ptr::from_ref(sq_tail),
                sq_flags: ptr::from_ref(sq_flags),
                sq_array: sq_arr,
                sqes: sqes.as_mut_ptr(),
                sq_mask: sq_entries - 1,
                sq_entries,
                local_sq_tail: 0,
                cached_sq_head: 0,
                cq_head: ptr::from_ref(cq_head),
                cq_tail: ptr::from_ref(cq_tail),
                cq_overflow: ptr::from_ref(cq_overflow),
                cqes: cqes.as_mut_ptr(),
                cq_mask: cq_entries - 1,
                cq_entries,
            },
            _marker: core::marker::PhantomData,
        })
    }

    pub fn push_sqe(&mut self, sqe: IoUringSqe) -> bool {
        self.ptrs.push_sqe(sqe)
    }

    #[must_use]
    pub fn flush_sq(&mut self) -> u32 {
        self.ptrs.flush_sq_tail()
    }

    /// Simulates the kernel consuming one submitted SQE and posting a corresponding CQE.
    #[allow(unsafe_code)]
    pub fn simulate_kernel_turn<F: FnMut(IoUringSqe) -> IoUringCqe>(
        &mut self,
        mut handler: F,
    ) -> u32 {
        // SAFETY: Valid `AtomicU32` in `hdr_u32`.
        let sq_head_ref = unsafe { &*self.ptrs.sq_head };
        // SAFETY: Valid `AtomicU32` in `hdr_u32`.
        let sq_tail = unsafe { (*self.ptrs.sq_tail).load(Ordering::Acquire) };
        // SAFETY: Valid `AtomicU32` in `hdr_u32`.
        let cq_head = unsafe { (*self.ptrs.cq_head).load(Ordering::Acquire) };
        // SAFETY: Valid `AtomicU32` in `hdr_u32`.
        let cq_tail_ref = unsafe { &*self.ptrs.cq_tail };
        let mut cq_tail = cq_tail_ref.load(Ordering::Relaxed);
        let mut sq_head = sq_head_ref.load(Ordering::Relaxed);
        let mut processed = 0u32;

        while sq_head != sq_tail {
            if cq_tail.wrapping_sub(cq_head) >= self.ptrs.cq_entries {
                break;
            }

            let raw_pos = (sq_head & self.ptrs.sq_mask) as usize;
            let sqe_idx = if let Some(arr) = self.ptrs.sq_array {
                // SAFETY: `raw_pos < sq_entries` in `sq_array`.
                let idx_p = unsafe { arr.add(raw_pos) };
                // SAFETY: Initialized by `push_sqe`.
                (unsafe { ptr::read(idx_p) } & self.ptrs.sq_mask) as usize
            } else {
                raw_pos
            };

            // SAFETY: `sqe_idx < sq_entries` in `sqes`.
            let sqe_p = unsafe { self.ptrs.sqes.add(sqe_idx) };
            // SAFETY: Written before `sq_tail` Release store.
            let sqe = unsafe { ptr::read(sqe_p) };
            sq_head = sq_head.wrapping_add(1);

            let cqe = handler(sqe);
            let cqe_idx = (cq_tail & self.ptrs.cq_mask) as usize;
            // SAFETY: `cqe_idx < cq_entries` in `cqes` (`*mut` derived from `alloc_zeroed` slice).
            let cqe_p = unsafe { self.ptrs.cqes.add(cqe_idx) };
            // SAFETY: Unoccupied CQE slot (`cq_tail - cq_head < cq_entries`).
            unsafe {
                ptr::write(cqe_p, cqe);
            }

            cq_tail = cq_tail.wrapping_add(1);
            processed = processed.wrapping_add(1);
        }

        sq_head_ref.store(sq_head, Ordering::Release);
        cq_tail_ref.store(cq_tail, Ordering::Release);
        processed
    }

    #[must_use]
    pub fn pop_cqe(&self) -> Option<Completion> {
        let raw = self.ptrs.pop_raw_cqe()?;
        Some(Completion::from_raw_linux_cqe(
            raw.user_data,
            raw.res,
            raw.flags,
        ))
    }
}

// ============================================================================
// Production Freestanding `LinuxUring` Driver
// ============================================================================

/// Single-shard freestanding Linux `io_uring` driver carved from an [`Arena`].
#[allow(clippy::struct_excessive_bools)]
pub struct LinuxUring<'a> {
    ring_fd: Fd,
    enter_ring_id: u32,
    enter_base_flags: u32,
    register_op_flag: u32,
    caps: ProbedCaps,
    ptrs: RingPointers,
    mmap_regions: [Option<MappedRegion>; 3],
    buf_reg_mode: BufRegMode,
    reg_slab_base: usize,
    reg_slab_len: usize,
    reg_buf_count: u32,
    direct_file_cap: u32,
    min_wait_usec: u32,
    eventfd: Option<Fd>,
    eventfd_armed: bool,
    timeout_armed: bool,
    wake_handle: &'a RemoteWakeHandle,
    eventfd_buf: &'a mut u64,
    timeout_ts: &'a mut KernelTimespec,
    pbuf: Option<ProvidedBufGroup<'a>>,
    tier3_direct_bits: Option<BitSet<'a>>,
    tier3_pending_direct: &'a mut [u32],
    active_tier3_direct: u32,
    sidecars: &'a mut [OpSidecar],
    /// Slots whose completion is rewritten from their sidecar: a `statx` to decode or an
    /// `openat2` under `BENEATH`. Reaping reads a sidecar only when its bit is set.
    fixups: BitSet<'a>,
    rearms: &'a mut [RearmKind],
    active_rearms: u32,
    pending_rearms: RingBuf<'a, SlotKey>,
    synthetic_cqes: RingBuf<'a, Completion>,
    closed: bool,
    leaked_on_wedge: bool,
}

impl fmt::Debug for LinuxUring<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxUring")
            .field("ring_fd", &self.ring_fd)
            .field("tier", &self.caps.tier)
            .field("sq_entries", &self.ptrs.sq_entries)
            .field("cq_entries", &self.ptrs.cq_entries)
            .field("buf_reg_mode", &self.buf_reg_mode)
            .field("direct_file_cap", &self.direct_file_cap)
            .finish()
    }
}

impl LinuxUring<'_> {
    /// Commits kernel DMA read lengths and reaps a batch of CQEs produced by this ring into `exec`.
    #[inline]
    #[allow(unsafe_code, clippy::unused_self)]
    pub(crate) fn reap_into_executor(
        &self,
        exec: &mut crate::ShardExecutor<'_>,
        cqes: &[Completion],
    ) -> usize {
        // SAFETY: `cqes` were reaped directly from this `LinuxUring` kernel CQ, so kernel DMA
        // initialized all reported read lengths prior to posting these CQEs.
        unsafe { exec.reap_kernel_completions(cqes) }
    }
}

impl Drop for LinuxUring<'_> {
    fn drop(&mut self) {
        self.shutdown_ring();
    }
}

impl<'a> LinuxUring<'a> {
    /// Probes kernel `io_uring` support under `cfg.cap_mask` and carves a complete `LinuxUring`
    /// instance from `arena`. Returns [`RuntimeError::UnsupportedKernel`] on `ENOSYS`/`EPERM`.
    #[allow(clippy::too_many_lines)]
    pub fn new_in(arena: &mut Arena<'a>, cfg: UringConfig) -> Result<Self, RuntimeError> {
        if cfg!(feature = "hosted") && !carbyne_sys::os::embed::is_attached() {
            return Err(RuntimeError::NotInitialized);
        }

        if !cfg.cap_mask.allows(KernelCapMask::ALLOW_RING_SETUP) {
            return Err(RuntimeError::UnsupportedKernel);
        }

        #[cfg(miri)]
        {
            let _ = arena;
            return Err(RuntimeError::UnsupportedKernel);
        }

        #[cfg(not(miri))]
        {
            let sq_req = cfg
                .sq_entries
                .max(8)
                .checked_next_power_of_two()
                .ok_or(AllocError::LayoutOverflow)?;
            let cq_req = cfg
                .cq_entries
                .max(sq_req)
                .checked_next_power_of_two()
                .ok_or(AllocError::LayoutOverflow)?;
            let max_ops = cfg.max_inflight_ops.max(1) as usize;
            let ring_cap = max_ops
                .checked_next_power_of_two()
                .ok_or(AllocError::LayoutOverflow)?;

            let eventfd_buf = arena.alloc_val(0u64)?;
            let timeout_ts = arena.alloc_val(KernelTimespec::default())?;
            let tier3_pending_direct = arena.alloc_with(max_ops, |_| u32::MAX)?;
            let sidecars = arena.alloc_with(max_ops, |_| OpSidecar::zeroed())?;
            let fixups = BitSet::new_in(arena, max_ops)?;
            let rearms = arena.alloc_with(max_ops, |_| RearmKind::None)?;
            let pending_rearms = RingBuf::new_in(arena, ring_cap)?;
            let synthetic_cqes = RingBuf::new_in(arena, ring_cap.max(64))?;

            let (ring_fd, params, ptrs, mmap_regions, used_no_mmap) =
                Self::setup_progressive(arena, sq_req, cq_req, cfg.cap_mask)?;

            let mut registered_ring_slot: Option<u32> = None;
            let init_res = (|| -> Result<Self, RuntimeError> {
                let probe = Self::query_probe(ring_fd);
                let mask = cfg.cap_mask;

                let has_op = |op: u8, fallback: bool| -> bool {
                    probe.as_ref().map_or(fallback, |p| {
                        (op <= p.last_op)
                            && p.ops
                                .get(op as usize)
                                .is_some_and(|e| (e.flags & IO_URING_OP_SUPPORTED) != 0)
                    })
                };

                let no_sqarray = (params.flags & IORING_SETUP_NO_SQARRAY) != 0;
                let single_issuer = (params.flags & IORING_SETUP_SINGLE_ISSUER) != 0;
                let defer_taskrun = (params.flags & IORING_SETUP_DEFER_TASKRUN) != 0;
                let coop_taskrun = (params.flags & IORING_SETUP_COOP_TASKRUN) != 0;
                let min_timeout = mask.allows(KernelCapMask::ALLOW_MIN_TIMEOUT)
                    && (params.features & IORING_FEAT_MIN_TIMEOUT) != 0;
                let no_iowait = mask.allows(KernelCapMask::ALLOW_NO_IOWAIT)
                    && (params.features & IORING_FEAT_NO_IOWAIT) != 0;
                let ext_arg = mask.allows(KernelCapMask::ALLOW_EXT_ARG)
                    && (params.features & IORING_FEAT_EXT_ARG) != 0;

                let (enter_ring_id, registered_ring) = if mask
                    .allows(KernelCapMask::ALLOW_REGISTERED_RING)
                    && (params.features & IORING_FEAT_REG_REG_RING) != 0
                {
                    Self::try_register_ring_fd(ring_fd).map_or_else(
                        || (ring_fd.as_raw_fd().cast_unsigned(), false),
                        |idx| {
                            registered_ring_slot = Some(idx);
                            (idx, true)
                        },
                    )
                } else {
                    (ring_fd.as_raw_fd().cast_unsigned(), false)
                };

                let mut enter_base_flags = 0u32;
                let register_op_flag = if registered_ring {
                    enter_base_flags |= IORING_ENTER_REGISTERED_RING;
                    IORING_REGISTER_USE_REGISTERED_RING
                } else {
                    0u32
                };

                if no_iowait {
                    enter_base_flags |= IORING_ENTER_NO_IOWAIT;
                }

                let tier = if used_no_mmap && no_sqarray && min_timeout {
                    UringTier::Tier1Optimal
                } else if defer_taskrun || coop_taskrun || single_issuer {
                    UringTier::Tier2ModernLts
                } else {
                    UringTier::Tier3Baseline
                };

                let op_send_zc = mask.allows(KernelCapMask::ALLOW_SEND_ZC)
                    && has_op(IORING_OP_SEND_ZC, tier != UringTier::Tier3Baseline);
                let op_msg_ring = mask.allows(KernelCapMask::ALLOW_MSG_RING)
                    && has_op(IORING_OP_MSG_RING, tier != UringTier::Tier3Baseline);
                let op_ftruncate = mask.allows(KernelCapMask::ALLOW_OP_FTRUNCATE)
                    && has_op(IORING_OP_FTRUNCATE, false);
                let op_socket = has_op(IORING_OP_SOCKET, false);
                let op_bind_listen =
                    has_op(IORING_OP_BIND, false) && has_op(IORING_OP_LISTEN, false);
                let recvsend_fixed_buf =
                    mask.allows(KernelCapMask::ALLOW_RECVSEND_FIXED) && min_timeout;

                let (direct_file_cap, sparse_files) = if cfg.direct_file_capacity > 0 {
                    Self::setup_direct_files(
                        arena,
                        enter_ring_id,
                        register_op_flag,
                        cfg.direct_file_capacity,
                        mask.allows(KernelCapMask::ALLOW_SPARSE_FILES),
                    )
                } else {
                    (0, false)
                };

                let tier3_direct_bits = if !sparse_files && direct_file_cap > 0 {
                    Some(BitSet::new_in(arena, direct_file_cap as usize)?)
                } else {
                    None
                };

                let pbuf = if cfg.pbuf_entries > 0 {
                    let mut group = ProvidedBufGroup::new_unregistered_in(
                        arena,
                        cfg.pbuf_entries,
                        PBUF_BGID_DEFAULT,
                        !mask.allows(KernelCapMask::ALLOW_PBUF_RING),
                    )?;

                    if mask.allows(KernelCapMask::ALLOW_PBUF_RING) {
                        Self::register_pbuf_group(
                            enter_ring_id,
                            register_op_flag,
                            &mut group,
                            cfg.pbuf_incremental && mask.allows(KernelCapMask::ALLOW_PBUF_INC),
                        );
                    }

                    Some(group)
                } else {
                    None
                };

                let pbuf_ring = pbuf
                    .as_ref()
                    .is_some_and(ProvidedBufGroup::is_kernel_registered);
                let pbuf_inc = pbuf.as_ref().is_some_and(ProvidedBufGroup::is_incremental);
                let multishot_accept = mask.allows(KernelCapMask::ALLOW_MULTISHOT_ACCEPT)
                    && has_op(IORING_OP_ACCEPT, true)
                    && tier != UringTier::Tier3Baseline;
                let multishot_recv = mask.allows(KernelCapMask::ALLOW_MULTISHOT_RECV)
                    && pbuf_ring
                    && tier != UringTier::Tier3Baseline;

                let eventfd = if op_msg_ring && no_iowait {
                    None
                } else {
                    Some(os_linux::eventfd_create().map_err(|_| RuntimeError::UnsupportedKernel)?)
                };

                let wake_handle = arena.alloc_val(RemoteWakeHandle::new(
                    ring_fd.as_raw_fd(),
                    eventfd.map_or(-1, |f| f.as_raw_fd()),
                ))?;

                let caps = ProbedCaps {
                    tier,
                    no_mmap: used_no_mmap,
                    no_sqarray,
                    single_issuer,
                    defer_taskrun,
                    coop_taskrun,
                    registered_ring,
                    no_iowait,
                    min_timeout,
                    ext_arg,
                    pbuf_ring,
                    pbuf_inc,
                    clone_buffers: mask.allows(KernelCapMask::ALLOW_CLONE_BUFFERS) && min_timeout,
                    sparse_files,
                    direct_descriptors: direct_file_cap > 0,
                    multishot_accept,
                    multishot_recv,
                    recvsend_fixed_buf,
                    op_send_zc,
                    op_msg_ring,
                    cqe_skip_success: (params.features & IORING_FEAT_CQE_SKIP) != 0,
                    op_ftruncate,
                    op_socket,
                    op_bind_listen,
                };

                let mut ring = Self {
                    ring_fd,
                    enter_ring_id,
                    enter_base_flags,
                    register_op_flag,
                    caps,
                    ptrs,
                    mmap_regions,
                    buf_reg_mode: if mask.allows(KernelCapMask::ALLOW_FIXED_BUFFERS) {
                        BufRegMode::None
                    } else {
                        BufRegMode::UnpinnedFallback
                    },
                    reg_slab_base: 0,
                    reg_slab_len: 0,
                    reg_buf_count: 0,
                    direct_file_cap,
                    min_wait_usec: if min_timeout { cfg.min_wait_usec } else { 0 },
                    eventfd,
                    eventfd_armed: false,
                    timeout_armed: false,
                    wake_handle,
                    eventfd_buf,
                    timeout_ts,
                    pbuf,
                    tier3_direct_bits,
                    tier3_pending_direct,
                    active_tier3_direct: 0,
                    sidecars,
                    fixups,
                    rearms,
                    active_rearms: 0,
                    pending_rearms,
                    synthetic_cqes,
                    closed: false,
                    leaked_on_wedge: false,
                };

                if ring.eventfd.is_some() {
                    ring.arm_eventfd_read();
                    let _ = ring.submit_nonblocking();
                }

                Ok(ring)
            })();

            match init_res {
                Ok(ring) => Ok(ring),
                Err(err) => {
                    if let Some(slot) = registered_ring_slot {
                        Self::unregister_ring_fd(ring_fd, slot);
                    }

                    for region in mmap_regions.into_iter().flatten() {
                        region.unmap();
                    }

                    let _ = carbyne_sys::os::fs::close(ring_fd);
                    Err(err)
                }
            }
        }
    }

    /// Marks the ring as wedged if kernel cancellation failed to drain during teardown,
    /// deliberately keeping `ring_fd` and kernel ring mappings alive rather than unmapping under DMA.
    pub fn leak_on_wedged_shutdown(&mut self) {
        self.wake_handle.disable();
        self.leaked_on_wedge = true;
        self.closed = true;
    }

    /// Closes the kernel `io_uring` fd (and any Tier-2/3 ring mappings or Tier-3 `eventfd`) idempotently.
    pub fn shutdown_ring(&mut self) {
        if self.closed || self.leaked_on_wedge {
            return;
        }

        self.closed = true;
        self.wake_handle.disable();

        #[cfg(not(miri))]
        {
            if let Some(pbuf) = &self.pbuf
                && pbuf.kernel_registered
            {
                let mut reg = IoUringBufReg {
                    ring_addr: 0,
                    ring_entries: 0,
                    bgid: pbuf.bgid,
                    flags: 0,
                    min_left: 0,
                    resv: [0; 5],
                };

                let _ = Self::raw_register(
                    self.enter_ring_id,
                    IORING_UNREGISTER_PBUF_RING | self.register_op_flag,
                    (&raw mut reg).cast::<u8>(),
                    1,
                );
            }

            if matches!(
                self.buf_reg_mode,
                BufRegMode::PinnedFixed | BufRegMode::ClonedFixed
            ) {
                let _ = Self::raw_register(
                    self.enter_ring_id,
                    IORING_UNREGISTER_BUFFERS | self.register_op_flag,
                    ptr::null_mut(),
                    0,
                );
            }

            if self.direct_file_cap > 0 {
                let _ = Self::raw_register(
                    self.enter_ring_id,
                    IORING_UNREGISTER_FILES | self.register_op_flag,
                    ptr::null_mut(),
                    0,
                );
            }

            if let Some(efd) = self.eventfd.take() {
                let _ = carbyne_sys::os::fs::close(efd);
            }

            for slot in &mut self.mmap_regions {
                if let Some(region) = slot.take() {
                    region.unmap();
                }
            }

            if self.caps.registered_ring {
                Self::unregister_ring_fd(self.ring_fd, self.enter_ring_id);
            }

            if self.ring_fd.as_raw_fd() >= 0 {
                let _ = carbyne_sys::os::fs::close(self.ring_fd);
            }
        }
    }

    #[must_use]
    #[inline]
    pub const fn tier(&self) -> UringTier {
        self.caps.tier
    }

    #[must_use]
    #[inline]
    pub const fn caps(&self) -> &ProbedCaps {
        &self.caps
    }

    /// Shared `Sync` handle for waking this ring from remote threads without aliasing `&mut LinuxUring`.
    #[must_use]
    #[inline]
    pub const fn remote_wake_handle(&self) -> &'a RemoteWakeHandle {
        self.wake_handle
    }

    #[must_use]
    #[inline]
    pub const fn has_internal_inflight(&self) -> bool {
        self.eventfd_armed || self.timeout_armed
    }

    /// Cancels internal `eventfd` / Tier-3 `timeout` SQEs prior to synchronous ring shutdown drain.
    pub fn cancel_internal_sqes_for_shutdown(&mut self) -> bool {
        let mut ok = true;
        if self.eventfd_armed {
            ok &= self.ptrs.push_sqe(IoUringSqe {
                opcode: IORING_OP_ASYNC_CANCEL,
                fd: -1,
                addr: Completion::INTERNAL_EVENTFD_USER_DATA,
                op_flags: if self.caps.tier == UringTier::Tier3Baseline {
                    0
                } else {
                    IORING_ASYNC_CANCEL_ALL
                },
                user_data: Completion::INTERNAL_CANCEL_USER_DATA,
                ..IoUringSqe::zeroed()
            });
        }

        if self.timeout_armed {
            ok &= self.ptrs.push_sqe(IoUringSqe {
                opcode: IORING_OP_ASYNC_CANCEL,
                fd: -1,
                addr: Completion::INTERNAL_TIMEOUT_USER_DATA,
                op_flags: if self.caps.tier == UringTier::Tier3Baseline {
                    0
                } else {
                    IORING_ASYNC_CANCEL_ALL
                },
                user_data: Completion::INTERNAL_CANCEL_USER_DATA,
                ..IoUringSqe::zeroed()
            });
        }

        ok
    }

    /// Raw POSIX `ring_fd` for cross-shard `IORING_OP_MSG_RING` (`flags = 0`) and `CLONE_BUFFERS`.
    #[must_use]
    #[inline]
    pub const fn raw_ring_fd(&self) -> Fd {
        self.ring_fd
    }

    #[must_use]
    #[inline]
    pub const fn buf_reg_mode(&self) -> BufRegMode {
        self.buf_reg_mode
    }

    #[must_use]
    #[inline]
    pub const fn sq_entries(&self) -> u32 {
        self.ptrs.sq_entries
    }

    #[must_use]
    #[inline]
    pub const fn cq_entries(&self) -> u32 {
        self.ptrs.cq_entries
    }

    #[must_use]
    #[inline]
    pub const fn provided_buf_group_mut(&mut self) -> Option<&mut ProvidedBufGroup<'a>> {
        self.pbuf.as_mut()
    }

    #[must_use]
    #[inline]
    pub const fn provided_buf_group(&self) -> Option<&ProvidedBufGroup<'a>> {
        self.pbuf.as_ref()
    }

    /// Registers `pool`'s contiguous DMA slab with this ring (`IORING_REGISTER_BUFFERS` in `<= 1 GiB`
    /// extents so 2 MiB Transparent Huge Pages are never multiply-accounted across `N` buffer `iovec`s),
    /// falling back transparently to [`BufRegMode::UnpinnedFallback`] when `RLIMIT_MEMLOCK` returns
    /// `ENOMEM`/`EPERM` or when masked by [`KernelCapMask::without_fixed_buffers`].
    #[allow(clippy::cast_possible_truncation)]
    pub fn register_io_pool(&mut self, pool: &'a IoPool<'a>) -> Result<BufRegMode, OsError> {
        if self.buf_reg_mode == BufRegMode::UnpinnedFallback {
            return Ok(BufRegMode::UnpinnedFallback);
        }

        #[cfg(not(miri))]
        {
            let (slab_ptr, slab_len) = pool.slab_region();
            if slab_len == 0 {
                return Ok(BufRegMode::None);
            }

            let chunk_count = slab_len.div_ceil(FIXED_SLAB_CHUNK_BYTES);
            if chunk_count > MAX_FIXED_SLAB_CHUNKS {
                self.buf_reg_mode = BufRegMode::UnpinnedFallback;
                return Ok(BufRegMode::UnpinnedFallback);
            }

            let mut slab_iovs = [KernelIoVec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            }; MAX_FIXED_SLAB_CHUNKS];

            for (i, iov) in slab_iovs.iter_mut().take(chunk_count).enumerate() {
                let off = i * FIXED_SLAB_CHUNK_BYTES;
                let len = (slab_len - off).min(FIXED_SLAB_CHUNK_BYTES);
                let base = slab_ptr.as_ptr().wrapping_add(off);

                *iov = KernelIoVec {
                    iov_base: base,
                    iov_len: len,
                };
            }

            let reg_res = Self::raw_register(
                self.enter_ring_id,
                IORING_REGISTER_BUFFERS | self.register_op_flag,
                slab_iovs.as_mut_ptr().cast::<u8>(),
                chunk_count,
            );

            match reg_res {
                Ok(_) => {
                    self.buf_reg_mode = BufRegMode::PinnedFixed;
                    self.reg_slab_base = slab_ptr.as_ptr().addr();
                    self.reg_slab_len = slab_len;
                    self.reg_buf_count = chunk_count as u32;
                    Ok(BufRegMode::PinnedFixed)
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::OutOfMemory
                            | ErrorKind::PermissionDenied
                            | ErrorKind::WouldBlock
                            | ErrorKind::InvalidInput
                    ) =>
                {
                    self.buf_reg_mode = BufRegMode::UnpinnedFallback;
                    self.reg_slab_base = 0;
                    self.reg_slab_len = 0;
                    self.reg_buf_count = 0;
                    Ok(BufRegMode::UnpinnedFallback)
                }
                Err(err) => Err(err),
            }
        }

        #[cfg(miri)]
        {
            let _ = pool;
            Err(OsError::unsupported())
        }
    }

    /// Clones locked DMA buffer registrations from `src_ring` (`IORING_REGISTER_CLONE_BUFFERS`,
    /// Linux 6.12+) without double-charging `RLIMIT_MEMLOCK`, falling back to `register_io_pool`
    /// on pre-6.12 kernels.
    pub fn clone_or_register_io_pool(
        &mut self,
        src_ring: &LinuxUring<'_>,
        pool: &'a IoPool<'a>,
    ) -> Result<BufRegMode, OsError> {
        #[cfg(not(miri))]
        {
            let (slab_ptr, slab_len) = pool.slab_region();
            if self.caps.clone_buffers
                && matches!(
                    src_ring.buf_reg_mode,
                    BufRegMode::PinnedFixed | BufRegMode::ClonedFixed
                )
                && src_ring.reg_slab_base == slab_ptr.as_ptr().addr()
                && src_ring.reg_slab_len == slab_len
                && self.buf_reg_mode != BufRegMode::UnpinnedFallback
            {
                let mut clone_arg = IoUringCloneBuffers {
                    src_fd: src_ring.raw_ring_fd().as_raw_fd().cast_unsigned(),
                    flags: 0,
                    src_off: 0,
                    dst_off: 0,
                    nr: src_ring.reg_buf_count,
                    pad: [0; 3],
                };

                if Self::raw_register(
                    self.enter_ring_id,
                    IORING_REGISTER_CLONE_BUFFERS | self.register_op_flag,
                    (&raw mut clone_arg).cast::<u8>(),
                    1,
                )
                .is_ok()
                {
                    self.buf_reg_mode = BufRegMode::ClonedFixed;
                    self.reg_slab_base = src_ring.reg_slab_base;
                    self.reg_slab_len = src_ring.reg_slab_len;
                    self.reg_buf_count = src_ring.reg_buf_count;
                    return Ok(BufRegMode::ClonedFixed);
                }

                self.caps.clone_buffers = false;
            }
        }

        self.register_io_pool(pool)
    }

    /// Wakes a potentially sleeping ring from a remote thread (`IORING_REGISTER_SEND_MSG_RING` on
    /// Tier 1/2, or `eventfd` write on Tier 3 / <6.11).
    #[inline]
    pub fn wake_from_remote(&self) -> Result<(), OsError> {
        self.wake_handle.wake()
    }

    /// Pushes an in-ring `IORING_OP_MSG_RING` (`IORING_MSG_DATA`) SQE targeting `target_ring_fd`.
    /// Available on Tier 1 and Tier 2 (`caps().op_msg_ring == true`, Linux `5.18+`).
    pub fn push_msg_ring_data(
        &mut self,
        target_ring_fd: Fd,
        data: u32,
        target_user_data: u64,
    ) -> bool {
        let sqe = IoUringSqe {
            opcode: IORING_OP_MSG_RING,
            fd: target_ring_fd.as_raw_fd(),
            addr: IORING_MSG_DATA,
            len: data,
            off: target_user_data,
            user_data: Completion::INTERNAL_WAKEUP_USER_DATA,
            ..IoUringSqe::zeroed()
        };

        self.ptrs.push_sqe(sqe)
    }

    pub const MSG_RING_SENT_PREFIX: u64 = 0xFFFF_FFF0_0000_0000;

    pub const MSG_RING_SENT_MASK: u64 = 0xFFFF_FFFF_FFFF_0000;

    #[inline]
    pub fn push_wakeup_msg_ring(&mut self, target_ring_fd: Fd, dst_shard: u16) -> bool {
        if !self.caps.op_msg_ring || target_ring_fd.as_raw_fd() < 0 {
            return false;
        }

        let sqe = IoUringSqe {
            opcode: IORING_OP_MSG_RING,
            flags: if self.caps.cqe_skip_success {
                IOSQE_CQE_SKIP_SUCCESS
            } else {
                0
            },
            fd: target_ring_fd.as_raw_fd(),
            addr: IORING_MSG_DATA,
            len: 0,
            off: Completion::INTERNAL_WAKEUP_USER_DATA,
            user_data: Self::MSG_RING_SENT_PREFIX | u64::from(dst_shard),
            ..IoUringSqe::zeroed()
        };

        self.ptrs.push_sqe(sqe)
    }

    #[must_use]
    #[inline]
    pub fn sq_space_remaining(&self) -> usize {
        self.ptrs.sq_space() as usize
    }

    #[must_use]
    #[inline]
    pub fn pending_sqes(&self) -> u32 {
        self.ptrs.unsubmitted_sqes()
    }

    /// Kernel `rings->cq_overflow` counter (number of CQEs dropped due to kernel `ENOMEM`;
    /// `0` whenever `IORING_FEAT_NODROP` buffers overflowed CQEs losslessly).
    #[must_use]
    #[inline]
    pub fn cq_overflow_count(&self) -> u32 {
        self.ptrs.cq_overflow_count()
    }

    /// Returns `true` when the kernel has buffered excess CQEs in `ctx->cq_overflow_list`
    /// (`IORING_SQ_CQ_OVERFLOW` set in shared `sq_flags`).
    #[must_use]
    #[inline]
    pub fn is_cq_overflowing(&self) -> bool {
        (self.ptrs.sq_flags_bits() & IORING_SQ_CQ_OVERFLOW) != 0
    }

    /// Returns `true` if synthetic CQEs, kernel CQ entries, Tier-3 rearms, or kernel
    /// `IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN` flags are waiting to be serviced.
    #[must_use]
    #[inline]
    pub fn has_pending_cqes_or_overflow(&self) -> bool {
        !self.synthetic_cqes.is_empty()
            || !self.pending_rearms.is_empty()
            || self.ptrs.cq_ready() > 0
            || (self.ptrs.sq_flags_bits() & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0
    }

    #[must_use]
    #[inline]
    pub fn needs_kernel_enter(&self) -> bool {
        self.ptrs.unsubmitted_sqes() > 0
            || (self.ptrs.sq_flags_bits() & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0
    }

    /// Enqueues an immediate userspace `Completion` (used for userspace-cancelled `DiskIoScheduler`
    /// ops or pre-6.9 synchronous `ftruncate` fallback).
    #[inline]
    pub fn push_synthetic_cqe(&mut self, cqe: Completion) -> bool {
        self.synthetic_cqes.try_push(cqe).is_ok()
    }

    /// Queues an `IORING_OP_ASYNC_CANCEL` SQE for `target_key` (and cleanly terminates any Tier-3
    /// multishot rearm that is currently between kernel submissions).
    pub fn push_async_cancel(&mut self, target_key: SlotKey) -> bool {
        if self.active_rearms != 0 {
            let slot_idx = target_key.index() as usize;
            if let Some(kind) = self.rearms.get(slot_idx).copied() {
                match kind {
                    RearmKind::Accept {
                        key: r_key,
                        in_kernel,
                        ..
                    } if r_key == target_key => {
                        if !in_kernel {
                            if !self.push_synthetic_cqe(Completion::for_key(
                                target_key,
                                Err(OsError::canceled()),
                                CompletionFlags::NONE,
                            )) {
                                return false;
                            }

                            self.set_rearm(slot_idx, RearmKind::None);
                            return true;
                        }

                        self.set_rearm(slot_idx, RearmKind::None);
                    }
                    RearmKind::RecvProvided {
                        key: r_key,
                        active_buf,
                        in_kernel,
                        ..
                    } if r_key == target_key => {
                        if !in_kernel {
                            if !self.push_synthetic_cqe(Completion::for_key(
                                target_key,
                                Err(OsError::canceled()),
                                CompletionFlags::NONE,
                            )) {
                                return false;
                            }

                            if let Some(buf) = active_buf
                                && let Some(pbuf) = &mut self.pbuf
                            {
                                pbuf.return_unused_sw_buf(buf);
                            }

                            self.set_rearm(slot_idx, RearmKind::None);
                            return true;
                        }

                        if let Some(buf) = active_buf
                            && let Some(pbuf) = &mut self.pbuf
                        {
                            pbuf.return_unused_sw_buf(buf);
                        }

                        self.set_rearm(slot_idx, RearmKind::None);
                    }
                    _ => {}
                }
            }
        }

        let sqe = IoUringSqe {
            opcode: IORING_OP_ASYNC_CANCEL,
            fd: -1,
            addr: target_key.to_u64(),
            op_flags: if self.caps.tier == UringTier::Tier3Baseline {
                0
            } else {
                IORING_ASYNC_CANCEL_ALL
            },
            user_data: Completion::INTERNAL_CANCEL_USER_DATA,
            ..IoUringSqe::zeroed()
        };

        self.ptrs.push_sqe(sqe)
    }

    /// Attempts to stage a close SQE for an [`OrphanedOpen`]. Returns `Some(true)` if an SQE was
    /// staged (`INTERNAL_ORPHAN_CLOSE_USER_DATA`), `Some(false)` if closed synchronously via `close_fd`,
    /// or `None` if the SQ ring was full for a direct-descriptor slot (caller retains `orphan`!).
    #[allow(clippy::cast_possible_wrap)]
    pub fn try_close_orphaned_open(&mut self, orphan: OrphanedOpen) -> Option<bool> {
        let mut sqe = IoUringSqe {
            opcode: IORING_OP_CLOSE,
            user_data: Completion::INTERNAL_ORPHAN_CLOSE_USER_DATA,
            ..IoUringSqe::zeroed()
        };

        if orphan.allocate_direct_slot {
            sqe.fd = 0;
            sqe.file_index = orphan.raw_val.saturating_add(1);
            if self.ptrs.push_sqe(sqe) {
                if let Some(bits) = &mut self.tier3_direct_bits {
                    let _ = bits.clear_bit(orphan.raw_val as usize);
                }

                Some(true)
            } else {
                None
            }
        } else {
            sqe.fd = orphan.raw_val as i32;
            if self.ptrs.push_sqe(sqe) {
                Some(true)
            } else {
                let _ = carbyne_sys::os::fs::close(Fd::from_raw_fd(orphan.raw_val as i32));
                Some(false)
            }
        }
    }

    /// Closes an [`OrphanedOpen`] descriptor whose owning `IoFuture` was cancelled before harvest.
    pub fn close_orphaned_open(&mut self, orphan: OrphanedOpen) {
        let _ = self.try_close_orphaned_open(orphan);
    }

    /// Stages an `IORING_OP_NOP` SQE for `key` directly onto the submission ring.
    #[inline]
    pub fn push_nop(&mut self, key: SlotKey) -> bool {
        self.ptrs.push_sqe(IoUringSqe {
            opcode: IORING_OP_NOP,
            fd: -1,
            user_data: key.to_u64(),
            ..IoUringSqe::zeroed()
        })
    }

    /// Encodes and stages a [`StagedOpView`] into the SQ ring.
    #[inline]
    pub fn push_staged_op(&mut self, view: &StagedOpView<'_, '_>) -> bool {
        self.push_raw_op(
            view.key,
            &view.submission,
            view.dma_ptr,
            view.dma_len,
            view.buf_index,
        )
    }

    /// Encodes and stages a raw `(key, submission, dma_ptr, dma_len, buf_index)` tuple into the SQ ring.
    #[allow(
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap
    )]
    pub fn push_raw_op(
        &mut self,
        key: SlotKey,
        sub: &Submission,
        dma_ptr: *mut u8,
        dma_len: u32,
        buf_index: Option<u16>,
    ) -> bool {
        if !self.ptrs.has_sq_space() {
            return false;
        }

        let slot_idx = key.index() as usize;
        if self.active_rearms != 0 {
            self.set_rearm(slot_idx, RearmKind::None);
        }

        let mut sqe = IoUringSqe {
            user_data: key.to_u64(),
            ..IoUringSqe::zeroed()
        };

        match sub.op {
            OpDescriptor::Nop => {
                sqe.opcode = IORING_OP_NOP;
                sqe.fd = -1;
            }
            OpDescriptor::ReadAt {
                handle,
                offset,
                len,
                ..
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(handle) else {
                    return self.fail_bad_handle(key);
                };

                sqe.fd = fd;
                sqe.flags = fl;
                sqe.off = offset;
                sqe.addr = dma_ptr.addr() as u64;
                sqe.len = len.min(dma_len);

                if offset != u64::MAX
                    && let Some(bi) = self.fixed_buf_index_for(dma_ptr, sqe.len, buf_index)
                {
                    sqe.opcode = IORING_OP_READ_FIXED;
                    sqe.buf_index = bi;
                } else {
                    sqe.opcode = IORING_OP_READ;
                }
            }
            OpDescriptor::WriteAt {
                handle,
                offset,
                len,
                ..
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(handle) else {
                    return self.fail_bad_handle(key);
                };

                sqe.fd = fd;
                sqe.flags = fl;
                sqe.off = offset;
                sqe.addr = dma_ptr.addr() as u64;
                sqe.len = len.min(dma_len);

                if offset != u64::MAX
                    && let Some(bi) = self.fixed_buf_index_for(dma_ptr, sqe.len, buf_index)
                {
                    sqe.opcode = IORING_OP_WRITE_FIXED;
                    sqe.buf_index = bi;
                } else {
                    sqe.opcode = IORING_OP_WRITE;
                }
            }
            OpDescriptor::Fsync { handle, datasync } => {
                let Some((fd, fl)) = Self::encode_target_handle(handle) else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_FSYNC;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.op_flags = if datasync { IORING_FSYNC_DATASYNC } else { 0 };
            }
            OpDescriptor::Fallocate {
                handle,
                mode,
                offset,
                len,
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(handle) else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_FALLOCATE;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.off = offset;
                sqe.addr = len;
                sqe.len = translate_fallocate_mode(mode);
            }
            OpDescriptor::Ftruncate { handle, len } => {
                if self.caps.op_ftruncate {
                    let Some((fd, fl)) = Self::encode_target_handle(handle) else {
                        return self.fail_bad_handle(key);
                    };

                    sqe.opcode = IORING_OP_FTRUNCATE;
                    sqe.fd = fd;
                    sqe.flags = fl;
                    sqe.off = len;
                } else {
                    if self.synthetic_cqes.is_full() {
                        return false;
                    }

                    let res = match handle {
                        RawIoHandle::OsFd(fd) => {
                            carbyne_sys::os::fs::ftruncate(fd, len).map(|()| 0)
                        }
                        RawIoHandle::DirectSlot { .. } => Err(OsError::unsupported()),
                        RawIoHandle::Virtual { .. } => Err(OsError::bad_handle()),
                    };

                    return self
                        .synthetic_cqes
                        .try_push(Completion::for_key(key, res, CompletionFlags::NONE))
                        .is_ok();
                }
            }
            OpDescriptor::OpenAt2 {
                dir,
                how,
                direct_io,
                allocate_direct_slot,
                ..
            } => {
                let RawIoHandle::OsFd(dfd) = dir else {
                    return self.fail_bad_handle(key);
                };

                let Some(sc) = self.sidecars.get_mut(slot_idx) else {
                    return self.fail_bad_handle(key);
                };

                let Ok(linux_how) = translate_path_open_how(how, direct_io, allocate_direct_slot)
                else {
                    return self.push_synthetic_cqe(Completion::for_key(
                        key,
                        Err(OsError::invalid_input()),
                        CompletionFlags::NONE,
                    ));
                };

                sc.open_how = linux_how;
                sc.open_beneath = how.resolve_flags().contains(ResolveFlags::BENEATH);
                sc.stat_buf_ptr = ptr::null_mut();
                if sc.open_beneath {
                    let _ = self.fixups.set(slot_idx);
                }

                sqe.opcode = IORING_OP_OPENAT2;
                sqe.fd = dfd.as_raw_fd();
                sqe.addr = dma_ptr.addr() as u64;
                sqe.len = size_of::<LinuxOpenHow>() as u32;
                sqe.off = (&raw const sc.open_how).addr() as u64;

                if allocate_direct_slot {
                    if !self.caps.direct_descriptors {
                        return self.push_synthetic_cqe(Completion::for_key(
                            key,
                            Err(OsError::from_carbyne(ErrorKind::TooManyOpenFiles)),
                            CompletionFlags::NONE,
                        ));
                    }

                    let Some(fidx) = self.claim_direct_file_index(slot_idx) else {
                        return self.push_synthetic_cqe(Completion::for_key(
                            key,
                            Err(OsError::from_carbyne(ErrorKind::TooManyOpenFiles)),
                            CompletionFlags::NONE,
                        ));
                    };

                    sqe.file_index = fidx;
                }
            }
            OpDescriptor::StatAt {
                dir, path_offset, ..
            } => {
                let RawIoHandle::OsFd(dfd) = dir else {
                    return self.fail_bad_handle(key);
                };

                if let Some(sc) = self.sidecars.get_mut(slot_idx) {
                    sc.stat_buf_ptr = dma_ptr;
                    sc.open_beneath = false;
                    let _ = self.fixups.set(slot_idx);
                }

                sqe.opcode = IORING_OP_STATX;
                sqe.fd = dfd.as_raw_fd();
                sqe.addr = (dma_ptr.addr() as u64).wrapping_add(u64::from(path_offset));
                sqe.len = LINUX_STATX_BASIC_STATS;
                sqe.op_flags = LINUX_AT_SYMLINK_NOFOLLOW;
                sqe.off = dma_ptr.addr() as u64;
            }
            OpDescriptor::Fstat { handle } => {
                let Some((fd, fl)) = Self::encode_target_handle(handle) else {
                    return self.fail_bad_handle(key);
                };

                if let Some(sc) = self.sidecars.get_mut(slot_idx) {
                    sc.stat_buf_ptr = dma_ptr;
                    sc.open_beneath = false;
                    let _ = self.fixups.set(slot_idx);
                }

                sqe.opcode = IORING_OP_STATX;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.addr = c"".as_ptr().addr() as u64;
                sqe.len = LINUX_STATX_BASIC_STATS;
                sqe.op_flags = LINUX_AT_EMPTY_PATH;
                sqe.off = dma_ptr.addr() as u64;
            }
            OpDescriptor::UnlinkAt { dir, flags, .. } => {
                let RawIoHandle::OsFd(dfd) = dir else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_UNLINKAT;
                sqe.fd = dfd.as_raw_fd();
                sqe.addr = dma_ptr.addr() as u64;
                sqe.op_flags = translate_unlink_flags(flags);
            }
            OpDescriptor::MkdirAt { dir, mode, .. } => {
                let RawIoHandle::OsFd(dfd) = dir else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_MKDIRAT;
                sqe.fd = dfd.as_raw_fd();
                sqe.addr = dma_ptr.addr() as u64;
                sqe.len = mode.bits();
            }
            OpDescriptor::RenameAt {
                old_dir,
                new_dir,
                new_offset,
                flags,
                ..
            } => {
                let (RawIoHandle::OsFd(old_dfd), RawIoHandle::OsFd(new_dfd)) = (old_dir, new_dir)
                else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_RENAMEAT;
                sqe.fd = old_dfd.as_raw_fd();
                sqe.addr = dma_ptr.addr() as u64;
                sqe.len = new_dfd.as_raw_fd().cast_unsigned();
                sqe.off = (dma_ptr.addr() as u64).wrapping_add(u64::from(new_offset));
                sqe.op_flags = translate_rename_flags(flags);
            }
            OpDescriptor::Close { handle } => {
                sqe.opcode = IORING_OP_CLOSE;
                match handle {
                    RawIoHandle::OsFd(fd) => {
                        sqe.fd = fd.as_raw_fd();
                    }
                    RawIoHandle::DirectSlot { slot, .. } => {
                        sqe.fd = 0;
                        sqe.file_index = slot.saturating_add(1);
                        if let Some(bits) = &mut self.tier3_direct_bits {
                            let _ = bits.clear_bit(slot as usize);
                        }
                    }
                    RawIoHandle::Virtual { .. } => return self.fail_bad_handle(key),
                }
            }
            OpDescriptor::Accept {
                listener,
                multishot,
                allocate_direct_slot,
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(listener) else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_ACCEPT;
                sqe.fd = fd;
                sqe.flags = fl;

                if allocate_direct_slot {
                    if !self.caps.direct_descriptors {
                        return self.push_synthetic_cqe(Completion::for_key(
                            key,
                            Err(OsError::from_carbyne(ErrorKind::TooManyOpenFiles)),
                            CompletionFlags::NONE,
                        ));
                    }

                    let Some(fidx) = self.claim_direct_file_index(slot_idx) else {
                        return self.push_synthetic_cqe(Completion::for_key(
                            key,
                            Err(OsError::from_carbyne(ErrorKind::TooManyOpenFiles)),
                            CompletionFlags::NONE,
                        ));
                    };

                    sqe.file_index = fidx;
                    sqe.op_flags = LINUX_SOCK_NONBLOCK;
                } else {
                    sqe.op_flags = LINUX_SOCK_CLOEXEC | LINUX_SOCK_NONBLOCK;
                }

                if !multishot
                    && !dma_ptr.is_null()
                    && dma_len >= SockAddrStorage::SIZE
                    && let Some(sc) = self.sidecars.get_mut(slot_idx)
                {
                    sc.addr_len = SockAddrStorage::SIZE;
                    sqe.addr = dma_ptr.addr() as u64;
                    sqe.off = (&raw mut sc.addr_len).addr() as u64;
                }

                if multishot {
                    if self.caps.multishot_accept {
                        sqe.ioprio = IORING_ACCEPT_MULTISHOT;
                    } else {
                        self.set_rearm(
                            slot_idx,
                            RearmKind::Accept {
                                key,
                                listener,
                                allocate_direct_slot,
                                in_kernel: true,
                            },
                        );
                    }
                }
            }
            OpDescriptor::Connect { sock, peer } => {
                let Some((fd, fl)) = Self::encode_target_handle(sock) else {
                    return self.fail_bad_handle(key);
                };

                let Some(sc) = self.sidecars.get_mut(slot_idx) else {
                    return self.fail_bad_handle(key);
                };

                let (storage, socklen) = peer.to_storage();
                sc.addr = storage;
                sqe.opcode = IORING_OP_CONNECT;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.addr = (&raw const sc.addr).addr() as u64;
                sqe.off = u64::from(socklen);
            }
            OpDescriptor::Recv {
                sock,
                len,
                flags,
                multishot,
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(sock) else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_RECV;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.op_flags = flags;

                if multishot {
                    if self.caps.multishot_recv {
                        let bgid = self
                            .pbuf
                            .as_ref()
                            .map_or(PBUF_BGID_DEFAULT, ProvidedBufGroup::bgid);
                        sqe.flags |= IOSQE_BUFFER_SELECT;
                        sqe.ioprio = IORING_RECV_MULTISHOT;
                        sqe.buf_index = bgid;
                    } else if let Some(sw_buf) =
                        self.pbuf.as_mut().and_then(ProvidedBufGroup::pop_sw_buf)
                    {
                        sqe.addr = sw_buf.addr;
                        sqe.len = sw_buf.len;
                        self.set_rearm(
                            slot_idx,
                            RearmKind::RecvProvided {
                                key,
                                sock,
                                flags,
                                active_buf: Some(sw_buf),
                                in_kernel: true,
                            },
                        );
                    } else {
                        return self.push_synthetic_cqe(Completion::for_key(
                            key,
                            Err(OsError::out_of_memory()),
                            CompletionFlags::NONE,
                        ));
                    }
                } else {
                    // Single-shot copied socket recv executes directly in taskwork context under
                    // `DEFER_TASKRUN` / `COOP_TASKRUN` without `pin_user_pages`; omitting
                    // `IORING_RECVSEND_FIXED_BUF` avoids `-EINVAL` on pre-7.0 `io_recv_prep`.
                    sqe.addr = dma_ptr.addr() as u64;
                    sqe.len = len.min(dma_len);
                }
            }
            OpDescriptor::Send {
                sock,
                len,
                flags,
                zero_copy,
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(sock) else {
                    return self.fail_bad_handle(key);
                };

                sqe.fd = fd;
                sqe.flags = fl;
                sqe.addr = dma_ptr.addr() as u64;
                sqe.len = len.min(dma_len);
                sqe.op_flags = flags | MSG_NOSIGNAL;

                if zero_copy
                    && self.caps.op_send_zc
                    && self.buf_reg_mode != BufRegMode::UnpinnedFallback
                {
                    sqe.opcode = IORING_OP_SEND_ZC;
                    if self.caps.recvsend_fixed_buf
                        && let Some(bi) = self.fixed_buf_index_for(dma_ptr, sqe.len, buf_index)
                    {
                        sqe.ioprio |= IORING_RECVSEND_FIXED_BUF;
                        sqe.buf_index = bi;
                    }
                } else {
                    sqe.opcode = IORING_OP_SEND;
                }
            }
            OpDescriptor::SendTo {
                sock,
                peer,
                len,
                flags,
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(sock) else {
                    return self.fail_bad_handle(key);
                };

                let Some(sc) = self.sidecars.get_mut(slot_idx) else {
                    return self.fail_bad_handle(key);
                };

                let (storage, socklen) = peer.to_storage();
                sc.addr = storage;
                sc.iov = KernelIoVec {
                    iov_base: dma_ptr,
                    iov_len: len.min(dma_len) as usize,
                };

                sc.msg = LinuxMsgHdr {
                    msg_name: sc.addr.as_mut_bytes().as_mut_ptr(),
                    msg_namelen: socklen,
                    pad0: 0,
                    msg_iov: &raw mut sc.iov,
                    msg_iovlen: 1,
                    msg_control: ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                    pad1: 0,
                };

                sqe.opcode = IORING_OP_SENDMSG;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.addr = (&raw const sc.msg).addr() as u64;
                sqe.len = 1;
                sqe.op_flags = flags | MSG_NOSIGNAL;
            }
            OpDescriptor::RecvFrom {
                sock,
                len,
                flags,
                with_peer,
            } => {
                let Some((fd, fl)) = Self::encode_target_handle(sock) else {
                    return self.fail_bad_handle(key);
                };

                let Some(sc) = self.sidecars.get_mut(slot_idx) else {
                    return self.fail_bad_handle(key);
                };

                if with_peer {
                    let prefix = SockAddrStorage::SIZE;
                    if dma_len < prefix {
                        return self.push_synthetic_cqe(Completion::for_key(
                            key,
                            Err(OsError::invalid_input()),
                            CompletionFlags::NONE,
                        ));
                    }

                    let payload_cap = dma_len - prefix;
                    let payload_ptr = dma_ptr.wrapping_add(prefix as usize);
                    sc.iov = KernelIoVec {
                        iov_base: payload_ptr,
                        iov_len: len.min(payload_cap) as usize,
                    };

                    sc.msg = LinuxMsgHdr {
                        msg_name: dma_ptr,
                        msg_namelen: prefix,
                        pad0: 0,
                        msg_iov: &raw mut sc.iov,
                        msg_iovlen: 1,
                        msg_control: ptr::null_mut(),
                        msg_controllen: 0,
                        msg_flags: 0,
                        pad1: 0,
                    };
                } else {
                    sc.addr = SockAddrStorage::zeroed();
                    sc.iov = KernelIoVec {
                        iov_base: dma_ptr,
                        iov_len: len.min(dma_len) as usize,
                    };

                    sc.msg = LinuxMsgHdr {
                        msg_name: sc.addr.as_mut_bytes().as_mut_ptr(),
                        msg_namelen: SockAddrStorage::SIZE,
                        pad0: 0,
                        msg_iov: &raw mut sc.iov,
                        msg_iovlen: 1,
                        msg_control: ptr::null_mut(),
                        msg_controllen: 0,
                        msg_flags: 0,
                        pad1: 0,
                    };
                }

                sqe.opcode = IORING_OP_RECVMSG;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.addr = (&raw mut sc.msg).addr() as u64;
                sqe.len = 1;
                sqe.op_flags = flags;
            }
            OpDescriptor::Shutdown { sock, how } => {
                let Some((fd, fl)) = Self::encode_target_handle(sock) else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_SHUTDOWN;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.len = how as u32;
            }
            OpDescriptor::PollAdd { handle, interest } => {
                let Some((fd, fl)) = Self::encode_target_handle(handle) else {
                    return self.fail_bad_handle(key);
                };

                sqe.opcode = IORING_OP_POLL_ADD;
                sqe.fd = fd;
                sqe.flags = fl;
                sqe.op_flags = translate_interest(interest);
            }
            OpDescriptor::WaitPid { .. } | OpDescriptor::Offload { .. } => {
                let _ = self.push_synthetic_cqe(Completion::for_key(
                    key,
                    Err(OsError::unsupported()),
                    CompletionFlags::NONE,
                ));
                return true;
            }
            OpDescriptor::AsyncCancel { target_key } => {
                if self.active_rearms != 0 {
                    let t_idx = target_key.index() as usize;
                    if let Some(kind) = self.rearms.get(t_idx).copied() {
                        match kind {
                            RearmKind::Accept {
                                key: r_key,
                                in_kernel,
                                ..
                            } if r_key == target_key => {
                                if !in_kernel {
                                    if self.synthetic_cqes.len().saturating_add(2)
                                        > self.synthetic_cqes.capacity()
                                    {
                                        return false;
                                    }

                                    let _ = self.push_synthetic_cqe(Completion::for_key(
                                        target_key,
                                        Err(OsError::canceled()),
                                        CompletionFlags::NONE,
                                    ));

                                    let _ = self.push_synthetic_cqe(Completion::for_key(
                                        key,
                                        Ok(1),
                                        CompletionFlags::NONE,
                                    ));

                                    self.set_rearm(t_idx, RearmKind::None);
                                    return true;
                                }

                                self.set_rearm(t_idx, RearmKind::None);
                            }
                            RearmKind::RecvProvided {
                                key: r_key,
                                active_buf,
                                in_kernel,
                                ..
                            } if r_key == target_key => {
                                if !in_kernel {
                                    if self.synthetic_cqes.len().saturating_add(2)
                                        > self.synthetic_cqes.capacity()
                                    {
                                        return false;
                                    }

                                    let _ = self.push_synthetic_cqe(Completion::for_key(
                                        target_key,
                                        Err(OsError::canceled()),
                                        CompletionFlags::NONE,
                                    ));

                                    let _ = self.push_synthetic_cqe(Completion::for_key(
                                        key,
                                        Ok(1),
                                        CompletionFlags::NONE,
                                    ));

                                    if let Some(buf) = active_buf
                                        && let Some(pbuf) = &mut self.pbuf
                                    {
                                        pbuf.return_unused_sw_buf(buf);
                                    }

                                    self.set_rearm(t_idx, RearmKind::None);
                                    return true;
                                }

                                if let Some(buf) = active_buf
                                    && let Some(pbuf) = &mut self.pbuf
                                {
                                    pbuf.return_unused_sw_buf(buf);
                                }

                                self.set_rearm(t_idx, RearmKind::None);
                            }
                            _ => {}
                        }
                    }
                }

                sqe.opcode = IORING_OP_ASYNC_CANCEL;
                sqe.fd = -1;
                sqe.addr = target_key.to_u64();

                sqe.op_flags = if self.caps.tier == UringTier::Tier3Baseline {
                    0
                } else {
                    IORING_ASYNC_CANCEL_ALL
                };
            }
        }

        self.ptrs.push_sqe(sqe)
    }

    /// Reaps up to `out.len()` completions, automatically flushing kernel `IORING_SQ_CQ_OVERFLOW`
    /// and `IORING_SQ_TASKRUN` lists without dropping a single event.
    #[inline]
    #[allow(unsafe_code, clippy::too_many_lines)]
    pub fn reap_batch(&mut self, out: &mut [Completion]) -> Result<usize, OsError> {
        if out.is_empty() {
            return Ok(0);
        }

        let mut count = 0usize;

        loop {
            while count < out.len() {
                let Some(syn) = self.synthetic_cqes.pop() else {
                    break;
                };

                if let Some(dst) = out.get_mut(count) {
                    *dst = syn;
                    count = count.wrapping_add(1);
                }
            }

            if count >= out.len() {
                break;
            }

            let mut rearm_eventfd = false;
            let mut raw_batch: carbyne_collections::InlineVec<IoUringCqe, 64> =
                carbyne_collections::InlineVec::new();
            let batch_cap = out.len().wrapping_sub(count).min(64);

            self.ptrs.drain_cqes(|raw_cqe| {
                let _ = raw_batch.try_push(raw_cqe);
                raw_batch.len() < batch_cap
            });

            for &raw_cqe in raw_batch.as_slice() {
                if (raw_cqe.flags & IORING_CQE_F_SKIP) != 0 {
                    continue;
                }

                if raw_cqe.user_data == Completion::INTERNAL_TIMEOUT_USER_DATA {
                    self.timeout_armed = false;
                    continue;
                }

                if raw_cqe.user_data == Completion::INTERNAL_EVENTFD_USER_DATA {
                    self.eventfd_armed = false;
                    if raw_cqe.res != -LINUX_ECANCELED && !self.closed {
                        rearm_eventfd = true;
                    }

                    continue;
                }

                if (raw_cqe.user_data & Self::MSG_RING_SENT_MASK) == Self::MSG_RING_SENT_PREFIX
                    && raw_cqe.res >= 0
                {
                    continue;
                }

                let mut comp =
                    Completion::from_raw_linux_cqe(raw_cqe.user_data, raw_cqe.res, raw_cqe.flags);

                if let Some(key) = comp.slot_key()
                    && self.fixups.clear_bit(key.index() as usize)
                    && let Some(sc) = self.sidecars.get_mut(key.index() as usize)
                {
                    let stat_ptr = sc.stat_buf_ptr;
                    if !stat_ptr.is_null() {
                        sc.stat_buf_ptr = ptr::null_mut();
                        if comp.result.is_ok() {
                            // SAFETY: `stat_ptr` points to the pinned 256-byte `ReadBuf` prefix
                            // just populated by `IORING_OP_STATX` before the slot is reclaimed.
                            let raw_stat = unsafe { core::slice::from_raw_parts(stat_ptr, 256) };
                            if let Some(parsed) = os_linux::decode_linux_statx_bytes(raw_stat) {
                                let mut wire = [0u8; FILE_STAT_WIRE_BYTES];
                                if parsed.encode_wire(&mut wire).is_some() {
                                    // SAFETY: `wire` is `FILE_STAT_WIRE_BYTES` (<= 256) owned by the pinned `ReadBuf`.
                                    unsafe {
                                        ptr::copy_nonoverlapping(
                                            wire.as_ptr(),
                                            stat_ptr,
                                            FILE_STAT_WIRE_BYTES,
                                        );
                                    }
                                } else {
                                    comp.result = Err(OsError::io());
                                }
                            } else {
                                comp.result = Err(OsError::io());
                            }
                        }
                    }

                    if sc.open_beneath {
                        sc.open_beneath = false;
                        if raw_cqe.res == -LINUX_EXDEV {
                            comp.result = Err(OsError::from_linux_with_kind(
                                LINUX_EXDEV,
                                ErrorKind::NotCapable,
                            ));
                        }
                    }
                }

                if self.active_tier3_direct != 0 {
                    self.finish_tier3_direct_open(&mut comp);
                }

                if self.active_rearms != 0 {
                    self.intercept_tier3_rearm(&mut comp);
                } else if let Some(bid) = comp.flags.provided_buffer_id()
                    && let Some(pbuf) = &mut self.pbuf
                {
                    pbuf.on_kernel_buffer_retired(bid, comp.flags.has_buffer_more());
                }

                if let Some(dst) = out.get_mut(count) {
                    *dst = comp;
                    count = count.wrapping_add(1);
                }
            }

            if rearm_eventfd {
                self.arm_eventfd_read();
            }

            if count >= out.len() {
                break;
            }

            if self.ptrs.cq_ready() > 0 {
                continue;
            }

            if (self.ptrs.sq_flags_bits() & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0 {
                self.flush_overflow_or_taskrun()?;
                if self.ptrs.cq_ready() > 0 {
                    continue;
                }
            }

            break;
        }

        if !self.pending_rearms.is_empty() {
            self.drain_pending_rearms()?;
        }

        Ok(count)
    }

    /// Submits all staged SQEs (and flushes deferred taskwork / CQ overflow if flagged) without blocking.
    #[inline]
    pub fn submit_nonblocking(&mut self) -> Result<usize, OsError> {
        if self.eventfd.is_some() && !self.eventfd_armed && !self.closed {
            self.arm_eventfd_read();
        }

        if !self.pending_rearms.is_empty() {
            self.drain_pending_rearms()?;
        }

        let to_submit = self.ptrs.flush_sq_tail();
        let mut total_submitted = 0usize;
        let mut rem = to_submit;

        loop {
            let sq_flags = self.ptrs.sq_flags_bits();
            let need_getevents = (sq_flags & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0
                || (self.caps.defer_taskrun && rem > 0);
            if rem == 0 && !need_getevents {
                return Ok(total_submitted);
            }

            let mut flags = self.enter_base_flags;
            if need_getevents {
                flags |= IORING_ENTER_GETEVENTS;
            }

            if (sq_flags & IORING_SQ_NEED_WAKEUP) != 0 {
                flags |= IORING_ENTER_SQ_WAKEUP;
            }

            let n = self.enter_loop(rem, 0, flags, ptr::null(), 0)?;
            total_submitted = total_submitted.wrapping_add(n);
            let after_rem = self.ptrs.unsubmitted_sqes();
            if after_rem == 0 {
                return Ok(total_submitted);
            }

            if after_rem >= rem {
                return Err(OsError::busy());
            }

            rem = after_rem;
        }
    }

    /// Submits staged SQEs and waits for at least `min_complete` events or `timeout` expiry.
    #[inline]
    #[allow(clippy::cast_possible_wrap, clippy::too_many_lines)]
    pub fn submit_and_wait(
        &mut self,
        min_complete: u32,
        timeout: Option<Duration>,
    ) -> Result<usize, OsError> {
        if self.eventfd.is_some() && !self.eventfd_armed && !self.closed {
            self.arm_eventfd_read();
        }

        if !self.pending_rearms.is_empty() {
            self.drain_pending_rearms()?;
        }

        if min_complete == 0 || timeout == Some(Duration::ZERO) {
            return self.submit_nonblocking();
        }

        if let Some(dur) = timeout {
            let secs = dur.as_secs().min(i64::MAX as u64) as i64;
            let nsecs = i64::from(dur.subsec_nanos());
            *self.timeout_ts = KernelTimespec {
                tv_sec: secs,
                tv_nsec: nsecs,
            };

            if self.caps.ext_arg {
                let to_submit = self.ptrs.flush_sq_tail();
                let arg = IoUringGeteventsArg {
                    sigmask: 0,
                    sigmask_sz: 0,
                    min_wait_usec: self.min_wait_usec,
                    ts: (&raw const *self.timeout_ts).addr() as u64,
                };

                let mut flags =
                    self.enter_base_flags | IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG;
                if (self.ptrs.sq_flags_bits() & IORING_SQ_NEED_WAKEUP) != 0 {
                    flags |= IORING_ENTER_SQ_WAKEUP;
                }

                return match self.enter_once(
                    to_submit,
                    min_complete,
                    flags,
                    (&raw const arg).cast::<u8>(),
                    size_of::<IoUringGeteventsArg>(),
                ) {
                    Ok(n) => Ok(n),
                    Err(err)
                        if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) =>
                    {
                        Ok(0)
                    }
                    Err(err) => Err(err),
                };
            }

            // Tier-3 fallback when `IORING_FEAT_EXT_ARG` is masked off: push standalone `IORING_OP_TIMEOUT` SQE
            // with `off = min_complete` so the kernel auto-retires the timeout as soon as `min_complete` CQEs arrive.
            if self.timeout_armed {
                if !self.ptrs.has_sq_space() {
                    let _ = self.submit_nonblocking()?;
                }

                let _ = self.ptrs.push_sqe(IoUringSqe {
                    opcode: IORING_OP_ASYNC_CANCEL,
                    fd: -1,
                    addr: Completion::INTERNAL_TIMEOUT_USER_DATA,
                    user_data: Completion::INTERNAL_CANCEL_USER_DATA,
                    ..IoUringSqe::zeroed()
                });

                let _ = self.submit_nonblocking()?;
            }

            if !self.ptrs.has_sq_space() {
                let _ = self.submit_nonblocking()?;
            }

            let t_sqe = IoUringSqe {
                opcode: IORING_OP_TIMEOUT,
                fd: -1,
                addr: (&raw const *self.timeout_ts).addr() as u64,
                len: 1,
                off: u64::from(min_complete),
                user_data: Completion::INTERNAL_TIMEOUT_USER_DATA,
                ..IoUringSqe::zeroed()
            };

            if !self.ptrs.push_sqe(t_sqe) {
                return Err(OsError::busy());
            }

            self.timeout_armed = true;
        }

        let to_submit = self.ptrs.flush_sq_tail();
        let mut flags = self.enter_base_flags | IORING_ENTER_GETEVENTS;
        if self.min_wait_usec > 0 && self.caps.ext_arg {
            let arg = IoUringGeteventsArg {
                sigmask: 0,
                sigmask_sz: 0,
                min_wait_usec: self.min_wait_usec,
                ts: 0,
            };

            flags |= IORING_ENTER_EXT_ARG;
            return match self.enter_once(
                to_submit,
                min_complete,
                flags,
                (&raw const arg).cast::<u8>(),
                size_of::<IoUringGeteventsArg>(),
            ) {
                Ok(n) => Ok(n),
                Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                    Ok(0)
                }
                Err(err) => Err(err),
            };
        }

        match self.enter_once(to_submit, min_complete, flags, ptr::null(), 0) {
            Ok(n) => Ok(n),
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => Ok(0),
            Err(err) => Err(err),
        }
    }

    // ========================================================================
    // Internal Setup, Probing & Rearm Helpers
    // ========================================================================

    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    fn encode_target_handle(handle: RawIoHandle) -> Option<(i32, u8)> {
        match handle {
            RawIoHandle::OsFd(fd) => Some((fd.as_raw_fd(), 0)),
            RawIoHandle::DirectSlot { slot, .. } => Some((slot as i32, IOSQE_FIXED_FILE)),
            RawIoHandle::Virtual { .. } => None,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn fixed_buf_index_for(
        &self,
        dma_ptr: *mut u8,
        xfer_len: u32,
        buf_index: Option<u16>,
    ) -> Option<u16> {
        let _ = buf_index?;
        if !matches!(
            self.buf_reg_mode,
            BufRegMode::PinnedFixed | BufRegMode::ClonedFixed
        ) || dma_ptr.is_null()
        {
            return None;
        }

        let off = dma_ptr.addr().wrapping_sub(self.reg_slab_base);
        let end = off.checked_add(xfer_len as usize)?;
        if end > self.reg_slab_len {
            return None;
        }

        let chunk = off >> FIXED_SLAB_CHUNK_SHIFT;
        if xfer_len > 0 && ((end - 1) >> FIXED_SLAB_CHUNK_SHIFT) != chunk {
            return None;
        }

        if (chunk as u32) < self.reg_buf_count {
            Some(chunk as u16)
        } else {
            None
        }
    }

    #[inline]
    fn claim_direct_file_index(&mut self, slot_idx: usize) -> Option<u32> {
        let Some(bits) = &mut self.tier3_direct_bits else {
            return Some(IORING_FILE_INDEX_ALLOC);
        };

        let mut out = [0u32; 1];
        if bits.claim_next_zeros(&mut out) != 1 {
            return None;
        }

        let direct_slot = out[0];
        if let Some(pend) = self.tier3_pending_direct.get_mut(slot_idx) {
            *pend = direct_slot;
            self.active_tier3_direct = self.active_tier3_direct.saturating_add(1);
        }

        Some(direct_slot.saturating_add(1))
    }

    fn finish_tier3_direct_open(&mut self, comp: &mut Completion) {
        let Some(key) = comp.slot_key() else {
            return;
        };

        let slot_idx = key.index() as usize;
        let Some(pend) = self.tier3_pending_direct.get_mut(slot_idx) else {
            return;
        };

        let direct_slot = *pend;
        if direct_slot == u32::MAX {
            return;
        }

        *pend = u32::MAX;
        self.active_tier3_direct = self.active_tier3_direct.saturating_sub(1);
        match comp.result {
            Ok(_) => {
                comp.result = Ok(direct_slot);
            }
            Err(_) => {
                if let Some(bits) = &mut self.tier3_direct_bits {
                    let _ = bits.clear_bit(direct_slot as usize);
                }
            }
        }
    }

    fn fail_bad_handle(&mut self, key: SlotKey) -> bool {
        if self.synthetic_cqes.is_full() {
            return false;
        }

        self.push_synthetic_cqe(Completion::for_key(
            key,
            Err(OsError::bad_handle()),
            CompletionFlags::NONE,
        ))
    }

    fn arm_eventfd_read(&mut self) {
        if self.eventfd_armed || self.closed {
            return;
        }

        let Some(efd) = self.eventfd else {
            return;
        };

        let sqe = IoUringSqe {
            opcode: IORING_OP_READ,
            fd: efd.as_raw_fd(),
            addr: (&raw mut *self.eventfd_buf).addr() as u64,
            len: 8,
            off: u64::MAX,
            user_data: Completion::INTERNAL_EVENTFD_USER_DATA,
            ..IoUringSqe::zeroed()
        };

        if self.ptrs.push_sqe(sqe) {
            self.eventfd_armed = true;
        }
    }

    #[inline]
    fn set_rearm(&mut self, slot_idx: usize, kind: RearmKind) {
        let Some(slot) = self.rearms.get_mut(slot_idx) else {
            return;
        };

        let was_active = !matches!(*slot, RearmKind::None);
        let now_active = !matches!(kind, RearmKind::None);
        *slot = kind;

        if !was_active && now_active {
            self.active_rearms = self.active_rearms.saturating_add(1);
        } else if was_active && !now_active {
            self.active_rearms = self.active_rearms.saturating_sub(1);
        }
    }

    fn intercept_tier3_rearm(&mut self, comp: &mut Completion) {
        let Some(key) = comp.slot_key() else {
            if let Some(bid) = comp.flags.provided_buffer_id()
                && let Some(pbuf) = &mut self.pbuf
            {
                pbuf.on_kernel_buffer_retired(bid, comp.flags.has_buffer_more());
            }

            return;
        };

        let slot_idx = key.index() as usize;
        let Some(kind) = self.rearms.get(slot_idx).copied() else {
            if let Some(bid) = comp.flags.provided_buffer_id()
                && let Some(pbuf) = &mut self.pbuf
            {
                pbuf.on_kernel_buffer_retired(bid, comp.flags.has_buffer_more());
            }

            return;
        };

        match kind {
            RearmKind::Accept {
                key: r_key,
                listener,
                allocate_direct_slot,
                ..
            } if r_key == key => {
                if comp.result.is_ok() {
                    comp.flags = comp.flags.union(CompletionFlags::MORE);
                    self.set_rearm(
                        slot_idx,
                        RearmKind::Accept {
                            key,
                            listener,
                            allocate_direct_slot,
                            in_kernel: false,
                        },
                    );

                    let _ = self.pending_rearms.try_push(key);
                } else {
                    self.set_rearm(slot_idx, RearmKind::None);
                }
            }
            RearmKind::RecvProvided {
                key: r_key,
                sock,
                flags,
                active_buf,
                ..
            } if r_key == key => match comp.result {
                Ok(n) if n > 0 => {
                    if let Some(buf) = active_buf {
                        comp.flags = comp
                            .flags
                            .union(CompletionFlags::MORE)
                            .with_provided_buffer_id(buf.bid);
                        if let Some(pbuf) = &mut self.pbuf {
                            pbuf.on_kernel_buffer_retired(buf.bid, false);
                        }
                    }

                    self.set_rearm(
                        slot_idx,
                        RearmKind::RecvProvided {
                            key,
                            sock,
                            flags,
                            active_buf: None,
                            in_kernel: false,
                        },
                    );

                    let _ = self.pending_rearms.try_push(key);
                }
                Ok(_) | Err(_) => {
                    if let Some(buf) = active_buf
                        && let Some(pbuf) = &mut self.pbuf
                    {
                        pbuf.return_unused_sw_buf(buf);
                    }

                    self.set_rearm(slot_idx, RearmKind::None);
                }
            },
            _ => {
                if let Some(bid) = comp.flags.provided_buffer_id()
                    && let Some(pbuf) = &mut self.pbuf
                {
                    pbuf.on_kernel_buffer_retired(bid, comp.flags.has_buffer_more());
                }
            }
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    fn drain_pending_rearms(&mut self) -> Result<(), OsError> {
        while let Some(&key) = self.pending_rearms.as_slices().0.first() {
            if self.ptrs.sq_space() == 0 {
                let to_submit = self.ptrs.flush_sq_tail();
                if to_submit == 0 {
                    break;
                }

                let _ = self.enter_loop(to_submit, 0, self.enter_base_flags, ptr::null(), 0)?;
                if self.ptrs.sq_space() == 0 {
                    break;
                }
            }

            let _ = self.pending_rearms.pop();
            let slot_idx = key.index() as usize;
            let kind = self
                .rearms
                .get(slot_idx)
                .copied()
                .unwrap_or(RearmKind::None);

            match kind {
                RearmKind::Accept {
                    key: r_key,
                    listener,
                    allocate_direct_slot,
                    ..
                } if r_key == key => {
                    let Some((fd, fl)) = Self::encode_target_handle(listener) else {
                        self.set_rearm(slot_idx, RearmKind::None);
                        continue;
                    };

                    let (file_index, op_flags) = if allocate_direct_slot {
                        let Some(fidx) = self.claim_direct_file_index(slot_idx) else {
                            self.set_rearm(slot_idx, RearmKind::None);
                            let _ = self.synthetic_cqes.try_push(Completion::for_key(
                                key,
                                Err(OsError::from_carbyne(ErrorKind::TooManyOpenFiles)),
                                CompletionFlags::NONE,
                            ));

                            continue;
                        };

                        (fidx, LINUX_SOCK_NONBLOCK)
                    } else {
                        (0, LINUX_SOCK_CLOEXEC | LINUX_SOCK_NONBLOCK)
                    };

                    let sqe = IoUringSqe {
                        opcode: IORING_OP_ACCEPT,
                        fd,
                        flags: fl,
                        file_index,
                        op_flags,
                        user_data: key.to_u64(),
                        ..IoUringSqe::zeroed()
                    };

                    if self.ptrs.push_sqe(sqe) {
                        self.set_rearm(
                            slot_idx,
                            RearmKind::Accept {
                                key,
                                listener,
                                allocate_direct_slot,
                                in_kernel: true,
                            },
                        );
                    }
                }
                RearmKind::RecvProvided {
                    key: r_key,
                    sock,
                    flags,
                    ..
                } if r_key == key => {
                    if let Some(sw_buf) = self.pbuf.as_mut().and_then(ProvidedBufGroup::pop_sw_buf)
                    {
                        if let Some((fd, fl)) = Self::encode_target_handle(sock) {
                            let sqe = IoUringSqe {
                                opcode: IORING_OP_RECV,
                                fd,
                                flags: fl,
                                addr: sw_buf.addr,
                                len: sw_buf.len,
                                op_flags: flags,
                                user_data: key.to_u64(),
                                ..IoUringSqe::zeroed()
                            };

                            if self.ptrs.push_sqe(sqe) {
                                self.set_rearm(
                                    slot_idx,
                                    RearmKind::RecvProvided {
                                        key,
                                        sock,
                                        flags,
                                        active_buf: Some(sw_buf),
                                        in_kernel: true,
                                    },
                                );
                            } else if let Some(pbuf) = &mut self.pbuf {
                                pbuf.return_unused_sw_buf(sw_buf);
                            }
                        } else if let Some(pbuf) = &mut self.pbuf {
                            pbuf.return_unused_sw_buf(sw_buf);
                            self.set_rearm(slot_idx, RearmKind::None);
                        }
                    } else {
                        self.set_rearm(slot_idx, RearmKind::None);
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            Err(OsError::out_of_memory()),
                            CompletionFlags::NONE,
                        ));
                    }
                }
                _ => {}
            }
        }

        Ok(())
    }

    fn flush_overflow_or_taskrun(&self) -> Result<(), OsError> {
        let flags = self.enter_base_flags | IORING_ENTER_GETEVENTS;
        let _ = self.enter_loop(0, 0, flags, ptr::null(), 0)?;
        if self.ptrs.cq_ready() == 0 && (self.ptrs.sq_flags_bits() & IORING_SQ_TASKRUN) != 0 {
            self.ptrs.clear_taskrun_flag();
            let _ = self.enter_loop(0, 0, flags, ptr::null(), 0)?;
        }

        Ok(())
    }

    fn enter_loop(
        &self,
        to_submit: u32,
        min_complete: u32,
        flags: u32,
        arg: *const u8,
        argsz: usize,
    ) -> Result<usize, OsError> {
        let mut rem_submit = to_submit;
        let mut total = 0usize;
        loop {
            match self.enter_once(rem_submit, min_complete, flags, arg, argsz) {
                Ok(n) => {
                    total = total.wrapping_add(n);
                    return Ok(total);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {
                    rem_submit = self.ptrs.unsubmitted_sqes();
                    if rem_submit == 0 && min_complete == 0 && (flags & IORING_ENTER_GETEVENTS) == 0
                    {
                        return Ok(total);
                    }
                }
                Err(err)
                    if err.kind() == ErrorKind::Busy && rem_submit == 0 && min_complete == 0 =>
                {
                    return Ok(total);
                }
                Err(err) => return Err(err),
            }
        }
    }

    #[inline]
    #[cfg_attr(not(miri), allow(unsafe_code))]
    fn enter_once(
        &self,
        to_submit: u32,
        min_complete: u32,
        flags: u32,
        arg: *const u8,
        argsz: usize,
    ) -> Result<usize, OsError> {
        #[cfg(not(miri))]
        {
            // SAFETY: `self.enter_ring_id` and ring memory remain live until `self.closed`.
            unsafe {
                os_linux::io_uring_enter_raw(
                    self.enter_ring_id,
                    to_submit,
                    min_complete,
                    flags,
                    arg,
                    argsz,
                )
            }
        }

        #[cfg(miri)]
        {
            let _ = (to_submit, min_complete, flags, arg, argsz);
            Err(OsError::unsupported())
        }
    }

    #[cfg(not(miri))]
    #[inline]
    #[allow(unsafe_code)]
    fn raw_setup(entries: u32, params: &mut IoUringParams) -> Result<Fd, OsError> {
        // SAFETY: `params` is a valid writable 120-byte `IoUringParams`.
        unsafe { os_linux::io_uring_setup_raw(entries, (&raw mut *params).cast::<u8>()) }
    }

    #[cfg(not(miri))]
    #[inline]
    #[allow(unsafe_code)]
    fn raw_register(
        ring_id: u32,
        opcode: u32,
        arg: *mut u8,
        nr_args: usize,
    ) -> Result<usize, OsError> {
        // SAFETY: Caller passes valid `(opcode, arg, nr_args)` per `io_uring_register(2)`.
        unsafe { os_linux::io_uring_register_raw(ring_id, opcode, arg, nr_args) }
    }

    #[cfg(not(miri))]
    #[allow(
        clippy::too_many_lines,
        clippy::type_complexity,
        clippy::cast_ptr_alignment
    )]
    fn setup_progressive(
        arena: &mut Arena<'a>,
        sq_req: u32,
        cq_req: u32,
        mask: KernelCapMask,
    ) -> Result<
        (
            Fd,
            IoUringParams,
            RingPointers,
            [Option<MappedRegion>; 3],
            bool,
        ),
        RuntimeError,
    > {
        // Attempt 1: Tier 1 (`NO_MMAP` + optional `NO_SQARRAY` carved once from `arena` without waste).
        if mask.allows(KernelCapMask::ALLOW_NO_MMAP) {
            let ring_align = arena.base_alignment().min(Align::PAGE_64K);
            let page = ring_align.as_usize();
            let try_no_sqarr = mask.allows(KernelCapMask::ALLOW_NO_SQARRAY);
            let sqarr_bytes = (sq_req as usize).saturating_mul(size_of::<u32>());
            let max_sqes_len = (sq_req as usize)
                .saturating_mul(size_of::<IoUringSqe>())
                .saturating_add(sqarr_bytes)
                .div_ceil(page)
                .saturating_mul(page);
            let max_rings_len = 64usize
                .saturating_add((cq_req as usize).saturating_mul(size_of::<IoUringCqe>()))
                .saturating_add(sqarr_bytes)
                .div_ceil(page)
                .saturating_mul(page);
            let max_total_len = max_sqes_len.saturating_add(max_rings_len);

            if arena
                .ensure_chunks_fit(&[(max_total_len, ring_align)])
                .is_ok()
            {
                let mut sub = arena.split(max_total_len, ring_align)?;
                let (mem_slice, was_zeroed) = sub.split_raw(max_total_len, ring_align)?;
                if !was_zeroed {
                    for b in &mut *mem_slice {
                        let _ = b.write(0);
                    }
                }

                let mut dirtied = false;

                for no_sqarr in [try_no_sqarr, false] {
                    if !try_no_sqarr && no_sqarr {
                        continue;
                    }

                    if dirtied {
                        for b in &mut *mem_slice {
                            let _ = b.write(0);
                        }
                    }

                    dirtied = true;

                    let sqes_raw = (sq_req as usize)
                        .saturating_mul(size_of::<IoUringSqe>())
                        .saturating_add(if no_sqarr { 0 } else { sqarr_bytes });
                    let sqes_len = sqes_raw.div_ceil(page).saturating_mul(page);
                    let Some((sqes_part, rings_part)) = mem_slice.split_at_mut_checked(sqes_len)
                    else {
                        break;
                    };

                    let base_ptr = sqes_part.as_mut_ptr().cast::<u8>();
                    let rings_ptr = rings_part.as_mut_ptr().cast::<u8>();

                    let mut flags = IORING_SETUP_CQSIZE
                        | IORING_SETUP_CLAMP
                        | IORING_SETUP_SUBMIT_ALL
                        | IORING_SETUP_NO_MMAP;
                    if no_sqarr {
                        flags |= IORING_SETUP_NO_SQARRAY;
                    }

                    if mask.allows(KernelCapMask::ALLOW_SINGLE_ISSUER) {
                        flags |= IORING_SETUP_SINGLE_ISSUER;
                    }

                    if mask.allows(KernelCapMask::ALLOW_DEFER_TASKRUN) {
                        flags |= IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_TASKRUN_FLAG;
                    } else if mask.allows(KernelCapMask::ALLOW_COOP_TASKRUN) {
                        flags |= IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG;
                    }

                    let mut params = IoUringParams {
                        cq_entries: cq_req,
                        flags,
                        ..IoUringParams::default()
                    };

                    params.sq_off.user_addr = base_ptr.addr() as u64;
                    params.cq_off.user_addr = rings_ptr.addr() as u64;

                    match Self::raw_setup(sq_req, &mut params) {
                        Ok(fd) => {
                            let ptrs = Self::build_ring_pointers(
                                &params,
                                rings_ptr,
                                rings_ptr,
                                base_ptr.cast::<IoUringSqe>(),
                            );

                            return Ok((fd, params, ptrs, [None, None, None], true));
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::Unsupported | ErrorKind::PermissionDenied
                            ) =>
                        {
                            return Err(RuntimeError::UnsupportedKernel);
                        }
                        Err(_) => {
                            if !no_sqarr {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Attempts 2..4: Kernel `mmap` rings (Tier 2 Modern LTS -> Coop -> Tier 3 Baseline).
        let base_f = IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP | IORING_SETUP_SUBMIT_ALL;
        let candidates: [u32; 3] = [
            if mask.allows(KernelCapMask::ALLOW_DEFER_TASKRUN)
                && mask.allows(KernelCapMask::ALLOW_SINGLE_ISSUER)
            {
                base_f
                    | IORING_SETUP_SINGLE_ISSUER
                    | IORING_SETUP_DEFER_TASKRUN
                    | IORING_SETUP_TASKRUN_FLAG
            } else {
                0
            },
            if mask.allows(KernelCapMask::ALLOW_COOP_TASKRUN) {
                base_f
                    | (if mask.allows(KernelCapMask::ALLOW_SINGLE_ISSUER) {
                        IORING_SETUP_SINGLE_ISSUER
                    } else {
                        0
                    })
                    | IORING_SETUP_COOP_TASKRUN
                    | IORING_SETUP_TASKRUN_FLAG
            } else {
                0
            },
            IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP,
        ];

        for &cand_flags in &candidates {
            if cand_flags == 0 {
                continue;
            }

            let mut params = IoUringParams {
                cq_entries: cq_req,
                flags: cand_flags,
                ..IoUringParams::default()
            };

            match Self::raw_setup(sq_req, &mut params) {
                Ok(fd) => {
                    if let Ok((ptrs, regions)) = Self::mmap_kernel_rings(fd, &params) {
                        return Ok((fd, params, ptrs, regions, false));
                    }

                    let _ = carbyne_sys::os::fs::close(fd);
                    return Err(RuntimeError::Alloc(AllocError::OutOfMemory));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::Unsupported | ErrorKind::PermissionDenied
                    ) =>
                {
                    return Err(RuntimeError::UnsupportedKernel);
                }
                Err(_) => {}
            }
        }

        Err(RuntimeError::UnsupportedKernel)
    }

    #[cfg(not(miri))]
    fn mmap_kernel_rings(
        fd: Fd,
        params: &IoUringParams,
    ) -> Result<(RingPointers, [Option<MappedRegion>; 3]), OsError> {
        let no_sqarr = (params.flags & IORING_SETUP_NO_SQARRAY) != 0;
        let sq_ring_sz = if no_sqarr {
            (params.sq_off.flags as usize).saturating_add(16)
        } else {
            (params.sq_off.array as usize)
                .saturating_add((params.sq_entries as usize).saturating_mul(size_of::<u32>()))
        };

        let cq_ring_sz = (params.cq_off.cqes as usize)
            .saturating_add((params.cq_entries as usize).saturating_mul(size_of::<IoUringCqe>()));
        let sqes_sz = (params.sq_entries as usize).saturating_mul(size_of::<IoUringSqe>());

        let mut regions: [Option<MappedRegion>; 3] = [None, None, None];
        let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;

        let (sq_ptr, cq_ptr) = if single_mmap {
            let map_sz = sq_ring_sz.max(cq_ring_sz);
            let p = os_linux::mmap_shared_fd(map_sz, fd, IORING_OFF_SQ_RING)?;
            regions[0] = Some(MappedRegion {
                ptr: p,
                len: map_sz,
            });

            (p.as_ptr(), p.as_ptr())
        } else {
            let sp = os_linux::mmap_shared_fd(sq_ring_sz, fd, IORING_OFF_SQ_RING)?;
            regions[0] = Some(MappedRegion {
                ptr: sp,
                len: sq_ring_sz,
            });

            let cp = match os_linux::mmap_shared_fd(cq_ring_sz, fd, IORING_OFF_CQ_RING) {
                Ok(p) => p,
                Err(err) => {
                    MappedRegion {
                        ptr: sp,
                        len: sq_ring_sz,
                    }
                    .unmap();
                    return Err(err);
                }
            };

            regions[1] = Some(MappedRegion {
                ptr: cp,
                len: cq_ring_sz,
            });

            (sp.as_ptr(), cp.as_ptr())
        };

        let sqes_nn = match os_linux::mmap_shared_fd(sqes_sz, fd, IORING_OFF_SQES) {
            Ok(p) => p,
            Err(err) => {
                for r in regions.into_iter().flatten() {
                    r.unmap();
                }

                return Err(err);
            }
        };

        regions[2] = Some(MappedRegion {
            ptr: sqes_nn,
            len: sqes_sz,
        });

        let ptrs = Self::build_ring_pointers(params, sq_ptr, cq_ptr, sqes_nn.as_ptr().cast());
        Ok((ptrs, regions))
    }

    #[cfg(not(miri))]
    #[inline]
    #[allow(unsafe_code, clippy::cast_ptr_alignment)]
    const unsafe fn ring_field_ptr<T>(base: *mut u8, offset: u32) -> *mut T {
        // SAFETY: Caller guarantees `offset` lies within the mapped/carved ring header and is aligned for `T`.
        unsafe { base.add(offset as usize).cast::<T>() }
    }

    #[cfg(not(miri))]
    #[inline]
    #[allow(unsafe_code)]
    const unsafe fn read_ring_u32(base: *mut u8, offset: u32) -> u32 {
        // SAFETY: Caller guarantees `offset` points to an initialized `u32` in the ring header.
        let p = unsafe { Self::ring_field_ptr::<u32>(base, offset) };
        // SAFETY: Aligned kernel-initialized `u32`.
        unsafe { ptr::read(p) }
    }

    #[cfg(not(miri))]
    #[allow(unsafe_code)]
    fn build_ring_pointers(
        params: &IoUringParams,
        sq_base: *mut u8,
        cq_base: *mut u8,
        sqes_ptr: *mut IoUringSqe,
    ) -> RingPointers {
        let no_sqarr = (params.flags & IORING_SETUP_NO_SQARRAY) != 0;
        // SAFETY: Kernel-populated byte offsets inside mapped/carved SQ ring region.
        let sq_head = unsafe { Self::ring_field_ptr::<AtomicU32>(sq_base, params.sq_off.head) };
        // SAFETY: Valid `tail` offset inside SQ ring.
        let sq_tail = unsafe { Self::ring_field_ptr::<AtomicU32>(sq_base, params.sq_off.tail) };
        // SAFETY: Valid `flags` offset inside SQ ring.
        let sq_flags = unsafe { Self::ring_field_ptr::<AtomicU32>(sq_base, params.sq_off.flags) };
        // SAFETY: Kernel-initialized `ring_mask` and `ring_entries` header fields.
        let sq_mask = unsafe { Self::read_ring_u32(sq_base, params.sq_off.ring_mask) };
        // SAFETY: Kernel-initialized `ring_entries` header field.
        let sq_entries = unsafe { Self::read_ring_u32(sq_base, params.sq_off.ring_entries) };

        let sq_array = if no_sqarr {
            None
        } else {
            // SAFETY: Valid `array` offset inside SQ ring (`sq_entries` `u32` elements).
            let arr = unsafe { Self::ring_field_ptr::<u32>(sq_base, params.sq_off.array) };
            // SAFETY: `sq_array` spans `sq_entries` exclusive `u32` entries at setup.
            let arr_slice = unsafe { core::slice::from_raw_parts_mut(arr, sq_entries as usize) };
            for (i, slot) in arr_slice.iter_mut().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = i as u32;
                }
            }

            Some(arr)
        };

        // SAFETY: Valid `head`, `tail`, `overflow`, `cqes` offsets inside CQ ring.
        let cq_head = unsafe { Self::ring_field_ptr::<AtomicU32>(cq_base, params.cq_off.head) };
        // SAFETY: Valid `tail` offset inside CQ ring.
        let cq_tail = unsafe { Self::ring_field_ptr::<AtomicU32>(cq_base, params.cq_off.tail) };
        // SAFETY: Valid `overflow` offset inside CQ ring.
        let cq_overflow =
            unsafe { Self::ring_field_ptr::<AtomicU32>(cq_base, params.cq_off.overflow) };
        // SAFETY: Valid `cqes` array offset inside CQ ring.
        let cqes = unsafe { Self::ring_field_ptr::<IoUringCqe>(cq_base, params.cq_off.cqes) };
        // SAFETY: Kernel-initialized `ring_mask` and `ring_entries` CQ header fields.
        let cq_mask = unsafe { Self::read_ring_u32(cq_base, params.cq_off.ring_mask) };
        // SAFETY: Kernel-initialized `ring_entries` CQ header field.
        let cq_entries = unsafe { Self::read_ring_u32(cq_base, params.cq_off.ring_entries) };

        // SAFETY: Valid `AtomicU32` read of initial `sq_head`.
        let initial_sq_head = unsafe { (*sq_head).load(Ordering::Acquire) };

        RingPointers {
            sq_head,
            sq_tail,
            sq_flags,
            sq_array,
            sqes: sqes_ptr,
            sq_mask,
            sq_entries,
            local_sq_tail: initial_sq_head,
            cached_sq_head: initial_sq_head,
            cq_head,
            cq_tail,
            cq_overflow,
            cqes,
            cq_mask,
            cq_entries,
        }
    }

    #[cfg(not(miri))]
    fn query_probe(ring_fd: Fd) -> Option<IoUringProbe64> {
        let mut probe = IoUringProbe64 {
            last_op: 0,
            ops_len: 0,
            resv: 0,
            resv2: [0; 3],
            ops: [IoUringProbeOp::default(); 64],
        };

        Self::raw_register(
            ring_fd.as_raw_fd().cast_unsigned(),
            IORING_REGISTER_PROBE,
            (&raw mut probe).cast::<u8>(),
            64,
        )
        .ok()
        .map(|_| probe)
    }

    #[cfg(not(miri))]
    fn try_register_ring_fd(ring_fd: Fd) -> Option<u32> {
        let raw = ring_fd.as_raw_fd().cast_unsigned();
        let mut up = IoUringRsrcUpdate {
            offset: u32::MAX,
            resv: 0,
            data: u64::from(raw),
        };

        let n = Self::raw_register(raw, IORING_REGISTER_RING_FDS, (&raw mut up).cast::<u8>(), 1)
            .ok()?;
        if n == 1 && up.offset != u32::MAX {
            Some(up.offset)
        } else {
            None
        }
    }

    #[cfg(not(miri))]
    fn unregister_ring_fd(ring_fd: Fd, slot_offset: u32) {
        let mut up = IoUringRsrcUpdate {
            offset: slot_offset,
            resv: 0,
            data: 0,
        };

        let _ = Self::raw_register(
            ring_fd.as_raw_fd().cast_unsigned(),
            IORING_UNREGISTER_RING_FDS,
            (&raw mut up).cast::<u8>(),
            1,
        );
    }

    #[cfg(not(miri))]
    fn setup_direct_files(
        arena: &mut Arena<'a>,
        enter_ring_id: u32,
        reg_flag: u32,
        cap: u32,
        allow_sparse: bool,
    ) -> (u32, bool) {
        if allow_sparse {
            let mut rsrc = IoUringRsrcRegister {
                nr: cap,
                flags: IORING_RSRC_REGISTER_SPARSE,
                resv2: 0,
                data: 0,
                tags: 0,
            };

            if Self::raw_register(
                enter_ring_id,
                IORING_REGISTER_FILES2 | reg_flag,
                (&raw mut rsrc).cast::<u8>(),
                size_of::<IoUringRsrcRegister>(),
            )
            .is_ok()
            {
                let mut range = IoUringFileIndexRange {
                    off: 0,
                    len: cap,
                    resv: 0,
                };

                let _ = Self::raw_register(
                    enter_ring_id,
                    IORING_REGISTER_FILE_ALLOC_RANGE | reg_flag,
                    (&raw mut range).cast::<u8>(),
                    0,
                );

                return (cap, true);
            }
        }

        // Tier-3 baseline fallback (`IORING_REGISTER_FILES` with `-1` array).
        let clamped = cap.min(512);
        if let Ok(neg_ones) = arena.alloc_with(clamped as usize, |_| -1i32)
            && Self::raw_register(
                enter_ring_id,
                IORING_REGISTER_FILES | reg_flag,
                neg_ones.as_mut_ptr().cast::<u8>(),
                neg_ones.len(),
            )
            .is_ok()
        {
            return (clamped, false);
        }

        (0, false)
    }

    #[cfg(not(miri))]
    fn register_pbuf_group(
        enter_ring_id: u32,
        reg_flag: u32,
        group: &mut ProvidedBufGroup<'a>,
        allow_inc: bool,
    ) {
        if allow_inc {
            let mut reg_inc = IoUringBufReg {
                ring_addr: group.ring.as_ptr().addr() as u64,
                ring_entries: u32::from(group.capacity),
                bgid: group.bgid,
                flags: IOU_PBUF_RING_INC,
                min_left: 0,
                resv: [0; 5],
            };

            if Self::raw_register(
                enter_ring_id,
                IORING_REGISTER_PBUF_RING | reg_flag,
                (&raw mut reg_inc).cast::<u8>(),
                1,
            )
            .is_ok()
            {
                group.kernel_registered = true;
                group.incremental = true;
                return;
            }
        }

        let mut reg_std = IoUringBufReg {
            ring_addr: group.ring.as_ptr().addr() as u64,
            ring_entries: u32::from(group.capacity),
            bgid: group.bgid,
            flags: 0,
            min_left: 0,
            resv: [0; 5],
        };

        if Self::raw_register(
            enter_ring_id,
            IORING_REGISTER_PBUF_RING | reg_flag,
            (&raw mut reg_std).cast::<u8>(),
            1,
        )
        .is_ok()
        {
            group.kernel_registered = true;
            group.incremental = false;
        }
    }
}
