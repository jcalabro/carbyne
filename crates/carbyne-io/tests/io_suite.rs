#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};

use carbyne_alloc::{
    Align, AllocError, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy,
};
use carbyne_io::{
    ArenaIoExt, CancelAction, Completion, CompletionDisposition, CompletionFlags, DecodeOutcome,
    DirCap, DirectAlignError, DmaResource, FileCap, ForeignIoBuf, ForeignLease, ForeignLocalLease,
    FrameDecoder, FrameStatus, InFlightSlotState, IoBuf, IoBufRangeError, IoPool, IoPoolConfig,
    IoPoolError, IoSlice, IoSliceMut, OpCode, RawIoHandle, ShardId, StageError, StageErrorKind,
    StreamBuf, Submission, TcpConn, TcpListenerCap, UdpSock, WriteBuf,
};
use carbyne_net::{
    Authority, Host, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, Uri, UriError, UriForm,
    decode_query_component, normalize_path,
};
use carbyne_sys::{ErrorKind, OsError, ProcessArgs};

carbyne_sys::entry!(main);

// ============================================================================
// Compile-Time `!Send` / `!Sync` & `Send` / `Sync` Proofs
// ============================================================================

trait AmbiguousIfSend<A> {
    fn check_not_send() {}
}

impl<T: ?Sized> AmbiguousIfSend<()> for T {}
struct IsSendToken;
impl<T: ?Sized + Send> AmbiguousIfSend<IsSendToken> for T {}

trait AmbiguousIfSync<A> {
    fn check_not_sync() {}
}

impl<T: ?Sized> AmbiguousIfSync<()> for T {}
struct IsSyncToken;
impl<T: ?Sized + Sync> AmbiguousIfSync<IsSyncToken> for T {}

const fn assert_send_sync<T: Send + Sync>() {}
const fn assert_send<T: Send>() {}

const _: () = {
    let _ = <IoBuf<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <IoBuf<'static> as AmbiguousIfSync<_>>::check_not_sync;
    let _ = <IoSlice<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <IoSliceMut<'static> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <ForeignLocalLease<'static, u64> as AmbiguousIfSend<_>>::check_not_send;
    let _ = <IoPool<'static> as AmbiguousIfSync<_>>::check_not_sync;

    assert_send::<IoPool<'static>>();
    assert_send_sync::<ForeignIoBuf<'static>>();
    assert_send_sync::<ForeignLease<'static, u64>>();
};

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

struct XorRng(u64);

impl XorRng {
    const fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }

        (self.next_u64() as usize) % bound
    }
}

#[derive(Debug)]
struct TrackedPayload<'a> {
    drops: &'a AtomicUsize,
    tag: u64,
}

impl Drop for TrackedPayload<'_> {
    fn drop(&mut self) {
        let _ = self.drops.fetch_add(1, Ordering::Relaxed);
    }
}

#[allow(unsafe_code)]
fn test_io_pool_and_slices(map: &mut MemoryMap) -> Result<(), i32> {
    let mut arena = map.arena();

    // Reject invalid configurations without mutating `arena`.
    let rem_before = arena.remaining();
    check(
        matches!(
            arena.carve_io_pool(IoPoolConfig {
                capacity: 0,
                buf_size: 4096,
                align: Align::PAGE_4K,
                poison_on_release: None,
            }),
            Err(IoPoolError::ZeroCapacity)
        ),
        10,
    )?;

    check(
        matches!(
            arena.carve_io_pool(IoPoolConfig {
                capacity: 8,
                buf_size: 4096,
                align: Align::CACHE_LINE,
                poison_on_release: None,
            }),
            Err(IoPoolError::AlignmentBelowSector)
        ),
        11,
    )?;

    check(
        matches!(
            arena.carve_io_pool(IoPoolConfig {
                capacity: 8,
                buf_size: 1000,
                align: Align::SECTOR_512,
                poison_on_release: None,
            }),
            Err(IoPoolError::InvalidBufferSize)
        ),
        12,
    )?;

    check(arena.remaining() == rem_before, 13)?;

    // Transactional OOM check on small sub-arena.
    let mut tiny = arena.split(2048, Align::PAGE_4K).map_err(|_| 14)?;
    let tiny_rem = tiny.remaining();
    check(
        matches!(
            tiny.carve_io_pool(IoPoolConfig::page_4k(4, 4096)),
            Err(IoPoolError::Alloc(AllocError::OutOfMemory))
        ),
        15,
    )?;

    check(tiny.remaining() == tiny_rem, 16)?;

    // Carve valid 4K-aligned pool with 0xDE poison enabled.
    let pool = arena
        .carve_io_pool(IoPoolConfig::page_4k(16, 4096).with_poison(0xDE))
        .map_err(|_| 17)?;
    check(pool.capacity() == 16, 18)?;
    check(pool.available() == 16, 19)?;
    check(pool.in_use() == 0, 20)?;
    check(pool.kernel_iovecs().len() == 16, 21)?;

    for (idx, iov) in pool.kernel_iovecs().iter().enumerate() {
        check(iov.iov_len == 4096, 22)?;
        check(iov.iov_base.addr().is_multiple_of(4096), 23)?;
        if idx > 0 {
            let prev = &pool.kernel_iovecs()[idx - 1];
            check(iov.iov_base.addr() - prev.iov_base.addr() == 4096, 24)?;
        }
    }

    // Batch acquire, slice windows, and poison verification.
    let mut batch: [Option<IoBuf<'_>>; 8] = [const { None }; 8];
    let got = pool.acquire_batch(&mut batch);
    check(got == 8, 25)?;
    check(pool.available() == 8 && pool.in_use() == 8, 26)?;

    let mut b0 = batch[0].take().ok_or(27)?;
    check(b0.buf_index() == 0, 28)?;
    check(b0.base_addr().is_multiple_of(4096), 29)?;
    b0.put_slice(b"hello-carbyne-dma").map_err(|_| 30)?;
    check(b0.as_slice() == b"hello-carbyne-dma", 31)?;

    // Sub-slice read-only window.
    let ro = b0.slice(6..13).map_err(|_| 32)?;
    check(ro.as_slice() == b"carbyne", 33)?;
    check(ro.offset() == 6 && ro.len() == 7, 34)?;
    let b0 = ro.into_inner();
    check(b0.as_slice() == b"hello-carbyne-dma", 35)?;

    // Out-of-bounds slice returns buffer intact!
    let Err((err, b0)) = b0.slice(0..100) else {
        return Err(36);
    };

    check(err == IoBufRangeError::OutOfBounds, 37)?;
    check(b0.as_slice() == b"hello-carbyne-dma", 38)?;

    // Writable sub-slice window.
    let mut rw = b0.slice_mut(17..22).map_err(|_| 39)?;
    for (dst, &byte) in rw.as_uninit_slice_mut().iter_mut().zip(b"-2026".iter()) {
        let _ = dst.write(byte);
    }

    // SAFETY: `[0..17]` was initialized above and `[17..22]` was just written.
    let mut b0 = unsafe { rw.finish_read(5) };
    check(b0.as_slice() == b"hello-carbyne-dma-2026", 40)?;
    b0.write_with(|bb| {
        let _ = bb.put_slice(b"-direct");
    });

    check(b0.as_slice() == b"hello-carbyne-dma-2026-direct", 40)?;

    let b0_raw_ptr = b0.as_ptr();
    drop(b0);
    // Verify 0xDE immediate byte poisoning on release!
    // SAFETY: `pool` remains live and owns `[b0_raw_ptr..+4096]` which was poisoned with `0xDE`.
    let poisoned_first = unsafe { core::ptr::read_volatile(b0_raw_ptr) };
    // SAFETY: Offset 4095 is the final byte of the 4096-byte slot.
    let last_ptr = unsafe { b0_raw_ptr.add(4095) };
    // SAFETY: `last_ptr` was poisoned with `0xDE` on release.
    let poisoned_last = unsafe { core::ptr::read_volatile(last_ptr) };
    check(poisoned_first == 0xDE && poisoned_last == 0xDE, 41)?;

    let released = pool.release_batch(&mut batch);
    check(released == 7, 42)?;
    check(pool.available() == 16 && pool.in_use() == 0, 43)?;
    Ok(())
}

fn test_direct_alignment_and_caps() -> Result<(), i32> {
    let dir = DirCap::from_raw(RawIoHandle::DirectSlot {
        slot: 3,
        generation: 1,
    });

    check(dir.raw_handle().is_fixed_slot(), 50)?;
    let _ = dir.default_read_how();
    let _ = dir.into_raw();

    let direct_file = FileCap::new_direct(
        RawIoHandle::Virtual {
            id: 9,
            generation: 1,
        },
        Align::PAGE_4K,
    );
    check(direct_file.is_direct(), 51)?;
    check(direct_file.direct_alignment() == Some(Align::PAGE_4K), 52)?;

    // Unaligned offset rejected synchronously!
    check(
        Submission::read_at(&direct_file, 512, 4096, 0x10_0000)
            == Err(DirectAlignError::UnalignedOffset {
                offset: 512,
                required: 4096,
            }),
        53,
    )?;

    // Unaligned length rejected synchronously!
    check(
        Submission::write_at(&direct_file, 8192, 512, 0x10_0000)
            == Err(DirectAlignError::UnalignedLength {
                len: 512,
                required: 4096,
            }),
        54,
    )?;

    // Unaligned buffer address rejected synchronously!
    check(
        Submission::read_at(&direct_file, 0, 4096, 0x10_0200)
            == Err(DirectAlignError::UnalignedBuffer {
                addr_low_bits: 0x200,
                required: 4096,
            }),
        55,
    )?;

    // Aligned submission succeeds!
    let sub = Submission::read_at(&direct_file, 4096, 8192, 0x20_0000).map_err(|_| 56)?;
    check(sub.op.opcode() == OpCode::ReadAt, 57)?;

    // Buffered file allows arbitrary byte offsets and lengths.
    let buf_file = FileCap::new_buffered(RawIoHandle::Virtual {
        id: 10,
        generation: 1,
    });
    check(!buf_file.is_direct(), 58)?;
    check(
        Submission::write_at(&buf_file, 13, 37, 0x1234_5679).is_ok(),
        59,
    )?;

    let listener = TcpListenerCap::from_raw(RawIoHandle::Virtual {
        id: 1,
        generation: 1,
    });

    let accept_sub = Submission::accept(&listener, true);
    check(accept_sub.op.is_multishot(), 60)?;

    let conn = TcpConn::from_raw(RawIoHandle::Virtual {
        id: 2,
        generation: 1,
    });

    let zc_sub = Submission::send(&conn, 1024, 0, true);
    check(zc_sub.op.is_zero_copy_tx(), 61)?;

    let udp = UdpSock::from_raw(RawIoHandle::Virtual {
        id: 3,
        generation: 1,
    });

    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9000));
    let udp_sub = Submission::send_to(&udp, peer, 64, 0);
    check(udp_sub.op.opcode() == OpCode::SendTo, 62)?;

    Ok(())
}

fn test_foreign_lease_conservation(map: &mut MemoryMap) -> Result<(), i32> {
    let mut arena = map.arena();
    let pool_a = arena
        .carve_io_pool(IoPoolConfig::sector_512(64, 512))
        .map_err(|_| 70)?;
    let pool_b = arena
        .carve_io_pool(IoPoolConfig::sector_512(8, 512))
        .map_err(|_| 71)?;

    #[cfg(miri)]
    let rounds = 2_048usize;
    #[cfg(not(miri))]
    let rounds = 1_000_000usize;

    let mut held: [Option<ForeignIoBuf<'_>>; 64] = [const { None }; 64];
    let mut i = 0usize;
    while i < rounds {
        let slot = i & 63;
        if let Some(foreign) = held[slot].take() {
            if i.is_multiple_of(4) {
                // Reclaim into wrong pool fails safely and hands `ForeignIoBuf` back intact.
                let Err(foreign) = foreign.try_reclaim_into_pool(&pool_b) else {
                    return Err(73);
                };

                let local = foreign.try_reclaim_into_pool(&pool_a).map_err(|_| 74)?;
                check(local.as_slice() == b"xshard", 75)?;
                drop(local);
            } else {
                // Drop as foreign (exercises wait-free 64-way atomic return bitset).
                drop(foreign);
            }
        }

        let mut buf = pool_a.acquire_one().ok_or(76)?;
        buf.put_slice(b"xshard").map_err(|_| 77)?;
        let mut foreign = buf.into_foreign(ShardId::ZERO);
        check(foreign.origin() == ShardId::ZERO, 78)?;
        check(foreign.as_mut_slice() == b"xshard", 79)?;
        held[slot] = Some(foreign);
        i = i.wrapping_add(1);
    }

    for item in &mut held {
        let _ = item.take();
    }

    let _ = pool_a.reap_foreign();
    check(pool_a.foreign_in_flight() == 0, 80)?;
    check(pool_a.available() == pool_a.capacity(), 81)?;
    check(pool_a.in_use() == 0, 82)?;

    // Also verify typed `ForeignPool<TrackedPayload>` runs destructors exactly once!
    let drops = AtomicUsize::new(0);
    let typed_pool = arena
        .carve_foreign_pool::<TrackedPayload<'_>>(16, Align::CACHE_LINE)
        .map_err(|_| 83)?;
    for k in 0..32u64 {
        let lease = typed_pool
            .acquire_one(TrackedPayload {
                drops: &drops,
                tag: k,
            })
            .ok_or(84)?;
        check(lease.tag == k, 85)?;
        let foreign = lease.into_foreign(ShardId::new(2));

        if (k & 1) == 0 {
            let local = foreign.try_reclaim_into_pool(&typed_pool).map_err(|_| 86)?;
            drop(local);
        } else {
            drop(foreign);
        }
    }

    check(drops.load(Ordering::Relaxed) == 32, 87)?;
    check(
        typed_pool.available() == 16 && typed_pool.foreign_in_flight() == 0,
        88,
    )?;

    Ok(())
}

#[allow(unsafe_code)]
fn test_full_ring_zero_drop_and_zombie_fuzz(map: &mut MemoryMap) -> Result<(), i32> {
    let mut arena = map.arena();

    // Leave `poison_on_release: None` so Miri marks every returned slot `Uninit` via `miri_mark_uninit`!
    let pool = arena
        .carve_io_pool(IoPoolConfig::sector_512(48, 512))
        .map_err(|_| 90)?;
    let mut table = arena.carve_inflight_table(32).map_err(|_| 91)?;

    // 1. Fill table to capacity (32 slots) and verify 33rd returns `Err(FullError(IoBuf))` intact!
    let mut keys = [None; 32];
    for slot in &mut keys {
        let mut b = pool.acquire_one().ok_or(92)?;
        b.put_slice(b"keep-me").map_err(|_| 93)?;
        let k = table
            .stage(Submission::nop(), DmaResource::WriteBuf(b))
            .map_err(|_| 94)?;
        *slot = Some(k);
    }

    check(table.is_full() && table.len() == 32, 95)?;

    let mut extra = pool.acquire_one().ok_or(96)?;
    extra.put_slice(b"unharmed-payload").map_err(|_| 97)?;
    let Err(StageError {
        kind: StageErrorKind::Full,
        dma: recovered_dma,
    }) = table.stage(Submission::nop(), DmaResource::WriteBuf(extra))
    else {
        return Err(98);
    };

    let recovered_buf = recovered_dma.into_io_buf().ok_or(99)?;
    check(recovered_buf.as_slice() == b"unharmed-payload", 100)?;
    drop(recovered_buf);

    // Also verify DMA length/direction cross-checking (`InvalidDma`) returns buffer untouched!
    let conn_val = TcpConn::from_raw(RawIoHandle::Virtual {
        id: 55,
        generation: 1,
    });

    let mut mismatch_buf = pool.acquire_one().ok_or(96)?;
    mismatch_buf.put_slice(b"safe-buf").map_err(|_| 97)?;
    // Oversized read length (`4096 > 512`) rejected synchronously!
    let Err(StageError {
        kind: StageErrorKind::InvalidDma,
        dma: returned_1,
    }) = table.stage(
        Submission::recv(&conn_val, 4096, 0, false),
        DmaResource::ReadBuf(mismatch_buf),
    )
    else {
        return Err(98);
    };

    let mismatch_buf = returned_1.into_io_buf().ok_or(99)?;
    // Wrong direction (`WriteBuf` passed to `recv`) rejected synchronously!
    let Err(StageError {
        kind: StageErrorKind::InvalidDma,
        dma: returned_2,
    }) = table.stage(
        Submission::recv(&conn_val, 8, 0, false),
        DmaResource::WriteBuf(mismatch_buf),
    )
    else {
        return Err(98);
    };

    drop(returned_2);

    for k in keys.into_iter().flatten() {
        check(
            table.cancel_or_drop(k) == CancelAction::ReclaimedStaged,
            101,
        )?;
    }

    while table.pop_next_staged().is_some() {}
    check(table.is_empty() && pool.available() == 48, 102)?;

    // 2. Explicit out-of-order `SEND_ZC` (`F_NOTIF` arriving BEFORE primary CQE!) in both
    //    `Submitted` and `Zombie` states!
    let conn = TcpConn::from_raw(RawIoHandle::Virtual {
        id: 7,
        generation: 1,
    });

    {
        let mut zc_buf = pool.acquire_one().ok_or(103)?;
        zc_buf.put_slice(b"zc-frame-1").map_err(|_| 104)?;
        let zc_key = table
            .stage(
                Submission::send(&conn, 10, 0, true),
                DmaResource::WriteBuf(zc_buf),
            )
            .map_err(|_| 105)?;
        let _ = table.pop_next_staged().ok_or(106)?;
        check(pool.in_use() == 1, 107)?;

        // Out-of-order `NOTIF` arrives first -> must stay `Submitted`!
        let d1 = table.complete_cqe(Completion::for_key(zc_key, Ok(0), CompletionFlags::NOTIF));
        check(d1 == CompletionDisposition::PendingMoreCqes, 108)?;
        check(pool.in_use() == 1, 109)?;

        // Primary arrives with `MORE` -> since `got_notif` is already true, transitions to `Completed`!
        let d2 = table.complete_cqe(Completion::for_key(zc_key, Ok(10), CompletionFlags::MORE));
        check(
            matches!(d2, CompletionDisposition::CompletedWake { key, .. } if key == zc_key),
            110,
        )?;

        let (res, dma) = table.take_completed(zc_key).ok_or(111)?;
        check(res == Ok(10), 112)?;
        drop(dma);
        check(pool.in_use() == 0, 113)?;
    }

    // `Zombie` `SEND_ZC` must NOT release buffer on primary `F_MORE` CQE — only on `F_NOTIF`!
    {
        let mut zc_buf = pool.acquire_one().ok_or(114)?;
        zc_buf.put_slice(b"zc-zombie").map_err(|_| 115)?;
        let zc_key = table
            .stage(
                Submission::send(&conn, 9, 0, true),
                DmaResource::WriteBuf(zc_buf),
            )
            .map_err(|_| 116)?;
        let _ = table.pop_next_staged().ok_or(117)?;

        check(
            matches!(
                table.cancel_or_drop(zc_key),
                CancelAction::TransitionedToZombie {
                    cancel_sqe_queued: true
                }
            ),
            118,
        )?;

        check(table.pop_next_cancel_request() == Some(zc_key), 119)?;
        check(pool.in_use() == 1 && table.zombie_ops() == 1, 120)?;

        // Primary CQE with `F_MORE` arrives -> NIC DMA is STILL live! Buffer MUST remain pinned!
        let d1 = table.complete_cqe(Completion::for_key(zc_key, Ok(9), CompletionFlags::MORE));
        check(
            d1 == CompletionDisposition::ZombieAwaitingFinalCqe { key: zc_key },
            121,
        )?;

        check(pool.in_use() == 1 && table.zombie_ops() == 1, 122)?;

        // Final `F_NOTIF` CQE arrives -> buffer is NOW reclaimed!
        let d2 = table.complete_cqe(Completion::for_key(zc_key, Ok(0), CompletionFlags::NOTIF));
        check(
            d2 == CompletionDisposition::ZombieReclaimed { key: zc_key },
            123,
        )?;

        check(
            pool.in_use() == 0 && table.zombie_ops() == 0 && table.is_empty(),
            124,
        )?;
    }

    // 3. Randomized 100k state-transition fuzz proof (Stacked & Tree Borrows under Miri!).
    #[cfg(miri)]
    let steps = 400usize;
    #[cfg(not(miri))]
    let steps = 100_000usize;

    let mut rng = XorRng::new(0x5151_d00d_cafe_beef);
    let mut tracked = [None; 32];
    let file = FileCap::new_direct(
        RawIoHandle::Virtual {
            id: 9,
            generation: 1,
        },
        Align::SECTOR_512,
    );

    for _ in 0..steps {
        let action = rng.next_usize(6);
        let idx = rng.next_usize(tracked.len());

        match action {
            // Stage a new op (`ReadAt`, `WriteAt`, `SendZc`, or `MultishotRecv`).
            0 | 1 => {
                if tracked[idx].is_none()
                    && !table.is_full()
                    && let Some(mut buf) = pool.acquire_one()
                {
                    let kind = rng.next_usize(4);
                    let res = match kind {
                        0 => {
                            let sub = Submission::read_at(&file, 0, 512, buf.base_addr())
                                .map_err(|_| 130)?;
                            table.stage(sub, DmaResource::ReadBuf(buf))
                        }
                        1 => {
                            buf.resize_zeroed(512).map_err(|_| 131)?;
                            let sub = Submission::write_at(&file, 512, 512, buf.base_addr())
                                .map_err(|_| 132)?;
                            table.stage(sub, DmaResource::WriteBuf(buf))
                        }
                        2 => {
                            buf.put_slice(b"fuzz-zc-tx").map_err(|_| 133)?;
                            table.stage(
                                Submission::send(&conn, 10, 0, true),
                                DmaResource::WriteBuf(buf),
                            )
                        }
                        _ => table.stage(
                            Submission::recv(&conn, 512, 0, false),
                            DmaResource::ReadBuf(buf),
                        ),
                    };

                    if let Ok(k) = res {
                        tracked[idx] = Some(k);
                    }
                }
            }
            // Flush staged ops -> `Submitted`.
            2 => {
                for _ in 0..4 {
                    if let Some(view) = table.pop_next_staged() {
                        if !view.dma_ptr.is_null() && view.dma_len > 0 {
                            // Touch DMA byte while `Submitted` to let Miri prove zero aliasing conflict!
                            if view.submission.op.opcode() == OpCode::ReadAt
                                || view.submission.op.opcode() == OpCode::Recv
                            {
                                // SAFETY: `view.dma_ptr` is uniquely owned by the `Submitted` slot.
                                unsafe {
                                    core::ptr::write(view.dma_ptr, 0xA5);
                                }
                            } else {
                                // SAFETY: Write op buffer was initialized before staging.
                                let _ = unsafe { core::ptr::read(view.dma_ptr) };
                            }
                        }
                    } else {
                        break;
                    }
                }

                while table.pop_next_cancel_request().is_some() {}
            }
            // Cancel / drop caller handle at random lifecycle point!
            3 => {
                if let Some(k) = tracked[idx] {
                    let act = table.cancel_or_drop(k);
                    if matches!(
                        act,
                        CancelAction::ReclaimedStaged
                            | CancelAction::ReclaimedCompleted
                            | CancelAction::NotFound
                    ) {
                        tracked[idx] = None;
                    }
                }
            }
            // Deliver primary/multishot/notif CQE.
            4 => {
                if let Some(k) = tracked[idx] {
                    let st = table.slot_state(k);
                    if matches!(st, InFlightSlotState::Submitted | InFlightSlotState::Zombie) {
                        let cqe_opt = table.with_driver_dma(k, |sub, mut dma| {
                            let is_zc = sub.op.is_zero_copy_tx();
                            let is_ms = sub.op.is_multishot();
                            if !is_zc && !is_ms {
                                let _ = dma.write_simulated_read(b"sim-read-bytes");
                            }

                            let flags = match rng.next_usize(4) {
                                0 if is_zc || is_ms => CompletionFlags::MORE,
                                1 if is_zc => CompletionFlags::NOTIF,
                                _ => CompletionFlags::NONE,
                            };

                            let cqe_res = if rng.next_usize(8) == 0 {
                                Err(OsError::from_carbyne(ErrorKind::Canceled))
                            } else {
                                Ok(14)
                            };

                            Completion::for_key(k, cqe_res, flags)
                        });

                        if let Some(cqe) = cqe_opt {
                            let disp = table.complete_cqe(cqe);
                            if matches!(disp, CompletionDisposition::ZombieReclaimed { .. }) {
                                tracked[idx] = None;
                            }
                        }
                    } else if st == InFlightSlotState::Free {
                        tracked[idx] = None;
                    }
                }
            }
            // Harvest `Completed` slots.
            _ => {
                if let Some(k) = tracked[idx] {
                    if table.slot_state(k) == InFlightSlotState::Completed {
                        let (_, dma) = table.take_completed(k).ok_or(134)?;
                        if let Some(buf) = dma.into_io_buf() {
                            let _ = buf.as_slice().len();
                        }

                        tracked[idx] = None;
                    } else if table.slot_state(k) == InFlightSlotState::Free {
                        tracked[idx] = None;
                    }
                }
            }
        }

        // Strict conservation law at EVERY single step!
        let accounted =
            table.staged_ops() + table.submitted_ops() + table.completed_ops() + table.zombie_ops();
        check(accounted == table.len(), 135)?;
        check(pool.in_use() == table.len() as usize, 136)?;
    }

    // Drain all remaining in-flight & zombie ops cleanly.
    while table.pop_next_staged().is_some() {}
    for slot in &mut tracked {
        if let Some(k) = slot.take() {
            let _ = table.cancel_or_drop(k);
            // Drive any remaining `Zombie` (including `SEND_ZC` `NOTIF` & multishot) to terminal CQE.
            if table.slot_state(k) == InFlightSlotState::Zombie {
                let _ = table.complete_cqe(Completion::for_key(
                    k,
                    Err(OsError::from_carbyne(ErrorKind::Canceled)),
                    CompletionFlags::NONE,
                ));
            }

            if table.slot_state(k) == InFlightSlotState::Zombie {
                let _ = table.complete_cqe(Completion::for_key(k, Ok(0), CompletionFlags::NOTIF));
            }
        }
    }

    while table.pop_next_cancel_request().is_some() {}

    check(table.is_empty(), 137)?;
    check(table.zombie_ops() == 0, 138)?;
    check(
        pool.available() == pool.capacity() && pool.in_use() == 0,
        139,
    )?;

    // Also verify internal/stale CQE sentinels are ignored cleanly.
    check(
        table.complete_cqe(Completion::new(
            Completion::INTERNAL_CANCEL_USER_DATA,
            Ok(0),
            CompletionFlags::NONE,
        )) == CompletionDisposition::IgnoredInternalOrStale,
        140,
    )?;

    check(
        table.complete_cqe(Completion::new(
            Completion::INTERNAL_WAKEUP_USER_DATA,
            Ok(0),
            CompletionFlags::NONE,
        )) == CompletionDisposition::IgnoredInternalOrStale,
        141,
    )?;

    Ok(())
}

fn test_batch_buf_pipeline_and_foreign_zombie(map: &mut MemoryMap) -> Result<(), i32> {
    check(size_of::<Completion>() == 24, 149)?;
    check(size_of::<IoBuf<'static>>() == 16, 150)?;
    check(size_of::<Option<IoBuf<'static>>>() == 16, 151)?;

    check(size_of::<ForeignIoBuf<'static>>() == 16, 152)?;

    let mut arena = map.arena();
    let pool = arena
        .carve_io_pool(IoPoolConfig::sector_512(32, 512).with_poison(0xDE))
        .map_err(|_| 153)?;
    let mut table = arena.carve_inflight_table(32).map_err(|_| 154)?;

    let mut bufs: [Option<IoBuf<'_>>; 8] = [const { None }; 8];
    let mut keys_uninit: [MaybeUninit<carbyne_collections::SlotKey>; 8] =
        [const { MaybeUninit::uninit() }; 8];
    let mut cqes = [Completion::new(0, Ok(0), CompletionFlags::NONE); 8];
    let mut results = [Ok(0u32); 8];

    // 1. Direct `submit_buf_batch` + mixed `Zombie` cancellation + `reap_cqe_buf_batch`.
    check(pool.acquire_batch(&mut bufs) == 8, 155)?;
    let keys = table
        .submit_buf_batch(
            &mut keys_uninit,
            &mut bufs,
            false,
            |_, _| Submission::nop(),
            |i, view| {
                cqes[i] = Completion::for_key(view.key, Ok(64), CompletionFlags::NONE);
            },
        )
        .map_err(|_| 156)?;
    // Cancel slot 3 mid-flight -> transitions to `Zombie` so `reap_cqe_buf_batch` exercises fallback!
    let cancelled_key = keys[3];

    check(
        matches!(
            table.cancel_or_drop(cancelled_key),
            CancelAction::TransitionedToZombie { .. }
        ),
        157,
    )?;

    let reaped = table.reap_cqe_buf_batch(&cqes, |i, _, res, buf_opt, _| {
        bufs[i] = buf_opt;
        results[i] = res;
    });

    check(reaped == 7, 158)?;
    check(table.is_empty() && table.zombie_ops() == 0, 159)?;
    check(pool.release_batch(&mut bufs) == 7, 160)?;
    check(pool.in_use() == 0 && pool.available() == 32, 161)?;

    // 2. `DmaResource::ForeignWrite` with `SEND_ZC` `Zombie` cancellation returns to origin bitset!
    let conn = TcpConn::from_raw(RawIoHandle::Virtual {
        id: 77,
        generation: 1,
    });

    let mut local_buf = pool.acquire_one().ok_or(162)?;
    local_buf.put_slice(b"foreign-zc").map_err(|_| 163)?;
    let foreign_buf = local_buf.into_foreign(ShardId::new(0));
    check(pool.foreign_in_flight() == 1, 164)?;
    let f_key = table
        .stage(
            Submission::send(&conn, 10, 0, true),
            DmaResource::ForeignWrite(foreign_buf),
        )
        .map_err(|_| 165)?;
    let f_view = table.pop_next_staged().ok_or(166)?;
    check(f_view.buf_index.is_none() && f_view.dma_len == 10, 167)?;
    let _ = table.cancel_or_drop(f_key);

    check(
        table.complete_cqe(Completion::for_key(f_key, Ok(10), CompletionFlags::MORE))
            == CompletionDisposition::ZombieAwaitingFinalCqe { key: f_key },
        168,
    )?;

    check(pool.foreign_in_flight() == 1, 169)?;
    check(
        table.complete_cqe(Completion::for_key(f_key, Ok(0), CompletionFlags::NOTIF))
            == CompletionDisposition::ZombieReclaimed { key: f_key },
        170,
    )?;

    check(pool.reap_foreign() == 1, 171)?;
    check(pool.foreign_in_flight() == 0 && pool.in_use() == 0, 172)?;

    // 3. Dropping `InFlightTable` with live `ReadSlice` + `ForeignWrite` slots cleanly returns all leases.
    {
        let mut sub_table = arena.carve_inflight_table(8).map_err(|_| 173)?;
        let b1 = pool.acquire_one().ok_or(174)?;
        let s1 = b1.slice_mut(64..256).map_err(|_| 175)?;
        let _ = sub_table
            .stage(Submission::nop(), DmaResource::ReadSlice(s1))
            .map_err(|_| 176)?;
        let b2 = pool.acquire_one().ok_or(177)?;
        let _ = sub_table
            .stage(
                Submission::nop(),
                DmaResource::ForeignWrite(b2.into_foreign(ShardId::new(0))),
            )
            .map_err(|_| 178)?;
        check(pool.in_use() == 2, 179)?;
    }

    let _ = pool.reap_foreign();
    check(pool.in_use() == 0 && pool.available() == 32, 180)?;

    // 4. Verify `OsError` cold sidecar preserves `CodeSpace` & raw code across single, batch, and multishot paths.
    {
        let e_linux = OsError::from_linux(2);
        let e_darwin = OsError::from_darwin(107);
        let e_sim = OsError::from_sim(ErrorKind::TimedOut);
        let e_carbyne = OsError::from_carbyne(ErrorKind::Unsupported);

        let k0 = table
            .stage(Submission::nop(), DmaResource::None)
            .map_err(|_| 181)?;
        let k1 = table
            .stage(Submission::nop(), DmaResource::None)
            .map_err(|_| 182)?;
        let k2 = table
            .stage(Submission::nop(), DmaResource::None)
            .map_err(|_| 183)?;
        let k3 = table
            .stage(Submission::nop(), DmaResource::None)
            .map_err(|_| 184)?;
        let _ = table.flush_staged_batch(4, |_| {});

        let batch_cqes = [
            Completion::for_key(k0, Err(e_linux), CompletionFlags::NONE),
            Completion::for_key(k1, Err(e_darwin), CompletionFlags::NONE),
            Completion::for_key(k2, Err(e_sim), CompletionFlags::NONE),
            Completion::for_key(k3, Err(e_carbyne), CompletionFlags::NONE),
        ];
        table.complete_batch(&batch_cqes, |_| {});

        let mut out_bufs: [Option<IoBuf<'_>>; 4] = [const { None }; 4];
        let mut out_res = [Ok(0u32); 4];
        let got = table.take_completed_bufs(&[k0, k1, k2, k3], &mut out_bufs, &mut out_res);
        check(got == 4, 185)?;
        check(out_res[0] == Err(e_linux), 186)?;
        check(out_res[1] == Err(e_darwin), 187)?;
        check(out_res[2] == Err(e_sim), 188)?;
        check(out_res[3] == Err(e_carbyne), 189)?;

        let listener = TcpListenerCap::from_raw(RawIoHandle::Virtual {
            id: 88,
            generation: 1,
        });
        let kms = table
            .stage(Submission::accept(&listener, true), DmaResource::None)
            .map_err(|_| 190)?;
        let _ = table.pop_next_staged().ok_or(191)?;
        let _ = table.complete_cqe(Completion::for_key(
            kms,
            Err(e_darwin),
            CompletionFlags::MORE,
        ));
        let (ms_res, ms_flags) = table.pop_multishot_cqe(kms).ok_or(192)?;
        check(ms_res == Err(e_darwin) && ms_flags.has_more(), 193)?;
        let _ = table.complete_cqe(Completion::for_key(kms, Err(e_sim), CompletionFlags::NONE));
        let (fin_res, _) = table.take_completed(kms).ok_or(194)?;
        check(fin_res == Err(e_sim), 195)?;
    }

    Ok(())
}

#[cfg(not(miri))]
#[inline(never)]
fn prewarm_stack(depth: usize) {
    let mut stack_page = [0u8; 4096];
    stack_page[0] = 1;
    let _ = core::hint::black_box(&stack_page);
    if depth > 0 {
        prewarm_stack(depth - 1);
    }
}

struct LineDecoder;

impl FrameDecoder for LineDecoder {
    type Item = usize;
    type Error = ();

    fn decode(&mut self, src: &[u8]) -> Result<DecodeOutcome<Self::Item>, Self::Error> {
        src.iter().position(|&b| b == b'\n').map_or_else(
            || Ok(DecodeOutcome::NeedMore(1)),
            |pos| {
                Ok(DecodeOutcome::Complete {
                    item: pos,
                    consumed: pos + 1,
                })
            },
        )
    }
}

fn test_uri_and_stream_buf(map: &mut MemoryMap) -> Result<(), i32> {
    // 1. RFC 3986 URI parsing: IPv6, IPv4, RegName, userinfo, query, fragment
    let u =
        Uri::parse("https://user:pw@[2001:db8::1]:8443/a/b?k=v+1&x=%2F#frag").map_err(|_| 181)?;
    check(u.scheme() == Some("https"), 182)?;
    let auth = u.authority().ok_or(183)?;

    check(
        auth.userinfo() == Some("user:pw")
            && auth.host() == Host::Ipv6(Ipv6Addr::parse_bytes(b"2001:db8::1").map_err(|_| 184)?)
            && auth.host_str() == "[2001:db8::1]"
            && auth.port() == Some(8443)
            && u.effective_port() == Some(8443),
        185,
    )?;

    check(
        u.path() == "/a/b" && u.query() == Some("k=v+1&x=%2F") && u.fragment() == Some("frag"),
        186,
    )?;

    let mut qp = u.query_pairs();
    check(qp.next() == Some(("k", "v+1")), 187)?;
    check(qp.next() == Some(("x", "%2F")), 188)?;
    check(qp.next().is_none(), 189)?;

    let mut qraw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut qbuf = carbyne_bytes::ByteBuf::from_uninit_slice(&mut qraw);
    let _ = decode_query_component(b"v+1%20%2F", &mut qbuf).map_err(|_| 190)?;
    check(qbuf.as_bytes() == b"v 1 /", 191)?;

    // 2. RFC 9112 §3.2 all 4 HTTP request-target forms + rejections
    let (u_orig, f_orig) = Uri::parse_http_target("/api/v1?a=1").map_err(|_| 192)?;
    check(f_orig == UriForm::Origin && u_orig.path() == "/api/v1", 193)?;
    let (u_abs, f_abs) = Uri::parse_http_target("http://127.0.0.1/index").map_err(|_| 194)?;

    check(
        f_abs == UriForm::Absolute
            && u_abs.effective_port() == Some(80)
            && u_abs.authority().map(|a| a.host()) == Some(Host::Ipv4(Ipv4Addr::LOCALHOST)),
        195,
    )?;

    let (u_auth, f_auth) = Uri::parse_http_target("example.com:443").map_err(|_| 196)?;
    check(
        f_auth == UriForm::Authority && u_auth.effective_port() == Some(443),
        197,
    )?;

    let (_, f_ast) = Uri::parse_http_target("*").map_err(|_| 198)?;
    check(f_ast == UriForm::Asterisk, 199)?;
    check(
        Uri::parse_http_target("/bad#frag") == Err(UriError::InvalidFragment),
        200,
    )?;

    check(
        Uri::parse_http_target("/bad%2G") == Err(UriError::InvalidPercentEncoding),
        201,
    )?;

    check(
        Authority::parse("example.com:99999") == Err(UriError::InvalidPort),
        202,
    )?;

    // 3. RFC 3986 §5.2.4 remove_dot_segments path traversal prevention
    let mut praw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let cases: &[(&str, &[u8])] = &[
        ("/a/b/c/./../../g", b"/a/g"),
        ("/../../../etc/passwd", b"/etc/passwd"),
        ("/a/b/..", b"/a/"),
        ("/a/b/.", b"/a/b/"),
        ("mid/content=5/../6", b"mid/6"),
    ];

    for &(inp, exp) in cases {
        let mut pbuf = carbyne_bytes::ByteBuf::from_uninit_slice(&mut praw);
        let n = normalize_path(inp, &mut pbuf).map_err(|_| 203)?;
        check(n == exp.len() && pbuf.as_bytes() == exp, 204)?;
    }

    // 4. StreamBuf & WriteBuf over DMA IoBufs
    let mut arena = map.arena();
    let pool = arena
        .carve_io_pool(IoPoolConfig::sector_512(4, 512))
        .map_err(|_| 205)?;
    let mut sb = StreamBuf::new(pool.acquire_one().ok_or(206)?);
    sb.push_slice(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .map_err(|_| 207)?;

    check(
        sb.peek_line_crlf(64) == FrameStatus::Ready(b"GET / HTTP/1.1".as_slice()),
        208,
    )?;

    sb.consume(16);
    check(
        sb.peek_until(b'\n', 32) == FrameStatus::Ready(b"Host: x\r\n".as_slice()),
        209,
    )?;

    let mut dec = LineDecoder;
    check(sb.decode(&mut dec) == Ok(Some(8)), 210)?;
    check(sb.readable() == b"\r\n", 211)?;
    let tail = sb.take_recv_tail().ok_or(212)?;
    let recovered = tail.into_inner();
    sb.restore_buf(recovered);
    sb.consume(2);
    check(sb.is_empty() && sb.spare_tail() == 512, 213)?;

    let mut wb = WriteBuf::new(pool.acquire_one().ok_or(214)?);
    wb.put_slice(b"HTTP/1.1 200 OK\r\n").map_err(|_| 215)?;
    let send_slice = wb.take_send_slice().ok_or(216)?;
    check(send_slice.len() == 17, 217)?;
    wb.restore_after_send(send_slice.into_inner(), 10);
    check(wb.pending() == b"00 OK\r\n", 218)?;
    // Fill near capacity then advance partially and verify `put_slice` auto-compacts `sent_pos`.
    wb.put_slice(&[b'x'; 490]).map_err(|_| 218)?;
    wb.advance(400);
    wb.put_slice(&[b'y'; 350]).map_err(|_| 218)?;
    check(wb.pending_len() == 7 + 490 - 400 + 350, 218)?;
    wb.clear();
    check(wb.is_empty(), 219)?;

    Ok(())
}

#[inline(never)]
fn run_io_suite_pass(map: &mut MemoryMap) -> Result<(), i32> {
    test_io_pool_and_slices(map)?;
    test_direct_alignment_and_caps()?;
    test_foreign_lease_conservation(map)?;
    test_full_ring_zero_drop_and_zombie_fuzz(map)?;
    test_batch_buf_pipeline_and_foreign_zombie(map)?;
    test_uri_and_stream_buf(map)?;
    Ok(())
}

fn run(args: ProcessArgs) -> Result<(), i32> {
    #[cfg(not(miri))]
    prewarm_stack(8);

    let config = MapConfig {
        page_size: carbyne_sys::os::mem::page_size(),
        min_align: Align::PAGE_4K,
        guard: GuardPolicy::Pages(1),
        huge_pages: HugePagePolicy::None,
        prefault: PrefaultPolicy::PopulateWrite,
        lock_in_ram: false,
        exclude_core_dump: true,
    };

    let mut map = MemoryMap::with_config(2 * 1024 * 1024, config).map_err(|_| 1)?;

    // Warm `.text` and QEMU TCG JIT translation blocks once before measuring steady-state zero-page-fault execution.
    #[cfg(not(miri))]
    run_io_suite_pass(&mut map)?;

    let pf_before = carbyne_sys::page_fault_counts().map_err(|_| 2)?;

    run_io_suite_pass(&mut map)?;

    let user_emu = args.args().skip(1).any(|a| a == b"--allow-enosys");
    let pf_after = carbyne_sys::page_fault_counts().map_err(|_| 3)?;
    let minor_delta = pf_after.minor.saturating_sub(pf_before.minor);
    let major_delta = pf_after.major.saturating_sub(pf_before.major);
    check(major_delta == 0 && (user_emu || minor_delta == 0), 4)?;

    let mut scratch_msg = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut out = carbyne_bytes::ByteBuf::from_uninit_slice(&mut scratch_msg);
    let _ = out.put_slice(b"io_suite ok\n");
    carbyne_sys::write_stdout_all(out.as_bytes()).map_err(|_| 5)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(args) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
