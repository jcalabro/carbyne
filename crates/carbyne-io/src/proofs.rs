//! Kani harnesses. Run with `just kani carbyne-io`.

use core::mem::MaybeUninit;
use core::ops::Bound;
use core::sync::atomic::AtomicU64;

use carbyne_sys::ShardId;

use crate::{IoBuf, IoPool};

// Far below the real 512-byte minimum, which only `IoPool::new_in` enforces. The length
// arithmetic does not depend on the size, and small buffers keep the solver fast.
const BUF: usize = 8;

#[repr(align(512))]
struct Slab<const N: usize>([u8; N]);

// Kani cannot translate the assembly behind these two carbyne-sys routines, so the
// harnesses swap in byte loops. A `memcpy` or `memset` of symbolic length stalls the solver.

#[allow(unsafe_code, dead_code, reason = "only referenced by `kani::stub`")]
fn copy_model<'a>(dst: &'a mut [MaybeUninit<u8>], src: &[u8]) -> &'a mut [u8] {
    let n = dst.len().min(src.len());
    let (head, _) = dst.split_at_mut(n);
    for i in 0..n {
        let _ = head[i].write(src[i]);
    }
    // SAFETY: Just initialized.
    unsafe { head.assume_init_mut() }
}

#[allow(unsafe_code, dead_code, reason = "only referenced by `kani::stub`")]
fn fill_model(dst: &mut [MaybeUninit<u8>], c: i32) -> &mut [u8] {
    for byte in &mut *dst {
        let _ = byte.write(c as u8);
    }
    // SAFETY: Just initialized.
    unsafe { dst.assume_init_mut() }
}

/// Runs `body` on the second buffer of a pool, so its base is not the slab's, with any
/// initialized length.
#[allow(unsafe_code)]
fn with_buf(body: impl FnOnce(IoBuf<'_>, usize)) {
    // Any contents, so a zeroing resize has to do the zeroing.
    let mut slab = Slab::<{ 2 * BUF }>(kani::any());
    let mut free = [0; 2];
    let returned = [AtomicU64::new(0)];
    let pool = IoPool::for_kani(&mut slab.0, &mut free, &returned, BUF as u32);
    let _first = pool.acquire_one().unwrap();
    let mut buf = pool.acquire_one().unwrap();
    assert!(buf.buf_index() == 1 && buf.capacity() == BUF);

    let len: usize = kani::any();
    kani::assume(len <= BUF);
    // SAFETY: Every byte of the slab is initialized.
    unsafe {
        buf.set_init_len(len);
    }
    body(buf, len);
}

fn any_bound() -> Bound<usize> {
    match kani::any::<u8>() {
        0 => Bound::Included(kani::any()),
        1 => Bound::Excluded(kani::any()),
        _ => Bound::Unbounded,
    }
}

/// From any length, an append, a truncate and a zeroing resize of any size keep the length
/// within capacity and put the bytes where they belong.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(carbyne_sys::mem::copy_bytes_to_uninit, copy_model)]
#[kani::stub(carbyne_sys::mem::fill_uninit, fill_model)]
fn io_buf_lengths() {
    with_buf(|mut buf, mut len| {
        let src: [u8; 4] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= src.len());
        let appended = buf.put_slice(&src[..n]).is_ok();
        assert!(appended == (n <= BUF - len));
        if appended && n > 0 {
            assert!(buf[len] == src[0] && buf[len + n - 1] == src[n - 1]);
            len += n;
        }
        assert!(buf.len() == len);

        let keep: usize = kani::any();
        buf.truncate(keep);
        len = len.min(keep);
        assert!(buf.len() == len);

        let target: usize = kani::any();
        let resized = buf.resize_zeroed(target).is_ok();
        assert!(resized == (target <= BUF));
        if resized {
            let i: usize = kani::any();
            assert!(!(len <= i && i < target) || buf[i] == 0);
            len = target;
        }

        assert!(buf.len() == len && buf.as_slice().len() == len);
        assert!(buf.remaining() == BUF - len);
        assert!(buf.spare_capacity_mut().len() == BUF - len);
    });
}

/// Any range either is rejected or yields a view inside the initialized bytes.
#[kani::proof]
#[kani::unwind(9)]
fn io_buf_slice() {
    with_buf(|buf, len| {
        let whole = buf.slice(..).ok().unwrap();
        assert!(whole.offset() == 0 && whole.len() == len);

        match whole.into_inner().slice((any_bound(), any_bound())) {
            Ok(view) => {
                assert!(view.offset() + view.len() <= len);
                assert!(view.as_slice().len() == view.len());
                assert!(view.into_inner().len() == len);
            }
            Err((_, buf)) => assert!(buf.len() == len),
        }
    });
}

/// Any range either is rejected or yields a writable view inside the capacity, and a write
/// through it extends the length to cover exactly what was written.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(carbyne_sys::mem::copy_bytes_to_uninit, copy_model)]
#[kani::stub(carbyne_sys::mem::fill_uninit, fill_model)]
fn io_buf_slice_mut() {
    with_buf(|buf, len| match buf.slice_mut((any_bound(), any_bound())) {
        Ok(mut view) => {
            let (offset, cap) = (view.offset(), view.capacity());
            assert!(offset + cap <= BUF);
            assert!(view.as_uninit_slice_mut().len() == cap);

            let src: [u8; 4] = kani::any();
            let n: usize = kani::any();
            kani::assume(n <= src.len());
            let (wrote, buf) = view.write_from_slice(&src[..n]);
            assert!(wrote == n.min(cap));
            assert!(buf.len() == len.max(offset + wrote));
            if wrote > 0 {
                assert!(buf[offset] == src[0]);
            }
        }
        Err((_, buf)) => assert!(buf.len() == len),
    });
}

const POOL: usize = 3;

fn live(held: &[Option<IoBuf<'_>>; POOL]) -> usize {
    let mut live = 0;
    for i in 0..POOL {
        live += usize::from(held[i].is_some());
    }
    live
}

/// Every held buffer has its own in-range index, and the pool's counts match.
fn check_pool(pool: &IoPool<'_>, held: &[Option<IoBuf<'_>>; POOL]) {
    assert!(pool.in_use() == live(held) && pool.available() == POOL - live(held));
    for i in 0..POOL {
        let Some(buf) = &held[i] else { continue };
        assert!(usize::from(buf.buf_index()) < POOL && buf.is_empty());
        for j in i + 1..POOL {
            assert!(
                held[j]
                    .as_ref()
                    .is_none_or(|other| other.buf_index() != buf.buf_index())
            );
        }
    }
}

/// After acquiring any subset one at a time and dropping any subset, a batch acquire over
/// the last two entries, which releases what they held, then a batch release.
#[kani::proof]
#[kani::unwind(4)]
fn io_pool_acquire_release() {
    let mut slab = Slab::<{ POOL * BUF }>([0; POOL * BUF]);
    let mut free = [0; POOL];
    let returned = [AtomicU64::new(0)];
    let pool = IoPool::for_kani(&mut slab.0, &mut free, &returned, BUF as u32);
    let mut held = [const { None }; POOL];

    for i in 0..POOL {
        if kani::any() {
            held[i] = pool.acquire_one();
            assert!(held[i].is_some());
        }
    }
    for i in 0..POOL {
        if kani::any() {
            held[i] = None;
        }
    }
    check_pool(&pool, &held);

    let kept = usize::from(held[0].is_some());
    assert!(pool.acquire_batch(&mut held[1..]) == POOL - 1);
    assert!(live(&held) == kept + POOL - 1);
    check_pool(&pool, &held);

    assert!(pool.release_batch(&mut held[1..]) == POOL - 1);
    check_pool(&pool, &held);
}

/// With any number of buffers out, a batch acquire of two hands out what is left, and the
/// all-or-nothing form hands out two or none.
#[kani::proof]
#[kani::unwind(4)]
fn io_pool_batch_when_short() {
    let mut slab = Slab::<{ POOL * BUF }>([0; POOL * BUF]);
    let mut free = [0; POOL];
    let returned = [AtomicU64::new(0)];
    let pool = IoPool::for_kani(&mut slab.0, &mut free, &returned, BUF as u32);

    let out: usize = kani::any();
    kani::assume(out <= POOL);
    let mut held = [const { None }; POOL];
    for i in 0..out {
        held[i] = pool.acquire_one();
    }
    let left = POOL - out;

    let mut batch = [const { None }; 2];
    if kani::any() {
        assert!(pool.acquire_batch(&mut batch) == left.min(2));
        assert!(batch[0].is_some() == (left >= 1) && batch[1].is_some() == (left >= 2));
        assert!(pool.in_use() == out + left.min(2));
    } else {
        let all = pool.try_acquire_batch(&mut batch).is_ok();
        assert!(all == (left >= 2));
        assert!(batch[0].is_some() == all && batch[1].is_some() == all);
        assert!(pool.in_use() == out + if all { 2 } else { 0 });
    }
}

/// A buffer sent to another shard keeps its index and length. Dropped there, it comes back
/// through the returned-bits word on the next reap. Reclaimed at home, it comes back at once.
#[kani::proof]
#[kani::unwind(4)]
#[allow(unsafe_code)]
fn io_pool_foreign_round_trip() {
    let mut slab = Slab::<{ POOL * BUF }>([0; POOL * BUF]);
    let mut free = [0; POOL];
    let returned = [AtomicU64::new(0)];
    let pool = IoPool::for_kani(&mut slab.0, &mut free, &returned, BUF as u32);

    // Send the first, second or third buffer.
    let skip: usize = kani::any();
    kani::assume(skip < POOL);
    let mut held = [const { None }; POOL];
    for i in 0..skip {
        held[i] = pool.acquire_one();
    }
    let mut buf = pool.acquire_one().unwrap();
    let index = buf.buf_index();
    let len: usize = kani::any();
    kani::assume(len <= BUF);
    // SAFETY: Every byte of the slab is initialized.
    unsafe {
        buf.set_init_len(len);
    }

    let origin: u16 = kani::any();
    let foreign = buf.into_foreign(ShardId::new(origin));
    assert!(foreign.buf_index() == index && foreign.len() == len);
    assert!(foreign.origin() == ShardId::new(origin) && foreign.capacity() == BUF);
    assert!(pool.foreign_in_flight() == 1 && pool.in_use() == skip + 1);

    let path: u8 = kani::any();
    if path == 0 {
        drop(foreign);
        assert!(pool.available_local() == POOL - skip - 1);
        assert!(pool.reap_foreign() == 1);
    } else if path == 1 {
        // With every other buffer out, an acquire has to reap the return to succeed.
        let mut rest = [const { None }; POOL];
        let taken = pool.acquire_batch(&mut rest);
        assert!(taken == POOL - skip - 1 && pool.acquire_one().is_none());
        drop(foreign);
        let mut one = [None];
        if kani::any() {
            one[0] = pool.acquire_one();
        } else {
            assert!(pool.acquire_batch(&mut one) == 1);
        }
        assert!(one[0].as_ref().unwrap().buf_index() == index);
        assert!(pool.in_use() == POOL);
        // Released last, so the free stack hands it out first below.
        drop(rest);
        drop(one);
    } else {
        let home = foreign.try_reclaim_into_pool(&pool).ok().unwrap();
        assert!(home.buf_index() == index && home.len() == len);
    }
    assert!(pool.foreign_in_flight() == 0 && pool.in_use() == skip);

    held[skip] = pool.acquire_one();
    assert!(held[skip].as_ref().unwrap().buf_index() == index);
    check_pool(&pool, &held);
}
