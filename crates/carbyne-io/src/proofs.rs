//! Kani harnesses. Run with `just kani carbyne-io`.

use core::mem::MaybeUninit;
use core::ops::Bound;
use core::sync::atomic::AtomicU64;

use crate::{IoBuf, IoPool};

// Far below the real 512-byte minimum, which only `IoPool::new_in` enforces. The length
// arithmetic does not depend on the size, and small buffers keep the solver fast.
const BUF: usize = 8;

#[repr(align(512))]
struct Slab([u8; 2 * BUF]);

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
    let mut slab = Slab([0; 2 * BUF]);
    let mut free = [0; 2];
    let returned = [AtomicU64::new(0)];
    let pool = IoPool::for_kani(&mut slab.0, &mut free, &returned, BUF as u32);
    let _first = pool.acquire_one().unwrap();
    let mut buf = pool.acquire_one().unwrap();
    assert!(buf.buf_index() == 1 && buf.capacity() == BUF);

    let len: usize = kani::any();
    kani::assume(len <= BUF);
    // SAFETY: The slab starts zeroed, so every byte is initialized.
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
