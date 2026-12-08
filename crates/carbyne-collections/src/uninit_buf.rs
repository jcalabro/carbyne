//! Internal audited operations over an initialized prefix `buf[..len]` of `[MaybeUninit<T>]`,
//! shared by [`crate::FixedVec`] and [`crate::InlineVec`].

use core::mem::{self, MaybeUninit};
use core::ptr;

#[inline]
#[allow(unsafe_code)]
pub(crate) const fn as_slice<T>(buf: &[MaybeUninit<T>], len: usize) -> &[T] {
    let (init, _) = buf.split_at(len);
    // SAFETY: Caller maintains that `0..len` elements are initialized.
    unsafe { init.assume_init_ref() }
}

#[inline]
#[allow(unsafe_code)]
pub(crate) const fn as_mut_slice<T>(buf: &mut [MaybeUninit<T>], len: usize) -> &mut [T] {
    let (init, _) = buf.split_at_mut(len);
    // SAFETY: Caller maintains that `0..len` elements are initialized.
    unsafe { init.assume_init_mut() }
}

#[inline]
#[allow(unsafe_code)]
pub(crate) const fn pop<T>(buf: &mut [MaybeUninit<T>], len: &mut usize) -> Option<T> {
    if *len == 0 {
        return None;
    }

    let idx = (*len).wrapping_sub(1);
    let (init, _) = buf.split_at_mut(*len);
    *len = idx;
    let Some(slot) = init.last_mut() else {
        return None;
    };

    // SAFETY: `idx` was within the initialized prefix and `*len` has been decremented.
    let val = unsafe { slot.assume_init_read() };
    poison_slot(slot);
    Some(val)
}

#[inline]
#[allow(unsafe_code)]
pub(crate) fn truncate<T>(buf: &mut [MaybeUninit<T>], len: &mut usize, new_len: usize) {
    if new_len >= *len {
        return;
    }

    let old_len = *len;
    *len = new_len;
    if let Some(tail) = buf.get_mut(new_len..old_len) {
        if mem::needs_drop::<T>() {
            // SAFETY: `new_len..old_len` were initialized and are now outside `0..*len`.
            unsafe {
                tail.assume_init_drop();
            }
        }

        poison_slice(tail);
    }
}

#[allow(unsafe_code)]
pub(crate) fn retain<T, F>(buf: &mut [MaybeUninit<T>], len: &mut usize, mut keep: F)
where
    F: FnMut(&mut T) -> bool,
{
    struct RetainGuard<'a, T> {
        buf: &'a mut [MaybeUninit<T>],
        len: &'a mut usize,
        old_len: usize,
        read: usize,
        write: usize,
    }

    impl<T> Drop for RetainGuard<'_, T> {
        fn drop(&mut self) {
            let unvisited = self.old_len.wrapping_sub(self.read);
            if unvisited > 0 && self.write != self.read {
                let base = self.buf.as_mut_ptr();
                // SAFETY: `self.read + unvisited == self.old_len <= self.buf.len()`.
                let src = unsafe { base.add(self.read) };
                // SAFETY: `self.write < self.read`, so `self.write + unvisited < self.old_len`.
                let dst = unsafe { base.add(self.write) };
                // SAFETY: Shifts unvisited initialized items into the compacted prefix on unwind.
                unsafe {
                    ptr::copy(src, dst, unvisited);
                }
            }

            let final_len = self.write.wrapping_add(unvisited);
            *self.len = final_len;
            if final_len < self.old_len
                && let Some(tail) = self.buf.get_mut(final_len..self.old_len)
            {
                poison_slice(tail);
            }
        }
    }

    let old_len = *len;
    *len = 0;
    let mut guard = RetainGuard {
        buf,
        len,
        old_len,
        read: 0,
        write: 0,
    };

    while guard.read < old_len {
        let cur_read = guard.read;
        let Some(src_slot) = guard.buf.get_mut(cur_read) else {
            break;
        };

        // SAFETY: `cur_read < old_len` holds an unvisited initialized `T`. If `keep` unwinds,
        // `guard.read == cur_read` so `RetainGuard::drop` preserves `cur_read..old_len`.
        let should_keep = keep(unsafe { src_slot.assume_init_mut() });
        guard.read = cur_read.wrapping_add(1);

        if should_keep {
            let cur_write = guard.write;
            if cur_write != cur_read {
                guard.buf.swap(cur_write, cur_read);
            }

            guard.write = cur_write.wrapping_add(1);
        } else if mem::needs_drop::<T>()
            && let Some(drop_slot) = guard.buf.get_mut(cur_read)
        {
            // SAFETY: `guard.read` already advanced past `cur_read`, so unwinding inside
            // `assume_init_drop` will not re-drop this slot.
            unsafe {
                drop_slot.assume_init_drop();
            }
        }
    }
}

#[inline]
#[allow(clippy::needless_pass_by_ref_mut)]
pub(crate) const fn poison_slot<T>(slot: &mut MaybeUninit<T>) {
    #[cfg(miri)]
    {
        *slot = MaybeUninit::uninit();
    }

    #[cfg(not(miri))]
    {
        let _ = slot;
    }
}

#[inline]
#[allow(clippy::needless_pass_by_ref_mut)]
pub(crate) const fn poison_slice<T>(slice: &mut [MaybeUninit<T>]) {
    #[cfg(miri)]
    {
        let mut rem = slice;
        while let Some((slot, rest)) = rem.split_first_mut() {
            *slot = MaybeUninit::uninit();
            rem = rest;
        }
    }

    #[cfg(not(miri))]
    {
        let _ = slice;
    }
}
