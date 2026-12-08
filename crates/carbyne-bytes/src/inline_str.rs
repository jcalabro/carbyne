use core::borrow::{Borrow, BorrowMut};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::{Deref, DerefMut};
use core::str;

use carbyne_alloc::Zeroable;
use carbyne_collections::CapError;
use carbyne_sys::invariant;

use super::{DEC_PAIR_LUT, FixedStr, HEX_LOWER_LUT};

/// Owned stack-value UTF-8 string with compile-time byte capacity `N`.
///
/// Always holds a valid UTF-8 prefix in `0..len` and is `Copy` so it can be embedded directly in
/// keys, HTTP headers, URIs, and structs without lifetime parameters or heap allocations.
#[derive(Clone, Copy)]
pub struct InlineStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

// SAFETY: All-zeros is `buf = [0; N], len = 0`, representing the empty valid UTF-8 string `""`.
#[allow(unsafe_code)]
unsafe impl<const N: usize> Zeroable for InlineStr<N> {}

impl<const N: usize> Default for InlineStr<N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for InlineStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for InlineStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl<const N: usize> InlineStr<N> {
    /// Creates an empty `InlineStr`.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    /// Creates an `InlineStr` from `s`, returning [`CapError`] if `s.len() > N`.
    #[inline]
    pub fn try_from_str(s: &str) -> Result<Self, CapError> {
        let mut out = Self::new();
        out.try_push_str(s)?;
        Ok(out)
    }

    /// Creates an `InlineStr` from as many whole UTF-8 characters of `s` as fit in `N` bytes.
    #[must_use]
    #[inline]
    pub fn from_str_truncated(s: &str) -> Self {
        let mut out = Self::new();
        let _ = out.push_str_truncated(s);
        out
    }

    /// Current length in UTF-8 bytes.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Compile-time byte capacity `N`.
    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Remaining free byte capacity.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        N.wrapping_sub(self.len)
    }

    /// Returns `true` if `len() == 0`.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if `len() == N`.
    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Returns the initialized UTF-8 bytes.
    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8] {
        self.buf.split_at(self.len).0
    }

    /// Returns the string as `&str`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_str(&self) -> &str {
        // SAFETY: Every mutation preserves UTF-8 validity in `0..self.len`.
        unsafe { str::from_utf8_unchecked(self.as_bytes()) }
    }

    /// Returns the string as `&mut str`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_mut_str(&mut self) -> &mut str {
        let bytes = self.buf.split_at_mut(self.len).0;
        // SAFETY: Every mutation preserves UTF-8 validity in `0..self.len`.
        unsafe { str::from_utf8_unchecked_mut(bytes) }
    }

    /// Internal helper for pushing already-ASCII byte slices without re-validating UTF-8.
    #[inline]
    fn try_push_ascii_bytes(&mut self, src: &[u8]) -> Result<(), CapError> {
        invariant!(self.len <= N);
        debug_assert!(src.is_ascii());
        if src.len() > self.remaining() {
            return Err(CapError);
        }

        let end = self.len.wrapping_add(src.len());
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(src);
        }

        self.len = end;
        invariant!(self.len <= N);
        Ok(())
    }

    /// All-or-nothing append of an ASCII byte slice (`0x00..=0x7F`).
    /// Returns [`CapError`] without modifying `self` if `src` is non-ASCII or exceeds capacity.
    #[inline]
    pub fn try_push_ascii(&mut self, src: &[u8]) -> Result<(), CapError> {
        if !src.is_ascii() {
            return Err(CapError);
        }

        self.try_push_ascii_bytes(src)
    }

    /// All-or-nothing append of `s`. Leaves `self` untouched on [`CapError`].
    #[inline]
    pub fn try_push_str(&mut self, s: &str) -> Result<(), CapError> {
        invariant!(self.len <= N);
        let src = s.as_bytes();
        if src.len() > self.remaining() {
            return Err(CapError);
        }

        let end = self.len.wrapping_add(src.len());
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(src);
        }

        self.len = end;
        invariant!(self.len <= N);
        Ok(())
    }

    /// Appends as many whole UTF-8 characters from `s` as fit, returning bytes written.
    #[inline]
    pub fn push_str_truncated(&mut self, s: &str) -> usize {
        invariant!(self.len <= N);
        let mut take = s.len().min(self.remaining());
        while take > 0 && !s.is_char_boundary(take) {
            take = take.wrapping_sub(1);
        }

        if let Some(prefix) = s.as_bytes().get(..take) {
            let end = self.len.wrapping_add(take);
            if let Some(dst) = self.buf.get_mut(self.len..end) {
                dst.copy_from_slice(prefix);
                self.len = end;
                invariant!(self.len <= N);
                return take;
            }
        }

        0
    }

    /// All-or-nothing append of a single Unicode scalar `c`.
    #[inline]
    pub fn try_push_char(&mut self, c: char) -> Result<(), CapError> {
        let mut enc = [0u8; 4];
        let s = c.encode_utf8(&mut enc);
        self.try_push_str(s)
    }

    /// Removes and returns the last Unicode scalar, or `None` if empty.
    #[inline]
    pub fn pop(&mut self) -> Option<char> {
        let ch = self.as_str().chars().next_back()?;
        let new_len = self.len.wrapping_sub(ch.len_utf8());
        invariant!(new_len <= self.len);
        self.len = new_len;
        Some(ch)
    }

    /// Appends `v` formatted as base-10 ASCII digits.
    #[inline]
    pub fn put_dec_u64(&mut self, mut v: u64) -> Result<(), CapError> {
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        while v >= 100 {
            let rem = ((v % 100) as usize).wrapping_mul(2);
            v /= 100;
            i = i.wrapping_sub(2);

            if let (Some(pair), Some(dst)) = (DEC_PAIR_LUT.get(rem..rem + 2), tmp.get_mut(i..i + 2))
            {
                dst.copy_from_slice(pair);
            }
        }

        if v < 10 {
            i = i.wrapping_sub(1);
            if let Some(slot) = tmp.get_mut(i) {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = b'0' + v as u8;
                }
            }
        } else {
            #[allow(clippy::cast_possible_truncation)]
            let rem = (v as usize).wrapping_mul(2);
            i = i.wrapping_sub(2);
            if let (Some(pair), Some(dst)) = (DEC_PAIR_LUT.get(rem..rem + 2), tmp.get_mut(i..i + 2))
            {
                dst.copy_from_slice(pair);
            }
        }

        tmp.get(i..)
            .map_or(Ok(()), |digits| self.try_push_ascii_bytes(digits))
    }

    /// Appends `v` formatted as signed base-10 ASCII digits.
    #[inline]
    pub fn put_dec_i64(&mut self, v: i64) -> Result<(), CapError> {
        let orig_len = self.len;
        if v < 0 {
            self.try_push_str("-")?;
        }

        if let Err(err) = self.put_dec_u64(v.unsigned_abs()) {
            self.len = orig_len;
            return Err(err);
        }

        Ok(())
    }

    /// Appends `v` formatted as lowercase hexadecimal ASCII digits.
    #[inline]
    pub fn put_hex_u64(&mut self, mut v: u64) -> Result<(), CapError> {
        let mut tmp = [0u8; 16];
        let mut i = tmp.len();
        loop {
            i = i.wrapping_sub(1);
            let nib = (v & 0x0f) as usize;
            if let (Some(&ch), Some(slot)) = (HEX_LOWER_LUT.get(nib), tmp.get_mut(i)) {
                *slot = ch;
            }

            v >>= 4;
            if v == 0 {
                break;
            }
        }

        tmp.get(i..)
            .map_or(Ok(()), |digits| self.try_push_ascii_bytes(digits))
    }

    /// Shortens the string to `new_len` bytes if `new_len` is a valid UTF-8 char boundary.
    /// Returns `false` without modifying the string if `new_len` splits a multi-byte char.
    #[inline]
    pub const fn truncate(&mut self, new_len: usize) -> bool {
        if new_len >= self.len {
            return true;
        }

        if !self.as_str().is_char_boundary(new_len) {
            return false;
        }

        self.len = new_len;
        true
    }

    /// Resets the string to empty.
    #[inline]
    pub const fn clear(&mut self) {
        self.len = 0;
    }

    /// Converts ASCII uppercase bytes in place to lowercase.
    #[inline]
    pub const fn make_ascii_lowercase(&mut self) {
        self.as_mut_str().make_ascii_lowercase();
    }

    /// Converts ASCII lowercase bytes in place to uppercase.
    #[inline]
    pub const fn make_ascii_uppercase(&mut self) {
        self.as_mut_str().make_ascii_uppercase();
    }
}

impl<const N: usize> TryFrom<&str> for InlineStr<N> {
    type Error = CapError;

    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::try_from_str(s)
    }
}

impl<const N: usize> Deref for InlineStr<N> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> DerefMut for InlineStr<N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut str {
        self.as_mut_str()
    }
}

impl<const N: usize> AsRef<str> for InlineStr<N> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> AsMut<str> for InlineStr<N> {
    #[inline]
    fn as_mut(&mut self) -> &mut str {
        self.as_mut_str()
    }
}

impl<const N: usize> AsRef<[u8]> for InlineStr<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<const N: usize> Borrow<str> for InlineStr<N> {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> BorrowMut<str> for InlineStr<N> {
    #[inline]
    fn borrow_mut(&mut self) -> &mut str {
        self.as_mut_str()
    }
}

impl<const N: usize, const M: usize> PartialEq<InlineStr<M>> for InlineStr<N> {
    #[inline]
    fn eq(&self, other: &InlineStr<M>) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<const N: usize> PartialEq<str> for InlineStr<N> {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl<const N: usize> PartialEq<&str> for InlineStr<N> {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl<const N: usize> PartialEq<FixedStr<'_>> for InlineStr<N> {
    #[inline]
    fn eq(&self, other: &FixedStr<'_>) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<const N: usize> Eq for InlineStr<N> {}

impl<const N: usize> PartialOrd for InlineStr<N> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const N: usize> Ord for InlineStr<N> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl<const N: usize> Hash for InlineStr<N> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl<const N: usize> fmt::Write for InlineStr<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.try_push_str(s).map_err(|_| fmt::Error)
    }
}
