use core::borrow::{Borrow, BorrowMut};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::str;

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::CapError;

use super::ByteBuf;

/// Bounded UTF-8 string builder (`#[repr(transparent)]` over [`ByteBuf`]).
#[repr(transparent)]
pub struct FixedStr<'a>(ByteBuf<'a>);

impl fmt::Debug for FixedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for FixedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl<'a> FixedStr<'a> {
    #[must_use]
    #[inline]
    pub const fn from_uninit_slice(buf: &'a mut [MaybeUninit<u8>]) -> Self {
        Self(ByteBuf::from_uninit_slice(buf))
    }

    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, byte_capacity: usize) -> Result<Self, AllocError> {
        Ok(Self(ByteBuf::new_in(arena, byte_capacity)?))
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.0.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.0.remaining()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.0.is_full()
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_str(&self) -> &str {
        // SAFETY: Every mutation of `FixedStr` preserves UTF-8 validity.
        unsafe { str::from_utf8_unchecked(self.0.as_bytes()) }
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_mut_str(&mut self) -> &mut str {
        // SAFETY: Every mutation of `FixedStr` preserves UTF-8 validity.
        unsafe { str::from_utf8_unchecked_mut(self.0.as_mut_bytes()) }
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// All-or-nothing append of `s`.
    #[inline]
    pub fn try_push_str(&mut self, s: &str) -> Result<(), CapError> {
        let _ = self.0.put_slice(s.as_bytes())?;
        Ok(())
    }

    /// Appends as many whole UTF-8 characters from `s` as fit, returning bytes written.
    #[inline]
    pub fn push_str_truncated(&mut self, s: &str) -> usize {
        let mut take = s.len().min(self.remaining());
        while take > 0 && !s.is_char_boundary(take) {
            take = take.wrapping_sub(1);
        }

        if let Some(prefix) = s.as_bytes().get(..take) {
            self.0.put_slice_partial(prefix)
        } else {
            0
        }
    }

    /// All-or-nothing append of a single Unicode scalar `c`.
    #[inline]
    pub fn try_push_char(&mut self, c: char) -> Result<(), CapError> {
        let mut enc = [0u8; 4];
        let s = c.encode_utf8(&mut enc);
        self.try_push_str(s)
    }

    /// Appends `v` formatted as base-10 ASCII digits.
    #[inline]
    pub fn put_dec_u64(&mut self, v: u64) -> Result<(), CapError> {
        let _ = self.0.put_dec_u64(v)?;
        Ok(())
    }

    /// Appends `v` formatted as signed base-10 ASCII digits.
    #[inline]
    pub fn put_dec_i64(&mut self, v: i64) -> Result<(), CapError> {
        let _ = self.0.put_dec_i64(v)?;
        Ok(())
    }

    /// Appends `v` formatted as lowercase hexadecimal ASCII digits.
    #[inline]
    pub fn put_hex_u64(&mut self, v: u64) -> Result<(), CapError> {
        let _ = self.0.put_hex_u64(v)?;
        Ok(())
    }

    /// Shortens the string to `new_len` bytes if `new_len` is a valid UTF-8 char boundary.
    /// Returns `false` without modifying the string if `new_len` splits a multi-byte character.
    #[inline]
    pub fn truncate(&mut self, new_len: usize) -> bool {
        if new_len >= self.len() {
            return true;
        }

        if !self.as_str().is_char_boundary(new_len) {
            return false;
        }

        self.0.truncate(new_len);
        true
    }

    #[inline]
    pub fn clear(&mut self) {
        self.0.clear();
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn into_str(self) -> &'a mut str {
        let slice = self.0.into_slice();
        // SAFETY: Every mutation of `FixedStr` preserves UTF-8 validity.
        unsafe { str::from_utf8_unchecked_mut(slice) }
    }

    #[must_use]
    #[inline]
    pub fn into_bytes(self) -> ByteBuf<'a> {
        self.0
    }
}

impl Deref for FixedStr<'_> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl DerefMut for FixedStr<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut str {
        self.as_mut_str()
    }
}

impl AsRef<str> for FixedStr<'_> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsMut<str> for FixedStr<'_> {
    #[inline]
    fn as_mut(&mut self) -> &mut str {
        self.as_mut_str()
    }
}

impl Borrow<str> for FixedStr<'_> {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl BorrowMut<str> for FixedStr<'_> {
    #[inline]
    fn borrow_mut(&mut self) -> &mut str {
        self.as_mut_str()
    }
}

impl AsRef<[u8]> for FixedStr<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl PartialEq for FixedStr<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<str> for FixedStr<'_> {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for FixedStr<'_> {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl Eq for FixedStr<'_> {}

impl PartialOrd for FixedStr<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FixedStr<'_> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for FixedStr<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Write for FixedStr<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.try_push_str(s).map_err(|_| fmt::Error)
    }
}
