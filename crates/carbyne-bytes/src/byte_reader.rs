use core::ffi::CStr;

use carbyne_sys::mem::{find_byte, split_cstr_prefix};

/// Zero-copy, bounds-checked, panic-free cursor over an immutable byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteReader<'a> {
    buf: &'a [u8],
}

impl<'a> ByteReader<'a> {
    #[must_use]
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.buf
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn peek_u8(&self) -> Option<u8> {
        match self.buf.first() {
            Some(&b) => Some(b),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn peek_exact(&self, n: usize) -> Option<&'a [u8]> {
        match self.buf.split_at_checked(n) {
            Some((head, _)) => Some(head),
            None => None,
        }
    }

    /// Advances the cursor by `n` bytes, returning `false` without advancing if fewer than `n` remain.
    #[inline]
    pub const fn skip(&mut self, n: usize) -> bool {
        match self.buf.split_at_checked(n) {
            Some((_, rest)) => {
                self.buf = rest;
                true
            }
            None => false,
        }
    }

    /// Consumes and returns exactly `n` bytes borrowing the original `'a` lifetime.
    #[inline]
    pub const fn read_exact(&mut self, n: usize) -> Option<&'a [u8]> {
        match self.buf.split_at_checked(n) {
            Some((head, rest)) => {
                self.buf = rest;
                Some(head)
            }
            None => None,
        }
    }

    /// Consumes and returns an array of `N` bytes.
    #[inline]
    pub const fn read_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        match self.buf.split_first_chunk::<N>() {
            Some((chunk, rest)) => {
                self.buf = rest;
                Some(*chunk)
            }
            None => None,
        }
    }

    #[inline]
    pub const fn read_u8(&mut self) -> Option<u8> {
        match self.buf.split_first() {
            Some((&b, rest)) => {
                self.buf = rest;
                Some(b)
            }
            None => None,
        }
    }

    #[inline]
    pub const fn read_i8(&mut self) -> Option<i8> {
        match self.read_u8() {
            Some(b) => Some(b.cast_signed()),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u16_le(&mut self) -> Option<u16> {
        match self.read_array::<2>() {
            Some(b) => Some(u16::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u16_be(&mut self) -> Option<u16> {
        match self.read_array::<2>() {
            Some(b) => Some(u16::from_be_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i16_le(&mut self) -> Option<i16> {
        match self.read_array::<2>() {
            Some(b) => Some(i16::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i16_be(&mut self) -> Option<i16> {
        match self.read_array::<2>() {
            Some(b) => Some(i16::from_be_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u32_le(&mut self) -> Option<u32> {
        match self.read_array::<4>() {
            Some(b) => Some(u32::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u32_be(&mut self) -> Option<u32> {
        match self.read_array::<4>() {
            Some(b) => Some(u32::from_be_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i32_le(&mut self) -> Option<i32> {
        match self.read_array::<4>() {
            Some(b) => Some(i32::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i32_be(&mut self) -> Option<i32> {
        match self.read_array::<4>() {
            Some(b) => Some(i32::from_be_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u64_le(&mut self) -> Option<u64> {
        match self.read_array::<8>() {
            Some(b) => Some(u64::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u64_be(&mut self) -> Option<u64> {
        match self.read_array::<8>() {
            Some(b) => Some(u64::from_be_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i64_le(&mut self) -> Option<i64> {
        match self.read_array::<8>() {
            Some(b) => Some(i64::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i64_be(&mut self) -> Option<i64> {
        match self.read_array::<8>() {
            Some(b) => Some(i64::from_be_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u128_le(&mut self) -> Option<u128> {
        match self.read_array::<16>() {
            Some(b) => Some(u128::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_u128_be(&mut self) -> Option<u128> {
        match self.read_array::<16>() {
            Some(b) => Some(u128::from_be_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i128_le(&mut self) -> Option<i128> {
        match self.read_array::<16>() {
            Some(b) => Some(i128::from_le_bytes(b)),
            None => None,
        }
    }

    #[inline]
    pub const fn read_i128_be(&mut self) -> Option<i128> {
        match self.read_array::<16>() {
            Some(b) => Some(i128::from_be_bytes(b)),
            None => None,
        }
    }

    /// Scans for `delim` via SIMD, returning the slice preceding it and consuming `delim`.
    /// Leaves the cursor unchanged if `delim` is not found.
    #[inline]
    pub fn read_until(&mut self, delim: u8) -> Option<&'a [u8]> {
        let pos = find_byte(self.buf, delim)?;
        let (head, after_head) = self.buf.split_at_checked(pos)?;
        let (_, rest) = after_head.split_first()?;
        self.buf = rest;
        Some(head)
    }

    /// Scans for the next NUL (`0x00`) byte via SIMD, consuming it and returning a zero-copy `&'a CStr`.
    /// Leaves the cursor unchanged if no NUL byte is present.
    #[inline]
    pub fn read_cstr(&mut self) -> Option<&'a CStr> {
        let (cstr, rest) = split_cstr_prefix(self.buf)?;
        self.buf = rest;
        Some(cstr)
    }
}
