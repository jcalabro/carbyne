#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Zero-allocation, caller-workspace compression and archive codecs (`#![forbid(unsafe_code)]`).
//!
//! - [`lz4`]: LZ4 Block and LZ4 Frame v1.6.4 (dogfoods `carbyne_hash::xxh32`).
//! - [`deflate`]: RFC 1951 DEFLATE, RFC 1950 Zlib (`Adler32`), and RFC 1952 Gzip (`Crc32`).
//! - [`zstd`]: RFC 8878 Zstandard decoder and encoder (dogfoods `carbyne_hash::xxh64`).
//! - [`tar`]: Streaming path-safe USTAR/PAX tar reader & writer (dogfoods `carbyne_path::PathSlice`).

use core::fmt;

use carbyne_alloc::AllocError;

pub mod deflate;
pub mod lz4;
pub mod tar;
pub mod zstd;

/// Compression effort level for encoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Level {
    /// Emit uncompressed/stored blocks only.
    Store,

    /// Single-probe fast compression.
    Fast,

    /// Balanced hash-chain / lazy matching compression.
    #[default]
    Default,

    /// Deep hash-chain matching for highest ratio.
    Best,
}

/// Unified typed error for compression and decompression codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressError {
    /// Caller `Arena` lacked workspace bytes.
    Alloc,

    /// Caller destination [`carbyne_bytes::ByteBuf`] lacked capacity.
    OutputTooSmall,

    /// Decompressed output exceeded the caller's explicit `max_output_len` budget (zip-bomb guard).
    OutputLimitExceeded,

    /// Input ended unexpectedly mid-frame or mid-symbol.
    UnexpectedEof,

    /// Invalid frame magic bytes or unsupported format version.
    InvalidMagic,

    /// Malformed header, reserved field, or unsupported feature (e.g. preset dictionary).
    InvalidHeader,

    /// Corrupt compressed payload (invalid Huffman/FSE table, out-of-bounds match offset, etc.).
    CorruptData,

    /// Header, block, or content checksum mismatch (`Adler32`, `Crc32`, `Xxh32`, `Xxh64`).
    ChecksumMismatch,

    /// Declared window size exceeded caller's safety limit.
    WindowTooLarge,
}

impl From<AllocError> for CompressError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::Alloc
    }
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Alloc => "caller workspace arena exhausted",
            Self::OutputTooSmall => "destination buffer capacity exceeded",
            Self::OutputLimitExceeded => "decompressed output exceeded safety limit",
            Self::UnexpectedEof => "unexpected end of compressed stream",
            Self::InvalidMagic => "invalid compressed stream magic number",
            Self::InvalidHeader => "invalid or unsupported compressed header",
            Self::CorruptData => "corrupt compressed data stream",
            Self::ChecksumMismatch => "checksum verification failed",
            Self::WindowTooLarge => "declared decompression window exceeds safety limit",
        };

        f.write_str(msg)
    }
}

/// Fast overlapping LZ77 match copy within `out` (`dst_start - dist` copied `len` bytes to end).
///
/// Delegates directly to [`carbyne_bytes::ByteBuf::try_extend_from_within`] with zero intermediate
/// copies and zero `unsafe`.
#[inline]
pub(crate) fn copy_match(
    out: &mut carbyne_bytes::ByteBuf<'_>,
    dist: usize,
    len: usize,
    max_output_len: usize,
) -> Result<(), CompressError> {
    let cur = out.len();
    if dist == 0 || dist > cur {
        return Err(CompressError::CorruptData);
    }

    let new_len = cur
        .checked_add(len)
        .ok_or(CompressError::OutputLimitExceeded)?;
    if new_len > max_output_len {
        return Err(CompressError::OutputLimitExceeded);
    }

    out.try_extend_from_within(dist, len)
        .map_err(|_| CompressError::OutputTooSmall)
}

/// Counts matching prefix bytes between `a` and `b` using 8-byte SWAR XOR + `trailing_zeros`.
#[inline]
pub(crate) fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let limit = a.len().min(b.len());
    let (Some(a_lim), Some(b_lim)) = (a.get(..limit), b.get(..limit)) else {
        return 0;
    };

    let (a_chunks, a_rem) = a_lim.as_chunks::<8>();
    let (b_chunks, b_rem) = b_lim.as_chunks::<8>();
    let mut matched = 0usize;

    for (&ac, &bc) in a_chunks.iter().zip(b_chunks.iter()) {
        let diff = u64::from_le_bytes(ac) ^ u64::from_le_bytes(bc);
        if diff != 0 {
            return matched + (diff.trailing_zeros() as usize >> 3);
        }

        matched += 8;
    }

    for (&ab, &bb) in a_rem.iter().zip(b_rem.iter()) {
        if ab != bb {
            break;
        }

        matched += 1;
    }

    matched
}
