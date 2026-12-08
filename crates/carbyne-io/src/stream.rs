//! Sans-I/O buffered stream readers, writers, and framing codecs over DMA [`IoBuf`]s.
//!
//! Lives in Ring 5 (`carbyne-io`) with zero dependency on `carbyne-runtime`: async runtimes
//! (`LinuxUring`, `SimEngine`) simply move the leased [`IoBuf`] out for completion I/O and
//! restore it on CQE completion.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use crate::{IoBuf, IoSlice, IoSliceMut};

/// Result of attempting to peek a delimited line or frame inside a [`StreamBuf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameStatus<T> {
    /// Complete frame ready for consumption.
    Ready(T),

    /// More bytes must be read from the transport before a full frame is present.
    NeedMore,

    /// Exceeded the caller's maximum frame length limit without finding the delimiter.
    ExceededLimit,
}

/// Outcome of a single [`FrameDecoder::decode`] step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodeOutcome<T> {
    /// Decoded `item` consuming `consumed` bytes from the front of the stream buffer.
    Complete { item: T, consumed: usize },

    /// Need at least `hint` additional bytes before decoding can succeed.
    NeedMore(usize),
}

/// Sans-I/O incremental frame decoder operating on contiguous byte slices.
pub trait FrameDecoder {
    type Item;
    type Error;

    fn decode(&mut self, src: &[u8]) -> Result<DecodeOutcome<Self::Item>, Self::Error>;
}

/// Sans-I/O frame encoder writing serialized frames into a caller-supplied [`ByteBuf`].
pub trait FrameEncoder<T: ?Sized> {
    type Error;

    fn encode(&mut self, item: &T, dst: &mut ByteBuf<'_>) -> Result<(), Self::Error>;
}

/// Zero-copy read/framing cursor over an owned DMA [`IoBuf`].
///
/// Tracks `[read_pos..buf.len()]` as unread bytes. When all unread bytes are consumed, resets
/// both `read_pos` and `buf.len()` to `0` in `O(1)` without copying.
#[derive(Debug)]
pub struct StreamBuf<'pool> {
    buf: Option<IoBuf<'pool>>,
    read_pos: usize,
}

impl<'pool> StreamBuf<'pool> {
    /// Wraps an owned [`IoBuf`] (preserving any initialized bytes in `0..buf.len()`).
    #[must_use]
    #[inline]
    pub const fn new(buf: IoBuf<'pool>) -> Self {
        Self {
            buf: Some(buf),
            read_pos: 0,
        }
    }

    /// Creates an empty `StreamBuf` with no buffer currently attached.
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            buf: None,
            read_pos: 0,
        }
    }

    /// Returns `true` if a backing [`IoBuf`] is currently attached.
    #[must_use]
    #[inline]
    pub const fn has_buf(&self) -> bool {
        self.buf.is_some()
    }

    /// Total capacity of the attached [`IoBuf`] (`0` if detached).
    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        match &self.buf {
            Some(b) => b.capacity(),
            None => 0,
        }
    }

    /// Contiguous unread byte slice `[read_pos..len]`.
    #[must_use]
    #[inline]
    pub fn readable(&self) -> &[u8] {
        let Some(buf) = &self.buf else {
            return &[];
        };

        buf.as_slice().get(self.read_pos..).unwrap_or(&[])
    }

    /// Number of unread bytes currently buffered.
    #[must_use]
    #[inline]
    pub fn readable_len(&self) -> usize {
        self.readable().len()
    }

    /// Returns `true` if zero unread bytes are buffered.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.readable_len() == 0
    }

    /// Spare tail bytes available for appending without compacting.
    #[must_use]
    #[inline]
    pub const fn spare_tail(&self) -> usize {
        match &self.buf {
            Some(b) => b.remaining(),
            None => 0,
        }
    }

    /// Advances the read cursor by `n` bytes (clamped to `readable_len()`).
    /// Resets the buffer to offset `0` in `O(1)` when completely drained.
    /// Does not modify `read_pos` if the backing [`IoBuf`] is currently detached for DMA.
    #[inline]
    pub fn consume(&mut self, n: usize) {
        let Some(buf) = &mut self.buf else {
            return;
        };

        let avail = buf.len().saturating_sub(self.read_pos);
        let take = n.min(avail);
        self.read_pos += take;

        if self.read_pos >= buf.len() {
            self.read_pos = 0;
            buf.clear();
        }
    }

    /// Shifts any unread bytes `[read_pos..len]` to offset `0` to reclaim prefix space for DMA.
    /// No-op if the backing [`IoBuf`] is currently detached for DMA.
    pub fn compact(&mut self) {
        let Some(buf) = &mut self.buf else {
            return;
        };

        if self.read_pos == 0 {
            return;
        }

        let total = buf.len();
        if self.read_pos >= total {
            self.read_pos = 0;
            buf.clear();
            return;
        }

        let unread = total - self.read_pos;
        buf.as_mut_slice().copy_within(self.read_pos..total, 0);
        buf.truncate(unread);
        self.read_pos = 0;
    }

    /// Discards all buffered bytes without releasing the underlying [`IoBuf`].
    #[inline]
    pub const fn clear(&mut self) {
        self.read_pos = 0;
        if let Some(buf) = &mut self.buf {
            buf.clear();
        }
    }

    /// Appends `data` into the buffer (compacting first if tail capacity is insufficient).
    pub fn push_slice(&mut self, data: &[u8]) -> Result<(), CapError> {
        if data.len() > self.spare_tail() {
            self.compact();
        }

        let Some(buf) = &mut self.buf else {
            return Err(CapError);
        };

        buf.put_slice(data)
    }

    /// Moves the underlying [`IoBuf`] out (after compacting if `read_pos > 0`).
    #[must_use]
    #[inline]
    pub fn take_buf(&mut self) -> Option<IoBuf<'pool>> {
        self.compact();
        self.buf.take()
    }

    /// Extracts an [`IoSliceMut`] covering the writable tail `[len..capacity]` for zero-copy DMA
    /// recv (`DmaResource::ReadSlice`). Compacts first if `remaining == 0 && read_pos > 0`.
    ///
    /// Returns `None` if no buffer is attached or the buffer is completely full of unread bytes.
    #[must_use]
    pub fn take_recv_tail(&mut self) -> Option<IoSliceMut<'pool>> {
        if self.spare_tail() == 0 {
            self.compact();
        }

        let buf = self.buf.take()?;
        let start = buf.len();
        let cap = buf.capacity();

        if start >= cap {
            self.buf = Some(buf);
            return None;
        }

        match buf.slice_mut(start..cap) {
            Ok(slice) => Some(slice),
            Err((_, recovered)) => {
                self.buf = Some(recovered);
                None
            }
        }
    }

    /// Restores the [`IoBuf`] after an async DMA receive operation completes.
    #[inline]
    pub fn restore_buf(&mut self, buf: IoBuf<'pool>) {
        debug_assert!(self.read_pos <= buf.len());
        if self.read_pos > buf.len() {
            self.read_pos = buf.len();
        }

        self.buf = Some(buf);
    }

    /// Peeks up to and including the first `\r\n` within `max_len` bytes (returned slice excludes `\r\n`).
    #[must_use]
    pub fn peek_line_crlf(&self, max_len: usize) -> FrameStatus<&[u8]> {
        let data = self.readable();
        let search_len = data.len().min(max_len.saturating_add(2));
        let window = data.get(..search_len).unwrap_or(data);
        let mut i = 0usize;

        while i + 1 < window.len() {
            if window.get(i).copied() == Some(b'\r') && window.get(i + 1).copied() == Some(b'\n') {
                if i > max_len {
                    return FrameStatus::ExceededLimit;
                }

                return FrameStatus::Ready(window.get(..i).unwrap_or(&[]));
            }

            i += 1;
        }

        if data.len() >= max_len.saturating_add(2)
            || (data.len() == max_len.saturating_add(1) && data.last().copied() != Some(b'\r'))
        {
            FrameStatus::ExceededLimit
        } else {
            FrameStatus::NeedMore
        }
    }

    /// Peeks up to and including the first occurrence of `delim` within `max_len` bytes.
    #[must_use]
    pub fn peek_until(&self, delim: u8, max_len: usize) -> FrameStatus<&[u8]> {
        let data = self.readable();
        let search_len = data.len().min(max_len);
        let window = data.get(..search_len).unwrap_or(data);
        if let Some(pos) = window.iter().position(|&b| b == delim) {
            return FrameStatus::Ready(window.get(..=pos).unwrap_or(&[]));
        }

        if data.len() >= max_len {
            FrameStatus::ExceededLimit
        } else {
            FrameStatus::NeedMore
        }
    }

    /// Peeks exactly `n` unread bytes if available.
    #[must_use]
    #[inline]
    pub fn peek_exact(&self, n: usize) -> Option<&[u8]> {
        self.readable().get(..n)
    }

    /// Runs `decoder` against buffered readable bytes, consuming bytes only on `Complete`.
    pub fn decode<D: FrameDecoder>(
        &mut self,
        decoder: &mut D,
    ) -> Result<Option<D::Item>, D::Error> {
        match decoder.decode(self.readable())? {
            DecodeOutcome::Complete { item, consumed } => {
                self.consume(consumed);
                Ok(Some(item))
            }
            DecodeOutcome::NeedMore(_) => Ok(None),
        }
    }
}

/// Batched write buffer over an owned DMA [`IoBuf`] for coalescing outbound protocol frames.
#[derive(Debug)]
pub struct WriteBuf<'pool> {
    buf: Option<IoBuf<'pool>>,
    sent_pos: usize,
}

impl<'pool> WriteBuf<'pool> {
    #[must_use]
    #[inline]
    pub const fn new(buf: IoBuf<'pool>) -> Self {
        Self {
            buf: Some(buf),
            sent_pos: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            buf: None,
            sent_pos: 0,
        }
    }

    /// Unsent bytes `[sent_pos..len]`.
    #[must_use]
    #[inline]
    pub fn pending(&self) -> &[u8] {
        let Some(buf) = &self.buf else {
            return &[];
        };

        buf.as_slice().get(self.sent_pos..).unwrap_or(&[])
    }

    #[must_use]
    #[inline]
    pub fn pending_len(&self) -> usize {
        self.pending().len()
    }

    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        match &self.buf {
            Some(b) => b.remaining(),
            None => 0,
        }
    }

    /// Total writable space available if already-sent prefix bytes are compacted.
    #[must_use]
    #[inline]
    pub const fn writable_capacity(&self) -> usize {
        match &self.buf {
            Some(b) => b.remaining().saturating_add(self.sent_pos),
            None => 0,
        }
    }

    /// Shifts any unsent bytes `[sent_pos..len]` to offset `0` to reclaim sent prefix space.
    pub fn compact(&mut self) {
        let Some(buf) = &mut self.buf else {
            self.sent_pos = 0;
            return;
        };

        if self.sent_pos == 0 {
            return;
        }

        let total = buf.len();
        if self.sent_pos >= total {
            buf.clear();
        } else {
            let rem = total - self.sent_pos;
            buf.as_mut_slice().copy_within(self.sent_pos..total, 0);
            buf.truncate(rem);
        }

        self.sent_pos = 0;
    }

    /// Appends `src` into the pending write buffer (compacting sent prefix space if needed).
    #[inline]
    pub fn put_slice(&mut self, src: &[u8]) -> Result<(), CapError> {
        if src.len() > self.remaining() && self.sent_pos > 0 {
            self.compact();
        }

        let Some(buf) = &mut self.buf else {
            return Err(CapError);
        };

        buf.put_slice(src)
    }

    /// Appends a single byte into the pending write buffer.
    #[inline]
    pub fn put_u8(&mut self, b: u8) -> Result<(), CapError> {
        self.put_slice(&[b])
    }

    /// Advances the sent cursor by `n` bytes, resetting the buffer in `O(1)` when empty.
    #[inline]
    pub fn advance(&mut self, n: usize) {
        let Some(buf) = &mut self.buf else {
            self.sent_pos = 0;
            return;
        };

        let avail = buf.len().saturating_sub(self.sent_pos);
        self.sent_pos += n.min(avail);
        if self.sent_pos >= buf.len() {
            self.sent_pos = 0;
            buf.clear();
        }
    }

    /// Moves the unsent window out as an [`IoSlice`] for zero-copy DMA `send`.
    #[must_use]
    pub fn take_send_slice(&mut self) -> Option<IoSlice<'pool>> {
        let buf = self.buf.take()?;
        let end = buf.len();
        if self.sent_pos >= end {
            self.buf = Some(buf);
            return None;
        }

        match buf.slice(self.sent_pos..end) {
            Ok(slice) => Some(slice),
            Err((_, recovered)) => {
                self.buf = Some(recovered);
                None
            }
        }
    }

    /// Moves the full [`IoBuf`] out (compacting first if `sent_pos > 0` so already-sent
    /// bytes are never retransmitted).
    #[must_use]
    #[inline]
    pub fn take_buf(&mut self) -> Option<IoBuf<'pool>> {
        self.compact();
        self.buf.take()
    }

    /// Restores the [`IoBuf`] and advances `sent_pos` by `bytes_sent`.
    #[inline]
    pub fn restore_after_send(&mut self, buf: IoBuf<'pool>, bytes_sent: usize) {
        self.buf = Some(buf);
        self.advance(bytes_sent);
    }

    /// Clears all pending bytes.
    #[inline]
    pub const fn clear(&mut self) {
        self.sent_pos = 0;
        if let Some(buf) = &mut self.buf {
            buf.clear();
        }
    }
}
