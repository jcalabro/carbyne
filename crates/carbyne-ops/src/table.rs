//! Insert-only lock-free tables that every shard shares.

use carbyne_alloc::{AllocError, Arena};
use carbyne_hash::xxh3_64;
use carbyne_sys::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Set of non-zero keys. A key keeps the slot it was first given, so a slot number can stand
/// for its key.
pub(crate) struct KeyTable<'a> {
    slots: &'a [AtomicU64],
    len: AtomicU32,
    limit: u32,
}

impl<'a> KeyTable<'a> {
    /// Slots behind `limit` keys. The spare fifth keeps probe runs short when the table is full.
    pub(crate) const fn slots_for(limit: u32) -> usize {
        limit as usize + limit as usize / 4 + 1
    }

    pub(crate) fn new_in(arena: &mut Arena<'a>, limit: u32) -> Result<Self, AllocError> {
        Ok(Self {
            slots: arena.alloc_with(Self::slots_for(limit), |_| AtomicU64::new(0))?,
            len: AtomicU32::new(0),
            limit,
        })
    }

    pub(crate) const fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Key in `slot`, or zero if the slot is free.
    pub(crate) fn key(&self, slot: usize) -> u64 {
        self.slots
            .get(slot)
            .map_or(0, |s| s.load(Ordering::Relaxed))
    }

    /// Slot of `key`, and whether this call added it. `None` once the table is full. Shards that
    /// add keys at the same moment can take it past `limit` by one key each, never past its slots.
    #[inline]
    pub(crate) fn insert(&self, key: u64) -> Option<(usize, bool)> {
        let count = self.slots.len();
        let mut at = home(key, count);

        for _ in 0..count {
            let slot = self.slots.get(at)?;
            let mut found = slot.load(Ordering::Relaxed);
            if found == 0 {
                if self.len.load(Ordering::Relaxed) >= self.limit {
                    return None;
                }

                match slot.compare_exchange(0, key, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => {
                        let _ = self.len.fetch_add(1, Ordering::Relaxed);
                        return Some((at, true));
                    }
                    Err(winner) => found = winner,
                }
            }

            if found == key {
                return Some((at, false));
            }

            at += 1;
            if at == count {
                at = 0;
            }
        }

        None
    }
}

/// First slot to probe: the top half of a multiplicative hash, scaled to `count` slots.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn home(key: u64, count: usize) -> usize {
    let hash = key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    ((hash * count as u64) >> 32) as usize
}

const TEXT_WORDS: usize = 32;

/// Longest interned string. Host names (253 bytes) fit.
pub(crate) const MAX_TEXT_BYTES: usize = TEXT_WORDS * 8;

/// Label value that no label accepts, so its sample goes to the overflow series.
pub(crate) const NO_SERIES: u64 = u64::MAX;

/// Strings used as label values, numbered from 1.
///
/// A string is identified by its 64-bit hash, so shards never wait for each other's copy.
pub(crate) struct TextTable<'a> {
    hashes: KeyTable<'a>,
    /// Byte length, stored after the text. Zero while the text is being written.
    lens: &'a [AtomicU32],
    text: &'a [[AtomicU64; TEXT_WORDS]],
}

impl<'a> TextTable<'a> {
    pub(crate) fn new_in(arena: &mut Arena<'a>, limit: u32) -> Result<Self, AllocError> {
        let slots = KeyTable::slots_for(limit);
        Ok(Self {
            hashes: KeyTable::new_in(arena, limit)?,
            lens: arena.alloc_with(slots, |_| AtomicU32::new(0))?,
            text: arena.alloc_with(slots, |_| [const { AtomicU64::new(0) }; TEXT_WORDS])?,
        })
    }

    /// Number of `text`: zero if it is empty, [`NO_SERIES`] if it is too long or does not fit.
    #[inline]
    pub(crate) fn intern(&self, text: &str) -> u64 {
        if text.is_empty() {
            return 0;
        }

        if text.len() > MAX_TEXT_BYTES {
            return NO_SERIES;
        }

        let Some((slot, added)) = self.hashes.insert(xxh3_64(text.as_bytes()).max(1)) else {
            return NO_SERIES;
        };

        if added {
            self.publish(slot, text);
        }

        slot as u64 + 1
    }

    #[cold]
    #[allow(clippy::cast_possible_truncation)]
    fn publish(&self, slot: usize, text: &str) {
        let (Some(words), Some(len)) = (self.text.get(slot), self.lens.get(slot)) else {
            return;
        };

        for (word, chunk) in words.iter().zip(text.as_bytes().chunks(8)) {
            let mut raw = [0u8; 8];
            for (dst, &src) in raw.iter_mut().zip(chunk) {
                *dst = src;
            }

            word.store(u64::from_le_bytes(raw), Ordering::Relaxed);
        }

        len.store(text.len() as u32, Ordering::Release);
    }

    /// Copies string `number` into `buf`. `None` while the shard that added it is still writing.
    pub(crate) fn read<'b>(
        &self,
        number: u64,
        buf: &'b mut [u8; MAX_TEXT_BYTES],
    ) -> Option<&'b str> {
        let slot = usize::try_from(number.checked_sub(1)?).ok()?;
        let len = self.lens.get(slot)?.load(Ordering::Acquire) as usize;
        if len == 0 {
            return None;
        }

        for (dst, word) in buf.chunks_mut(8).zip(self.text.get(slot)?) {
            dst.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
        }

        core::str::from_utf8(buf.get(..len)?).ok()
    }

    pub(crate) fn is_ready(&self, number: u64) -> bool {
        usize::try_from(number.wrapping_sub(1))
            .ok()
            .and_then(|slot| self.lens.get(slot))
            .is_some_and(|len| len.load(Ordering::Acquire) != 0)
    }
}
