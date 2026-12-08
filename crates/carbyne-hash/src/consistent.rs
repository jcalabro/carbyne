use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

/// Lamping & Veach Jump Consistent Hash: maps `key` uniformly to `0..num_buckets` in `O(ln N)`.
///
/// Returns `0` if `num_buckets <= 1`.
#[must_use]
#[inline]
pub const fn jump_hash(mut key: u64, num_buckets: u32) -> u32 {
    if num_buckets <= 1 {
        return 0;
    }

    let mut b: i64 = -1;
    let mut j: i64 = 0;
    let limit = num_buckets as i64;

    while j < limit {
        b = j;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        #[allow(clippy::cast_precision_loss)]
        let denom = ((key >> 33) + 1) as f64;

        #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
        {
            j = (((b + 1) as f64) * ((1u64 << 31) as f64 / denom)) as i64;
        }
    }

    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    let out = b as u32;
    out
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Highest Random Weight (Rendezvous) consistent hashing.
///
/// Returns the index in `bucket_ids` with the maximum deterministic weight for `key`,
/// or `None` if `bucket_ids` is empty.
#[must_use]
pub fn rendezvous_hash(key: u64, bucket_ids: &[u64]) -> Option<usize> {
    let mut best_idx = None;
    let mut best_weight = 0u64;
    let mut best_id = 0u64;

    for (idx, &bucket_id) in bucket_ids.iter().enumerate() {
        let weight = mix64(key ^ mix64(bucket_id));
        let better = match best_idx {
            None => true,
            Some(_) => weight > best_weight || (weight == best_weight && bucket_id > best_id),
        };

        if better {
            best_idx = Some(idx);
            best_weight = weight;
            best_id = bucket_id;
        }
    }

    best_idx
}

/// Errors returned when constructing a [`MaglevTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaglevError {
    /// `table_size` must be a prime `>= 3` and `<= u32::MAX`.
    NotPrime,

    /// `backends` must be non-empty and `<= u32::MAX`.
    EmptyBackends,

    /// Caller `Arena` lacked space for the lookup table or scratch workspace.
    Alloc(AllocError),
}

impl From<AllocError> for MaglevError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl core::fmt::Display for MaglevError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotPrime => f.write_str("Maglev table size must be a prime in 3..=u32::MAX"),
            Self::EmptyBackends => f.write_str("Maglev backends must be non-empty and <= u32::MAX"),
            Self::Alloc(e) => write!(f, "Maglev allocation failed: {e}"),
        }
    }
}

impl core::error::Error for MaglevError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            Self::NotPrime | Self::EmptyBackends => None,
        }
    }
}

const fn is_prime(n: usize) -> bool {
    if n < 3 || n.is_multiple_of(2) {
        return n == 2;
    }

    let mut d = 3usize;
    while d <= n / d {
        if n.is_multiple_of(d) {
            return false;
        }

        d += 2;
    }

    true
}

/// Arena-backed Google Maglev consistent hashing table with `O(1)` key lookup.
#[derive(Debug)]
pub struct MaglevTable<'a> {
    slots: &'a [u32],
}

impl<'a> MaglevTable<'a> {
    /// Builds a Maglev lookup table of prime size `table_size` over `backend_ids`.
    ///
    /// Uses `scratch` for temporary permutation cursors and carves the permanent lookup table
    /// from `arena`. Each entry stores the `0..backend_ids.len()` backend index.
    pub fn build_in(
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        backend_ids: &[u64],
        table_size: usize,
    ) -> Result<Self, MaglevError> {
        if backend_ids.is_empty() || backend_ids.len() > u32::MAX as usize {
            return Err(MaglevError::EmptyBackends);
        }

        if table_size < 3 || table_size > u32::MAX as usize || !is_prime(table_size) {
            return Err(MaglevError::NotPrime);
        }

        let m = table_size;
        let n = backend_ids.len();

        let mut sc = scratch.checkpoint();
        let skips = sc.alloc_zeroed::<u64>(n)?;
        let next = sc.alloc_zeroed::<u64>(n)?;
        let table = arena.alloc_copied::<u32>(m, u32::MAX)?;
        let m_u64 = m as u64;

        for (i, &bid) in backend_ids.iter().enumerate() {
            let h1 = mix64(bid ^ 0x517c_c1b7_2722_0a95);
            let h2 = mix64(bid ^ 0x9e37_79b9_7f4a_7c15);
            let off = h1 % m_u64;
            let skip = (h2 % (m_u64 - 1)) + 1;
            if let Some(s) = skips.get_mut(i) {
                *s = skip;
            }

            if let Some(nxt) = next.get_mut(i) {
                *nxt = off;
            }
        }

        let mut filled = 0usize;
        while filled < m {
            for i in 0..n {
                let skip = skips.get(i).copied().unwrap_or(1);
                let mut candidate_u64 = next.get(i).copied().unwrap_or(0);
                #[allow(clippy::cast_possible_truncation)]
                let mut candidate = candidate_u64 as usize;

                while table.get(candidate).copied().unwrap_or(0) != u32::MAX {
                    candidate_u64 = (candidate_u64 + skip) % m_u64;
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        candidate = candidate_u64 as usize;
                    }
                }

                if let Some(slot) = table.get_mut(candidate) {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        *slot = i as u32;
                    }
                }

                if let Some(nxt) = next.get_mut(i) {
                    *nxt = (candidate_u64 + skip) % m_u64;
                }

                filled += 1;
                if filled == m {
                    break;
                }
            }
        }

        invariant!(filled == m);
        Ok(Self { slots: table })
    }

    /// Returns the prime lookup table size.
    #[must_use]
    #[inline]
    pub const fn table_size(&self) -> usize {
        self.slots.len()
    }

    /// Looks up the backend index (`0..backend_count`) for `key_hash` in `O(1)`.
    #[must_use]
    #[inline]
    pub fn lookup(&self, key_hash: u64) -> u32 {
        invariant!(!self.slots.is_empty());
        #[allow(clippy::cast_possible_truncation)]
        let idx = (key_hash % (self.slots.len() as u64)) as usize;
        self.slots.get(idx).copied().unwrap_or(0)
    }
}
