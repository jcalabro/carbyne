use core::ffi::CStr;
use core::fmt;
use core::iter::FusedIterator;
use core::marker::PhantomData;
use core::ptr;
use core::slice;

/// Key identifying an entry in the ELF auxiliary vector (`auxv`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuxKey(usize);

impl AuxKey {
    pub const NULL: Self = Self(0);
    pub const PHDR: Self = Self(3);
    pub const PHENT: Self = Self(4);
    pub const PHNUM: Self = Self(5);
    pub const PAGESZ: Self = Self(6);
    pub const BASE: Self = Self(7);
    pub const FLAGS: Self = Self(8);
    pub const ENTRY: Self = Self(9);
    pub const UID: Self = Self(11);
    pub const EUID: Self = Self(12);
    pub const GID: Self = Self(13);
    pub const EGID: Self = Self(14);
    pub const HWCAP: Self = Self(16);
    pub const CLKTCK: Self = Self(17);
    pub const SECURE: Self = Self(23);
    pub const RANDOM: Self = Self(25);
    pub const HWCAP2: Self = Self(26);
    pub const EXECFN: Self = Self(31);
    pub const SYSINFO_EHDR: Self = Self(33);
    pub const MINSIGSTKSZ: Self = Self(51);

    #[must_use]
    pub const fn from_raw(raw: usize) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_raw(self) -> usize {
        self.0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawAuxEntry {
    kind: usize,
    // Stored as a raw pointer rather than `usize` so pointer-valued entries
    // (`AT_RANDOM`, `AT_EXECFN`, `AT_PHDR`, `AT_SYSINFO_EHDR`) preserve provenance.
    value: *const u8,
}

/// A single `(key, value)` pair from the ELF auxiliary vector (`auxv`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuxEntry {
    kind: AuxKey,
    value: usize,
}

impl AuxEntry {
    #[must_use]
    pub const fn key(self) -> AuxKey {
        self.kind
    }

    #[must_use]
    pub const fn value(self) -> usize {
        self.value
    }
}

/// Validated non-null pointer to a NUL-terminated byte string valid for `'a`.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct StackCStr<'a> {
    ptr: *const u8,
    _marker: PhantomData<&'a [u8]>,
}

impl<'a> StackCStr<'a> {
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    fn as_bytes(self) -> &'a [u8] {
        // SAFETY: `StackCStr<'a>` is only constructed from validated non-null NUL-terminated
        // byte strings valid for `'a`.
        unsafe { cstr_bytes(self.ptr) }
    }
}

/// Lifetimed view over a parsed ELF initial stack frame.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct StackArgs<'a> {
    argv: &'a [StackCStr<'a>],
    envp: &'a [StackCStr<'a>],
    auxv: &'a [RawAuxEntry],
}

impl fmt::Debug for StackArgs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StackArgs")
            .field("argc", &self.argc())
            .field("env_count", &self.env_count())
            .field("page_size", &self.page_size())
            .finish()
    }
}

impl<'a> StackArgs<'a> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            argv: &[],
            envp: &[],
            auxv: &[],
        }
    }

    /// Parses a System V / Linux ELF initial process stack block starting at `initial_sp`.
    ///
    /// # Safety
    ///
    /// If `initial_sp` is non-null and aligned to `usize`, it must point to a valid
    /// ELF startup frame whose pointer arrays, NUL-terminated `argv`/`envp` strings,
    /// `AT_RANDOM` 16-byte buffer (if present and non-null), and `AT_EXECFN` NUL-terminated
    /// pathname string (if present and non-null) remain valid and immutable for `'a`.
    #[allow(unsafe_code)]
    unsafe fn from_raw_stack(initial_sp: *const usize) -> Self {
        if initial_sp.is_null() || !initial_sp.is_aligned() {
            return Self::empty();
        }

        // SAFETY: `initial_sp` is non-null, aligned, and points to `argc`.
        let raw_argc = unsafe { *initial_sp };
        // SAFETY: `argv` starts immediately after `argc` within the same ELF stack frame.
        let argv_start = unsafe { initial_sp.add(1) }.cast::<*const u8>();

        let mut arg_count = 0usize;
        while arg_count < raw_argc {
            // SAFETY: Bounded by `raw_argc` and stopped early if a broken loader inserted NULL.
            let slot = unsafe { argv_start.add(arg_count) };
            // SAFETY: `slot` is an aligned pointer slot inside the `argv` array.
            let ptr = unsafe { *slot };

            if ptr.is_null() {
                break;
            }

            arg_count = arg_count.wrapping_add(1);
        }

        // Advance to the actual `NULL` terminator of `argv` even if `raw_argc` was truncated.
        let mut cursor = arg_count;
        loop {
            // SAFETY: ELF `argv` is guaranteed to be terminated by a `NULL` slot.
            let slot = unsafe { argv_start.add(cursor) };
            // SAFETY: `slot` lies within the `argv` array up to its `NULL` terminator.
            let ptr = unsafe { *slot };

            if ptr.is_null() {
                break;
            }

            cursor = cursor.wrapping_add(1);
        }

        // SAFETY: `envp` begins immediately past `argv`'s `NULL` terminator.
        let envp_start = unsafe { argv_start.add(cursor.wrapping_add(1)) };

        let mut env_count = 0usize;
        loop {
            // SAFETY: ELF `envp` is terminated by a `NULL` slot.
            let slot = unsafe { envp_start.add(env_count) };
            // SAFETY: `slot` lies within `envp` up to its `NULL` terminator.
            let ptr = unsafe { *slot };

            if ptr.is_null() {
                break;
            }

            env_count = env_count.wrapping_add(1);
        }

        // SAFETY: `auxv` begins immediately past `envp`'s `NULL` terminator and is `usize`-aligned.
        let auxv_start = unsafe { envp_start.add(env_count.wrapping_add(1)) }.cast::<RawAuxEntry>();

        let mut aux_count = 0usize;
        loop {
            // SAFETY: ELF `auxv` is terminated by an `AT_NULL` (`kind == 0`) entry.
            let slot = unsafe { auxv_start.add(aux_count) };
            // SAFETY: `slot` is aligned to `RawAuxEntry` (`2 * sizeof(usize)` with `usize` align).
            let entry = unsafe { ptr::read(slot) };

            if entry.kind == AuxKey::NULL.as_raw() {
                break;
            }

            aux_count = aux_count.wrapping_add(1);
        }

        // SAFETY: `StackCStr<'a>` is `#[repr(transparent)]` over `*const u8`;
        // `argv_start..argv_start + arg_count` are validated non-null NUL-terminated pointers for `'a`.
        let argv = unsafe { slice::from_raw_parts(argv_start.cast::<StackCStr<'a>>(), arg_count) };

        // SAFETY: `StackCStr<'a>` is `#[repr(transparent)]` over `*const u8`;
        // `envp_start..envp_start + env_count` are validated non-null NUL-terminated pointers for `'a`.
        let envp = unsafe { slice::from_raw_parts(envp_start.cast::<StackCStr<'a>>(), env_count) };

        // SAFETY: `auxv_start..auxv_start + aux_count` precede `AT_NULL` and live for `'a`.
        let auxv = unsafe { slice::from_raw_parts(auxv_start, aux_count) };

        Self { argv, envp, auxv }
    }

    #[must_use]
    pub const fn argc(self) -> usize {
        self.argv.len()
    }

    #[must_use]
    pub fn arg(self, index: usize) -> Option<&'a [u8]> {
        self.argv.get(index).copied().map(StackCStr::as_bytes)
    }

    #[must_use]
    pub fn args(self) -> Args<'a> {
        Args {
            inner: self.argv.iter(),
        }
    }

    #[must_use]
    pub const fn env_count(self) -> usize {
        self.envp.len()
    }

    #[must_use]
    pub fn env_entry(self, index: usize) -> Option<EnvEntry<'a>> {
        let raw = self.envp.get(index).copied()?.as_bytes();
        Some(EnvEntry { raw })
    }

    #[must_use]
    pub fn envs(self) -> Envs<'a> {
        Envs {
            inner: self.envp.iter(),
        }
    }

    #[must_use]
    #[allow(unsafe_code)]
    pub fn env(self, key: &[u8]) -> Option<&'a [u8]> {
        if key.is_empty()
            || crate::mem::find_byte(key, b'=').is_some()
            || crate::mem::find_byte(key, 0).is_some()
        {
            return None;
        }

        let key_len = key.len();
        let key_ptr = key.as_ptr();

        'entries: for entry in self.envp {
            let p = entry.ptr;
            let mut i = 0usize;

            // Compare prefix up to `key_len` without computing `strlen` on non-matching values;
            // since `key` contains no `0`, any NUL byte in `p` mismatches `kb` and stops in bounds.
            while i < key_len {
                // SAFETY: `i < key_len` within `key`.
                let kp = unsafe { key_ptr.add(i) };
                // SAFETY: `kp` is a valid byte within `key`.
                let kb = unsafe { *kp };
                // SAFETY: `p` is NUL-terminated and no prior byte in `0..i` was `0`.
                let ep = unsafe { p.add(i) };
                // SAFETY: `ep` points to an initialized byte in `entry`.
                let eb = unsafe { *ep };
                if eb != kb {
                    continue 'entries;
                }
                i = i.wrapping_add(1);
            }

            // SAFETY: All `0..key_len` bytes were non-NUL, so `key_len` is in bounds of `p`.
            let sep_ptr = unsafe { p.add(key_len) };
            // SAFETY: `sep_ptr` points to an initialized byte (possibly the NUL terminator).
            let sep = unsafe { *sep_ptr };
            if sep == b'=' {
                // SAFETY: `p.add(key_len + 1)` points to the NUL-terminated value string for `'a`.
                let val_ptr = unsafe { p.add(key_len.wrapping_add(1)) };
                // SAFETY: Valid NUL-terminated string for `'a`.
                return Some(unsafe { cstr_bytes(val_ptr) });
            }
        }

        None
    }

    #[must_use]
    pub fn aux_value(self, key: AuxKey) -> Option<usize> {
        for raw in self.auxv {
            if raw.kind == key.as_raw() {
                return Some(raw.value.addr());
            }
        }

        None
    }

    /// Returns the raw pointer value for `key` with intact Strict Provenance (useful for
    /// pointer-valued entries such as `AuxKey::PHDR` and `AuxKey::SYSINFO_EHDR`).
    #[must_use]
    pub fn aux_ptr(self, key: AuxKey) -> Option<*const u8> {
        for raw in self.auxv {
            if raw.kind == key.as_raw() {
                return Some(raw.value);
            }
        }

        None
    }

    #[must_use]
    pub fn aux_entries(self) -> AuxEntries<'a> {
        AuxEntries {
            inner: self.auxv.iter(),
        }
    }

    #[must_use]
    pub fn page_size(self) -> usize {
        match self.aux_value(AuxKey::PAGESZ) {
            Some(sz) if sz >= 4096 && sz.is_power_of_two() => sz,
            _ => 4096,
        }
    }

    #[must_use]
    pub fn is_secure(self) -> bool {
        self.aux_value(AuxKey::SECURE).is_some_and(|v| v != 0)
    }

    #[must_use]
    #[allow(unsafe_code)]
    pub fn random_bytes(self) -> Option<&'a [u8; 16]> {
        for raw in self.auxv {
            if raw.kind == AuxKey::RANDOM.as_raw() {
                if raw.value.is_null() {
                    return None;
                }

                let arr_ptr = raw.value.cast::<[u8; 16]>();

                // SAFETY: Linux `fs/binfmt_elf.c` (and validated `SyntheticAux::Random`) guarantees
                // `AT_RANDOM` points to 16 initialized bytes valid for `'a`.
                return Some(unsafe { &*arr_ptr });
            }
        }

        None
    }

    #[must_use]
    #[allow(unsafe_code)]
    pub fn executable_path(self) -> Option<&'a [u8]> {
        for raw in self.auxv {
            if raw.kind == AuxKey::EXECFN.as_raw() {
                if raw.value.is_null() {
                    return None;
                }

                // SAFETY: Linux `AT_EXECFN` (and validated `SyntheticAux::ExecFn`) points to a
                // NUL-terminated pathname string valid for `'a`.
                return Some(unsafe { cstr_bytes(raw.value) });
            }
        }

        None
    }
}

/// Process startup arguments, environment variables, and kernel auxiliary vector
/// captured directly from the OS initial stack without heap allocation.
#[derive(Clone, Copy)]
pub struct ProcessArgs {
    inner: StackArgs<'static>,
}

// SAFETY: `ProcessArgs` only references immutable OS startup data mapped for the process lifetime.
#[allow(unsafe_code)]
unsafe impl Send for ProcessArgs {}

// SAFETY: `ProcessArgs` only exposes shared immutable byte slices and integer metadata.
#[allow(unsafe_code)]
unsafe impl Sync for ProcessArgs {}

impl fmt::Debug for ProcessArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessArgs")
            .field("argc", &self.argc())
            .field("env_count", &self.env_count())
            .field("page_size", &self.page_size())
            .finish()
    }
}

impl ProcessArgs {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            inner: StackArgs::empty(),
        }
    }

    /// Constructs `ProcessArgs` from the raw initial stack pointer provided to `_start`.
    ///
    /// # Safety
    ///
    /// `initial_sp` must be null, unaligned (in which case an empty `ProcessArgs` is
    /// returned), or point to a valid OS ELF initial process stack frame (`argc`, `argv`,
    /// `envp`, `auxv`) whose pointed-to arrays, strings, `AT_RANDOM` buffer, and `AT_EXECFN`
    /// string remain valid and immutable for `'static`.
    #[must_use]
    #[allow(unsafe_code)]
    pub(crate) unsafe fn from_raw_stack(initial_sp: *const usize) -> Self {
        Self {
            // SAFETY: Caller upholds `'static` validity of the OS initial stack frame.
            inner: unsafe { StackArgs::from_raw_stack(initial_sp) },
        }
    }

    #[must_use]
    pub const fn argc(self) -> usize {
        self.inner.argc()
    }

    #[must_use]
    pub fn arg(self, index: usize) -> Option<&'static [u8]> {
        self.inner.arg(index)
    }

    #[must_use]
    pub fn args(self) -> Args<'static> {
        self.inner.args()
    }

    #[must_use]
    pub const fn env_count(self) -> usize {
        self.inner.env_count()
    }

    #[must_use]
    pub fn env_entry(self, index: usize) -> Option<EnvEntry<'static>> {
        self.inner.env_entry(index)
    }

    #[must_use]
    pub fn envs(self) -> Envs<'static> {
        self.inner.envs()
    }

    #[must_use]
    pub fn env(self, key: &[u8]) -> Option<&'static [u8]> {
        self.inner.env(key)
    }

    #[must_use]
    pub fn aux_value(self, key: AuxKey) -> Option<usize> {
        self.inner.aux_value(key)
    }

    #[must_use]
    pub fn aux_ptr(self, key: AuxKey) -> Option<*const u8> {
        self.inner.aux_ptr(key)
    }

    #[must_use]
    pub fn aux_entries(self) -> AuxEntries<'static> {
        self.inner.aux_entries()
    }

    #[must_use]
    pub fn page_size(self) -> usize {
        self.inner.page_size()
    }

    #[must_use]
    pub fn is_secure(self) -> bool {
        self.inner.is_secure()
    }

    #[must_use]
    pub fn random_bytes(self) -> Option<&'static [u8; 16]> {
        self.inner.random_bytes()
    }

    #[must_use]
    pub fn executable_path(self) -> Option<&'static [u8]> {
        self.inner.executable_path()
    }
}

/// Iterator over command-line arguments as raw byte slices (excluding trailing NUL).
#[derive(Clone)]
pub struct Args<'a> {
    inner: slice::Iter<'a, StackCStr<'a>>,
}

impl fmt::Debug for Args<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Args")
            .field("remaining", &self.inner.len())
            .finish()
    }
}

impl<'a> Iterator for Args<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().copied().map(StackCStr::as_bytes)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Args<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().copied().map(StackCStr::as_bytes)
    }
}

impl ExactSizeIterator for Args<'_> {}
impl FusedIterator for Args<'_> {}

/// A single raw environment entry (`"KEY=VALUE"` or `"KEY"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnvEntry<'a> {
    raw: &'a [u8],
}

impl<'a> EnvEntry<'a> {
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.raw
    }

    #[must_use]
    pub fn key(self) -> &'a [u8] {
        match self.split_once_eq() {
            Some((k, _)) => k,
            None => self.raw,
        }
    }

    #[must_use]
    pub fn value(self) -> Option<&'a [u8]> {
        self.split_once_eq().map(|(_, v)| v)
    }

    fn split_once_eq(self) -> Option<(&'a [u8], &'a [u8])> {
        let pos = crate::mem::find_byte(self.raw, b'=')?;

        self.raw.split_at_checked(pos).and_then(|(k, rest)| {
            let (_, v) = rest.split_first()?;
            Some((k, v))
        })
    }
}

/// Iterator over process environment entries.
#[derive(Clone)]
pub struct Envs<'a> {
    inner: slice::Iter<'a, StackCStr<'a>>,
}

impl fmt::Debug for Envs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envs")
            .field("remaining", &self.inner.len())
            .finish()
    }
}

impl<'a> Iterator for Envs<'a> {
    type Item = EnvEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let raw = self.inner.next().copied()?.as_bytes();
        Some(EnvEntry { raw })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Envs<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        let raw = self.inner.next_back().copied()?.as_bytes();
        Some(EnvEntry { raw })
    }
}

impl ExactSizeIterator for Envs<'_> {}
impl FusedIterator for Envs<'_> {}

/// Iterator over entries in the ELF auxiliary vector (`auxv`).
#[derive(Clone)]
pub struct AuxEntries<'a> {
    inner: slice::Iter<'a, RawAuxEntry>,
}

impl fmt::Debug for AuxEntries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuxEntries")
            .field("remaining", &self.inner.len())
            .finish()
    }
}

impl Iterator for AuxEntries<'_> {
    type Item = AuxEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let raw = self.inner.next()?;

        Some(AuxEntry {
            kind: AuxKey::from_raw(raw.kind),
            value: raw.value.addr(),
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for AuxEntries<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        let raw = self.inner.next_back()?;

        Some(AuxEntry {
            kind: AuxKey::from_raw(raw.kind),
            value: raw.value.addr(),
        })
    }
}

impl ExactSizeIterator for AuxEntries<'_> {}
impl FusedIterator for AuxEntries<'_> {}

/// Computes the slice preceding the first NUL byte using `rcore::mem::c_string_len`.
///
/// # Safety
///
/// `ptr` must be non-null and point to a NUL-terminated sequence of initialized bytes
/// valid for `'a`.
#[inline]
#[allow(unsafe_code)]
unsafe fn cstr_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    // SAFETY: Caller guarantees `ptr` is non-null and NUL-terminated.
    let len = unsafe { crate::mem::c_string_len(ptr) };

    // SAFETY: `ptr..ptr + len` is initialized, non-null, and lives for `'a`.
    unsafe { slice::from_raw_parts(ptr, len) }
}

/// Safe auxiliary vector entry for building synthetic ELF startup frames in tests.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticAux<'a> {
    Int(AuxKey, usize),
    Random(&'a [u8; 16]),
    ExecFn(&'a CStr),
}

/// Safe stack-allocated buffer for constructing and parsing synthetic ELF startup frames.
#[doc(hidden)]
pub struct SyntheticStackFrame<const N: usize> {
    slots: [*const u8; N],
}

impl<const N: usize> fmt::Debug for SyntheticStackFrame<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyntheticStackFrame")
            .field("capacity", &N)
            .finish()
    }
}

impl<const N: usize> Default for SyntheticStackFrame<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SyntheticStackFrame<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [ptr::null(); N],
        }
    }

    /// Writes an ELF startup frame (`claimed_argc`, `argv`, `NULL`, `envp`, `NULL`,
    /// `auxv`, `AT_NULL`, `0`) into `self` and parses it through `StackArgs::from_raw_stack`.
    /// Returns `None` if `N` is too small or if `SyntheticAux::Int` is used with a sentinel
    /// or pointer-dereferenced key (`AuxKey::NULL`, `AuxKey::RANDOM`, `AuxKey::EXECFN`).
    #[must_use]
    #[allow(unsafe_code)]
    pub fn build<'a>(
        &'a mut self,
        claimed_argc: usize,
        argv: &[&'a CStr],
        envp: &[&'a CStr],
        auxv: &[SyntheticAux<'a>],
    ) -> Option<StackArgs<'a>> {
        let aux_slots = auxv.len().checked_mul(2)?;
        let needed = 1usize
            .checked_add(argv.len())?
            .checked_add(1)?
            .checked_add(envp.len())?
            .checked_add(1)?
            .checked_add(aux_slots)?
            .checked_add(2)?;

        if needed > N {
            return None;
        }

        for entry in auxv {
            if let SyntheticAux::Int(k, _) = *entry
                && matches!(k, AuxKey::NULL | AuxKey::RANDOM | AuxKey::EXECFN)
            {
                return None;
            }
        }

        let mut cursor = 0usize;

        *self.slots.get_mut(cursor)? = ptr::without_provenance(claimed_argc);
        cursor += 1;

        for arg in argv {
            *self.slots.get_mut(cursor)? = arg.as_ptr().cast::<u8>();
            cursor += 1;
        }
        *self.slots.get_mut(cursor)? = ptr::null();
        cursor += 1;

        for env in envp {
            *self.slots.get_mut(cursor)? = env.as_ptr().cast::<u8>();
            cursor += 1;
        }
        *self.slots.get_mut(cursor)? = ptr::null();
        cursor += 1;

        for entry in auxv {
            let (kind, val) = match *entry {
                SyntheticAux::Int(k, v) => (k.as_raw(), ptr::without_provenance(v)),
                SyntheticAux::Random(bytes) => (AuxKey::RANDOM.as_raw(), bytes.as_ptr()),
                SyntheticAux::ExecFn(path) => (AuxKey::EXECFN.as_raw(), path.as_ptr().cast::<u8>()),
            };
            *self.slots.get_mut(cursor)? = ptr::without_provenance(kind);
            *self.slots.get_mut(cursor + 1)? = val;
            cursor += 2;
        }

        *self.slots.get_mut(cursor)? = ptr::without_provenance(AuxKey::NULL.as_raw());
        *self.slots.get_mut(cursor + 1)? = ptr::null();

        let sp = self.slots.as_ptr().cast::<usize>();

        // SAFETY: `self.slots` holds a valid, terminated ELF frame whose referenced
        // `&'a CStr` and `&'a [u8; 16]` targets remain immutable for `'a`, and pointer-bearing
        // keys (`AT_RANDOM`, `AT_EXECFN`) were validated above.
        Some(unsafe { StackArgs::from_raw_stack(sp) })
    }

    /// Exercises `ProcessArgs::from_raw_stack` with a null stack pointer.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn parse_null() -> ProcessArgs {
        // SAFETY: Null pointer is explicitly handled by `from_raw_stack`.
        unsafe { ProcessArgs::from_raw_stack(ptr::null()) }
    }

    /// Exercises `ProcessArgs::from_raw_stack` with a pointer misaligned by `offset` bytes
    /// (for `1..align_of::<usize>()`). Returns `None` if `offset` is aligned or out of range.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn parse_unaligned(offset: usize) -> Option<ProcessArgs> {
        static ALIGNED_DUMMY: [usize; 2] = [0, 0];

        if offset == 0 || offset >= align_of::<usize>() {
            return None;
        }

        let unaligned = ALIGNED_DUMMY.as_ptr().wrapping_byte_add(offset);

        // SAFETY: Unaligned pointers are explicitly rejected before dereferencing.
        Some(unsafe { ProcessArgs::from_raw_stack(unaligned) })
    }
}
