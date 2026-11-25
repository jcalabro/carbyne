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
    // (`AT_RANDOM`, `AT_EXECFN`, `AT_PHDR`) preserve provenance under strict provenance.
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

/// Lifetimed view over a parsed ELF initial stack frame.
#[derive(Clone, Copy)]
struct StackArgs<'a> {
    argv: &'a [*const u8],
    envp: &'a [*const u8],
    auxv: &'a [RawAuxEntry],
}

impl<'a> StackArgs<'a> {
    #[must_use]
    const fn empty() -> Self {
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
    /// ELF startup frame whose pointer arrays, NUL-terminated strings, and `AT_RANDOM`
    /// buffer (if present and non-null) remain valid and immutable for `'a`.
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

            arg_count += 1;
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

            cursor += 1;
        }

        // SAFETY: `envp` begins immediately past `argv`'s `NULL` terminator.
        let envp_start = unsafe { argv_start.add(cursor + 1) };

        let mut env_count = 0usize;
        loop {
            // SAFETY: ELF `envp` is terminated by a `NULL` slot.
            let slot = unsafe { envp_start.add(env_count) };
            // SAFETY: `slot` lies within `envp` up to its `NULL` terminator.
            let ptr = unsafe { *slot };

            if ptr.is_null() {
                break;
            }

            env_count += 1;
        }

        // SAFETY: `auxv` begins immediately past `envp`'s `NULL` terminator and is `usize`-aligned.
        let auxv_start = unsafe { envp_start.add(env_count + 1) }.cast::<RawAuxEntry>();

        let mut aux_count = 0usize;
        loop {
            // SAFETY: ELF `auxv` is terminated by an `AT_NULL` (`kind == 0`) entry.
            let slot = unsafe { auxv_start.add(aux_count) };
            // SAFETY: `slot` is aligned to `RawAuxEntry` (`2 * sizeof(usize)` with `usize` align).
            let entry = unsafe { ptr::read(slot) };

            if entry.kind == AuxKey::NULL.as_raw() {
                break;
            }

            aux_count += 1;
        }

        // SAFETY: `argv_start..argv_start + arg_count` are validated non-null pointer slots for `'a`.
        let argv = unsafe { slice::from_raw_parts(argv_start, arg_count) };

        // SAFETY: `envp_start..envp_start + env_count` are validated non-null pointer slots for `'a`.
        let envp = unsafe { slice::from_raw_parts(envp_start, env_count) };

        // SAFETY: `auxv_start..auxv_start + aux_count` precede `AT_NULL` and live for `'a`.
        let auxv = unsafe { slice::from_raw_parts(auxv_start, aux_count) };

        Self { argv, envp, auxv }
    }

    #[must_use]
    const fn argc(self) -> usize {
        self.argv.len()
    }

    #[must_use]
    #[allow(unsafe_code)]
    fn arg(self, index: usize) -> Option<&'a [u8]> {
        let ptr = *self.argv.get(index)?;

        // SAFETY: Every pointer in `self.argv` is non-null and points to a NUL-terminated string.
        Some(unsafe { cstr_bytes(ptr) })
    }

    #[must_use]
    fn args(self) -> Args<'a> {
        Args {
            inner: self.argv.iter(),
            _marker: PhantomData,
        }
    }

    #[must_use]
    const fn env_count(self) -> usize {
        self.envp.len()
    }

    #[must_use]
    #[allow(unsafe_code)]
    fn env_entry(self, index: usize) -> Option<EnvEntry<'a>> {
        let ptr = *self.envp.get(index)?;

        // SAFETY: Every pointer in `self.envp` is non-null and points to a NUL-terminated string.
        let raw = unsafe { cstr_bytes(ptr) };

        Some(EnvEntry { raw })
    }

    #[must_use]
    fn envs(self) -> Envs<'a> {
        Envs {
            inner: self.envp.iter(),
            _marker: PhantomData,
        }
    }

    #[must_use]
    fn env(self, key: &[u8]) -> Option<&'a [u8]> {
        if key.is_empty() || key.contains(&b'=') {
            return None;
        }

        for entry in self.envs() {
            if entry.key() == key {
                return entry.value();
            }
        }

        None
    }

    #[must_use]
    fn aux_value(self, key: AuxKey) -> Option<usize> {
        for raw in self.auxv {
            if raw.kind == key.as_raw() {
                return Some(raw.value.addr());
            }
        }

        None
    }

    #[must_use]
    fn aux_entries(self) -> AuxEntries<'a> {
        AuxEntries {
            inner: self.auxv.iter(),
        }
    }

    #[must_use]
    fn page_size(self) -> usize {
        match self.aux_value(AuxKey::PAGESZ) {
            Some(sz) if sz >= 4096 && sz.is_power_of_two() => sz,
            _ => 4096,
        }
    }

    #[must_use]
    fn is_secure(self) -> bool {
        self.aux_value(AuxKey::SECURE).is_some_and(|v| v != 0)
    }

    #[must_use]
    #[allow(unsafe_code)]
    fn random_bytes(self) -> Option<&'a [u8; 16]> {
        for raw in self.auxv {
            if raw.kind == AuxKey::RANDOM.as_raw() {
                if raw.value.is_null() {
                    return None;
                }

                let arr_ptr = raw.value.cast::<[u8; 16]>();

                // SAFETY: Linux `fs/binfmt_elf.c` guarantees `AT_RANDOM` points to 16 initialized
                // bytes on the initial stack frame valid for `'a`.
                return Some(unsafe { &*arr_ptr });
            }
        }

        None
    }

    #[must_use]
    #[allow(unsafe_code)]
    fn executable_path(self) -> Option<&'a [u8]> {
        for raw in self.auxv {
            if raw.kind == AuxKey::EXECFN.as_raw() {
                if raw.value.is_null() {
                    return None;
                }

                // SAFETY: Linux `AT_EXECFN` points to a NUL-terminated pathname string on stack.
                return unsafe { Some(cstr_bytes(raw.value)) };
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
    /// `envp`, `auxv`) whose pointed-to arrays and strings remain valid and immutable for
    /// `'static`.
    #[must_use]
    #[allow(unsafe_code)]
    pub unsafe fn from_raw_stack(initial_sp: *const usize) -> Self {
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
    inner: slice::Iter<'a, *const u8>,
    _marker: PhantomData<&'a [u8]>,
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

    #[allow(unsafe_code)]
    fn next(&mut self) -> Option<Self::Item> {
        let &ptr = self.inner.next()?;

        // SAFETY: Validated non-null NUL-terminated string pointer in `argv`.
        Some(unsafe { cstr_bytes(ptr) })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Args<'_> {
    #[allow(unsafe_code)]
    fn next_back(&mut self) -> Option<Self::Item> {
        let &ptr = self.inner.next_back()?;

        // SAFETY: Validated non-null NUL-terminated string pointer in `argv`.
        Some(unsafe { cstr_bytes(ptr) })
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
        let pos = self.raw.iter().position(|&b| b == b'=')?;

        self.raw.split_at_checked(pos).and_then(|(k, rest)| {
            let (_, v) = rest.split_first()?;
            Some((k, v))
        })
    }
}

/// Iterator over process environment entries.
#[derive(Clone)]
pub struct Envs<'a> {
    inner: slice::Iter<'a, *const u8>,
    _marker: PhantomData<&'a [u8]>,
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

    #[allow(unsafe_code)]
    fn next(&mut self) -> Option<Self::Item> {
        let &ptr = self.inner.next()?;

        // SAFETY: Validated non-null NUL-terminated string pointer in `envp`.
        let raw = unsafe { cstr_bytes(ptr) };

        Some(EnvEntry { raw })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Envs<'_> {
    #[allow(unsafe_code)]
    fn next_back(&mut self) -> Option<Self::Item> {
        let &ptr = self.inner.next_back()?;

        // SAFETY: Validated non-null NUL-terminated string pointer in `envp`.
        let raw = unsafe { cstr_bytes(ptr) };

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

/// Computes the slice preceding the first NUL byte without depending on libc `strlen`.
///
/// # Safety
///
/// `ptr` must be non-null and point to a NUL-terminated sequence of initialized bytes
/// valid for `'a`.
#[allow(unsafe_code)]
const unsafe fn cstr_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    let mut len = 0usize;

    loop {
        // SAFETY: Caller guarantees a NUL byte is reachable within the same allocation.
        let byte_ptr = unsafe { ptr.add(len) };
        // SAFETY: `byte_ptr` points to an initialized byte up to and including the NUL terminator.
        let byte = unsafe { *byte_ptr };

        if byte == 0 {
            break;
        }

        len += 1;
    }

    // SAFETY: `ptr..ptr + len` is initialized, non-null, and lives for `'a`.
    unsafe { slice::from_raw_parts(ptr, len) }
}
