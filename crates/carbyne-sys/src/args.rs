#[cfg(target_os = "linux")]
use core::ffi::CStr;
use core::fmt;
use core::iter::FusedIterator;
use core::marker::PhantomData;
#[cfg(target_os = "linux")]
use core::ptr;
use core::slice;

/// Validated non-null pointer to a NUL-terminated byte string valid for `'a`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub(crate) struct StackCStr<'a> {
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

/// Key identifying an entry in the Linux ELF auxiliary vector (`auxv`).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuxKey(usize);

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct RawAuxEntry {
    kind: usize,
    // Stored as a raw pointer rather than `usize` so pointer-valued entries
    // (`AT_RANDOM`, `AT_EXECFN`, `AT_PHDR`, `AT_SYSINFO_EHDR`) preserve provenance.
    value: *const u8,
}

/// A single `(key, value)` pair from the Linux ELF auxiliary vector (`auxv`).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuxEntry {
    kind: AuxKey,
    value: usize,
}

#[cfg(target_os = "linux")]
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

/// Platform-neutral process startup metadata captured once at entry without heap allocation.
///
/// Platform-specific startup vectors live in extension modules:
/// - Linux ELF auxiliary vector: `carbyne_sys::os::linux::auxv`
/// - Darwin `dyld` `apple[]` string vector: `carbyne_sys::os::darwin::apple_strings`
#[derive(Clone, Copy)]
pub struct StartInfo {
    page_size: usize,
    executable_path: Option<&'static [u8]>,
    startup_random: Option<&'static [u8; 16]>,
    is_secure: bool,
    #[cfg(target_os = "linux")]
    auxv: &'static [RawAuxEntry],
    #[cfg(target_vendor = "apple")]
    apple: &'static [StackCStr<'static>],
}

// SAFETY: `StartInfo` references immutable OS startup data mapped for `'static`.
#[allow(unsafe_code)]
unsafe impl Send for StartInfo {}

// SAFETY: `StartInfo` exposes only shared immutable slices and scalar metadata.
#[allow(unsafe_code)]
unsafe impl Sync for StartInfo {}

impl fmt::Debug for StartInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartInfo")
            .field("page_size", &self.page_size)
            .field("has_executable_path", &self.executable_path.is_some())
            .field("has_startup_random", &self.startup_random.is_some())
            .field("is_secure", &self.is_secure)
            .finish_non_exhaustive()
    }
}

impl StartInfo {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            page_size: 4096,
            executable_path: None,
            startup_random: None,
            is_secure: false,
            #[cfg(target_os = "linux")]
            auxv: &[],
            #[cfg(target_vendor = "apple")]
            apple: &[],
        }
    }

    #[must_use]
    #[inline]
    pub const fn page_size(self) -> usize {
        self.page_size
    }

    #[must_use]
    #[inline]
    pub const fn executable_path(self) -> Option<&'static [u8]> {
        self.executable_path
    }

    #[must_use]
    #[inline]
    pub const fn startup_random(self) -> Option<&'static [u8; 16]> {
        self.startup_random
    }

    #[must_use]
    #[inline]
    pub const fn is_secure(self) -> bool {
        self.is_secure
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub(crate) fn aux_value(self, key: AuxKey) -> Option<usize> {
        for raw in self.auxv {
            if raw.kind == key.as_raw() {
                return Some(raw.value.addr());
            }
        }

        None
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub(crate) fn aux_ptr(self, key: AuxKey) -> Option<*const u8> {
        for raw in self.auxv {
            if raw.kind == key.as_raw() {
                return Some(raw.value);
            }
        }

        None
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    #[inline]
    pub(crate) fn aux_entries(self) -> AuxEntries<'static> {
        AuxEntries {
            inner: self.auxv.iter(),
        }
    }

    #[cfg(target_vendor = "apple")]
    #[must_use]
    #[inline]
    pub(crate) fn darwin_apple_strings(self) -> AppleStrings<'static> {
        AppleStrings {
            inner: self.apple.iter(),
        }
    }
}

/// Portable command-line arguments `(argc, argv, envp)` paired with [`StartInfo`].
#[derive(Clone, Copy)]
pub struct ProcessArgs {
    argv: &'static [StackCStr<'static>],
    envp: &'static [StackCStr<'static>],
    start: StartInfo,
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
            .field("page_size", &self.start.page_size())
            .finish_non_exhaustive()
    }
}

impl ProcessArgs {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            argv: &[],
            envp: &[],
            start: StartInfo::empty(),
        }
    }

    /// Constructs `ProcessArgs` from the raw initial stack pointer provided to Linux `_start`.
    ///
    /// # Safety
    ///
    /// `initial_sp` must be null, unaligned (in which case an empty `ProcessArgs` is
    /// returned), or point to a valid OS ELF initial process stack frame (`argc`, `argv`,
    /// `envp`, `auxv`) whose pointed-to arrays, strings, `AT_RANDOM` buffer, and `AT_EXECFN`
    /// string remain valid and immutable for `'static`.
    #[cfg(target_os = "linux")]
    #[must_use]
    #[allow(unsafe_code)]
    pub(crate) unsafe fn from_raw_stack(initial_sp: *const usize) -> Self {
        // SAFETY: Caller upholds `'static` validity of the OS initial stack frame.
        let parsed = unsafe { StackArgs::from_raw_stack(initial_sp) };
        Self {
            argv: parsed.argv,
            envp: parsed.envp,
            start: StartInfo {
                page_size: parsed.page_size(),
                executable_path: parsed.executable_path(),
                startup_random: parsed.startup_random(),
                is_secure: parsed.is_secure(),
                auxv: parsed.auxv,
            },
        }
    }

    /// Constructs `ProcessArgs` from Darwin's C `main(argc, argv, envp, apple)` startup state.
    ///
    /// # Safety
    ///
    /// `argv`, `envp`, and `apple` must be null or valid NULL-terminated pointer arrays of
    /// NUL-terminated byte strings valid and immutable for `'static`.
    #[cfg(all(
        target_vendor = "apple",
        not(test),
        not(miri),
        not(feature = "hosted"),
        not(all(target_os = "ios", not(target_abi = "sim")))
    ))]
    #[must_use]
    #[allow(unsafe_code)]
    pub(crate) unsafe fn from_darwin_main(
        arg_count: i32,
        argv: *const *const u8,
        envp: *const *const u8,
        apple: *const *const u8,
        page_size: usize,
        startup_random: Option<&'static [u8; 16]>,
    ) -> Self {
        let argv_slice: &'static [StackCStr<'static>] = if argv.is_null() {
            &[]
        } else {
            let claimed = usize::try_from(arg_count).unwrap_or(0);
            // SAFETY: `dyld` passes a NULL-terminated `argv` array valid for `'static`.
            let scanned = unsafe { scan_null_terminated(argv) };
            let count = scanned.min(claimed);
            // SAFETY: `StackCStr<'static>` is `#[repr(transparent)]` over `*const u8`.
            unsafe { slice::from_raw_parts(argv.cast::<StackCStr<'static>>(), count) }
        };

        let envp_slice: &'static [StackCStr<'static>] = if envp.is_null() {
            &[]
        } else {
            // SAFETY: `dyld` passes a NULL-terminated `envp` array valid for `'static`.
            let count = unsafe { scan_null_terminated(envp) };
            // SAFETY: `StackCStr<'static>` is `#[repr(transparent)]` over `*const u8`.
            unsafe { slice::from_raw_parts(envp.cast::<StackCStr<'static>>(), count) }
        };

        let apple_slice: &'static [StackCStr<'static>] = if apple.is_null() {
            &[]
        } else {
            // SAFETY: `dyld` passes a NULL-terminated `apple` pointer array valid for `'static`.
            let count = unsafe { scan_null_terminated(apple) };
            // SAFETY: `StackCStr<'static>` is `#[repr(transparent)]` over `*const u8`.
            unsafe { slice::from_raw_parts(apple.cast::<StackCStr<'static>>(), count) }
        };

        let executable_path = apple_slice.first().map(|entry| {
            let bytes = entry.as_bytes();
            bytes.strip_prefix(b"executable_path=").unwrap_or(bytes)
        });

        let normalized_page = if page_size >= 4096 && page_size.is_power_of_two() {
            page_size
        } else {
            16_384
        };

        Self {
            argv: argv_slice,
            envp: envp_slice,
            start: StartInfo {
                page_size: normalized_page,
                executable_path,
                startup_random,
                is_secure: false,
                apple: apple_slice,
            },
        }
    }

    #[must_use]
    #[inline]
    pub const fn start_info(self) -> StartInfo {
        self.start
    }

    #[must_use]
    #[inline]
    pub const fn argc(self) -> usize {
        self.argv.len()
    }

    #[must_use]
    pub fn arg(self, index: usize) -> Option<&'static [u8]> {
        self.argv.get(index).copied().map(StackCStr::as_bytes)
    }

    #[must_use]
    pub fn args(self) -> Args<'static> {
        Args {
            inner: self.argv.iter(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn env_count(self) -> usize {
        self.envp.len()
    }

    #[must_use]
    pub fn env_entry(self, index: usize) -> Option<EnvEntry<'static>> {
        let raw = self.envp.get(index).copied()?.as_bytes();
        Some(EnvEntry { raw })
    }

    #[must_use]
    pub fn envs(self) -> Envs<'static> {
        Envs {
            inner: self.envp.iter(),
        }
    }

    #[must_use]
    pub fn env(self, key: &[u8]) -> Option<&'static [u8]> {
        if key.is_empty()
            || crate::mem::find_byte(key, b'=').is_some()
            || crate::mem::find_byte(key, 0).is_some()
        {
            return None;
        }

        for entry in self.envs() {
            if let Some(rest) = entry.as_bytes().strip_prefix(key)
                && let Some(val) = rest.strip_prefix(b"=")
            {
                return Some(val);
            }
        }

        None
    }

    #[must_use]
    #[inline]
    pub const fn page_size(self) -> usize {
        self.start.page_size()
    }

    #[must_use]
    #[inline]
    pub const fn is_secure(self) -> bool {
        self.start.is_secure()
    }

    #[must_use]
    #[inline]
    pub const fn startup_random(self) -> Option<&'static [u8; 16]> {
        self.start.startup_random()
    }

    #[must_use]
    #[inline]
    pub const fn executable_path(self) -> Option<&'static [u8]> {
        self.start.executable_path()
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
    /// `raw` as an entry, such as `KEY=value`.
    #[must_use]
    pub const fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }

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

/// Iterator over Darwin `dyld` `apple[]` startup strings (excluding trailing NUL).
#[cfg(target_vendor = "apple")]
#[derive(Clone)]
pub struct AppleStrings<'a> {
    inner: slice::Iter<'a, StackCStr<'a>>,
}

#[cfg(target_vendor = "apple")]
impl fmt::Debug for AppleStrings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleStrings")
            .field("remaining", &self.inner.len())
            .finish()
    }
}

#[cfg(target_vendor = "apple")]
impl<'a> Iterator for AppleStrings<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().copied().map(StackCStr::as_bytes)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

#[cfg(target_vendor = "apple")]
impl DoubleEndedIterator for AppleStrings<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().copied().map(StackCStr::as_bytes)
    }
}

#[cfg(target_vendor = "apple")]
impl ExactSizeIterator for AppleStrings<'_> {}

#[cfg(target_vendor = "apple")]
impl FusedIterator for AppleStrings<'_> {}

/// Iterator over entries in the Linux ELF auxiliary vector (`auxv`).
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct AuxEntries<'a> {
    inner: slice::Iter<'a, RawAuxEntry>,
}

#[cfg(target_os = "linux")]
impl fmt::Debug for AuxEntries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuxEntries")
            .field("remaining", &self.inner.len())
            .finish()
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
impl DoubleEndedIterator for AuxEntries<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        let raw = self.inner.next_back()?;

        Some(AuxEntry {
            kind: AuxKey::from_raw(raw.kind),
            value: raw.value.addr(),
        })
    }
}

#[cfg(target_os = "linux")]
impl ExactSizeIterator for AuxEntries<'_> {}

#[cfg(target_os = "linux")]
impl FusedIterator for AuxEntries<'_> {}

/// Lifetimed view over a parsed Linux ELF initial stack frame.
#[cfg(target_os = "linux")]
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct StackArgs<'a> {
    argv: &'a [StackCStr<'a>],
    envp: &'a [StackCStr<'a>],
    auxv: &'a [RawAuxEntry],
}

#[cfg(target_os = "linux")]
impl fmt::Debug for StackArgs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StackArgs")
            .field("argc", &self.argc())
            .field("env_count", &self.env_count())
            .field("page_size", &self.page_size())
            .finish()
    }
}

#[cfg(target_os = "linux")]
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

        // SAFETY: ELF `argv` is terminated by a `NULL` slot.
        let cursor = unsafe { scan_null_terminated(argv_start) };
        let arg_count = cursor.min(raw_argc);

        // SAFETY: `envp` begins immediately past `argv`'s `NULL` terminator.
        let envp_start = unsafe { argv_start.add(cursor.wrapping_add(1)) };

        // SAFETY: ELF `envp` is terminated by a `NULL` slot.
        let env_count = unsafe { scan_null_terminated(envp_start) };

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
    pub fn env(self, key: &[u8]) -> Option<&'a [u8]> {
        if key.is_empty()
            || crate::mem::find_byte(key, b'=').is_some()
            || crate::mem::find_byte(key, 0).is_some()
        {
            return None;
        }

        for entry in self.envs() {
            if let Some(rest) = entry.as_bytes().strip_prefix(key)
                && let Some(val) = rest.strip_prefix(b"=")
            {
                return Some(val);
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
    pub fn startup_random(self) -> Option<&'a [u8; 16]> {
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

/// Counts non-null pointer slots preceding the `NULL` terminator at `start`.
///
/// # Safety
///
/// `start` must be an aligned pointer to a `NULL`-terminated array of `*const u8`.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[inline]
#[allow(unsafe_code, dead_code)]
const unsafe fn scan_null_terminated(start: *const *const u8) -> usize {
    let mut count = 0usize;
    loop {
        // SAFETY: Caller guarantees a `NULL` terminator lies within the array.
        let slot = unsafe { start.add(count) };
        // SAFETY: `slot` is an aligned readable pointer slot.
        let ptr = unsafe { *slot };
        if ptr.is_null() {
            return count;
        }

        count = count.wrapping_add(1);
    }
}

/// Computes the slice preceding the first NUL byte using `carbyne::mem::c_string_len`.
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

/// Safe auxiliary vector entry for building synthetic Linux ELF startup frames in tests.
#[cfg(target_os = "linux")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticAux<'a> {
    Int(AuxKey, usize),
    Random(&'a [u8; 16]),
    ExecFn(&'a CStr),
}

/// Safe stack-allocated buffer for constructing and parsing synthetic Linux ELF startup frames.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub struct SyntheticStackFrame<const N: usize> {
    slots: [*const u8; N],
}

#[cfg(target_os = "linux")]
impl<const N: usize> fmt::Debug for SyntheticStackFrame<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyntheticStackFrame")
            .field("capacity", &N)
            .finish()
    }
}

#[cfg(target_os = "linux")]
impl<const N: usize> Default for SyntheticStackFrame<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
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
