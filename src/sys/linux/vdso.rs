//! Minimal, bounds-checked Linux ELF64 vDSO resolver for `clock_gettime`.
//!
//! Parses the kernel-mapped `AT_SYSINFO_EHDR` shared object without libc or allocation,
//! preserving Strict Provenance by deriving all pointers as offsets from the `ehdr` base
//! and validating every read against mapped `PT_LOAD` file-backed segments.

#[cfg(not(miri))]
use core::mem;
use core::ptr;

#[cfg(not(miri))]
#[repr(C)]
pub(crate) struct Timespec {
    pub(crate) tv_sec: i64,
    pub(crate) tv_nsec: i64,
}

/// Function signature of Linux vDSO `__vdso_clock_gettime` / `__kernel_clock_gettime`.
#[cfg(not(miri))]
pub(crate) type VdsoClockGettime = unsafe extern "C" fn(i32, *mut Timespec) -> i32;

const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_DYN: u16 = 3;

#[cfg(target_arch = "x86_64")]
const EXPECTED_MACHINE: u16 = 62; // EM_X86_64
#[cfg(target_arch = "aarch64")]
const EXPECTED_MACHINE: u16 = 183; // EM_AARCH64

#[cfg(target_arch = "x86_64")]
const TARGET_SYM: &[u8] = b"__vdso_clock_gettime";
#[cfg(target_arch = "aarch64")]
const TARGET_SYM: &[u8] = b"__kernel_clock_gettime";

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;

const DT_NULL: i64 = 0;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_GNU_HASH: i64 = 0x6fff_fef5;

const STT_FUNC: u8 = 2;
const MIN_PAGE_BYTES: usize = 4096;
const MAX_PHNUM: usize = 64;
const MAX_LOAD_SEGS: usize = 8;
const MAX_DYN_ENTRIES: usize = 256;
const MAX_SYMS: usize = 1024;

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

const _: () = {
    assert!(size_of::<Elf64Ehdr>() == 64);
    assert!(size_of::<Elf64Phdr>() == 56);
    assert!(size_of::<Elf64Dyn>() == 16);
    assert!(size_of::<Elf64Sym>() == 24);
};

#[derive(Clone, Copy)]
struct LoadSeg {
    start: usize,
    end: usize,
    flags: u32,
}

struct LoadMap {
    segs: [LoadSeg; MAX_LOAD_SEGS],
    len: usize,
}

impl LoadMap {
    const fn new() -> Self {
        Self {
            segs: [LoadSeg {
                start: 0,
                end: 0,
                flags: 0,
            }; MAX_LOAD_SEGS],
            len: 0,
        }
    }

    fn push(&mut self, start: usize, end: usize, flags: u32) -> bool {
        let Some(slot) = self.segs.get_mut(self.len) else {
            return false;
        };
        *slot = LoadSeg { start, end, flags };
        self.len += 1;
        true
    }

    fn contains_range(&self, off: usize, size: usize) -> bool {
        let Some(end) = off.checked_add(size) else {
            return false;
        };
        let mut i = 0usize;
        while i < self.len {
            if let Some(seg) = self.segs.get(i)
                && off >= seg.start
                && end <= seg.end
            {
                return true;
            }
            i += 1;
        }
        false
    }

    fn contains_exec_offset(&self, off: usize) -> bool {
        #[cfg(target_arch = "aarch64")]
        if !off.is_multiple_of(4) {
            return false;
        }

        let mut i = 0usize;
        while i < self.len {
            if let Some(seg) = self.segs.get(i)
                && (seg.flags & PF_X) != 0
                && off >= seg.start
                && off < seg.end
            {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Reads a `T` at byte offset `off` inside `[base .. base + page_limit)` during bootstrap header scan.
///
/// # Safety
///
/// `[base .. base + page_limit)` must be readable memory belonging to the vDSO ELF header page.
#[allow(unsafe_code)]
unsafe fn read_initial<T: Copy>(base: *const u8, page_limit: usize, off: usize) -> Option<T> {
    let end = off.checked_add(size_of::<T>())?;
    if end > page_limit {
        return None;
    }

    // SAFETY: `off + size_of::<T>() <= page_limit` lies within the initial vDSO page.
    let ptr = unsafe { base.add(off) }.cast::<T>();
    if !ptr.is_aligned() {
        return None;
    }

    // SAFETY: `ptr` is aligned and valid for reads of `T` within the immutable vDSO mapping.
    Some(unsafe { ptr::read(ptr) })
}

/// Reads a `T` at byte offset `off` from `base` if aligned and covered by a `PT_LOAD` segment.
///
/// # Safety
///
/// All segments recorded in `load_map` must be readable offsets from `base`.
#[allow(unsafe_code)]
unsafe fn read_at<T: Copy>(base: *const u8, load_map: &LoadMap, off: usize) -> Option<T> {
    if !load_map.contains_range(off, size_of::<T>()) {
        return None;
    }

    // SAFETY: `[off .. off + size_of::<T>())` lies within a validated `PT_LOAD` segment of `base`.
    let ptr = unsafe { base.add(off) }.cast::<T>();
    if !ptr.is_aligned() {
        return None;
    }

    // SAFETY: `ptr` is aligned and valid for reads of `T` within the immutable vDSO mapping.
    Some(unsafe { ptr::read(ptr) })
}

/// Checks whether the NUL-terminated string at `strtab_off + name_off` equals `TARGET_SYM`.
///
/// # Safety
///
/// All segments recorded in `load_map` must be readable offsets from `base`.
#[allow(unsafe_code)]
unsafe fn sym_name_matches(
    base: *const u8,
    load_map: &LoadMap,
    strtab_off: usize,
    strsz: usize,
    name_off: usize,
) -> bool {
    let needed = TARGET_SYM.len() + 1;
    let Some(end_in_strtab) = name_off.checked_add(needed) else {
        return false;
    };
    if end_in_strtab > strsz {
        return false;
    }

    let Some(start) = strtab_off.checked_add(name_off) else {
        return false;
    };
    if !load_map.contains_range(start, needed) {
        return false;
    }

    let mut i = 0usize;
    while i < TARGET_SYM.len() {
        // SAFETY: `[start .. start + needed)` lies within a validated `PT_LOAD` segment.
        let p = unsafe { base.add(start + i) };
        // SAFETY: `p` is within the readable vDSO mapping.
        let b = unsafe { *p };
        let Some(&expected) = TARGET_SYM.get(i) else {
            return false;
        };
        if b != expected {
            return false;
        }
        i += 1;
    }

    // SAFETY: `start + TARGET_SYM.len() < start + needed` is covered by `load_map`.
    let nul_p = unsafe { base.add(start + TARGET_SYM.len()) };
    // SAFETY: `nul_p` is within the readable vDSO mapping.
    unsafe { *nul_p == 0 }
}

/// Converts a dynamic-tag pointer (`d_val`) to a byte offset from `ehdr`, supporting both
/// unrelocated kernel vDSOs (`base_vaddr`-relative) and pre-relocated `DT_*` entries.
fn dyn_ptr_to_offset(
    d_val: u64,
    base_vaddr: u64,
    ehdr_addr: u64,
    load_map: &LoadMap,
) -> Option<usize> {
    if let Some(rel) = d_val.checked_sub(base_vaddr)
        && let Ok(off) = usize::try_from(rel)
        && load_map.contains_range(off, 1)
    {
        return Some(off);
    }

    if ehdr_addr != base_vaddr
        && let Some(rel) = d_val.checked_sub(ehdr_addr)
        && let Ok(off) = usize::try_from(rel)
        && load_map.contains_range(off, 1)
    {
        return Some(off);
    }

    None
}

const fn sysv_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    let mut i = 0usize;
    while i < name.len() {
        #[allow(clippy::indexing_slicing)]
        let b = name[i];
        h = (h << 4).wrapping_add(b as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
        i += 1;
    }
    h
}

const fn gnu_hash(name: &[u8]) -> u32 {
    let mut h = 5381u32;
    let mut i = 0usize;
    while i < name.len() {
        #[allow(clippy::indexing_slicing)]
        let b = name[i];
        h = h.wrapping_shl(5).wrapping_add(h).wrapping_add(b as u32);
        i += 1;
    }
    h
}

/// Resolves the validated byte offset of the vDSO `clock_gettime` entry point from `ehdr`.
///
/// When `backing_limit` is `Some(len)`, all reads are additionally bounded to `len` bytes from
/// `ehdr` so arbitrary in-memory test/fuzz buffers can be parsed safely under Miri.
///
/// # Safety
///
/// - When `backing_limit` is `Some(len)`, `[ehdr .. ehdr + len)` must be valid for reads.
/// - When `backing_limit` is `None`, if `ehdr` is non-null and 8-byte aligned it must point to
///   an OS-mapped ELF64 vDSO image whose initial 4 KiB page and `PT_LOAD` segments are readable.
#[allow(unsafe_code, clippy::too_many_lines)]
pub(crate) unsafe fn resolve_clock_gettime_offset(
    ehdr: *const u8,
    backing_limit: Option<usize>,
) -> Option<usize> {
    if ehdr.is_null() || !ehdr.addr().is_multiple_of(align_of::<Elf64Ehdr>()) {
        return None;
    }

    let initial_limit = backing_limit.map_or(MIN_PAGE_BYTES, |len| len.min(MIN_PAGE_BYTES));

    // SAFETY: `ehdr` is non-null, aligned, and readable up to `initial_limit`.
    let header = unsafe { read_initial::<Elf64Ehdr>(ehdr, initial_limit, 0) }?;

    if header.e_ident[0] != 0x7f
        || header.e_ident[1] != b'E'
        || header.e_ident[2] != b'L'
        || header.e_ident[3] != b'F'
        || header.e_ident[EI_CLASS] != ELFCLASS64
        || header.e_ident[EI_DATA] != ELFDATA2LSB
        || header.e_type != ET_DYN
        || header.e_machine != EXPECTED_MACHINE
        || usize::from(header.e_phentsize) != size_of::<Elf64Phdr>()
    {
        return None;
    }

    let phnum = usize::from(header.e_phnum);
    if phnum == 0 || phnum > MAX_PHNUM {
        return None;
    }

    let phoff = usize::try_from(header.e_phoff).ok()?;
    let ph_bytes = phnum.checked_mul(size_of::<Elf64Phdr>())?;
    let ph_table_end = phoff.checked_add(ph_bytes)?;
    if ph_table_end > initial_limit {
        return None;
    }

    // Pass 1: find the anchor `PT_LOAD` segment with `p_offset == 0` so `base_vaddr` matches `ehdr`.
    let mut base_vaddr: Option<u64> = None;
    let mut dyn_vaddr: Option<u64> = None;
    let mut dyn_filesz: usize = 0;

    for idx in 0..phnum {
        let off = phoff + idx * size_of::<Elf64Phdr>();
        // SAFETY: `ph_table_end <= initial_limit` lies within the readable header prefix.
        let ph = unsafe { read_initial::<Elf64Phdr>(ehdr, ph_table_end, off) }?;
        if ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_filesz >= size_of::<Elf64Ehdr>() as u64
        {
            if base_vaddr.is_some() {
                return None;
            }
            base_vaddr = Some(ph.p_vaddr);
        } else if ph.p_type == PT_DYNAMIC {
            dyn_vaddr = Some(ph.p_vaddr);
            dyn_filesz = usize::try_from(ph.p_filesz.min(ph.p_memsz)).ok()?;
        }
    }

    let base_vaddr = base_vaddr?;

    // Pass 2: record all `PT_LOAD` segments whose file offset matches their VA offset from `ehdr`.
    let mut load_map = LoadMap::new();
    for idx in 0..phnum {
        let off = phoff + idx * size_of::<Elf64Phdr>();
        // SAFETY: `ph_table_end <= initial_limit` lies within the readable header prefix.
        let ph = unsafe { read_initial::<Elf64Phdr>(ehdr, ph_table_end, off) }?;
        if ph.p_type == PT_LOAD {
            if ph.p_filesz > ph.p_memsz {
                return None;
            }
            let rel = ph.p_vaddr.checked_sub(base_vaddr)?;
            // In an in-memory kernel vDSO mapping, `ehdr + rel` only matches file content when
            // `rel == p_offset` (no unshifted file-to-VA skew).
            if rel != ph.p_offset {
                return None;
            }
            let start = usize::try_from(rel).ok()?;
            let len = usize::try_from(ph.p_filesz).ok()?;
            let end = start.checked_add(len)?;
            if backing_limit.is_some_and(|cap| end > cap) {
                return None;
            }
            if !load_map.push(start, end, ph.p_flags) {
                return None;
            }
        }
    }

    if !load_map.contains_range(0, ph_table_end) {
        return None;
    }

    let dyn_off = usize::try_from(dyn_vaddr?.checked_sub(base_vaddr)?).ok()?;
    if !load_map.contains_range(dyn_off, dyn_filesz) {
        return None;
    }
    let dyn_count = (dyn_filesz / size_of::<Elf64Dyn>()).min(MAX_DYN_ENTRIES);
    let ehdr_addr = ehdr.addr() as u64;

    let mut strtab_off: Option<usize> = None;
    let mut symtab_off: Option<usize> = None;
    let mut strsz: Option<usize> = None;
    let mut syment: Option<usize> = None;
    let mut hash_off: Option<usize> = None;
    let mut gnu_hash_off: Option<usize> = None;

    for idx in 0..dyn_count {
        let off = dyn_off.checked_add(idx.checked_mul(size_of::<Elf64Dyn>())?)?;
        // SAFETY: `[dyn_off .. dyn_off + dyn_filesz)` is verified inside `load_map`.
        let dyn_entry = unsafe { read_at::<Elf64Dyn>(ehdr, &load_map, off) }?;

        match dyn_entry.d_tag {
            DT_NULL => break,
            DT_STRTAB => {
                strtab_off = dyn_ptr_to_offset(dyn_entry.d_val, base_vaddr, ehdr_addr, &load_map);
            }
            DT_SYMTAB => {
                symtab_off = dyn_ptr_to_offset(dyn_entry.d_val, base_vaddr, ehdr_addr, &load_map);
            }
            DT_STRSZ => strsz = usize::try_from(dyn_entry.d_val).ok(),
            DT_SYMENT => syment = usize::try_from(dyn_entry.d_val).ok(),
            DT_HASH => {
                hash_off = dyn_ptr_to_offset(dyn_entry.d_val, base_vaddr, ehdr_addr, &load_map);
            }
            DT_GNU_HASH => {
                gnu_hash_off = dyn_ptr_to_offset(dyn_entry.d_val, base_vaddr, ehdr_addr, &load_map);
            }
            _ => {}
        }
    }

    let strtab_off = strtab_off?;
    let symtab_off = symtab_off?;
    let strsz = strsz?;
    if !load_map.contains_range(strtab_off, strsz) {
        return None;
    }
    if syment.is_some_and(|s| s != size_of::<Elf64Sym>()) {
        return None;
    }

    // Prefer SysV `DT_HASH`; fall back to `DT_GNU_HASH` (also if `DT_HASH` misses or fails).
    let matched_sym = hash_off
        .and_then(|h_off| {
            // SAFETY: Every read inside `lookup_sysv` is checked against `load_map`.
            unsafe { lookup_sysv(ehdr, &load_map, symtab_off, strtab_off, strsz, h_off) }
        })
        .or_else(|| {
            gnu_hash_off.and_then(|gh_off| {
                // SAFETY: Every read inside `lookup_gnu` is checked against `load_map`.
                unsafe { lookup_gnu(ehdr, &load_map, symtab_off, strtab_off, strsz, gh_off) }
            })
        })?;

    if matched_sym.st_shndx == 0 || (matched_sym.st_info & 0x0f) != STT_FUNC {
        return None;
    }

    let fn_off = usize::try_from(matched_sym.st_value.checked_sub(base_vaddr)?).ok()?;
    if !load_map.contains_exec_offset(fn_off) {
        return None;
    }

    Some(fn_off)
}

/// Resolves the Linux vDSO `clock_gettime` entry point from `AT_SYSINFO_EHDR`.
///
/// # Safety
///
/// If non-null, `ehdr` must be the kernel-supplied `AT_SYSINFO_EHDR` base pointer for this
/// process, pointing to a valid read-only/executable vDSO mapping for `'static`.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) unsafe fn resolve_clock_gettime(ehdr: *const u8) -> Option<VdsoClockGettime> {
    // SAFETY: `ehdr` is the kernel-supplied `'static` vDSO mapping.
    let fn_off = unsafe { resolve_clock_gettime_offset(ehdr, None) }?;

    // SAFETY: `fn_off` lies within a validated `PF_X` `PT_LOAD` segment of `ehdr`.
    let fn_ptr = unsafe { ehdr.add(fn_off) };

    // SAFETY: `fn_ptr` is the validated kernel vDSO entry point for `clock_gettime` with
    // `extern "C" fn(i32, *mut Timespec) -> i32` ABI.
    Some(unsafe { mem::transmute::<*const u8, VdsoClockGettime>(fn_ptr) })
}

#[allow(unsafe_code)]
unsafe fn lookup_sysv(
    base: *const u8,
    load_map: &LoadMap,
    symtab_off: usize,
    strtab_off: usize,
    strsz: usize,
    hash_off: usize,
) -> Option<Elf64Sym> {
    // SAFETY: Checked against `load_map`.
    let nbucket = usize::try_from(unsafe { read_at::<u32>(base, load_map, hash_off) }?).ok()?;
    // SAFETY: Checked against `load_map`.
    let nchain =
        usize::try_from(unsafe { read_at::<u32>(base, load_map, hash_off.checked_add(4)?) }?)
            .ok()?;

    if nbucket == 0 || nchain == 0 || nchain > MAX_SYMS {
        return None;
    }

    let buckets_off = hash_off.checked_add(8)?;
    let chains_off = buckets_off.checked_add(nbucket.checked_mul(4)?)?;

    let h = usize::try_from(sysv_hash(TARGET_SYM)).ok()?;
    let bucket_idx = h % nbucket;
    let entry_off = buckets_off.checked_add(bucket_idx.checked_mul(4)?)?;

    // SAFETY: Checked against `load_map`.
    let mut sym_idx =
        usize::try_from(unsafe { read_at::<u32>(base, load_map, entry_off) }?).ok()?;

    let mut steps = 0usize;
    while sym_idx != 0 && sym_idx < nchain && steps < nchain {
        let sym_off = symtab_off.checked_add(sym_idx.checked_mul(size_of::<Elf64Sym>())?)?;
        // SAFETY: Checked against `load_map`.
        let sym = unsafe { read_at::<Elf64Sym>(base, load_map, sym_off) }?;
        let name_off = usize::try_from(sym.st_name).ok()?;

        // SAFETY: Checked against `load_map` and `strsz`.
        if unsafe { sym_name_matches(base, load_map, strtab_off, strsz, name_off) } {
            return Some(sym);
        }

        let next_off = chains_off.checked_add(sym_idx.checked_mul(4)?)?;
        // SAFETY: Checked against `load_map`.
        sym_idx = usize::try_from(unsafe { read_at::<u32>(base, load_map, next_off) }?).ok()?;
        steps += 1;
    }

    None
}

#[allow(unsafe_code)]
unsafe fn lookup_gnu(
    base: *const u8,
    load_map: &LoadMap,
    symtab_off: usize,
    strtab_off: usize,
    strsz: usize,
    gnu_hash_off: usize,
) -> Option<Elf64Sym> {
    // SAFETY: Checked against `load_map`.
    let nbuckets =
        usize::try_from(unsafe { read_at::<u32>(base, load_map, gnu_hash_off) }?).ok()?;
    // SAFETY: Checked against `load_map`.
    let symoffset =
        usize::try_from(unsafe { read_at::<u32>(base, load_map, gnu_hash_off.checked_add(4)?) }?)
            .ok()?;
    // SAFETY: Checked against `load_map`.
    let bloom_size =
        usize::try_from(unsafe { read_at::<u32>(base, load_map, gnu_hash_off.checked_add(8)?) }?)
            .ok()?;

    if nbuckets == 0 || bloom_size == 0 {
        return None;
    }

    let bloom_off = gnu_hash_off.checked_add(16)?;
    let buckets_off = bloom_off.checked_add(bloom_size.checked_mul(8)?)?;
    let chains_off = buckets_off.checked_add(nbuckets.checked_mul(4)?)?;

    let h = gnu_hash(TARGET_SYM);
    let bucket_idx = usize::try_from(h).ok()? % nbuckets;
    let entry_off = buckets_off.checked_add(bucket_idx.checked_mul(4)?)?;

    // SAFETY: Checked against `load_map`.
    let mut sym_idx =
        usize::try_from(unsafe { read_at::<u32>(base, load_map, entry_off) }?).ok()?;
    if sym_idx < symoffset {
        return None;
    }

    let mut steps = 0usize;
    while steps < MAX_SYMS {
        let cur_chain_off =
            chains_off.checked_add(sym_idx.checked_sub(symoffset)?.checked_mul(4)?)?;
        // SAFETY: Checked against `load_map`.
        let chain_val = unsafe { read_at::<u32>(base, load_map, cur_chain_off) }?;

        if (chain_val | 1) == (h | 1) {
            let sym_off = symtab_off.checked_add(sym_idx.checked_mul(size_of::<Elf64Sym>())?)?;
            // SAFETY: Checked against `load_map`.
            let sym = unsafe { read_at::<Elf64Sym>(base, load_map, sym_off) }?;
            let name_off = usize::try_from(sym.st_name).ok()?;

            // SAFETY: Checked against `load_map` and `strsz`.
            if unsafe { sym_name_matches(base, load_map, strtab_off, strsz, name_off) } {
                return Some(sym);
            }
        }

        if (chain_val & 1) != 0 {
            break;
        }

        sym_idx = sym_idx.checked_add(1)?;
        steps += 1;
    }

    None
}
