//! Minimal, bounds-checked Linux ELF64 vDSO resolver for `clock_gettime`.
//!
//! Parses the kernel-mapped `AT_SYSINFO_EHDR` shared object without libc or allocation,
//! preserving Strict Provenance by deriving all pointers as offsets from the `ehdr` base
//! and validating every read against mapped `PT_LOAD` file-backed segments.

#[cfg(not(miri))]
use core::mem;
use core::slice;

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

const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const ELF64_DYN_SIZE: usize = 16;
const ELF64_SYM_SIZE: usize = 24;

#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_phoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
}

#[derive(Clone, Copy)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_shndx: u16,
    st_value: u64,
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let chunk: &[u8; 2] = bytes.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(*chunk))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let chunk: &[u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(*chunk))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let chunk: &[u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(*chunk))
}

#[inline]
fn read_i64_le(bytes: &[u8], off: usize) -> Option<i64> {
    let chunk: &[u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(i64::from_le_bytes(*chunk))
}

fn parse_ehdr(bytes: &[u8]) -> Option<Elf64Ehdr> {
    let hdr = bytes.get(..ELF64_EHDR_SIZE)?;
    let e_ident: [u8; 16] = hdr.get(..16)?.try_into().ok()?;
    Some(Elf64Ehdr {
        e_ident,
        e_type: read_u16_le(hdr, 16)?,
        e_machine: read_u16_le(hdr, 18)?,
        e_phoff: read_u64_le(hdr, 32)?,
        e_phentsize: read_u16_le(hdr, 54)?,
        e_phnum: read_u16_le(hdr, 56)?,
    })
}

fn parse_phdr(bytes: &[u8], off: usize) -> Option<Elf64Phdr> {
    if !off.is_multiple_of(8) {
        return None;
    }

    let slice = bytes.get(off..off.checked_add(ELF64_PHDR_SIZE)?)?;
    Some(Elf64Phdr {
        p_type: read_u32_le(slice, 0)?,
        p_flags: read_u32_le(slice, 4)?,
        p_offset: read_u64_le(slice, 8)?,
        p_vaddr: read_u64_le(slice, 16)?,
        p_filesz: read_u64_le(slice, 32)?,
        p_memsz: read_u64_le(slice, 40)?,
    })
}

#[derive(Clone, Copy)]
struct LoadSeg<'a> {
    start: usize,
    end: usize,
    flags: u32,
    data: &'a [u8],
}

struct LoadMap<'a> {
    segs: [LoadSeg<'a>; MAX_LOAD_SEGS],
    len: usize,
}

impl<'a> LoadMap<'a> {
    const fn new() -> Self {
        Self {
            segs: [LoadSeg {
                start: 0,
                end: 0,
                flags: 0,
                data: &[],
            }; MAX_LOAD_SEGS],
            len: 0,
        }
    }

    fn push(&mut self, start: usize, end: usize, flags: u32, data: &'a [u8]) -> bool {
        let Some(slot) = self.segs.get_mut(self.len) else {
            return false;
        };

        *slot = LoadSeg {
            start,
            end,
            flags,
            data,
        };

        self.len += 1;
        true
    }

    fn slice_at(&self, off: usize, size: usize) -> Option<&'a [u8]> {
        let end = off.checked_add(size)?;
        let mut i = 0usize;
        while i < self.len {
            if let Some(seg) = self.segs.get(i)
                && off >= seg.start
                && end <= seg.end
            {
                let rel = off - seg.start;
                return seg.data.get(rel..rel.checked_add(size)?);
            }

            i += 1;
        }

        None
    }

    fn contains_range(&self, off: usize, size: usize) -> bool {
        self.slice_at(off, size).is_some()
    }

    fn read_u32(&self, off: usize) -> Option<u32> {
        if !off.is_multiple_of(4) {
            return None;
        }

        let s = self.slice_at(off, 4)?;
        read_u32_le(s, 0)
    }

    fn read_dyn(&self, off: usize) -> Option<Elf64Dyn> {
        if !off.is_multiple_of(8) {
            return None;
        }

        let s = self.slice_at(off, ELF64_DYN_SIZE)?;
        Some(Elf64Dyn {
            d_tag: read_i64_le(s, 0)?,
            d_val: read_u64_le(s, 8)?,
        })
    }

    fn read_sym(&self, off: usize) -> Option<Elf64Sym> {
        if !off.is_multiple_of(8) {
            return None;
        }

        let s = self.slice_at(off, ELF64_SYM_SIZE)?;
        Some(Elf64Sym {
            st_name: read_u32_le(s, 0)?,
            st_info: *s.get(4)?,
            st_shndx: read_u16_le(s, 6)?,
            st_value: read_u64_le(s, 8)?,
        })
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

/// Checks whether the NUL-terminated string at `strtab_off + name_off` equals `TARGET_SYM`.
fn sym_name_matches(
    load_map: &LoadMap<'_>,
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

    let Some(bytes) = load_map.slice_at(start, needed) else {
        return false;
    };

    let Some((prefix, nul)) = bytes.split_at_checked(TARGET_SYM.len()) else {
        return false;
    };

    prefix == TARGET_SYM && nul == [0]
}

/// Converts a dynamic-tag pointer (`d_val`) to a byte offset from `ehdr`, supporting both
/// unrelocated kernel vDSOs (`base_vaddr`-relative) and pre-relocated `DT_*` entries.
fn dyn_ptr_to_offset(
    d_val: u64,
    base_vaddr: u64,
    ehdr_addr: u64,
    load_map: &LoadMap<'_>,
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

/// Validates and parses the header + program headers from `initial_page`, invokes `map_seg` to
/// materialize each validated `PT_LOAD` slice, and resolves `TARGET_SYM`'s executable offset.
#[allow(clippy::too_many_lines)]
fn resolve_clock_gettime_offset_with<'a, F>(
    initial_page: &'a [u8],
    ehdr_addr: u64,
    mut map_seg: F,
) -> Option<usize>
where
    F: FnMut(usize, usize) -> Option<&'a [u8]>,
{
    let header = parse_ehdr(initial_page)?;

    if header.e_ident[0] != 0x7f
        || header.e_ident[1] != b'E'
        || header.e_ident[2] != b'L'
        || header.e_ident[3] != b'F'
        || header.e_ident[EI_CLASS] != ELFCLASS64
        || header.e_ident[EI_DATA] != ELFDATA2LSB
        || header.e_type != ET_DYN
        || header.e_machine != EXPECTED_MACHINE
        || usize::from(header.e_phentsize) != ELF64_PHDR_SIZE
    {
        return None;
    }

    let phnum = usize::from(header.e_phnum);
    if phnum == 0 || phnum > MAX_PHNUM {
        return None;
    }

    let phoff = usize::try_from(header.e_phoff).ok()?;
    let ph_bytes = phnum.checked_mul(ELF64_PHDR_SIZE)?;
    let ph_table_end = phoff.checked_add(ph_bytes)?;
    if ph_table_end > initial_page.len() {
        return None;
    }

    // Pass 1: find the anchor `PT_LOAD` segment with `p_offset == 0` so `base_vaddr` matches `ehdr`.
    let mut base_vaddr: Option<u64> = None;
    let mut dyn_vaddr: Option<u64> = None;
    let mut dyn_filesz: usize = 0;

    for idx in 0..phnum {
        let off = phoff + idx * ELF64_PHDR_SIZE;
        let ph = parse_phdr(initial_page, off)?;
        if ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_filesz >= ELF64_EHDR_SIZE as u64 {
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
        let off = phoff + idx * ELF64_PHDR_SIZE;
        let ph = parse_phdr(initial_page, off)?;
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
            let data = map_seg(start, len)?;
            if !load_map.push(start, end, ph.p_flags, data) {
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

    let dyn_count = (dyn_filesz / ELF64_DYN_SIZE).min(MAX_DYN_ENTRIES);

    let mut strtab_off: Option<usize> = None;
    let mut symtab_off: Option<usize> = None;
    let mut strsz: Option<usize> = None;
    let mut syment: Option<usize> = None;
    let mut hash_off: Option<usize> = None;
    let mut gnu_hash_off: Option<usize> = None;

    for idx in 0..dyn_count {
        let off = dyn_off.checked_add(idx.checked_mul(ELF64_DYN_SIZE)?)?;
        let dyn_entry = load_map.read_dyn(off)?;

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

    if syment.is_some_and(|s| s != ELF64_SYM_SIZE) {
        return None;
    }

    // Prefer SysV `DT_HASH`; fall back to `DT_GNU_HASH` (also if `DT_HASH` misses or fails).
    let matched_sym = hash_off
        .and_then(|h_off| lookup_sysv(&load_map, symtab_off, strtab_off, strsz, h_off))
        .or_else(|| {
            gnu_hash_off
                .and_then(|gh_off| lookup_gnu(&load_map, symtab_off, strtab_off, strsz, gh_off))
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

/// Safe slice-based vDSO ELF64 resolver for fuzz/Miri probing.
pub(crate) fn resolve_clock_gettime_offset_from_slice(image: &[u8]) -> Option<usize> {
    if !image.as_ptr().addr().is_multiple_of(8) {
        return None;
    }

    let initial_limit = image.len().min(MIN_PAGE_BYTES);
    let initial_page = image.get(..initial_limit)?;
    let ehdr_addr = image.as_ptr().addr() as u64;
    resolve_clock_gettime_offset_with(initial_page, ehdr_addr, |start, len| {
        image.get(start..start.checked_add(len)?)
    })
}

/// Resolves the validated byte offset of the vDSO `clock_gettime` entry point from `ehdr`.
///
/// # Safety
///
/// If `ehdr` is non-null and 8-byte aligned, it must point to an OS-mapped ELF64 vDSO image whose
/// initial 4 KiB page and `PT_LOAD` segments are readable and immutable.
#[allow(unsafe_code)]
pub(crate) unsafe fn resolve_clock_gettime_offset(ehdr: *const u8) -> Option<usize> {
    if ehdr.is_null() || !ehdr.addr().is_multiple_of(8) {
        return None;
    }

    // SAFETY: Caller guarantees the initial 4 KiB vDSO header page at `ehdr` is readable.
    let initial_page = unsafe { slice::from_raw_parts(ehdr, MIN_PAGE_BYTES) };
    let ehdr_addr = ehdr.addr() as u64;

    resolve_clock_gettime_offset_with(initial_page, ehdr_addr, |start, len| {
        // SAFETY: Validated `PT_LOAD` segment offset inside the kernel vDSO mapping.
        let seg_ptr = unsafe { ehdr.add(start) };
        // SAFETY: Validated `PT_LOAD` file-backed byte range inside the immutable vDSO mapping.
        Some(unsafe { slice::from_raw_parts(seg_ptr, len) })
    })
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
    let fn_off = unsafe { resolve_clock_gettime_offset(ehdr) }?;

    // SAFETY: `fn_off` lies within a validated `PF_X` `PT_LOAD` segment of `ehdr`.
    let fn_ptr = unsafe { ehdr.add(fn_off) };

    // SAFETY: `fn_ptr` is the validated kernel vDSO entry point for `clock_gettime` with
    // `extern "C" fn(i32, *mut Timespec) -> i32` ABI.
    Some(unsafe { mem::transmute::<*const u8, VdsoClockGettime>(fn_ptr) })
}

fn lookup_sysv(
    load_map: &LoadMap<'_>,
    symtab_off: usize,
    strtab_off: usize,
    strsz: usize,
    hash_off: usize,
) -> Option<Elf64Sym> {
    let nbucket = usize::try_from(load_map.read_u32(hash_off)?).ok()?;
    let nchain = usize::try_from(load_map.read_u32(hash_off.checked_add(4)?)?).ok()?;

    if nbucket == 0 || nchain == 0 || nchain > MAX_SYMS {
        return None;
    }

    let buckets_off = hash_off.checked_add(8)?;
    let chains_off = buckets_off.checked_add(nbucket.checked_mul(4)?)?;

    let h = usize::try_from(sysv_hash(TARGET_SYM)).ok()?;
    let bucket_idx = h % nbucket;
    let entry_off = buckets_off.checked_add(bucket_idx.checked_mul(4)?)?;

    let mut sym_idx = usize::try_from(load_map.read_u32(entry_off)?).ok()?;

    let mut steps = 0usize;
    while sym_idx != 0 && sym_idx < nchain && steps < nchain {
        let sym_off = symtab_off.checked_add(sym_idx.checked_mul(ELF64_SYM_SIZE)?)?;
        let sym = load_map.read_sym(sym_off)?;
        let name_off = usize::try_from(sym.st_name).ok()?;

        if sym_name_matches(load_map, strtab_off, strsz, name_off) {
            return Some(sym);
        }

        let next_off = chains_off.checked_add(sym_idx.checked_mul(4)?)?;
        sym_idx = usize::try_from(load_map.read_u32(next_off)?).ok()?;
        steps += 1;
    }

    None
}

fn lookup_gnu(
    load_map: &LoadMap<'_>,
    symtab_off: usize,
    strtab_off: usize,
    strsz: usize,
    gnu_hash_off: usize,
) -> Option<Elf64Sym> {
    let nbuckets = usize::try_from(load_map.read_u32(gnu_hash_off)?).ok()?;
    let symoffset = usize::try_from(load_map.read_u32(gnu_hash_off.checked_add(4)?)?).ok()?;
    let bloom_size = usize::try_from(load_map.read_u32(gnu_hash_off.checked_add(8)?)?).ok()?;

    if nbuckets == 0 || bloom_size == 0 {
        return None;
    }

    let bloom_off = gnu_hash_off.checked_add(16)?;
    let buckets_off = bloom_off.checked_add(bloom_size.checked_mul(8)?)?;
    let chains_off = buckets_off.checked_add(nbuckets.checked_mul(4)?)?;

    let h = gnu_hash(TARGET_SYM);
    let bucket_idx = usize::try_from(h).ok()? % nbuckets;
    let entry_off = buckets_off.checked_add(bucket_idx.checked_mul(4)?)?;

    let mut sym_idx = usize::try_from(load_map.read_u32(entry_off)?).ok()?;
    if sym_idx < symoffset {
        return None;
    }

    let mut steps = 0usize;
    while steps < MAX_SYMS {
        let cur_chain_off =
            chains_off.checked_add(sym_idx.checked_sub(symoffset)?.checked_mul(4)?)?;
        let chain_val = load_map.read_u32(cur_chain_off)?;

        if (chain_val | 1) == (h | 1) {
            let sym_off = symtab_off.checked_add(sym_idx.checked_mul(ELF64_SYM_SIZE)?)?;
            let sym = load_map.read_sym(sym_off)?;
            let name_off = usize::try_from(sym.st_name).ok()?;

            if sym_name_matches(load_map, strtab_off, strsz, name_off) {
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
