//! Minimal, bounds-checked Linux ELF64 vDSO resolver for `clock_gettime`.
//!
//! Parses the kernel-mapped `AT_SYSINFO_EHDR` shared object without libc or allocation,
//! preserving Strict Provenance by deriving all pointers as offsets from the `ehdr` base.

use core::mem;
use core::ptr;

#[repr(C)]
pub(crate) struct Timespec {
    pub(crate) tv_sec: i64,
    pub(crate) tv_nsec: i64,
}

/// Function signature of Linux vDSO `__vdso_clock_gettime` / `__kernel_clock_gettime`.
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

const DT_NULL: i64 = 0;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_GNU_HASH: i64 = 0x6fff_fef5;

const STT_FUNC: u8 = 2;
const MAX_PHNUM: usize = 64;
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

/// Reads a `T` at byte offset `off` inside `[base .. base + limit)` if aligned and in bounds.
///
/// # Safety
///
/// `[base .. base + limit)` must be readable memory belonging to the vDSO ELF image.
#[allow(unsafe_code)]
unsafe fn read_at<T: Copy>(base: *const u8, limit: usize, off: usize) -> Option<T> {
    let end = off.checked_add(size_of::<T>())?;
    if end > limit {
        return None;
    }

    // SAFETY: `off + size_of::<T>() <= limit` lies within the mapped vDSO image.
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
/// `[base .. base + limit)` must be readable memory belonging to the vDSO ELF image.
#[allow(unsafe_code)]
unsafe fn sym_name_matches(
    base: *const u8,
    limit: usize,
    strtab_off: usize,
    strsz: usize,
    name_off: usize,
) -> bool {
    let Some(end_in_strtab) = name_off
        .checked_add(TARGET_SYM.len())
        .and_then(|v| v.checked_add(1))
    else {
        return false;
    };
    if end_in_strtab > strsz {
        return false;
    }

    let Some(start) = strtab_off.checked_add(name_off) else {
        return false;
    };
    let Some(end) = start.checked_add(TARGET_SYM.len() + 1) else {
        return false;
    };
    if end > limit {
        return false;
    }

    let mut i = 0usize;
    while i < TARGET_SYM.len() {
        // SAFETY: `start + i < end <= limit`.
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

    // Verify NUL terminator.
    // SAFETY: `start + TARGET_SYM.len() < end <= limit`.
    let nul_p = unsafe { base.add(start + TARGET_SYM.len()) };
    // SAFETY: `nul_p` is within the readable vDSO mapping.
    unsafe { *nul_p == 0 }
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

/// Resolves the Linux vDSO `clock_gettime` entry point from `AT_SYSINFO_EHDR`.
///
/// Returns `None` if `ehdr` is null, unaligned, or not a valid Linux vDSO ELF64 image
/// exporting the architecture's `clock_gettime` symbol.
///
/// # Safety
///
/// If non-null, `ehdr` must be the kernel-supplied `AT_SYSINFO_EHDR` base pointer for this
/// process, pointing to a valid read-only/executable vDSO mapping for `'static`.
#[allow(unsafe_code, clippy::too_many_lines)]
pub(crate) unsafe fn resolve_clock_gettime(ehdr: *const u8) -> Option<VdsoClockGettime> {
    if ehdr.is_null() || !ehdr.addr().is_multiple_of(align_of::<Elf64Ehdr>()) {
        return None;
    }

    // SAFETY: `ehdr` is a non-null, aligned kernel vDSO header pointer (`AT_SYSINFO_EHDR`).
    let header = unsafe { read_at::<Elf64Ehdr>(ehdr, size_of::<Elf64Ehdr>(), 0) }?;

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
    let ph_table_end = phoff.checked_add(phnum.checked_mul(size_of::<Elf64Phdr>())?)?;

    // First pass over program headers: locate the base `PT_LOAD` mapping span and `PT_DYNAMIC`.
    let mut load_vaddr: Option<u64> = None;
    let mut load_span: usize = 0;
    let mut dyn_vaddr: Option<u64> = None;
    let mut dyn_memsz: usize = 0;

    for idx in 0..phnum {
        let off = phoff.checked_add(idx.checked_mul(size_of::<Elf64Phdr>())?)?;
        // SAFETY: Program header table `[phoff..ph_table_end)` is inside the vDSO ELF header page.
        let ph = unsafe { read_at::<Elf64Phdr>(ehdr, ph_table_end, off) }?;

        if ph.p_type == PT_LOAD {
            let base_vaddr = *load_vaddr.get_or_insert(ph.p_vaddr);
            if let Some(rel) = ph.p_vaddr.checked_sub(base_vaddr)
                && let Some(end_u64) = rel.checked_add(ph.p_memsz)
                && let Ok(end) = usize::try_from(end_u64)
                && end > load_span
            {
                load_span = end;
            }
        } else if ph.p_type == PT_DYNAMIC {
            dyn_vaddr = Some(ph.p_vaddr);
            dyn_memsz = usize::try_from(ph.p_memsz).ok()?;
        }
    }

    let base_vaddr = load_vaddr?;
    if load_span < ph_table_end {
        return None;
    }

    let dyn_off = usize::try_from(dyn_vaddr?.checked_sub(base_vaddr)?).ok()?;
    let dyn_count = (dyn_memsz / size_of::<Elf64Dyn>()).min(MAX_DYN_ENTRIES);

    let mut strtab_off: Option<usize> = None;
    let mut symtab_off: Option<usize> = None;
    let mut strsz: Option<usize> = None;
    let mut syment: Option<usize> = None;
    let mut hash_off: Option<usize> = None;
    let mut gnu_hash_off: Option<usize> = None;

    for idx in 0..dyn_count {
        let off = dyn_off.checked_add(idx.checked_mul(size_of::<Elf64Dyn>())?)?;
        // SAFETY: `load_span` bounds all readable bytes of the vDSO `PT_LOAD` segments.
        let dyn_entry = unsafe { read_at::<Elf64Dyn>(ehdr, load_span, off) }?;

        match dyn_entry.d_tag {
            DT_NULL => break,
            DT_STRTAB => {
                strtab_off = dyn_entry
                    .d_val
                    .checked_sub(base_vaddr)
                    .and_then(|v| usize::try_from(v).ok());
            }
            DT_SYMTAB => {
                symtab_off = dyn_entry
                    .d_val
                    .checked_sub(base_vaddr)
                    .and_then(|v| usize::try_from(v).ok());
            }
            DT_STRSZ => strsz = usize::try_from(dyn_entry.d_val).ok(),
            DT_SYMENT => syment = usize::try_from(dyn_entry.d_val).ok(),
            DT_HASH => {
                hash_off = dyn_entry
                    .d_val
                    .checked_sub(base_vaddr)
                    .and_then(|v| usize::try_from(v).ok());
            }
            DT_GNU_HASH => {
                gnu_hash_off = dyn_entry
                    .d_val
                    .checked_sub(base_vaddr)
                    .and_then(|v| usize::try_from(v).ok());
            }
            _ => {}
        }
    }

    let strtab_off = strtab_off?;
    let symtab_off = symtab_off?;
    let strsz = strsz?;
    if syment.is_some_and(|s| s != size_of::<Elf64Sym>()) {
        return None;
    }

    // Prefer SysV `DT_HASH` (always emitted by Linux vDSO); fall back to `DT_GNU_HASH`.
    let matched_sym = match (hash_off, gnu_hash_off) {
        (Some(h_off), _) => {
            // SAFETY: `h_off` is checked against `load_span` inside `lookup_sysv`.
            unsafe { lookup_sysv(ehdr, load_span, symtab_off, strtab_off, strsz, h_off) }
        }
        (None, Some(gh_off)) => {
            // SAFETY: `gh_off` is checked against `load_span` inside `lookup_gnu`.
            unsafe { lookup_gnu(ehdr, load_span, symtab_off, strtab_off, strsz, gh_off) }
        }
        (None, None) => None,
    }?;

    if matched_sym.st_shndx == 0 || (matched_sym.st_info & 0x0f) != STT_FUNC {
        return None;
    }

    let fn_off = usize::try_from(matched_sym.st_value.checked_sub(base_vaddr)?).ok()?;
    if fn_off >= load_span {
        return None;
    }

    // SAFETY: `fn_off < load_span` lies within the kernel-mapped executable vDSO segment.
    let fn_ptr = unsafe { ehdr.add(fn_off) };

    // SAFETY: `fn_ptr` is the validated kernel vDSO entry point for `clock_gettime` with
    // `extern "C" fn(i32, *mut Timespec) -> i32` ABI.
    Some(unsafe { mem::transmute::<*const u8, VdsoClockGettime>(fn_ptr) })
}

#[allow(unsafe_code)]
unsafe fn lookup_sysv(
    base: *const u8,
    limit: usize,
    symtab_off: usize,
    strtab_off: usize,
    strsz: usize,
    hash_off: usize,
) -> Option<Elf64Sym> {
    // SAFETY: Bounds-checked against `limit`.
    let nbucket = usize::try_from(unsafe { read_at::<u32>(base, limit, hash_off) }?).ok()?;
    // SAFETY: Bounds-checked against `limit`.
    let nchain =
        usize::try_from(unsafe { read_at::<u32>(base, limit, hash_off.checked_add(4)?) }?).ok()?;

    if nbucket == 0 || nchain == 0 || nchain > MAX_SYMS {
        return None;
    }

    let buckets_off = hash_off.checked_add(8)?;
    let chains_off = buckets_off.checked_add(nbucket.checked_mul(4)?)?;

    let h = usize::try_from(sysv_hash(TARGET_SYM)).ok()?;
    let bucket_idx = h % nbucket;
    let entry_off = buckets_off.checked_add(bucket_idx.checked_mul(4)?)?;

    // SAFETY: Bounds-checked against `limit`.
    let mut sym_idx = usize::try_from(unsafe { read_at::<u32>(base, limit, entry_off) }?).ok()?;

    let mut steps = 0usize;
    while sym_idx != 0 && sym_idx < nchain && steps < nchain {
        let sym_off = symtab_off.checked_add(sym_idx.checked_mul(size_of::<Elf64Sym>())?)?;
        // SAFETY: Bounds-checked against `limit`.
        let sym = unsafe { read_at::<Elf64Sym>(base, limit, sym_off) }?;
        let name_off = usize::try_from(sym.st_name).ok()?;

        // SAFETY: Bounds-checked against `limit` and `strsz`.
        if unsafe { sym_name_matches(base, limit, strtab_off, strsz, name_off) } {
            return Some(sym);
        }

        let next_off = chains_off.checked_add(sym_idx.checked_mul(4)?)?;
        // SAFETY: Bounds-checked against `limit`.
        sym_idx = usize::try_from(unsafe { read_at::<u32>(base, limit, next_off) }?).ok()?;
        steps += 1;
    }

    None
}

#[allow(unsafe_code)]
unsafe fn lookup_gnu(
    base: *const u8,
    limit: usize,
    symtab_off: usize,
    strtab_off: usize,
    strsz: usize,
    gnu_hash_off: usize,
) -> Option<Elf64Sym> {
    // SAFETY: Bounds-checked against `limit`.
    let nbuckets = usize::try_from(unsafe { read_at::<u32>(base, limit, gnu_hash_off) }?).ok()?;
    // SAFETY: Bounds-checked against `limit`.
    let symoffset =
        usize::try_from(unsafe { read_at::<u32>(base, limit, gnu_hash_off.checked_add(4)?) }?)
            .ok()?;
    // SAFETY: Bounds-checked against `limit`.
    let bloom_size =
        usize::try_from(unsafe { read_at::<u32>(base, limit, gnu_hash_off.checked_add(8)?) }?)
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

    // SAFETY: Bounds-checked against `limit`.
    let mut sym_idx = usize::try_from(unsafe { read_at::<u32>(base, limit, entry_off) }?).ok()?;
    if sym_idx < symoffset {
        return None;
    }

    let mut steps = 0usize;
    while steps < MAX_SYMS {
        let cur_chain_off =
            chains_off.checked_add(sym_idx.checked_sub(symoffset)?.checked_mul(4)?)?;
        // SAFETY: Bounds-checked against `limit`.
        let chain_val = unsafe { read_at::<u32>(base, limit, cur_chain_off) }?;

        if (chain_val | 1) == (h | 1) {
            let sym_off = symtab_off.checked_add(sym_idx.checked_mul(size_of::<Elf64Sym>())?)?;
            // SAFETY: Bounds-checked against `limit`.
            let sym = unsafe { read_at::<Elf64Sym>(base, limit, sym_off) }?;
            let name_off = usize::try_from(sym.st_name).ok()?;

            // SAFETY: Bounds-checked against `limit` and `strsz`.
            if unsafe { sym_name_matches(base, limit, strtab_off, strsz, name_off) } {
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
