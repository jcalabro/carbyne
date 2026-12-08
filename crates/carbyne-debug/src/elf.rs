//! Zero-copy, bounds-checked ELF64 viewer and DWARF `.debug_line` resolver (`#![forbid(unsafe_code)]`).

use carbyne_encoding::varint::{VarintError, decode_sleb128, decode_uleb128};

/// Byte order of an ELF64 object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElfEndian {
    Little,
    Big,
}

/// Errors returned while parsing an ELF64 image or DWARF `.debug_line` program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElfError {
    Truncated,
    BadMagic,
    Not64Bit,
    BadEndian,
    BadVersion,
    InvalidTable,
    SectionOutOfBounds,
    InvalidDwarf,
}

impl core::fmt::Display for ElfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::Truncated => "truncated ELF64 image",
            Self::BadMagic => "invalid ELF magic bytes",
            Self::Not64Bit => "ELF image is not 64-bit",
            Self::BadEndian => "unsupported ELF endianness",
            Self::BadVersion => "unsupported ELF version",
            Self::InvalidTable => "invalid ELF section or symbol table",
            Self::SectionOutOfBounds => "ELF section out of bounds",
            Self::InvalidDwarf => "malformed DWARF debug_line program",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for ElfError {}

/// ELF64 program header (`Elf64_Phdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Phdr64 {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

/// ELF64 section header (`Elf64_Shdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Shdr64 {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

/// ELF64 symbol table entry (`Elf64_Sym`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sym64 {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

impl Sym64 {
    /// Symbol binding (`STB_*`, upper 4 bits of `st_info`).
    #[must_use]
    #[inline]
    pub const fn binding(self) -> u8 {
        self.st_info >> 4
    }

    /// Symbol type (`STT_*`, lower 4 bits of `st_info`).
    #[must_use]
    #[inline]
    pub const fn sym_type(self) -> u8 {
        self.st_info & 0x0F
    }

    /// Resolves this symbol's NUL-terminated UTF-8 name from `strtab`.
    #[must_use]
    pub fn name(self, strtab: &[u8]) -> Option<&str> {
        read_cstr(strtab, self.st_name as usize)
    }
}

/// Parsed ELF note (`PT_NOTE` / `SHT_NOTE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ElfNote<'a> {
    /// Note owner name (trailing NUL stripped when present).
    pub name: &'a [u8],

    /// Note descriptor payload.
    pub desc: &'a [u8],

    /// Note type (`NT_*`).
    pub note_type: u32,
}

/// Resolved DWARF `.debug_line` location for a virtual address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DwarfLineRow<'a> {
    pub address: u64,
    pub file: &'a str,
    pub dir: &'a str,
    pub line: u64,
    pub column: u64,
    pub is_stmt: bool,
    pub end_sequence: bool,
}

pub const PT_LOAD: u32 = 1;
pub const PT_NOTE: u32 = 4;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_NOTE: u32 = 7;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_DYNSYM: u32 = 11;
pub const NT_GNU_BUILD_ID: u32 = 3;

#[inline]
fn read_u16(bytes: &[u8], off: usize, endian: ElfEndian) -> Result<u16, ElfError> {
    let raw: [u8; 2] = bytes
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or(ElfError::Truncated)?;
    Ok(match endian {
        ElfEndian::Little => u16::from_le_bytes(raw),
        ElfEndian::Big => u16::from_be_bytes(raw),
    })
}

#[inline]
fn read_u32(bytes: &[u8], off: usize, endian: ElfEndian) -> Result<u32, ElfError> {
    let raw: [u8; 4] = bytes
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or(ElfError::Truncated)?;
    Ok(match endian {
        ElfEndian::Little => u32::from_le_bytes(raw),
        ElfEndian::Big => u32::from_be_bytes(raw),
    })
}

#[inline]
fn read_u64(bytes: &[u8], off: usize, endian: ElfEndian) -> Result<u64, ElfError> {
    let raw: [u8; 8] = bytes
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or(ElfError::Truncated)?;
    Ok(match endian {
        ElfEndian::Little => u64::from_le_bytes(raw),
        ElfEndian::Big => u64::from_be_bytes(raw),
    })
}

fn read_cstr(buf: &[u8], off: usize) -> Option<&str> {
    let tail = buf.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    core::str::from_utf8(tail.get(..nul)?).ok()
}

/// Zero-copy view over an ELF64 image.
#[derive(Debug, Clone, Copy)]
pub struct Elf64View<'a> {
    data: &'a [u8],
    endian: ElfEndian,
    e_type: u16,
    e_machine: u16,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

impl<'a> Elf64View<'a> {
    /// Parses and validates an ELF64 file header without allocating.
    #[allow(clippy::similar_names)]
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        if data.len() < 64 {
            return Err(ElfError::Truncated);
        }

        if data.get(0..4) != Some(b"\x7fELF".as_slice()) {
            return Err(ElfError::BadMagic);
        }

        if data.get(4).copied() != Some(2) {
            return Err(ElfError::Not64Bit);
        }

        let endian = match data.get(5).copied() {
            Some(1) => ElfEndian::Little,
            Some(2) => ElfEndian::Big,
            _ => return Err(ElfError::BadEndian),
        };

        if data.get(6).copied() != Some(1) {
            return Err(ElfError::BadVersion);
        }

        let e_type = read_u16(data, 16, endian)?;
        let e_machine = read_u16(data, 18, endian)?;
        let e_version = read_u32(data, 20, endian)?;
        if e_version != 1 {
            return Err(ElfError::BadVersion);
        }

        let e_entry = read_u64(data, 24, endian)?;
        let e_phoff = read_u64(data, 32, endian)?;
        let e_shoff = read_u64(data, 40, endian)?;
        let e_phentsize = read_u16(data, 54, endian)?;
        let e_phnum = read_u16(data, 56, endian)?;
        let e_shentsize = read_u16(data, 58, endian)?;
        let e_shnum = read_u16(data, 60, endian)?;
        let e_shstrndx = read_u16(data, 62, endian)?;

        if e_phnum > 0 {
            if e_phentsize < 56 {
                return Err(ElfError::InvalidTable);
            }

            let total = u64::from(e_phnum)
                .checked_mul(u64::from(e_phentsize))
                .and_then(|n| e_phoff.checked_add(n))
                .ok_or(ElfError::InvalidTable)?;
            if total > data.len() as u64 {
                return Err(ElfError::Truncated);
            }
        }

        if e_shnum > 0 {
            if e_shentsize < 64 {
                return Err(ElfError::InvalidTable);
            }

            let total = u64::from(e_shnum)
                .checked_mul(u64::from(e_shentsize))
                .and_then(|n| e_shoff.checked_add(n))
                .ok_or(ElfError::InvalidTable)?;
            if total > data.len() as u64 {
                return Err(ElfError::Truncated);
            }
        }

        Ok(Self {
            data,
            endian,
            e_type,
            e_machine,
            e_entry,
            e_phoff,
            e_shoff,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        })
    }

    #[must_use]
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.data
    }

    #[must_use]
    #[inline]
    pub const fn endian(&self) -> ElfEndian {
        self.endian
    }

    #[must_use]
    #[inline]
    pub const fn elf_type(&self) -> u16 {
        self.e_type
    }

    #[must_use]
    #[inline]
    pub const fn machine(&self) -> u16 {
        self.e_machine
    }

    #[must_use]
    #[inline]
    pub const fn entry(&self) -> u64 {
        self.e_entry
    }

    #[must_use]
    #[inline]
    pub const fn phnum(&self) -> usize {
        self.e_phnum as usize
    }

    #[must_use]
    #[inline]
    pub const fn shnum(&self) -> usize {
        self.e_shnum as usize
    }

    /// Reads the `idx`-th program header.
    pub fn program_header(&self, idx: usize) -> Result<Phdr64, ElfError> {
        if idx >= self.e_phnum as usize {
            return Err(ElfError::InvalidTable);
        }

        let off = usize::try_from(
            self.e_phoff
                .checked_add((idx as u64).saturating_mul(u64::from(self.e_phentsize)))
                .ok_or(ElfError::InvalidTable)?,
        )
        .map_err(|_| ElfError::InvalidTable)?;
        Ok(Phdr64 {
            p_type: read_u32(self.data, off, self.endian)?,
            p_flags: read_u32(self.data, off + 4, self.endian)?,
            p_offset: read_u64(self.data, off + 8, self.endian)?,
            p_vaddr: read_u64(self.data, off + 16, self.endian)?,
            p_paddr: read_u64(self.data, off + 24, self.endian)?,
            p_filesz: read_u64(self.data, off + 32, self.endian)?,
            p_memsz: read_u64(self.data, off + 40, self.endian)?,
            p_align: read_u64(self.data, off + 48, self.endian)?,
        })
    }

    /// Reads the `idx`-th section header.
    pub fn section_header(&self, idx: usize) -> Result<Shdr64, ElfError> {
        if idx >= self.e_shnum as usize {
            return Err(ElfError::InvalidTable);
        }

        let off = usize::try_from(
            self.e_shoff
                .checked_add((idx as u64).saturating_mul(u64::from(self.e_shentsize)))
                .ok_or(ElfError::InvalidTable)?,
        )
        .map_err(|_| ElfError::InvalidTable)?;
        Ok(Shdr64 {
            sh_name: read_u32(self.data, off, self.endian)?,
            sh_type: read_u32(self.data, off + 4, self.endian)?,
            sh_flags: read_u64(self.data, off + 8, self.endian)?,
            sh_addr: read_u64(self.data, off + 16, self.endian)?,
            sh_offset: read_u64(self.data, off + 24, self.endian)?,
            sh_size: read_u64(self.data, off + 32, self.endian)?,
            sh_link: read_u32(self.data, off + 40, self.endian)?,
            sh_info: read_u32(self.data, off + 44, self.endian)?,
            sh_addralign: read_u64(self.data, off + 48, self.endian)?,
            sh_entsize: read_u64(self.data, off + 56, self.endian)?,
        })
    }

    /// Returns the raw backing bytes of `shdr` (empty slice for `SHT_NOBITS`).
    pub fn section_bytes(&self, shdr: &Shdr64) -> Result<&'a [u8], ElfError> {
        if shdr.sh_type == SHT_NOBITS {
            return Ok(&[]);
        }

        let start = usize::try_from(shdr.sh_offset).map_err(|_| ElfError::SectionOutOfBounds)?;
        let size = usize::try_from(shdr.sh_size).map_err(|_| ElfError::SectionOutOfBounds)?;
        let end = start
            .checked_add(size)
            .ok_or(ElfError::SectionOutOfBounds)?;
        self.data
            .get(start..end)
            .ok_or(ElfError::SectionOutOfBounds)
    }

    /// Returns the `.shstrtab` string table slice if present.
    #[must_use]
    pub fn shstrtab(&self) -> Option<&'a [u8]> {
        if self.e_shstrndx == 0 || self.e_shstrndx >= self.e_shnum {
            return None;
        }

        let shdr = self.section_header(self.e_shstrndx as usize).ok()?;
        self.section_bytes(&shdr).ok()
    }

    /// Resolves `shdr`'s name from `.shstrtab`.
    #[must_use]
    pub fn section_name(&self, shdr: &Shdr64) -> Option<&'a str> {
        let strtab = self.shstrtab()?;
        read_cstr(strtab, shdr.sh_name as usize)
    }

    /// Finds the first section whose name equals `target`.
    #[must_use]
    pub fn section_by_name(&self, target: &str) -> Option<(usize, Shdr64, &'a [u8])> {
        let strtab = self.shstrtab()?;
        for idx in 0..self.shnum() {
            let Ok(shdr) = self.section_header(idx) else {
                continue;
            };

            if read_cstr(strtab, shdr.sh_name as usize) == Some(target)
                && let Ok(bytes) = self.section_bytes(&shdr)
            {
                return Some((idx, shdr, bytes));
            }
        }

        None
    }

    /// Translates a virtual address to a file offset using `PT_LOAD` segments.
    #[must_use]
    pub fn vaddr_to_offset(&self, vaddr: u64) -> Option<u64> {
        for idx in 0..self.phnum() {
            let Ok(ph) = self.program_header(idx) else {
                continue;
            };

            if ph.p_type == PT_LOAD {
                let end = ph.p_vaddr.saturating_add(ph.p_filesz);
                if vaddr >= ph.p_vaddr && vaddr < end {
                    return Some(ph.p_offset.saturating_add(vaddr - ph.p_vaddr));
                }
            }
        }

        None
    }

    /// Parses symbol `idx` inside a symbol table section (`SHT_SYMTAB` or `SHT_DYNSYM`).
    pub fn symbol_at(
        &self,
        symtab_bytes: &'a [u8],
        entsize: usize,
        idx: usize,
    ) -> Result<Sym64, ElfError> {
        let stride = if entsize >= 24 { entsize } else { 24 };
        let off = idx.checked_mul(stride).ok_or(ElfError::InvalidTable)?;
        if off.saturating_add(24) > symtab_bytes.len() {
            return Err(ElfError::Truncated);
        }

        Ok(Sym64 {
            st_name: read_u32(symtab_bytes, off, self.endian)?,
            st_info: symtab_bytes
                .get(off + 4)
                .copied()
                .ok_or(ElfError::Truncated)?,
            st_other: symtab_bytes
                .get(off + 5)
                .copied()
                .ok_or(ElfError::Truncated)?,
            st_shndx: read_u16(symtab_bytes, off + 6, self.endian)?,
            st_value: read_u64(symtab_bytes, off + 8, self.endian)?,
            st_size: read_u64(symtab_bytes, off + 16, self.endian)?,
        })
    }

    /// Finds the best matching symbol covering `addr` across `.symtab` then `.dynsym`.
    #[must_use]
    pub fn symbol_for_addr(&self, addr: u64) -> Option<(&'a str, Sym64)> {
        for target_type in [SHT_SYMTAB, SHT_DYNSYM] {
            for idx in 0..self.shnum() {
                let Ok(shdr) = self.section_header(idx) else {
                    continue;
                };

                if shdr.sh_type != target_type {
                    continue;
                }

                let Ok(sym_bytes) = self.section_bytes(&shdr) else {
                    continue;
                };

                let Ok(str_shdr) = self.section_header(shdr.sh_link as usize) else {
                    continue;
                };

                let Ok(strtab) = self.section_bytes(&str_shdr) else {
                    continue;
                };

                let stride = usize::try_from(shdr.sh_entsize).unwrap_or(24).max(24);
                let count = sym_bytes.len() / stride;
                let mut best: Option<(&'a str, Sym64)> = None;

                for s_idx in 0..count {
                    let Ok(sym) = self.symbol_at(sym_bytes, stride, s_idx) else {
                        break;
                    };

                    if sym.st_value == 0 || sym.st_name == 0 {
                        continue;
                    }

                    let covers = if sym.st_size > 0 {
                        addr >= sym.st_value && addr < sym.st_value.saturating_add(sym.st_size)
                    } else {
                        addr == sym.st_value
                    };

                    if covers
                        && let Some(name) = sym.name(strtab)
                        && !name.is_empty()
                    {
                        let replace = match best {
                            None => true,
                            Some((_, prev)) => {
                                (sym.st_size < prev.st_size || prev.st_size == 0) && sym.st_size > 0
                            }
                        };

                        if replace {
                            best = Some((name, sym));
                        }
                    }
                }

                if best.is_some() {
                    return best;
                }
            }
        }

        None
    }

    /// Extracts the GNU Build ID (`NT_GNU_BUILD_ID`) from `PT_NOTE` segments or `SHT_NOTE` sections.
    #[must_use]
    pub fn gnu_build_id(&self) -> Option<&'a [u8]> {
        for idx in 0..self.phnum() {
            let Ok(ph) = self.program_header(idx) else {
                continue;
            };

            if ph.p_type != PT_NOTE {
                continue;
            }

            let Ok(off) = usize::try_from(ph.p_offset) else {
                continue;
            };

            let Ok(sz) = usize::try_from(ph.p_filesz) else {
                continue;
            };

            let Some(bytes) = off.checked_add(sz).and_then(|end| self.data.get(off..end)) else {
                continue;
            };

            let align = if ph.p_align == 8 { 8 } else { 4 };
            if let Some(id) = find_gnu_build_id_in_notes(bytes, self.endian, align) {
                return Some(id);
            }
        }

        for idx in 0..self.shnum() {
            let Ok(sh) = self.section_header(idx) else {
                continue;
            };

            if sh.sh_type != SHT_NOTE {
                continue;
            }

            let Ok(bytes) = self.section_bytes(&sh) else {
                continue;
            };

            let align = if sh.sh_addralign == 8 { 8 } else { 4 };
            if let Some(id) = find_gnu_build_id_in_notes(bytes, self.endian, align) {
                return Some(id);
            }
        }

        None
    }

    /// Resolves `addr` to a source file & line using the image's `.debug_line` section.
    pub fn find_line(&self, addr: u64) -> Result<Option<DwarfLineRow<'a>>, ElfError> {
        let Some((_, _, debug_line)) = self.section_by_name(".debug_line") else {
            return Ok(None);
        };

        find_line_for_addr(debug_line, self.endian, addr)
    }
}

#[inline]
const fn align_up(val: usize, align: usize) -> usize {
    let mask = align - 1;
    val.saturating_add(mask) & !mask
}

/// Parses the next ELF note starting at `pos` inside `bytes`, advancing `pos`.
pub fn next_note<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    endian: ElfEndian,
    align: usize,
) -> Option<ElfNote<'a>> {
    let align = if align == 8 { 8 } else { 4 };
    let p = *pos;
    if p.saturating_add(12) > bytes.len() {
        return None;
    }

    let namesz = read_u32(bytes, p, endian).ok()? as usize;
    let descsz = read_u32(bytes, p + 4, endian).ok()? as usize;
    let note_type = read_u32(bytes, p + 8, endian).ok()?;
    let name_start = p + 12;
    let name_end = name_start.checked_add(namesz)?;
    let raw_name = bytes.get(name_start..name_end)?;
    let name = raw_name.strip_suffix(&[0]).unwrap_or(raw_name);
    let desc_start = align_up(name_end, align);
    let desc_end = desc_start.checked_add(descsz)?;
    let desc = bytes.get(desc_start..desc_end)?;
    *pos = align_up(desc_end, align);

    Some(ElfNote {
        name,
        desc,
        note_type,
    })
}

fn find_gnu_build_id_in_notes(bytes: &[u8], endian: ElfEndian, align: usize) -> Option<&[u8]> {
    let mut pos = 0usize;
    while let Some(note) = next_note(bytes, &mut pos, endian, align) {
        if note.name == b"GNU" && note.note_type == NT_GNU_BUILD_ID {
            return Some(note.desc);
        }
    }

    None
}

// ---------------------------------------------------------------------------
// DWARF v2–v5 `.debug_line` decoder
// ---------------------------------------------------------------------------

fn read_dwarf_uleb128(buf: &[u8], pos: &mut usize) -> Result<u64, ElfError> {
    let tail = buf.get(*pos..).ok_or(ElfError::Truncated)?;
    match decode_uleb128(tail) {
        Ok((val, used)) => {
            *pos += used;
            Ok(val)
        }
        Err(VarintError::NonCanonical) => {
            // DWARF allows non-canonical padded LEB128 in some toolchains.
            let mut result = 0u64;
            let mut shift = 0u32;
            for (idx, &b) in tail.iter().enumerate() {
                if shift >= 64 {
                    return Err(ElfError::InvalidDwarf);
                }

                result |= u64::from(b & 0x7F) << shift;
                if (b & 0x80) == 0 {
                    *pos += idx + 1;
                    return Ok(result);
                }

                shift += 7;
            }

            Err(ElfError::Truncated)
        }
        Err(_) => Err(ElfError::InvalidDwarf),
    }
}

fn read_dwarf_sleb128(buf: &[u8], pos: &mut usize) -> Result<i64, ElfError> {
    let tail = buf.get(*pos..).ok_or(ElfError::Truncated)?;
    match decode_sleb128(tail) {
        Ok((val, used)) => {
            *pos += used;
            Ok(val)
        }
        Err(VarintError::NonCanonical) => {
            let mut result = 0u64;
            let mut shift = 0u32;
            for (idx, &b) in tail.iter().enumerate() {
                if shift >= 64 {
                    return Err(ElfError::InvalidDwarf);
                }

                result |= u64::from(b & 0x7F) << shift;
                shift += 7;
                if (b & 0x80) == 0 {
                    let mut signed = result.cast_signed();
                    if shift < 64 && (b & 0x40) != 0 {
                        signed |= !0i64 << shift;
                    }

                    *pos += idx + 1;
                    return Ok(signed);
                }
            }

            Err(ElfError::Truncated)
        }
        Err(_) => Err(ElfError::InvalidDwarf),
    }
}

fn read_dwarf_cstr<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a str, ElfError> {
    let tail = buf.get(*pos..).ok_or(ElfError::Truncated)?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(ElfError::Truncated)?;
    let s = core::str::from_utf8(tail.get(..nul).ok_or(ElfError::Truncated)?)
        .map_err(|_| ElfError::InvalidDwarf)?;
    *pos += nul + 1;
    Ok(s)
}

/// Resolves directory and file name for `file_index` inside a DWARF v2–v4 line table header.
fn lookup_v2_file<'a>(
    dirs_blob: &'a [u8],
    files_blob: &'a [u8],
    file_index: u64,
) -> (&'a str, &'a str) {
    if file_index == 0 {
        return ("", "");
    }

    let mut pos = 0usize;
    let mut idx = 1u64;
    let mut found_file = "";
    let mut found_dir_idx = 0u64;

    while pos < files_blob.len() {
        if files_blob.get(pos).copied() == Some(0) {
            break;
        }

        let Ok(name) = read_dwarf_cstr(files_blob, &mut pos) else {
            break;
        };

        let Ok(dir_idx) = read_dwarf_uleb128(files_blob, &mut pos) else {
            break;
        };

        // Skip mtime and length
        if read_dwarf_uleb128(files_blob, &mut pos).is_err() {
            break;
        }

        if read_dwarf_uleb128(files_blob, &mut pos).is_err() {
            break;
        }

        if idx == file_index {
            found_file = name;
            found_dir_idx = dir_idx;
            break;
        }

        idx += 1;
    }

    let mut found_dir = "";
    if found_dir_idx > 0 {
        let mut dpos = 0usize;
        let mut didx = 1u64;
        while dpos < dirs_blob.len() {
            if dirs_blob.get(dpos).copied() == Some(0) {
                break;
            }

            let Ok(dname) = read_dwarf_cstr(dirs_blob, &mut dpos) else {
                break;
            };

            if didx == found_dir_idx {
                found_dir = dname;
                break;
            }

            didx += 1;
        }
    }

    (found_dir, found_file)
}

#[derive(Clone, Copy)]
struct LineState {
    address: u64,
    op_index: u64,
    file: u64,
    line: i64,
    column: u64,
    is_stmt: bool,
    end_sequence: bool,
}

impl LineState {
    const fn reset(default_is_stmt: bool) -> Self {
        Self {
            address: 0,
            op_index: 0,
            file: 1,
            line: 1,
            column: 0,
            is_stmt: default_is_stmt,
            end_sequence: false,
        }
    }
}

fn match_prev_row<'a>(
    prev_row: Option<LineState>,
    curr_addr: u64,
    addr: u64,
    dirs_blob: &'a [u8],
    files_blob: &'a [u8],
) -> Option<DwarfLineRow<'a>> {
    let prev = prev_row?;
    if addr >= prev.address && addr < curr_addr {
        let (dir, file) = lookup_v2_file(dirs_blob, files_blob, prev.file);
        return Some(DwarfLineRow {
            address: prev.address,
            file,
            dir,
            line: prev.line.max(0).cast_unsigned(),
            column: prev.column,
            is_stmt: prev.is_stmt,
            end_sequence: false,
        });
    }

    None
}

/// Decodes a DWARF v2–v4 (and basic v5) `.debug_line` section to map `addr` to file & line.
#[allow(clippy::too_many_lines)]
pub fn find_line_for_addr(
    debug_line: &[u8],
    endian: ElfEndian,
    addr: u64,
) -> Result<Option<DwarfLineRow<'_>>, ElfError> {
    let mut unit_pos = 0usize;

    while unit_pos < debug_line.len() {
        let len32 = read_u32(debug_line, unit_pos, endian)?;
        unit_pos += 4;
        let (is_dwarf64, unit_len) = if len32 == 0xFFFF_FFFF {
            let l64 = read_u64(debug_line, unit_pos, endian)?;
            unit_pos += 8;
            (
                true,
                usize::try_from(l64).map_err(|_| ElfError::InvalidDwarf)?,
            )
        } else if len32 == 0 {
            continue;
        } else {
            (false, len32 as usize)
        };

        let unit_end = unit_pos
            .checked_add(unit_len)
            .ok_or(ElfError::InvalidDwarf)?;
        let unit = debug_line
            .get(unit_pos..unit_end)
            .ok_or(ElfError::Truncated)?;
        unit_pos = unit_end;

        let mut p = 0usize;
        let version = read_u16(unit, p, endian)?;
        p += 2;
        if !(2..=5).contains(&version) {
            continue;
        }

        let address_size = if version >= 5 {
            let asz = unit.get(p).copied().ok_or(ElfError::Truncated)?;
            p += 2; // address_size + segment_selector_size
            asz
        } else {
            8u8
        };

        let header_len = if is_dwarf64 {
            let hl = read_u64(unit, p, endian)?;
            p += 8;
            usize::try_from(hl).map_err(|_| ElfError::InvalidDwarf)?
        } else {
            let hl = read_u32(unit, p, endian)? as usize;
            p += 4;
            hl
        };

        let prog_start = p.checked_add(header_len).ok_or(ElfError::InvalidDwarf)?;
        if prog_start > unit.len() {
            return Err(ElfError::Truncated);
        }

        let min_inst_len = u64::from(unit.get(p).copied().ok_or(ElfError::Truncated)?);
        p += 1;
        if min_inst_len == 0 {
            return Err(ElfError::InvalidDwarf);
        }

        let max_ops_per_inst = if version >= 4 {
            let m = u64::from(unit.get(p).copied().ok_or(ElfError::Truncated)?);
            p += 1;
            m.max(1)
        } else {
            1u64
        };

        let default_is_stmt = unit.get(p).copied().ok_or(ElfError::Truncated)? != 0;
        p += 1;
        let line_base = i64::from(
            unit.get(p)
                .copied()
                .ok_or(ElfError::Truncated)?
                .cast_signed(),
        );

        p += 1;
        let line_range = unit.get(p).copied().ok_or(ElfError::Truncated)?;
        p += 1;
        let opcode_base = unit.get(p).copied().ok_or(ElfError::Truncated)?;
        p += 1;
        if opcode_base == 0 {
            return Err(ElfError::InvalidDwarf);
        }

        let std_op_count = usize::from(opcode_base - 1);
        let std_op_lengths = unit.get(p..p + std_op_count).ok_or(ElfError::Truncated)?;
        p += std_op_count;

        // Parse directory & file name tables (DWARF v2–v4 inline NUL-terminated tables).
        let (dirs_blob, files_blob) = if version <= 4 {
            let dirs_start = p;
            while p < prog_start {
                if unit.get(p).copied() == Some(0) {
                    p += 1;
                    break;
                }

                let _ = read_dwarf_cstr(unit, &mut p)?;
            }

            let dirs_end = p;
            let files_start = p;
            while p < prog_start {
                if unit.get(p).copied() == Some(0) {
                    p += 1;
                    break;
                }

                let _ = read_dwarf_cstr(unit, &mut p)?;
                let _ = read_dwarf_uleb128(unit, &mut p)?;
                let _ = read_dwarf_uleb128(unit, &mut p)?;
                let _ = read_dwarf_uleb128(unit, &mut p)?;
            }

            let files_end = p;
            (
                unit.get(dirs_start..dirs_end).unwrap_or(&[]),
                unit.get(files_start..files_end).unwrap_or(&[]),
            )
        } else {
            // DWARF v5 header parsing can vary by form; skip directly to program bytes.
            (&[][..], &[][..])
        };

        // Execute Line Number Program state machine.
        let mut pc = prog_start;
        let mut state = LineState::reset(default_is_stmt);
        let mut prev_row: Option<LineState> = None;

        while pc < unit.len() {
            let opcode = unit.get(pc).copied().ok_or(ElfError::Truncated)?;
            pc += 1;

            if opcode == 0 {
                // Extended opcode
                let ext_len = usize::try_from(read_dwarf_uleb128(unit, &mut pc)?)
                    .map_err(|_| ElfError::InvalidDwarf)?;
                let ext_end = pc.checked_add(ext_len).ok_or(ElfError::InvalidDwarf)?;
                if ext_end > unit.len() || ext_len == 0 {
                    return Err(ElfError::Truncated);
                }

                let ext_op = unit.get(pc).copied().ok_or(ElfError::Truncated)?;
                pc += 1;
                match ext_op {
                    1 => {
                        // DW_LNE_end_sequence
                        state.end_sequence = true;
                        if let Some(row) =
                            match_prev_row(prev_row, state.address, addr, dirs_blob, files_blob)
                        {
                            return Ok(Some(row));
                        }

                        state = LineState::reset(default_is_stmt);
                        prev_row = None;
                    }
                    2 => {
                        // DW_LNE_set_address
                        let remaining = ext_end.saturating_sub(pc);
                        state.address = match (remaining, address_size) {
                            (8, _) | (_, 8) if remaining >= 8 => read_u64(unit, pc, endian)?,
                            (4, _) if remaining >= 4 => u64::from(read_u32(unit, pc, endian)?),
                            _ => return Err(ElfError::InvalidDwarf),
                        };

                        state.op_index = 0;
                    }
                    _ => {}
                }

                pc = ext_end;
            } else if opcode < opcode_base {
                // Standard opcode
                match opcode {
                    1 => {
                        // DW_LNS_copy
                        if let Some(row) =
                            match_prev_row(prev_row, state.address, addr, dirs_blob, files_blob)
                        {
                            return Ok(Some(row));
                        }

                        prev_row = Some(state);
                    }
                    2 => {
                        // DW_LNS_advance_pc
                        let adv = read_dwarf_uleb128(unit, &mut pc)?;
                        let total_ops = state.op_index.saturating_add(adv);
                        state.address = state.address.saturating_add(
                            (total_ops / max_ops_per_inst).saturating_mul(min_inst_len),
                        );

                        state.op_index = total_ops % max_ops_per_inst;
                    }
                    3 => {
                        // DW_LNS_advance_line
                        let delta = read_dwarf_sleb128(unit, &mut pc)?;
                        state.line = state.line.saturating_add(delta);
                    }
                    4 => {
                        // DW_LNS_set_file
                        state.file = read_dwarf_uleb128(unit, &mut pc)?;
                    }
                    5 => {
                        // DW_LNS_set_column
                        state.column = read_dwarf_uleb128(unit, &mut pc)?;
                    }
                    6 => {
                        // DW_LNS_negate_stmt
                        state.is_stmt = !state.is_stmt;
                    }
                    7 | 10 | 11 => {
                        // DW_LNS_set_basic_block / prologue_end / epilogue_begin (0 operands)
                    }
                    8 => {
                        // DW_LNS_const_add_pc
                        if line_range == 0 {
                            return Err(ElfError::InvalidDwarf);
                        }

                        let adjusted = u64::from(255 - opcode_base);
                        let op_adv = adjusted / u64::from(line_range);
                        let total_ops = state.op_index.saturating_add(op_adv);
                        state.address = state.address.saturating_add(
                            (total_ops / max_ops_per_inst).saturating_mul(min_inst_len),
                        );

                        state.op_index = total_ops % max_ops_per_inst;
                    }
                    9 => {
                        // DW_LNS_fixed_advance_pc
                        let adv = u64::from(read_u16(unit, pc, endian)?);
                        pc += 2;
                        state.address = state.address.saturating_add(adv);
                        state.op_index = 0;
                    }
                    12 => {
                        // DW_LNS_set_isa
                        let _ = read_dwarf_uleb128(unit, &mut pc)?;
                    }
                    other => {
                        let arg_count = std_op_lengths
                            .get(usize::from(other - 1))
                            .copied()
                            .unwrap_or(0);
                        for _ in 0..arg_count {
                            let _ = read_dwarf_uleb128(unit, &mut pc)?;
                        }
                    }
                }
            } else {
                // Special opcode
                if line_range == 0 {
                    return Err(ElfError::InvalidDwarf);
                }

                let adjusted = u64::from(opcode - opcode_base);
                let op_adv = adjusted / u64::from(line_range);
                let line_inc = line_base + (adjusted % u64::from(line_range)).cast_signed();

                let total_ops = state.op_index.saturating_add(op_adv);
                state.address = state
                    .address
                    .saturating_add((total_ops / max_ops_per_inst).saturating_mul(min_inst_len));
                state.op_index = total_ops % max_ops_per_inst;
                state.line = state.line.saturating_add(line_inc);

                if let Some(row) =
                    match_prev_row(prev_row, state.address, addr, dirs_blob, files_blob)
                {
                    return Ok(Some(row));
                }

                prev_row = Some(state);
            }
        }
    }

    Ok(None)
}
