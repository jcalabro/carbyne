#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation)]

use core::mem::MaybeUninit;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_debug::{
    DiffOp, Elf64View, ElfEndian, ElfError, HexdumpOptions, elf, find_line_for_addr,
    format_byte_diff, format_hexdump, format_unified_diff, myers_diff_in, patience_diff_in,
};
use carbyne_sys::{ProcessArgs, invariant};

carbyne_sys::entry!(main);

struct Lcg(u64);

impl Lcg {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    const fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }

        ((self.next_u64() >> 16) as usize) % bound
    }
}

fn verify_ops_reconstruct<T: Copy + Eq>(a: &[T], b: &[T], ops: &[DiffOp], scratch_out: &mut [T]) {
    let mut a_pos = 0usize;
    let mut b_pos = 0usize;
    let mut out_len = 0usize;

    for &op in ops {
        match op {
            DiffOp::Equal {
                a_start,
                b_start,
                len,
            } => {
                invariant!(len > 0, "zero-length Equal op");
                invariant!(a_start == a_pos, "Equal a_start discontinuity");
                invariant!(b_start == b_pos, "Equal b_start discontinuity");

                for i in 0..len {
                    invariant!(a[a_start + i] == b[b_start + i], "Equal element mismatch");
                    scratch_out[out_len] = a[a_start + i];
                    out_len += 1;
                }

                a_pos += len;
                b_pos += len;
            }
            DiffOp::Delete { a_start, len } => {
                invariant!(len > 0, "zero-length Delete op");
                invariant!(a_start == a_pos, "Delete a_start discontinuity");
                a_pos += len;
            }
            DiffOp::Insert { b_start, len } => {
                invariant!(len > 0, "zero-length Insert op");
                invariant!(b_start == b_pos, "Insert b_start discontinuity");
                for i in 0..len {
                    scratch_out[out_len] = b[b_start + i];
                    out_len += 1;
                }

                b_pos += len;
            }
        }
    }

    invariant!(a_pos == a.len(), "ops did not consume all of a");
    invariant!(b_pos == b.len(), "ops did not consume all of b");
    invariant!(out_len == b.len(), "reconstructed length mismatch");
    invariant!(&scratch_out[..out_len] == b, "reconstructed slice != b");
}

/// Exact O(NM) edit distance (insert + delete only) for small sequences to verify Myers minimality.
fn exact_edit_distance(a: &[u8], b: &[u8]) -> usize {
    let n = a.len();
    let m = b.len();
    let mut dp = [0u16; 40 * 40];
    for i in 0..=n {
        dp[i * (m + 1)] = i as u16;
    }

    for (j, slot) in dp.iter_mut().enumerate().take(m + 1) {
        *slot = j as u16;
    }

    for i in 1..=n {
        for j in 1..=m {
            let cost = if a[i - 1] == b[j - 1] {
                dp[(i - 1) * (m + 1) + (j - 1)]
            } else {
                let del = dp[(i - 1) * (m + 1) + j] + 1;
                let ins = dp[i * (m + 1) + (j - 1)] + 1;
                del.min(ins)
            };

            dp[i * (m + 1) + j] = cost;
        }
    }

    usize::from(dp[n * (m + 1) + m])
}

fn ops_edit_distance(ops: &[DiffOp]) -> usize {
    let mut d = 0usize;
    for &op in ops {
        match op {
            DiffOp::Delete { len, .. } | DiffOp::Insert { len, .. } => d += len,
            DiffOp::Equal { .. } => {}
        }
    }

    d
}

fn test_hexdump_and_byte_diff() {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);

    // Canonical hexdump with duplicate line collapsing and partial final line.
    let mut data = [0u8; 53];
    for (i, slot) in data[..16].iter_mut().enumerate() {
        *slot = b'A' + (i as u8);
    }

    // Two identical 16-byte lines of 0x00 -> second collapses to `*`.
    for slot in &mut data[48..53] {
        *slot = b'!';
    }

    let n = format_hexdump(&data, HexdumpOptions::canonical(), &mut buf).unwrap();
    let out = core::str::from_utf8(buf.as_bytes()).unwrap();
    invariant!(n == out.len() && n > 0, "hexdump wrote bytes");

    invariant!(
        out.contains(
            "00000000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  |ABCDEFGHIJKLMNOP|\n"
        ),
        "first line matches canonical hexdump -C"
    );

    invariant!(
        out.contains(
            "00000010  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n*\n"
        ),
        "duplicate zero row collapsed to *"
    );

    invariant!(
        out.contains("00000030  21 21 21 21 21                                    |!!!!!|\n"),
        "partial final row aligned ASCII gutter"
    );

    // Byte diff highlights only differing bytes with `^^`.
    buf.clear();
    let a = b"0123456789abcdefhello_world_aaaa";
    let b = b"0123456789abcdefhello_WORLD_aa";
    let dn = format_byte_diff(a, b, HexdumpOptions::canonical(), &mut buf).unwrap();
    let diff_str = core::str::from_utf8(buf.as_bytes()).unwrap();
    invariant!(dn == diff_str.len(), "byte diff length");

    invariant!(
        diff_str.starts_with("...\n- 00000010"),
        "equal row collapsed"
    );

    invariant!(diff_str.contains("+ 00000010"), "plus row present");
    invariant!(diff_str.contains("^^"), "carets mark differing bytes");
    invariant!(diff_str.contains("--"), "missing bytes past EOF marked --");
}

#[allow(clippy::too_many_lines)]
fn test_myers_and_patience_diff(args: &ProcessArgs) {
    let map_bytes = if cfg!(miri) { 128 * 1024 } else { 1024 * 1024 };
    let sc_bytes = if cfg!(miri) { 32 * 1024 } else { 256 * 1024 };
    let mut map = MemoryMap::new(map_bytes, args).unwrap();
    let mut root = map.arena();
    let mut scratch = root.carve_scratch(sc_bytes, Align::of::<u128>()).unwrap();
    let mut out_scratch = root.carve_scratch(sc_bytes, Align::of::<u128>()).unwrap();

    // 1. Randomized property tests comparing Myers against exact DP edit distance
    //    and verifying both Myers and Patience reconstruct `b` identically.
    let mut rng = Lcg::new(0xD1FF_5EED_CAFE_BABEu64);
    let mut a_buf = [0u8; 48];
    let mut b_buf = [0u8; 48];
    let mut recon = [0u8; 64];

    let diff_cases = if cfg!(miri) { 10usize } else { 300usize };
    let max_seq_len = if cfg!(miri) { 16usize } else { 36usize };
    for case in 0..diff_cases {
        let mut arena = out_scratch.scope();
        let alphabet = match case % 4 {
            0 => 2usize,
            1 => 4,
            2 => 10,
            _ => 26,
        };

        let n = rng.next_usize(max_seq_len);
        let m = rng.next_usize(max_seq_len);
        for slot in &mut a_buf[..n] {
            *slot = rng.next_usize(alphabet) as u8;
        }

        for slot in &mut b_buf[..m] {
            *slot = rng.next_usize(alphabet) as u8;
        }

        let a = &a_buf[..n];
        let b = &b_buf[..m];

        let m_ops = myers_diff_in(a, b, &mut arena, &mut scratch).unwrap();
        verify_ops_reconstruct(a, b, m_ops, &mut recon);
        let expected_d = exact_edit_distance(a, b);
        let actual_d = ops_edit_distance(m_ops);

        invariant!(
            actual_d == expected_d,
            "Myers edit distance must be globally minimal"
        );

        let p_ops = patience_diff_in(a, b, &mut arena, &mut scratch).unwrap();
        verify_ops_reconstruct(a, b, p_ops, &mut recon);
    }

    // 2. Classic Patience diff structural test (swapped function bodies with repeated `{`/`}`).
    let mut arena = out_scratch.scope();
    let old_lines: &[&str] = &[
        "fn alpha() {",
        "    let x = 1;",
        "}",
        "",
        "fn beta() {",
        "    let y = 2;",
        "}",
    ];

    let new_lines: &[&str] = &[
        "fn alpha() {",
        "    let x = 1;",
        "    let z = 3;",
        "}",
        "",
        "fn gamma() {",
        "    let g = 9;",
        "}",
        "",
        "fn beta() {",
        "    let y = 2;",
        "}",
    ];

    let p_ops = patience_diff_in(old_lines, new_lines, &mut arena, &mut scratch).unwrap();
    let mut line_recon = [""; 32];
    verify_ops_reconstruct(old_lines, new_lines, p_ops, &mut line_recon);

    // 3. Unified diff formatting check on unambiguous unique-line diff (matches GNU `diff -u`
    //    and Python `difflib.unified_diff` byte-for-byte).
    let u_a: &[&str] = &["line1", "line2", "line3", "line4", "line5", "line6"];
    let u_b: &[&str] = &["line1", "line2", "LINE3", "line4", "line5", "line6"];
    let u_ops = myers_diff_in(u_a, u_b, &mut arena, &mut scratch).unwrap();
    let mut u_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut u_buf = ByteBuf::from_uninit_slice(&mut u_raw);
    let u_len = format_unified_diff("a/f.txt", "b/f.txt", u_a, u_b, u_ops, 2, &mut u_buf).unwrap();
    let unified = core::str::from_utf8(u_buf.as_bytes()).unwrap();
    let expected_unified = "\
--- a/f.txt
+++ b/f.txt
@@ -1,5 +1,5 @@
 line1
 line2
-line3
+LINE3
 line4
 line5
";
    invariant!(u_len == expected_unified.len(), "unified diff length");

    invariant!(
        unified == expected_unified,
        "unified diff matches GNU diff -u byte-for-byte"
    );

    // Also format the Patience diff output and check headers + inserted lines.
    u_buf.clear();
    let _ = format_unified_diff(
        "a/demo.rs",
        "b/demo.rs",
        old_lines,
        new_lines,
        p_ops,
        5,
        &mut u_buf,
    )
    .unwrap();
    let unified_p = core::str::from_utf8(u_buf.as_bytes()).unwrap();

    invariant!(
        unified_p.starts_with("--- a/demo.rs\n+++ b/demo.rs\n@@ -1,7 +1,12 @@\n"),
        "patience unified diff header covers full 7->12 file"
    );

    invariant!(
        unified_p.contains("+    let z = 3;\n"),
        "added line present"
    );

    invariant!(unified_p.contains("+fn gamma() {\n"), "gamma hunk present");

    // 4. Identical sequences emit 0 bytes of unified diff.
    u_buf.clear();
    let eq_ops = myers_diff_in(old_lines, old_lines, &mut arena, &mut scratch).unwrap();
    let eq_len =
        format_unified_diff("a", "b", old_lines, old_lines, eq_ops, 3, &mut u_buf).unwrap();
    invariant!(eq_len == 0, "identical inputs emit empty unified diff");
}

fn push_u16_le(buf: &mut [u8], pos: &mut usize, v: u16) {
    buf[*pos..*pos + 2].copy_from_slice(&v.to_le_bytes());
    *pos += 2;
}

fn push_u32_le(buf: &mut [u8], pos: &mut usize, v: u32) {
    buf[*pos..*pos + 4].copy_from_slice(&v.to_le_bytes());
    *pos += 4;
}

fn push_u64_le(buf: &mut [u8], pos: &mut usize, v: u64) {
    buf[*pos..*pos + 8].copy_from_slice(&v.to_le_bytes());
    *pos += 8;
}

/// Builds a synthetic valid ELF64 LE binary containing:
/// - `PT_LOAD` + `PT_NOTE` (GNU Build ID)
/// - Sections: NULL, `.shstrtab`, `.strtab`, `.symtab`, `.note.gnu.build-id`, `.debug_line`
#[allow(clippy::too_many_lines)]
fn build_synthetic_elf(out: &mut [u8]) -> usize {
    for b in out.iter_mut() {
        *b = 0;
    }

    // Section payloads placed cleanly at fixed aligned offsets after headers.
    // Layout:
    //   0x000..0x040: Elf64_Ehdr (64B)
    //   0x040..0x0B0: 2 x Elf64_Phdr (112B)
    //   0x100..0x180: .shstrtab
    //   0x180..0x1C0: .strtab
    //   0x200..0x260: .symtab (3 symbols: NULL, `foo`, `bar`)
    //   0x280..0x2C0: .note.gnu.build-id
    //   0x300..0x380: .debug_line (DWARF v4 unit)
    //   0x400..0x580: 6 x Elf64_Shdr (384B)
    let shstrtab = b"\0.shstrtab\0.strtab\0.symtab\0.note.gnu.build-id\0.debug_line\0";
    out[0x100..0x100 + shstrtab.len()].copy_from_slice(shstrtab);

    let strtab = b"\0foo\0bar\0";
    out[0x180..0x180 + strtab.len()].copy_from_slice(strtab);

    // .symtab (entry size 24): [0]=NULL, [1]=foo @ 0x401000 len 0x40, [2]=bar @ 0x401040 len 0x20
    let mut sp = 0x200 + 24;
    push_u32_le(out, &mut sp, 1); // "foo"
    out[sp] = 0x12; // STB_GLOBAL | STT_FUNC
    out[sp + 1] = 0;
    sp += 2;
    push_u16_le(out, &mut sp, 1);
    push_u64_le(out, &mut sp, 0x0040_1000);
    push_u64_le(out, &mut sp, 0x40);

    push_u32_le(out, &mut sp, 5); // "bar"
    out[sp] = 0x12;
    out[sp + 1] = 0;
    sp += 2;
    push_u16_le(out, &mut sp, 1);
    push_u64_le(out, &mut sp, 0x0040_1040);
    push_u64_le(out, &mut sp, 0x20);

    // .note.gnu.build-id: namesz=4 ("GNU\0"), descsz=8, type=3
    let build_id: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
    let mut np = 0x280;
    push_u32_le(out, &mut np, 4);
    push_u32_le(out, &mut np, 8);
    push_u32_le(out, &mut np, elf::NT_GNU_BUILD_ID);
    out[np..np + 4].copy_from_slice(b"GNU\0");
    np += 4;
    out[np..np + 8].copy_from_slice(&build_id);
    np += 8;
    let note_len = np - 0x280;

    // .debug_line (DWARF v4):
    // Maps:
    //   0x401000..0x401010 -> src/main.rs:10
    //   0x401010..0x401040 -> src/main.rs:25
    let mut dp = 0x300;
    let unit_len_off = dp;
    push_u32_le(out, &mut dp, 0); // patched below
    let unit_body_start = dp;
    push_u16_le(out, &mut dp, 4); // DWARF v4
    let hdr_len_off = dp;
    push_u32_le(out, &mut dp, 0); // patched below
    let hdr_body_start = dp;
    out[dp] = 1; // min_inst_len
    dp += 1;
    out[dp] = 1; // max_ops_per_inst
    dp += 1;
    out[dp] = 1; // default_is_stmt
    dp += 1;
    out[dp] = (-5i8).cast_unsigned(); // line_base
    dp += 1;
    out[dp] = 14; // line_range
    dp += 1;
    out[dp] = 13; // opcode_base
    dp += 1;
    // standard_opcode_lengths (12 entries)
    let std_lens: [u8; 12] = [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];
    out[dp..dp + 12].copy_from_slice(&std_lens);
    dp += 12;
    // include_directories: "src\0\0"
    out[dp..dp + 5].copy_from_slice(b"src\0\0");
    dp += 5;
    // file_names: "main.rs\0", dir=1, mtime=0, size=0, terminator=0
    out[dp..dp + 8].copy_from_slice(b"main.rs\0");
    dp += 8;
    out[dp] = 1; // dir_idx = 1 ("src")
    out[dp + 1] = 0; // mtime
    out[dp + 2] = 0; // size
    out[dp + 3] = 0; // end of files
    dp += 4;
    let hdr_len = (dp - hdr_body_start) as u32;
    out[hdr_len_off..hdr_len_off + 4].copy_from_slice(&hdr_len.to_le_bytes());

    // Line program:
    // DW_LNE_set_address(0x401000)
    out[dp] = 0;
    out[dp + 1] = 9;
    out[dp + 2] = 2;
    dp += 3;
    push_u64_le(out, &mut dp, 0x0040_1000);
    // DW_LNS_advance_line(+9) -> line 10
    out[dp] = 3;
    out[dp + 1] = 9;
    dp += 2;
    // DW_LNS_set_column(4)
    out[dp] = 5;
    out[dp + 1] = 4;
    dp += 2;
    // DW_LNS_copy -> row (0x401000, line 10, col 4)
    out[dp] = 1;
    dp += 1;
    // DW_LNS_advance_pc(0x10)
    out[dp] = 2;
    out[dp + 1] = 0x10;
    dp += 2;
    // DW_LNS_advance_line(+15) -> line 25
    out[dp] = 3;
    out[dp + 1] = 15;
    dp += 2;
    // DW_LNS_copy -> row (0x401010, line 25, col 4)
    out[dp] = 1;
    dp += 1;
    // DW_LNS_advance_pc(0x30) -> 0x401040
    out[dp] = 2;
    out[dp + 1] = 0x30;
    dp += 2;
    // DW_LNE_end_sequence
    out[dp] = 0;
    out[dp + 1] = 1;
    out[dp + 2] = 1;
    dp += 3;

    let unit_len = (dp - unit_body_start) as u32;
    out[unit_len_off..unit_len_off + 4].copy_from_slice(&unit_len.to_le_bytes());
    let debug_line_len = dp - 0x300;

    // ELF64 Header
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    let mut hp = 16;
    push_u16_le(out, &mut hp, 2); // ET_EXEC
    push_u16_le(out, &mut hp, 62); // EM_X86_64
    push_u32_le(out, &mut hp, 1); // EV_CURRENT
    push_u64_le(out, &mut hp, 0x0040_1000); // e_entry
    push_u64_le(out, &mut hp, 0x40); // e_phoff
    push_u64_le(out, &mut hp, 0x400); // e_shoff
    push_u32_le(out, &mut hp, 0); // e_flags
    push_u16_le(out, &mut hp, 64); // e_ehsize
    push_u16_le(out, &mut hp, 56); // e_phentsize
    push_u16_le(out, &mut hp, 2); // e_phnum
    push_u16_le(out, &mut hp, 64); // e_shentsize
    push_u16_le(out, &mut hp, 6); // e_shnum
    push_u16_le(out, &mut hp, 1); // e_shstrndx = 1 (.shstrtab)

    // Program Headers
    let mut pp = 0x40;
    // Phdr 0: PT_LOAD vaddr=0x401000 off=0x0 filesz=0x580
    push_u32_le(out, &mut pp, elf::PT_LOAD);
    push_u32_le(out, &mut pp, 5);
    push_u64_le(out, &mut pp, 0);
    push_u64_le(out, &mut pp, 0x0040_1000);
    push_u64_le(out, &mut pp, 0x0040_1000);
    push_u64_le(out, &mut pp, 0x580);
    push_u64_le(out, &mut pp, 0x1000);
    push_u64_le(out, &mut pp, 0x1000);

    // Phdr 1: PT_NOTE off=0x280 filesz=note_len align=4
    push_u32_le(out, &mut pp, elf::PT_NOTE);
    push_u32_le(out, &mut pp, 4);
    push_u64_le(out, &mut pp, 0x280);
    push_u64_le(out, &mut pp, 0x0040_1280);
    push_u64_le(out, &mut pp, 0x0040_1280);
    push_u64_le(out, &mut pp, note_len as u64);
    push_u64_le(out, &mut pp, note_len as u64);
    push_u64_le(out, &mut pp, 4);

    // Section Headers (6 x 64B starting at 0x400)
    // Helper to write one Shdr64
    let write_shdr = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      shtype: u32,
                      off: u64,
                      size: u64,
                      link: u32,
                      entsize: u64| {
        let mut p = 0x400 + idx * 64;
        push_u32_le(buf, &mut p, name);
        push_u32_le(buf, &mut p, shtype);
        push_u64_le(buf, &mut p, 0); // flags
        push_u64_le(buf, &mut p, 0); // addr
        push_u64_le(buf, &mut p, off);
        push_u64_le(buf, &mut p, size);
        push_u32_le(buf, &mut p, link);
        push_u32_le(buf, &mut p, 0); // info
        push_u64_le(buf, &mut p, 4); // align
        push_u64_le(buf, &mut p, entsize);
    };

    write_shdr(out, 1, 1, 3, 0x100, shstrtab.len() as u64, 0, 0); // .shstrtab
    write_shdr(out, 2, 11, 3, 0x180, strtab.len() as u64, 0, 0); // .strtab
    write_shdr(out, 3, 19, elf::SHT_SYMTAB, 0x200, 72, 2, 24); // .symtab -> link=2
    write_shdr(out, 4, 27, elf::SHT_NOTE, 0x280, note_len as u64, 0, 0); // .note.gnu.build-id
    write_shdr(out, 5, 46, 1, 0x300, debug_line_len as u64, 0, 0); // .debug_line

    0x580
}

fn test_elf64_and_dwarf() {
    let mut img = [0u8; 0x600];
    let len = build_synthetic_elf(&mut img);
    let view = Elf64View::parse(&img[..len]).unwrap();

    invariant!(view.endian() == ElfEndian::Little, "LE endian");
    invariant!(view.machine() == 62, "EM_X86_64");
    invariant!(view.entry() == 0x0040_1000, "entry address");
    invariant!(view.phnum() == 2 && view.shnum() == 6, "header counts");

    // Virtual address to file offset
    invariant!(
        view.vaddr_to_offset(0x0040_1020) == Some(0x20),
        "vaddr->offset"
    );

    invariant!(
        view.vaddr_to_offset(0x0090_0000).is_none(),
        "unmapped vaddr"
    );

    // Section lookup
    let (_, _, dl) = view.section_by_name(".debug_line").unwrap();
    invariant!(!dl.is_empty(), ".debug_line found");

    // Symbol resolution
    let (name_foo, sym_foo) = view.symbol_for_addr(0x0040_1015).unwrap();
    invariant!(
        name_foo == "foo" && sym_foo.st_value == 0x0040_1000,
        "foo resolved"
    );

    let (name_bar, _) = view.symbol_for_addr(0x0040_1050).unwrap();
    invariant!(name_bar == "bar", "bar resolved");
    invariant!(view.symbol_for_addr(0x0040_2000).is_none(), "unknown addr");

    // GNU Build ID note
    let build_id = view.gnu_build_id().unwrap();
    invariant!(
        build_id == [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE],
        "GNU build ID matches"
    );

    // DWARF .debug_line lookup
    let r1 = view.find_line(0x0040_1004).unwrap().unwrap();
    invariant!(
        r1.dir == "src" && r1.file == "main.rs" && r1.line == 10 && r1.column == 4,
        "DWARF line 10 resolved"
    );

    let r2 = view.find_line(0x0040_1028).unwrap().unwrap();
    invariant!(
        r2.dir == "src" && r2.file == "main.rs" && r2.line == 25,
        "DWARF line 25 resolved"
    );

    invariant!(
        view.find_line(0x0040_1040).unwrap().is_none(),
        "end_sequence exclusive upper bound"
    );

    // Malformed / truncated ELF fuzzing: never panics!
    invariant!(
        Elf64View::parse(&[]).err() == Some(ElfError::Truncated),
        "empty"
    );

    invariant!(
        Elf64View::parse(&[0u8; 64]).err() == Some(ElfError::BadMagic),
        "bad magic"
    );

    let fuzz_iters = if cfg!(miri) { 8usize } else { 200usize };
    let trunc_step = if cfg!(miri) { 47usize } else { 1usize };
    for trunc in (0..len).step_by(trunc_step) {
        let _ = Elf64View::parse(&img[..trunc]);
    }

    let mut rng = Lcg::new(0xE1F6_4F00_0000_0001);
    let mut fuzz = [0u8; 128];
    for _ in 0..fuzz_iters {
        for slot in &mut fuzz {
            *slot = (rng.next_u64() >> 24) as u8;
        }

        fuzz[0..4].copy_from_slice(b"\x7fELF");
        fuzz[4] = 2;
        fuzz[5] = 1;
        fuzz[6] = 1;

        if let Ok(v) = Elf64View::parse(&fuzz) {
            let _ = v.symbol_for_addr(0x1000);
            let _ = v.gnu_build_id();
            let _ = v.find_line(0x1000);
        }

        let _ = find_line_for_addr(&fuzz, ElfEndian::Little, 0x1000);
    }
}

fn main(args: ProcessArgs) -> i32 {
    test_hexdump_and_byte_diff();
    test_myers_and_patience_diff(&args);
    test_elf64_and_dwarf();

    let _ = carbyne_sys::write_stdout_all(b"debug_suite ok\n");
    0
}
