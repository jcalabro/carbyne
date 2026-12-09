#![no_std]
#![no_main]
#![allow(unsafe_code)]
// `rela` and `relr` are the ELF names of the two relocation tables.
#![allow(clippy::similar_names)]

// Runs `__carbyne_relocate`, the assembly `_start` calls to relocate a static-pie image,
// on synthetic ELF images and compares the result byte for byte with a safe model. Each
// image sits against an inaccessible page, so a read or write outside it faults.

#[cfg(not(target_os = "linux"))]
carbyne_sys::entry!(main);

#[cfg(not(target_os = "linux"))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"relocation_model skipped (linux-only)\n");
    0
}

#[cfg(target_os = "linux")]
mod linux_only {
    use carbyne_sys::ProcessArgs;
    use carbyne_sys::os::mem::{MemProt, protect};
    use core::ptr::NonNull;

    carbyne_sys::entry!(main);

    unsafe extern "C" {
        fn __carbyne_relocate(image: *mut u8, len: usize) -> usize;
    }

    const UNSUPPORTED: usize = 1;
    const BAD_ENTRY: usize = 2;
    const BOUNDS: usize = 3;
    const BAD_TYPE: usize = 4;
    const BAD_TARGET: usize = 5;

    const PT_LOAD: u64 = 1;
    const PT_DYNAMIC: u64 = 2;
    const PT_INTERP: u64 = 3;
    const PT_NOTE: u64 = 4;

    const DT_NULL: u64 = 0;
    const DT_SYMTAB: u64 = 6;
    const DT_RELA: u64 = 7;
    const DT_RELASZ: u64 = 8;
    const DT_RELAENT: u64 = 9;
    const DT_REL: u64 = 17;
    const DT_JMPREL: u64 = 23;
    const DT_RELRSZ: u64 = 35;
    const DT_RELR: u64 = 36;
    const DT_RELRENT: u64 = 37;

    #[cfg(target_arch = "x86_64")]
    const R_RELATIVE: u64 = 8;
    #[cfg(target_arch = "aarch64")]
    const R_RELATIVE: u64 = 1027;

    const MAX_LEN: usize = 1024;

    // Largest page size either architecture runs with.
    const PAGE: usize = 65536;

    #[repr(C, align(65536))]
    struct Arena([u8; 3 * PAGE]);

    // Images run in the middle page; `main` makes the outer two inaccessible.
    static mut ARENA: Arena = Arena([0; 3 * PAGE]);

    #[derive(Clone, Copy)]
    struct Image {
        bytes: [u8; MAX_LEN],
        len: usize,
    }

    // Accesses panic outside `len`, so the model cannot stray outside the image either.
    impl Image {
        fn get(&self, offset: u64) -> u64 {
            let mut word = [0; 8];
            word.copy_from_slice(&self.bytes[..self.len][to_usize(offset)..][..8]);
            u64::from_le_bytes(word)
        }

        fn put(&mut self, offset: u64, value: u64) {
            self.bytes[..self.len][to_usize(offset)..][..8].copy_from_slice(&value.to_le_bytes());
        }

        fn put16(&mut self, offset: u64, value: u16) {
            self.bytes[..self.len][to_usize(offset)..][..2].copy_from_slice(&value.to_le_bytes());
        }

        fn put_phdr(&mut self, index: u64, p_type: u64, p_offset: u64, p_vaddr: u64) {
            let at = self.get(32) + index * 56;
            self.put(at, p_type);
            self.put(at + 8, p_offset);
            self.put(at + 16, p_vaddr);
        }

        const fn len64(&self) -> u64 {
            self.len as u64
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn to_usize(value: u64) -> usize {
        value as usize
    }

    /// What `__carbyne_relocate` must do to `image` when it is mapped at address `base`.
    fn model(image: &mut Image, base: u64) -> Result<(), usize> {
        let len = image.len64();
        ensure(len >= 64, BOUNDS)?;

        let phoff = image.get(32);
        let phnum = image.get(56) & 0xffff;
        ensure(phoff <= len && phnum * 56 <= len - phoff, BOUNDS)?;

        let mut image_vaddr = None;
        let mut dynamic = None;
        for index in 0..phnum {
            let ph = phoff + index * 56;
            match image.get(ph) & 0xffff_ffff {
                PT_LOAD if image.get(ph + 8) == 0 => image_vaddr = Some(image.get(ph + 16)),
                PT_DYNAMIC => dynamic = Some(image.get(ph + 16)),
                PT_INTERP => return Err(UNSUPPORTED),
                _ => {}
            }
        }

        let Some(mut entry) = dynamic else {
            return Ok(());
        };
        let image_vaddr = image_vaddr.ok_or(BOUNDS)?;

        let offset = |vaddr: u64| vaddr.wrapping_sub(image_vaddr);
        let bias = base.wrapping_sub(image_vaddr);

        let (mut rela, mut rela_size, mut relr, mut relr_size) = (u64::MAX, 0, u64::MAX, 0);
        loop {
            ensure(offset(entry) <= len - 16, BOUNDS)?;
            let (tag, value) = (image.get(offset(entry)), image.get(offset(entry) + 8));
            entry = entry.wrapping_add(16);

            match tag {
                DT_NULL => break,
                DT_RELA => rela = value,
                DT_RELASZ => rela_size = value,
                DT_RELR => relr = value,
                DT_RELRSZ => relr_size = value,
                DT_RELAENT => ensure(value == 24, BAD_ENTRY)?,
                DT_RELRENT => ensure(value == 8, BAD_ENTRY)?,
                DT_REL | DT_JMPREL => return Err(UNSUPPORTED),
                _ => {}
            }
        }

        if rela_size != 0 {
            ensure(rela_size.is_multiple_of(24), BAD_ENTRY)?;
            ensure(rela_size <= len && offset(rela) <= len - rela_size, BOUNDS)?;

            for index in 0..rela_size / 24 {
                let at = offset(rela) + index * 24;
                ensure(image.get(at + 8) == R_RELATIVE, BAD_TYPE)?;

                let target = offset(image.get(at));
                ensure(target <= len - 8, BAD_TARGET)?;
                image.put(target, bias.wrapping_add(image.get(at + 16)));
            }
        }

        if relr_size != 0 {
            ensure(relr_size.is_multiple_of(8), BAD_ENTRY)?;
            ensure(relr_size <= len && offset(relr) <= len - relr_size, BOUNDS)?;

            let add_bias = |image: &mut Image, vaddr: u64| -> Result<(), usize> {
                let target = offset(vaddr);
                ensure(target <= len - 8, BAD_TARGET)?;
                image.put(target, image.get(target).wrapping_add(bias));
                Ok(())
            };

            // A bitmap before any address entry starts past the image.
            let mut next = image_vaddr.wrapping_add(len - 7);
            for index in 0..relr_size / 8 {
                let word = image.get(offset(relr) + index * 8);
                if word & 1 == 0 {
                    add_bias(image, word)?;
                    next = word.wrapping_add(8);
                    continue;
                }

                for bit in 0..63 {
                    if word >> 1 >> bit & 1 == 1 {
                        add_bias(image, next.wrapping_add(bit * 8))?;
                    }
                }
                next = next.wrapping_add(504);
            }
        }

        Ok(())
    }

    /// Address `image` runs at: against the start or the end of the arena's middle page.
    fn run_address(image: &Image, at_end: bool) -> *mut u8 {
        let offset = if at_end { 2 * PAGE - image.len } else { PAGE };
        (&raw mut ARENA).cast::<u8>().wrapping_add(offset)
    }

    /// Relocates a copy of `image` with the assembly and returns its status and the result,
    /// or `Err` if the model disagrees on either.
    fn relocate(image: &Image, at_end: bool) -> Result<(usize, Image), i32> {
        let at = run_address(image, at_end);

        let mut expected = *image;
        let expected_status = model(&mut expected, at.addr() as u64).err().unwrap_or(0);

        // SAFETY: `at..at + len` lies inside the arena's middle page, which nothing else uses.
        let run = unsafe { core::slice::from_raw_parts_mut(at, image.len) };
        run.copy_from_slice(&image.bytes[..image.len]);

        // SAFETY: `__carbyne_relocate` reads and writes only `at..at + len`.
        let status = unsafe { __carbyne_relocate(at, image.len) };

        check(status == expected_status, 41)?;
        check(*run == expected.bytes[..image.len], 42)?;

        Ok((status, expected))
    }

    /// Link-time address of the hand-built image, so it also covers `--image-base`.
    const LINKED_AT: u64 = 0x0001_0000;

    /// A well-formed image with every table the relocator applies and no `PT_PHDR`.
    fn sample() -> Image {
        let mut image = Image {
            bytes: [0; MAX_LEN],
            len: 0x220,
        };

        for (byte, value) in image.bytes.iter_mut().zip((1..=251).cycle()) {
            *byte = value;
        }

        image.put(32, 64);
        image.put16(56, 3);
        image.put_phdr(0, PT_NOTE, 0, 0);
        image.put_phdr(1, PT_LOAD, 0, LINKED_AT);
        image.put_phdr(2, PT_DYNAMIC, 0x100, LINKED_AT + 0x100);

        let dynamic = [
            (DT_SYMTAB, 0),
            (DT_RELA, LINKED_AT + 0x180),
            (DT_RELASZ, 48),
            (DT_RELAENT, 24),
            (DT_RELR, LINKED_AT + 0x1c0),
            (DT_RELRSZ, 16),
            (DT_RELRENT, 8),
            (DT_NULL, 0),
        ];
        for (at, (tag, value)) in (0x100..).step_by(16).zip(dynamic) {
            image.put(at, tag);
            image.put(at + 8, value);
        }

        // RELA: an unaligned word, and the last word of the image.
        let rela = [(0x201, 0x1234), (0x218, 8u64.wrapping_neg())];
        for (at, (target, addend)) in (0x180..).step_by(24).zip(rela) {
            image.put(at, LINKED_AT + target);
            image.put(at + 8, R_RELATIVE);
            image.put(at + 16, addend);
        }

        // RELR: the word at 0x1d0, then a bitmap for the words at 0x1d8 and 0x1e8.
        image.put(0x1c0, LINKED_AT + 0x1d0);
        image.put(0x1c8, 1 | (0b101 << 1));

        image
    }

    /// Checks the sample against expectations worked out by hand, not by the model.
    fn check_sample(at_end: bool) -> Result<(), i32> {
        let image = sample();
        let bias = (run_address(&image, at_end).addr() as u64).wrapping_sub(LINKED_AT);

        let mut expected = image;
        for target in [0x1d0, 0x1d8, 0x1e8] {
            expected.put(target, image.get(target).wrapping_add(bias));
        }
        expected.put(0x201, bias.wrapping_add(0x1234));
        expected.put(0x218, bias.wrapping_sub(8));

        let (status, relocated) = relocate(&image, at_end)?;
        check(status == 0, 43)?;
        check(relocated.bytes == expected.bytes, 44)
    }

    /// One change to the sample and the status it must produce.
    type Case = (usize, fn(&mut Image));

    const CASES: [Case; 27] = [
        // Nothing to relocate.
        (0, |image| image.put_phdr(2, PT_NOTE, 0, 0)),
        (0, |image| image.put16(56, 0)),
        (0, |image| image.put(0x128, 0)),
        // The last pointer-sized slots of the image are still inside it.
        (0, |image| image.put(0x180, LINKED_AT + 0x218)),
        (0, |image| {
            image.put(0x1c0, LINKED_AT + 0x218);
            image.put(0x1c8, 1);
        }),
        (UNSUPPORTED, |image| image.put_phdr(0, PT_INTERP, 0, 0)),
        (UNSUPPORTED, |image| image.put(0x100, DT_REL)),
        (UNSUPPORTED, |image| image.put(0x100, DT_JMPREL)),
        (BAD_ENTRY, |image| image.put(0x138, 16)),
        (BAD_ENTRY, |image| image.put(0x168, 16)),
        (BAD_ENTRY, |image| image.put(0x128, 47)),
        (BAD_ENTRY, |image| image.put(0x158, 12)),
        (BOUNDS, |image| image.len = 63),
        (BOUNDS, |image| image.put(32, 0x221)),
        (BOUNDS, |image| image.put16(56, 9)),
        (BOUNDS, |image| {
            image.put_phdr(1, PT_LOAD, 0x1000, LINKED_AT);
        }),
        (BOUNDS, |image| {
            image.put_phdr(2, PT_DYNAMIC, 0, LINKED_AT + 0x218);
        }),
        (BOUNDS, |image| image.put(0x170, DT_SYMTAB)),
        (BOUNDS, |image| image.put(0x110, DT_SYMTAB)),
        // A table that ends one byte past the image, then one that ends exactly at it and so
        // fails later, on its filler contents.
        (BOUNDS, |image| image.put(0x118, LINKED_AT + 0x1f1)),
        (BAD_TYPE, |image| image.put(0x118, LINKED_AT + 0x1f0)),
        (BOUNDS, |image| image.put(0x148, LINKED_AT + 0x211)),
        (BAD_TARGET, |image| image.put(0x148, LINKED_AT + 0x210)),
        (BAD_TYPE, |image| image.put(0x1a0, R_RELATIVE | (1 << 32))),
        (BAD_TARGET, |image| image.put(0x180, LINKED_AT + 0x219)),
        (BAD_TARGET, |image| image.put(0x1c0, LINKED_AT - 8)),
        // A bitmap with no address entry before it.
        (BAD_TARGET, |image| image.put(0x1c0, 3)),
    ];

    struct Rng(u64);

    impl Rng {
        const fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        const fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }

        const fn pick(&mut self, choices: &[u64]) -> u64 {
            choices[to_usize(self.below(choices.len() as u64))]
        }
    }

    /// A random image: usually well formed, often with one field replaced by a boundary value.
    fn random_image(rng: &mut Rng, at_end: bool) -> Image {
        let mut image = Image {
            bytes: [0; MAX_LEN],
            len: 640 + to_usize(rng.below(385)),
        };
        let len = image.len64();

        for chunk in image.bytes.as_chunks_mut().0 {
            *chunk = rng.next().to_le_bytes();
        }

        // Linked at 0, at a fixed base, where it runs (bias 0), or anywhere.
        let run_at = run_address(&image, at_end).addr() as u64;
        let (page, anywhere) = (rng.next() & !0xfff, rng.next());
        let linked_at = rng.pick(&[0, 0, LINKED_AT, run_at, page, anywhere]);

        image.put(32, 64);
        image.put16(56, 4);
        let load = rng.below(4);
        let dynamic = (load + 1 + rng.below(3)) % 4;
        for index in 0..4 {
            image.put_phdr(index, rng.pick(&[PT_NOTE, PT_LOAD, 6]), 0x1000, rng.next());
        }
        image.put_phdr(load, PT_LOAD, 0, linked_at);
        image.put_phdr(dynamic, PT_DYNAMIC, 0, linked_at.wrapping_add(288));

        let rela_count = rng.below(4);
        let relr_count = rng.below(5);
        let (rela_at, relr_at, data_at) = (448, 520, 552);

        let mut tags = [
            (DT_RELA, linked_at.wrapping_add(rela_at)),
            (DT_RELASZ, rela_count * 24),
            (DT_RELAENT, 24),
            (DT_RELR, linked_at.wrapping_add(relr_at)),
            (DT_RELRSZ, relr_count * 8),
            (DT_RELRENT, 8),
            (DT_SYMTAB, rng.next()),
            (0x6fff_fffb, rng.next()),
            (DT_NULL, 0),
        ];
        for index in (1..8).rev() {
            tags.swap(index, to_usize(rng.below(index as u64 + 1)));
        }
        for (at, (tag, value)) in (288..).step_by(16).zip(tags) {
            image.put(at, tag);
            image.put(at + 8, value);
        }

        for index in 0..rela_count {
            let at = rela_at + index * 24;
            image.put(at, linked_at.wrapping_add(rng.below(len - 7)));
            image.put(at + 8, R_RELATIVE);
        }

        // Mostly an address entry then a sparse bitmap, which stays inside the image.
        let mut word = data_at + rng.below(4) * 8;
        for index in 0..relr_count {
            let entry = if index % 2 == 0 && rng.below(8) != 0 {
                word += rng.below(8) * 16;
                linked_at.wrapping_add(word)
            } else {
                (rng.next() & rng.next() & rng.next() & 0xfff) | 1
            };
            image.put(relr_at + index * 8, entry);
        }

        if rng.below(2) == 0 {
            let anything = rng.next();
            let value = rng.pick(&[
                0,
                1,
                PT_INTERP,
                8,
                16,
                24,
                DT_REL,
                DT_JMPREL,
                len,
                len - 7,
                len - 8,
                linked_at,
                linked_at.wrapping_sub(1),
                linked_at.wrapping_sub(8),
                linked_at.wrapping_add(len),
                linked_at.wrapping_add(len - 7),
                linked_at.wrapping_add(len - 8),
                linked_at.wrapping_add(len - 16),
                u64::MAX,
                anything,
            ]);
            image.put(rng.below(data_at / 8) * 8, value);
        }

        image
    }

    const fn check(cond: bool, code: i32) -> Result<(), i32> {
        if cond { Ok(()) } else { Err(code) }
    }

    const fn ensure(cond: bool, status: usize) -> Result<(), usize> {
        if cond { Ok(()) } else { Err(status) }
    }

    fn run() -> Result<(), i32> {
        for page in [0, 2 * PAGE] {
            let guard = NonNull::new((&raw mut ARENA).cast::<u8>().wrapping_add(page)).ok_or(40)?;
            // SAFETY: `guard..guard + PAGE` is a page-aligned part of `ARENA` that nothing reads.
            unsafe { protect(guard, PAGE, MemProt::NONE) }.map_err(|_| 40)?;
        }

        for at_end in [false, true] {
            check_sample(at_end)?;

            for (index, (expected, change)) in (0..).zip(CASES) {
                let mut image = sample();
                change(&mut image);
                let (status, _) = relocate(&image, at_end)?;
                check(status == expected, 50 + index)?;
            }
        }

        // The random images must reach every outcome, and mostly the relocating ones.
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut outcomes = [0u32; 6];
        let mut relocated = 0u32;
        for iteration in 0..20_000u32 {
            let at_end = iteration % 2 == 1;
            let image = random_image(&mut rng, at_end);
            let Ok((status, after)) = relocate(&image, at_end) else {
                return Err(report(iteration));
            };

            outcomes[status] += 1;
            relocated += u32::from(status == 0 && after.bytes != image.bytes);
        }

        check(relocated >= 5_000, 45)?;
        check(outcomes.iter().all(|&count| count >= 100), 46)
    }

    /// Names the failing random image on stderr.
    fn report(iteration: u32) -> i32 {
        let mut line = *b"relocation_model: image 00000000 differs from the model\n";
        let mut digits = iteration;
        for slot in line[24..32].iter_mut().rev() {
            *slot = b"0123456789"[(digits % 10) as usize];
            digits /= 10;
        }

        let _ = carbyne_sys::write_stderr_all(&line);
        47
    }

    fn main(_args: ProcessArgs) -> i32 {
        match run() {
            Ok(()) => {
                let _ = carbyne_sys::write_stdout_all(b"relocation_model ok\n");
                0
            }
            Err(code) => code,
        }
    }
}
