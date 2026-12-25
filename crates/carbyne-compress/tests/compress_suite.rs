#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]

mod vectors;

use core::fmt::Write;

use carbyne_alloc::{Align, Arena, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_compress::deflate::{
    GzipEncoder, deflate_compress_in, gzip_compress_in, gzip_decompress, inflate, zlib_compress_in,
    zlib_decompress,
};
use carbyne_compress::lz4::{
    BlockMaxSize, FrameOptions, compress_block_in, compress_frame_in, decompress_block,
    decompress_frame,
};
use carbyne_compress::tar::{EntryType, TarError, TarReader, TarWriter};
use carbyne_compress::zstd::{zstd_compress_in, zstd_decompress_in};
use carbyne_compress::{CompressError, Level};
use carbyne_path::FileMode;
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

fn test_lz4(arena: &mut Arena<'_>, runner: &mut carbyne_prop::PropRunner) -> i32 {
    let sc_bytes = if cfg!(miri) { 128 * 1024 } else { 512 * 1024 };
    let buf_bytes = if cfg!(miri) { 8 * 1024 } else { 256 * 1024 };
    let Ok(mut scratch) = arena.carve_scratch(sc_bytes, Align::CACHE_LINE) else {
        return 1;
    };

    let Ok(comp_mem) = arena.alloc_uninit::<u8>(buf_bytes) else {
        return 2;
    };

    let Ok(out_mem) = arena.alloc_uninit::<u8>(buf_bytes) else {
        return 3;
    };

    // 1. Block round-trip on empty, tiny, RLE, repetitive text, and pseudo-random incompressible data
    let rle_full = [b'A'; 4096];
    let mut rng = runner.rng_for("lz4_incompressible_sample");
    let mut rand_full = [0u8; 4096];

    let rand_len = if cfg!(miri) { 128 } else { 4096 };
    rng.fill_bytes(&mut rand_full[..rand_len]);

    let rle: &[u8] = if cfg!(miri) {
        &rle_full[..128]
    } else {
        &rle_full
    };

    let rand_data: &[u8] = if cfg!(miri) {
        &rand_full[..128]
    } else {
        &rand_full
    };

    let samples: &[&[u8]] = if cfg!(miri) {
        &[
            b"",
            b"a",
            b"hello world hello world hello world",
            rle,
            rand_data,
        ]
    } else {
        &[
            b"",
            b"a",
            b"hello world",
            vectors::PY_PAYLOAD,
            rle,
            rand_data,
        ]
    };

    for (i, &sample) in samples.iter().enumerate() {
        let mut sc = scratch.scope();
        let mut comp = ByteBuf::from_uninit_slice(comp_mem);
        if compress_block_in(sample, &mut comp, &mut sc).is_err() {
            return 10 + i as i32;
        }

        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        let Ok(n) = decompress_block(comp.as_bytes(), &mut dec, sample.len() + 64) else {
            return 20 + i as i32;
        };

        if n != sample.len() || dec.as_bytes() != sample {
            return 30 + i as i32;
        }
    }

    // 2. Frame round-trip with block checksum + content checksum + content size
    let opts = FrameOptions {
        block_max_size: BlockMaxSize::Kb64,
        block_checksum: true,
        content_checksum: true,
        content_size: true,
    };

    for (i, &sample) in samples.iter().enumerate() {
        let mut sc = scratch.scope();
        let mut comp = ByteBuf::from_uninit_slice(comp_mem);
        if compress_frame_in(sample, &mut comp, opts, &mut sc).is_err() {
            return 40 + i as i32;
        }

        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        let Ok(n) = decompress_frame(comp.as_bytes(), &mut dec, sample.len() + 64) else {
            return 50 + i as i32;
        };

        if n != sample.len() || dec.as_bytes() != sample {
            return 60 + i as i32;
        }
    }

    // 3. Zip-bomb limit & checksum tamper rejection
    {
        let mut sc = scratch.scope();
        let mut comp = ByteBuf::from_uninit_slice(comp_mem);
        if compress_frame_in(rle, &mut comp, opts, &mut sc).is_err() {
            return 70;
        }

        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        if decompress_frame(comp.as_bytes(), &mut dec, 100)
            != Err(CompressError::OutputLimitExceeded)
        {
            return 71;
        }

        // Corrupt last byte (content checksum)
        let mut tampered = [0u8; 256];
        let clen = comp.len();
        tampered[..clen].copy_from_slice(comp.as_bytes());
        tampered[clen - 1] ^= 0xff;
        dec.clear();

        if decompress_frame(&tampered[..clen], &mut dec, 8192)
            != Err(CompressError::ChecksumMismatch)
        {
            return 72;
        }
    }

    // 4. Truncation & fuzz stability (never panic)
    for len in 0..16 {
        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        let _ = decompress_frame(&rand_data[..len], &mut dec, 4096);
        dec.clear();
        let _ = decompress_block(&rand_data[..len], &mut dec, 4096);
    }

    // 5. Randomized LZ4 block + frame round-trip property
    let mut payload = [0u8; 2048];
    let max_len = if cfg!(miri) { 128usize } else { 2048usize };
    if runner
        .check("lz4_roundtrip_prop", 48, 3, |rng| {
            let len = rng.range_usize(max_len);
            fill_compress_payload(rng, &mut payload[..len]);
            let src = &payload[..len];

            {
                let mut sc = scratch.scope();
                let mut comp = ByteBuf::from_uninit_slice(comp_mem);
                let _ = compress_block_in(src, &mut comp, &mut sc).map_err(|_| 80i32)?;
                let mut dec = ByteBuf::from_uninit_slice(out_mem);
                let n = decompress_block(comp.as_bytes(), &mut dec, len + 64).map_err(|_| 81)?;
                if n != len || dec.as_bytes() != src {
                    return Err(82);
                }
            }
            {
                let mut sc = scratch.scope();
                let mut comp = ByteBuf::from_uninit_slice(comp_mem);
                let _ = compress_frame_in(src, &mut comp, opts, &mut sc).map_err(|_| 83)?;
                let mut dec = ByteBuf::from_uninit_slice(out_mem);
                let n = decompress_frame(comp.as_bytes(), &mut dec, len + 64).map_err(|_| 84)?;
                if n != len || dec.as_bytes() != src {
                    return Err(85);
                }
            }

            Ok(())
        })
        .is_err()
    {
        return 98;
    }

    0
}

fn fill_compress_payload(rng: &mut carbyne_prop::PropRng, dst: &mut [u8]) {
    let len = dst.len();
    match rng.range_u32(4) {
        0 => rng.fill_bytes(dst),
        1 => dst.fill(rng.next_u8()),
        2 => {
            let pat_len = rng.range_usize(16) + 1;
            let mut pat = [0u8; 16];
            rng.fill_bytes(&mut pat[..pat_len]);
            for (i, slot) in dst.iter_mut().enumerate() {
                *slot = pat[i % pat_len];
            }
        }
        _ => {
            let mut pos = 0usize;
            while pos < len {
                let run = (rng.range_usize(32) + 1).min(len - pos);
                if rng.next_bool() {
                    dst[pos..pos + run].fill(rng.next_u8());
                } else {
                    rng.fill_bytes(&mut dst[pos..pos + run]);
                }
                pos += run;
            }
        }
    }
}

fn test_deflate(arena: &mut Arena<'_>, runner: &mut carbyne_prop::PropRunner) -> i32 {
    let sc_bytes = if cfg!(miri) { 320 * 1024 } else { 512 * 1024 };
    let buf_bytes = if cfg!(miri) { 8 * 1024 } else { 256 * 1024 };
    let Ok(mut scratch) = arena.carve_scratch(sc_bytes, Align::CACHE_LINE) else {
        return 1;
    };

    let Ok(comp_mem) = arena.alloc_uninit::<u8>(buf_bytes) else {
        return 2;
    };

    let Ok(out_mem) = arena.alloc_uninit::<u8>(buf_bytes) else {
        return 3;
    };

    // 1. Decode real Python 3.14 zlib and gzip vectors!
    {
        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        let Ok(n) = zlib_decompress(vectors::PY_ZLIB, &mut dec, 8192) else {
            return 10;
        };

        if n != vectors::PY_PAYLOAD.len() || dec.as_bytes() != vectors::PY_PAYLOAD {
            return 11;
        }
    }

    {
        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        let Ok(n) = gzip_decompress(vectors::PY_GZIP, &mut dec, 8192) else {
            return 12;
        };

        if n != vectors::PY_PAYLOAD.len() || dec.as_bytes() != vectors::PY_PAYLOAD {
            return 13;
        }
    }

    // 2. Round-trip raw DEFLATE, Zlib, and Gzip across all compression levels
    let rle_full = [b'Z'; 4096];
    let rle: &[u8] = if cfg!(miri) {
        &rle_full[..128]
    } else {
        &rle_full
    };

    let samples: &[&[u8]] = if cfg!(miri) {
        &[b"", b"x", b"abcabcabcabc hello deflate hello deflate!", rle]
    } else {
        &[b"", b"x", vectors::PY_PAYLOAD, vectors::PY_LARGE_TEXT, rle]
    };

    let levels: &[Level] = if cfg!(miri) {
        &[Level::Store, Level::Default]
    } else {
        &[Level::Store, Level::Fast, Level::Default, Level::Best]
    };

    for &lvl in levels {
        for (i, &sample) in samples.iter().enumerate() {
            let mut comp = ByteBuf::from_uninit_slice(comp_mem);
            let mut dec = ByteBuf::from_uninit_slice(out_mem);

            let mut sc = scratch.scope();
            if deflate_compress_in(sample, &mut comp, lvl, &mut sc).is_err() {
                return 20 + i as i32;
            }

            let Ok(n) = inflate(comp.as_bytes(), &mut dec, sample.len() + 64) else {
                return 30 + i as i32;
            };

            if n != sample.len() || dec.as_bytes() != sample {
                return 40 + i as i32;
            }

            if !cfg!(miri) || i == 2 {
                comp.clear();
                dec.clear();
                let mut sc2 = scratch.scope();
                if zlib_compress_in(sample, &mut comp, lvl, &mut sc2).is_err() {
                    return 50 + i as i32;
                }

                if zlib_decompress(comp.as_bytes(), &mut dec, sample.len() + 64) != Ok(sample.len())
                    || dec.as_bytes() != sample
                {
                    return 60 + i as i32;
                }

                comp.clear();
                dec.clear();
                let mut sc3 = scratch.scope();
                if gzip_compress_in(sample, &mut comp, lvl, &mut sc3).is_err() {
                    return 70 + i as i32;
                }

                if gzip_decompress(comp.as_bytes(), &mut dec, sample.len() + 64) != Ok(sample.len())
                    || dec.as_bytes() != sample
                {
                    return 80 + i as i32;
                }
            }
        }
    }

    // 3. Zip-bomb limit & checksum verification
    {
        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        if zlib_decompress(vectors::PY_ZLIB, &mut dec, 100)
            != Err(CompressError::OutputLimitExceeded)
        {
            return 90;
        }

        let mut tampered = [0u8; 512];
        let zlen = vectors::PY_ZLIB.len();
        tampered[..zlen].copy_from_slice(vectors::PY_ZLIB);
        tampered[zlen - 1] ^= 0x01;
        dec.clear();

        if zlib_decompress(&tampered[..zlen], &mut dec, 8192)
            != Err(CompressError::ChecksumMismatch)
        {
            return 91;
        }
    }

    // 5. Randomized Deflate / Zlib / Gzip round-trip property
    let mut payload = [0u8; 2048];
    let max_len = if cfg!(miri) { 128usize } else { 2048usize };
    if runner
        .check("deflate_zlib_gzip_roundtrip_prop", 48, 2, |rng| {
            let len = rng.range_usize(max_len);
            fill_compress_payload(rng, &mut payload[..len]);
            let src = &payload[..len];

            {
                let mut sc = scratch.scope();
                let mut comp = ByteBuf::from_uninit_slice(comp_mem);
                let _ =
                    deflate_compress_in(src, &mut comp, Level::Fast, &mut sc).map_err(|_| 86i32)?;
                let mut dec = ByteBuf::from_uninit_slice(out_mem);
                let n = inflate(comp.as_bytes(), &mut dec, len + 64).map_err(|_| 87)?;
                if n != len || dec.as_bytes() != src {
                    return Err(88);
                }
            }
            {
                let mut sc = scratch.scope();
                let mut comp = ByteBuf::from_uninit_slice(comp_mem);
                let _ = zlib_compress_in(src, &mut comp, Level::Fast, &mut sc).map_err(|_| 89)?;
                let mut dec = ByteBuf::from_uninit_slice(out_mem);
                let n = zlib_decompress(comp.as_bytes(), &mut dec, len + 64).map_err(|_| 90)?;
                if n != len || dec.as_bytes() != src {
                    return Err(91);
                }
            }
            {
                let mut sc = scratch.scope();
                let mut comp = ByteBuf::from_uninit_slice(comp_mem);
                let _ = gzip_compress_in(src, &mut comp, Level::Fast, &mut sc).map_err(|_| 92)?;
                let mut dec = ByteBuf::from_uninit_slice(out_mem);
                let n = gzip_decompress(comp.as_bytes(), &mut dec, len + 64).map_err(|_| 93)?;
                if n != len || dec.as_bytes() != src {
                    return Err(94);
                }
            }
            Ok(())
        })
        .is_err()
    {
        return 95;
    }

    0
}

/// One encoder for many inputs, each done in steps, gives what a new one does all at once.
fn test_gzip_steps(
    arena: &mut Arena<'_>,
    runner: &mut carbyne_prop::PropRunner,
) -> Result<(), i32> {
    // Enough for several blocks and a window that moves.
    let most = 200 * 1024;
    let mut arena = arena.checkpoint();
    let src = arena.alloc_zeroed::<u8>(most).map_err(|_| 1)?;
    let mut want = ByteBuf::new_in(&mut arena, most + 1024).map_err(|_| 1)?;
    let mut got = ByteBuf::new_in(&mut arena, most + 1024).map_err(|_| 1)?;
    let mut back = ByteBuf::new_in(&mut arena, most).map_err(|_| 1)?;
    for level in [Level::Store, Level::Fast, Level::Default, Level::Best] {
        let mut arena = arena.checkpoint();
        let mut encoder = GzipEncoder::new_in(&mut arena, level).map_err(|_| 1)?;
        let checked = runner.check("gzip_steps", 4, 2, |rng| {
            let len = rng.range_usize(most + 1);
            let src = &mut src[..len];
            let mut at = 0;
            while at < len {
                let run = (1 + rng.range_usize(most / 8)).min(len - at);
                let back = rng.range_usize(at + 1);
                if back > 0 && rng.range_u32(2) == 0 {
                    // From anywhere before, so some of it is too far away to refer to.
                    let run = run.min(back);
                    src.copy_within(at - back..at - back + run, at);
                    at += run;
                } else {
                    fill_compress_payload(rng, &mut src[at..at + run]);
                    at += run;
                }
            }

            want.clear();
            let mut fresh = arena.checkpoint();
            let _ = gzip_compress_in(src, &mut want, level, &mut fresh).map_err(|_| 2)?;

            // It runs out of room, and the encoder is as good as new after that.
            let mut small = ByteBuf::new_in(&mut fresh, 16).map_err(|_| 1)?;
            let mut gzip = encoder.start(src, &mut small).map_err(|_| 3)?;
            let short = loop {
                match gzip.step(4_096) {
                    Ok(false) => {}
                    other => break other,
                }
            };
            if short != Err(CompressError::OutputTooSmall) {
                return Err(4);
            }

            got.clear();
            let mut gzip = encoder.start(src, &mut got).map_err(|_| 5)?;
            while !gzip.step(rng.range_usize(most / 4)).map_err(|_| 6)? {}
            if gzip.step(1) != Ok(true) || got.as_bytes() != want.as_bytes() {
                return Err(7);
            }

            back.clear();
            let taken = gzip_decompress(got.as_bytes(), &mut back, most);
            if taken != Ok(len) || back.as_bytes() != src {
                return Err(8);
            }

            Ok(())
        });
        checked.map_err(|_| 9)?;
    }

    Ok(())
}

/// Whatever the encoder does wrong, it still finds a format that decodes. So this is about how
/// small the result is.
fn test_deflate_sizes(arena: &mut Arena<'_>) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut rng = carbyne_prop::PropRng::from_seed(1);
    let mut log = ByteBuf::new_in(&mut arena, 128 * 1024).map_err(|_| 1)?;
    for id in 0..2_000 {
        let (user, took) = (rng.range_u32(500), 40 + rng.range_u32(300));
        let _ = writeln!(log, "{id} GET /users/{user} 200 in {took} us from shop");
    }

    let mut noise = [0; 5_000];
    rng.fill_bytes(&mut noise);

    // The rarest of these bytes want codes of 16 bits and more, but the format has a limit of 15.
    // First come some that are each as frequent as the two before them together.
    let mut skewed = ByteBuf::new_in(&mut arena, 16 * 1024).map_err(|_| 1)?;
    let (mut count, mut next) = (1, 2);
    for byte in 0..=244 {
        for _ in 0..if byte < 15 { count } else { 58 } {
            let _ = skewed.put_slice(&[byte]);
        }

        if byte < 15 {
            (count, next) = (next, count + next);
        }
    }

    let skewed = skewed.into_slice();
    let mut rng = carbyne_prop::PropRng::from_seed(12);
    for i in (1..skewed.len()).rev() {
        skewed.swap(i, rng.range_usize(i + 1));
    }

    // At its levels 1, 6, and 9, zlib needs 16,364, 13,963, and 13,343 bytes for the first, and
    // 15,259, 15,259, and 15,325 bytes for the third.
    let cases: [(&[u8], [usize; 4]); 4] = [
        (log.as_bytes(), [86_032, 17_511, 15_480, 14_719]),
        (&noise, [5_005; 4]),
        (skewed, [15_927, 15_313, 15_323, 15_323]),
        (b"hello hello hello hello", [28, 9, 9, 9]),
    ];
    let mut out = ByteBuf::new_in(&mut arena, 128 * 1024).map_err(|_| 1)?;
    let mut back = ByteBuf::new_in(&mut arena, 128 * 1024).map_err(|_| 1)?;
    let levels = [Level::Store, Level::Fast, Level::Default, Level::Best];
    for (src, want) in cases {
        for (level, most) in levels.into_iter().zip(want) {
            out.clear();
            let size = deflate_compress_in(src, &mut out, level, &mut arena.checkpoint());
            if !size.is_ok_and(|size| size <= most) {
                return Err(2);
            }

            back.clear();
            let taken = inflate(out.as_bytes(), &mut back, src.len());
            if taken != Ok(src.len()) || back.as_bytes() != src {
                return Err(3);
            }
        }
    }

    Ok(())
}

fn test_zstd(arena: &mut Arena<'_>) -> i32 {
    let sc_bytes = if cfg!(miri) { 768 * 1024 } else { 1024 * 1024 };
    let buf_bytes = if cfg!(miri) { 8 * 1024 } else { 256 * 1024 };
    let Ok(mut scratch) = arena.carve_scratch(sc_bytes, Align::CACHE_LINE) else {
        return 1;
    };

    let Ok(comp_mem) = arena.alloc_uninit::<u8>(buf_bytes) else {
        return 2;
    };

    let Ok(out_mem) = arena.alloc_uninit::<u8>(buf_bytes) else {
        return 3;
    };

    // 1. Decode real Python 3.14 / libzstd vectors (level 3, level 19, and 4-stream Huffman)!
    let py_vecs: &[(&[u8], &[u8])] = if cfg!(miri) {
        &[
            (vectors::PY_ZSTD_L3, vectors::PY_PAYLOAD),
            (vectors::PY_ZSTD_L19, vectors::PY_PAYLOAD),
        ]
    } else {
        &[
            (vectors::PY_ZSTD_L3, vectors::PY_PAYLOAD),
            (vectors::PY_ZSTD_L19, vectors::PY_PAYLOAD),
            (vectors::PY_ZSTD_4STREAM, vectors::PY_LARGE_TEXT),
        ]
    };

    for (idx, &(comp, expected)) in py_vecs.iter().enumerate() {
        let mut sc = scratch.scope();
        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        let Ok(n) = zstd_decompress_in(comp, &mut dec, expected.len() + 64, &mut sc) else {
            return 10 + idx as i32;
        };

        if n != expected.len() || dec.as_bytes() != expected {
            return 20 + idx as i32;
        }
    }

    // 2. Round-trip our RFC 8878 Zstd encoder across Store, Default, RLE, repetitive, and random
    let rle_full = [b'Q'; 4096];
    let rle: &[u8] = if cfg!(miri) {
        &rle_full[..128]
    } else {
        &rle_full
    };

    let samples: &[&[u8]] = if cfg!(miri) {
        &[b"", b"hi", b"zstd roundtrip zstd roundtrip zstd!", rle]
    } else {
        &[b"", b"hi", vectors::PY_PAYLOAD, vectors::PY_LARGE_TEXT, rle]
    };

    for &lvl in &[Level::Store, Level::Default] {
        for (i, &sample) in samples.iter().enumerate() {
            let mut sc = scratch.scope();
            let mut comp = ByteBuf::from_uninit_slice(comp_mem);
            if zstd_compress_in(sample, &mut comp, lvl, &mut sc).is_err() {
                return 30 + i as i32;
            }

            let mut sc2 = scratch.scope();
            let mut dec = ByteBuf::from_uninit_slice(out_mem);
            let Ok(n) = zstd_decompress_in(comp.as_bytes(), &mut dec, sample.len() + 64, &mut sc2)
            else {
                return 40 + i as i32;
            };

            if n != sample.len() || dec.as_bytes() != sample {
                return 50 + i as i32;
            }
        }
    }

    // 3. Zip-bomb guard & XXH64 checksum tamper rejection
    {
        let mut sc = scratch.scope();
        let mut dec = ByteBuf::from_uninit_slice(out_mem);
        if zstd_decompress_in(vectors::PY_ZSTD_L3, &mut dec, 50, &mut sc)
            != Err(CompressError::OutputLimitExceeded)
        {
            return 60;
        }

        let mut tampered = [0u8; 512];
        let zlen = vectors::PY_ZSTD_L3.len();
        tampered[..zlen].copy_from_slice(vectors::PY_ZSTD_L3);
        tampered[zlen - 1] ^= 0x80;
        let mut sc2 = scratch.scope();
        dec.clear();

        if zstd_decompress_in(&tampered[..zlen], &mut dec, 8192, &mut sc2)
            != Err(CompressError::ChecksumMismatch)
        {
            return 61;
        }
    }

    0
}

fn test_tar(arena: &mut Arena<'_>) -> i32 {
    // 1. Parse real Python 3.14 PAX tar archive (>100-byte path)
    let mut reader = TarReader::new(vectors::PY_TAR_PAX);
    let mut pbuf = [0u8; 256];
    let Ok(Some(entry)) = reader.next_entry(&mut pbuf) else {
        return 10;
    };

    if entry.entry_type != EntryType::Regular
        || entry.data != b"hello from python pax tar!\n"
        || entry.mode != FileMode::STANDARD_FILE
        || entry.path.len() <= 100
    {
        return 11;
    }

    if reader.next_entry(&mut pbuf) != Ok(None) {
        return 12;
    }

    // 2. Round-trip TarWriter (short USTAR + long PAX + directory) -> TarReader
    let Ok(tar_mem) = arena.alloc_uninit::<u8>(32 * 1024) else {
        return 1;
    };

    let mut tbuf = ByteBuf::from_uninit_slice(tar_mem);
    let long_path = "deep/nested/directory/with/a/very/long/path/segment_0123456789/segment_0123456789/segment_0123456789/payload.bin";
    {
        let mut w = TarWriter::new(&mut tbuf);
        if w.append_dir("deep", FileMode::STANDARD_DIR, 1_700_000_000)
            .is_err()
            || w.append_file(
                "hello.txt",
                FileMode::STANDARD_FILE,
                1_700_000_001,
                b"carbyne tar ok",
            )
            .is_err()
            || w.append_file(
                long_path,
                FileMode::PRIVATE_FILE,
                1_700_000_002,
                b"pax body",
            )
            .is_err()
        {
            return 20;
        }

        // Traversal & absolute paths must be rejected on write!
        if w.append_file("../escape.txt", FileMode::STANDARD_FILE, 0, b"x")
            != Err(TarError::UnsafePath)
            || w.append_file("/etc/passwd", FileMode::STANDARD_FILE, 0, b"x")
                != Err(TarError::UnsafePath)
        {
            return 21;
        }

        if w.finish().is_err() {
            return 22;
        }
    }

    let mut r = TarReader::new(tbuf.as_bytes());
    let Ok(Some(e0)) = r.next_entry(&mut pbuf) else {
        return 30;
    };

    if e0.entry_type != EntryType::Directory || e0.path.as_bytes() != b"deep" {
        return 31;
    }

    let Ok(Some(e1)) = r.next_entry(&mut pbuf) else {
        return 32;
    };

    if e1.path.as_bytes() != b"hello.txt" || e1.data != b"carbyne tar ok" {
        return 33;
    }

    let Ok(Some(e2)) = r.next_entry(&mut pbuf) else {
        return 34;
    };

    if e2.path.as_bytes() != long_path.as_bytes() || e2.data != b"pax body" {
        return 35;
    }

    if r.next_entry(&mut pbuf) != Ok(None) {
        return 36;
    }

    // 3. Adversarial path traversal rejection on read (hand-crafted header with `../../evil`)
    let mut bad_tar = [0u8; 1536];
    bad_tar[..10].copy_from_slice(b"../../evil");
    bad_tar[100..107].copy_from_slice(b"0000644");
    bad_tar[124..135].copy_from_slice(b"00000000000");
    bad_tar[136..147].copy_from_slice(b"00000000000");
    bad_tar[148..156].fill(b' ');
    bad_tar[156] = b'0';
    let sum: u32 = bad_tar[..512].iter().map(|&b| u32::from(b)).sum();
    let mut s = sum;

    for i in (148..154).rev() {
        bad_tar[i] = b'0' + (s & 7) as u8;
        s >>= 3;
    }

    bad_tar[154] = 0;
    bad_tar[155] = b' ';
    let mut bad_r = TarReader::new(&bad_tar);
    if bad_r.next_entry(&mut pbuf) != Err(TarError::UnsafePath) {
        return 40;
    }

    0
}

fn emit_oracle(arena: &mut Arena<'_>) -> i32 {
    let Ok(mut scratch) = arena.carve_scratch(1024 * 1024, Align::CACHE_LINE) else {
        return 1;
    };

    let Ok(out_mem) = arena.alloc_uninit::<u8>(64 * 1024) else {
        return 2;
    };

    let write_framed = |bytes: &[u8]| {
        let len = (bytes.len() as u32).to_le_bytes();
        let _ = carbyne_sys::write_stdout_all(&len);
        let _ = carbyne_sys::write_stdout_all(bytes);
    };

    // 1. Zlib
    {
        let mut sc = scratch.scope();
        let mut b = ByteBuf::from_uninit_slice(out_mem);
        if zlib_compress_in(vectors::PY_LARGE_TEXT, &mut b, Level::Default, &mut sc).is_err() {
            return 10;
        }

        write_framed(b.as_bytes());
    }

    // 2. Gzip
    {
        let mut sc = scratch.scope();
        let mut b = ByteBuf::from_uninit_slice(out_mem);
        if gzip_compress_in(vectors::PY_LARGE_TEXT, &mut b, Level::Best, &mut sc).is_err() {
            return 11;
        }

        write_framed(b.as_bytes());
    }

    // 3. Zstd (compressed block with LZ77 + predefined FSE + XXH64 checksum)
    {
        let mut sc = scratch.scope();
        let mut b = ByteBuf::from_uninit_slice(out_mem);
        if zstd_compress_in(vectors::PY_LARGE_TEXT, &mut b, Level::Default, &mut sc).is_err() {
            return 12;
        }

        write_framed(b.as_bytes());
    }

    // 4. Tar (PAX + USTAR)
    {
        let mut b = ByteBuf::from_uninit_slice(out_mem);
        let mut w = TarWriter::new(&mut b);
        if w.append_file(
            "dir/hello.txt",
            FileMode::STANDARD_FILE,
            1_700_000_000,
            b"carbyne tar oracle",
        )
        .is_err()
            || w.append_file(
                "long/path/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/file.txt",
                FileMode::PRIVATE_FILE,
                1_700_000_001,
                b"pax oracle body",
            )
            .is_err()
            || w.finish().is_err()
        {
            return 13;
        }

        write_framed(b.as_bytes());
    }

    0
}

fn main(args: ProcessArgs) -> i32 {
    let map_bytes = if cfg!(miri) {
        2 * 1024 * 1024
    } else {
        4 * 1024 * 1024
    };

    let Ok(mut map) = MemoryMap::new(map_bytes, &args) else {
        return 1;
    };

    let mut arena = map.arena();

    if args.args().any(|a| a == b"--emit-oracle") {
        return emit_oracle(&mut arena);
    }

    let mut miri_part: u8 = 0;
    for arg in args.args().skip(1) {
        if arg == b"--miri-part=1" {
            miri_part = 1;
        } else if arg == b"--miri-part=2" {
            miri_part = 2;
        }
    }

    let mut runner = carbyne_prop::PropRunner::new(args, "carbyne-compress", "compress_suite");

    if miri_part == 0 || miri_part == 1 {
        let rc1 = test_lz4(&mut arena, &mut runner);
        if rc1 != 0 {
            let _ = carbyne_sys::write_stderr_all(b"compress_suite: lz4 failed\n");
            return rc1;
        }

        let rc2 = test_deflate(&mut arena, &mut runner);
        if rc2 != 0 {
            let _ = carbyne_sys::write_stderr_all(b"compress_suite: deflate failed\n");
            return 100 + rc2;
        }

        // Miri would take long for these two, and the encoder has no unsafe code.
        if !cfg!(miri)
            && let Err(code) = test_gzip_steps(&mut arena, &mut runner)
        {
            let _ = carbyne_sys::write_stderr_all(b"compress_suite: gzip in steps failed\n");
            return 50 + code;
        }

        if !cfg!(miri)
            && let Err(code) = test_deflate_sizes(&mut arena)
        {
            let _ = carbyne_sys::write_stderr_all(b"compress_suite: deflate sizes failed\n");
            return 60 + code;
        }
    }

    if miri_part == 0 || miri_part == 2 {
        let rc3 = test_zstd(&mut arena);
        if rc3 != 0 {
            let _ = carbyne_sys::write_stderr_all(b"compress_suite: zstd failed\n");
            return 200 + rc3;
        }

        let rc4 = test_tar(&mut arena);
        if rc4 != 0 {
            let _ = carbyne_sys::write_stderr_all(b"compress_suite: tar failed\n");
            return 250 + rc4;
        }
    }

    let _ = carbyne_sys::write_stdout_all(b"compress_suite ok\n");
    0
}
