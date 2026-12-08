#![no_std]
#![no_main]
#![allow(clippy::cast_possible_truncation)]

//! Steady-state throughput & latency benchmarks for `carbyne-storage`.

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_bytes::ByteBuf;
use carbyne_storage::{
    CheckpointHeader, GENESIS_CHAIN_HASH, LogIdentity, RecordHeader, SECTOR_BYTES, decode_sector,
    encode_checkpoint_into, encode_sector, verify_checkpoint_bytes,
};
use carbyne_sys::{ProcessArgs, monotonic_nanos, write_stdout_all};

fn now_ns() -> u64 {
    monotonic_nanos().unwrap_or(0)
}

fn emit_metric(name: &[u8], ops: u64, bytes_per_op: u64, elapsed_ns: u64) {
    let mut raw = [MaybeUninit::<u8>::uninit(); 192];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(b"bench ");
    let _ = buf.put_slice(name);
    let _ = buf.put_slice(b": ");
    let ns_x100 = elapsed_ns.saturating_mul(100).checked_div(ops).unwrap_or(0);
    let total_bytes = ops.saturating_mul(bytes_per_op);
    let mb_s_x10 = total_bytes
        .saturating_mul(10_000)
        .checked_div(elapsed_ns)
        .unwrap_or(0);

    let _ = core::fmt::write(
        &mut buf,
        format_args!(
            "{}.{:02} ns/op | {}.{} MB/s ({} ops in {} ms)\n",
            ns_x100 / 100,
            ns_x100 % 100,
            mb_s_x10 / 10,
            mb_s_x10 % 10,
            ops,
            elapsed_ns / 1_000_000
        ),
    );

    let _ = write_stdout_all(buf.as_bytes());
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let sector_iters: u64 = if full { 2_000_000 } else { 20_000 };
    let ckpt_iters: u64 = if full { 200_000 } else { 2_000 };

    let id = LogIdentity::new(0x5243_4F52_455F_3037, 0, 1, 0x5741_0001);
    let payload = [0x5Au8; 256];
    let mut sec = [0u8; SECTOR_BYTES];

    let mut hdr = RecordHeader {
        identity: id,
        byte_offset: 0,
        term: 1,
        lsn: 1,
        prev_hash: GENESIS_CHAIN_HASH,
        payload_len: payload.len() as u16,
        flags: 0,
        user_tag: 1,
    };

    // 1. WAL sector encode (CRC32C + XXH3-64 hash chain)
    let t0 = now_ns();
    let mut acc = 0u64;
    for i in 0..sector_iters {
        hdr.lsn = i + 1;
        hdr.byte_offset = i * (SECTOR_BYTES as u64);
        hdr.prev_hash = acc;

        if let Ok((_, h)) = encode_sector(black_box(&hdr), black_box(&payload), black_box(&mut sec))
        {
            acc = h;
        }
    }

    let dt_enc = now_ns().saturating_sub(t0);
    let _ = black_box(acc);
    emit_metric(
        b"wal_sector_encode",
        sector_iters,
        SECTOR_BYTES as u64,
        dt_enc,
    );

    // 2. WAL sector decode & verify (magic + sentinel + CRC32C + XXH3-64 + identity/chain)
    hdr.lsn = 1;
    hdr.byte_offset = 0;
    hdr.prev_hash = GENESIS_CHAIN_HASH;
    let _ = encode_sector(&hdr, &payload, &mut sec);
    let t1 = now_ns();
    let mut sum = 0u64;

    for _ in 0..sector_iters {
        if let Ok(rec) = decode_sector(black_box(&sec), id, 0, 1, GENESIS_CHAIN_HASH) {
            sum = sum.wrapping_add(rec.record_hash);
        }
    }

    let dt_dec = now_ns().saturating_sub(t1);
    let _ = black_box(sum);
    emit_metric(
        b"wal_sector_decode",
        sector_iters,
        SECTOR_BYTES as u64,
        dt_dec,
    );

    // 3. 16 KiB Checkpoint encode & verify
    let ck_payload = [0x3Cu8; 16_000];
    let ck_hdr = CheckpointHeader {
        identity: id,
        lsn: 10_000,
        term: 5,
        wal_chain_hash: GENESIS_CHAIN_HASH,
        payload_len: ck_payload.len() as u64,
        format_version: 1,
    };

    let mut ck_img = [0u8; 16_384];
    let t2 = now_ns();
    let mut ck_bytes = 0usize;

    for _ in 0..ckpt_iters {
        if let Ok(n) = encode_checkpoint_into(
            black_box(&ck_hdr),
            black_box(&ck_payload),
            black_box(&mut ck_img),
        ) {
            ck_bytes = n;
        }
    }

    let dt_ck_enc = now_ns().saturating_sub(t2);
    emit_metric(b"ckpt_16k_encode", ckpt_iters, ck_bytes as u64, dt_ck_enc);

    let t3 = now_ns();
    let mut ck_acc = 0u64;
    for _ in 0..ckpt_iters {
        if let Ok((h, p)) = verify_checkpoint_bytes(black_box(&ck_img[..ck_bytes]), id) {
            ck_acc = ck_acc.wrapping_add(h.lsn + p.len() as u64);
        }
    }

    let dt_ck_ver = now_ns().saturating_sub(t3);
    let _ = black_box(ck_acc);
    emit_metric(b"ckpt_16k_verify", ckpt_iters, ck_bytes as u64, dt_ck_ver);

    0
}

carbyne_sys::entry!(main);
