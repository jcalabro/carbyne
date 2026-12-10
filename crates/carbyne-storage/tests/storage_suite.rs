#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::future_not_send,
    clippy::cast_possible_truncation
)]

//! Portable `carbyne-storage` sector and checkpoint format verification suite:
//! exhaustive bit-flip, sub-sector tear boundary, misdirected identity/LBA, and broken hash chain checks.

use carbyne_rand::{Rng, Seed};
use carbyne_storage::{
    CKPT_HEADER_BYTES, CheckpointHeader, CheckpointVerifyError, GENESIS_CHAIN_HASH, LogIdentity,
    MAX_SECTOR_PAYLOAD, RecordHeader, SECTOR_BYTES, SectorVerifyError, StorageError,
    checkpoint_total_bytes, decode_checkpoint_header, decode_sector, encode_checkpoint_into,
    encode_sector, is_valid_later_sector, verify_checkpoint_bytes,
};
use carbyne_sys::{ErrorKind, ProcessArgs};

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"storage_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_prop::fail_exit("storage_suite", code);
}

// ============================================================================
// 1. Portable & Miri-Clean Sector + Checkpoint Format Verification
// ============================================================================

fn verify_sector_codec_exhaustive() {
    let id = LogIdentity::new(0xCAFE_BABE_2026_0701, 3, 2, 0x5741_0002);
    let payload = b"carbyne-storage-payload-0123456789";
    let hdr = RecordHeader {
        identity: id,
        byte_offset: 1024,
        term: 7,
        lsn: 3,
        prev_hash: GENESIS_CHAIN_HASH,
        payload_len: payload.len() as u16,
        flags: 0x0005,
        user_tag: 0xDEAD_BEEF,
    };

    let mut sec = [0u8; SECTOR_BYTES];
    let Ok((crc, hash)) = encode_sector(&hdr, payload, &mut sec) else {
        fail(10, b"encode_sector failed");
    };

    let Ok(dec) = decode_sector(&sec, id, 1024, 3, GENESIS_CHAIN_HASH) else {
        fail(11, b"decode_sector valid failed");
    };

    if dec.header != hdr || dec.payload != payload || dec.crc32c != crc || dec.record_hash != hash {
        fail(12, b"decode_sector roundtrip mismatch");
    }

    // All-zero sector -> ZeroTail.
    let zero_sec = [0u8; SECTOR_BYTES];
    if decode_sector(&zero_sec, id, 1024, 3, GENESIS_CHAIN_HASH) != Err(SectorVerifyError::ZeroTail)
    {
        fail(13, b"expected ZeroTail");
    }

    // Misdirected identity checks across every field.
    let wrong_ids = [
        LogIdentity::new(id.cluster_id ^ 1, id.node_id, id.shard_id, id.file_tag),
        LogIdentity::new(id.cluster_id, id.node_id + 1, id.shard_id, id.file_tag),
        LogIdentity::new(id.cluster_id, id.node_id, id.shard_id + 1, id.file_tag),
        LogIdentity::new(id.cluster_id, id.node_id, id.shard_id, id.file_tag ^ 1),
    ];

    for wid in wrong_ids {
        if decode_sector(&sec, wid, 1024, 3, GENESIS_CHAIN_HASH)
            != Err(SectorVerifyError::MisdirectedIdentity)
        {
            fail(14, b"expected MisdirectedIdentity");
        }
    }

    // Misdirected byte_offset.
    if decode_sector(&sec, id, 1536, 3, GENESIS_CHAIN_HASH)
        != Err(SectorVerifyError::MisdirectedOffset)
    {
        fail(15, b"expected MisdirectedOffset");
    }

    // Broken hash chain (wrong LSN and wrong prev_hash).
    if decode_sector(&sec, id, 1024, 4, GENESIS_CHAIN_HASH)
        != Err(SectorVerifyError::BrokenHashChain)
    {
        fail(16, b"expected BrokenHashChain on LSN");
    }

    if decode_sector(&sec, id, 1024, 3, GENESIS_CHAIN_HASH ^ 1)
        != Err(SectorVerifyError::BrokenHashChain)
    {
        fail(17, b"expected BrokenHashChain on prev_hash");
    }

    // Exhaustive single-bit flip across every single byte offset 0..512!
    let mut byte_idx = 0usize;
    while byte_idx < SECTOR_BYTES {
        let mut flipped = sec;
        flipped[byte_idx] ^= 0x80;
        let expected = if byte_idx < 8 {
            SectorVerifyError::BadMagic
        } else {
            SectorVerifyError::ChecksumMismatch
        };

        if decode_sector(&flipped, id, 1024, 3, GENESIS_CHAIN_HASH) != Err(expected) {
            fail(18, b"single-bit flip not rejected");
        }

        byte_idx += 1;
    }

    // Sub-sector torn writes (zeroing suffix from cut..512) for every cut point in 1..512.
    let mut cut = 1usize;
    while cut < SECTOR_BYTES {
        let mut torn = sec;
        torn[cut..].fill(0);
        if decode_sector(&torn, id, 1024, 3, GENESIS_CHAIN_HASH).is_ok() {
            fail(19, b"torn sector accepted");
        }

        cut += 1;
    }

    // Max-size payload (428 bytes) roundtrip + oversize rejection (429 bytes).
    let max_payload = [0xABu8; MAX_SECTOR_PAYLOAD];
    let max_hdr = RecordHeader {
        payload_len: MAX_SECTOR_PAYLOAD as u16,
        ..hdr
    };

    if encode_sector(&max_hdr, &max_payload, &mut sec).is_err() {
        fail(20, b"max payload encode failed");
    }

    let Ok(dec_max) = decode_sector(&sec, id, 1024, 3, GENESIS_CHAIN_HASH) else {
        fail(21, b"max payload decode failed");
    };

    if dec_max.payload != max_payload.as_slice() {
        fail(22, b"max payload mismatch");
    }

    let too_big = [0u8; MAX_SECTOR_PAYLOAD + 1];
    if encode_sector(&max_hdr, &too_big, &mut sec) != Err(StorageError::PayloadTooLarge) {
        fail(23, b"expected PayloadTooLarge");
    }

    // Standalone later-sector probe check.
    if !is_valid_later_sector(&sec, id, 2) {
        fail(24, b"expected is_valid_later_sector == true");
    }

    if is_valid_later_sector(&sec, id, 3) {
        fail(25, b"expected is_valid_later_sector == false for equal lsn");
    }

    let mut bad_later = sec;
    bad_later[200] ^= 0x01;
    if is_valid_later_sector(&bad_later, id, 2) {
        fail(26, b"expected corrupted later sector rejected");
    }
}

fn verify_checkpoint_codec_exhaustive() {
    let id = LogIdentity::new(0x1122_3344_5566_7788, 1, 4, 0x434B_0004);
    let mut rng = Rng::from_seed(Seed::from_u64(0x7777_1234));

    // Test empty, single-sector, exact-boundary, and multi-sector payloads.
    let sizes = [0usize, 1, 17, 432, 433, 1024, 2500];
    let mut payload_buf = [0u8; 2500];
    let mut img_buf = [0u8; 4096];

    for sz in sizes {
        for b in &mut payload_buf[..sz] {
            *b = (rng.next_u64() & 0xFF) as u8;
        }

        let hdr = CheckpointHeader {
            identity: id,
            lsn: 42 + (sz as u64),
            term: 9,
            wal_chain_hash: 0xDEAD_C0DE_0000_0001 ^ (sz as u64),
            payload_len: sz as u64,
            format_version: 1,
        };

        let Some(expected_total) = checkpoint_total_bytes(sz as u64) else {
            fail(30, b"checkpoint_total_bytes failed");
        };

        let Ok(written) = encode_checkpoint_into(&hdr, &payload_buf[..sz], &mut img_buf) else {
            fail(31, b"encode_checkpoint_into failed");
        };

        if written as u64 != expected_total || !written.is_multiple_of(SECTOR_BYTES) {
            fail(32, b"checkpoint size alignment mismatch");
        }

        let Ok((dec_hdr, dec_payload)) = verify_checkpoint_bytes(&img_buf[..written], id) else {
            fail(33, b"verify_checkpoint_bytes failed");
        };

        if dec_hdr != hdr || dec_payload != &payload_buf[..sz] {
            fail(34, b"checkpoint roundtrip mismatch");
        }

        // Wrong identity.
        let wrong_id = LogIdentity::new(id.cluster_id, id.node_id, id.shard_id + 1, id.file_tag);
        if verify_checkpoint_bytes(&img_buf[..written], wrong_id)
            != Err(CheckpointVerifyError::MisdirectedIdentity)
        {
            fail(35, b"expected MisdirectedIdentity on checkpoint");
        }

        // Truncated image.
        if verify_checkpoint_bytes(&img_buf[..written - 1], id)
            != Err(CheckpointVerifyError::Truncated)
        {
            fail(36, b"expected Truncated on checkpoint");
        }

        // Header bit flip.
        let mut hflip = img_buf;
        hflip[24] ^= 0x01;
        if decode_checkpoint_header(&hflip[..CKPT_HEADER_BYTES], id)
            != Err(CheckpointVerifyError::HeaderChecksumMismatch)
        {
            fail(37, b"expected HeaderChecksumMismatch");
        }

        // Body/trailer bit flip.
        let mut bflip = img_buf;
        bflip[written - 1] ^= 0x01;
        if verify_checkpoint_bytes(&bflip[..written], id)
            != Err(CheckpointVerifyError::BodyChecksumMismatch)
        {
            fail(38, b"expected BodyChecksumMismatch on trailer");
        }

        if sz > 0 {
            let mut pflip = img_buf;
            pflip[CKPT_HEADER_BYTES + sz / 2] ^= 0x04;
            if verify_checkpoint_bytes(&pflip[..written], id)
                != Err(CheckpointVerifyError::BodyChecksumMismatch)
            {
                fail(39, b"expected BodyChecksumMismatch on payload");
            }
        }
    }

    // Error -> OsError mapping check.
    if StorageError::PayloadTooLarge.to_os_error().kind() != ErrorKind::InvalidInput
        || StorageError::BufferTooSmall.to_os_error().kind() != ErrorKind::OutOfMemory
        || (StorageError::MidLogCorruption {
            offset: 0,
            expected_lsn: 1,
        })
        .to_os_error()
        .kind()
            != ErrorKind::Io
    {
        fail(40, b"StorageError::to_os_error mismatch");
    }
}

fn main(_args: ProcessArgs) -> i32 {
    verify_sector_codec_exhaustive();
    verify_checkpoint_codec_exhaustive();

    let _ = carbyne_sys::write_stdout_all(b"storage_suite ok\n");
    0
}

carbyne_sys::entry!(main);
