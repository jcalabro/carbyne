//! C-ABI staticlib facade for embedding `carbyne` in Apple iOS/macOS host apps.

#![no_std]
#![allow(clippy::too_many_lines)]

use core::cell::Cell;
use core::ffi::CStr;
use core::mem::MaybeUninit;
use core::panic::PanicInfo;

use carbyne::alloc::{MapConfig, MemoryMap};
use carbyne::bytes::ByteBuf;
use carbyne::crypto::Ed25519SigningKey;
use carbyne::dns::OsSocketFactory;
use carbyne::http::{
    ClientRequest, ConnPool, ConnPoolConfig, HttpServer, Origin, PoolIo, Request, ResponseBuilder,
    ServerConfig, ServerPools, StatusCode, Version,
};
use carbyne::io::{
    DirCap, IoPoolConfig, RawIoHandle, bind_tcp_listener, mkdir_at_sync, open_dir_sync,
    unlink_at_sync,
};
use carbyne::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use carbyne::path::{DirFd, FileMode, LeafName, ResolveFlags, UnlinkFlags};
use carbyne::rand::{Rng, Seed};
use carbyne::runtime::{
    InlineSlabConfig, OsReactor, OsReactorConfig, RuntimeError, ShardConfig, ShardRuntime,
    ShardedConfig, ShardedRuntime, TimerPrecision,
};
use carbyne::storage::{AppendEntry, LogIdentity, RecordLog, SyncMode, WalRecoveryAnchor};
use carbyne::time::{Clock, Duration, Instant, OsClock, UnixTimestamp};
use carbyne::tls::{
    CertBuilderParams, ClientConfig as TlsClientConfig, ServerConfig as TlsServerConfig,
    TlsIdentity, TlsSigningKey, TrustPolicy, TrustStore, build_cert_der,
};
use carbyne::{OsError, ShardId, os};

const NOW_S: i64 = 1_750_000_000;

#[panic_handler]
fn embed_panic(_info: &PanicInfo<'_>) -> ! {
    let _ = carbyne::write_stderr_all(b"carbyne-embed panic\n");
    os::start::abort()
}

/// Referenced by prebuilt `libcore`/`libcompiler_builtins` `.eh_frame` CIE descriptors;
/// never invoked because the embedded staticlib builds with `panic = "abort"`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() -> ! {
    os::start::abort()
}

#[derive(Clone, Copy)]
struct FixedWallClock(OsClock);

impl Clock for FixedWallClock {
    fn now(&self) -> Instant {
        self.0.now()
    }

    fn unix_now(&self) -> UnixTimestamp {
        UnixTimestamp::from_secs(NOW_S)
    }
}

/// Returns `1` if `carbyne_embed_attach` has succeeded, `0` otherwise.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn carbyne_embed_is_attached() -> i32 {
    i32::from(os::embed::is_attached())
}

/// Verifies that `OsReactor::new_in` fails with `RuntimeError::NotInitialized` prior to attach.
/// Returns `0` when the uninitialized guard fires as expected.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn carbyne_embed_probe_uninit_reactor() -> i32 {
    let page_size = os::mem::page_size();
    let Ok(mut map) = MemoryMap::with_config(2 * 1024 * 1024, MapConfig::for_page_size(page_size))
    else {
        return 1;
    };
    let mut arena = map.arena();
    let mut cfg = OsReactorConfig::new(
        ShardConfig::new(ShardId::new(0), Seed::from_u64(1)),
        TimerPrecision::Precise,
    );
    cfg.disk_workers = 0;
    match OsReactor::new_in(&mut arena, OsClock::syscall_only(), cfg) {
        Err(RuntimeError::NotInitialized) => 0,
        Err(_) => 2,
        Ok(_) => 3,
    }
}

/// Idempotently initializes `carbyne` for hosted/embedded use.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn carbyne_embed_attach() -> i32 {
    match os::embed::attach() {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Queries the OS process dirty-memory budget (`os_proc_available_memory` on iOS).
///
/// # Safety
/// `out_bytes` must be a valid, aligned writable pointer to a `usize` (or null, returning `-1`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn carbyne_embed_mem_budget(out_bytes: *mut usize) -> i32 {
    if out_bytes.is_null() {
        return -1;
    }
    os::mem::budget().map_or(0, |bytes| {
        // SAFETY: Caller passed a non-null, aligned writable pointer per C header contract.
        unsafe {
            out_bytes.write(bytes);
        }
        1
    })
}

/// Copies the OS container temp directory path into `buf[..cap]`.
///
/// # Safety
/// `buf` must be valid for writes of `cap` bytes (or null when `cap == 0`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn carbyne_embed_temp_dir(buf: *mut u8, cap: usize) -> isize {
    if buf.is_null() || cap == 0 {
        return -1;
    }
    // SAFETY: Caller guarantees `buf` is valid for writes of `cap` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    os::paths::temp_dir(dst).map_or(-1, |len| isize::try_from(len).unwrap_or(-1))
}

/// Copies the OS container cache directory path into `buf[..cap]`.
///
/// # Safety
/// `buf` must be valid for writes of `cap` bytes (or null when `cap == 0`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn carbyne_embed_cache_dir(buf: *mut u8, cap: usize) -> isize {
    if buf.is_null() || cap == 0 {
        return -1;
    }
    // SAFETY: Caller guarantees `buf` is valid for writes of `cap` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    os::paths::cache_dir(dst).map_or(-1, |len| isize::try_from(len).unwrap_or(-1))
}

fn open_container_temp_dir() -> Result<DirCap, OsError> {
    let mut path_buf = [0u8; 512];
    if let Ok(len) = os::paths::temp_dir(&mut path_buf)
        && len > 0
        && let Ok(dir) = open_dir_sync(DirFd::CWD, &path_buf[..len], ResolveFlags::NONE)
    {
        return Ok(dir);
    }
    open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
}

fn run_https_shard(shard: &mut ShardRuntime<'_, u64>, os_clock: OsClock) -> Result<u64, OsError> {
    let Some(io_pool) = shard.io_pool() else {
        return Err(OsError::out_of_memory());
    };
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let (listener, bound) = bind_tcp_listener(bind_addr, 16, true)?;
    let local_port = bound.port();

    let mut krng = Rng::from_seed(Seed::from_u64(0xE4BE_D443));
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
    let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));

    let mut root_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut root_bb = ByteBuf::from_uninit_slice(&mut root_raw);
    let rlen = build_cert_der(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "carbyne-embed-ca",
            issuer_cn: "carbyne-embed-ca",
            not_before: UnixTimestamp::from_secs(NOW_S - 3600),
            not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
            is_ca: true,
            path_len: Some(0),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &root_k,
        &root_k,
        &mut krng,
        &mut root_bb,
    )
    .map_err(|_| OsError::io())?;

    let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
    let llen = build_cert_der(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "127.0.0.1",
            issuer_cn: "carbyne-embed-ca",
            not_before: UnixTimestamp::from_secs(NOW_S - 3600),
            not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["localhost"],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        &leaf_k,
        &root_k,
        &mut krng,
        &mut leaf_bb,
    )
    .map_err(|_| OsError::io())?;

    let root_der = shard
        .arena_mut()
        .alloc_copied(rlen, 0u8)
        .map_err(|_| OsError::out_of_memory())?;
    root_der.copy_from_slice(&root_bb.as_bytes()[..rlen]);

    let leaf_der = shard
        .arena_mut()
        .alloc_copied(llen, 0u8)
        .map_err(|_| OsError::out_of_memory())?;
    leaf_der.copy_from_slice(&leaf_bb.as_bytes()[..llen]);

    let leaf_k_ref: &_ = shard
        .arena_mut()
        .alloc_val(leaf_k)
        .map_err(|_| OsError::out_of_memory())?;
    let srv_id: &_ = shard
        .arena_mut()
        .alloc_val(TlsIdentity::new(&[leaf_der], leaf_k_ref).map_err(|_| OsError::io())?)
        .map_err(|_| OsError::out_of_memory())?;
    let tls_srv_cfg: &_ = shard
        .arena_mut()
        .alloc_val(TlsServerConfig::new(srv_id).with_alpn(&["h2", "http/1.1"]))
        .map_err(|_| OsError::out_of_memory())?;

    let mut trust_val = TrustStore::new();
    trust_val.add_der(root_der).map_err(|_| OsError::io())?;
    let trust: &_ = shard
        .arena_mut()
        .alloc_val(trust_val)
        .map_err(|_| OsError::out_of_memory())?;
    let tls_cli_cfg: &_ = shard
        .arena_mut()
        .alloc_val(TlsClientConfig::new(TrustPolicy::Custom(trust)).with_alpn(&["h2", "http/1.1"]))
        .map_err(|_| OsError::out_of_memory())?;

    let srv_val = HttpServer::new_with_pools_in(
        shard.arena_mut(),
        io_pool,
        ServerConfig::STANDARD,
        ServerPools::for_connections(4, true),
    )
    .map_err(|_| OsError::out_of_memory())?;
    let srv: &_ = shard
        .arena_mut()
        .alloc_val(srv_val)
        .map_err(|_| OsError::out_of_memory())?;
    let cp_val = ConnPool::new_in(shard.arena_mut(), ConnPoolConfig::default())
        .map_err(|_| OsError::out_of_memory())?;
    let conn_pool: &ConnPool<'_> = shard
        .arena_mut()
        .alloc_val(cp_val)
        .map_err(|_| OsError::out_of_memory())?;
    let clock_ref: &_ = shard
        .arena_mut()
        .alloc_val(FixedWallClock(os_clock))
        .map_err(|_| OsError::out_of_memory())?;
    let body_backing = shard
        .arena_mut()
        .alloc_uninit::<u8>(256)
        .map_err(|_| OsError::out_of_memory())?;
    let client_ok: &_ = shard
        .arena_mut()
        .alloc_val(Cell::new(false))
        .map_err(|_| OsError::out_of_memory())?;

    let ctx = shard.reactor().ctx();

    let _ = shard.spawn(async move {
        let mut srng = Rng::from_seed(Seed::from_u64(0xE4BE_D001));
        let dl = ctx.deadline_in(Duration::from_secs_saturating(5));
        if let Ok(conn) = ctx.accept(&listener, Some(dl)).await {
            let _ = srv
                .serve_tls_connection(
                    ctx,
                    conn,
                    tls_srv_cfg,
                    clock_ref,
                    &mut srng,
                    &mut |req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                        if req.path == "/hosted" {
                            res.set_status(StatusCode::OK);
                            let _ = res.write_body(b"carbyne-ios-hosted-ok");
                        } else {
                            res.empty(StatusCode::NOT_FOUND);
                        }
                    },
                )
                .await;
        }
        let _ = ctx.close_raw(listener.into_raw(), None).await;
    });

    let _ = shard.spawn(async move {
        let mut crng = Rng::from_seed(Seed::from_u64(0xE4BE_D002));
        let mut body = ByteBuf::from_uninit_slice(body_backing);
        let pool_io = PoolIo::new(ctx, io_pool, &OsSocketFactory, clock_ref).with_tls(tls_cli_cfg);
        let origin = Origin::https("127.0.0.1", local_port);
        let req = ClientRequest::get("/hosted").host("127.0.0.1");
        let ok = matches!(
            conn_pool
                .send(&pool_io, &mut crng, origin, &req, &mut body)
                .await,
            Ok(r)
                if r.status == StatusCode::OK
                    && r.version == Version::Http2
                    && body.as_bytes() == b"carbyne-ios-hosted-ok"
        );
        conn_pool.close_all_idle(ctx, io_pool).await;
        client_ok.set(ok);
    });

    let _ = shard.run_until_done()?;
    if !client_ok.get() || io_pool.available() != io_pool.capacity() {
        return Err(OsError::io());
    }
    Ok(1)
}

fn run_wal_shard(shard: &mut ShardRuntime<'_, u64>) -> Result<u64, OsError> {
    let Some(io_pool) = shard.io_pool() else {
        return Err(OsError::out_of_memory());
    };

    let tmp_dir = open_container_temp_dir()?;
    let RawIoHandle::OsFd(tmp_fd) = tmp_dir.raw_handle() else {
        return Err(OsError::unsupported());
    };
    let parent_dir = DirFd::from_fd(tmp_fd);

    let ts = carbyne::monotonic_nanos().unwrap_or(1) & 0xFFFF_FFFF;
    let mut raw_name = [MaybeUninit::<u8>::uninit(); 64];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw_name);
    let _ = bb.put_slice(b"carbyne_embed_wal_");
    let _ = core::fmt::write(&mut bb, format_args!("{ts}"));
    let len = bb.len().min(63);
    let mut name_buf = [0u8; 64];
    name_buf[..len].copy_from_slice(&bb.as_bytes()[..len]);
    name_buf[len] = 0;

    let dir_cstr =
        CStr::from_bytes_until_nul(&name_buf[..=len]).map_err(|_| OsError::invalid_input())?;
    let dir_leaf = LeafName::from_cstr(dir_cstr).ok_or_else(OsError::invalid_input)?;
    let _ = unlink_at_sync(parent_dir, dir_leaf, UnlinkFlags::REMOVEDIR);
    mkdir_at_sync(parent_dir, dir_leaf, FileMode::PRIVATE_DIR)?;

    let dir = match open_dir_sync(parent_dir, &name_buf[..len], ResolveFlags::BENEATH) {
        Ok(d) => d,
        Err(e) => {
            let _ = unlink_at_sync(parent_dir, dir_leaf, UnlinkFlags::REMOVEDIR);
            let _ = os::fs::close(tmp_fd);
            return Err(e);
        }
    };

    let wal_ok: &_ = shard
        .arena_mut()
        .alloc_val(Cell::new(false))
        .map_err(|_| OsError::out_of_memory())?;
    let ctx = shard.reactor().ctx();

    let _ = shard.spawn(async move {
        let wal_id = LogIdentity::new(0x4341_5242_594E_4501, 0, 1, 0x5741_4C01);
        let Some(buf) = io_pool.acquire_one() else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return;
        };

        let (open_res, mut buf) = RecordLog::open_or_recover(
            ctx,
            &dir,
            b"hosted_wal.log",
            wal_id,
            WalRecoveryAnchor::Genesis,
            buf,
            None,
            |_| Ok(()),
        )
        .await;

        let ok = if let Ok((mut wal, rep)) = open_res
            && rep.last_lsn == 0
        {
            let (a1, b1) = wal
                .append(
                    ctx,
                    buf,
                    AppendEntry {
                        term: 1,
                        user_tag: 1,
                        flags: 0,
                        payload: b"hosted-wal-1",
                    },
                    SyncMode::DataSync,
                    None,
                )
                .await;
            buf = b1;
            let (a2, b2) = wal
                .append(
                    ctx,
                    buf,
                    AppendEntry {
                        term: 1,
                        user_tag: 2,
                        flags: 0,
                        payload: b"hosted-wal-2",
                    },
                    SyncMode::DataSync,
                    None,
                )
                .await;
            buf = b2;
            let _ = wal.close(ctx).await;

            if a1.is_ok() && a2.is_ok() {
                let mut replayed = 0u32;
                let (reopen_res, b3) = RecordLog::open_or_recover(
                    ctx,
                    &dir,
                    b"hosted_wal.log",
                    wal_id,
                    WalRecoveryAnchor::Genesis,
                    buf,
                    None,
                    |_| {
                        replayed += 1;
                        Ok(())
                    },
                )
                .await;
                buf = b3;
                if let Ok((wal2, rep2)) = reopen_res {
                    let _ = wal2.close(ctx).await;
                    rep2.last_lsn == 2 && rep2.scanned_records == 2 && replayed == 2
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        drop(buf);
        if let RawIoHandle::OsFd(dfd) = dir.raw_handle()
            && let Some(wal_leaf) = LeafName::from_cstr(c"hosted_wal.log")
        {
            let _ = unlink_at_sync(DirFd::from_fd(dfd), wal_leaf, UnlinkFlags::NONE);
        }
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        wal_ok.set(ok);
    });

    let run_res = shard.run_until_done();
    let _ = unlink_at_sync(parent_dir, dir_leaf, UnlinkFlags::REMOVEDIR);
    let _ = os::fs::close(tmp_fd);

    let _ = run_res?;
    if !wal_ok.get() || io_pool.available() != io_pool.capacity() {
        return Err(OsError::io());
    }
    Ok(2)
}

/// Runs a 2-shard embedded HTTPS + WAL storage smoke workload and verifies buffer conservation.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn carbyne_embed_run_hosted_smoke() -> i32 {
    let page_size = os::mem::page_size();
    let os_clock = OsClock::syscall_only();

    let mut cfg = ShardedConfig::with_page_size(
        page_size,
        2,
        Seed::from_u64(0xE4BE_D000),
        TimerPrecision::Precise,
    );
    cfg.shard_arena_bytes = 8 * 1024 * 1024;
    cfg.io_pool = Some(IoPoolConfig::page_4k(64, 16 * 1024));
    cfg.reactor.shard.max_inflight_io = 128;
    cfg.reactor.shard.max_tasks = 32;
    cfg.reactor.shard.inline_slabs = InlineSlabConfig::new(16, 16, 16);

    let Ok(mut out_map) = MemoryMap::with_config(64 * 1024, MapConfig::for_page_size(page_size))
    else {
        return 10;
    };
    let mut out_arena = out_map.arena();

    let res = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, os_clock, cfg, move |shard| {
        if shard.shard_id().as_usize() == 0 {
            run_https_shard(shard, os_clock)
        } else {
            run_wal_shard(shard)
        }
    });

    match res {
        Ok(outcomes) if outcomes.len() == 2 && outcomes[0] == 1 && outcomes[1] == 2 => 0,
        Ok(_) => 20,
        Err(_) => 30,
    }
}
