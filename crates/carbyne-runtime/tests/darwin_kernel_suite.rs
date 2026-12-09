//! Automated Darwin/XNU kernel behavior regression suite (`M2.10`).
//!
//! Codifies probes E8, E9, E13, E20, E21, and E27–E31 so macOS CI verifies XNU kernel semantics
//! on every supported macOS release (15.4+).

#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::cast_possible_truncation)]

#[cfg(all(target_vendor = "apple", not(miri)))]
mod darwin_probes {
    use core::mem::MaybeUninit;

    use carbyne_alloc::{Align, MapConfig, MemoryMap};
    use carbyne_bytes::{ByteBuf, InlineStr};
    #[cfg(target_os = "macos")]
    use carbyne_sys::os::darwin::{
        DarwinSpawnSpec, EV_ERROR, EVFILT_PROC, EVFILT_SIGNAL, NOTE_EXIT, NOTE_EXITSTATUS,
        open_fd_count, posix_spawn_child, restore_signal_handler, set_signal_ignore,
        signal_to_darwin_signo, waitpid_child,
    };
    use carbyne_sys::os::darwin::{
        EV_ADD, EV_CLEAR, EV_DISPATCH, EV_ENABLE, EV_ONESHOT, EVFILT_READ, EVFILT_TIMER,
        EVFILT_USER, Kevent64, NOTE_CRITICAL, NOTE_NSECONDS, NOTE_TRIGGER, barrier_fsync,
        fallocate, full_fsync, kevent64, kqueue, net_accept, net_connect, pread, pwrite,
    };
    use carbyne_sys::os::fs::{
        FallocateMode, FileKind, LeafName, OpenFlags, RenameFlags, ResolveMode, UnlinkFlags, close,
        fstat, mkdir_at, open_at, rename_at, stat_at, symlink_at, unlink_at,
    };
    use carbyne_sys::os::net::{
        OsSockAddr, SocketDomain, SocketFlags, SocketProtocol, SocketType, bind, listen,
        local_addr, set_linger, set_nodelay, set_reuseaddr, set_reuseport, socket,
    };
    use carbyne_sys::os::time::{ClockId, now_nanos};
    use carbyne_sys::{ErrorKind, Fd, ProcessArgs};

    fn fail(code: i32, msg: &[u8]) -> ! {
        let _ = carbyne_sys::write_stderr_all(b"darwin_kernel_suite FAIL: ");
        let _ = carbyne_sys::write_stderr_all(msg);
        let _ = carbyne_sys::write_stderr_all(b"\n");
        carbyne_sys::exit(code);
    }

    fn make_temp_dir(tag: &[u8]) -> (Fd, Fd, [u8; 64], usize) {
        let mut tmp_path = [0u8; 512];
        let tmp = if let Ok(len) = carbyne_sys::os::paths::temp_dir(&mut tmp_path)
            && len < tmp_path.len()
        {
            tmp_path[len] = 0;
            core::ffi::CStr::from_bytes_until_nul(&tmp_path[..=len])
                .ok()
                .and_then(|c| {
                    open_at(
                        None,
                        c,
                        OpenFlags::READ
                            .union(OpenFlags::DIRECTORY)
                            .union(OpenFlags::CLOEXEC),
                        ResolveMode::NONE,
                        0,
                    )
                    .ok()
                })
        } else {
            None
        }
        .unwrap_or_else(|| {
            open_at(
                None,
                c"/tmp",
                OpenFlags::READ
                    .union(OpenFlags::DIRECTORY)
                    .union(OpenFlags::CLOEXEC),
                ResolveMode::NONE,
                0,
            )
            .unwrap_or_else(|_| fail(10, b"open temp dir failed"))
        });

        let ts = now_nanos(ClockId::Monotonic).unwrap_or(1) & 0xFFFF_FFFF;
        let mut raw = [MaybeUninit::<u8>::uninit(); 64];
        let mut bb = ByteBuf::from_uninit_slice(&mut raw);
        let _ = bb.put_slice(b"carbyne_dk_");
        let _ = bb.put_slice(tag);
        let mut num = InlineStr::<16>::new();
        let _ = core::fmt::Write::write_fmt(&mut num, format_args!("_{ts}"));
        let _ = bb.put_slice(num.as_bytes());
        let len = bb.len().min(63);
        let mut name_buf = [0u8; 64];
        name_buf[..len].copy_from_slice(&bb.as_bytes()[..len]);
        name_buf[len] = 0;

        let leaf = core::ffi::CStr::from_bytes_until_nul(&name_buf[..=len])
            .ok()
            .and_then(LeafName::from_cstr)
            .unwrap_or_else(|| fail(11, b"invalid temp dir leaf"));

        let _ = unlink_at(Some(tmp), leaf, UnlinkFlags::REMOVE_DIR);
        mkdir_at(Some(tmp), leaf, 0o700).unwrap_or_else(|_| fail(12, b"mkdir_at temp dir failed"));

        let dir = open_at(
            Some(tmp),
            leaf.as_cstr(),
            OpenFlags::READ
                .union(OpenFlags::DIRECTORY)
                .union(OpenFlags::CLOEXEC),
            ResolveMode::BENEATH,
            0,
        )
        .unwrap_or_else(|_| fail(13, b"open temp dir failed"));

        (tmp, dir, name_buf, len)
    }

    fn cleanup_temp_dir(
        tmp: Fd,
        dir: Fd,
        name_buf: &[u8; 64],
        len: usize,
        files: &[&core::ffi::CStr],
    ) {
        for &f in files {
            if let Some(leaf) = LeafName::from_cstr(f) {
                let _ = unlink_at(Some(dir), leaf, UnlinkFlags::NONE);
            }
        }
        let _ = close(dir);
        if let Some(leaf) = core::ffi::CStr::from_bytes_until_nul(&name_buf[..=len])
            .ok()
            .and_then(LeafName::from_cstr)
        {
            let _ = unlink_at(Some(tmp), leaf, UnlinkFlags::REMOVE_DIR);
        }
        let _ = close(tmp);
    }

    /// E8: Verify Darwin `SO_REUSEPORT` routes connections to the last-bound socket (confirming why
    /// `DarwinSharedTcpListener` accept-token rotation is required).
    fn probe_e8_reuseport_last_socket() {
        let flags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);
        let s1 = socket(
            SocketDomain::Ipv4,
            SocketType::Stream,
            SocketProtocol::Tcp,
            flags,
        )
        .unwrap_or_else(|_| fail(20, b"E8 socket 1 failed"));
        let _ = set_reuseaddr(s1, true);
        let _ = set_reuseport(s1, true);
        let bind_addr = OsSockAddr::V4 {
            ip: [127, 0, 0, 1],
            port: 0,
        };
        bind(s1, bind_addr).unwrap_or_else(|_| fail(21, b"E8 bind 1 failed"));
        let bound = local_addr(s1).unwrap_or_else(|_| fail(22, b"E8 local_addr failed"));
        listen(s1, 64).unwrap_or_else(|_| fail(23, b"E8 listen 1 failed"));

        let s2 = socket(
            SocketDomain::Ipv4,
            SocketType::Stream,
            SocketProtocol::Tcp,
            flags,
        )
        .unwrap_or_else(|_| fail(24, b"E8 socket 2 failed"));
        let _ = set_reuseaddr(s2, true);
        let _ = set_reuseport(s2, true);
        bind(s2, bound).unwrap_or_else(|_| fail(25, b"E8 bind 2 failed"));
        listen(s2, 64).unwrap_or_else(|_| fail(26, b"E8 listen 2 failed"));

        let kq = kqueue().unwrap_or_else(|_| fail(26, b"E8 kqueue failed"));
        {
            use carbyne_sys::os::darwin::AsRawFd as _;
            let reg = [
                Kevent64 {
                    ident: u64::from(s1.as_raw_fd().cast_unsigned()),
                    filter: EVFILT_READ,
                    flags: EV_ADD | EV_ENABLE,
                    fflags: 0,
                    data: 0,
                    udata: 1,
                    ext: [0; 2],
                },
                Kevent64 {
                    ident: u64::from(s2.as_raw_fd().cast_unsigned()),
                    filter: EVFILT_READ,
                    flags: EV_ADD | EV_ENABLE,
                    fflags: 0,
                    data: 0,
                    udata: 2,
                    ext: [0; 2],
                },
            ];
            let _ = kevent64(kq, &reg, &mut [], true, None)
                .unwrap_or_else(|_| fail(26, b"E8 kevent64 reg failed"));
        }

        let mut s1_acc = 0u32;
        let mut s2_acc = 0u32;
        let mut out = [Kevent64::default(); 2];
        for _ in 0..32 {
            let c = socket(
                SocketDomain::Ipv4,
                SocketType::Stream,
                SocketProtocol::Tcp,
                SocketFlags::CLOEXEC,
            )
            .unwrap_or_else(|_| fail(27, b"E8 client socket failed"));
            let _ = set_linger(c, Some(0));
            let _ = net_connect(c, bound).unwrap_or_else(|_| fail(28, b"E8 connect failed"));
            let n = kevent64(kq, &[], &mut out, false, Some(1_000_000_000))
                .unwrap_or_else(|_| fail(28, b"E8 kevent64 wait failed"));
            for ev in &out[..n] {
                if ev.udata == 1
                    && let Ok((a, _)) = net_accept(s1)
                {
                    s1_acc += 1;
                    let _ = close(a);
                } else if ev.udata == 2
                    && let Ok((a, _)) = net_accept(s2)
                {
                    s2_acc += 1;
                    let _ = close(a);
                }
            }
            let _ = close(c);
        }

        let _ = close(kq);
        let _ = close(s2);
        let _ = close(s1);

        if s1_acc + s2_acc != 32 || s2_acc != 32 {
            fail(
                29,
                b"E8 expected Darwin SO_REUSEPORT to route 32/32 connections to last socket",
            );
        }
    }

    /// E9 & E13: `kevent64` `KEVENT_FLAG_IMMEDIATE`, `EVFILT_USER` trigger, and `EV_DISPATCH`
    /// accept-token handoff across two kqueues.
    fn probe_e9_e13_kevent64_and_handoff() {
        let kq1 = kqueue().unwrap_or_else(|_| fail(30, b"E13 kqueue 1 failed"));
        let kq2 = kqueue().unwrap_or_else(|_| fail(31, b"E13 kqueue 2 failed"));

        // E13: EVFILT_USER + KEVENT_FLAG_IMMEDIATE
        let add_user = [Kevent64 {
            ident: 1,
            filter: EVFILT_USER,
            flags: EV_ADD | EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: 0xAA,
            ext: [0; 2],
        }];
        let mut out = [Kevent64::default(); 4];
        let n0 = kevent64(kq1, &add_user, &mut out, true, None)
            .unwrap_or_else(|_| fail(32, b"E13 add EVFILT_USER failed"));
        if n0 != 0 {
            fail(33, b"E13 unexpected immediate event on EVFILT_USER add");
        }

        let trig = [Kevent64 {
            ident: 1,
            filter: EVFILT_USER,
            flags: 0,
            fflags: NOTE_TRIGGER,
            data: 0,
            udata: 0xAA,
            ext: [0; 2],
        }];
        let n1 = kevent64(kq1, &trig, &mut out, true, None)
            .unwrap_or_else(|_| fail(34, b"E13 trigger EVFILT_USER failed"));
        if n1 != 1 || out[0].filter != EVFILT_USER || out[0].udata != 0xAA {
            fail(35, b"E13 EVFILT_USER trigger not reaped immediately");
        }

        // E9: EV_ADD | EV_ENABLE | EV_DISPATCH listener handoff between kq1 and kq2
        let lfd = socket(
            SocketDomain::Ipv4,
            SocketType::Stream,
            SocketProtocol::Tcp,
            SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC),
        )
        .unwrap_or_else(|_| fail(36, b"E9 listener failed"));
        let _ = set_reuseaddr(lfd, true);
        let _ = set_nodelay(lfd, true);
        bind(
            lfd,
            OsSockAddr::V4 {
                ip: [127, 0, 0, 1],
                port: 0,
            },
        )
        .unwrap_or_else(|_| fail(37, b"E9 bind failed"));
        let bound = local_addr(lfd).unwrap_or_else(|_| fail(38, b"E9 local_addr failed"));
        listen(lfd, 32).unwrap_or_else(|_| fail(39, b"E9 listen failed"));

        let arm_kq = |kq: Fd| {
            use carbyne_sys::os::darwin::AsRawFd as _;
            let ch = [Kevent64 {
                ident: u64::from(lfd.as_raw_fd().cast_unsigned()),
                filter: EVFILT_READ,
                flags: EV_ADD | EV_ENABLE | EV_DISPATCH,
                fflags: 0,
                data: 0,
                udata: 0xBB,
                ext: [0; 2],
            }];
            let _ = kevent64(kq, &ch, &mut [], true, None);
        };

        arm_kq(kq1);
        let c1 = socket(
            SocketDomain::Ipv4,
            SocketType::Stream,
            SocketProtocol::Tcp,
            SocketFlags::CLOEXEC,
        )
        .unwrap_or_else(|_| fail(40, b"E9 client 1 failed"));
        let _ = set_linger(c1, Some(0));
        let _ = net_connect(c1, bound).unwrap_or_else(|_| fail(41, b"E9 connect 1 failed"));

        let n_k1 = kevent64(kq1, &[], &mut out, false, Some(1_000_000_000))
            .unwrap_or_else(|_| fail(42, b"E9 kevent64 kq1 failed"));
        if n_k1 != 1 || out[0].filter != EVFILT_READ {
            fail(43, b"E9 kq1 did not receive EVFILT_READ");
        }
        let (a1, _) = net_accept(lfd).unwrap_or_else(|_| fail(44, b"E9 accept 1 failed"));

        // E21: Accepted socket inherits O_NONBLOCK (accepting again would yield WouldBlock, and
        // non-blocking read on idle `a1` returns WouldBlock immediately).
        let mut dummy = [0u8; 4];
        match carbyne_sys::os::fs::read(a1, &mut dummy) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            _ => fail(45, b"E21 accepted socket did not inherit O_NONBLOCK"),
        }
        let _ = close(a1);
        let _ = close(c1);

        // Hand token to kq2 while kq1 remains disabled by EV_DISPATCH.
        arm_kq(kq2);
        let c2 = socket(
            SocketDomain::Ipv4,
            SocketType::Stream,
            SocketProtocol::Tcp,
            SocketFlags::CLOEXEC,
        )
        .unwrap_or_else(|_| fail(46, b"E9 client 2 failed"));
        let _ = set_linger(c2, Some(0));
        let _ = net_connect(c2, bound).unwrap_or_else(|_| fail(47, b"E9 connect 2 failed"));

        // kq1 must stay completely quiet (EV_DISPATCH auto-disabled it).
        let n_k1_idle = kevent64(kq1, &[], &mut out, true, None)
            .unwrap_or_else(|_| fail(48, b"E9 kq1 idle check failed"));
        if n_k1_idle != 0 {
            fail(49, b"E9 kq1 woke up despite EV_DISPATCH auto-disable");
        }

        let n_k2 = kevent64(kq2, &[], &mut out, false, Some(1_000_000_000))
            .unwrap_or_else(|_| fail(50, b"E9 kevent64 kq2 failed"));
        if n_k2 != 1 || out[0].filter != EVFILT_READ {
            fail(51, b"E9 kq2 did not receive handed-off EVFILT_READ");
        }
        let (a2, _) = net_accept(lfd).unwrap_or_else(|_| fail(52, b"E9 accept 2 failed"));
        let _ = close(a2);
        let _ = close(c2);

        let _ = close(lfd);
        let _ = close(kq2);
        let _ = close(kq1);
    }

    /// E20, E27, E29 (`F_FULLFSYNC` on `O_DIRECTORY`), E30 (`fstatat` `AT_SYMLINK_NOFOLLOW`),
    /// E31 (`F_NOCACHE` 16 KiB + 4 KiB `F_PUNCHHOLE`).
    fn probe_e20_e27_e29_e30_e31_fs(args: &ProcessArgs) {
        let (tmp, dir, name_buf, name_len) = make_temp_dir(b"fs");

        // E20: `O_RESOLVE_BENEATH` rejects `".."` escape with `NotCapable` (`ENOTCAPABLE`).
        match open_at(
            Some(dir),
            c"..",
            OpenFlags::READ.union(OpenFlags::CLOEXEC),
            ResolveMode::BENEATH,
            0,
        ) {
            Err(e) if e.kind() == ErrorKind::NotCapable => {}
            _ => fail(60, b"E20 O_RESOLVE_BENEATH failed to reject .."),
        }

        // Create a symlink escaping `dir` -> E20 `NO_SYMLINKS` rejects it, E30 `stat_at` sees Symlink.
        let sym_leaf = LeafName::from_cstr(c"esc.lnk").unwrap_or_else(|| fail(61, b"leaf"));
        symlink_at(c"/etc/hosts", Some(dir), sym_leaf)
            .unwrap_or_else(|_| fail(62, b"symlink_at failed"));

        let sym_st =
            stat_at(Some(dir), sym_leaf).unwrap_or_else(|_| fail(63, b"E30 stat_at failed"));
        if sym_st.kind != FileKind::Symlink {
            fail(
                64,
                b"E30 stat_at followed symlink instead of AT_SYMLINK_NOFOLLOW",
            );
        }

        match open_at(
            Some(dir),
            c"esc.lnk",
            OpenFlags::READ.union(OpenFlags::CLOEXEC),
            ResolveMode::BENEATH.union(ResolveMode::NO_SYMLINKS),
            0,
        ) {
            Err(_) => {}
            Ok(fd) => {
                let _ = close(fd);
                fail(65, b"E20 BENEATH|NO_SYMLINKS opened escaping symlink");
            }
        }

        // E27: `renameatx_np` (`RENAME_EXCL` and `RENAME_SWAP`).
        let first_leaf = LeafName::from_cstr(c"a.dat").unwrap_or_else(|| fail(66, b"leaf a"));
        let second_leaf = LeafName::from_cstr(c"b.dat").unwrap_or_else(|| fail(67, b"leaf b"));
        let create_rw = OpenFlags::READ_WRITE
            .union(OpenFlags::CREATE)
            .union(OpenFlags::TRUNCATE)
            .union(OpenFlags::CLOEXEC);
        let fa = open_at(Some(dir), c"a.dat", create_rw, ResolveMode::BENEATH, 0o600)
            .unwrap_or_else(|_| fail(68, b"open a.dat failed"));
        let _ = pwrite(fa, b"AAAA", 0).unwrap_or_else(|_| fail(69, b"write a.dat failed"));
        let _ = close(fa);

        let fb = open_at(Some(dir), c"b.dat", create_rw, ResolveMode::BENEATH, 0o600)
            .unwrap_or_else(|_| fail(70, b"open b.dat failed"));
        let _ = pwrite(fb, b"BBBB", 0).unwrap_or_else(|_| fail(71, b"write b.dat failed"));
        let _ = close(fb);

        match rename_at(
            Some(dir),
            first_leaf,
            Some(dir),
            second_leaf,
            RenameFlags::NO_REPLACE,
        ) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            _ => fail(72, b"E27 RENAME_EXCL did not fail with AlreadyExists"),
        }

        rename_at(
            Some(dir),
            first_leaf,
            Some(dir),
            second_leaf,
            RenameFlags::EXCHANGE,
        )
        .unwrap_or_else(|_| fail(73, b"E27 RENAME_SWAP failed"));

        let fa2 = open_at(
            Some(dir),
            c"a.dat",
            OpenFlags::READ.union(OpenFlags::CLOEXEC),
            ResolveMode::BENEATH,
            0,
        )
        .unwrap_or_else(|_| fail(74, b"reopen a.dat failed"));
        let mut rbuf = [0u8; 4];
        let _ = pread(fa2, &mut rbuf, 0).unwrap_or_else(|_| fail(75, b"read swapped a.dat failed"));
        let _ = close(fa2);
        if &rbuf != b"BBBB" {
            fail(76, b"E27 RENAME_SWAP did not swap file contents");
        }

        // E29: `F_FULLFSYNC` & `F_BARRIERFSYNC` on `O_DIRECTORY`.
        full_fsync(dir).unwrap_or_else(|_| fail(77, b"E29 F_FULLFSYNC on O_DIRECTORY failed"));
        barrier_fsync(dir).unwrap_or_else(|_| fail(78, b"F_BARRIERFSYNC on O_DIRECTORY failed"));

        // E27 & E31: `F_PREALLOCATE`, `F_NOCACHE` 16 KiB-aligned I/O, and 4 KiB `F_PUNCHHOLE`.
        let direct_fd = open_at(
            Some(dir),
            c"direct.dat",
            create_rw.union(OpenFlags::DIRECT),
            ResolveMode::BENEATH,
            0o600,
        )
        .unwrap_or_else(|_| fail(79, b"E31 open F_NOCACHE failed"));

        fallocate(direct_fd, FallocateMode::Allocate, 0, 32 * 1024)
            .unwrap_or_else(|_| fail(80, b"E27 F_PREALLOCATE Allocate failed"));
        let st = fstat(direct_fd).unwrap_or_else(|_| fail(81, b"fstat after preallocate failed"));
        if st.size != 32 * 1024 {
            fail(82, b"E27 F_PREALLOCATE size mismatch");
        }

        let mut map = MemoryMap::with_config(64 * 1024, MapConfig::for_page_size(args.page_size()))
            .unwrap_or_else(|_| fail(83, b"E31 mmap failed"));
        let mut arena = map.arena();
        let wslice = arena
            .alloc_zeroed_aligned::<u8>(16 * 1024, Align::PAGE_16K)
            .unwrap_or_else(|_| fail(84, b"E31 aligned wbuf failed"));
        wslice.fill(0x5A);
        let wn =
            pwrite(direct_fd, wslice, 0).unwrap_or_else(|_| fail(85, b"E31 16K pwrite failed"));
        if wn != 16 * 1024 {
            fail(86, b"E31 short 16K pwrite");
        }

        // Punch a 4 KiB hole at offset 4096 inside the 16 KiB block, plus unaligned 100..200.
        fallocate(direct_fd, FallocateMode::PunchHole, 4096, 4096)
            .unwrap_or_else(|_| fail(87, b"E31 4K F_PUNCHHOLE failed"));
        fallocate(direct_fd, FallocateMode::PunchHole, 100, 100)
            .unwrap_or_else(|_| fail(88, b"E31 unaligned PunchHole zeroing failed"));

        let rslice = arena
            .alloc_zeroed_aligned::<u8>(16 * 1024, Align::PAGE_16K)
            .unwrap_or_else(|_| fail(89, b"E31 aligned rbuf failed"));
        let rn = pread(direct_fd, rslice, 0).unwrap_or_else(|_| fail(90, b"E31 16K pread failed"));
        if rn != 16 * 1024 {
            fail(91, b"E31 short 16K pread");
        }
        if rslice[0] != 0x5A
            || !rslice[100..200].iter().all(|&b| b == 0)
            || rslice[200] != 0x5A
            || !rslice[4096..8192].iter().all(|&b| b == 0)
            || rslice[8192] != 0x5A
        {
            fail(92, b"E31 F_PUNCHHOLE data verification failed");
        }

        full_fsync(direct_fd).unwrap_or_else(|_| fail(93, b"F_FULLFSYNC on regular file failed"));
        let _ = close(direct_fd);

        cleanup_temp_dir(
            tmp,
            dir,
            &name_buf,
            name_len,
            &[c"esc.lnk", c"a.dat", c"b.dat", c"direct.dat"],
        );
    }

    /// E28 & E29: Batched `EV_ERROR` output scanning (`EVFILT_PROC` on invalid PID alongside valid
    /// `EVFILT_USER`) and `EVFILT_TIMER` with `NOTE_NSECONDS | NOTE_CRITICAL` 1 ms precision.
    fn probe_e28_e29_timer_and_ev_error() {
        const SAMPLES: u64 = 25;
        const TARGET_NS: u64 = 1_000_000;

        let kq = kqueue().unwrap_or_else(|_| fail(100, b"E28 kqueue failed"));

        // E29: Batch an invalid EVFILT_PROC alongside a valid EVFILT_USER; `kevent64` must return
        // `EV_ERROR` in the output array with `data == ESRCH` (3) rather than failing the whole call.
        let mut out = [Kevent64::default(); 4];
        #[cfg(target_os = "macos")]
        {
            let batch = [
                Kevent64 {
                    ident: 999_999,
                    filter: EVFILT_PROC,
                    flags: EV_ADD | EV_ONESHOT,
                    fflags: NOTE_EXIT,
                    data: 0,
                    udata: 0xE29,
                    ext: [0; 2],
                },
                Kevent64 {
                    ident: 42,
                    filter: EVFILT_USER,
                    flags: EV_ADD | EV_CLEAR,
                    fflags: 0,
                    data: 0,
                    udata: 0x42,
                    ext: [0; 2],
                },
            ];
            let n = kevent64(kq, &batch, &mut out, true, None)
                .unwrap_or_else(|_| fail(101, b"E29 batched kevent64 failed"));
            let saw_esrch = out[..n]
                .iter()
                .any(|ev| (ev.flags & EV_ERROR) != 0 && ev.udata == 0xE29 && ev.data == 3);
            if !saw_esrch {
                fail(
                    102,
                    b"E29 did not observe EV_ERROR with ESRCH in batched kevent64 output",
                );
            }
        }

        // E28: 1 ms `EVFILT_TIMER` with `NOTE_NSECONDS | NOTE_CRITICAL` precision check.
        let mut overshoot_sum_ns = 0u64;
        for _ in 0..SAMPLES {
            let t0 = now_nanos(ClockId::Monotonic).unwrap_or(0);
            let ch = [Kevent64 {
                ident: 7,
                filter: EVFILT_TIMER,
                flags: EV_ADD | EV_ONESHOT,
                fflags: NOTE_NSECONDS | NOTE_CRITICAL,
                data: TARGET_NS.cast_signed(),
                udata: 0x77,
                ext: [0; 2],
            }];
            let rn = kevent64(kq, &ch, &mut out, false, None)
                .unwrap_or_else(|_| fail(103, b"E28 timer kevent64 failed"));
            let t1 = now_nanos(ClockId::Monotonic).unwrap_or(t0);
            if rn != 1 || out[0].filter != EVFILT_TIMER {
                fail(104, b"E28 timer did not fire");
            }
            let elapsed = t1.saturating_sub(t0);
            overshoot_sum_ns = overshoot_sum_ns.saturating_add(elapsed.saturating_sub(TARGET_NS));
        }

        let mean_overshoot_us = (overshoot_sum_ns / SAMPLES) / 1_000;
        let _ = close(kq);

        // Allow up to 2 ms on heavily loaded virtualized CI runners; print measured mean for bare-metal verification.
        let mut msg = InlineStr::<96>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut msg,
            format_args!(
                "darwin_kernel_suite: 1ms NOTE_CRITICAL mean overshoot = {mean_overshoot_us} us\n"
            ),
        );
        let _ = carbyne_sys::write_stdout_all(msg.as_bytes());
        if mean_overshoot_us > 2_000 {
            fail(
                105,
                b"E28 1ms NOTE_CRITICAL timer overshoot exceeded 2000 us",
            );
        }
    }

    #[cfg(target_os = "macos")]
    fn probe_e10_e11_signal_and_proc() {
        use carbyne_sys::process::{CStrPtr, ChildExitStatus};
        use carbyne_sys::signal::{Signal, SignalSet};

        // E10: EVFILT_SIGNAL with SIG_IGN delivers coalesced count (3) with 0 handler invocations.
        let prev = set_signal_ignore(Signal::Usr1)
            .unwrap_or_else(|_| fail(106, b"E10 set_signal_ignore(SIGUSR1) failed"));
        let sig_kq = kqueue().unwrap_or_else(|_| fail(107, b"E10 kqueue failed"));
        let signo = signal_to_darwin_signo(Signal::Usr1);
        let reg = [Kevent64 {
            ident: u64::from(signo.cast_unsigned()),
            filter: EVFILT_SIGNAL,
            flags: EV_ADD | EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: 0xE10,
            ext: [0; 2],
        }];
        let mut out = [Kevent64::default(); 4];
        let _ = kevent64(sig_kq, &reg, &mut out, true, None)
            .unwrap_or_else(|_| fail(108, b"E10 register EVFILT_SIGNAL failed"));

        let my_pid = carbyne_sys::os::process::current_pid();
        for _ in 0..3u8 {
            carbyne_sys::os::signal::send_to_process(my_pid, Signal::Usr1)
                .unwrap_or_else(|_| fail(109, b"E10 kill(self, SIGUSR1) failed"));
        }

        let n = kevent64(sig_kq, &[], &mut out, false, Some(1_000_000_000))
            .unwrap_or_else(|_| fail(111, b"E10 kevent64 wait failed"));
        if n == 0 || out[0].filter != EVFILT_SIGNAL || out[0].data != 3 {
            fail(112, b"E10 EVFILT_SIGNAL did not report count == 3");
        }
        let _ = close(sig_kq);
        restore_signal_handler(Signal::Usr1, prev)
            .unwrap_or_else(|_| fail(113, b"E10 restore_signal_handler failed"));

        // E11: EVFILT_PROC on live child + already-exited zombie (ESRCH via EV_ERROR) + SIGCHLD=SIG_DFL.
        let argv = [CStrPtr::from_cstr(c"/usr/bin/true"), CStrPtr::NULL];
        let envp = [CStrPtr::NULL];
        let spec = DarwinSpawnSpec {
            path: c"/usr/bin/true",
            argv: &argv,
            envp: &envp,
            cwd_fd: None,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
            child_sigmask: SignalSet::empty(),
        };
        let pid_live = posix_spawn_child(&spec)
            .unwrap_or_else(|_| fail(114, b"E11 posix_spawn /usr/bin/true failed"));
        let proc_kq = kqueue().unwrap_or_else(|_| fail(115, b"E11 kqueue failed"));
        let reg_live = [Kevent64 {
            ident: u64::from(pid_live),
            filter: EVFILT_PROC,
            flags: EV_ADD | EV_ONESHOT,
            fflags: NOTE_EXIT | NOTE_EXITSTATUS,
            data: 0,
            udata: 0xE11,
            ext: [0; 2],
        }];
        let mut pevs = [Kevent64::default(); 4];
        let n_live = kevent64(proc_kq, &reg_live, &mut pevs, false, Some(2_000_000_000))
            .unwrap_or_else(|_| fail(116, b"E11 kevent64 live child failed"));
        if n_live == 0 {
            fail(117, b"E11 EVFILT_PROC live child timed out");
        }
        let status = waitpid_child(pid_live, false)
            .unwrap_or_else(|_| fail(118, b"E11 waitpid(live) failed"));
        if status != Some(ChildExitStatus::Exited(0)) {
            fail(119, b"E11 child exit status != 0");
        }

        // Now test already-reaped / non-existent PID batched EV_ERROR(ESRCH = 3).
        let reg_esrch = [Kevent64 {
            ident: u64::from(pid_live),
            filter: EVFILT_PROC,
            flags: EV_ADD | EV_ONESHOT,
            fflags: NOTE_EXIT | NOTE_EXITSTATUS,
            data: 0,
            udata: 0xE112,
            ext: [0; 2],
        }];
        let n_err = kevent64(proc_kq, &reg_esrch, &mut pevs, true, None)
            .unwrap_or_else(|_| fail(120, b"E11 batched ESRCH kevent64 failed"));
        if n_err == 0 || (pevs[0].flags & EV_ERROR) == 0 || pevs[0].data != 3 {
            fail(121, b"E11 expected batched EV_ERROR with ESRCH (3)");
        }
        let _ = close(proc_kq);
    }

    fn probe_m4_paths_budget_embed_and_suspension() {
        use carbyne_io::ShardId;
        use carbyne_rand::Seed;
        use carbyne_runtime::{
            KqueueReactor, KqueueReactorConfig, ShardConfig, TimerPrecision, detect_suspension_gap,
        };
        use carbyne_time::{Duration, OsClock};

        // M4.2: embed::attach() is idempotent and marks the process attached.
        carbyne_sys::os::embed::attach()
            .unwrap_or_else(|_| fail(122, b"M4.2 embed::attach() #1 failed"));
        carbyne_sys::os::embed::attach()
            .unwrap_or_else(|_| fail(123, b"M4.2 embed::attach() #2 failed"));
        if !carbyne_sys::os::embed::is_attached() {
            fail(124, b"M4.2 embed::is_attached() false after attach()");
        }

        // M4.3: zero-heap sandbox temp_dir / cache_dir helpers.
        let mut path_buf = [0u8; 512];
        let tlen = carbyne_sys::os::paths::temp_dir(&mut path_buf)
            .unwrap_or_else(|_| fail(125, b"M4.3 os::paths::temp_dir failed"));
        if tlen == 0 || path_buf[..tlen].contains(&0) {
            fail(
                126,
                b"M4.3 os::paths::temp_dir returned empty or NUL-containing path",
            );
        }
        let clen = carbyne_sys::os::paths::cache_dir(&mut path_buf)
            .unwrap_or_else(|_| fail(127, b"M4.3 os::paths::cache_dir failed"));
        if clen == 0 || path_buf[..clen].contains(&0) {
            fail(
                128,
                b"M4.3 os::paths::cache_dir returned empty or NUL-containing path",
            );
        }
        let mut tiny = [0u8; 2];
        if carbyne_sys::os::paths::temp_dir(&mut tiny).is_ok() {
            fail(
                129,
                b"M4.3 os::paths::temp_dir succeeded into 2-byte buffer",
            );
        }

        // M4.4: jetsam budget query returns None on macOS and Some(_) on iOS.
        #[cfg(target_os = "macos")]
        if carbyne_sys::os::mem::budget().is_some() {
            fail(130, b"M4.4 os::mem::budget() expected None on macOS");
        }
        #[cfg(target_os = "ios")]
        if carbyne_sys::os::mem::budget().is_none() {
            fail(131, b"M4.4 os::mem::budget() expected Some(_) on iOS");
        }

        // M4.5: pure suspension-gap calculation & KqueueReactor lifecycle state.
        let threshold_ns = 1_000_000_000u64;
        if detect_suspension_gap(10_000, 10_000, 10_500_000_000, 10_500_000_000, threshold_ns)
            .is_some()
        {
            fail(132, b"M4.5 false positive suspension gap when clocks track");
        }
        if detect_suspension_gap(10_000, 10_000, 100_010_000, 600_010_000, threshold_ns).is_some() {
            fail(133, b"M4.5 false positive suspension gap below threshold");
        }
        let gap = detect_suspension_gap(10_000, 10_000, 10_010_000, 5_010_010_000, threshold_ns)
            .unwrap_or_else(|| fail(134, b"M4.5 missed 5s suspension gap"));
        if gap != Duration::from_nanos(5_000_000_000) {
            fail(135, b"M4.5 wrong suspension gap duration");
        }

        let mut map = MemoryMap::with_config(
            4 * 1024 * 1024,
            MapConfig::for_page_size(carbyne_sys::os::mem::page_size()),
        )
        .unwrap_or_else(|_| fail(136, b"M4.5 mmap failed"));
        let mut arena = map.arena();
        let mut cfg = KqueueReactorConfig::new(
            ShardConfig::new(ShardId::new(0), Seed::from_u64(1)),
            TimerPrecision::Precise,
        );
        cfg.disk_workers = 0;
        let kq = KqueueReactor::new_in(&mut arena, OsClock::syscall_only(), cfg)
            .unwrap_or_else(|_| fail(137, b"M4.5 KqueueReactor::new_in failed"));
        if kq.resume_epoch() != 0 || kq.take_lifecycle_event().is_some() {
            fail(138, b"M4.5 fresh KqueueReactor has unexpected resume event");
        }

        // H4: Darwin pipes set `F_SETNOSIGPIPE` so writing to a closed pipe returns `BrokenPipe`
        // instead of terminating the process with `SIGPIPE`.
        let (pr, pw) = carbyne_sys::os::fs::pipe_cloexec()
            .unwrap_or_else(|_| fail(139, b"H4 pipe_cloexec failed"));
        let _ = close(pr);
        match carbyne_sys::os::fs::write(pw, b"x") {
            Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
            _ => {
                let _ = close(pw);
                fail(140, b"H4 broken pipe write did not return BrokenPipe");
            }
        }
        let _ = close(pw);

        // H5 & M1: refcounted `SignalCap` dispositions + zero dropped signals when batch fills.
        #[cfg(target_os = "macos")]
        {
            use carbyne_runtime::signal::{
                Signal, SignalCap, SignalInfo, SignalSet, send_signal_to_calling_thread,
            };

            let mask = SignalSet::empty()
                .with(Signal::SIGUSR1)
                .and_then(|s| s.with(Signal::SIGUSR2))
                .unwrap_or_else(|_| fail(141, b"H5 SignalSet build failed"));
            let (cap1, _) =
                SignalCap::open_masked(mask).unwrap_or_else(|_| fail(142, b"M1 open cap1 failed"));
            let (cap2, _) =
                SignalCap::open_masked(mask).unwrap_or_else(|_| fail(143, b"M1 open cap2 failed"));
            drop(cap1);

            let _ = send_signal_to_calling_thread(Signal::SIGUSR1);
            let _ = send_signal_to_calling_thread(Signal::SIGUSR1);
            let _ = send_signal_to_calling_thread(Signal::SIGUSR2);

            let mut usr1 = 0u32;
            let mut usr2 = 0u32;
            let mut one = [SignalInfo::new(Signal::SIGINT); 1];
            for _ in 0..3 {
                let n = cap2
                    .try_recv_batch(&mut one)
                    .unwrap_or_else(|_| fail(144, b"H5 try_recv_batch failed"));
                if n != 1 {
                    fail(145, b"H5 expected 1 buffered signal record per drain");
                }
                if one[0].signal == Signal::SIGUSR1 {
                    usr1 += 1;
                } else if one[0].signal == Signal::SIGUSR2 {
                    usr2 += 1;
                }
            }
            if usr1 != 2 || usr2 != 1 {
                fail(
                    146,
                    b"H5 signal dropped when batch filled (expected 2x USR1 + 1x USR2)",
                );
            }
            drop(cap2);
        }
    }

    pub(crate) fn run(args: &ProcessArgs) -> i32 {
        #[cfg(target_os = "macos")]
        let fds_before = open_fd_count().ok();

        probe_e8_reuseport_last_socket();
        probe_e9_e13_kevent64_and_handoff();
        probe_e20_e27_e29_e30_e31_fs(args);
        probe_e28_e29_timer_and_ev_error();
        probe_m4_paths_budget_embed_and_suspension();
        #[cfg(target_os = "macos")]
        probe_e10_e11_signal_and_proc();

        #[cfg(target_os = "macos")]
        if let (Some(before), Ok(after)) = (fds_before, open_fd_count())
            && before != after
        {
            fail(110, b"open fd count leaked across darwin_kernel_suite");
        }

        let _ = carbyne_sys::write_stdout_all(b"darwin_kernel_suite ok\n");
        0
    }
}

fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    #[cfg(all(target_vendor = "apple", not(miri)))]
    {
        darwin_probes::run(&args)
    }

    #[cfg(not(all(target_vendor = "apple", not(miri))))]
    {
        let _ = args;
        let _ = carbyne_sys::write_stdout_all(b"darwin_kernel_suite skipped\n");
        0
    }
}

carbyne_sys::entry!(main);
