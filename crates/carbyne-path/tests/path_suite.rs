#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::len_zero)]

use core::ffi::CStr;
use core::fmt::Write;
use core::mem::MaybeUninit;

use carbyne_alloc::MemoryMap;
use carbyne_path::{
    ArenaPathExt, Component, DirFd, FallocateMode, FileMode, FilePath, OpenFlags, OpenHow,
    OpenHowError, PathBuf, PathError, PathSlice, RenameFlags, ResolveFlags, UnlinkFlags,
};
use carbyne_sys::{Fd, ProcessArgs};

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

struct SmallBuf {
    buf: [u8; 128],
    len: usize,
}

impl Write for SmallBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let take = bytes.len().min(self.buf.len().saturating_sub(self.len));
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        Ok(())
    }
}

fn test_path_slice() -> Result<(), i32> {
    check(
        PathSlice::from_bytes(b"foo\0bar") == Err(PathError::InteriorNul),
        1,
    )?;
    check(
        PathSlice::from_utf8("a\0b") == Err(PathError::InteriorNul),
        2,
    )?;

    let p = PathSlice::from_utf8("/var/log/app.tar.gz").map_err(|_| 3)?;
    check(p.as_bytes() == b"/var/log/app.tar.gz", 4)?;
    check(p.as_str() == Ok("/var/log/app.tar.gz"), 5)?;
    check(p.len() == 19 && !p.is_empty(), 6)?;
    check(
        p.is_absolute() && !p.is_relative() && !p.has_trailing_slash(),
        7,
    )?;
    check(
        p.file_name().map(PathSlice::as_bytes) == Some(b"app.tar.gz".as_slice()),
        8,
    )?;
    check(
        p.file_stem().map(PathSlice::as_bytes) == Some(b"app.tar".as_slice()),
        9,
    )?;
    check(
        p.extension().map(PathSlice::as_bytes) == Some(b"gz".as_slice()),
        10,
    )?;
    check(
        p.parent().map(PathSlice::as_bytes) == Some(b"/var/log".as_slice()),
        11,
    )?;

    let base = PathSlice::from_utf8("/var/log").map_err(|_| 12)?;
    let child = PathSlice::from_utf8("log/app.tar.gz").map_err(|_| 13)?;
    let wrong = PathSlice::from_utf8("/var/lo").map_err(|_| 14)?;
    check(p.starts_with(base) && !p.starts_with(wrong), 15)?;
    check(p.ends_with(child) && !p.ends_with(wrong), 16)?;

    let hidden = PathSlice::from_utf8(".bashrc").map_err(|_| 17)?;
    check(
        hidden.file_stem().map(PathSlice::as_bytes) == Some(b".bashrc".as_slice()),
        18,
    )?;
    check(hidden.extension().is_none(), 19)?;
    check(hidden.is_relative() && !hidden.is_absolute(), 20)?;

    let trailing = PathSlice::from_utf8("dir/sub/").map_err(|_| 21)?;
    check(trailing.has_trailing_slash(), 22)?;
    check(
        trailing.parent().map(PathSlice::as_bytes) == Some(b"dir".as_slice()),
        23,
    )?;

    let root = PathSlice::from_utf8("/").map_err(|_| 24)?;
    check(root.parent().is_none() && root.file_name().is_none(), 25)?;

    let empty = PathSlice::from_utf8("").map_err(|_| 26)?;
    check(
        empty.is_empty() && empty.len() == 0 && !empty.has_trailing_slash(),
        27,
    )?;

    // Components iteration (leading `./` yields CurDir; interior `.` is elided).
    let cur_p = PathSlice::from_utf8("./a").map_err(|_| 28)?;
    let mut cur_comps = cur_p.components();
    check(cur_comps.next() == Some(Component::CurDir), 28)?;
    check(
        cur_comps.next()
            == Some(Component::Normal(
                PathSlice::from_utf8("a").map_err(|_| 28)?,
            )),
        28,
    )?;
    let comp_p = PathSlice::from_utf8("/a/./b/../c").map_err(|_| 28)?;
    let mut comps = comp_p.components();
    check(comps.next() == Some(Component::RootDir), 29)?;
    check(
        comps.next()
            == Some(Component::Normal(
                PathSlice::from_utf8("a").map_err(|_| 30)?,
            )),
        31,
    )?;
    check(
        comps.next()
            == Some(Component::Normal(
                PathSlice::from_utf8("b").map_err(|_| 33)?,
            )),
        34,
    )?;
    check(comps.next() == Some(Component::ParentDir), 35)?;
    check(
        comps.next()
            == Some(Component::Normal(
                PathSlice::from_utf8("c").map_err(|_| 36)?,
            )),
        37,
    )?;
    check(comps.next().is_none(), 38)?;

    // is_lexically_beneath
    check(
        PathSlice::from_utf8("a/b/../c")
            .map_err(|_| 39)?
            .is_lexically_beneath(),
        40,
    )?;
    check(
        !PathSlice::from_utf8("a/../../c")
            .map_err(|_| 41)?
            .is_lexically_beneath(),
        42,
    )?;
    check(
        !PathSlice::from_utf8("/abs")
            .map_err(|_| 43)?
            .is_lexically_beneath(),
        44,
    )?;

    // FilePath from CStr.
    let cstr: &CStr = c"/etc/hosts";
    let fp = FilePath::from_cstr(cstr);
    check(fp.as_bytes() == b"/etc/hosts", 46)?;
    check(fp.as_bytes_with_nul() == b"/etc/hosts\0", 47)?;
    check(fp.as_str() == Ok("/etc/hosts"), 48)?;
    check(
        fp.len() == 10 && !fp.is_empty() && fp.is_absolute() && !fp.is_relative(),
        49,
    )?;
    check(fp.as_cstr() == cstr && !fp.as_c_ptr().is_null(), 50)?;
    check(fp.as_slice() == PathSlice::from_cstr(cstr), 51)?;

    // Display for PathError and OpenHowError.
    let mut sb = SmallBuf {
        buf: [0; 128],
        len: 0,
    };
    let _ = write!(sb, "{}", PathError::InteriorNul);
    check(sb.len > 0, 52)?;
    sb.len = 0;
    let _ = write!(sb, "{}", OpenHowError::InvalidAccessMode);
    check(sb.len > 0, 53)?;

    Ok(())
}

fn test_path_buf(args: &ProcessArgs) -> Result<(), i32> {
    let mut raw: [MaybeUninit<u8>; 0] = [];
    check(PathBuf::from_uninit_slice(&mut raw).is_err(), 60)?;

    let mut map = MemoryMap::new(16_384, args).map_err(|_| 61)?;
    {
        let mut arena = map.arena();
        let mut pb = arena.carve_path_buf(64).map_err(|_| 62)?;
        check(
            pb.is_empty() && pb.len() == 0 && pb.capacity() == 64 && pb.remaining() == 64,
            63,
        )?;
        check(
            pb.as_bytes_with_nul() == b"\0" && !pb.as_c_ptr().is_null(),
            64,
        )?;

        pb.set_bytes(b"/usr/local").map_err(|_| 65)?;
        check(
            pb.as_bytes() == b"/usr/local" && pb.as_str() == Ok("/usr/local"),
            66,
        )?;
        check(pb.as_bytes_with_nul() == b"/usr/local\0", 67)?;
        check(pb.as_cstr().to_bytes() == b"/usr/local", 68)?;
        check(pb.as_file_path().as_bytes() == b"/usr/local", 69)?;
        check(pb.as_path_slice().as_bytes() == b"/usr/local", 70)?;
        check(pb.remaining() == 54, 71)?;

        pb.push_bytes(b"bin").map_err(|_| 72)?;
        check(pb.as_bytes() == b"/usr/local/bin", 73)?;
        pb.push_component(PathSlice::from_utf8("carbyne").map_err(|_| 74)?)
            .map_err(|_| 75)?;
        check(pb.as_bytes() == b"/usr/local/bin/carbyne", 76)?;
        check(
            pb.push_component(PathSlice::from_utf8("a/b").map_err(|_| 77)?)
                .is_err(),
            78,
        )?;
        check(
            pb.push_component(PathSlice::from_utf8("..").map_err(|_| 79)?)
                .is_err(),
            80,
        )?;

        check(pb.pop() && pb.as_bytes() == b"/usr/local/bin", 81)?;
        check(pb.pop() && pb.as_bytes() == b"/usr/local", 82)?;

        // Pushing absolute path replaces existing buffer.
        pb.push(PathSlice::from_utf8("/tmp/test").map_err(|_| 83)?)
            .map_err(|_| 84)?;
        check(pb.as_bytes() == b"/tmp/test", 85)?;

        // Normalization.
        pb.normalize_from(PathSlice::from_utf8("/a/b/../c/./d").map_err(|_| 86)?)
            .map_err(|_| 87)?;
        check(pb.as_bytes() == b"/a/c/d", 88)?;
        pb.normalize_from(PathSlice::from_utf8("x/y/../z").map_err(|_| 89)?)
            .map_err(|_| 90)?;
        check(pb.as_bytes() == b"x/z", 91)?;
        pb.normalize_beneath(PathSlice::from_utf8("sub/./leaf").map_err(|_| 92)?)
            .map_err(|_| 93)?;
        check(pb.as_bytes() == b"sub/leaf", 94)?;
        check(
            pb.normalize_beneath(PathSlice::from_utf8("../escape").map_err(|_| 95)?)
                .is_err(),
            96,
        )?;
        check(
            pb.normalize_beneath(PathSlice::from_utf8("/abs").map_err(|_| 97)?)
                .is_err(),
            98,
        )?;

        pb.clear();
        check(pb.is_empty() && !pb.pop(), 99)?;
        pb.set(PathSlice::from_utf8("ok").map_err(|_| 100)?)
            .map_err(|_| 101)?;
        check(pb.as_bytes() == b"ok", 102)?;
    }

    map.unmap().map_err(|_| 103)?;
    Ok(())
}

fn test_cap_flags() -> Result<(), i32> {
    check(DirFd::CWD.is_cwd() && DirFd::CWD.as_fd().is_none(), 110)?;
    let d = DirFd::from_fd(Fd::STDIN);
    check(!d.is_cwd() && d.as_fd() == Some(Fd::STDIN), 111)?;

    check(
        FileMode::from_bits(0o644).map(FileMode::bits) == Some(0o644),
        112,
    )?;
    check(FileMode::from_bits(0o10_000).is_none(), 113)?;

    let rw_creat = OpenFlags::RDWR
        .union(OpenFlags::CREAT)
        .union(OpenFlags::CLOEXEC);
    check(
        rw_creat.is_read_write() && !rw_creat.is_read_only() && !rw_creat.is_write_only(),
        114,
    )?;
    check(
        rw_creat.requires_mode() && rw_creat.access_mode_valid(),
        115,
    )?;
    check(
        rw_creat.contains(OpenFlags::CREAT) && rw_creat.access_mode() == OpenFlags::RDWR,
        116,
    )?;
    check(
        OpenFlags::RDONLY.is_read_only() && OpenFlags::WRONLY.is_write_only(),
        117,
    )?;
    check(OpenFlags::from_bits(rw_creat.bits()) == rw_creat, 118)?;
    let _ = rw_creat.to_os();

    let res = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);
    check(res.is_valid() && res.contains(ResolveFlags::BENEATH), 119)?;
    check(ResolveFlags::from_bits(res.bits()) == Some(res), 120)?;
    check(ResolveFlags::from_bits(0xFF).is_none(), 121)?;
    let _ = res.to_os();

    check(UnlinkFlags::REMOVEDIR.contains(UnlinkFlags::REMOVEDIR), 122)?;
    check(
        UnlinkFlags::from_bits(UnlinkFlags::REMOVEDIR.bits()) == UnlinkFlags::REMOVEDIR,
        123,
    )?;
    let _ = UnlinkFlags::REMOVEDIR.to_os();

    check(RenameFlags::NOREPLACE.contains(RenameFlags::NOREPLACE), 124)?;
    check(
        RenameFlags::from_bits(RenameFlags::NOREPLACE.bits()) == RenameFlags::NOREPLACE,
        125,
    )?;
    let _ = RenameFlags::NOREPLACE.to_os();

    check(
        FallocateMode::KEEP_SIZE.contains(FallocateMode::KEEP_SIZE),
        126,
    )?;
    check(
        FallocateMode::from_bits(FallocateMode::KEEP_SIZE.bits()) == FallocateMode::KEEP_SIZE,
        127,
    )?;

    let mode_zero = FileMode::from_bits(0).ok_or(128)?;
    let mode_644 = FileMode::from_bits(0o644).ok_or(128)?;
    let ro = OpenHow::read_only();
    check(
        ro.open_flags().is_read_only() && ro.file_mode() == mode_zero,
        128,
    )?;
    let crw = OpenHow::create_read_write(mode_644);
    check(
        crw.open_flags().is_read_write() && crw.file_mode() == mode_644,
        129,
    )?;
    let dir = OpenHow::open_dir();
    check(dir.open_flags().contains(OpenFlags::DIRECTORY), 130)?;
    let with_r = ro.with_resolve(ResolveFlags::BENEATH).map_err(|_| 131)?;
    check(with_r.resolve_flags() == ResolveFlags::BENEATH, 132)?;
    let direct = ro.with_direct().map_err(|_| 133)?;
    check(direct.open_flags().contains(OpenFlags::DIRECT), 134)?;
    let fixed = ro.for_fixed_file();
    check(fixed.open_flags().is_read_only(), 135)?;
    let custom = OpenHow::new(OpenFlags::RDONLY, mode_zero, ResolveFlags::NONE).map_err(|_| 136)?;
    check(custom.open_flags().is_read_only(), 137)?;
    // Invalid: mode supplied without CREAT/TMPFILE.
    check(
        OpenHow::new(OpenFlags::RDONLY, mode_644, ResolveFlags::NONE).is_err(),
        138,
    )?;

    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum PathOp {
    Push(u8),
    Pop,
    Clear,
}

fn test_path_buf_properties(args: &ProcessArgs) -> Result<(), i32> {
    const SEGMENTS: [&str; 8] = ["a", "bb", "dir", "sub", "file.txt", "x.tar.gz", "0", "z"];
    let mut runner = carbyne_prop::PropRunner::new(*args, "carbyne-path", "path_suite");
    let max_ops = if cfg!(miri) { 16usize } else { 48usize };

    runner
        .check_ops::<PathOp, 48, i32, _, _>(
            "path_buf_push_pop_model",
            64,
            4,
            PathOp::Pop,
            |rng, buf| {
                let len = rng.range_usize(max_ops) + 1;
                for slot in buf.iter_mut().take(len) {
                    *slot = match rng.range_u32(6) {
                        0..=3 => PathOp::Push(rng.next_u8() & 7),
                        4 => PathOp::Pop,
                        _ => PathOp::Clear,
                    };
                }
                len
            },
            |ops| {
                let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
                let mut pb = PathBuf::from_uninit_slice(&mut raw).map_err(|_| 150)?;
                pb.set_bytes(b"/").map_err(|_| 151)?;
                let mut stack: [u8; 48] = [0; 48];
                let mut depth = 0usize;

                for &op in ops {
                    match op {
                        PathOp::Push(seg_idx) => {
                            let seg = SEGMENTS[usize::from(seg_idx)];
                            pb.push_bytes(seg.as_bytes()).map_err(|_| 152)?;
                            stack[depth] = seg_idx;
                            depth += 1;
                        }
                        PathOp::Pop => {
                            let popped = pb.pop();
                            if depth > 0 {
                                check(popped, 153)?;
                                depth -= 1;
                            } else {
                                check(!popped, 154)?;
                            }
                        }
                        PathOp::Clear => {
                            pb.clear();
                            pb.set_bytes(b"/").map_err(|_| 155)?;
                            depth = 0;
                        }
                    }

                    let slice = pb.as_path_slice();
                    check(slice.is_absolute(), 156)?;
                    let cstr = pb.as_cstr();
                    check(cstr.to_bytes() == slice.as_bytes(), 157)?;
                    if depth == 0 {
                        check(slice.as_bytes() == b"/", 158)?;
                        check(slice.file_name().is_none(), 159)?;
                    } else {
                        let expected_name = SEGMENTS[usize::from(stack[depth - 1])].as_bytes();
                        check(
                            slice.file_name().map(PathSlice::as_bytes) == Some(expected_name),
                            160,
                        )?;
                    }
                }
                Ok(())
            },
        )
        .map_err(|_| 161)
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_path_slice()?;
    test_path_buf(args)?;
    test_cap_flags()?;
    test_path_buf_properties(args)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"path_suite ok\n");
            0
        }
        Err(code) => carbyne_prop::fail_status("path_suite", code),
    }
}
