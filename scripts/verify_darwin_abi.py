#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
"""Verify every Darwin FFI constant, struct layout, function prototype, and availability floor
in `crates/carbyne-sys/src/imp/darwin/ffi.rs` against the pinned Apple SDK headers."""

from __future__ import annotations

import argparse
import os
import platform
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from _lib import REPO_ROOT, ScriptError, require_tool, run_cmd

FFI_RS: Final[Path] = REPO_ROOT / "crates" / "carbyne-sys" / "src" / "imp" / "darwin" / "ffi.rs"
MAX_MACOS: Final[tuple[int, int]] = (15, 4)
MAX_IOS: Final[tuple[int, int]] = (18, 4)
DEFAULT_XCODE_DEV_DIR: Final[str] = "/Applications/Xcode.app/Contents/Developer"


@dataclass(frozen=True, slots=True)
class ConstEntry:
    name: str
    c_expr: str
    macos_min: tuple[int, int]
    ios_min: tuple[int, int]
    note: str = ""
    macos_only: bool = False


@dataclass(frozen=True, slots=True)
class StructEntry:
    rust_name: str
    c_type: str
    fields: tuple[str, ...]
    macos_min: tuple[int, int]
    ios_min: tuple[int, int]
    macos_only: bool = False


@dataclass(frozen=True, slots=True)
class FnEntry:
    name: str
    c_fnptr: str
    macos_min: tuple[int, int]
    ios_min: tuple[int, int]
    note: str = ""
    macos_only: bool = False
    ios_only: bool = False


# Checked-in manifest covering every constant, struct, and extern fn in `imp/darwin/ffi.rs`.
CONST_MANIFEST: Final[tuple[ConstEntry, ...]] = (
    ConstEntry("CLOCK_REALTIME", "(int64_t)CLOCK_REALTIME", (10, 12), (10, 0)),
    ConstEntry("CLOCK_MONOTONIC_RAW", "(int64_t)CLOCK_MONOTONIC_RAW", (10, 12), (10, 0)),
    ConstEntry("CLOCK_UPTIME_RAW", "(int64_t)CLOCK_UPTIME_RAW", (10, 12), (10, 0)),
    ConstEntry("RUSAGE_SELF", "(int64_t)RUSAGE_SELF", (10, 0), (2, 0)),
    ConstEntry("MAP_PRIVATE", "(int64_t)MAP_PRIVATE", (10, 0), (2, 0)),
    ConstEntry("MAP_ANON", "(int64_t)MAP_ANON", (10, 0), (2, 0)),
    ConstEntry("AT_FDCWD", "(int64_t)AT_FDCWD", (10, 10), (8, 0)),
    ConstEntry("AT_SYMLINK_NOFOLLOW", "(int64_t)AT_SYMLINK_NOFOLLOW", (10, 10), (8, 0)),
    ConstEntry("AT_REMOVEDIR", "(int64_t)AT_REMOVEDIR", (10, 10), (8, 0)),
    ConstEntry("O_RDONLY", "(int64_t)O_RDONLY", (10, 0), (2, 0)),
    ConstEntry("O_WRONLY", "(int64_t)O_WRONLY", (10, 0), (2, 0)),
    ConstEntry("O_RDWR", "(int64_t)O_RDWR", (10, 0), (2, 0)),
    ConstEntry("O_ACCMODE", "(int64_t)O_ACCMODE", (10, 0), (2, 0)),
    ConstEntry("O_NONBLOCK", "(int64_t)O_NONBLOCK", (10, 0), (2, 0)),
    ConstEntry("O_APPEND", "(int64_t)O_APPEND", (10, 0), (2, 0)),
    ConstEntry("O_NOFOLLOW", "(int64_t)O_NOFOLLOW", (10, 0), (2, 0)),
    ConstEntry("O_CREAT", "(int64_t)O_CREAT", (10, 0), (2, 0)),
    ConstEntry("O_TRUNC", "(int64_t)O_TRUNC", (10, 0), (2, 0)),
    ConstEntry("O_EXCL", "(int64_t)O_EXCL", (10, 0), (2, 0)),
    ConstEntry(
        "O_RESOLVE_BENEATH",
        "(int64_t)O_RESOLVE_BENEATH",
        (15, 4),
        (18, 4),
        note="XNU 15.4/18.4 macro flag (no compiler availability attribute)",
    ),
    ConstEntry("O_DIRECTORY", "(int64_t)O_DIRECTORY", (10, 0), (2, 0)),
    ConstEntry("O_CLOEXEC", "(int64_t)O_CLOEXEC", (10, 7), (4, 3)),
    ConstEntry("O_NOFOLLOW_ANY", "(int64_t)O_NOFOLLOW_ANY", (10, 15), (13, 0)),
    ConstEntry("F_SETFD", "(int64_t)F_SETFD", (10, 0), (2, 0)),
    ConstEntry("F_GETFL", "(int64_t)F_GETFL", (10, 0), (2, 0)),
    ConstEntry("F_SETFL", "(int64_t)F_SETFL", (10, 0), (2, 0)),
    ConstEntry("F_PREALLOCATE", "(int64_t)F_PREALLOCATE", (10, 3), (2, 0)),
    ConstEntry("F_NOCACHE", "(int64_t)F_NOCACHE", (10, 0), (2, 0)),
    ConstEntry("F_FULLFSYNC", "(int64_t)F_FULLFSYNC", (10, 3), (2, 0)),
    ConstEntry("F_SETNOSIGPIPE", "(int64_t)F_SETNOSIGPIPE", (10, 7), (4, 3)),
    ConstEntry("F_BARRIERFSYNC", "(int64_t)F_BARRIERFSYNC", (10, 12), (10, 0)),
    ConstEntry("F_PUNCHHOLE", "(int64_t)F_PUNCHHOLE", (10, 14), (12, 0)),
    ConstEntry("F_ALLOCATEALL", "(int64_t)F_ALLOCATEALL", (10, 3), (2, 0)),
    ConstEntry("F_PEOFPOSMODE", "(int64_t)F_PEOFPOSMODE", (10, 3), (2, 0)),
    ConstEntry("FD_CLOEXEC", "(int64_t)FD_CLOEXEC", (10, 0), (2, 0)),
    ConstEntry("RENAME_SWAP", "(int64_t)RENAME_SWAP", (10, 12), (10, 0)),
    ConstEntry("RENAME_EXCL", "(int64_t)RENAME_EXCL", (10, 12), (10, 0)),
    ConstEntry("CS_DARWIN_USER_TEMP_DIR", "(int64_t)_CS_DARWIN_USER_TEMP_DIR", (10, 4), (2, 0)),
    ConstEntry("CS_DARWIN_USER_CACHE_DIR", "(int64_t)_CS_DARWIN_USER_CACHE_DIR", (10, 4), (2, 0)),
    ConstEntry(
        "OS_SYNC_WAIT_ON_ADDRESS_NONE", "(int64_t)OS_SYNC_WAIT_ON_ADDRESS_NONE", (14, 4), (17, 4)
    ),
    ConstEntry(
        "OS_SYNC_WAKE_BY_ADDRESS_NONE", "(int64_t)OS_SYNC_WAKE_BY_ADDRESS_NONE", (14, 4), (17, 4)
    ),
    ConstEntry(
        "OS_CLOCK_MACH_ABSOLUTE_TIME", "(int64_t)OS_CLOCK_MACH_ABSOLUTE_TIME", (14, 4), (17, 4)
    ),
    ConstEntry(
        "QOS_CLASS_USER_INTERACTIVE", "(int64_t)QOS_CLASS_USER_INTERACTIVE", (10, 10), (8, 0)
    ),
    ConstEntry("QOS_CLASS_USER_INITIATED", "(int64_t)QOS_CLASS_USER_INITIATED", (10, 10), (8, 0)),
    ConstEntry("QOS_CLASS_DEFAULT", "(int64_t)QOS_CLASS_DEFAULT", (10, 10), (8, 0)),
    ConstEntry("QOS_CLASS_UTILITY", "(int64_t)QOS_CLASS_UTILITY", (10, 10), (8, 0)),
    ConstEntry("QOS_CLASS_BACKGROUND", "(int64_t)QOS_CLASS_BACKGROUND", (10, 10), (8, 0)),
    ConstEntry("EVFILT_READ", "(int64_t)EVFILT_READ", (10, 3), (2, 0)),
    ConstEntry("EVFILT_WRITE", "(int64_t)EVFILT_WRITE", (10, 3), (2, 0)),
    ConstEntry("EVFILT_PROC", "(int64_t)EVFILT_PROC", (10, 3), (2, 0)),
    ConstEntry("EVFILT_SIGNAL", "(int64_t)EVFILT_SIGNAL", (10, 3), (2, 0)),
    ConstEntry("EVFILT_TIMER", "(int64_t)EVFILT_TIMER", (10, 3), (2, 0)),
    ConstEntry("EVFILT_USER", "(int64_t)EVFILT_USER", (10, 6), (3, 0)),
    ConstEntry("EV_ADD", "(int64_t)EV_ADD", (10, 3), (2, 0)),
    ConstEntry("EV_DELETE", "(int64_t)EV_DELETE", (10, 3), (2, 0)),
    ConstEntry("EV_ENABLE", "(int64_t)EV_ENABLE", (10, 3), (2, 0)),
    ConstEntry("EV_DISABLE", "(int64_t)EV_DISABLE", (10, 3), (2, 0)),
    ConstEntry("EV_ONESHOT", "(int64_t)EV_ONESHOT", (10, 3), (2, 0)),
    ConstEntry("EV_CLEAR", "(int64_t)EV_CLEAR", (10, 3), (2, 0)),
    ConstEntry("EV_DISPATCH", "(int64_t)EV_DISPATCH", (10, 6), (3, 0)),
    ConstEntry("EV_ERROR", "(int64_t)EV_ERROR", (10, 3), (2, 0)),
    ConstEntry("EV_EOF", "(int64_t)EV_EOF", (10, 3), (2, 0)),
    ConstEntry("KEVENT_FLAG_NONE", "(int64_t)KEVENT_FLAG_NONE", (10, 6), (3, 0)),
    ConstEntry("KEVENT_FLAG_IMMEDIATE", "(int64_t)KEVENT_FLAG_IMMEDIATE", (10, 6), (3, 0)),
    ConstEntry("NOTE_TRIGGER", "(int64_t)NOTE_TRIGGER", (10, 6), (3, 0)),
    ConstEntry("NOTE_NSECONDS", "(int64_t)NOTE_NSECONDS", (10, 6), (3, 0)),
    ConstEntry("NOTE_CRITICAL", "(int64_t)NOTE_CRITICAL", (10, 9), (7, 0)),
    ConstEntry("NOTE_LEEWAY", "(int64_t)NOTE_LEEWAY", (10, 9), (7, 0)),
    ConstEntry("NOTE_EXIT", "(int64_t)NOTE_EXIT", (10, 3), (2, 0)),
    ConstEntry("NOTE_EXITSTATUS", "(int64_t)NOTE_EXITSTATUS", (10, 9), (7, 0)),
    ConstEntry("AF_INET", "(int64_t)AF_INET", (10, 0), (2, 0)),
    ConstEntry("AF_INET6", "(int64_t)AF_INET6", (10, 0), (2, 0)),
    ConstEntry("SOCK_STREAM", "(int64_t)SOCK_STREAM", (10, 0), (2, 0)),
    ConstEntry("SOCK_DGRAM", "(int64_t)SOCK_DGRAM", (10, 0), (2, 0)),
    ConstEntry("IPPROTO_TCP", "(int64_t)IPPROTO_TCP", (10, 0), (2, 0)),
    ConstEntry("IPPROTO_UDP", "(int64_t)IPPROTO_UDP", (10, 0), (2, 0)),
    ConstEntry("IPPROTO_IPV6", "(int64_t)IPPROTO_IPV6", (10, 0), (2, 0)),
    ConstEntry("SOL_SOCKET", "(int64_t)SOL_SOCKET", (10, 0), (2, 0)),
    ConstEntry("SO_REUSEADDR", "(int64_t)SO_REUSEADDR", (10, 0), (2, 0)),
    ConstEntry("SO_KEEPALIVE", "(int64_t)SO_KEEPALIVE", (10, 0), (2, 0)),
    ConstEntry("SO_LINGER", "(int64_t)SO_LINGER", (10, 0), (2, 0)),
    ConstEntry("SO_REUSEPORT", "(int64_t)SO_REUSEPORT", (10, 0), (2, 0)),
    ConstEntry("SO_ERROR", "(int64_t)SO_ERROR", (10, 0), (2, 0)),
    ConstEntry("SO_NOSIGPIPE", "(int64_t)SO_NOSIGPIPE", (10, 2), (2, 0)),
    ConstEntry("IPV6_V6ONLY", "(int64_t)IPV6_V6ONLY", (10, 3), (2, 0)),
    ConstEntry("TCP_NODELAY", "(int64_t)TCP_NODELAY", (10, 0), (2, 0)),
    ConstEntry("MSG_NOSIGNAL", "(int64_t)MSG_NOSIGNAL", (11, 0), (14, 0)),
    ConstEntry("SHUT_RD", "(int64_t)SHUT_RD", (10, 0), (2, 0)),
    ConstEntry("SHUT_WR", "(int64_t)SHUT_WR", (10, 0), (2, 0)),
    ConstEntry("SHUT_RDWR", "(int64_t)SHUT_RDWR", (10, 0), (2, 0)),
    ConstEntry("WNOHANG", "(int64_t)WNOHANG", (10, 0), (2, 0), macos_only=True),
    ConstEntry("PROC_PIDLISTFDS", "(int64_t)PROC_PIDLISTFDS", (10, 5), (2, 0), macos_only=True),
    ConstEntry(
        "POSIX_SPAWN_SETSIGDEF", "(int64_t)POSIX_SPAWN_SETSIGDEF", (10, 5), (2, 0), macos_only=True
    ),
    ConstEntry(
        "POSIX_SPAWN_SETSIGMASK",
        "(int64_t)POSIX_SPAWN_SETSIGMASK",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    ConstEntry(
        "POSIX_SPAWN_CLOEXEC_DEFAULT",
        "(int64_t)POSIX_SPAWN_CLOEXEC_DEFAULT",
        (10, 7),
        (2, 0),
        macos_only=True,
    ),
    ConstEntry("SA_RESTART", "(int64_t)SA_RESTART", (10, 0), (2, 0), macos_only=True),
    ConstEntry("SIG_DFL", "(int64_t)(uintptr_t)SIG_DFL", (10, 0), (2, 0), macos_only=True),
    ConstEntry("SIG_IGN", "(int64_t)(uintptr_t)SIG_IGN", (10, 0), (2, 0), macos_only=True),
    ConstEntry("DNS_SERVICE_ERR_NO_ERROR", "(int64_t)kDNSServiceErr_NoError", (10, 3), (2, 0)),
    ConstEntry(
        "DNS_SERVICE_ERR_NO_SUCH_RECORD",
        "(int64_t)kDNSServiceErr_NoSuchRecord",
        (10, 3),
        (2, 0),
    ),
    ConstEntry(
        "DNS_SERVICE_ERR_TIMEOUT",
        "(int64_t)kDNSServiceErr_Timeout",
        (10, 7),
        (5, 0),
    ),
    ConstEntry(
        "DNS_SERVICE_FLAGS_MORE_COMING",
        "(int64_t)kDNSServiceFlagsMoreComing",
        (10, 3),
        (2, 0),
    ),
    ConstEntry("DNS_SERVICE_FLAGS_ADD", "(int64_t)kDNSServiceFlagsAdd", (10, 3), (2, 0)),
    ConstEntry("DNS_SERVICE_FLAGS_TIMEOUT", "(int64_t)kDNSServiceFlagsTimeout", (10, 7), (5, 0)),
    ConstEntry("DNS_SERVICE_PROTOCOL_IPV4", "(int64_t)kDNSServiceProtocol_IPv4", (10, 6), (4, 0)),
    ConstEntry("DNS_SERVICE_PROTOCOL_IPV6", "(int64_t)kDNSServiceProtocol_IPv6", (10, 6), (4, 0)),
    ConstEntry("EPERM", "(int64_t)EPERM", (10, 0), (2, 0)),
    ConstEntry("ENOENT", "(int64_t)ENOENT", (10, 0), (2, 0)),
    ConstEntry("EINPROGRESS", "(int64_t)EINPROGRESS", (10, 0), (2, 0)),
)

# `MAP_FAILED` is a pointer sentinel `(void *)-1`; verified via C compile-time assertion.
# `ENOTCAPABLE` (107) is returned by XNU 15.4+ on `O_RESOLVE_BENEATH` escapes even when older
# Apple SDK `<sys/errno.h>` headers stop at `ELAST == 106`; verified live against XNU below.
POINTER_CONSTS: Final[frozenset[str]] = frozenset({"MAP_FAILED"})

STRUCT_MANIFEST: Final[tuple[StructEntry, ...]] = (
    StructEntry("PthreadT", "pthread_t", (), (10, 0), (2, 0)),
    StructEntry("PthreadAttr", "pthread_attr_t", (), (10, 0), (2, 0)),
    StructEntry("Timespec", "struct timespec", ("tv_sec", "tv_nsec"), (10, 0), (2, 0)),
    StructEntry("Timeval", "struct timeval", ("tv_sec", "tv_usec"), (10, 0), (2, 0)),
    StructEntry("Rusage", "struct rusage", ("ru_minflt", "ru_majflt"), (10, 0), (2, 0)),
    StructEntry(
        "Stat",
        "struct stat",
        (
            "st_dev",
            "st_mode",
            "st_nlink",
            "st_ino",
            "st_uid",
            "st_gid",
            "st_rdev",
            "st_atimespec",
            "st_mtimespec",
            "st_ctimespec",
            "st_birthtimespec",
            "st_size",
            "st_blocks",
            "st_blksize",
        ),
        (10, 5),
        (2, 0),
    ),
    StructEntry(
        "Kevent64",
        "struct kevent64_s",
        ("ident", "filter", "flags", "fflags", "data", "udata", "ext"),
        (10, 6),
        (3, 0),
    ),
    StructEntry(
        "Fstore",
        "fstore_t",
        ("fst_flags", "fst_posmode", "fst_offset", "fst_length", "fst_bytesalloc"),
        (10, 3),
        (2, 0),
    ),
    StructEntry(
        "Fpunchhole",
        "fpunchhole_t",
        ("fp_flags", "fp_offset", "fp_length"),
        (10, 14),
        (12, 0),
    ),
    StructEntry("Iovec", "struct iovec", ("iov_base", "iov_len"), (10, 0), (2, 0)),
    StructEntry(
        "PosixSpawnFileActions",
        "posix_spawn_file_actions_t",
        (),
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    StructEntry("PosixSpawnAttr", "posix_spawnattr_t", (), (10, 5), (2, 0), macos_only=True),
    StructEntry("DnsServiceRef", "DNSServiceRef", (), (10, 3), (2, 0)),
    StructEntry("DnsServiceGetAddrInfoReply", "DNSServiceGetAddrInfoReply", (), (10, 6), (4, 0)),
    StructEntry(
        "SigAction",
        "struct sigaction",
        ("sa_mask", "sa_flags"),
        (10, 0),
        (2, 0),
        macos_only=True,
    ),
)

FN_MANIFEST: Final[tuple[FnEntry, ...]] = (
    FnEntry("_exit", "void (*)(int)", (10, 0), (2, 0)),
    FnEntry("abort", "void (*)(void)", (10, 0), (2, 0)),
    FnEntry("close", "int (*)(int)", (10, 0), (2, 0)),
    FnEntry("read", "ssize_t (*)(int, void *, size_t)", (10, 0), (2, 0)),
    FnEntry("write", "ssize_t (*)(int, const void *, size_t)", (10, 0), (2, 0)),
    FnEntry("pread", "ssize_t (*)(int, void *, size_t, off_t)", (10, 0), (2, 0)),
    FnEntry("pwrite", "ssize_t (*)(int, const void *, size_t, off_t)", (10, 0), (2, 0)),
    FnEntry("preadv", "ssize_t (*)(int, const struct iovec *, int, off_t)", (11, 0), (14, 0)),
    FnEntry("pwritev", "ssize_t (*)(int, const struct iovec *, int, off_t)", (11, 0), (14, 0)),
    FnEntry("ftruncate", "int (*)(int, off_t)", (10, 0), (2, 0)),
    FnEntry("pipe", "int (*)(int *)", (10, 0), (2, 0)),
    FnEntry(
        "openat",
        "int (*)(int, const char *, int, ...)",
        (10, 10),
        (8, 0),
        note="variadic on AAPCS64 Darwin",
    ),
    FnEntry(
        "fcntl",
        "int (*)(int, int, ...)",
        (10, 0),
        (2, 0),
        note="variadic on AAPCS64 Darwin",
    ),
    FnEntry("mkdirat", "int (*)(int, const char *, mode_t)", (10, 10), (8, 0)),
    FnEntry("unlinkat", "int (*)(int, const char *, int)", (10, 10), (8, 0)),
    FnEntry(
        "renameatx_np",
        "int (*)(int, const char *, int, const char *, unsigned int)",
        (10, 12),
        (10, 0),
    ),
    FnEntry("symlinkat", "int (*)(const char *, int, const char *)", (10, 10), (8, 0)),
    FnEntry("fstat", "int (*)(int, struct stat *)", (10, 0), (2, 0)),
    FnEntry("fstatat", "int (*)(int, const char *, struct stat *, int)", (10, 10), (8, 0)),
    FnEntry("kqueue", "int (*)(void)", (10, 3), (2, 0)),
    FnEntry(
        "kevent64",
        (
            "int (*)(int, const struct kevent64_s *, int, struct kevent64_s *, "
            "int, unsigned int, const struct timespec *)"
        ),
        (10, 6),
        (3, 0),
    ),
    FnEntry("confstr", "size_t (*)(int, char *, size_t)", (10, 0), (2, 0)),
    FnEntry("getpagesize", "int (*)(void)", (10, 0), (2, 0)),
    FnEntry(
        "os_proc_available_memory",
        "size_t (*)(void)",
        (0, 0),
        (13, 0),
        note="iOS-only jetsam dirty-memory budget query (<os/proc.h>)",
        ios_only=True,
    ),
    FnEntry("mmap", "void *(*)(void *, size_t, int, int, int, off_t)", (10, 0), (2, 0)),
    FnEntry("mprotect", "int (*)(void *, size_t, int)", (10, 0), (2, 0)),
    FnEntry("munmap", "int (*)(void *, size_t)", (10, 0), (2, 0)),
    FnEntry("mlock", "int (*)(const void *, size_t)", (10, 0), (2, 0)),
    FnEntry("madvise", "int (*)(void *, size_t, int)", (10, 0), (2, 0)),
    FnEntry("clock_gettime_nsec_np", "uint64_t (*)(clockid_t)", (10, 12), (10, 0)),
    FnEntry("clock_gettime", "int (*)(clockid_t, struct timespec *)", (10, 12), (10, 0)),
    FnEntry("getentropy", "int (*)(void *, size_t)", (10, 12), (10, 0), macos_only=True),
    FnEntry(
        "CCRandomGenerateBytes",
        "CCRNGStatus (*)(void *, size_t)",
        (10, 10),
        (8, 0),
        note="public iOS CSPRNG in libSystem (<CommonCrypto/CommonRandom.h>)",
        ios_only=True,
    ),
    FnEntry("getrusage", "int (*)(int, struct rusage *)", (10, 0), (2, 0)),
    FnEntry(
        "sysctlbyname",
        "int (*)(const char *, void *, size_t *, void *, size_t)",
        (10, 0),
        (2, 0),
    ),
    FnEntry(
        "os_sync_wait_on_address",
        "int (*)(void *, uint64_t, size_t, os_sync_wait_on_address_flags_t)",
        (14, 4),
        (17, 4),
    ),
    FnEntry(
        "os_sync_wait_on_address_with_timeout",
        (
            "int (*)(void *, uint64_t, size_t, "
            "os_sync_wait_on_address_flags_t, os_clockid_t, uint64_t)"
        ),
        (14, 4),
        (17, 4),
    ),
    FnEntry(
        "os_sync_wake_by_address_any",
        "int (*)(void *, size_t, os_sync_wake_by_address_flags_t)",
        (14, 4),
        (17, 4),
    ),
    FnEntry(
        "os_sync_wake_by_address_all",
        "int (*)(void *, size_t, os_sync_wake_by_address_flags_t)",
        (14, 4),
        (17, 4),
    ),
    FnEntry("pthread_attr_init", "int (*)(pthread_attr_t *)", (10, 0), (2, 0)),
    FnEntry("pthread_attr_destroy", "int (*)(pthread_attr_t *)", (10, 0), (2, 0)),
    FnEntry("pthread_attr_setstack", "int (*)(pthread_attr_t *, void *, size_t)", (10, 0), (2, 0)),
    FnEntry(
        "pthread_attr_set_qos_class_np",
        "int (*)(pthread_attr_t *, qos_class_t, int)",
        (10, 10),
        (8, 0),
    ),
    FnEntry("pthread_set_qos_class_self_np", "int (*)(qos_class_t, int)", (10, 10), (8, 0)),
    FnEntry("pthread_setname_np", "int (*)(const char *)", (10, 6), (3, 2)),
    FnEntry("pthread_threadid_np", "int (*)(pthread_t, __uint64_t *)", (10, 6), (3, 2)),
    FnEntry(
        "pthread_create",
        "int (*)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *)",
        (10, 0),
        (2, 0),
    ),
    FnEntry("pthread_join", "int (*)(pthread_t, void **)", (10, 0), (2, 0)),
    FnEntry("sched_yield", "int (*)(void)", (10, 0), (2, 0)),
    FnEntry("socket", "int (*)(int, int, int)", (10, 0), (2, 0)),
    FnEntry("setsockopt", "int (*)(int, int, int, const void *, socklen_t)", (10, 0), (2, 0)),
    FnEntry("getsockopt", "int (*)(int, int, int, void *, socklen_t *)", (10, 0), (2, 0)),
    FnEntry("bind", "int (*)(int, const struct sockaddr *, socklen_t)", (10, 0), (2, 0)),
    FnEntry("listen", "int (*)(int, int)", (10, 0), (2, 0)),
    FnEntry("accept", "int (*)(int, struct sockaddr *, socklen_t *)", (10, 0), (2, 0)),
    FnEntry("connect", "int (*)(int, const struct sockaddr *, socklen_t)", (10, 0), (2, 0)),
    FnEntry("recv", "ssize_t (*)(int, void *, size_t, int)", (10, 0), (2, 0)),
    FnEntry("send", "ssize_t (*)(int, const void *, size_t, int)", (10, 0), (2, 0)),
    FnEntry(
        "recvfrom",
        "ssize_t (*)(int, void *, size_t, int, struct sockaddr *, socklen_t *)",
        (10, 0),
        (2, 0),
    ),
    FnEntry(
        "sendto",
        "ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t)",
        (10, 0),
        (2, 0),
    ),
    FnEntry("shutdown", "int (*)(int, int)", (10, 0), (2, 0)),
    FnEntry("getsockname", "int (*)(int, struct sockaddr *, socklen_t *)", (10, 0), (2, 0)),
    FnEntry("getpeername", "int (*)(int, struct sockaddr *, socklen_t *)", (10, 0), (2, 0)),
    FnEntry("getpid", "pid_t (*)(void)", (10, 0), (2, 0)),
    FnEntry("getppid", "pid_t (*)(void)", (10, 0), (2, 0)),
    FnEntry("kill", "int (*)(pid_t, int)", (10, 0), (2, 0), macos_only=True),
    FnEntry("waitpid", "pid_t (*)(pid_t, int *, int)", (10, 0), (2, 0), macos_only=True),
    FnEntry(
        "posix_spawn",
        (
            "int (*)(pid_t *, const char *, const posix_spawn_file_actions_t *, "
            "const posix_spawnattr_t *, char *const[], char *const[])"
        ),
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawn_file_actions_init",
        "int (*)(posix_spawn_file_actions_t *)",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawn_file_actions_destroy",
        "int (*)(posix_spawn_file_actions_t *)",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawn_file_actions_adddup2",
        "int (*)(posix_spawn_file_actions_t *, int, int)",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawn_file_actions_addinherit_np",
        "int (*)(posix_spawn_file_actions_t *, int)",
        (10, 7),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawn_file_actions_addfchdir_np",
        "int (*)(posix_spawn_file_actions_t *, int)",
        (10, 15),
        (13, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawnattr_init", "int (*)(posix_spawnattr_t *)", (10, 5), (2, 0), macos_only=True
    ),
    FnEntry(
        "posix_spawnattr_destroy", "int (*)(posix_spawnattr_t *)", (10, 5), (2, 0), macos_only=True
    ),
    FnEntry(
        "posix_spawnattr_setflags",
        "int (*)(posix_spawnattr_t *, short)",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawnattr_setsigmask",
        "int (*)(posix_spawnattr_t *, const sigset_t *)",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "posix_spawnattr_setsigdefault",
        "int (*)(posix_spawnattr_t *, const sigset_t *)",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "sigaction",
        "int (*)(int, const struct sigaction *, struct sigaction *)",
        (10, 0),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "proc_pidinfo",
        "int (*)(int, int, uint64_t, void *, int)",
        (10, 5),
        (2, 0),
        macos_only=True,
    ),
    FnEntry(
        "DNSServiceGetAddrInfo",
        (
            "DNSServiceErrorType (*)(DNSServiceRef *, DNSServiceFlags, uint32_t, "
            "DNSServiceProtocol, const char *, DNSServiceGetAddrInfoReply, void *)"
        ),
        (10, 6),
        (4, 0),
    ),
    FnEntry("DNSServiceRefSockFD", "int (*)(DNSServiceRef)", (10, 3), (2, 0)),
    FnEntry("DNSServiceProcessResult", "DNSServiceErrorType (*)(DNSServiceRef)", (10, 3), (2, 0)),
    FnEntry("DNSServiceRefDeallocate", "void (*)(DNSServiceRef)", (10, 3), (2, 0)),
    FnEntry("__error", "int *(*)(void)", (10, 0), (2, 0)),
)


def _check_availability_floor() -> None:
    for entry in CONST_MANIFEST:
        if entry.macos_min > MAX_MACOS or (not entry.macos_only and entry.ios_min > MAX_IOS):
            raise ScriptError(
                f"const {entry.name} exceeds availability floor "
                f"(macOS {entry.macos_min} > {MAX_MACOS} or iOS {entry.ios_min} > {MAX_IOS})"
            )
    for entry in STRUCT_MANIFEST:
        if entry.macos_min > MAX_MACOS or (not entry.macos_only and entry.ios_min > MAX_IOS):
            raise ScriptError(f"struct {entry.rust_name} exceeds availability floor")
    for entry in FN_MANIFEST:
        if (not entry.ios_only and entry.macos_min > MAX_MACOS) or (
            not entry.macos_only and entry.ios_min > MAX_IOS
        ):
            raise ScriptError(f"fn {entry.name} exceeds availability floor")


def _check_manifest_coverage_and_floor() -> None:
    _check_availability_floor()
    text = FFI_RS.read_text(encoding="utf-8")

    # Completeness against `ffi.rs`: every `pub(super) const`, `struct`, `fn` must be tracked.
    declared_consts = set(
        re.findall(r"^\s*pub\(super\)\s+const\s+([A-Z0-9_]+)\s*:", text, re.MULTILINE)
    )
    missing_consts = declared_consts - ({c.name for c in CONST_MANIFEST} | POINTER_CONSTS)
    if missing_consts:
        raise ScriptError(f"Darwin FFI constants missing from manifest: {sorted(missing_consts)}")

    declared_structs = set(
        re.findall(
            r"^\s*pub(?:\(super\))?\s+(?:struct|type)\s+([A-Za-z0-9_]+)",
            text,
            re.MULTILINE,
        )
    )
    missing_structs = declared_structs - {s.rust_name for s in STRUCT_MANIFEST}
    if missing_structs:
        raise ScriptError(
            f"Darwin FFI structs/types missing from manifest: {sorted(missing_structs)}"
        )

    extern_match = re.search(r'unsafe\s+extern\s+"C"\s*\{(.*?)\n\}', text, re.DOTALL)
    if extern_match is None:
        raise ScriptError(f'failed to locate extern "C" block in {FFI_RS}')
    extern_body = extern_match.group(1)
    declared_fns = set(
        re.findall(r"^\s*pub\(super\)\s+fn\s+([A-Za-z0-9_]+)\s*\(", extern_body, re.MULTILINE)
    )
    missing_fns = declared_fns - {f.name for f in FN_MANIFEST}
    if missing_fns:
        raise ScriptError(f"Darwin extern fns missing from manifest: {sorted(missing_fns)}")

    # Verify variadic declarations in `ffi.rs` (`openat`, `fcntl`) end with `...`.
    for var_fn in ("openat", "fcntl"):
        m = re.search(rf"pub\(super\)\s+fn\s+{var_fn}\s*\(([^)]*)\)", extern_body)
        if m is None or "..." not in m.group(1):
            raise ScriptError(
                f"Darwin extern fn `{var_fn}` in {FFI_RS} must be declared variadic (`...`)"
            )


def _generate_c_probe() -> str:
    lines: list[str] = [
        "#define _DARWIN_C_SOURCE 1",
        "#include <dns_sd.h>",
        "#include <errno.h>",
        "#include <fcntl.h>",
        "#include <libproc.h>",
        "#include <netinet/in.h>",
        "#include <netinet/tcp.h>",
        "#include <os/os_sync_wait_on_address.h>",
        "#include <pthread.h>",
        "#include <pthread/qos.h>",
        "#include <sched.h>",
        "#include <signal.h>",
        "#include <spawn.h>",
        "#include <stdalign.h>",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <sys/event.h>",
        "#include <sys/mman.h>",
        "#if __has_include(<sys/random.h>)",
        "#include <sys/random.h>",
        "#endif",
        "#include <sys/resource.h>",
        "#include <sys/socket.h>",
        "#include <sys/stat.h>",
        "#include <sys/sysctl.h>",
        "#include <sys/uio.h>",
        "#include <sys/wait.h>",
        "#include <time.h>",
        "#include <unistd.h>",
        "",
        "int main(void) {",
        "    if ((uintptr_t)MAP_FAILED != ~(uintptr_t)0) return 99;",
    ]

    # Prototype type-checking (enforces exact return/parameter types including variadic `...`).
    for idx, fn in enumerate(FN_MANIFEST):
        if fn.ios_only:
            continue
        decl = fn.c_fnptr.replace("(*)", f"(*_carbyne_chk_{idx})", 1)
        lines.append(f"    {{ {decl} = &{fn.name}; (void)_carbyne_chk_{idx}; }}")

    lines.extend(
        f'    printf("const:{c.name}=%lld\\n", (long long)({c.c_expr}));' for c in CONST_MANIFEST
    )

    for s in STRUCT_MANIFEST:
        key_base = s.c_type.removeprefix("struct ")
        lines.append(f'    printf("size:{key_base}=%zu\\n", sizeof({s.c_type}));')
        lines.append(f'    printf("align:{key_base}=%zu\\n", _Alignof({s.c_type}));')
        lines.extend(
            f'    printf("offset:{key_base}.{fld}=%zu\\n", offsetof({s.c_type}, {fld}));'
            for fld in s.fields
        )

    lines.extend(
        [
            "    {",
            '        int dfd = openat(AT_FDCWD, "/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);',
            "        if (dfd < 0) return 98;",
            '        int pfd = openat(dfd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);',
            "        if (pfd < 0) { close(dfd); return 96; }",
            "        close(pfd);",
            '        int efd = openat(dfd, "..", O_RDONLY | O_RESOLVE_BENEATH | O_CLOEXEC);',
            "        int err = errno;",
            "        close(dfd);",
            "        if (efd >= 0) { close(efd); return 97; }",
            '        printf("live:beneath_escape_errno=%d\\n", err);',
            "#ifdef ENOTCAPABLE",
            '        printf("const:ENOTCAPABLE=%d\\n", (int)ENOTCAPABLE);',
            "#endif",
            "    }",
            "    return 0;",
            "}",
        ]
    )
    return "\n".join(lines) + "\n"


def _append_ios_const_asserts(lines: list[str], r_kv: dict[str, str]) -> int:
    const_count = 0
    for c in CONST_MANIFEST:
        if c.macos_only:
            continue
        expected = r_kv.get(f"const:{c.name}")
        if expected is None:
            raise ScriptError(f"missing Rust ABI value for const:{c.name}")
        lines.append(
            f"    _Static_assert((int64_t)({c.c_expr}) == (int64_t)({expected}LL), "
            f'"const:{c.name}");'
        )
        const_count += 1

    enotcapable_val = r_kv.get("const:ENOTCAPABLE", "107")
    enotcapable_assert = (
        f"    _Static_assert((int64_t)ENOTCAPABLE == (int64_t)({enotcapable_val}LL), "
        '"const:ENOTCAPABLE");'
    )
    lines.extend(["#ifdef ENOTCAPABLE", enotcapable_assert, "#endif"])
    return const_count


def _append_ios_struct_asserts(lines: list[str], r_kv: dict[str, str]) -> int:
    struct_count = 0
    for s in STRUCT_MANIFEST:
        if s.macos_only:
            continue
        key_base = s.c_type.removeprefix("struct ")
        exp_size = r_kv.get(f"size:{key_base}")
        exp_align = r_kv.get(f"align:{key_base}")
        if exp_size is None or exp_align is None:
            raise ScriptError(f"missing Rust ABI layout for {key_base}")
        lines.append(
            f'    _Static_assert(sizeof({s.c_type}) == (size_t){exp_size}, "size:{key_base}");'
        )
        lines.append(
            f'    _Static_assert(_Alignof({s.c_type}) == (size_t){exp_align}, "align:{key_base}");'
        )
        for fld in s.fields:
            exp_off = r_kv.get(f"offset:{key_base}.{fld}")
            if exp_off is None:
                raise ScriptError(f"missing Rust ABI offset for {key_base}.{fld}")
            lines.append(
                f"    _Static_assert(offsetof({s.c_type}, {fld}) == (size_t){exp_off}, "
                f'"offset:{key_base}.{fld}");'
            )
        struct_count += 1
    return struct_count


def _generate_ios_static_probe(r_kv: dict[str, str]) -> tuple[str, int, int, int]:
    """Generate a compile-time C11 `_Static_assert` + prototype probe for iOS SDKs."""
    lines: list[str] = [
        "#define _DARWIN_C_SOURCE 1",
        "#include <CommonCrypto/CommonRandom.h>",
        "#include <dns_sd.h>",
        "#include <errno.h>",
        "#include <fcntl.h>",
        "#include <netinet/in.h>",
        "#include <netinet/tcp.h>",
        "#include <os/os_sync_wait_on_address.h>",
        "#include <os/proc.h>",
        "#include <pthread.h>",
        "#include <pthread/qos.h>",
        "#include <sched.h>",
        "#include <stdalign.h>",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <sys/event.h>",
        "#include <sys/mman.h>",
        "#if __has_include(<sys/random.h>)",
        "#include <sys/random.h>",
        "#endif",
        "#include <sys/resource.h>",
        "#include <sys/socket.h>",
        "#include <sys/stat.h>",
        "#include <sys/sysctl.h>",
        "#include <sys/uio.h>",
        "#include <time.h>",
        "#include <unistd.h>",
        "",
        "void carbyne_ios_abi_probe(void) {",
        "    if ((uintptr_t)MAP_FAILED != ~(uintptr_t)0) abort();",
    ]

    fn_count = 0
    for idx, fn in enumerate(FN_MANIFEST):
        if fn.macos_only:
            continue
        decl = fn.c_fnptr.replace("(*)", f"(*_carbyne_chk_{idx})", 1)
        lines.append(f"    {{ {decl} = &{fn.name}; (void)_carbyne_chk_{idx}; }}")
        fn_count += 1

    const_count = _append_ios_const_asserts(lines, r_kv)
    struct_count = _append_ios_struct_asserts(lines, r_kv)
    lines.append("}")
    return "\n".join(lines) + "\n", const_count, struct_count, fn_count


def _parse_kv(output: str, label: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if "=" not in line:
            raise ScriptError(f"malformed {label} output line: {line!r}")
        k, v = line.split("=", 1)
        result[k] = v
    return result


def _run_rust_abi_probe(cargo: str) -> dict[str, str]:
    rust_res = subprocess.run(
        [
            cargo,
            "run",
            "--quiet",
            "-p",
            "carbyne-sys",
            "--example",
            "darwin_abi_probe",
            "--target",
            "aarch64-apple-darwin",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if rust_res.returncode != 0:
        raise ScriptError(
            f"darwin_abi_probe failed (exit={rust_res.returncode}):\n{rust_res.stderr}"
        )
    r_kv = _parse_kv(rust_res.stdout, "Rust ABI probe")
    if r_kv.pop("live:verify_beneath_confinement", None) != "ok":
        raise ScriptError("live XNU O_RESOLVE_BENEATH -> ENOTCAPABLE check did not report ok")
    return r_kv


def _xcode_env() -> dict[str, str]:
    env = os.environ.copy()
    dev_dir = env.get("DEVELOPER_DIR", "")
    if not dev_dir or dev_dir.startswith("/nix/store/"):
        env["DEVELOPER_DIR"] = DEFAULT_XCODE_DEV_DIR
    env.pop("SDKROOT", None)
    return env


def _verify_ios_sdk(sdk: str, r_kv: dict[str, str]) -> None:
    env = _xcode_env()
    xcrun = "/usr/bin/xcrun"
    sdk_path = run_cmd([xcrun, "--sdk", sdk, "--show-sdk-path"], env=env).stdout.strip()
    sdk_build = run_cmd([xcrun, "--sdk", sdk, "--show-sdk-build-version"], env=env).stdout.strip()
    clang = run_cmd([xcrun, "--sdk", sdk, "--find", "clang"], env=env).stdout.strip()
    target_triple = "arm64-apple-ios18.4" if sdk == "iphoneos" else "arm64-apple-ios18.4-simulator"

    c_code, const_count, struct_count, fn_count = _generate_ios_static_probe(r_kv)
    with tempfile.TemporaryDirectory(prefix=f"carbyne-{sdk}-abi-") as tmp:
        c_src = Path(tmp) / "ios_abi_check.c"
        c_obj = Path(tmp) / "ios_abi_check.o"
        c_src.write_text(c_code, encoding="utf-8")
        run_cmd(
            [
                clang,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wunguarded-availability-new",
                "-target",
                target_triple,
                "-isysroot",
                sdk_path,
                "-c",
                str(c_src),
                "-o",
                str(c_obj),
            ],
            env=env,
        )

    print(
        f"verify_darwin_abi ({sdk} build {sdk_build}) ok "
        f"({const_count} consts, {struct_count} types, {fn_count} prototypes incl. variadics "
        f"+ os_proc_available_memory, minos 18.4 verified)"
    )


def _verify_macos_sdk(clang: str, r_kv: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="carbyne-darwin-abi-") as tmp:
        c_src = Path(tmp) / "abi_check.c"
        c_bin = Path(tmp) / "abi_check"
        c_src.write_text(_generate_c_probe(), encoding="utf-8")

        run_cmd(
            [
                clang,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wunguarded-availability-new",
                "-mmacosx-version-min=15.4",
                str(c_src),
                "-o",
                str(c_bin),
            ]
        )
        c_out = run_cmd([str(c_bin)]).stdout

    c_kv = _parse_kv(c_out, "C SDK probe")
    beneath_errno = c_kv.pop("live:beneath_escape_errno", None)
    if beneath_errno not in {"13", "107"}:
        raise ScriptError(
            f"unexpected live XNU O_RESOLVE_BENEATH escape errno={beneath_errno!r} "
            "(expected 13=EACCES on macOS 15.4-15.8 or 107=ENOTCAPABLE on macOS 26+)"
        )

    r_cmp = dict(r_kv)
    # macOS 15.x SDKs stop at ELAST=106; verify Rust still classifies ENOTCAPABLE=107.
    if "const:ENOTCAPABLE" not in c_kv and r_cmp.pop("const:ENOTCAPABLE", None) != "107":
        raise ScriptError("Rust ABI probe missing expected const:ENOTCAPABLE=107")

    c_keys = set(c_kv.keys())
    r_keys = set(r_cmp.keys())
    if c_keys != r_keys:
        raise ScriptError(
            f"ABI probe key mismatch: only_in_c={sorted(c_keys - r_keys)} "
            f"only_in_rust={sorted(r_keys - c_keys)}"
        )

    mismatches = [
        f"{k}: sdk={c_kv[k]} rust={r_cmp[k]}" for k in sorted(c_keys) if c_kv[k] != r_cmp[k]
    ]
    if mismatches:
        raise ScriptError("Darwin ABI mismatches:\n  " + "\n  ".join(mismatches))

    macos_fns = sum(1 for f in FN_MANIFEST if not f.ios_only)
    print(
        f"verify_darwin_abi ok ({len(CONST_MANIFEST)} consts, {len(STRUCT_MANIFEST)} types, "
        f"{macos_fns} prototypes incl. variadics, minos 15.4, "
        f"live O_RESOLVE_BENEATH escape errno={beneath_errno} verified)"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Darwin FFI ABI constants, layouts, prototypes, and availability floor."
    )
    parser.add_argument(
        "--sdk",
        choices=("macosx", "iphoneos", "iphonesimulator", "all-ios"),
        default="macosx",
        help="Apple SDK to verify against (default: macosx).",
    )
    args = parser.parse_args(argv)

    _check_manifest_coverage_and_floor()

    if platform.system() != "Darwin":
        print(
            f"verify_darwin_abi ok (manifest + floor checked: "
            f"{len(CONST_MANIFEST)} consts, {len(STRUCT_MANIFEST)} types, {len(FN_MANIFEST)} fns; "
            f"SDK compilation skipped on {platform.system()})"
        )
        return 0

    cargo = require_tool("cargo")
    r_kv = _run_rust_abi_probe(cargo)

    if args.sdk == "macosx":
        _verify_macos_sdk(require_tool("clang"), r_kv)
    elif args.sdk == "all-ios":
        _verify_ios_sdk("iphoneos", r_kv)
        _verify_ios_sdk("iphonesimulator", r_kv)
    else:
        _verify_ios_sdk(args.sdk, r_kv)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except ScriptError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
