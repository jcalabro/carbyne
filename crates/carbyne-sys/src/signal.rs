//! Portable signal enum, bitset, and delivery info independent of OS signal numbering.

use core::fmt;

/// Portable POSIX signal identifier.
///
/// OS-specific signal numbers (which differ between Linux and Darwin for `Bus`, `Chld`,
/// `Cont`, `Stop`, `Tstp`, `Urg`, `Io`, `Sys`, `Usr1`, `Usr2`) stay private to `imp::*`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Signal {
    Hup = 0,
    Int = 1,
    Quit = 2,
    Ill = 3,
    Trap = 4,
    Abrt = 5,
    Bus = 6,
    Fpe = 7,
    Kill = 8,
    Usr1 = 9,
    Segv = 10,
    Usr2 = 11,
    Pipe = 12,
    Alrm = 13,
    Term = 14,
    Chld = 15,
    Cont = 16,
    Stop = 17,
    Tstp = 18,
    Ttin = 19,
    Ttou = 20,
    Urg = 21,
    Xcpu = 22,
    Xfsz = 23,
    Vtalrm = 24,
    Prof = 25,
    Winch = 26,
    Io = 27,
    Sys = 28,
}

impl Signal {
    pub const SIGHUP: Self = Self::Hup;
    pub const SIGINT: Self = Self::Int;
    pub const SIGQUIT: Self = Self::Quit;
    pub const SIGILL: Self = Self::Ill;
    pub const SIGTRAP: Self = Self::Trap;
    pub const SIGABRT: Self = Self::Abrt;
    pub const SIGBUS: Self = Self::Bus;
    pub const SIGFPE: Self = Self::Fpe;
    pub const SIGKILL: Self = Self::Kill;
    pub const SIGUSR1: Self = Self::Usr1;
    pub const SIGSEGV: Self = Self::Segv;
    pub const SIGUSR2: Self = Self::Usr2;
    pub const SIGPIPE: Self = Self::Pipe;
    pub const SIGALRM: Self = Self::Alrm;
    pub const SIGTERM: Self = Self::Term;
    pub const SIGCHLD: Self = Self::Chld;
    pub const SIGCONT: Self = Self::Cont;
    pub const SIGSTOP: Self = Self::Stop;
    pub const SIGTSTP: Self = Self::Tstp;
    pub const SIGTTIN: Self = Self::Ttin;
    pub const SIGTTOU: Self = Self::Ttou;
    pub const SIGURG: Self = Self::Urg;
    pub const SIGXCPU: Self = Self::Xcpu;
    pub const SIGXFSZ: Self = Self::Xfsz;
    pub const SIGVTALRM: Self = Self::Vtalrm;
    pub const SIGPROF: Self = Self::Prof;
    pub const SIGWINCH: Self = Self::Winch;
    pub const SIGIO: Self = Self::Io;
    pub const SIGSYS: Self = Self::Sys;

    /// Ordered slice of every portable [`Signal`] variant.
    pub const ALL: &'static [Self] = &[
        Self::Hup,
        Self::Int,
        Self::Quit,
        Self::Ill,
        Self::Trap,
        Self::Abrt,
        Self::Bus,
        Self::Fpe,
        Self::Kill,
        Self::Usr1,
        Self::Segv,
        Self::Usr2,
        Self::Pipe,
        Self::Alrm,
        Self::Term,
        Self::Chld,
        Self::Cont,
        Self::Stop,
        Self::Tstp,
        Self::Ttin,
        Self::Ttou,
        Self::Urg,
        Self::Xcpu,
        Self::Xfsz,
        Self::Vtalrm,
        Self::Prof,
        Self::Winch,
        Self::Io,
        Self::Sys,
    ];

    /// Stable portable index (`0..29`) used for deterministic simulator encoding and [`SignalSet`].
    #[must_use]
    #[inline]
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// Reconstructs a [`Signal`] from its portable [`Signal::index`].
    #[must_use]
    #[inline]
    pub const fn from_index(idx: u8) -> Option<Self> {
        match idx {
            0 => Some(Self::Hup),
            1 => Some(Self::Int),
            2 => Some(Self::Quit),
            3 => Some(Self::Ill),
            4 => Some(Self::Trap),
            5 => Some(Self::Abrt),
            6 => Some(Self::Bus),
            7 => Some(Self::Fpe),
            8 => Some(Self::Kill),
            9 => Some(Self::Usr1),
            10 => Some(Self::Segv),
            11 => Some(Self::Usr2),
            12 => Some(Self::Pipe),
            13 => Some(Self::Alrm),
            14 => Some(Self::Term),
            15 => Some(Self::Chld),
            16 => Some(Self::Cont),
            17 => Some(Self::Stop),
            18 => Some(Self::Tstp),
            19 => Some(Self::Ttin),
            20 => Some(Self::Ttou),
            21 => Some(Self::Urg),
            22 => Some(Self::Xcpu),
            23 => Some(Self::Xfsz),
            24 => Some(Self::Vtalrm),
            25 => Some(Self::Prof),
            26 => Some(Self::Winch),
            27 => Some(Self::Io),
            28 => Some(Self::Sys),
            _ => None,
        }
    }

    /// Returns `true` if watching this signal asynchronously is valid (excludes `SIGKILL`,
    /// `SIGSTOP`, and synchronous hardware fault/trap signals).
    #[must_use]
    #[inline]
    pub const fn is_maskable_async(self) -> bool {
        !matches!(
            self,
            Self::Ill
                | Self::Trap
                | Self::Abrt
                | Self::Bus
                | Self::Fpe
                | Self::Kill
                | Self::Segv
                | Self::Stop
                | Self::Sys
        )
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hup => "SIGHUP",
            Self::Int => "SIGINT",
            Self::Quit => "SIGQUIT",
            Self::Ill => "SIGILL",
            Self::Trap => "SIGTRAP",
            Self::Abrt => "SIGABRT",
            Self::Bus => "SIGBUS",
            Self::Fpe => "SIGFPE",
            Self::Kill => "SIGKILL",
            Self::Usr1 => "SIGUSR1",
            Self::Segv => "SIGSEGV",
            Self::Usr2 => "SIGUSR2",
            Self::Pipe => "SIGPIPE",
            Self::Alrm => "SIGALRM",
            Self::Term => "SIGTERM",
            Self::Chld => "SIGCHLD",
            Self::Cont => "SIGCONT",
            Self::Stop => "SIGSTOP",
            Self::Tstp => "SIGTSTP",
            Self::Ttin => "SIGTTIN",
            Self::Ttou => "SIGTTOU",
            Self::Urg => "SIGURG",
            Self::Xcpu => "SIGXCPU",
            Self::Xfsz => "SIGXFSZ",
            Self::Vtalrm => "SIGVTALRM",
            Self::Prof => "SIGPROF",
            Self::Winch => "SIGWINCH",
            Self::Io => "SIGIO",
            Self::Sys => "SIGSYS",
        }
    }

    /// Maps a [`Signal`] to its Linux signal number.
    #[must_use]
    #[inline]
    pub(crate) const fn to_linux_signo(self) -> u32 {
        match self {
            Self::Hup => 1,
            Self::Int => 2,
            Self::Quit => 3,
            Self::Ill => 4,
            Self::Trap => 5,
            Self::Abrt => 6,
            Self::Bus => 7,
            Self::Fpe => 8,
            Self::Kill => 9,
            Self::Usr1 => 10,
            Self::Segv => 11,
            Self::Usr2 => 12,
            Self::Pipe => 13,
            Self::Alrm => 14,
            Self::Term => 15,
            Self::Chld => 17,
            Self::Cont => 18,
            Self::Stop => 19,
            Self::Tstp => 20,
            Self::Ttin => 21,
            Self::Ttou => 22,
            Self::Urg => 23,
            Self::Xcpu => 24,
            Self::Xfsz => 25,
            Self::Vtalrm => 26,
            Self::Prof => 27,
            Self::Winch => 28,
            Self::Io => 29,
            Self::Sys => 31,
        }
    }

    /// Maps a Linux signal number to a portable [`Signal`].
    #[must_use]
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn from_linux_signo(signo: u32) -> Option<Self> {
        match signo {
            1 => Some(Self::Hup),
            2 => Some(Self::Int),
            3 => Some(Self::Quit),
            4 => Some(Self::Ill),
            5 => Some(Self::Trap),
            6 => Some(Self::Abrt),
            7 => Some(Self::Bus),
            8 => Some(Self::Fpe),
            9 => Some(Self::Kill),
            10 => Some(Self::Usr1),
            11 => Some(Self::Segv),
            12 => Some(Self::Usr2),
            13 => Some(Self::Pipe),
            14 => Some(Self::Alrm),
            15 => Some(Self::Term),
            17 => Some(Self::Chld),
            18 => Some(Self::Cont),
            19 => Some(Self::Stop),
            20 => Some(Self::Tstp),
            21 => Some(Self::Ttin),
            22 => Some(Self::Ttou),
            23 => Some(Self::Urg),
            24 => Some(Self::Xcpu),
            25 => Some(Self::Xfsz),
            26 => Some(Self::Vtalrm),
            27 => Some(Self::Prof),
            28 => Some(Self::Winch),
            29 => Some(Self::Io),
            31 => Some(Self::Sys),
            _ => None,
        }
    }

    /// Maps a [`Signal`] to its Darwin signal number.
    #[must_use]
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn to_darwin_signo(self) -> i32 {
        match self {
            Self::Hup => 1,
            Self::Int => 2,
            Self::Quit => 3,
            Self::Ill => 4,
            Self::Trap => 5,
            Self::Abrt => 6,
            Self::Fpe => 8,
            Self::Kill => 9,
            Self::Bus => 10,
            Self::Segv => 11,
            Self::Sys => 12,
            Self::Pipe => 13,
            Self::Alrm => 14,
            Self::Term => 15,
            Self::Urg => 16,
            Self::Stop => 17,
            Self::Tstp => 18,
            Self::Cont => 19,
            Self::Chld => 20,
            Self::Ttin => 21,
            Self::Ttou => 22,
            Self::Io => 23,
            Self::Xcpu => 24,
            Self::Xfsz => 25,
            Self::Vtalrm => 26,
            Self::Prof => 27,
            Self::Winch => 28,
            Self::Usr1 => 30,
            Self::Usr2 => 31,
        }
    }

    /// Maps a Darwin signal number to a portable [`Signal`].
    #[must_use]
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn from_darwin_signo(signo: i32) -> Option<Self> {
        match signo {
            1 => Some(Self::Hup),
            2 => Some(Self::Int),
            3 => Some(Self::Quit),
            4 => Some(Self::Ill),
            5 => Some(Self::Trap),
            6 => Some(Self::Abrt),
            8 => Some(Self::Fpe),
            9 => Some(Self::Kill),
            10 => Some(Self::Bus),
            11 => Some(Self::Segv),
            12 => Some(Self::Sys),
            13 => Some(Self::Pipe),
            14 => Some(Self::Alrm),
            15 => Some(Self::Term),
            16 => Some(Self::Urg),
            17 => Some(Self::Stop),
            18 => Some(Self::Tstp),
            19 => Some(Self::Cont),
            20 => Some(Self::Chld),
            21 => Some(Self::Ttin),
            22 => Some(Self::Ttou),
            23 => Some(Self::Io),
            24 => Some(Self::Xcpu),
            25 => Some(Self::Xfsz),
            26 => Some(Self::Vtalrm),
            27 => Some(Self::Prof),
            28 => Some(Self::Winch),
            30 => Some(Self::Usr1),
            31 => Some(Self::Usr2),
            _ => None,
        }
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Portable set of [`Signal`] values independent of platform signal numbering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SignalSet {
    bits: u64,
}

impl SignalSet {
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    /// Set containing all maskable asynchronous signals (excluding `SIGKILL`, `SIGSTOP`,
    /// and synchronous hardware fault signals).
    #[must_use]
    pub const fn all_async() -> Self {
        let mut set = Self::empty();
        let mut rem = Signal::ALL;
        while let Some((&sig, tail)) = rem.split_first() {
            if sig.is_maskable_async() {
                set.bits |= 1u64 << (sig as u8);
            }

            rem = tail;
        }

        set
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, sig: Signal) -> bool {
        (self.bits & (1u64 << (sig as u8))) != 0
    }

    #[must_use]
    #[inline]
    pub const fn with(mut self, sig: Signal) -> Self {
        self.bits |= 1u64 << (sig as u8);
        self
    }

    #[inline]
    pub const fn insert(&mut self, sig: Signal) {
        self.bits |= 1u64 << (sig as u8);
    }

    #[inline]
    pub const fn remove(&mut self, sig: Signal) {
        self.bits &= !(1u64 << (sig as u8));
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.bits == 0
    }

    #[must_use]
    #[inline]
    pub const fn len(self) -> u32 {
        self.bits.count_ones()
    }

    /// Converts this portable set into a Linux 64-bit `kernel_sigset_t` bitmask.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) const fn to_linux_bits(self) -> u64 {
        let mut linux_bits = 0u64;
        let mut rem = Signal::ALL;
        while let Some((&sig, tail)) = rem.split_first() {
            if self.contains(sig) {
                let signo = sig.to_linux_signo();
                if signo >= 1 && signo <= 64 {
                    linux_bits |= 1u64 << (signo - 1);
                }
            }

            rem = tail;
        }

        linux_bits
    }
}

/// Portable delivered signal notification.
///
/// Darwin's `EVFILT_SIGNAL` reports only the signal identity, so Linux-specific sender
/// metadata (`pid`, `uid`, `code`) lives in `carbyne_sys::os::linux::LinuxSignalInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignalInfo {
    pub signal: Signal,
}

/// Fixed wire size (`128` bytes) for buffered async signal records (matching Linux
/// `signalfd_siginfo` so `SignalCap::recv_batch` shares one buffer cadence across OS & `SimEngine`).
pub const SIGNAL_WIRE_BYTES: usize = 128;

const PORTABLE_SIGNAL_MAGIC: [u8; 4] = *b"CSIG";

impl SignalInfo {
    #[must_use]
    #[inline]
    pub const fn new(signal: Signal) -> Self {
        Self { signal }
    }

    #[must_use]
    #[inline]
    pub const fn signal(self) -> Signal {
        self.signal
    }

    /// Encodes this portable [`SignalInfo`] into a 128-byte wire record tagged with `CSIG`.
    #[must_use]
    pub const fn encode_wire(self) -> [u8; SIGNAL_WIRE_BYTES] {
        let mut buf = [0u8; SIGNAL_WIRE_BYTES];
        buf[0] = self.signal.index();
        buf[124] = PORTABLE_SIGNAL_MAGIC[0];
        buf[125] = PORTABLE_SIGNAL_MAGIC[1];
        buf[126] = PORTABLE_SIGNAL_MAGIC[2];
        buf[127] = PORTABLE_SIGNAL_MAGIC[3];
        buf
    }

    /// Decodes a 128-byte wire record produced by [`Self::encode_wire`].
    #[must_use]
    pub const fn decode_wire(raw: &[u8; SIGNAL_WIRE_BYTES]) -> Option<Self> {
        if raw[124] == PORTABLE_SIGNAL_MAGIC[0]
            && raw[125] == PORTABLE_SIGNAL_MAGIC[1]
            && raw[126] == PORTABLE_SIGNAL_MAGIC[2]
            && raw[127] == PORTABLE_SIGNAL_MAGIC[3]
            && let Some(sig) = Signal::from_index(raw[0])
        {
            return Some(Self { signal: sig });
        }

        None
    }
}
