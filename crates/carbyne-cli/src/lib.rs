#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Zero-allocation command-line flag, subcommand, and struct parser over [`ProcessArgs`].
//!
//! Provides both a declarative clap-style struct/enum interface ([`cli_args!`], [`cli_commands!`],
//! [`cli_value!`]) backed by static `.rodata` [`CommandSpec`] tables and a low-level streaming
//! [`ArgParser`] over [`FlagSpec`] tables. Supports long flags (`--seed 0x1234`, `--seed=0x1234`),
//! short flags (`-s 0x1234`, `-s0x1234`), clustered short switches (`-qv`, `-vvv`), POSIX `--`,
//! positionals, flattened option groups, nested subcommands, deterministic `--help` rendering into
//! [`ByteBuf`], and strict non-panicking typed value parsers ([`FromCliValue`]).

use core::fmt::{self, Write as _};

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_rand::Seed;
use carbyne_sys::ProcessArgs;
use carbyne_time::Duration;

pub mod ansi;
pub mod config;
mod macros;
pub mod render;
pub mod schema;
pub mod semver;

pub use ansi::{AnsiColor, AnsiWriter, ColorMode, Style, strip_ansi, visible_display_width};
pub use config::{ConfigEntry, ConfigError, ConfigSource, LayeredConfig};
pub use render::{Align, BorderStyle, format_progress_bar, format_sparkline, render_table};
#[doc(hidden)]
pub use schema::__private;
pub use schema::{
    ArgSpec, CliArgs, CliSubcommand, CommandSpec, CounterSlot, FromCliValue, HelpPath, HelpRequest,
    OptionalSlot, ParseOutcome, PositionalSpec, RepeatSlot, SubcommandOutcome, SubcommandSpec,
    format_command_help, parse_command_iter, parse_process_args, parse_unit_subcommand,
};
pub use semver::{Comparator, ComparatorOp, SemVerError, Version, VersionReq};

/// Whether a [`FlagSpec`] takes no value or requires an explicit value argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueArity {
    /// Boolean switch (`--quiet`, `-q`); rejects `--quiet=foo`.
    None,

    /// Value-bearing option (`--seed <HEX>`, `--seed=<HEX>`, `-s <HEX>`, `-s<HEX>`).
    Required,
}

/// Static descriptor for one command-line option in a command's flag table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagSpec {
    /// Caller-chosen discriminant returned in [`CliItem::Flag::id`].
    pub id: u16,

    /// Optional single-byte ASCII short flag (e.g. `Some(b's')` for `-s`).
    pub short: Option<u8>,

    /// Long flag name without leading `--` (e.g. `"seed"` for `--seed`; empty for short-only).
    pub long: &'static str,

    /// Value requirement for this flag.
    pub arity: ValueArity,

    /// Placeholder shown in `--help` output when `arity == ValueArity::Required` (e.g. `"HEX"`).
    pub value_name: &'static str,

    /// Concise single-line description rendered in `--help`.
    pub help: &'static str,
}

impl FlagSpec {
    /// Defines a boolean switch flag (`ValueArity::None`).
    #[must_use]
    #[inline]
    pub const fn switch(
        id: u16,
        short: Option<u8>,
        long: &'static str,
        help: &'static str,
    ) -> Self {
        Self {
            id,
            short,
            long,
            arity: ValueArity::None,
            value_name: "",
            help,
        }
    }

    /// Defines an option requiring a value (`ValueArity::Required`).
    #[must_use]
    #[inline]
    pub const fn option(
        id: u16,
        short: Option<u8>,
        long: &'static str,
        value_name: &'static str,
        help: &'static str,
    ) -> Self {
        Self {
            id,
            short,
            long,
            arity: ValueArity::Required,
            value_name,
            help,
        }
    }
}

/// Parsed item yielded by [`ArgParser::next_item`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliItem<'a> {
    /// Matched a [`FlagSpec`] with `spec.id` and optional value bytes.
    Flag { id: u16, value: Option<&'a [u8]> },

    /// Positional non-flag argument (or any argument following `--`).
    Positional(&'a [u8]),
}

/// Explicit, zero-allocation CLI parse error carrying the offending token or flag name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliError<'a> {
    /// Unrecognized long option `--<flag>`.
    UnknownLongFlag(&'a [u8]),

    /// Unrecognized short option `-<ch>`.
    UnknownShortFlag(u8),

    /// Option required a value (`--<long>` or `-<short>`) at end of `argv`.
    MissingValue {
        long: &'static str,
        short: Option<u8>,
    },

    /// Boolean switch was given an `=value` suffix (`--quiet=1`).
    UnexpectedValue { long: &'static str, value: &'a [u8] },

    /// Invalid typed value for an option or positional argument.
    InvalidValue {
        flag: &'static str,
        value: &'a [u8],
        expected: &'static str,
    },

    /// Unexpected positional argument when a command accepts none or fewer positionals.
    UnexpectedPositional(&'a [u8]),

    /// A required option or positional argument was not provided.
    MissingRequired { name: &'static str },

    /// A repeatable option or positional exceeded its static [`InlineVec`](carbyne_collections::InlineVec) capacity.
    TooManyValues { name: &'static str, max: usize },

    /// Unrecognized subcommand name.
    UnknownSubcommand(&'a [u8]),

    /// Command requires a subcommand, but none was provided.
    MissingSubcommand,
}

impl fmt::Display for CliError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownLongFlag(raw) => {
                f.write_str("unknown option '--")?;
                write_lossy_ascii(f, raw)?;
                f.write_str("'")
            }
            Self::UnknownShortFlag(ch) => {
                f.write_str("unknown short option '-")?;
                write_lossy_ascii(f, &[ch])?;
                f.write_str("'")
            }
            Self::MissingValue { long, short } => {
                f.write_str("missing value for option '")?;
                if !long.is_empty() {
                    f.write_str("--")?;
                    f.write_str(long)?;
                } else if let Some(s) = short {
                    f.write_str("-")?;
                    write_lossy_ascii(f, &[s])?;
                }

                f.write_str("'")
            }
            Self::UnexpectedValue { long, value } => {
                f.write_str("flag '--")?;
                f.write_str(long)?;
                f.write_str("' takes no value (got '")?;
                write_lossy_ascii(f, value)?;
                f.write_str("')")
            }
            Self::InvalidValue {
                flag,
                value,
                expected,
            } => {
                f.write_str("invalid value '")?;
                write_lossy_ascii(f, value)?;
                if !flag.is_empty() {
                    f.write_str("' for '")?;
                    f.write_str(flag)?;
                }

                f.write_str("': expected ")?;
                f.write_str(expected)
            }
            Self::UnexpectedPositional(pos) => {
                f.write_str("unexpected positional argument '")?;
                write_lossy_ascii(f, pos)?;
                f.write_str("'")
            }
            Self::MissingRequired { name } => {
                f.write_str("missing required argument '")?;
                f.write_str(name)?;
                f.write_str("'")
            }
            Self::TooManyValues { name, max } => {
                write!(f, "too many values for '{name}' (maximum {max})")
            }
            Self::UnknownSubcommand(cmd) => {
                f.write_str("unknown subcommand '")?;
                write_lossy_ascii(f, cmd)?;
                f.write_str("'")
            }
            Self::MissingSubcommand => f.write_str("missing required subcommand"),
        }
    }
}

impl core::error::Error for CliError<'_> {}

/// Streaming zero-allocation iterator over `argv` driven by a static `&[FlagSpec]` table.
pub struct ArgParser<'s, 'a, I> {
    specs: &'s [FlagSpec],
    program_name: Option<&'a [u8]>,
    iter: I,
    cluster_rem: &'a [u8],
    passthrough_positionals: bool,
}

impl<I: fmt::Debug> fmt::Debug for ArgParser<'_, '_, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArgParser")
            .field("specs_len", &self.specs.len())
            .field("passthrough_positionals", &self.passthrough_positionals)
            .finish_non_exhaustive()
    }
}

impl<'s> ArgParser<'s, 'static, carbyne_sys::Args<'static>> {
    /// Creates an [`ArgParser`] directly from startup [`ProcessArgs`] (consuming `argv[0]` as
    /// [`Self::program_name`]).
    #[must_use]
    pub fn from_process_args(args: ProcessArgs, specs: &'s [FlagSpec]) -> Self {
        let mut iter = args.args();
        let program_name = iter.next();
        Self {
            specs,
            program_name,
            iter,
            cluster_rem: b"",
            passthrough_positionals: false,
        }
    }
}

impl<'s, 'a> ArgParser<'s, 'a, core::iter::Copied<core::slice::Iter<'a, &'a [u8]>>> {
    /// Creates an [`ArgParser`] from an explicit `argv` slice (including `argv[0]` program name).
    #[must_use]
    pub fn from_slice(argv: &'a [&'a [u8]], specs: &'s [FlagSpec]) -> Self {
        let mut iter = argv.iter().copied();
        let program_name = iter.next();
        Self {
            specs,
            program_name,
            iter,
            cluster_rem: b"",
            passthrough_positionals: false,
        }
    }
}

impl<'s, 'a, I> ArgParser<'s, 'a, I>
where
    I: Iterator<Item = &'a [u8]>,
{
    /// Constructs an [`ArgParser`] over an arbitrary argument iterator that does **not** include `argv[0]`.
    #[must_use]
    pub const fn from_args_iter(iter: I, specs: &'s [FlagSpec]) -> Self {
        Self {
            specs,
            program_name: None,
            iter,
            cluster_rem: b"",
            passthrough_positionals: false,
        }
    }

    /// Returns `argv[0]` when constructed from [`ProcessArgs`] or [`Self::from_slice`].
    #[must_use]
    #[inline]
    pub const fn program_name(&self) -> Option<&'a [u8]> {
        self.program_name
    }

    /// Advances the parser by one [`CliItem`], returning `None` when all arguments are consumed.
    pub fn next_item(&mut self) -> Option<Result<CliItem<'a>, CliError<'a>>> {
        if let Some((&ch, rest)) = self.cluster_rem.split_first() {
            self.cluster_rem = rest;
            return Some(self.parse_short_char(ch));
        }

        let arg = self.iter.next()?;
        if self.passthrough_positionals {
            return Some(Ok(CliItem::Positional(arg)));
        }

        if arg == b"--" {
            self.passthrough_positionals = true;
            return self.iter.next().map(|p| Ok(CliItem::Positional(p)));
        }

        if let Some(after_dd) = arg.strip_prefix(b"--") {
            return Some(self.parse_long_arg(after_dd));
        }

        if let Some(after_d) = arg.strip_prefix(b"-") {
            if let Some((&first_ch, rest)) = after_d.split_first() {
                self.cluster_rem = rest;
                return Some(self.parse_short_char(first_ch));
            }

            // Bare `"-"` is a standard UNIX positional argument (stdin/stdout sentinel).
            return Some(Ok(CliItem::Positional(arg)));
        }

        Some(Ok(CliItem::Positional(arg)))
    }

    fn parse_long_arg(&mut self, body: &'a [u8]) -> Result<CliItem<'a>, CliError<'a>> {
        let (name, inline_val) =
            body.iter()
                .position(|&b| b == b'=')
                .map_or((body, None), |eq_pos| {
                    (
                        body.get(..eq_pos).unwrap_or(b""),
                        Some(body.get(eq_pos + 1..).unwrap_or(b"")),
                    )
                });

        let Some(spec) = self
            .specs
            .iter()
            .find(|s| !s.long.is_empty() && s.long.as_bytes() == name)
        else {
            return Err(CliError::UnknownLongFlag(name));
        };

        match (spec.arity, inline_val) {
            (ValueArity::None, None) => Ok(CliItem::Flag {
                id: spec.id,
                value: None,
            }),
            (ValueArity::None, Some(v)) => Err(CliError::UnexpectedValue {
                long: spec.long,
                value: v,
            }),
            (ValueArity::Required, Some(v)) => Ok(CliItem::Flag {
                id: spec.id,
                value: Some(v),
            }),
            (ValueArity::Required, None) => {
                let val = self.iter.next().ok_or(CliError::MissingValue {
                    long: spec.long,
                    short: spec.short,
                })?;

                Ok(CliItem::Flag {
                    id: spec.id,
                    value: Some(val),
                })
            }
        }
    }

    fn parse_short_char(&mut self, ch: u8) -> Result<CliItem<'a>, CliError<'a>> {
        let Some(spec) = self.specs.iter().find(|s| s.short == Some(ch)) else {
            self.cluster_rem = b"";
            return Err(CliError::UnknownShortFlag(ch));
        };

        match spec.arity {
            ValueArity::None => Ok(CliItem::Flag {
                id: spec.id,
                value: None,
            }),
            ValueArity::Required => {
                if self.cluster_rem.is_empty() {
                    let val = self.iter.next().ok_or(CliError::MissingValue {
                        long: spec.long,
                        short: spec.short,
                    })?;

                    Ok(CliItem::Flag {
                        id: spec.id,
                        value: Some(val),
                    })
                } else {
                    let attached = self.cluster_rem;
                    let val = attached.strip_prefix(b"=").unwrap_or(attached);
                    self.cluster_rem = b"";

                    Ok(CliItem::Flag {
                        id: spec.id,
                        value: Some(val),
                    })
                }
            }
        }
    }
}

// ============================================================================
// Deterministic `--help` & Error Formatters into `ByteBuf`
// ============================================================================

/// Formats a deterministic, aligned `--help` reference for `specs` into `out`.
pub fn format_help(
    bin_name: &[u8],
    summary: &str,
    usage_args: &str,
    specs: &[FlagSpec],
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let _ = out.put_slice(b"Usage: ")?;
    let _ = out.put_slice(if bin_name.is_empty() {
        b"app"
    } else {
        bin_name
    })?;

    if !usage_args.is_empty() {
        out.put_u8(b' ')?;
        let _ = out.put_slice(usage_args.as_bytes())?;
    }

    out.put_u8(b'\n')?;

    if !summary.is_empty() {
        out.put_u8(b'\n')?;
        let _ = out.put_slice(summary.as_bytes())?;
        out.put_u8(b'\n')?;
    }

    if specs.is_empty() {
        return Ok(());
    }

    let _ = out.put_slice(b"\nOptions:\n")?;
    let mut max_col = 0usize;
    for s in specs {
        let col = spec_left_width(s);
        if col > max_col {
            max_col = col;
        }
    }

    let pad_target = max_col.saturating_add(2).min(40);

    for s in specs {
        let _ = out.put_slice(b"  ")?;
        let start_len = out.len();
        if let Some(sh) = s.short {
            out.put_u8(b'-')?;
            out.put_u8(sh)?;
            if !s.long.is_empty() {
                let _ = out.put_slice(b", ")?;
            }
        } else {
            let _ = out.put_slice(b"    ")?;
        }

        if !s.long.is_empty() {
            let _ = out.put_slice(b"--")?;
            let _ = out.put_slice(s.long.as_bytes())?;
        }

        if s.arity == ValueArity::Required {
            let _ = out.put_slice(b" <")?;
            let vname = if s.value_name.is_empty() {
                "VAL"
            } else {
                s.value_name
            };

            let _ = out.put_slice(vname.as_bytes())?;
            out.put_u8(b'>')?;
        }

        let written = out.len().saturating_sub(start_len);
        let spaces = pad_target.saturating_sub(written).max(2);
        for _ in 0..spaces {
            out.put_u8(b' ')?;
        }

        let _ = out.put_slice(s.help.as_bytes())?;
        out.put_u8(b'\n')?;
    }

    Ok(())
}

/// Formats `err` as a single human-readable diagnostic line into `out`.
pub fn format_error(err: CliError<'_>, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let _ = out.put_slice(b"error: ")?;
    write!(out, "{err}").map_err(|_| CapError)?;
    out.put_u8(b'\n')
}

const fn spec_left_width(s: &FlagSpec) -> usize {
    let mut w = 4usize; // "-x, " or "    "
    if !s.long.is_empty() {
        w = w.saturating_add(2).saturating_add(s.long.len());
    }

    if matches!(s.arity, ValueArity::Required) {
        let vn = if s.value_name.is_empty() {
            3
        } else {
            s.value_name.len()
        };

        w = w.saturating_add(3).saturating_add(vn);
    }

    w
}

fn write_lossy_ascii(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) {
            f.write_char(b as char)?;
        } else {
            write!(f, "\\x{b:02x}")?;
        }
    }

    Ok(())
}

// ============================================================================
// Zero-Allocation Typed Value Parsers
// ============================================================================

/// Parses a decimal or `0x`-prefixed hexadecimal `u64` (allowing `_` digit separators).
///
/// Delegates separator-free inputs directly to [`carbyne_text::parse_u64_ascii`] and
/// [`carbyne_text::parse_hex_u64_ascii`].
#[must_use]
pub fn parse_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }

    if let Some(hex) = bytes
        .strip_prefix(b"0x")
        .or_else(|| bytes.strip_prefix(b"0X"))
    {
        if !hex.contains(&b'_') {
            return carbyne_text::parse_hex_u64_ascii(hex).ok();
        }

        let mut val = 0u64;
        let mut any = false;
        for &b in hex {
            if b == b'_' {
                continue;
            }

            let d = match b {
                b'0'..=b'9' => u64::from(b - b'0'),
                b'a'..=b'f' => u64::from(b - b'a' + 10),
                b'A'..=b'F' => u64::from(b - b'A' + 10),
                _ => return None,
            };

            val = val.checked_mul(16)?.checked_add(d)?;
            any = true;
        }

        return any.then_some(val);
    }

    if !bytes.contains(&b'_') {
        return carbyne_text::parse_u64_ascii(bytes).ok();
    }

    let mut val = 0u64;
    let mut any = false;
    for &b in bytes {
        if b == b'_' {
            continue;
        }

        if !b.is_ascii_digit() {
            return None;
        }

        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        any = true;
    }

    any.then_some(val)
}

/// Parses a decimal or `0x`-prefixed hexadecimal `u32`.
#[must_use]
#[inline]
pub fn parse_u32(bytes: &[u8]) -> Option<u32> {
    u32::try_from(parse_u64(bytes)?).ok()
}

/// Parses a decimal or `0x`-prefixed hexadecimal `u16`.
#[must_use]
#[inline]
pub fn parse_u16(bytes: &[u8]) -> Option<u16> {
    u16::try_from(parse_u64(bytes)?).ok()
}

/// Parses a decimal or `0x`-prefixed hexadecimal `usize`.
#[must_use]
#[inline]
pub fn parse_usize(bytes: &[u8]) -> Option<usize> {
    usize::try_from(parse_u64(bytes)?).ok()
}

/// Parses a signed decimal or `0x`-prefixed hexadecimal `i64`.
#[must_use]
pub fn parse_i64(bytes: &[u8]) -> Option<i64> {
    let (neg, rest) = bytes.strip_prefix(b"-").map_or_else(
        || {
            bytes
                .strip_prefix(b"+")
                .map_or((false, bytes), |r| (false, r))
        },
        |r| (true, r),
    );

    let mag = parse_u64(rest)?;
    if neg {
        if mag == (1u64 << 63) {
            Some(i64::MIN)
        } else {
            i64::try_from(mag).ok()?.checked_neg()
        }
    } else {
        i64::try_from(mag).ok()
    }
}

/// Parses standard boolean literals (`true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`, ASCII case-insensitive).
#[must_use]
pub fn parse_bool(bytes: &[u8]) -> Option<bool> {
    if bytes.eq_ignore_ascii_case(b"true")
        || bytes == b"1"
        || bytes.eq_ignore_ascii_case(b"yes")
        || bytes.eq_ignore_ascii_case(b"on")
    {
        Some(true)
    } else if bytes.eq_ignore_ascii_case(b"false")
        || bytes == b"0"
        || bytes.eq_ignore_ascii_case(b"no")
        || bytes.eq_ignore_ascii_case(b"off")
    {
        Some(false)
    } else {
        None
    }
}

/// Parses either a full 64-nibble (256-bit) hex [`Seed`] or a 64-bit decimal/hex seed,
/// returning `(Seed, representative_u64)`.
#[must_use]
pub fn parse_seed(bytes: &[u8]) -> Option<(Seed, u64)> {
    if let Some(pair) = parse_seed_256_hex(bytes) {
        return Some(pair);
    }

    let n = parse_u64(bytes)?;
    Some((Seed::from_u64(n), n))
}

/// Parses an exact 64-nibble (`32`-byte) hexadecimal 256-bit [`Seed`].
#[must_use]
pub fn parse_seed_256_hex(bytes: &[u8]) -> Option<(Seed, u64)> {
    let hex = bytes
        .strip_prefix(b"0x")
        .or_else(|| bytes.strip_prefix(b"0X"))
        .unwrap_or(bytes);
    let mut raw = [0u8; 32];
    let mut nibbles = 0usize;
    let mut cur_byte = 0u8;

    for &b in hex {
        if b == b'_' {
            continue;
        }

        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };

        if (nibbles & 1) == 0 {
            cur_byte = d << 4;
        } else {
            let slot = raw.get_mut(nibbles / 2)?;
            *slot = cur_byte | d;
        }

        nibbles = nibbles.saturating_add(1);
    }

    if nibbles != 64 {
        return None;
    }

    let head = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);

    Some((Seed::from_bytes(raw), head))
}

/// Parses a human-friendly [`Duration`] with explicit unit suffix (`ns`, `us`, `ms`, `s`, `m`, `h`).
#[must_use]
pub fn parse_duration(bytes: &[u8]) -> Option<Duration> {
    let split_idx = bytes
        .iter()
        .position(|b| !b.is_ascii_digit() && *b != b'_')?;
    let num_part = bytes.get(..split_idx)?;
    let unit_part = bytes.get(split_idx..)?;
    let count = parse_u64(num_part)?;

    match unit_part {
        b"ns" => Some(Duration::from_nanos(count)),
        b"us" => Some(Duration::from_nanos(count.checked_mul(1_000)?)),
        b"ms" => Some(Duration::from_nanos(count.checked_mul(1_000_000)?)),
        b"s" => Duration::from_secs(count),
        b"m" => Duration::from_secs(count.checked_mul(60)?),
        b"h" => Duration::from_secs(count.checked_mul(3_600)?),
        _ => None,
    }
}

/// Validates `bytes` as UTF-8 without allocation.
#[must_use]
#[inline]
pub fn parse_utf8(bytes: &[u8]) -> Option<&str> {
    core::str::from_utf8(bytes).ok()
}

/// Validates a CLI argument as a NUL-free [`carbyne_path::PathSlice`].
#[must_use]
#[inline]
pub fn parse_path(bytes: &[u8]) -> Option<carbyne_path::PathSlice<'_>> {
    carbyne_path::PathSlice::from_bytes(bytes).ok()
}

/// Parses an IPv4 or IPv6 address literal from a CLI argument via [`carbyne_net::IpAddr`].
#[must_use]
#[inline]
pub fn parse_ip(bytes: &[u8]) -> Option<carbyne_net::IpAddr> {
    carbyne_net::IpAddr::parse_bytes(bytes).ok()
}

/// Parses an `ip:port` or `[ipv6]:port` socket address literal via [`carbyne_net::SocketAddr`].
#[must_use]
#[inline]
pub fn parse_socket_addr(bytes: &[u8]) -> Option<carbyne_net::SocketAddr> {
    carbyne_net::SocketAddr::parse_bytes(bytes).ok()
}

/// Ergonomic extension trait for carving CLI configuration structures from [`carbyne_alloc::Arena`].
pub trait ArenaCliExt<'a> {
    fn carve_layered_config(
        &mut self,
        max_entries: usize,
    ) -> Result<LayeredConfig<'a>, carbyne_alloc::AllocError>;
}

impl<'a> ArenaCliExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_layered_config(
        &mut self,
        max_entries: usize,
    ) -> Result<LayeredConfig<'a>, carbyne_alloc::AllocError> {
        LayeredConfig::new_in(self, max_entries)
    }
}
