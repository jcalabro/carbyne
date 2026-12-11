//! Static-memory declarative CLI schema, traits, zero-allocation command parser, and help renderer.

use core::num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};

use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, InlineVec};
use carbyne_net::{IpAddr, IpNet, Ipv4Addr, Ipv4Net, Ipv6Addr, Ipv6Net, SocketAddr};
use carbyne_path::PathSlice;
use carbyne_rand::Seed;
use carbyne_sys::ProcessArgs;
use carbyne_time::Duration;

use crate::semver::{Version, VersionReq};
use crate::{
    CliError, ValueArity, parse_bool, parse_duration, parse_i64, parse_ip, parse_path, parse_seed,
    parse_socket_addr, parse_u16, parse_u32, parse_u64, parse_usize, parse_utf8,
};

// ============================================================================
// Static Schema Metadata (lives in `.rodata`)
// ============================================================================

/// Static descriptor for one named flag or option in a [`CommandSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgSpec {
    /// Optional single-byte ASCII short flag (e.g. `Some(b'p')` for `-p`).
    pub short: Option<u8>,

    /// Long flag name without leading `--` (empty string for short-only flags).
    pub long: &'static str,

    /// Whether this flag is a boolean/counter switch or requires a value.
    pub arity: ValueArity,

    /// Value placeholder shown in `--help` when `arity == ValueArity::Required`.
    pub value_name: &'static str,

    /// Concise single-line help description.
    pub help: &'static str,

    /// Whether omitting this option is a parse error.
    pub required: bool,

    /// Whether this option may be supplied multiple times.
    pub repeatable: bool,

    /// Optional default value label rendered as `[default: ...]` in `--help`.
    pub default_display: Option<&'static str>,

    /// Omits this flag from `--help` while still accepting it on the command line.
    pub hidden: bool,
}

/// Static descriptor for one positional argument in a [`CommandSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositionalSpec {
    /// Placeholder name shown in `Usage:` and `Arguments:` (e.g. `"INPUT"`).
    pub name: &'static str,

    /// Concise single-line help description.
    pub help: &'static str,

    /// Whether omitting this positional is a parse error.
    pub required: bool,

    /// Whether this positional collects multiple trailing arguments.
    pub repeatable: bool,

    /// Optional default value label rendered as `[default: ...]` in `--help`.
    pub default_display: Option<&'static str>,

    /// Omits this positional from `--help`.
    pub hidden: bool,
}

/// Static descriptor for one subcommand variant in a [`CommandSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubcommandSpec {
    /// Canonical subcommand name (e.g. `"serve"`).
    pub name: &'static str,

    /// Optional alternate names accepted for this subcommand.
    pub aliases: &'static [&'static str],

    /// Concise single-line description shown in the parent's `Commands:` section.
    pub about: &'static str,

    /// Subcommand's own static [`CommandSpec`].
    pub spec: &'static CommandSpec,

    /// Omits this subcommand from `--help`.
    pub hidden: bool,
}

/// Static schema for a command or subcommand, including flattened option groups and subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandSpec {
    /// Canonical command name used as fallback when `argv[0]` is empty.
    pub name: &'static str,

    /// Concise single-line description shown at the top of `--help`.
    pub about: &'static str,

    /// Optional version string enabling built-in `-V` / `--version`.
    pub version: Option<&'static str>,

    /// Named flags and options declared directly on this command.
    pub args: &'static [ArgSpec],

    /// Positional arguments declared directly on this command.
    pub positionals: &'static [PositionalSpec],

    /// Flattened child option groups whose flags are merged into this command.
    pub flattened: &'static [&'static Self],

    /// Subcommands accepted by this command.
    pub subcommands: &'static [SubcommandSpec],

    /// Whether a subcommand must be supplied when `subcommands` is non-empty.
    pub subcommand_required: bool,
}

impl CommandSpec {
    /// Empty specification used as a base for unit subcommands.
    pub const EMPTY: Self = Self {
        name: "",
        about: "",
        version: None,
        args: &[],
        positionals: &[],
        flattened: &[],
        subcommands: &[],
        subcommand_required: false,
    };

    /// Looks up a long flag (without leading `--`) in this command or any flattened child.
    #[must_use]
    pub fn find_long(&self, name: &[u8]) -> Option<&'static ArgSpec> {
        for arg in self.args {
            if !arg.long.is_empty() && arg.long.as_bytes() == name {
                return Some(arg);
            }
        }

        for flat in self.flattened {
            if let Some(found) = flat.find_long(name) {
                return Some(found);
            }
        }

        None
    }

    /// Looks up a short flag byte in this command or any flattened child.
    #[must_use]
    pub fn find_short(&self, ch: u8) -> Option<&'static ArgSpec> {
        for arg in self.args {
            if arg.short == Some(ch) {
                return Some(arg);
            }
        }

        for flat in self.flattened {
            if let Some(found) = flat.find_short(ch) {
                return Some(found);
            }
        }

        None
    }

    /// Returns `true` if this command or any flattened child declares at least one visible option.
    #[must_use]
    pub fn has_visible_options(&self) -> bool {
        if self.args.iter().any(|a| !a.hidden) {
            return true;
        }

        self.flattened.iter().any(|f| f.has_visible_options())
    }
}

// ============================================================================
// Parse Outcome & Static Help Path
// ============================================================================

/// Fixed-capacity subcommand invocation path (up to 8 nested subcommands, zero allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelpPath {
    segments: [&'static str; 8],
    len: u8,
}

impl HelpPath {
    /// Creates an empty path.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            segments: [""; 8],
            len: 0,
        }
    }

    /// Appends a subcommand name if capacity permits.
    #[inline]
    pub fn push(&mut self, segment: &'static str) {
        let idx = usize::from(self.len);
        if let Some(slot) = self.segments.get_mut(idx) {
            *slot = segment;
            self.len = self.len.saturating_add(1);
        }
    }

    /// Returns the recorded subcommand segments in invocation order.
    #[must_use]
    #[inline]
    pub fn as_slice(&self) -> &[&'static str] {
        let end = usize::from(self.len).min(self.segments.len());
        self.segments.get(..end).unwrap_or(&[])
    }
}

impl Default for HelpPath {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Structured `--help` request returned by [`CliArgs::parse`] without performing implicit I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelpRequest<'a> {
    /// The command or subcommand whose help was requested.
    pub spec: &'static CommandSpec,

    /// Raw `argv[0]` when available.
    pub program: Option<&'a [u8]>,

    /// Subcommand path leading to `spec` (empty for the root command).
    pub path: HelpPath,
}

impl HelpRequest<'_> {
    /// Renders the help screen for this command into `out` with zero allocations.
    pub fn format(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let bin = self.program.unwrap_or(self.spec.name.as_bytes());
        format_command_help(self.spec, bin, self.path.as_slice(), out)
    }
}

/// Pure result of parsing a CLI command; keeps stdout/stderr I/O and exit codes explicit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseOutcome<'a, T> {
    /// Successfully parsed arguments into `T`.
    Parsed(T),

    /// User passed `-h` or `--help` at the root or a subcommand level.
    Help(HelpRequest<'a>),

    /// User passed `-V` or `--version` on a command declaring `version = "..."`.
    Version(&'static str),
}

impl<'a, T> ParseOutcome<'a, T> {
    /// Returns `Some(T)` if parsing produced arguments rather than a help/version request.
    #[must_use]
    #[inline]
    pub fn into_parsed(self) -> Option<T> {
        match self {
            Self::Parsed(val) => Some(val),
            Self::Help(_) | Self::Version(_) => None,
        }
    }

    /// Maps the parsed value while preserving [`Self::Help`] and [`Self::Version`].
    #[inline]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> ParseOutcome<'a, U> {
        match self {
            Self::Parsed(val) => ParseOutcome::Parsed(f(val)),
            Self::Help(req) => ParseOutcome::Help(req),
            Self::Version(ver) => ParseOutcome::Version(ver),
        }
    }
}

/// Internal result of attempting subcommand dispatch from a parent command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubcommandOutcome<'a> {
    /// This command does not declare a subcommand field.
    NotSupported,

    /// Subcommand was parsed and stored in the parent's state.
    Matched,

    /// Subcommand requested `--help` / `-h`.
    Help(HelpRequest<'a>),

    /// Subcommand requested `--version` / `-V`.
    Version(&'static str),
}

// ============================================================================
// Typed Value & Slot Traits (Zero Allocation)
// ============================================================================

/// Zero-allocation parser for a single CLI option or positional argument value.
pub trait FromCliValue<'a>: Sized {
    /// Human-readable description of expected input shown in [`CliError::InvalidValue`].
    const EXPECTED: &'static str;

    /// Default placeholder name shown in `--help` when `value_name` is not overridden.
    const VALUE_NAME: &'static str = "VAL";

    /// Parses raw argument bytes into `Self`.
    fn from_cli_value(bytes: &'a [u8]) -> Option<Self>;
}

impl FromCliValue<'_> for u8 {
    const EXPECTED: &'static str = "u8 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::try_from(parse_u64(bytes)?).ok()
    }
}

impl FromCliValue<'_> for u16 {
    const EXPECTED: &'static str = "u16 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_u16(bytes)
    }
}

impl FromCliValue<'_> for u32 {
    const EXPECTED: &'static str = "u32 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_u32(bytes)
    }
}

impl FromCliValue<'_> for u64 {
    const EXPECTED: &'static str = "u64 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_u64(bytes)
    }
}

impl FromCliValue<'_> for usize {
    const EXPECTED: &'static str = "unsigned integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_usize(bytes)
    }
}

impl FromCliValue<'_> for i8 {
    const EXPECTED: &'static str = "i8 integer";
    const VALUE_NAME: &'static str = "INT";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::try_from(parse_i64(bytes)?).ok()
    }
}

impl FromCliValue<'_> for i16 {
    const EXPECTED: &'static str = "i16 integer";
    const VALUE_NAME: &'static str = "INT";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::try_from(parse_i64(bytes)?).ok()
    }
}

impl FromCliValue<'_> for i32 {
    const EXPECTED: &'static str = "i32 integer";
    const VALUE_NAME: &'static str = "INT";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::try_from(parse_i64(bytes)?).ok()
    }
}

impl FromCliValue<'_> for i64 {
    const EXPECTED: &'static str = "i64 integer";
    const VALUE_NAME: &'static str = "INT";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_i64(bytes)
    }
}

impl FromCliValue<'_> for isize {
    const EXPECTED: &'static str = "signed integer";
    const VALUE_NAME: &'static str = "INT";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::try_from(parse_i64(bytes)?).ok()
    }
}

impl FromCliValue<'_> for NonZeroU8 {
    const EXPECTED: &'static str = "non-zero u8 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::new(u8::from_cli_value(bytes)?)
    }
}

impl FromCliValue<'_> for NonZeroU16 {
    const EXPECTED: &'static str = "non-zero u16 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::new(parse_u16(bytes)?)
    }
}

impl FromCliValue<'_> for NonZeroU32 {
    const EXPECTED: &'static str = "non-zero u32 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::new(parse_u32(bytes)?)
    }
}

impl FromCliValue<'_> for NonZeroU64 {
    const EXPECTED: &'static str = "non-zero u64 integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::new(parse_u64(bytes)?)
    }
}

impl FromCliValue<'_> for NonZeroUsize {
    const EXPECTED: &'static str = "non-zero unsigned integer";
    const VALUE_NAME: &'static str = "N";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::new(parse_usize(bytes)?)
    }
}

impl FromCliValue<'_> for bool {
    const EXPECTED: &'static str = "boolean (true/false, 1/0, yes/no, on/off)";
    const VALUE_NAME: &'static str = "BOOL";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_bool(bytes)
    }
}

impl<'a> FromCliValue<'a> for &'a str {
    const EXPECTED: &'static str = "valid UTF-8 string";
    const VALUE_NAME: &'static str = "STR";

    #[inline]
    fn from_cli_value(bytes: &'a [u8]) -> Option<Self> {
        parse_utf8(bytes)
    }
}

impl<'a> FromCliValue<'a> for &'a [u8] {
    const EXPECTED: &'static str = "bytes";
    const VALUE_NAME: &'static str = "BYTES";

    #[inline]
    fn from_cli_value(bytes: &'a [u8]) -> Option<Self> {
        Some(bytes)
    }
}

impl<'a> FromCliValue<'a> for PathSlice<'a> {
    const EXPECTED: &'static str = "path without NUL bytes";
    const VALUE_NAME: &'static str = "PATH";

    #[inline]
    fn from_cli_value(bytes: &'a [u8]) -> Option<Self> {
        parse_path(bytes)
    }
}

impl FromCliValue<'_> for IpAddr {
    const EXPECTED: &'static str = "IPv4 or IPv6 address";
    const VALUE_NAME: &'static str = "IP";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_ip(bytes)
    }
}

impl FromCliValue<'_> for Ipv4Addr {
    const EXPECTED: &'static str = "IPv4 address";
    const VALUE_NAME: &'static str = "IPV4";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::parse_bytes(bytes).ok()
    }
}

impl FromCliValue<'_> for Ipv6Addr {
    const EXPECTED: &'static str = "IPv6 address";
    const VALUE_NAME: &'static str = "IPV6";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::parse_bytes(bytes).ok()
    }
}

impl FromCliValue<'_> for SocketAddr {
    const EXPECTED: &'static str = "socket address (ip:port)";
    const VALUE_NAME: &'static str = "ADDR";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_socket_addr(bytes)
    }
}

impl FromCliValue<'_> for IpNet {
    const EXPECTED: &'static str = "CIDR prefix (e.g. 10.0.0.0/8)";
    const VALUE_NAME: &'static str = "CIDR";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::parse_bytes(bytes).ok()
    }
}

impl FromCliValue<'_> for Ipv4Net {
    const EXPECTED: &'static str = "IPv4 CIDR prefix";
    const VALUE_NAME: &'static str = "CIDR";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::parse_bytes(bytes).ok()
    }
}

impl FromCliValue<'_> for Ipv6Net {
    const EXPECTED: &'static str = "IPv6 CIDR prefix";
    const VALUE_NAME: &'static str = "CIDR";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::parse_bytes(bytes).ok()
    }
}

impl FromCliValue<'_> for Duration {
    const EXPECTED: &'static str = "duration (ns, us, ms, s, m, h)";
    const VALUE_NAME: &'static str = "DURATION";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_duration(bytes)
    }
}

impl FromCliValue<'_> for Seed {
    const EXPECTED: &'static str = "64-bit integer or 64-hex-digit 256-bit seed";
    const VALUE_NAME: &'static str = "SEED";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_seed(bytes).map(|(seed, _)| seed)
    }
}

impl FromCliValue<'_> for (Seed, u64) {
    const EXPECTED: &'static str = "64-bit integer or 64-hex-digit 256-bit seed";
    const VALUE_NAME: &'static str = "HEX|DEC";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        parse_seed(bytes)
    }
}

impl FromCliValue<'_> for Version {
    const EXPECTED: &'static str = "SemVer 2.0 version (e.g. 1.2.3)";
    const VALUE_NAME: &'static str = "VER";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::parse(parse_utf8(bytes)?).ok()
    }
}

impl FromCliValue<'_> for VersionReq {
    const EXPECTED: &'static str = "SemVer version requirement (e.g. ^1.2.0)";
    const VALUE_NAME: &'static str = "REQ";

    #[inline]
    fn from_cli_value(bytes: &[u8]) -> Option<Self> {
        Self::parse(parse_utf8(bytes)?).ok()
    }
}

/// Slot trait for `#[arg(opt)]` fields (`Option<T>`).
pub trait OptionalSlot {
    type Item;

    fn empty() -> Self;
    fn set(&mut self, value: Self::Item);
}

impl<T> OptionalSlot for Option<T> {
    type Item = T;

    #[inline]
    fn empty() -> Self {
        None
    }

    #[inline]
    fn set(&mut self, value: T) {
        *self = Some(value);
    }
}

/// Slot trait for `#[arg(repeat)]` fields backed by static inline storage ([`InlineVec`]).
pub trait RepeatSlot {
    type Item;
    const CAPACITY: usize;

    fn empty() -> Self;
    fn push_item(&mut self, value: Self::Item) -> bool;
}

impl<T, const N: usize> RepeatSlot for InlineVec<T, N> {
    type Item = T;
    const CAPACITY: usize = N;

    #[inline]
    fn empty() -> Self {
        Self::new()
    }

    #[inline]
    fn push_item(&mut self, value: T) -> bool {
        self.try_push(value).is_ok()
    }
}

/// Slot trait for `#[arg(count)]` switch counters (saturating increment).
pub trait CounterSlot: Copy {
    fn zero() -> Self;
    fn bump(&mut self);
}

macro_rules! impl_counter_slot {
    ($($ty:ty),* $(,)?) => {
        $(
            impl CounterSlot for $ty {
                #[inline]
                fn zero() -> Self {
                    0
                }

                #[inline]
                fn bump(&mut self) {
                    *self = self.saturating_add(1);
                }
            }
        )*
    };
}

impl_counter_slot!(u8, u16, u32, u64, usize);

// ============================================================================
// Core Declarative Command & Subcommand Traits
// ============================================================================

/// Implemented by structs declared with [`crate::cli_args!`].
pub trait CliArgs<'a>: Sized {
    /// Static command specification in `.rodata`.
    const SPEC: CommandSpec;

    /// Stack-allocated accumulator filled while streaming `argv`.
    type State: Default;

    /// Applies a matched long flag (`name` without `--`) to `state`.
    fn apply_long(
        state: &mut Self::State,
        name: &'a [u8],
        value: Option<&'a [u8]>,
    ) -> Result<bool, CliError<'a>>;

    /// Applies a matched short flag byte to `state`.
    fn apply_short(
        state: &mut Self::State,
        ch: u8,
        value: Option<&'a [u8]>,
    ) -> Result<bool, CliError<'a>>;

    /// Applies the next positional argument to `state`, returning `Ok(false)` if all positional
    /// slots are already filled.
    fn apply_positional(state: &mut Self::State, arg: &'a [u8]) -> Result<bool, CliError<'a>>;

    /// Dispatches a subcommand when this struct declares a `#[arg(subcommand)]` field.
    fn apply_subcommand<I>(
        state: &mut Self::State,
        name: &'a [u8],
        program: Option<&'a [u8]>,
        path: &mut HelpPath,
        iter: &mut I,
    ) -> Result<SubcommandOutcome<'a>, CliError<'a>>
    where
        I: Iterator<Item = &'a [u8]>;

    /// Finalizes `state`, checking required flags, positionals, and subcommands.
    fn finish(state: Self::State) -> Result<Self, CliError<'a>>;

    /// Parses from an explicit `argv` slice (including `argv[0]` program name).
    fn parse_argv(argv: &'a [&'a [u8]]) -> Result<ParseOutcome<'a, Self>, CliError<'a>> {
        let mut iter = argv.iter().copied();
        let program = iter.next();
        let mut path = HelpPath::new();
        parse_command_iter::<Self, _>(program, &mut path, &mut iter)
    }

    /// Parses from an argument iterator that does **not** include `argv[0]`.
    fn parse_iter<I>(
        program: Option<&'a [u8]>,
        iter: &mut I,
    ) -> Result<ParseOutcome<'a, Self>, CliError<'a>>
    where
        I: Iterator<Item = &'a [u8]>,
    {
        let mut path = HelpPath::new();
        parse_command_iter::<Self, _>(program, &mut path, iter)
    }

    /// Formats this command's `--help` text into `out` with zero allocations.
    fn write_help(bin_name: &[u8], out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        format_command_help(&Self::SPEC, bin_name, &[], out)
    }
}

/// Parses a [`CliArgs`] command directly from startup [`ProcessArgs`] with zero heap allocation.
pub fn parse_process_args<T: CliArgs<'static>>(
    args: ProcessArgs,
) -> Result<ParseOutcome<'static, T>, CliError<'static>> {
    let mut iter = args.args();
    let program = iter.next();
    let mut path = HelpPath::new();
    parse_command_iter::<T, _>(program, &mut path, &mut iter)
}

/// Implemented by subcommand enums declared with [`crate::cli_commands!`] (and `Option<E>`).
pub trait CliSubcommand<'a>: Sized {
    /// Static subcommand table in `.rodata`.
    const SPECS: &'static [SubcommandSpec];

    /// Whether omitting a subcommand is an error (`true` for `E`, `false` for `Option<E>`).
    const REQUIRED: bool;

    /// Parses a subcommand named `name` using the remaining argument iterator `iter`.
    fn parse_subcommand<I>(
        name: &'a [u8],
        program: Option<&'a [u8]>,
        path: &mut HelpPath,
        iter: &mut I,
    ) -> Result<ParseOutcome<'a, Self>, CliError<'a>>
    where
        I: Iterator<Item = &'a [u8]>;

    /// Called when no subcommand was supplied.
    fn missing() -> Result<Self, CliError<'a>>;
}

impl<'a, E: CliSubcommand<'a>> CliSubcommand<'a> for Option<E> {
    const SPECS: &'static [SubcommandSpec] = E::SPECS;
    const REQUIRED: bool = false;

    fn parse_subcommand<I>(
        name: &'a [u8],
        program: Option<&'a [u8]>,
        path: &mut HelpPath,
        iter: &mut I,
    ) -> Result<ParseOutcome<'a, Self>, CliError<'a>>
    where
        I: Iterator<Item = &'a [u8]>,
    {
        Ok(E::parse_subcommand(name, program, path, iter)?.map(Some))
    }

    #[inline]
    fn missing() -> Result<Self, CliError<'a>> {
        Ok(None)
    }
}

// ============================================================================
// Streaming Zero-Allocation Command Parser Engine
// ============================================================================

/// Parses a [`CliArgs`] command from `iter` without heap allocation.
#[allow(clippy::too_many_lines)]
pub fn parse_command_iter<'a, T, I>(
    program: Option<&'a [u8]>,
    path: &mut HelpPath,
    iter: &mut I,
) -> Result<ParseOutcome<'a, T>, CliError<'a>>
where
    T: CliArgs<'a>,
    I: Iterator<Item = &'a [u8]>,
{
    let mut state = T::State::default();
    let mut cluster_rem: &'a [u8] = b"";
    let mut passthrough_positionals = false;

    loop {
        if let Some((&ch, rest)) = cluster_rem.split_first() {
            cluster_rem = rest;
            match handle_short::<T, I>(ch, &mut cluster_rem, iter, &mut state, program, *path)? {
                StepControl::Continue => continue,
                StepControl::Return(outcome) => return Ok(outcome),
            }
        }

        let Some(arg) = iter.next() else {
            break;
        };

        if passthrough_positionals {
            if !T::apply_positional(&mut state, arg)? {
                return Err(CliError::UnexpectedPositional(arg));
            }

            continue;
        }

        if arg == b"--" {
            passthrough_positionals = true;
            continue;
        }

        if let Some(after_dd) = arg.strip_prefix(b"--") {
            match handle_long::<T, I>(after_dd, iter, &mut state, program, *path)? {
                StepControl::Continue => continue,
                StepControl::Return(outcome) => return Ok(outcome),
            }
        }

        if let Some(after_d) = arg.strip_prefix(b"-")
            && let Some((&first_ch, rest)) = after_d.split_first()
        {
            cluster_rem = rest;
            match handle_short::<T, I>(
                first_ch,
                &mut cluster_rem,
                iter,
                &mut state,
                program,
                *path,
            )? {
                StepControl::Continue => continue,
                StepControl::Return(outcome) => return Ok(outcome),
            }
        }

        if T::apply_positional(&mut state, arg)? {
            continue;
        }

        match T::apply_subcommand(&mut state, arg, program, path, iter)? {
            SubcommandOutcome::Matched => break,
            SubcommandOutcome::Help(req) => return Ok(ParseOutcome::Help(req)),
            SubcommandOutcome::Version(ver) => return Ok(ParseOutcome::Version(ver)),
            SubcommandOutcome::NotSupported => return Err(CliError::UnexpectedPositional(arg)),
        }
    }

    Ok(ParseOutcome::Parsed(T::finish(state)?))
}

/// Parses a unit subcommand (accepts only built-in `-h`/`--help` and optional `-V`/`--version`).
pub fn parse_unit_subcommand<'a, I>(
    spec: &'static CommandSpec,
    program: Option<&'a [u8]>,
    path: HelpPath,
    iter: &mut I,
) -> Result<ParseOutcome<'a, ()>, CliError<'a>>
where
    I: Iterator<Item = &'a [u8]>,
{
    let Some(arg) = iter.next() else {
        return Ok(ParseOutcome::Parsed(()));
    };

    if arg == b"--help" || arg == b"-h" {
        return Ok(ParseOutcome::Help(HelpRequest {
            spec,
            program,
            path,
        }));
    }

    if let Some(ver) = spec.version
        && (arg == b"--version" || arg == b"-V")
    {
        return Ok(ParseOutcome::Version(ver));
    }

    if let Some(after_dd) = arg.strip_prefix(b"--") {
        let (name, inline_val) = split_long_eq(after_dd);
        if name == b"help"
            && let Some(val) = inline_val
        {
            return Err(CliError::UnexpectedValue {
                long: "help",
                value: val,
            });
        }

        if spec.version.is_some()
            && name == b"version"
            && let Some(val) = inline_val
        {
            return Err(CliError::UnexpectedValue {
                long: "version",
                value: val,
            });
        }

        return Err(CliError::UnknownLongFlag(name));
    }

    if let Some(after_d) = arg.strip_prefix(b"-")
        && let Some((&ch, _)) = after_d.split_first()
    {
        return Err(CliError::UnknownShortFlag(ch));
    }

    Err(CliError::UnexpectedPositional(arg))
}

enum StepControl<'a, T> {
    Continue,
    Return(ParseOutcome<'a, T>),
}

fn split_long_eq(body: &[u8]) -> (&[u8], Option<&[u8]>) {
    body.iter()
        .position(|&b| b == b'=')
        .map_or((body, None), |eq_pos| {
            (
                body.get(..eq_pos).unwrap_or(b""),
                Some(body.get(eq_pos + 1..).unwrap_or(b"")),
            )
        })
}

fn handle_long<'a, T, I>(
    body: &'a [u8],
    iter: &mut I,
    state: &mut T::State,
    program: Option<&'a [u8]>,
    path: HelpPath,
) -> Result<StepControl<'a, T>, CliError<'a>>
where
    T: CliArgs<'a>,
    I: Iterator<Item = &'a [u8]>,
{
    let (name, inline_val) = split_long_eq(body);

    if let Some(spec) = T::SPEC.find_long(name) {
        let val = match (spec.arity, inline_val) {
            (ValueArity::None, None) => None,
            (ValueArity::None, Some(v)) => {
                return Err(CliError::UnexpectedValue {
                    long: spec.long,
                    value: v,
                });
            }
            (ValueArity::Required, Some(v)) => Some(v),
            (ValueArity::Required, None) => {
                let next = iter.next().ok_or(CliError::MissingValue {
                    long: spec.long,
                    short: spec.short,
                })?;
                Some(next)
            }
        };

        let handled = T::apply_long(state, name, val)?;
        if handled {
            return Ok(StepControl::Continue);
        }

        return Err(CliError::UnknownLongFlag(name));
    }

    if name == b"help" {
        if let Some(v) = inline_val {
            return Err(CliError::UnexpectedValue {
                long: "help",
                value: v,
            });
        }

        return Ok(StepControl::Return(ParseOutcome::Help(HelpRequest {
            spec: &T::SPEC,
            program,
            path,
        })));
    }

    if name == b"version"
        && let Some(ver) = T::SPEC.version
    {
        if let Some(v) = inline_val {
            return Err(CliError::UnexpectedValue {
                long: "version",
                value: v,
            });
        }

        return Ok(StepControl::Return(ParseOutcome::Version(ver)));
    }

    Err(CliError::UnknownLongFlag(name))
}

fn handle_short<'a, T, I>(
    ch: u8,
    cluster_rem: &mut &'a [u8],
    iter: &mut I,
    state: &mut T::State,
    program: Option<&'a [u8]>,
    path: HelpPath,
) -> Result<StepControl<'a, T>, CliError<'a>>
where
    T: CliArgs<'a>,
    I: Iterator<Item = &'a [u8]>,
{
    if let Some(spec) = T::SPEC.find_short(ch) {
        let val = match spec.arity {
            ValueArity::None => None,
            ValueArity::Required => {
                if cluster_rem.is_empty() {
                    let next = iter.next().ok_or(CliError::MissingValue {
                        long: spec.long,
                        short: spec.short,
                    })?;
                    Some(next)
                } else {
                    let attached = *cluster_rem;
                    let v = attached.strip_prefix(b"=").unwrap_or(attached);
                    *cluster_rem = b"";
                    Some(v)
                }
            }
        };

        let handled = T::apply_short(state, ch, val)?;
        if handled {
            return Ok(StepControl::Continue);
        }

        *cluster_rem = b"";
        return Err(CliError::UnknownShortFlag(ch));
    }

    if ch == b'h' {
        return Ok(StepControl::Return(ParseOutcome::Help(HelpRequest {
            spec: &T::SPEC,
            program,
            path,
        })));
    }

    if ch == b'V'
        && let Some(ver) = T::SPEC.version
    {
        return Ok(StepControl::Return(ParseOutcome::Version(ver)));
    }

    *cluster_rem = b"";
    Err(CliError::UnknownShortFlag(ch))
}

// ============================================================================
// Deterministic Zero-Allocation `--help` Renderer for `CommandSpec`
// ============================================================================

/// Formats a deterministic, aligned `--help` reference for `spec` into `out` without allocation.
#[allow(clippy::too_many_lines)]
pub fn format_command_help(
    spec: &CommandSpec,
    bin_name: &[u8],
    subcommand_path: &[&str],
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    if !spec.about.is_empty() {
        let _ = out.put_slice(spec.about.as_bytes())?;
        let _ = out.put_slice(b"\n\n")?;
    }

    let _ = out.put_slice(b"Usage: ")?;
    let root_name = if bin_name.is_empty() {
        if spec.name.is_empty() {
            b"app"
        } else {
            spec.name.as_bytes()
        }
    } else {
        bin_name
    };
    let _ = out.put_slice(root_name)?;

    for seg in subcommand_path {
        out.put_u8(b' ')?;
        let _ = out.put_slice(seg.as_bytes())?;
    }

    let _ = out.put_slice(b" [OPTIONS]")?;

    for pos in spec.positionals {
        if pos.hidden {
            continue;
        }

        out.put_u8(b' ')?;
        if pos.required {
            out.put_u8(b'<')?;
            let _ = out.put_slice(pos.name.as_bytes())?;
            out.put_u8(b'>')?;
        } else {
            out.put_u8(b'[')?;
            let _ = out.put_slice(pos.name.as_bytes())?;
            out.put_u8(b']')?;
        }

        if pos.repeatable {
            let _ = out.put_slice(b"...")?;
        }
    }

    let has_visible_subs = spec.subcommands.iter().any(|s| !s.hidden);
    if has_visible_subs {
        if spec.subcommand_required {
            let _ = out.put_slice(b" <COMMAND>")?;
        } else {
            let _ = out.put_slice(b" [COMMAND]")?;
        }
    }

    out.put_u8(b'\n')?;

    // Arguments section
    let has_visible_pos = spec.positionals.iter().any(|p| !p.hidden);
    if has_visible_pos {
        let _ = out.put_slice(b"\nArguments:\n")?;
        let mut max_col = 0usize;
        for pos in spec.positionals {
            if !pos.hidden {
                max_col = max_col.max(pos_left_width(pos));
            }
        }

        let pad_target = max_col.saturating_add(2).min(40);
        for pos in spec.positionals {
            if pos.hidden {
                continue;
            }

            let _ = out.put_slice(b"  ")?;
            let start_len = out.len();
            if pos.required {
                out.put_u8(b'<')?;
                let _ = out.put_slice(pos.name.as_bytes())?;
                out.put_u8(b'>')?;
            } else {
                out.put_u8(b'[')?;
                let _ = out.put_slice(pos.name.as_bytes())?;
                out.put_u8(b']')?;
            }

            if pos.repeatable {
                let _ = out.put_slice(b"...")?;
            }

            write_help_tail(
                out,
                start_len,
                pad_target,
                pos.help,
                false,
                pos.default_display,
            )?;
        }
    }

    // Commands section
    if has_visible_subs {
        let _ = out.put_slice(b"\nCommands:\n")?;
        let mut max_col = 0usize;
        for sub in spec.subcommands {
            if !sub.hidden {
                max_col = max_col.max(sub.name.len());
            }
        }

        let pad_target = max_col.saturating_add(2).min(40);
        for sub in spec.subcommands {
            if sub.hidden {
                continue;
            }

            let _ = out.put_slice(b"  ")?;
            let start_len = out.len();
            let _ = out.put_slice(sub.name.as_bytes())?;
            write_help_tail(out, start_len, pad_target, sub.about, false, None)?;
        }
    }

    // Options section (own + flattened + built-in help/version)
    let _ = out.put_slice(b"\nOptions:\n")?;
    let show_auto_help = spec.find_long(b"help").is_none();
    let help_short = if spec.find_short(b'h').is_none() {
        Some(b'h')
    } else {
        None
    };

    let show_auto_version = spec.version.is_some() && spec.find_long(b"version").is_none();
    let version_short = if spec.find_short(b'V').is_none() {
        Some(b'V')
    } else {
        None
    };

    let mut max_col = max_arg_left_width(spec);
    if show_auto_help {
        max_col = max_col.max(arg_left_width(&ArgSpec {
            short: help_short,
            long: "help",
            arity: ValueArity::None,
            value_name: "",
            help: "Print help",
            required: false,
            repeatable: false,
            default_display: None,
            hidden: false,
        }));
    }

    if show_auto_version {
        max_col = max_col.max(arg_left_width(&ArgSpec {
            short: version_short,
            long: "version",
            arity: ValueArity::None,
            value_name: "",
            help: "Print version",
            required: false,
            repeatable: false,
            default_display: None,
            hidden: false,
        }));
    }

    let pad_target = max_col.saturating_add(2).min(40);
    write_spec_args(spec, pad_target, out)?;

    if show_auto_help {
        let help_spec = ArgSpec {
            short: help_short,
            long: "help",
            arity: ValueArity::None,
            value_name: "",
            help: "Print help",
            required: false,
            repeatable: false,
            default_display: None,
            hidden: false,
        };
        write_one_arg(&help_spec, pad_target, out)?;
    }

    if show_auto_version {
        let ver_spec = ArgSpec {
            short: version_short,
            long: "version",
            arity: ValueArity::None,
            value_name: "",
            help: "Print version",
            required: false,
            repeatable: false,
            default_display: None,
            hidden: false,
        };
        write_one_arg(&ver_spec, pad_target, out)?;
    }

    Ok(())
}

fn max_arg_left_width(spec: &CommandSpec) -> usize {
    let mut max_col = 0usize;
    for arg in spec.args {
        if !arg.hidden {
            max_col = max_col.max(arg_left_width(arg));
        }
    }

    for flat in spec.flattened {
        max_col = max_col.max(max_arg_left_width(flat));
    }

    max_col
}

fn write_spec_args(
    spec: &CommandSpec,
    pad_target: usize,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    for arg in spec.args {
        if !arg.hidden {
            write_one_arg(arg, pad_target, out)?;
        }
    }

    for flat in spec.flattened {
        write_spec_args(flat, pad_target, out)?;
    }

    Ok(())
}

fn write_one_arg(arg: &ArgSpec, pad_target: usize, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let _ = out.put_slice(b"  ")?;
    let start_len = out.len();

    if let Some(sh) = arg.short {
        out.put_u8(b'-')?;
        out.put_u8(sh)?;
        if !arg.long.is_empty() {
            let _ = out.put_slice(b", ")?;
        }
    } else {
        let _ = out.put_slice(b"    ")?;
    }

    if !arg.long.is_empty() {
        let _ = out.put_slice(b"--")?;
        let _ = out.put_slice(arg.long.as_bytes())?;
    }

    if arg.arity == ValueArity::Required {
        let _ = out.put_slice(b" <")?;
        let vname = if arg.value_name.is_empty() {
            "VAL"
        } else {
            arg.value_name
        };
        let _ = out.put_slice(vname.as_bytes())?;
        out.put_u8(b'>')?;
    }

    write_help_tail(
        out,
        start_len,
        pad_target,
        arg.help,
        arg.required,
        arg.default_display,
    )
}

fn write_help_tail(
    out: &mut ByteBuf<'_>,
    start_len: usize,
    pad_target: usize,
    help: &str,
    required: bool,
    default_display: Option<&str>,
) -> Result<(), CapError> {
    let has_tail = !help.is_empty() || required || default_display.is_some();
    if has_tail {
        let written = out.len().saturating_sub(start_len);
        let spaces = pad_target.saturating_sub(written).max(2);
        for _ in 0..spaces {
            out.put_u8(b' ')?;
        }

        let mut need_space = if help.is_empty() {
            false
        } else {
            let _ = out.put_slice(help.as_bytes())?;
            true
        };

        if required {
            if need_space {
                out.put_u8(b' ')?;
            }

            let _ = out.put_slice(b"(required)")?;
            need_space = true;
        }

        if let Some(def) = default_display
            && !def.is_empty()
        {
            if need_space {
                out.put_u8(b' ')?;
            }

            let _ = out.put_slice(b"[default: ")?;
            let _ = out.put_slice(def.as_bytes())?;
            out.put_u8(b']')?;
        }
    }

    out.put_u8(b'\n')
}

const fn arg_left_width(a: &ArgSpec) -> usize {
    let mut w = if a.short.is_some() && a.long.is_empty() {
        2usize
    } else {
        4usize
    };

    if !a.long.is_empty() {
        w = w.saturating_add(2).saturating_add(a.long.len());
    }

    if matches!(a.arity, ValueArity::Required) {
        let vn = if a.value_name.is_empty() {
            3
        } else {
            a.value_name.len()
        };
        w = w.saturating_add(3).saturating_add(vn);
    }

    w
}

const fn pos_left_width(p: &PositionalSpec) -> usize {
    let base = p.name.len().saturating_add(2);
    if p.repeatable {
        base.saturating_add(3)
    } else {
        base
    }
}

// ============================================================================
// Private Compile-Time Helpers for Declarative Macros
// ============================================================================

#[doc(hidden)]
pub mod __private {
    pub use carbyne_bytes::ByteBuf;
    pub use carbyne_collections::CapError;
    pub use carbyne_sys::ProcessArgs;

    /// Nested pair used to build arbitrarily wide stack-allocated [`super::CliArgs::State`]
    /// accumulators without defining extra named structs in the caller's module.
    #[derive(Debug, Default)]
    pub struct Cons<H, T>(pub H, pub T);

    /// Placeholder [`super::ArgSpec`] used only to initialize fixed-size arrays during compile-time
    /// compaction before overwriting every live slot.
    pub const DUMMY_ARG: super::ArgSpec = super::ArgSpec {
        short: None,
        long: "",
        arity: crate::ValueArity::None,
        value_name: "",
        help: "",
        required: false,
        repeatable: false,
        default_display: None,
        hidden: true,
    };

    /// Placeholder [`super::PositionalSpec`] used during compile-time array compaction.
    pub const DUMMY_POS: super::PositionalSpec = super::PositionalSpec {
        name: "",
        help: "",
        required: false,
        repeatable: false,
        default_display: None,
        hidden: true,
    };

    const fn push_item<T: Copy>(dst: &mut [T], v: T) -> &mut [T] {
        if let Some((slot, rest)) = dst.split_first_mut() {
            *slot = v;
            rest
        } else {
            &mut []
        }
    }

    /// Compacts all `Some` entries of `items` into an exact-sized `[T; N]` array at compile time.
    #[must_use]
    pub const fn compact_some<T: Copy, const N: usize>(items: &[Option<T>], dummy: T) -> [T; N] {
        let mut out = [dummy; N];
        let mut dst = out.as_mut_slice();
        let mut rem = items;
        while let Some((item, rest)) = rem.split_first() {
            if let Some(v) = *item {
                dst = push_item(dst, v);
            }
            rem = rest;
        }
        out
    }

    /// Extracts the first subcommand specification pair `(specs, required)` at compile time.
    #[must_use]
    pub const fn first_subcommand(
        items: &[Option<(&'static [super::SubcommandSpec], bool)>],
    ) -> (&'static [super::SubcommandSpec], bool) {
        let mut rem = items;
        while let Some((item, rest)) = rem.split_first() {
            if let Some(pair) = *item {
                return pair;
            }
            rem = rest;
        }
        (&[], false)
    }

    /// Validates an ASCII short flag char at compile time and returns its byte value.
    #[must_use]
    pub const fn ascii_short(c: char) -> u8 {
        let code = c as u32;
        assert!(
            code >= 0x21 && code <= 0x7E && code != b'-' as u32,
            "short flag must be a printable non-'-' ASCII character"
        );
        #[allow(clippy::cast_possible_truncation)]
        {
            code as u8
        }
    }

    /// Converts a compile-time UTF-8 byte slice back into `&'static str`.
    #[must_use]
    pub const fn str_from_utf8(bytes: &'static [u8]) -> &'static str {
        match core::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => "",
        }
    }

    /// Length of `ident` converted from `snake_case` (with optional `r#` prefix) to `kebab-case`.
    #[must_use]
    pub const fn ident_kebab_len(s: &str) -> usize {
        let bytes = strip_raw_prefix(s.as_bytes());
        bytes.len()
    }

    const fn push_byte(dst: &mut [u8], b: u8) -> &mut [u8] {
        if let Some((slot, rest)) = dst.split_first_mut() {
            *slot = b;
            rest
        } else {
            &mut []
        }
    }

    const fn push_slice<'d>(mut dst: &'d mut [u8], mut src: &[u8]) -> &'d mut [u8] {
        while let Some((&b, rest)) = src.split_first() {
            dst = push_byte(dst, b);
            src = rest;
        }

        dst
    }

    /// Converts `snake_case` identifier bytes (stripping leading `r#`) to `kebab-case`.
    #[must_use]
    pub const fn ident_to_kebab<const N: usize>(s: &str) -> [u8; N] {
        let mut src = strip_raw_prefix(s.as_bytes());
        let mut out = [0u8; N];
        let mut dst = out.as_mut_slice();

        while let Some((&b, src_rest)) = src.split_first() {
            dst = push_byte(dst, if b == b'_' { b'-' } else { b });
            src = src_rest;
        }

        out
    }

    /// Length of `ident` converted to `UPPER_SNAKE` (for default positional placeholders).
    #[must_use]
    pub const fn ident_upper_len(s: &str) -> usize {
        strip_raw_prefix(s.as_bytes()).len()
    }

    /// Converts an identifier (stripping leading `r#`) to ASCII uppercase.
    #[must_use]
    pub const fn ident_to_upper<const N: usize>(s: &str) -> [u8; N] {
        let mut src = strip_raw_prefix(s.as_bytes());
        let mut out = [0u8; N];
        let mut dst = out.as_mut_slice();

        while let Some((&b, src_rest)) = src.split_first() {
            dst = push_byte(dst, b.to_ascii_uppercase());
            src = src_rest;
        }

        out
    }

    /// Length of `PascalCase` identifier converted to lowercase `kebab-case`.
    #[must_use]
    pub const fn pascal_kebab_len(s: &str) -> usize {
        let mut src = strip_raw_prefix(s.as_bytes());
        let mut len = 0usize;
        let mut prev: Option<u8> = None;

        while let Some((&b, rest)) = src.split_first() {
            let next = match rest.split_first() {
                Some((&n, _)) => Some(n),
                None => None,
            };

            if needs_kebab_sep(prev, b, next) {
                len += 1;
            }

            len += 1;
            prev = Some(b);
            src = rest;
        }

        len
    }

    /// Converts a `PascalCase` identifier to lowercase `kebab-case` at compile time.
    #[must_use]
    pub const fn pascal_to_kebab<const N: usize>(s: &str) -> [u8; N] {
        let mut src = strip_raw_prefix(s.as_bytes());
        let mut out = [0u8; N];
        let mut dst = out.as_mut_slice();
        let mut prev: Option<u8> = None;

        while let Some((&b, rest)) = src.split_first() {
            let next = match rest.split_first() {
                Some((&n, _)) => Some(n),
                None => None,
            };

            if needs_kebab_sep(prev, b, next) {
                dst = push_byte(dst, b'-');
            }

            dst = push_byte(
                dst,
                if b == b'_' {
                    b'-'
                } else {
                    b.to_ascii_lowercase()
                },
            );

            prev = Some(b);
            src = rest;
        }

        out
    }

    /// Length of the first doc-comment paragraph with trimmed lines joined by spaces.
    #[must_use]
    pub const fn join_doc_len(lines: &[&str]) -> usize {
        let mut rem = lines;
        let mut len = 0usize;
        let mut started = false;

        while let Some((&line, rest)) = rem.split_first() {
            let trimmed = trim_ascii_bytes(line.as_bytes());
            if trimmed.is_empty() {
                if started {
                    break;
                }
            } else {
                if started {
                    len += 1;
                }
                len += trimmed.len();
                started = true;
            }

            rem = rest;
        }

        len
    }

    /// Joins the first doc-comment paragraph into a compile-time byte array.
    #[must_use]
    pub const fn join_doc<const N: usize>(lines: &[&str]) -> [u8; N] {
        let mut rem = lines;
        let mut out = [0u8; N];
        let mut dst = out.as_mut_slice();
        let mut started = false;

        while let Some((&line, rest)) = rem.split_first() {
            let trimmed = trim_ascii_bytes(line.as_bytes());
            if trimmed.is_empty() {
                if started {
                    break;
                }
            } else {
                if started {
                    dst = push_byte(dst, b' ');
                }

                dst = push_slice(dst, trimmed);
                started = true;
            }

            rem = rest;
        }

        out
    }

    /// Length of `"one of: a, b, c"` built from static variant choice strings.
    #[must_use]
    pub const fn join_choices_len(choices: &[&str]) -> usize {
        if choices.is_empty() {
            return 0;
        }

        let mut len = b"one of: ".len();
        let mut rem = choices;
        let mut first = true;

        while let Some((&choice, rest)) = rem.split_first() {
            if !first {
                len += 2;
            }
            len += choice.len();
            first = false;
            rem = rest;
        }

        len
    }

    /// Builds `"one of: a, b, c"` at compile time for [`super::FromCliValue::EXPECTED`].
    #[must_use]
    pub const fn join_choices<const N: usize>(choices: &[&str]) -> [u8; N] {
        let mut out = [0u8; N];
        let mut dst = out.as_mut_slice();
        if choices.is_empty() {
            return out;
        }

        dst = push_slice(dst, b"one of: ");

        let mut rem = choices;
        let mut first = true;
        while let Some((&choice, rest)) = rem.split_first() {
            if !first {
                dst = push_slice(dst, b", ");
            }

            dst = push_slice(dst, choice.as_bytes());
            first = false;
            rem = rest;
        }

        out
    }

    /// Length of a formatted flag diagnostic label (`"--long"` or `"-s"`).
    #[must_use]
    pub const fn flag_label_len(long: &str, short: Option<u8>) -> usize {
        if !long.is_empty() {
            long.len() + 2
        } else if short.is_some() {
            2
        } else {
            0
        }
    }

    /// Builds `"--long"` or `"-s"` at compile time for error diagnostics.
    #[must_use]
    pub const fn flag_label<const N: usize>(long: &str, short: Option<u8>) -> [u8; N] {
        let mut out = [0u8; N];
        let mut dst = out.as_mut_slice();

        if !long.is_empty() {
            dst = push_slice(dst, b"--");
            let _ = push_slice(dst, long.as_bytes());
        } else if let Some(sh) = short {
            dst = push_byte(dst, b'-');
            let _ = push_byte(dst, sh);
        }

        out
    }

    const fn strip_raw_prefix(bytes: &[u8]) -> &[u8] {
        if let Some((&b'r', rest)) = bytes.split_first()
            && let Some((&b'#', tail)) = rest.split_first()
        {
            return tail;
        }

        bytes
    }

    const fn needs_kebab_sep(prev: Option<u8>, cur: u8, next: Option<u8>) -> bool {
        if !cur.is_ascii_uppercase() {
            return false;
        }

        let Some(p) = prev else {
            return false;
        };

        if p.is_ascii_lowercase() || p.is_ascii_digit() {
            return true;
        }

        if p.is_ascii_uppercase()
            && let Some(n) = next
            && n.is_ascii_lowercase()
        {
            return true;
        }

        false
    }

    const fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
        while let Some((&b, rest)) = bytes.split_first() {
            if b.is_ascii_whitespace() {
                bytes = rest;
            } else {
                break;
            }
        }

        while let Some((&b, rest)) = bytes.split_last() {
            if b.is_ascii_whitespace() {
                bytes = rest;
            } else {
                break;
            }
        }

        bytes
    }
}
