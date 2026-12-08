//! Strict `SemVer` 2.0.0 version parser, comparator, and requirement matcher (`#![forbid(unsafe_code)]`).

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, InlineVec};

/// Maximum byte length of a pre-release or build metadata string.
pub const MAX_META_LEN: usize = 64;

/// Error returned when parsing a `SemVer` 2.0.0 [`Version`] or [`VersionReq`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SemVerError {
    Empty,
    InvalidNumber,
    LeadingZero,
    Overflow,
    MissingPart,
    TrailingChars,
    InvalidIdentifier,
    MetadataTooLong,
    InvalidComparator,
    TooManyComparators,
}

impl fmt::Display for SemVerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "empty SemVer string",
            Self::InvalidNumber => "invalid numeric SemVer component",
            Self::LeadingZero => "disallowed leading zero in SemVer",
            Self::Overflow => "SemVer numeric component overflow",
            Self::MissingPart => "missing major/minor/patch part",
            Self::TrailingChars => "trailing characters in SemVer",
            Self::InvalidIdentifier => "invalid SemVer prerelease or build identifier",
            Self::MetadataTooLong => "SemVer prerelease or build metadata too long",
            Self::InvalidComparator => "invalid SemVer version comparator",
            Self::TooManyComparators => "too many SemVer comparators",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for SemVerError {}

impl core::str::FromStr for Version {
    type Err = SemVerError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl core::str::FromStr for VersionReq {
    type Err = SemVerError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Strict `SemVer` 2.0.0 version (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`).
///
/// Per `SemVer` 2.0.0 Section 10 & 11, `Eq`, `Ord`, and `Hash` reflect version precedence and
/// ignore `build` metadata; use [`Version::exact_eq`] to compare build metadata as well.
#[derive(Debug, Clone, Copy)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: InlineStr<MAX_META_LEN>,
    pub build: InlineStr<MAX_META_LEN>,
}

impl Version {
    /// Constructs a release version with no pre-release or build metadata.
    #[must_use]
    #[inline]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            pre: InlineStr::new(),
            build: InlineStr::new(),
        }
    }

    /// Parses a strict `SemVer` 2.0.0 string (`MAJOR.MINOR.PATCH[-PRE][+BUILD]`).
    pub fn parse(input: &str) -> Result<Self, SemVerError> {
        if input.is_empty() {
            return Err(SemVerError::Empty);
        }

        // Split off `+build` first.
        let (before_build, build_part) = match input.find('+') {
            Some(idx) => {
                let lhs = input.get(..idx).ok_or(SemVerError::InvalidIdentifier)?;
                let rhs = input.get(idx + 1..).ok_or(SemVerError::InvalidIdentifier)?;
                if rhs.is_empty() {
                    return Err(SemVerError::InvalidIdentifier);
                }

                (lhs, Some(rhs))
            }
            None => (input, None),
        };

        // Split off `-pre` next.
        let (core_part, pre_part) = match before_build.find('-') {
            Some(idx) => {
                let lhs = before_build
                    .get(..idx)
                    .ok_or(SemVerError::InvalidIdentifier)?;
                let rhs = before_build
                    .get(idx + 1..)
                    .ok_or(SemVerError::InvalidIdentifier)?;
                if rhs.is_empty() {
                    return Err(SemVerError::InvalidIdentifier);
                }

                (lhs, Some(rhs))
            }
            None => (before_build, None),
        };

        let mut parts = core_part.split('.');
        let major_s = parts.next().ok_or(SemVerError::MissingPart)?;
        let minor_s = parts.next().ok_or(SemVerError::MissingPart)?;
        let patch_s = parts.next().ok_or(SemVerError::MissingPart)?;
        if parts.next().is_some() {
            return Err(SemVerError::TrailingChars);
        }

        let major = parse_numeric_ident(major_s)?;
        let minor = parse_numeric_ident(minor_s)?;
        let patch = parse_numeric_ident(patch_s)?;

        let mut pre = InlineStr::<MAX_META_LEN>::new();
        if let Some(p) = pre_part {
            validate_prerelease(p)?;
            pre.try_push_str(p)
                .map_err(|_| SemVerError::MetadataTooLong)?;
        }

        let mut build = InlineStr::<MAX_META_LEN>::new();
        if let Some(b) = build_part {
            validate_build(b)?;
            build
                .try_push_str(b)
                .map_err(|_| SemVerError::MetadataTooLong)?;
        }

        Ok(Self {
            major,
            minor,
            patch,
            pre,
            build,
        })
    }

    /// Returns `true` if this version has a pre-release tag.
    #[must_use]
    #[inline]
    pub const fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }

    /// Compares all fields including build metadata.
    #[must_use]
    #[inline]
    pub fn exact_eq(&self, other: &Self) -> bool {
        self.major == other.major
            && self.minor == other.minor
            && self.patch == other.patch
            && self.pre.as_str() == other.pre.as_str()
            && self.build.as_str() == other.build.as_str()
    }

    /// Formats this version into `out`.
    pub fn format_into(&self, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let start = out.len();
        put_u64(self.major, out)?;
        out.put_u8(b'.')?;
        put_u64(self.minor, out)?;
        out.put_u8(b'.')?;
        put_u64(self.patch, out)?;

        if !self.pre.is_empty() {
            out.put_u8(b'-')?;
            let _ = out.put_slice(self.pre.as_bytes())?;
        }

        if !self.build.is_empty() {
            out.put_u8(b'+')?;
            let _ = out.put_slice(self.build.as_bytes())?;
        }

        Ok(out.len() - start)
    }
}

impl PartialEq for Version {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl Hash for Version {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.major.hash(state);
        self.minor.hash(state);
        self.patch.hash(state);
        self.pre.as_str().hash(state);
    }
}

impl PartialOrd for Version {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| cmp_prerelease(self.pre.as_str(), other.pre.as_str()))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.as_str())?;
        }

        if !self.build.is_empty() {
            write!(f, "+{}", self.build.as_str())?;
        }

        Ok(())
    }
}

fn parse_numeric_ident(s: &str) -> Result<u64, SemVerError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(SemVerError::InvalidNumber);
    }

    if bytes.len() > 1 && bytes.first().copied() == Some(b'0') {
        return Err(SemVerError::LeadingZero);
    }

    let mut acc = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(SemVerError::InvalidNumber);
        }

        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(SemVerError::Overflow)?;
    }

    Ok(acc)
}

#[inline]
const fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn validate_prerelease(pre: &str) -> Result<(), SemVerError> {
    for ident in pre.split('.') {
        if ident.is_empty() || !ident.bytes().all(is_ident_char) {
            return Err(SemVerError::InvalidIdentifier);
        }

        if is_all_digits(ident) && ident.len() > 1 && ident.starts_with('0') {
            return Err(SemVerError::LeadingZero);
        }
    }

    Ok(())
}

fn validate_build(build: &str) -> Result<(), SemVerError> {
    for ident in build.split('.') {
        if ident.is_empty() || !ident.bytes().all(is_ident_char) {
            return Err(SemVerError::InvalidIdentifier);
        }
    }

    Ok(())
}

/// `SemVer` 2.0.0 Section 11.4 pre-release precedence.
fn cmp_prerelease(a: &str, b: &str) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            let mut ia = a.split('.');
            let mut ib = b.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(sa), Some(sb)) => {
                        let na = is_all_digits(sa);
                        let nb = is_all_digits(sb);
                        let ord = match (na, nb) {
                            (true, true) => sa.len().cmp(&sb.len()).then_with(|| sa.cmp(sb)),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            (false, false) => sa.cmp(sb),
                        };

                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

fn put_u64(mut n: u64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        #[allow(clippy::cast_possible_truncation)]
        let ch = b'0' + (n % 10) as u8;
        if let Some(slot) = digits.get_mut(i) {
            *slot = ch;
        }

        n /= 10;
        if n == 0 {
            break;
        }
    }

    if let Some(slice) = digits.get(i..) {
        let _ = out.put_slice(slice)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// VersionReq & Comparators (`=`, `>`, `>=`, `<`, `<=`, `^`, `~`, `*`)
// ---------------------------------------------------------------------------

/// Comparison operator for a single [`Comparator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComparatorOp {
    Exact,
    Greater,
    GreaterEq,
    Less,
    LessEq,
    Tilde,
    Caret,
    Wildcard,

    /// Unconstrained `*` wildcard matching any version.
    Any,
}

/// A single version constraint clause inside a [`VersionReq`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Comparator {
    pub op: ComparatorOp,
    pub major: u64,
    pub minor: Option<u64>,
    pub patch: Option<u64>,
    pub pre: InlineStr<MAX_META_LEN>,
}

impl Comparator {
    /// Parses one comparator clause (e.g. `^1.2.3`, `>=0.4`, `~2.1.0`, `1.2.*`, `*`).
    #[allow(clippy::option_if_let_else)]
    pub fn parse(raw: &str) -> Result<Self, SemVerError> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(SemVerError::InvalidComparator);
        }

        if s == "*" {
            return Ok(Self {
                op: ComparatorOp::Any,
                major: 0,
                minor: None,
                patch: None,
                pre: InlineStr::new(),
            });
        }

        let (op, rest) = if let Some(r) = s.strip_prefix(">=") {
            (ComparatorOp::GreaterEq, r)
        } else if let Some(r) = s.strip_prefix("<=") {
            (ComparatorOp::LessEq, r)
        } else if let Some(r) = s.strip_prefix('>') {
            (ComparatorOp::Greater, r)
        } else if let Some(r) = s.strip_prefix('<') {
            (ComparatorOp::Less, r)
        } else if let Some(r) = s.strip_prefix('=') {
            (ComparatorOp::Exact, r)
        } else if let Some(r) = s.strip_prefix('^') {
            (ComparatorOp::Caret, r)
        } else if let Some(r) = s.strip_prefix('~') {
            (ComparatorOp::Tilde, r)
        } else {
            // Bare version defaults to Caret (Cargo convention) unless wildcard present
            (ComparatorOp::Caret, s)
        };

        let rest = rest.trim();

        // Strip `+build` if present (ignored in comparators).
        let before_build = match rest.find('+') {
            Some(idx) => rest.get(..idx).ok_or(SemVerError::InvalidComparator)?,
            None => rest,
        };

        let (core_part, pre_part) = match before_build.find('-') {
            Some(idx) => {
                let lhs = before_build
                    .get(..idx)
                    .ok_or(SemVerError::InvalidComparator)?;
                let rhs = before_build
                    .get(idx + 1..)
                    .ok_or(SemVerError::InvalidComparator)?;
                if rhs.is_empty() {
                    return Err(SemVerError::InvalidIdentifier);
                }

                (lhs, Some(rhs))
            }
            None => (before_build, None),
        };

        let mut parts = core_part.split('.');
        let p0 = parts.next().ok_or(SemVerError::InvalidComparator)?;
        let p1 = parts.next();
        let p2 = parts.next();
        if parts.next().is_some() {
            return Err(SemVerError::TrailingChars);
        }

        let major = parse_numeric_ident(p0)?;
        let mut final_op = op;
        let minor = match p1 {
            None => None,
            Some("*" | "x" | "X") => {
                final_op = ComparatorOp::Wildcard;
                None
            }
            Some(ms) => Some(parse_numeric_ident(ms)?),
        };

        let patch = match p2 {
            None => None,
            Some("*" | "x" | "X") => {
                final_op = ComparatorOp::Wildcard;
                None
            }
            Some(ps) => Some(parse_numeric_ident(ps)?),
        };

        let mut pre = InlineStr::<MAX_META_LEN>::new();
        if let Some(p) = pre_part {
            validate_prerelease(p)?;
            pre.try_push_str(p)
                .map_err(|_| SemVerError::MetadataTooLong)?;
        }

        Ok(Self {
            op: final_op,
            major,
            minor,
            patch,
            pre,
        })
    }

    /// Evaluates whether `ver` satisfies this individual comparator (ignoring cross-comparator pre-release gate).
    #[must_use]
    pub fn matches_raw(&self, ver: &Version) -> bool {
        let lower = Version {
            major: self.major,
            minor: self.minor.unwrap_or(0),
            patch: self.patch.unwrap_or(0),
            pre: self.pre,
            build: InlineStr::new(),
        };

        match self.op {
            ComparatorOp::Exact => {
                if ver.major != self.major {
                    return false;
                }

                if let Some(m) = self.minor
                    && ver.minor != m
                {
                    return false;
                }

                if let Some(p) = self.patch
                    && ver.patch != p
                {
                    return false;
                }

                self.pre.as_str() == ver.pre.as_str()
            }
            ComparatorOp::Greater => match (self.minor, self.patch) {
                (Some(_), Some(_)) => ver > &lower,
                (Some(m), None) => (ver.major, ver.minor) > (self.major, m),
                (None, _) => ver.major > self.major,
            },
            ComparatorOp::GreaterEq => ver >= &lower,
            ComparatorOp::Less => ver < &lower,
            ComparatorOp::LessEq => match (self.minor, self.patch) {
                (Some(_), Some(_)) => ver <= &lower,
                (Some(m), None) => (ver.major, ver.minor) <= (self.major, m),
                (None, _) => ver.major <= self.major,
            },
            ComparatorOp::Any => true,
            ComparatorOp::Wildcard => {
                if ver.major != self.major {
                    return false;
                }

                if let Some(m) = self.minor
                    && ver.minor != m
                {
                    return false;
                }

                true
            }
            ComparatorOp::Tilde => {
                if ver < &lower {
                    return false;
                }

                self.minor.map_or(ver.major == self.major, |m| {
                    ver.major == self.major && ver.minor == m
                })
            }
            ComparatorOp::Caret => {
                if ver < &lower {
                    return false;
                }

                if self.major > 0 {
                    ver.major == self.major
                } else if let Some(m) = self.minor {
                    if m > 0 {
                        ver.major == 0 && ver.minor == m
                    } else if let Some(p) = self.patch {
                        ver.major == 0 && ver.minor == 0 && ver.patch == p
                    } else {
                        ver.major == 0 && ver.minor == 0
                    }
                } else {
                    ver.major == 0
                }
            }
        }
    }
}

/// Conjunction (AND) of up to 8 `SemVer` [`Comparator`]s (e.g. `>=1.2.0, <2.0.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionReq {
    comparators: InlineVec<Comparator, 8>,
}

impl VersionReq {
    /// Parses a comma-separated list of comparators.
    pub fn parse(input: &str) -> Result<Self, SemVerError> {
        let s = input.trim();
        if s.is_empty() {
            return Err(SemVerError::Empty);
        }

        let mut comparators = InlineVec::<Comparator, 8>::new();
        for part in s.split(',') {
            let cmp = Comparator::parse(part)?;
            let _ = comparators
                .try_push(cmp)
                .map_err(|_| SemVerError::TooManyComparators)?;
        }

        Ok(Self { comparators })
    }

    /// Returns the parsed comparators.
    #[must_use]
    #[inline]
    pub const fn comparators(&self) -> &[Comparator] {
        self.comparators.as_slice()
    }

    /// Returns `true` if `ver` matches every comparator in this requirement.
    ///
    /// Follows Cargo/npm pre-release rules: a pre-release `ver` only matches if at least one
    /// comparator explicitly names a pre-release on the exact same `(major, minor, patch)`.
    #[must_use]
    pub fn matches(&self, ver: &Version) -> bool {
        if !self
            .comparators
            .as_slice()
            .iter()
            .all(|c| c.matches_raw(ver))
        {
            return false;
        }

        if ver.is_prerelease() {
            return self.comparators.as_slice().iter().any(|c| {
                !c.pre.is_empty()
                    && c.major == ver.major
                    && c.minor.unwrap_or(0) == ver.minor
                    && c.patch.unwrap_or(0) == ver.patch
            });
        }

        true
    }
}
