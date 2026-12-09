use carbyne_sys::ProcessArgs;

/// Default master seed used when neither `CARBYNE_PROP_SEED` nor `--prop-seed` is provided.
pub const DEFAULT_SEED: u64 = 0xC4AB_74E0_2026_0001;

const DEFAULT_SHRINK_BUDGET: u32 = if cfg!(miri) { 32 } else { 256 };

/// Runtime configuration for property tests, parsed from environment variables and CLI args.
///
/// Environment variables:
/// - `CARBYNE_PROP_SEED`: hex (`0x...`) or decimal `u64`
/// - `CARBYNE_PROP_CASE`: decimal `u32` (replay one exact case)
/// - `CARBYNE_PROP_CASES`: decimal `u32` (override case count for all properties)
/// - `CARBYNE_PROP_SCALE`: decimal `u32` (multiplier for default case counts, default `1`)
/// - `CARBYNE_PROP_FILTER`: substring filter on property name
/// - `CARBYNE_PROP_SHRINK_BUDGET`: max shrinking trials per failure
///
/// Matching CLI arguments (`--prop-seed=...`, `--prop-case=...`, `--prop-cases=...`,
/// `--prop-scale=...`, `--prop-filter=...`, `--prop-shrink-budget=...`) override env vars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropConfig {
    pub seed: u64,
    pub single_case: Option<u32>,
    pub cases_override: Option<u32>,
    pub scale: u32,
    pub filter: Option<&'static str>,
    pub shrink_budget: u32,
    pub quiet: bool,
}

impl PropConfig {
    #[must_use]
    pub const fn default_config() -> Self {
        Self {
            seed: DEFAULT_SEED,
            single_case: None,
            cases_override: None,
            scale: 1,
            filter: None,
            shrink_budget: DEFAULT_SHRINK_BUDGET,
            quiet: false,
        }
    }

    #[must_use]
    pub fn from_args(args: ProcessArgs) -> Self {
        let mut cfg = Self::default_config();

        if let Some(raw) = args.env(b"CARBYNE_PROP_SEED")
            && let Some(v) = parse_u64(raw)
        {
            cfg.seed = v;
        }
        if let Some(raw) = args.env(b"CARBYNE_PROP_CASE")
            && let Some(v) = parse_u32(raw)
        {
            cfg.single_case = Some(v);
        }
        if let Some(raw) = args.env(b"CARBYNE_PROP_CASES")
            && let Some(v) = parse_u32(raw)
        {
            cfg.cases_override = Some(v);
        }
        if let Some(raw) = args.env(b"CARBYNE_PROP_SCALE")
            && let Some(v) = parse_u32(raw)
        {
            cfg.scale = v.max(1);
        }
        if let Some(raw) = args.env(b"CARBYNE_PROP_FILTER")
            && !raw.is_empty()
            && let Ok(s) = core::str::from_utf8(raw)
        {
            cfg.filter = Some(s);
        }
        if let Some(raw) = args.env(b"CARBYNE_PROP_SHRINK_BUDGET")
            && let Some(v) = parse_u32(raw)
        {
            cfg.shrink_budget = v;
        }

        for arg in args.args().skip(1) {
            cfg.apply_arg(arg);
        }

        cfg
    }

    /// Parses a single CLI argument slice (`--prop-*=...`).
    pub fn apply_arg(&mut self, arg: &'static [u8]) {
        if let Some(rest) = arg.strip_prefix(b"--prop-seed=")
            && let Some(v) = parse_u64(rest)
        {
            self.seed = v;
        } else if let Some(rest) = arg.strip_prefix(b"--prop-case=")
            && let Some(v) = parse_u32(rest)
        {
            self.single_case = Some(v);
        } else if let Some(rest) = arg.strip_prefix(b"--prop-cases=")
            && let Some(v) = parse_u32(rest)
        {
            self.cases_override = Some(v);
        } else if let Some(rest) = arg.strip_prefix(b"--prop-scale=")
            && let Some(v) = parse_u32(rest)
        {
            self.scale = v.max(1);
        } else if let Some(rest) = arg.strip_prefix(b"--prop-filter=")
            && !rest.is_empty()
            && let Ok(s) = core::str::from_utf8(rest)
        {
            self.filter = Some(s);
        } else if let Some(rest) = arg.strip_prefix(b"--prop-shrink-budget=")
            && let Some(v) = parse_u32(rest)
        {
            self.shrink_budget = v;
        }
    }

    /// Returns whether a property with `name` matches the active filter.
    #[must_use]
    pub fn should_run(&self, name: &str) -> bool {
        self.filter.is_none_or(|f| name.contains(f))
    }

    /// Computes the `(start_case, end_case_exclusive)` range for a property.
    #[must_use]
    pub const fn case_range(&self, default_cases: u32, miri_cases: u32) -> (u32, u32) {
        if let Some(case) = self.single_case {
            return (case, case.saturating_add(1));
        }
        let count = if let Some(override_n) = self.cases_override {
            override_n
        } else if cfg!(miri) {
            miri_cases
        } else {
            default_cases.saturating_mul(self.scale)
        };
        (0, if count == 0 { 1 } else { count })
    }
}

/// Parses an ASCII `u64` in hex (`0x`/`0X` prefix) or decimal, ignoring `_` separators.
#[must_use]
pub(crate) const fn parse_u64(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }

    let (radix, mut i) = if raw.len() >= 2 && raw[0] == b'0' && (raw[1] == b'x' || raw[1] == b'X') {
        (16u64, 2usize)
    } else {
        (10u64, 0usize)
    };

    let mut acc: u64 = 0;
    let mut saw_digit = false;
    while i < raw.len() {
        let b = raw[i];
        i += 1;
        if b == b'_' {
            continue;
        }
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' if radix == 16 => (b - b'a' + 10) as u64,
            b'A'..=b'F' if radix == 16 => (b - b'A' + 10) as u64,
            _ => return None,
        };
        let Some(next) = acc.checked_mul(radix) else {
            return None;
        };
        let Some(next) = next.checked_add(digit) else {
            return None;
        };
        acc = next;
        saw_digit = true;
    }

    if saw_digit { Some(acc) } else { None }
}

#[must_use]
#[allow(clippy::cast_possible_truncation)]
const fn parse_u32(raw: &[u8]) -> Option<u32> {
    match parse_u64(raw) {
        Some(v) if v <= u32::MAX as u64 => Some(v as u32),
        _ => None,
    }
}
