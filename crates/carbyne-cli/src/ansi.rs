//! ANSI / 256-color / `TrueColor` styling, `NO_COLOR` policy, ANSI stripping, and visible width.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_sys::ProcessArgs;
use carbyne_text::char_display_width;

/// Color output policy respecting `NO_COLOR` and `CLICOLOR_FORCE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorMode {
    /// Emit ANSI escape sequences whenever stdout/stderr is a TTY and `NO_COLOR` is unset.
    Auto,

    /// Always emit ANSI escape sequences.
    Always,

    /// Never emit ANSI escape sequences.
    Never,
}

impl ColorMode {
    /// Resolves effective color mode from environment variables (`NO_COLOR`, `CLICOLOR_FORCE`, `TERM`)
    /// and caller-supplied TTY status.
    #[must_use]
    pub fn resolve(self, args: &ProcessArgs, is_tty: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => {
                // https://no-color.org/: present and non-empty disables ANSI color.
                if args.env(b"NO_COLOR").is_some_and(|v| !v.is_empty()) {
                    return false;
                }

                if args
                    .env(b"CLICOLOR_FORCE")
                    .is_some_and(|v| !v.is_empty() && v != b"0")
                {
                    return true;
                }

                if args.env(b"TERM") == Some(b"dumb") {
                    return false;
                }

                is_tty
            }
        }
    }
}

/// Terminal foreground or background color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AnsiColor {
    #[default]
    Default,

    /// Standard 16 ANSI colors (`0..8` normal, `8..16` bright).
    Ansi16(u8),

    /// 256-color xterm palette index (`0..=255`).
    Ansi256(u8),

    /// 24-bit `TrueColor` RGB.
    Rgb(u8, u8, u8),
}

impl AnsiColor {
    pub const BLACK: Self = Self::Ansi16(0);
    pub const RED: Self = Self::Ansi16(1);
    pub const GREEN: Self = Self::Ansi16(2);
    pub const YELLOW: Self = Self::Ansi16(3);
    pub const BLUE: Self = Self::Ansi16(4);
    pub const MAGENTA: Self = Self::Ansi16(5);
    pub const CYAN: Self = Self::Ansi16(6);
    pub const WHITE: Self = Self::Ansi16(7);
    pub const BRIGHT_BLACK: Self = Self::Ansi16(8);
    pub const BRIGHT_RED: Self = Self::Ansi16(9);
    pub const BRIGHT_GREEN: Self = Self::Ansi16(10);
    pub const BRIGHT_YELLOW: Self = Self::Ansi16(11);
    pub const BRIGHT_BLUE: Self = Self::Ansi16(12);
    pub const BRIGHT_MAGENTA: Self = Self::Ansi16(13);
    pub const BRIGHT_CYAN: Self = Self::Ansi16(14);
    pub const BRIGHT_WHITE: Self = Self::Ansi16(15);
}

const FLAG_BOLD: u8 = 1 << 0;
const FLAG_DIM: u8 = 1 << 1;
const FLAG_ITALIC: u8 = 1 << 2;
const FLAG_UNDERLINE: u8 = 1 << 3;
const FLAG_REVERSE: u8 = 1 << 4;
const FLAG_STRIKE: u8 = 1 << 5;

/// Composable terminal text style (foreground, background, SGR attributes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Style {
    pub fg: AnsiColor,
    pub bg: AnsiColor,
    flags: u8,
}

impl Style {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            fg: AnsiColor::Default,
            bg: AnsiColor::Default,
            flags: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn fg(mut self, color: AnsiColor) -> Self {
        self.fg = color;
        self
    }

    #[must_use]
    #[inline]
    pub const fn bg(mut self, color: AnsiColor) -> Self {
        self.bg = color;
        self
    }

    #[must_use]
    #[inline]
    pub const fn bold(mut self) -> Self {
        self.flags |= FLAG_BOLD;
        self
    }

    #[must_use]
    #[inline]
    pub const fn dim(mut self) -> Self {
        self.flags |= FLAG_DIM;
        self
    }

    #[must_use]
    #[inline]
    pub const fn italic(mut self) -> Self {
        self.flags |= FLAG_ITALIC;
        self
    }

    #[must_use]
    #[inline]
    pub const fn underline(mut self) -> Self {
        self.flags |= FLAG_UNDERLINE;
        self
    }

    #[must_use]
    #[inline]
    pub const fn reverse(mut self) -> Self {
        self.flags |= FLAG_REVERSE;
        self
    }

    #[must_use]
    #[inline]
    pub const fn strike(mut self) -> Self {
        self.flags |= FLAG_STRIKE;
        self
    }

    #[must_use]
    #[inline]
    pub const fn is_plain(self) -> bool {
        self.flags == 0
            && matches!(self.fg, AnsiColor::Default)
            && matches!(self.bg, AnsiColor::Default)
    }

    /// Emits the SGR escape sequence for this style into `out`.
    pub fn write_prefix(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        if self.is_plain() {
            return Ok(());
        }

        let _ = out.put_slice(b"\x1b[")?;
        let mut need_sep = false;

        let attrs: [(u8, u8); 6] = [
            (FLAG_BOLD, 1),
            (FLAG_DIM, 2),
            (FLAG_ITALIC, 3),
            (FLAG_UNDERLINE, 4),
            (FLAG_REVERSE, 7),
            (FLAG_STRIKE, 9),
        ];

        for (bit, code) in attrs {
            if (self.flags & bit) != 0 {
                if need_sep {
                    out.put_u8(b';')?;
                }

                put_u8_dec(code, out)?;
                need_sep = true;
            }
        }

        write_color_sgr(self.fg, false, &mut need_sep, out)?;
        write_color_sgr(self.bg, true, &mut need_sep, out)?;
        out.put_u8(b'm')?;
        Ok(())
    }
}

fn put_u8_dec(n: u8, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    if n >= 100 {
        out.put_u8(b'0' + n / 100)?;
        out.put_u8(b'0' + (n / 10) % 10)?;
        out.put_u8(b'0' + n % 10)
    } else if n >= 10 {
        out.put_u8(b'0' + n / 10)?;
        out.put_u8(b'0' + n % 10)
    } else {
        out.put_u8(b'0' + n)
    }
}

fn write_color_sgr(
    color: AnsiColor,
    is_bg: bool,
    need_sep: &mut bool,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    match color {
        AnsiColor::Default => Ok(()),
        AnsiColor::Ansi16(idx) => {
            if *need_sep {
                out.put_u8(b';')?;
            }

            let base = if is_bg { 40u8 } else { 30u8 };
            let code = if idx < 8 {
                base + idx
            } else {
                base + 60 + (idx & 7)
            };

            put_u8_dec(code, out)?;
            *need_sep = true;
            Ok(())
        }
        AnsiColor::Ansi256(idx) => {
            if *need_sep {
                out.put_u8(b';')?;
            }

            let _ = out.put_slice(if is_bg { b"48;5;" } else { b"38;5;" })?;
            put_u8_dec(idx, out)?;
            *need_sep = true;
            Ok(())
        }
        AnsiColor::Rgb(r, g, b) => {
            if *need_sep {
                out.put_u8(b';')?;
            }

            let _ = out.put_slice(if is_bg { b"48;2;" } else { b"38;2;" })?;
            put_u8_dec(r, out)?;
            out.put_u8(b';')?;
            put_u8_dec(g, out)?;
            out.put_u8(b';')?;
            put_u8_dec(b, out)?;
            *need_sep = true;
            Ok(())
        }
    }
}

/// Zero-allocation styled terminal writer wrapping a [`ByteBuf`].
#[derive(Debug)]
pub struct AnsiWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
    color_enabled: bool,
}

impl<'a, 'b> AnsiWriter<'a, 'b> {
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>, color_enabled: bool) -> Self {
        Self { out, color_enabled }
    }

    #[must_use]
    #[inline]
    pub const fn color_enabled(&self) -> bool {
        self.color_enabled
    }

    /// Writes plain unstyled text.
    pub fn write_str(&mut self, text: &str) -> Result<(), CapError> {
        let _ = self.out.put_slice(text.as_bytes())?;
        Ok(())
    }

    /// Writes `text` wrapped in SGR `style` + reset (`\x1b[0m`) when color is enabled.
    pub fn write_styled(&mut self, style: Style, text: &str) -> Result<(), CapError> {
        if self.color_enabled && !style.is_plain() {
            style.write_prefix(self.out)?;
            let _ = self.out.put_slice(text.as_bytes())?;
            let _ = self.out.put_slice(b"\x1b[0m")?;
        } else {
            let _ = self.out.put_slice(text.as_bytes())?;
        }

        Ok(())
    }
}

/// Returns the byte length of an ANSI escape sequence starting at `bytes[0] == 0x1B`, if present.
fn ansi_seq_len(bytes: &[u8]) -> usize {
    if bytes.first().copied() != Some(0x1B) {
        return 0;
    }

    match bytes.get(1).copied() {
        Some(b'[') => {
            // CSI: ESC [ params intermediate final (final in 0x40..=0x7E)
            let mut i = 2usize;
            while let Some(&b) = bytes.get(i) {
                i += 1;
                if (0x40..=0x7E).contains(&b) {
                    return i;
                }
            }

            bytes.len()
        }
        Some(b']') => {
            // OSC: ESC ] ... (BEL 0x07 | ST ESC \)
            let mut i = 2usize;
            while let Some(&b) = bytes.get(i) {
                if b == 0x07 {
                    return i + 1;
                }

                if b == 0x1B && bytes.get(i + 1).copied() == Some(b'\\') {
                    return i + 2;
                }

                i += 1;
            }

            bytes.len()
        }
        Some(_) => 2,
        None => 1,
    }
}

/// Strips ANSI escape sequences (CSI, OSC, and 2-byte ESC) from `input` into `out`.
pub fn strip_ansi(input: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let start = out.len();
    let mut i = 0usize;
    while i < input.len() {
        let rem = input.get(i..).unwrap_or(&[]);
        if rem.first().copied() == Some(0x1B) {
            i += ansi_seq_len(rem);
        } else {
            let next_esc = rem.iter().position(|&b| b == 0x1B).unwrap_or(rem.len());
            if let Some(chunk) = rem.get(..next_esc) {
                let _ = out.put_slice(chunk)?;
            }

            i += next_esc;
        }
    }

    Ok(out.len() - start)
}

/// Computes the terminal display column width of `s`, ignoring ANSI escape sequences and
/// honoring Unicode East Asian Wide / combining character widths via `carbyne-text`.
#[must_use]
pub fn visible_display_width(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut width = 0usize;

    while i < bytes.len() {
        let rem = bytes.get(i..).unwrap_or(&[]);
        if rem.first().copied() == Some(0x1B) {
            i += ansi_seq_len(rem);
        } else {
            let next_esc = rem.iter().position(|&b| b == 0x1B).unwrap_or(rem.len());
            if let Some(chunk) = s.get(i..i + next_esc) {
                for ch in chunk.chars() {
                    width = width.saturating_add(usize::from(char_display_width(ch).unwrap_or(0)));
                }
            }

            i += next_esc;
        }
    }

    width
}
