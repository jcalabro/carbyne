//! Terminal UI renderers: ANSI- & Unicode-width-aware tables, progress bars, and sparklines.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use crate::ansi::visible_display_width;

/// Maximum columns supported by [`render_table`] without heap allocation.
pub const MAX_TABLE_COLS: usize = 32;

/// Horizontal cell alignment inside a rendered table column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Align {
    #[default]
    Left,

    Center,
    Right,
}

/// Table border preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BorderStyle {
    /// Space-separated columns, no border glyphs.
    Plain,

    /// Pure 7-bit ASCII box (`+`, `-`, `|`).
    Ascii,

    /// Unicode box-drawing (`┌`, `─`, `┬`, `┐`, `│`, `├`, `┼`, `┤`, `└`, `┴`, `┘`).
    #[default]
    UnicodeBox,

    /// Unicode box-drawing with rounded outer corners (`╭`, `╮`, `╰`, `╯`).
    Rounded,

    /// GitHub-flavored Markdown pipe table.
    Markdown,
}

struct BoxGlyphs {
    tl: &'static str,
    tm: &'static str,
    tr: &'static str,
    ml: &'static str,
    mm: &'static str,
    mr: &'static str,
    bl: &'static str,
    bm: &'static str,
    br: &'static str,
    h: &'static str,
    v: &'static str,
}

const ASCII_GLYPHS: BoxGlyphs = BoxGlyphs {
    tl: "+",
    tm: "+",
    tr: "+",
    ml: "+",
    mm: "+",
    mr: "+",
    bl: "+",
    bm: "+",
    br: "+",
    h: "-",
    v: "|",
};

const UNICODE_GLYPHS: BoxGlyphs = BoxGlyphs {
    tl: "┌",
    tm: "┬",
    tr: "┐",
    ml: "├",
    mm: "┼",
    mr: "┤",
    bl: "└",
    bm: "┴",
    br: "┘",
    h: "─",
    v: "│",
};

const ROUNDED_GLYPHS: BoxGlyphs = BoxGlyphs {
    tl: "╭",
    tm: "┬",
    tr: "╮",
    ml: "├",
    mm: "┼",
    mr: "┤",
    bl: "╰",
    bm: "┴",
    br: "╯",
    h: "─",
    v: "│",
};

fn put_spaces(count: usize, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    for _ in 0..count {
        out.put_u8(b' ')?;
    }

    Ok(())
}

fn write_rule(
    widths: &[usize],
    left: &str,
    mid: &str,
    right: &str,
    fill: &str,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let _ = out.put_slice(left.as_bytes())?;
    for (idx, &w) in widths.iter().enumerate() {
        if idx > 0 {
            let _ = out.put_slice(mid.as_bytes())?;
        }

        for _ in 0..(w + 2) {
            let _ = out.put_slice(fill.as_bytes())?;
        }
    }

    let _ = out.put_slice(right.as_bytes())?;
    out.put_u8(b'\n')
}

fn write_cell(
    text: &str,
    col_width: usize,
    align: Align,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let vis = visible_display_width(text);
    let pad = col_width.saturating_sub(vis);
    let (left_pad, right_pad) = match align {
        Align::Left => (0, pad),
        Align::Right => (pad, 0),
        Align::Center => (pad / 2, pad - pad / 2),
    };

    put_spaces(left_pad, out)?;
    let _ = out.put_slice(text.as_bytes())?;
    put_spaces(right_pad, out)
}

fn write_row(
    cells: &[&str],
    widths: &[usize],
    aligns: &[Align],
    border_v: Option<&str>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    if let Some(v) = border_v {
        let _ = out.put_slice(v.as_bytes())?;
    }

    for (col_idx, &w) in widths.iter().enumerate() {
        let text = cells.get(col_idx).copied().unwrap_or("");
        let align = aligns.get(col_idx).copied().unwrap_or(Align::Left);
        if let Some(v) = border_v {
            out.put_u8(b' ')?;
            write_cell(text, w, align, out)?;
            out.put_u8(b' ')?;
            let _ = out.put_slice(v.as_bytes())?;
        } else {
            if col_idx > 0 {
                let _ = out.put_slice(b"  ")?;
            }

            write_cell(text, w, align, out)?;
        }
    }

    out.put_u8(b'\n')
}

/// Renders an ANSI- and Unicode-width-aware table into `out`.
///
/// Supports up to [`MAX_TABLE_COLS`] columns with zero heap allocation.
pub fn render_table(
    headers: &[&str],
    rows: &[&[&str]],
    aligns: &[Align],
    style: BorderStyle,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let start_len = out.len();
    let mut ncols = headers.len();
    for row in rows {
        ncols = ncols.max(row.len());
    }

    ncols = ncols.min(MAX_TABLE_COLS);
    if ncols == 0 {
        return Ok(0);
    }

    let mut widths = [0usize; MAX_TABLE_COLS];
    for (i, &h) in headers.iter().take(ncols).enumerate() {
        if let Some(w) = widths.get_mut(i) {
            *w = (*w).max(visible_display_width(h));
        }
    }

    for row in rows {
        for (i, &cell) in row.iter().take(ncols).enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(visible_display_width(cell));
            }
        }
    }

    let col_widths = widths.get(..ncols).unwrap_or(&[]);

    match style {
        BorderStyle::Plain => {
            if !headers.is_empty() {
                write_row(headers, col_widths, aligns, None, out)?;
            }

            for row in rows {
                write_row(row, col_widths, aligns, None, out)?;
            }
        }
        BorderStyle::Markdown => {
            if !headers.is_empty() {
                write_row(headers, col_widths, aligns, Some("|"), out)?;
                out.put_u8(b'|')?;
                for (i, &w) in col_widths.iter().enumerate() {
                    let align = aligns.get(i).copied().unwrap_or(Align::Left);
                    let dashes = w.max(3);
                    out.put_u8(b' ')?;

                    match align {
                        Align::Left => {
                            for _ in 0..dashes {
                                out.put_u8(b'-')?;
                            }
                        }
                        Align::Right => {
                            for _ in 0..(dashes - 1) {
                                out.put_u8(b'-')?;
                            }

                            out.put_u8(b':')?;
                        }
                        Align::Center => {
                            out.put_u8(b':')?;
                            for _ in 0..(dashes - 2) {
                                out.put_u8(b'-')?;
                            }

                            out.put_u8(b':')?;
                        }
                    }

                    let _ = out.put_slice(b" |")?;
                }

                out.put_u8(b'\n')?;
            }

            for row in rows {
                write_row(row, col_widths, aligns, Some("|"), out)?;
            }
        }
        BorderStyle::Ascii | BorderStyle::UnicodeBox | BorderStyle::Rounded => {
            let g = match style {
                BorderStyle::Ascii => &ASCII_GLYPHS,
                BorderStyle::Rounded => &ROUNDED_GLYPHS,
                _ => &UNICODE_GLYPHS,
            };

            write_rule(col_widths, g.tl, g.tm, g.tr, g.h, out)?;
            if !headers.is_empty() {
                write_row(headers, col_widths, aligns, Some(g.v), out)?;
                write_rule(col_widths, g.ml, g.mm, g.mr, g.h, out)?;
            }

            for row in rows {
                write_row(row, col_widths, aligns, Some(g.v), out)?;
            }

            write_rule(col_widths, g.bl, g.bm, g.br, g.h, out)?;
        }
    }

    Ok(out.len() - start_len)
}

const EIGHTH_BLOCKS: [&str; 8] = [" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
const SPARK_UNICODE: [&str; 8] = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
const SPARK_ASCII: [u8; 8] = *b"._-:=+*#";

fn put_u64_padded3(pct: u64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let clamped = pct.min(100);
    if clamped < 10 {
        let _ = out.put_slice(b"  ")?;
        out.put_u8(b'0' + (clamped as u8))
    } else if clamped < 100 {
        out.put_u8(b' ')?;
        out.put_u8(b'0' + ((clamped / 10) as u8))?;
        out.put_u8(b'0' + ((clamped % 10) as u8))
    } else {
        let _ = out.put_slice(b"100")?;
        Ok(())
    }
}

/// Renders a single-line progress bar `[████▋   ]  58%` into `out`.
///
/// When `unicode` is `true`, uses 1/8th-block sub-character precision (`▏`..`█`).
pub fn format_progress_bar(
    current: u64,
    total: u64,
    bar_width: usize,
    unicode: bool,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let start = out.len();
    let width = bar_width.max(1);
    let clamped = if total == 0 { 0 } else { current.min(total) };

    let total_eighths = if total == 0 {
        0u128
    } else {
        (u128::from(clamped) * (width as u128) * 8) / u128::from(total)
    };

    #[allow(clippy::cast_possible_truncation)]
    let full_cells = (total_eighths / 8) as usize;
    #[allow(clippy::cast_possible_truncation)]
    let rem_eighths = (total_eighths % 8) as usize;

    out.put_u8(b'[')?;
    for i in 0..width {
        if i < full_cells {
            if unicode {
                let _ = out.put_slice("█".as_bytes())?;
            } else {
                out.put_u8(b'#')?;
            }
        } else if i == full_cells && rem_eighths > 0 {
            if unicode {
                let glyph = EIGHTH_BLOCKS.get(rem_eighths).copied().unwrap_or(" ");
                let _ = out.put_slice(glyph.as_bytes())?;
            } else if rem_eighths >= 4 {
                out.put_u8(b'=')?;
            } else {
                out.put_u8(b'-')?;
            }
        } else if unicode {
            out.put_u8(b' ')?;
        } else {
            out.put_u8(b'-')?;
        }
    }

    let _ = out.put_slice(b"] ")?;
    let pct = if total == 0 {
        0u64
    } else {
        #[allow(clippy::cast_possible_truncation)]
        let p = ((u128::from(clamped) * 100) / u128::from(total)) as u64;
        p
    };

    put_u64_padded3(pct, out)?;
    out.put_u8(b'%')?;
    Ok(out.len() - start)
}

/// Renders an inline sparkline (`▁▂▃▄▅▆▇█` or ASCII fallback) over `values` into `out`.
pub fn format_sparkline(
    values: &[u64],
    unicode: bool,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let start = out.len();
    if values.is_empty() {
        return Ok(0);
    }

    let mut min_v = u64::MAX;
    let mut max_v = 0u64;
    for &v in values {
        min_v = min_v.min(v);
        max_v = max_v.max(v);
    }

    let span = max_v.saturating_sub(min_v);

    for &v in values {
        let level = if span == 0 {
            if v == 0 { 0usize } else { 3usize }
        } else {
            #[allow(clippy::cast_possible_truncation)]
            let idx = ((u128::from(v - min_v) * 7) / u128::from(span)) as usize;
            idx.min(7)
        };

        if unicode {
            let glyph = SPARK_UNICODE.get(level).copied().unwrap_or("▁");
            let _ = out.put_slice(glyph.as_bytes())?;
        } else {
            let ch = SPARK_ASCII.get(level).copied().unwrap_or(b'.');
            out.put_u8(ch)?;
        }
    }

    Ok(out.len() - start)
}
