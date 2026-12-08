//! Strict **YAML 1.2 Core Schema** codec following the unified **A + B + C** pattern:
//! - **Layer A**: zero-allocation streaming [`YamlReader`] and [`YamlWriter`]
//! - **Layer B**: caller-`Arena` DOM [`YamlValue`] (`parse_document_in` / `write_document`)
//! - **Layer C**: declarative [`yaml_struct!`] macro
//!
//! Security & Spec Guarantees:
//! - Strictly implements **YAML 1.2.2 Core Schema**: `yes`/`no`/`on`/`off`/`y`/`n` are ALWAYS
//!   strings (zero YAML 1.1 implicit-typing footguns), and `010` is decimal `10` (octal is `0o10`).
//! - Explicit `DoS` budgets ([`YamlLimits`]: `max_depth`, `max_anchors`, `max_expanded_nodes`)
//!   defeat billion-laughs alias expansion bombs and stack exhaustion.

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, FixedVec, InlineVec};
use carbyne_text::{SourceSpan, format_f64, parse_f64, validate_utf8};

/// Explicit DoS-mitigation budgets for YAML 1.2 parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlLimits {
    pub max_depth: usize,
    pub max_anchors: usize,
    pub max_expanded_nodes: usize,
}

impl YamlLimits {
    pub const DEFAULT: Self = Self {
        max_depth: 64,
        max_anchors: 64,
        max_expanded_nodes: 4096,
    };
}

impl Default for YamlLimits {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Category of YAML 1.2 error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum YamlErrorKind {
    UnexpectedEof,
    UnexpectedToken,
    InvalidUtf8,
    TabIndentation,
    InvalidIndentation,
    InvalidEscape,
    UnclosedQuote,
    DuplicateKey,
    UnknownAlias,
    CyclicAlias,
    MaxDepthExceeded,
    MaxAnchorsExceeded,
    MaxExpandedNodesExceeded,
    TypeMismatch,
    MissingField,
    Capacity,
    Alloc,
}

/// YAML error annotated with [`SourceSpan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct YamlError {
    pub kind: YamlErrorKind,
    pub span: SourceSpan,
}

impl core::fmt::Display for YamlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "YAML error ({:?}) at byte {}",
            self.kind,
            self.span.start()
        )
    }
}

impl core::error::Error for YamlError {}

impl YamlError {
    #[must_use]
    #[inline]
    pub const fn at(kind: YamlErrorKind, offset: usize) -> Self {
        Self {
            kind,
            span: SourceSpan::point(offset),
        }
    }
}

impl From<CapError> for YamlError {
    #[inline]
    fn from(_: CapError) -> Self {
        Self::at(YamlErrorKind::Capacity, 0)
    }
}

impl From<AllocError> for YamlError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::at(YamlErrorKind::Alloc, 0)
    }
}

// =============================================================================
// YAML 1.2 Core Schema Scalar Resolution (YAML 1.2.2 §10.3.2)
// =============================================================================

/// Resolves an **unquoted** plain scalar strictly according to YAML 1.2.2 Core Schema.
///
/// Explicitly rejects YAML 1.1 implicit typing (`yes`, `no`, `on`, `off`, `y`, `n` remain `Str`)
/// and legacy leading-zero octal (`010` parses as decimal `10`, while `0o10` is octal `8`).
#[must_use]
pub fn resolve_core_scalar(raw: &str) -> YamlValue<'_> {
    match raw {
        "" | "~" | "null" | "Null" | "NULL" => return YamlValue::Null,
        "true" | "True" | "TRUE" => return YamlValue::Bool(true),
        "false" | "False" | "FALSE" => return YamlValue::Bool(false),
        ".inf" | "+.inf" | ".Inf" | "+.Inf" | ".INF" | "+.INF" => {
            return YamlValue::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return YamlValue::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return YamlValue::Float(f64::NAN),
        _ => {}
    }

    let bytes = raw.as_bytes();
    if let Some(hex) = raw.strip_prefix("0x")
        && !hex.is_empty()
        && let Ok(v) = u64::from_str_radix(hex, 16)
        && let Ok(i) = i64::try_from(v)
    {
        return YamlValue::Int(i);
    }

    if let Some(oct) = raw.strip_prefix("0o")
        && !oct.is_empty()
        && let Ok(v) = u64::from_str_radix(oct, 8)
        && let Ok(i) = i64::try_from(v)
    {
        return YamlValue::Int(i);
    }

    // Strict decimal integer: `[-+]?[0-9]+`
    if let Some(i) = parse_yaml_dec_int(bytes) {
        return YamlValue::Int(i);
    }

    // Strict Core Schema float: `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`
    if is_yaml_float_syntax(bytes)
        && let Ok(f) = parse_f64(bytes)
    {
        return YamlValue::Float(f);
    }

    YamlValue::Str(raw)
}

fn parse_yaml_dec_int(bytes: &[u8]) -> Option<i64> {
    let (neg, body) = match bytes.first() {
        Some(b'+') => (false, bytes.get(1..)?),
        Some(b'-') => (true, bytes.get(1..)?),
        _ => (false, bytes),
    };

    if body.is_empty() {
        return None;
    }

    let mut mag = 0u64;
    for &b in body {
        if !b.is_ascii_digit() {
            return None;
        }

        mag = mag.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }

    if neg {
        if mag == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            Some(-i64::try_from(mag).ok()?)
        }
    } else {
        i64::try_from(mag).ok()
    }
}

fn is_yaml_float_syntax(bytes: &[u8]) -> bool {
    let body = match bytes.first() {
        Some(b'+' | b'-') => bytes.get(1..).unwrap_or(&[]),
        _ => bytes,
    };

    if body.is_empty() {
        return false;
    }

    let mut i = 0usize;
    let mut has_digits_before = false;
    while body.get(i).is_some_and(u8::is_ascii_digit) {
        has_digits_before = true;
        i += 1;
    }

    let mut has_dot = false;
    let mut has_digits_after = false;
    if body.get(i) == Some(&b'.') {
        has_dot = true;
        i += 1;
        while body.get(i).is_some_and(u8::is_ascii_digit) {
            has_digits_after = true;
            i += 1;
        }
    }

    if !has_digits_before && !has_digits_after {
        return false;
    }

    let mut has_exp = false;
    if matches!(body.get(i), Some(b'e' | b'E')) {
        has_exp = true;
        i += 1;
        if matches!(body.get(i), Some(b'+' | b'-')) {
            i += 1;
        }

        let exp_start = i;
        while body.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }

        if i == exp_start {
            return false;
        }
    }

    (has_dot || has_exp) && i == body.len()
}

// =============================================================================
// Layer B DOM Value
// =============================================================================

/// Caller-`Arena` YAML 1.2 Core Schema DOM value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum YamlValue<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'a str),
    Seq(&'a [Self]),
    Map(&'a [(&'a str, Self)]),
}

impl<'a> YamlValue<'a> {
    #[must_use]
    #[inline]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    #[must_use]
    #[inline]
    pub const fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Int(v) => u64::try_from(v).ok(),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Float(f) => Some(f),
            Self::Int(i) =>
            {
                #[allow(clippy::cast_precision_loss)]
                Some(i as f64)
            }
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_str(&self) -> Option<&'a str> {
        match *self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_seq(&self) -> Option<&'a [Self]> {
        match *self {
            Self::Seq(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_map(&self) -> Option<&'a [(&'a str, Self)]> {
        match *self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a Self> {
        let entries = self.as_map()?;
        for (k, v) in entries {
            if *k == key {
                return Some(v);
            }
        }

        None
    }
}

// =============================================================================
// Layer A: Streaming Event Reader & Indented Block Writer
// =============================================================================

/// Streaming event produced by [`YamlReader::next_event`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum YamlEvent<'a> {
    MapStart,
    MapEnd,
    SeqStart,
    SeqEnd,
    Key(&'a str),
    Value(YamlValue<'a>),
}

/// Zero-allocation streaming YAML 1.2 reader yielding depth-first [`YamlEvent`]s over a parsed
/// document (backed by caller-provided `Arena`/`Scratch`).
#[derive(Debug)]
pub struct YamlReader<'a> {
    stack: InlineVec<WalkFrame<'a>, 64>,
}

#[derive(Debug, Clone, Copy)]
enum WalkFrame<'a> {
    Single(YamlValue<'a>),

    Map {
        entries: &'a [(&'a str, YamlValue<'a>)],
        idx: usize,
        emit_val: bool,
    },

    Seq {
        items: &'a [YamlValue<'a>],
        idx: usize,
    },
}

impl<'a> YamlReader<'a> {
    /// Parses `input` under `limits` and returns a streaming [`YamlEvent`] pull-reader.
    pub fn new_in(
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        input: &'a [u8],
        limits: YamlLimits,
    ) -> Result<Self, YamlError> {
        let root = parse_document_in(arena, scratch, input, limits)?;
        let mut stack = InlineVec::new();
        let _ = stack.try_push(WalkFrame::Single(root));
        Ok(Self { stack })
    }

    /// Pulls the next [`YamlEvent`] in pre-order traversal.
    pub fn next_event(&mut self) -> Option<YamlEvent<'a>> {
        let top = self.stack.pop()?;
        match top {
            WalkFrame::Single(v) => match v {
                YamlValue::Map(entries) => {
                    let _ = self.stack.try_push(WalkFrame::Map {
                        entries,
                        idx: 0,
                        emit_val: false,
                    });

                    Some(YamlEvent::MapStart)
                }
                YamlValue::Seq(items) => {
                    let _ = self.stack.try_push(WalkFrame::Seq { items, idx: 0 });
                    Some(YamlEvent::SeqStart)
                }
                scalar => Some(YamlEvent::Value(scalar)),
            },
            WalkFrame::Map {
                entries,
                idx,
                emit_val,
            } => {
                let Some(&(k, v)) = entries.get(idx) else {
                    return Some(YamlEvent::MapEnd);
                };

                if emit_val {
                    let _ = self.stack.try_push(WalkFrame::Map {
                        entries,
                        idx: idx + 1,
                        emit_val: false,
                    });

                    match v {
                        YamlValue::Map(sub) => {
                            let _ = self.stack.try_push(WalkFrame::Map {
                                entries: sub,
                                idx: 0,
                                emit_val: false,
                            });

                            Some(YamlEvent::MapStart)
                        }
                        YamlValue::Seq(sub) => {
                            let _ = self.stack.try_push(WalkFrame::Seq { items: sub, idx: 0 });
                            Some(YamlEvent::SeqStart)
                        }
                        scalar => Some(YamlEvent::Value(scalar)),
                    }
                } else {
                    let _ = self.stack.try_push(WalkFrame::Map {
                        entries,
                        idx,
                        emit_val: true,
                    });

                    Some(YamlEvent::Key(k))
                }
            }
            WalkFrame::Seq { items, idx } => {
                let Some(&v) = items.get(idx) else {
                    return Some(YamlEvent::SeqEnd);
                };

                let _ = self.stack.try_push(WalkFrame::Seq {
                    items,
                    idx: idx + 1,
                });

                match v {
                    YamlValue::Map(sub) => {
                        let _ = self.stack.try_push(WalkFrame::Map {
                            entries: sub,
                            idx: 0,
                            emit_val: false,
                        });

                        Some(YamlEvent::MapStart)
                    }
                    YamlValue::Seq(sub) => {
                        let _ = self.stack.try_push(WalkFrame::Seq { items: sub, idx: 0 });
                        Some(YamlEvent::SeqStart)
                    }
                    scalar => Some(YamlEvent::Value(scalar)),
                }
            }
        }
    }
}

// =============================================================================
// Core YAML 1.2 Parser Implementation
// =============================================================================

struct AnchorEntry<'a> {
    name: &'a str,
    value: YamlValue<'a>,
    node_weight: usize,
}

struct Parser<'a, 's> {
    input: &'a [u8],
    pos: usize,
    limits: YamlLimits,
    anchors: FixedVec<'s, AnchorEntry<'a>>,
    expanded_nodes: usize,
}

impl<'a, 's> Parser<'a, 's> {
    fn new(input: &'a [u8], limits: YamlLimits, sc: &mut Arena<'s>) -> Result<Self, YamlError> {
        let _ = validate_utf8(input)
            .map_err(|e| YamlError::at(YamlErrorKind::InvalidUtf8, e.valid_up_to))?;
        let anchors = FixedVec::new_in(sc, limits.max_anchors)?;
        Ok(Self {
            input,
            pos: 0,
            limits,
            anchors,
            expanded_nodes: 0,
        })
    }

    #[inline]
    const fn charge_nodes(&mut self, n: usize, err_pos: usize) -> Result<(), YamlError> {
        self.expanded_nodes = self.expanded_nodes.saturating_add(n);
        if self.expanded_nodes > self.limits.max_expanded_nodes {
            return Err(YamlError::at(
                YamlErrorKind::MaxExpandedNodesExceeded,
                err_pos,
            ));
        }

        Ok(())
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    #[inline]
    fn is_line_end(&self, idx: usize) -> bool {
        matches!(self.input.get(idx), None | Some(b'\n' | b'\r'))
    }

    /// Consumes spaces/tabs on the current line (not newlines).
    #[inline]
    fn skip_hws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    /// Consumes a `#` comment through the end of the current line (leaving newline unconsumed).
    #[inline]
    fn skip_comment_to_eol(&mut self) {
        if self.peek() == Some(b'#') {
            while !self.is_line_end(self.pos) {
                self.pos += 1;
            }
        }
    }

    #[inline]
    fn consume_newline(&mut self) -> bool {
        match self.peek() {
            Some(b'\r') if self.input.get(self.pos + 1) == Some(&b'\n') => {
                self.pos += 2;
                true
            }
            Some(b'\n' | b'\r') => {
                self.pos += 1;
                true
            }
            _ => false,
        }
    }

    /// Skips blank lines and comment-only lines, leaving `self.pos` at the start of the next
    /// content line (at column 0, before its leading spaces). Rejects tab indentation!
    fn skip_blank_and_comment_lines(&mut self) -> Result<(), YamlError> {
        loop {
            let line_start = self.pos;
            let mut i = line_start;
            while self.input.get(i) == Some(&b' ') {
                i += 1;
            }

            if self.input.get(i) == Some(&b'\t') {
                // Tab only allowed if the rest of the line is empty/comment.
                let mut j = i;
                while matches!(self.input.get(j), Some(b' ' | b'\t')) {
                    j += 1;
                }

                if self.is_line_end(j) || self.input.get(j) == Some(&b'#') {
                    self.pos = j;
                    self.skip_comment_to_eol();
                    if !self.consume_newline() {
                        return Ok(());
                    }

                    continue;
                }

                return Err(YamlError::at(YamlErrorKind::TabIndentation, i));
            }

            if self.input.get(i) == Some(&b'#') {
                self.pos = i;
                self.skip_comment_to_eol();
                if !self.consume_newline() {
                    return Ok(());
                }

                continue;
            }

            if self.is_line_end(i) {
                self.pos = i;
                if !self.consume_newline() {
                    return Ok(());
                }

                continue;
            }

            self.pos = line_start;
            return Ok(());
        }
    }

    /// Measures leading spaces from `self.pos` (assumes `self.pos` is at column 0).
    fn measure_indent(&self) -> Result<usize, YamlError> {
        let mut i = self.pos;
        while self.input.get(i) == Some(&b' ') {
            i += 1;
        }

        if self.input.get(i) == Some(&b'\t') {
            return Err(YamlError::at(YamlErrorKind::TabIndentation, i));
        }

        Ok(i - self.pos)
    }

    fn is_doc_marker_at(&self, pos: usize, marker: [u8; 3]) -> bool {
        self.input.get(pos..pos + 3) == Some(marker.as_slice())
            && matches!(
                self.input.get(pos + 3),
                None | Some(b' ' | b'\t' | b'\n' | b'\r')
            )
    }

    fn register_anchor(
        &mut self,
        name: &'a str,
        value: YamlValue<'a>,
        weight: usize,
        err_pos: usize,
    ) -> Result<(), YamlError> {
        // Re-defining an anchor overwrites previous binding per YAML 1.2.
        for slot in self.anchors.as_mut_slice() {
            if slot.name == name {
                slot.value = value;
                slot.node_weight = weight;
                return Ok(());
            }
        }

        if self
            .anchors
            .try_push(AnchorEntry {
                name,
                value,
                node_weight: weight,
            })
            .is_err()
        {
            return Err(YamlError::at(YamlErrorKind::MaxAnchorsExceeded, err_pos));
        }

        Ok(())
    }

    fn lookup_anchor(&mut self, name: &str, err_pos: usize) -> Result<YamlValue<'a>, YamlError> {
        for entry in self.anchors.as_slice() {
            if entry.name == name {
                let val = entry.value;
                let weight = entry.node_weight;
                self.charge_nodes(weight, err_pos)?;
                return Ok(val);
            }
        }

        Err(YamlError::at(YamlErrorKind::UnknownAlias, err_pos))
    }

    fn parse_anchor_name(&mut self) -> Result<&'a str, YamlError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(
                b,
                b' ' | b'\t' | b'\n' | b'\r' | b',' | b'[' | b']' | b'{' | b'}'
            ) {
                break;
            }

            self.pos += 1;
        }

        if self.pos == start {
            return Err(YamlError::at(YamlErrorKind::UnexpectedToken, start));
        }

        core::str::from_utf8(self.input.get(start..self.pos).unwrap_or(&[]))
            .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, start))
    }

    fn parse_root(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
    ) -> Result<YamlValue<'a>, YamlError> {
        self.skip_blank_and_comment_lines()?;
        if self.pos >= self.input.len() {
            return Ok(YamlValue::Null);
        }

        // Optional `---` document start marker
        if self.is_doc_marker_at(self.pos, *b"---") {
            self.pos += 3;
            self.skip_hws();
            self.skip_comment_to_eol();

            if self.consume_newline() {
                self.skip_blank_and_comment_lines()?;
            } else if self.pos < self.input.len() {
                // Inline document value on the same line as `---` (e.g. `--- 42`).
                return self.parse_inline_value(arena, sc, 0, 0);
            }
        }

        if self.pos >= self.input.len() || self.is_doc_marker_at(self.pos, *b"...") {
            return Ok(YamlValue::Null);
        }

        let indent = self.measure_indent()?;
        let val = self.parse_block_node(arena, sc, indent, 0)?;
        self.skip_blank_and_comment_lines()?;

        if self.is_doc_marker_at(self.pos, *b"...") {
            self.pos += 3;
            self.skip_hws();
            self.skip_comment_to_eol();
            let _ = self.consume_newline();
            self.skip_blank_and_comment_lines()?;
        }

        Ok(val)
    }

    /// Parses a block node starting at column 0 of the current line with known `indent`.
    fn parse_block_node(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        indent: usize,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        if depth > self.limits.max_depth {
            return Err(YamlError::at(YamlErrorKind::MaxDepthExceeded, self.pos));
        }

        let content_pos = self.pos + indent;
        if self.is_seq_entry_at(content_pos) {
            return self.parse_block_seq(arena, sc, indent, depth);
        }

        if self.line_has_mapping_colon(content_pos) {
            return self.parse_block_map(arena, sc, indent, depth);
        }

        self.pos = content_pos;
        let val = self.parse_inline_value(arena, sc, indent, depth)?;
        self.skip_hws();
        self.skip_comment_to_eol();
        let _ = self.consume_newline();
        Ok(val)
    }

    #[inline]
    fn is_seq_entry_at(&self, pos: usize) -> bool {
        self.input.get(pos) == Some(&b'-')
            && matches!(
                self.input.get(pos + 1),
                None | Some(b' ' | b'\t' | b'\n' | b'\r')
            )
            && !self.is_doc_marker_at(pos, *b"---")
    }

    /// Checks whether the current line (starting at `start`) is a block mapping entry `key: ...`.
    fn line_has_mapping_colon(&self, start: usize) -> bool {
        let Some(&first) = self.input.get(start) else {
            return false;
        };

        if matches!(first, b'[' | b'{' | b'*' | b'|' | b'>') {
            return false;
        }

        if first == b'"' || first == b'\'' {
            let q = first;
            let mut i = start + 1;
            while let Some(&b) = self.input.get(i) {
                if q == b'"' && b == b'\\' {
                    i += 2;
                    continue;
                }

                if q == b'\'' && b == b'\'' && self.input.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }

                if b == q {
                    let mut j = i + 1;
                    while matches!(self.input.get(j), Some(b' ' | b'\t')) {
                        j += 1;
                    }

                    return self.input.get(j) == Some(&b':')
                        && matches!(
                            self.input.get(j + 1),
                            None | Some(b' ' | b'\t' | b'\n' | b'\r')
                        );
                }

                if b == b'\n' || b == b'\r' {
                    return false;
                }

                i += 1;
            }

            return false;
        }

        let mut i = start;
        while let Some(&b) = self.input.get(i) {
            if b == b'\n' || b == b'\r' {
                return false;
            }

            if b == b'#' && i > start && matches!(self.input.get(i - 1), Some(b' ' | b'\t')) {
                return false;
            }

            if b == b':'
                && matches!(
                    self.input.get(i + 1),
                    None | Some(b' ' | b'\t' | b'\n' | b'\r')
                )
            {
                return true;
            }

            i += 1;
        }

        false
    }

    fn parse_block_seq(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        seq_indent: usize,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        let start_pos = self.pos;
        self.charge_nodes(1, start_pos)?;
        let mut local_sc = sc.checkpoint();
        let cap = self.input.len().saturating_sub(self.pos).min(4096) + 1;
        let mut items = FixedVec::<YamlValue<'a>>::new_in(&mut local_sc, cap)?;

        loop {
            self.skip_blank_and_comment_lines()?;
            if self.pos >= self.input.len() || self.is_doc_marker_at(self.pos, *b"...") {
                break;
            }

            let ind = self.measure_indent()?;
            if ind < seq_indent {
                break;
            }

            if ind > seq_indent {
                return Err(YamlError::at(YamlErrorKind::InvalidIndentation, self.pos));
            }

            let dash_pos = self.pos + ind;
            if !self.is_seq_entry_at(dash_pos) {
                break;
            }

            self.pos = dash_pos + 1; // consume '-'
            let mut spaces = 0usize;
            while self.peek() == Some(b' ') {
                self.pos += 1;
                spaces += 1;
            }

            self.skip_comment_to_eol();
            let item = if self.is_line_end(self.pos) {
                let _ = self.consume_newline();
                self.skip_blank_and_comment_lines()?;
                if self.pos >= self.input.len() {
                    YamlValue::Null
                } else {
                    let child_ind = self.measure_indent()?;
                    if child_ind > seq_indent {
                        self.parse_block_node(arena, &mut local_sc, child_ind, depth + 1)?
                    } else {
                        YamlValue::Null
                    }
                }
            } else if self.line_has_mapping_colon(self.pos) {
                // Compact sequence-of-mapping entry: `- key: value`
                let item_indent = seq_indent + 1 + spaces;
                self.parse_block_map_from_inline(arena, &mut local_sc, item_indent, depth + 1)?
            } else {
                let v = self.parse_inline_value(arena, &mut local_sc, seq_indent, depth + 1)?;
                self.skip_hws();
                self.skip_comment_to_eol();
                let _ = self.consume_newline();
                v
            };

            if items.try_push(item).is_err() {
                return Err(YamlError::at(YamlErrorKind::Capacity, self.pos));
            }
        }

        let mut dst = FixedVec::<YamlValue<'a>>::new_in(arena, items.len())?;
        let _ = dst.try_extend_copied(items.as_slice());
        Ok(YamlValue::Seq(dst.into_slice()))
    }

    fn parse_block_map(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        map_indent: usize,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        self.pos += map_indent;
        self.parse_block_map_from_inline(arena, sc, map_indent, depth)
    }

    fn parse_block_map_from_inline(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        map_indent: usize,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        let start_pos = self.pos;
        self.charge_nodes(1, start_pos)?;
        let mut local_sc = sc.checkpoint();
        let cap = self.input.len().saturating_sub(self.pos).min(4096) + 1;
        let mut pairs = FixedVec::<(&'a str, YamlValue<'a>)>::new_in(&mut local_sc, cap)?;
        let mut first_line = true;

        loop {
            if !first_line {
                self.skip_blank_and_comment_lines()?;
                if self.pos >= self.input.len() || self.is_doc_marker_at(self.pos, *b"...") {
                    break;
                }

                let ind = self.measure_indent()?;
                if ind < map_indent {
                    break;
                }

                if ind > map_indent {
                    return Err(YamlError::at(YamlErrorKind::InvalidIndentation, self.pos));
                }

                let content = self.pos + ind;
                if self.is_seq_entry_at(content) || !self.line_has_mapping_colon(content) {
                    break;
                }

                self.pos = content;
            }

            first_line = false;

            let key_pos = self.pos;
            let key = self.parse_mapping_key(arena)?;
            if pairs.as_slice().iter().any(|&(k, _)| k == key) {
                return Err(YamlError::at(YamlErrorKind::DuplicateKey, key_pos));
            }

            self.skip_hws();
            if self.peek() != Some(b':') {
                return Err(YamlError::at(YamlErrorKind::UnexpectedToken, self.pos));
            }

            self.pos += 1; // ':'
            self.skip_hws();

            // Optional anchor on the value line (`key: &anc\n  nested: 1`)
            let pending_anchor = if self.peek() == Some(b'&') {
                let apos = self.pos;
                self.pos += 1;
                let aname = self.parse_anchor_name()?;
                self.skip_hws();
                Some((aname, apos))
            } else {
                None
            };

            let nodes_before = self.expanded_nodes;
            self.skip_comment_to_eol();
            let val = if self.is_line_end(self.pos) {
                let _ = self.consume_newline();
                self.skip_blank_and_comment_lines()?;
                if self.pos >= self.input.len() || self.is_doc_marker_at(self.pos, *b"...") {
                    self.charge_nodes(1, self.pos)?;
                    YamlValue::Null
                } else {
                    let child_ind = self.measure_indent()?;
                    // YAML 1.2 allows block sequences under a mapping key at the SAME indent!
                    let seq_at_same =
                        child_ind == map_indent && self.is_seq_entry_at(self.pos + child_ind);
                    if child_ind > map_indent || seq_at_same {
                        self.parse_block_node(arena, &mut local_sc, child_ind, depth + 1)?
                    } else {
                        self.charge_nodes(1, self.pos)?;
                        YamlValue::Null
                    }
                }
            } else {
                let v = self.parse_inline_value(arena, &mut local_sc, map_indent, depth + 1)?;
                self.skip_hws();
                self.skip_comment_to_eol();
                let _ = self.consume_newline();
                v
            };

            if let Some((aname, apos)) = pending_anchor {
                let weight = self.expanded_nodes.saturating_sub(nodes_before).max(1);
                self.register_anchor(aname, val, weight, apos)?;
            }

            if pairs.try_push((key, val)).is_err() {
                return Err(YamlError::at(YamlErrorKind::Capacity, key_pos));
            }
        }

        let mut dst = FixedVec::<(&'a str, YamlValue<'a>)>::new_in(arena, pairs.len())?;
        let _ = dst.try_extend_copied(pairs.as_slice());
        Ok(YamlValue::Map(dst.into_slice()))
    }

    fn parse_mapping_key(&mut self, arena: &mut Arena<'a>) -> Result<&'a str, YamlError> {
        match self.peek() {
            Some(b'"') => self.parse_double_quoted(arena),
            Some(b'\'') => self.parse_single_quoted(arena),
            _ => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b == b'\n' || b == b'\r' {
                        break;
                    }

                    if b == b':'
                        && matches!(
                            self.input.get(self.pos + 1),
                            None | Some(b' ' | b'\t' | b'\n' | b'\r')
                        )
                    {
                        break;
                    }

                    self.pos += 1;
                }

                let mut end = self.pos;
                while end > start && matches!(self.input.get(end - 1), Some(b' ' | b'\t')) {
                    end -= 1;
                }

                core::str::from_utf8(self.input.get(start..end).unwrap_or(&[]))
                    .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, start))
            }
        }
    }

    fn parse_inline_value(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        parent_indent: usize,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        if depth > self.limits.max_depth {
            return Err(YamlError::at(YamlErrorKind::MaxDepthExceeded, self.pos));
        }

        self.skip_hws();

        // Optional leading anchor `&name value`
        let anchor = if self.peek() == Some(b'&') {
            let apos = self.pos;
            self.pos += 1;
            let name = self.parse_anchor_name()?;
            self.skip_hws();
            Some((name, apos))
        } else {
            None
        };

        let nodes_before = self.expanded_nodes;
        let val = match self.peek() {
            Some(b'*') => {
                let pos = self.pos;
                self.pos += 1;
                let name = self.parse_anchor_name()?;
                self.lookup_anchor(name, pos)?
            }
            Some(b'[') => self.parse_flow_seq(arena, sc, depth + 1)?,
            Some(b'{') => self.parse_flow_map(arena, sc, depth + 1)?,
            Some(b'"') => {
                self.charge_nodes(1, self.pos)?;
                YamlValue::Str(self.parse_double_quoted(arena)?)
            }
            Some(b'\'') => {
                self.charge_nodes(1, self.pos)?;
                YamlValue::Str(self.parse_single_quoted(arena)?)
            }
            Some(b'|' | b'>') => {
                self.charge_nodes(1, self.pos)?;
                let folded = self.peek() == Some(b'>');
                YamlValue::Str(self.parse_block_scalar(arena, parent_indent, folded)?)
            }
            _ => {
                self.charge_nodes(1, self.pos)?;
                let raw = self.parse_plain_scalar(false)?;
                resolve_core_scalar(raw)
            }
        };

        if let Some((name, apos)) = anchor {
            let weight = self.expanded_nodes.saturating_sub(nodes_before).max(1);
            self.register_anchor(name, val, weight, apos)?;
        }

        Ok(val)
    }

    fn parse_flow_seq(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        let open = self.pos;
        self.charge_nodes(1, open)?;
        self.pos += 1; // '['
        let mut local_sc = sc.checkpoint();
        let cap = self.input.len().saturating_sub(self.pos).min(4096) + 1;
        let mut items = FixedVec::<YamlValue<'a>>::new_in(&mut local_sc, cap)?;

        loop {
            self.skip_flow_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }

            let v = self.parse_flow_value(arena, &mut local_sc, depth)?;
            if items.try_push(v).is_err() {
                return Err(YamlError::at(YamlErrorKind::Capacity, self.pos));
            }

            self.skip_flow_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                None => return Err(YamlError::at(YamlErrorKind::UnexpectedEof, open)),
                Some(_) => return Err(YamlError::at(YamlErrorKind::UnexpectedToken, self.pos)),
            }
        }

        let mut dst = FixedVec::<YamlValue<'a>>::new_in(arena, items.len())?;
        let _ = dst.try_extend_copied(items.as_slice());
        Ok(YamlValue::Seq(dst.into_slice()))
    }

    fn parse_flow_map(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        let open = self.pos;
        self.charge_nodes(1, open)?;
        self.pos += 1; // '{'
        let mut local_sc = sc.checkpoint();
        let cap = self.input.len().saturating_sub(self.pos).min(4096) + 1;
        let mut pairs = FixedVec::<(&'a str, YamlValue<'a>)>::new_in(&mut local_sc, cap)?;

        loop {
            self.skip_flow_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }

            let key_pos = self.pos;
            let key = match self.peek() {
                Some(b'"') => self.parse_double_quoted(arena)?,
                Some(b'\'') => self.parse_single_quoted(arena)?,
                _ => self.parse_plain_scalar(true)?,
            };

            if pairs.as_slice().iter().any(|&(k, _)| k == key) {
                return Err(YamlError::at(YamlErrorKind::DuplicateKey, key_pos));
            }

            self.skip_flow_ws();
            let val = if self.peek() == Some(b':') {
                self.pos += 1;
                self.skip_flow_ws();
                if matches!(self.peek(), Some(b',' | b'}')) {
                    self.charge_nodes(1, self.pos)?;
                    YamlValue::Null
                } else {
                    self.parse_flow_value(arena, &mut local_sc, depth)?
                }
            } else {
                self.charge_nodes(1, self.pos)?;
                YamlValue::Null
            };

            if pairs.try_push((key, val)).is_err() {
                return Err(YamlError::at(YamlErrorKind::Capacity, key_pos));
            }

            self.skip_flow_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                None => return Err(YamlError::at(YamlErrorKind::UnexpectedEof, open)),
                Some(_) => return Err(YamlError::at(YamlErrorKind::UnexpectedToken, self.pos)),
            }
        }

        let mut dst = FixedVec::<(&'a str, YamlValue<'a>)>::new_in(arena, pairs.len())?;
        let _ = dst.try_extend_copied(pairs.as_slice());
        Ok(YamlValue::Map(dst.into_slice()))
    }

    fn parse_flow_value(
        &mut self,
        arena: &mut Arena<'a>,
        sc: &mut Arena<'_>,
        depth: usize,
    ) -> Result<YamlValue<'a>, YamlError> {
        if depth > self.limits.max_depth {
            return Err(YamlError::at(YamlErrorKind::MaxDepthExceeded, self.pos));
        }

        self.skip_flow_ws();
        let anchor = if self.peek() == Some(b'&') {
            let apos = self.pos;
            self.pos += 1;
            let name = self.parse_anchor_name()?;
            self.skip_flow_ws();
            Some((name, apos))
        } else {
            None
        };

        let nodes_before = self.expanded_nodes;
        let val = match self.peek() {
            Some(b'*') => {
                let pos = self.pos;
                self.pos += 1;
                let name = self.parse_anchor_name()?;
                self.lookup_anchor(name, pos)?
            }
            Some(b'[') => self.parse_flow_seq(arena, sc, depth + 1)?,
            Some(b'{') => self.parse_flow_map(arena, sc, depth + 1)?,
            Some(b'"') => {
                self.charge_nodes(1, self.pos)?;
                YamlValue::Str(self.parse_double_quoted(arena)?)
            }
            Some(b'\'') => {
                self.charge_nodes(1, self.pos)?;
                YamlValue::Str(self.parse_single_quoted(arena)?)
            }
            _ => {
                self.charge_nodes(1, self.pos)?;
                let raw = self.parse_plain_scalar(true)?;
                resolve_core_scalar(raw)
            }
        };

        if let Some((name, apos)) = anchor {
            let weight = self.expanded_nodes.saturating_sub(nodes_before).max(1);
            self.register_anchor(name, val, weight, apos)?;
        }

        Ok(val)
    }

    fn skip_flow_ws(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n' | b'\r') => self.pos += 1,
                Some(b'#') => self.skip_comment_to_eol(),
                _ => break,
            }
        }
    }

    fn parse_plain_scalar(&mut self, in_flow: bool) -> Result<&'a str, YamlError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\n' || b == b'\r' {
                break;
            }

            if b == b'#'
                && self.pos > start
                && matches!(self.input.get(self.pos - 1), Some(b' ' | b'\t'))
            {
                break;
            }

            if in_flow && matches!(b, b',' | b']' | b'}' | b'[' | b'{') {
                break;
            }

            if in_flow
                && b == b':'
                && matches!(
                    self.input.get(self.pos + 1),
                    None | Some(b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}')
                )
            {
                break;
            }

            self.pos += 1;
        }

        let mut end = self.pos;
        while end > start && matches!(self.input.get(end - 1), Some(b' ' | b'\t')) {
            end -= 1;
        }

        core::str::from_utf8(self.input.get(start..end).unwrap_or(&[]))
            .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, start))
    }

    fn parse_single_quoted(&mut self, arena: &mut Arena<'a>) -> Result<&'a str, YamlError> {
        let open = self.pos;
        self.pos += 1;
        let start = self.pos;
        let mut has_doubled = false;
        let mut len = 0usize;
        let mut scan = self.pos;

        while let Some(&b) = self.input.get(scan) {
            if b == b'\'' {
                if self.input.get(scan + 1) == Some(&b'\'') {
                    has_doubled = true;
                    len += 1;
                    scan += 2;
                    continue;
                }

                let raw = self.input.get(start..scan).unwrap_or(&[]);
                self.pos = scan + 1;
                if !has_doubled {
                    return core::str::from_utf8(raw)
                        .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, start));
                }

                let mut buf = ByteBuf::new_in(arena, len)?;
                let mut i = 0usize;
                while let Some(&c) = raw.get(i) {
                    buf.put_u8(c)?;
                    if c == b'\'' && raw.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }

                return validate_utf8(buf.into_slice())
                    .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, start));
            }

            len += 1;
            scan += 1;
        }

        Err(YamlError::at(YamlErrorKind::UnclosedQuote, open))
    }

    fn parse_double_quoted(&mut self, arena: &mut Arena<'a>) -> Result<&'a str, YamlError> {
        let open = self.pos;
        self.pos += 1;
        let start = self.pos;
        let mut scan = self.pos;
        let mut has_esc = false;
        let mut out_len = 0usize;

        while let Some(&b) = self.input.get(scan) {
            if b == b'"' {
                let raw = self.input.get(start..scan).unwrap_or(&[]);
                self.pos = scan + 1;
                if !has_esc {
                    return core::str::from_utf8(raw)
                        .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, start));
                }

                let mut buf = ByteBuf::new_in(arena, out_len)?;
                unescape_yaml_double(raw, start, &mut buf)?;
                return validate_utf8(buf.into_slice())
                    .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, start));
            }

            if b == b'\\' {
                has_esc = true;
                let (add, step) = scan_yaml_escape(self.input, scan)?;
                out_len += add;
                scan += step;
                continue;
            }

            out_len += 1;
            scan += 1;
        }

        Err(YamlError::at(YamlErrorKind::UnclosedQuote, open))
    }

    /// Parses literal (`|`) or folded (`>`) block scalar with chomping (`-`/`+`/clip) and optional indent digit.
    #[allow(clippy::too_many_lines)]
    fn parse_block_scalar(
        &mut self,
        arena: &mut Arena<'a>,
        parent_indent: usize,
        folded: bool,
    ) -> Result<&'a str, YamlError> {
        let mut chomp = 0i8; // -1 = strip, 0 = clip, +1 = keep
        let mut explicit_indent: Option<usize> = None;
        self.pos += 1; // '|' or '>'

        for _ in 0..2 {
            match self.peek() {
                Some(b'-') if chomp == 0 => {
                    chomp = -1;
                    self.pos += 1;
                }
                Some(b'+') if chomp == 0 => {
                    chomp = 1;
                    self.pos += 1;
                }
                Some(b'1'..=b'9') if explicit_indent.is_none() => {
                    let d = self.peek().unwrap_or(b'1') - b'0';
                    explicit_indent = Some(parent_indent + usize::from(d));
                    self.pos += 1;
                }
                _ => break,
            }
        }

        self.skip_hws();
        self.skip_comment_to_eol();
        if !self.consume_newline() {
            return Ok("");
        }

        // Determine block indent from first non-empty line (or explicit digit).
        let content_start = self.pos;
        let block_indent = if let Some(ei) = explicit_indent {
            ei
        } else {
            let mut probe = self.pos;
            let mut found = None;
            while probe < self.input.len() {
                let mut sp = 0usize;
                while self.input.get(probe + sp) == Some(&b' ') {
                    sp += 1;
                }

                if self.is_line_end(probe + sp) {
                    probe += sp;
                    if self.input.get(probe) == Some(&b'\r')
                        && self.input.get(probe + 1) == Some(&b'\n')
                    {
                        probe += 2;
                    } else if probe < self.input.len() {
                        probe += 1;
                    }

                    continue;
                }

                found = Some(sp);
                break;
            }

            match found {
                Some(ind) if ind > parent_indent || parent_indent == 0 => ind,
                _ => return Ok(""),
            }
        };

        // Pass 1: find end of block scalar & upper-bound length.
        let mut scan = content_start;
        let mut max_bytes = 0usize;
        while scan < self.input.len() {
            let mut sp = 0usize;
            while self.input.get(scan + sp) == Some(&b' ') {
                sp += 1;
            }

            if !self.is_line_end(scan + sp) && sp < block_indent {
                break;
            }

            let line_start = scan;
            while !self.is_line_end(scan) {
                scan += 1;
            }

            max_bytes += (scan - line_start) + 1;
            if self.input.get(scan) == Some(&b'\r') && self.input.get(scan + 1) == Some(&b'\n') {
                scan += 2;
            } else if scan < self.input.len() {
                scan += 1;
            }
        }

        let block_end = scan;
        let mut buf = ByteBuf::new_in(arena, max_bytes.max(1))?;
        let mut cur = content_start;
        let mut trailing_empty = 0usize;
        let mut has_content = false;
        let mut prev_was_more_indented = false;

        while cur < block_end {
            let mut sp = 0usize;
            while cur + sp < block_end && self.input.get(cur + sp) == Some(&b' ') {
                sp += 1;
            }

            let mut eol = cur + sp;
            while eol < block_end && !self.is_line_end(eol) {
                eol += 1;
            }

            let next_cur = if eol < block_end
                && self.input.get(eol) == Some(&b'\r')
                && self.input.get(eol + 1) == Some(&b'\n')
            {
                eol + 2
            } else if eol < block_end {
                eol + 1
            } else {
                eol
            };

            if eol == cur + sp {
                // Blank line
                if has_content {
                    trailing_empty += 1;
                } else if chomp == 1 {
                    buf.put_u8(b'\n')?;
                }

                cur = next_cur;
                continue;
            }

            let line_bytes = self.input.get((cur + block_indent)..eol).unwrap_or(&[]);
            let more_indented = sp > block_indent;

            if has_content {
                if !folded {
                    for _ in 0..=trailing_empty {
                        buf.put_u8(b'\n')?;
                    }
                } else if trailing_empty > 0 {
                    for _ in 0..trailing_empty {
                        buf.put_u8(b'\n')?;
                    }
                } else if more_indented || prev_was_more_indented {
                    buf.put_u8(b'\n')?;
                } else {
                    buf.put_u8(b' ')?;
                }
            }

            let _ = buf.put_slice(line_bytes)?;
            has_content = true;
            trailing_empty = 0;
            prev_was_more_indented = more_indented;
            cur = next_cur;
        }

        if has_content {
            match chomp {
                -1 => {}
                0 => buf.put_u8(b'\n')?,
                _ => {
                    for _ in 0..=trailing_empty {
                        buf.put_u8(b'\n')?;
                    }
                }
            }
        }

        self.pos = block_end;
        validate_utf8(buf.into_slice())
            .map_err(|_| YamlError::at(YamlErrorKind::InvalidUtf8, content_start))
    }
}

fn parse_yaml_hex(bytes: &[u8], start: usize, n: usize, err_pos: usize) -> Result<u32, YamlError> {
    let slice = bytes
        .get(start..start + n)
        .ok_or_else(|| YamlError::at(YamlErrorKind::InvalidEscape, err_pos))?;
    let mut val = 0u32;
    for &b in slice {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a') + 10,
            b'A'..=b'F' => u32::from(b - b'A') + 10,
            _ => return Err(YamlError::at(YamlErrorKind::InvalidEscape, err_pos)),
        };

        val = (val << 4) | d;
    }

    Ok(val)
}

fn scan_yaml_escape(input: &[u8], pos: usize) -> Result<(usize, usize), YamlError> {
    let Some(&esc) = input.get(pos + 1) else {
        return Err(YamlError::at(YamlErrorKind::InvalidEscape, pos));
    };

    match esc {
        b'0' | b'a' | b'b' | b't' | b'\t' | b'n' | b'v' | b'f' | b'r' | b'e' | b' ' | b'"'
        | b'/' | b'\\' => Ok((1, 2)),
        b'N' | b'_' => Ok((2, 2)),
        b'L' | b'P' => Ok((3, 2)),
        b'x' => {
            let cp = parse_yaml_hex(input, pos + 2, 2, pos)?;
            let c = char::from_u32(cp)
                .ok_or_else(|| YamlError::at(YamlErrorKind::InvalidEscape, pos))?;
            Ok((c.len_utf8(), 4))
        }
        b'u' => {
            let cp = parse_yaml_hex(input, pos + 2, 4, pos)?;
            let c = char::from_u32(cp)
                .ok_or_else(|| YamlError::at(YamlErrorKind::InvalidEscape, pos))?;
            Ok((c.len_utf8(), 6))
        }
        b'U' => {
            let cp = parse_yaml_hex(input, pos + 2, 8, pos)?;
            let c = char::from_u32(cp)
                .ok_or_else(|| YamlError::at(YamlErrorKind::InvalidEscape, pos))?;
            Ok((c.len_utf8(), 10))
        }
        _ => Err(YamlError::at(YamlErrorKind::InvalidEscape, pos)),
    }
}

#[allow(clippy::too_many_lines)]
fn unescape_yaml_double(
    raw: &[u8],
    base_off: usize,
    out: &mut ByteBuf<'_>,
) -> Result<(), YamlError> {
    let mut i = 0usize;
    while let Some(&b) = raw.get(i) {
        if b != b'\\' {
            out.put_u8(b)?;
            i += 1;
            continue;
        }

        let Some(&esc) = raw.get(i + 1) else {
            return Err(YamlError::at(YamlErrorKind::InvalidEscape, base_off + i));
        };

        let mut emit_char = |c: char| -> Result<(), YamlError> {
            let mut tmp = [0u8; 4];
            let _ = out.put_slice(c.encode_utf8(&mut tmp).as_bytes())?;
            Ok(())
        };

        match esc {
            b'0' => {
                out.put_u8(0)?;
                i += 2;
            }
            b'a' => {
                out.put_u8(0x07)?;
                i += 2;
            }
            b'b' => {
                out.put_u8(0x08)?;
                i += 2;
            }
            b't' | b'\t' => {
                out.put_u8(b'\t')?;
                i += 2;
            }
            b'n' => {
                out.put_u8(b'\n')?;
                i += 2;
            }
            b'v' => {
                out.put_u8(0x0B)?;
                i += 2;
            }
            b'f' => {
                out.put_u8(0x0C)?;
                i += 2;
            }
            b'r' => {
                out.put_u8(b'\r')?;
                i += 2;
            }
            b'e' => {
                out.put_u8(0x1B)?;
                i += 2;
            }
            b' ' => {
                out.put_u8(b' ')?;
                i += 2;
            }
            b'"' => {
                out.put_u8(b'"')?;
                i += 2;
            }
            b'/' => {
                out.put_u8(b'/')?;
                i += 2;
            }
            b'\\' => {
                out.put_u8(b'\\')?;
                i += 2;
            }
            b'N' => {
                emit_char('\u{0085}')?;
                i += 2;
            }
            b'_' => {
                emit_char('\u{00A0}')?;
                i += 2;
            }
            b'L' => {
                emit_char('\u{2028}')?;
                i += 2;
            }
            b'P' => {
                emit_char('\u{2029}')?;
                i += 2;
            }
            b'x' => {
                let cp = parse_yaml_hex(raw, i + 2, 2, base_off + i)?;
                let c = char::from_u32(cp)
                    .ok_or_else(|| YamlError::at(YamlErrorKind::InvalidEscape, base_off + i))?;
                emit_char(c)?;
                i += 4;
            }
            b'u' => {
                let cp = parse_yaml_hex(raw, i + 2, 4, base_off + i)?;
                let c = char::from_u32(cp)
                    .ok_or_else(|| YamlError::at(YamlErrorKind::InvalidEscape, base_off + i))?;
                emit_char(c)?;
                i += 6;
            }
            b'U' => {
                let cp = parse_yaml_hex(raw, i + 2, 8, base_off + i)?;
                let c = char::from_u32(cp)
                    .ok_or_else(|| YamlError::at(YamlErrorKind::InvalidEscape, base_off + i))?;
                emit_char(c)?;
                i += 10;
            }
            _ => return Err(YamlError::at(YamlErrorKind::InvalidEscape, base_off + i)),
        }
    }

    Ok(())
}

/// Parses a YAML 1.2 Core Schema document into `arena` under explicit `DoS` `limits`.
pub fn parse_document_in<'a>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    input: &'a [u8],
    limits: YamlLimits,
) -> Result<YamlValue<'a>, YamlError> {
    let mut sc = scratch.checkpoint();
    let mut parser = Parser::new(input, limits, &mut sc)?;
    let mut parse_sc = sc.checkpoint();
    parser.parse_root(arena, &mut parse_sc)
}

// =============================================================================
// Layer A: Streaming YamlWriter & Layer B `write_document`
// =============================================================================

/// Zero-allocation YAML 1.2 Core Schema writer into [`ByteBuf`].
#[derive(Debug)]
pub struct YamlWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
}

impl<'a, 'b> YamlWriter<'a, 'b> {
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>) -> Self {
        Self { out }
    }

    fn write_indent(&mut self, spaces: usize) -> Result<(), YamlError> {
        for _ in 0..spaces {
            self.out.put_u8(b' ')?;
        }

        Ok(())
    }

    /// Writes a string scalar, double-quoting whenever plain YAML 1.2 would misinterpret it.
    pub fn write_str(&mut self, s: &str) -> Result<(), YamlError> {
        if !needs_yaml_quoting(s) {
            let _ = self.out.put_slice(s.as_bytes())?;
            return Ok(());
        }

        self.out.put_u8(b'"')?;
        for &b in s.as_bytes() {
            match b {
                b'"' => {
                    let _ = self.out.put_slice(b"\\\"")?;
                }
                b'\\' => {
                    let _ = self.out.put_slice(b"\\\\")?;
                }
                b'\n' => {
                    let _ = self.out.put_slice(b"\\n")?;
                }
                b'\r' => {
                    let _ = self.out.put_slice(b"\\r")?;
                }
                b'\t' => {
                    let _ = self.out.put_slice(b"\\t")?;
                }
                c if c < 0x20 || c == 0x7F => {
                    let _ = self.out.put_slice(b"\\x")?;
                    let hex = b"0123456789ABCDEF";
                    let hi = hex.get(usize::from(c >> 4)).copied().unwrap_or(b'0');
                    let lo = hex.get(usize::from(c & 0x0F)).copied().unwrap_or(b'0');
                    let _ = self.out.put_slice(&[hi, lo])?;
                }
                c => self.out.put_u8(c)?,
            }
        }

        self.out.put_u8(b'"')?;
        Ok(())
    }

    pub fn write_value_indented(
        &mut self,
        val: &YamlValue<'_>,
        indent: usize,
    ) -> Result<(), YamlError> {
        match *val {
            YamlValue::Null => {
                let _ = self.out.put_slice(b"null")?;
                Ok(())
            }
            YamlValue::Bool(b) => {
                let _ = self.out.put_slice(if b { b"true" } else { b"false" })?;
                Ok(())
            }
            YamlValue::Int(i) => {
                let _ = self.out.put_dec_i64(i)?;
                Ok(())
            }
            YamlValue::Float(f) => {
                if f.is_nan() {
                    let _ = self.out.put_slice(b".nan")?;
                } else if f == f64::INFINITY {
                    let _ = self.out.put_slice(b".inf")?;
                } else if f == f64::NEG_INFINITY {
                    let _ = self.out.put_slice(b"-.inf")?;
                } else {
                    let start = self.out.len();
                    format_f64(f, self.out)?;
                    let written = self.out.as_bytes().get(start..).unwrap_or(&[]);
                    if !written.iter().any(|&b| matches!(b, b'.' | b'e' | b'E')) {
                        let _ = self.out.put_slice(b".0")?;
                    }
                }

                Ok(())
            }
            YamlValue::Str(s) => self.write_str(s),
            YamlValue::Seq(items) => {
                if items.is_empty() {
                    let _ = self.out.put_slice(b"[]")?;
                    return Ok(());
                }

                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        self.out.put_u8(b'\n')?;
                        self.write_indent(indent)?;
                    }

                    match item {
                        YamlValue::Map(m) if !m.is_empty() => {
                            let _ = self.out.put_slice(b"-\n")?;
                            self.write_indent(indent + 2)?;
                            self.write_value_indented(item, indent + 2)?;
                        }
                        YamlValue::Seq(s) if !s.is_empty() => {
                            let _ = self.out.put_slice(b"-\n")?;
                            self.write_indent(indent + 2)?;
                            self.write_value_indented(item, indent + 2)?;
                        }
                        _ => {
                            let _ = self.out.put_slice(b"- ")?;
                            self.write_value_indented(item, indent + 2)?;
                        }
                    }
                }

                Ok(())
            }
            YamlValue::Map(entries) => {
                if entries.is_empty() {
                    let _ = self.out.put_slice(b"{}")?;
                    return Ok(());
                }

                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        self.out.put_u8(b'\n')?;
                        self.write_indent(indent)?;
                    }

                    self.write_str(k)?;
                    match v {
                        YamlValue::Map(m) if !m.is_empty() => {
                            let _ = self.out.put_slice(b":\n")?;
                            self.write_indent(indent + 2)?;
                            self.write_value_indented(v, indent + 2)?;
                        }
                        YamlValue::Seq(s) if !s.is_empty() => {
                            let _ = self.out.put_slice(b":\n")?;
                            self.write_indent(indent + 2)?;
                            self.write_value_indented(v, indent + 2)?;
                        }
                        _ => {
                            let _ = self.out.put_slice(b": ")?;
                            self.write_value_indented(v, indent + 2)?;
                        }
                    }
                }

                Ok(())
            }
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_kv_sep(&mut self) -> Result<(), YamlError> {
        let _ = self.out.put_slice(b": ")?;
        Ok(())
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_nl(&mut self) -> Result<(), YamlError> {
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_indent_pub(&mut self, indent: usize) -> Result<(), YamlError> {
        self.write_indent(indent)
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_colon_nl(&mut self) -> Result<(), YamlError> {
        let _ = self.out.put_slice(b":\n")?;
        Ok(())
    }
}

fn needs_yaml_quoting(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }

    // Quote if Core Schema would parse this plain string as non-String.
    if !matches!(resolve_core_scalar(s), YamlValue::Str(_)) {
        return true;
    }

    let bytes = s.as_bytes();
    if matches!(
        bytes.first(),
        Some(
            b' ' | b'\t'
                | b'-'
                | b'?'
                | b':'
                | b','
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'#'
                | b'&'
                | b'*'
                | b'!'
                | b'|'
                | b'>'
                | b'\''
                | b'"'
                | b'%'
                | b'@'
                | b'`'
        )
    ) || matches!(bytes.last(), Some(b' ' | b'\t' | b':'))
    {
        return true;
    }

    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == 0x7F || matches!(b, b'[' | b']' | b'{' | b'}' | b',') {
            return true;
        }

        if b == b':' && matches!(bytes.get(i + 1), None | Some(b' ' | b'\t')) {
            return true;
        }

        if b == b'#' && i > 0 && matches!(bytes.get(i - 1), Some(b' ' | b'\t')) {
            return true;
        }
    }

    false
}

/// Writes a Layer B [`YamlValue`] document into `out` terminated by `\n`.
pub fn write_document(doc: &YamlValue<'_>, out: &mut ByteBuf<'_>) -> Result<(), YamlError> {
    let mut w = YamlWriter::new(out);
    w.write_value_indented(doc, 0)?;
    w.write_nl()
}

// =============================================================================
// Layer C: Declarative Typed YAML Traits & `yaml_struct!` Macro
// =============================================================================

pub trait YamlEncode {
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, indent: usize) -> Result<(), YamlError>;

    #[inline]
    fn yaml_is_block(&self) -> bool {
        false
    }
}

pub trait YamlDecode<'a>: Sized {
    fn yaml_decode(val: &YamlValue<'a>) -> Result<Self, YamlError>;

    #[must_use]
    #[inline]
    fn yaml_missing_default() -> Option<Self> {
        None
    }
}

impl YamlEncode for bool {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, _indent: usize) -> Result<(), YamlError> {
        w.write_value_indented(&YamlValue::Bool(*self), 0)
    }
}

impl YamlDecode<'_> for bool {
    #[inline]
    fn yaml_decode(val: &YamlValue<'_>) -> Result<Self, YamlError> {
        val.as_bool()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))
    }
}

impl YamlEncode for i64 {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, _indent: usize) -> Result<(), YamlError> {
        w.write_value_indented(&YamlValue::Int(*self), 0)
    }
}

impl YamlDecode<'_> for i64 {
    #[inline]
    fn yaml_decode(val: &YamlValue<'_>) -> Result<Self, YamlError> {
        val.as_i64()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))
    }
}

impl YamlEncode for u64 {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, _indent: usize) -> Result<(), YamlError> {
        let _ = w.out.put_dec_u64(*self)?;
        Ok(())
    }
}

impl YamlDecode<'_> for u64 {
    #[inline]
    fn yaml_decode(val: &YamlValue<'_>) -> Result<Self, YamlError> {
        val.as_u64()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))
    }
}

impl YamlEncode for u32 {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, _indent: usize) -> Result<(), YamlError> {
        let _ = w.out.put_dec_u64(u64::from(*self))?;
        Ok(())
    }
}

impl YamlDecode<'_> for u32 {
    #[inline]
    fn yaml_decode(val: &YamlValue<'_>) -> Result<Self, YamlError> {
        let v = val
            .as_u64()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))?;
        Self::try_from(v).map_err(|_| YamlError::at(YamlErrorKind::TypeMismatch, 0))
    }
}

impl YamlEncode for f64 {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, _indent: usize) -> Result<(), YamlError> {
        w.write_value_indented(&YamlValue::Float(*self), 0)
    }
}

impl YamlDecode<'_> for f64 {
    #[inline]
    fn yaml_decode(val: &YamlValue<'_>) -> Result<Self, YamlError> {
        val.as_f64()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))
    }
}

impl YamlEncode for &str {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, _indent: usize) -> Result<(), YamlError> {
        w.write_str(self)
    }
}

impl<'a> YamlDecode<'a> for &'a str {
    #[inline]
    fn yaml_decode(val: &YamlValue<'a>) -> Result<Self, YamlError> {
        val.as_str()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))
    }
}

impl<const N: usize> YamlEncode for InlineStr<N> {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, _indent: usize) -> Result<(), YamlError> {
        w.write_str(self.as_str())
    }
}

impl<const N: usize> YamlDecode<'_> for InlineStr<N> {
    #[inline]
    fn yaml_decode(val: &YamlValue<'_>) -> Result<Self, YamlError> {
        let s = val
            .as_str()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))?;
        Self::try_from_str(s).map_err(|_| YamlError::at(YamlErrorKind::Capacity, 0))
    }
}

impl<T: YamlEncode> YamlEncode for Option<T> {
    #[inline]
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, indent: usize) -> Result<(), YamlError> {
        match self {
            Some(v) => v.yaml_encode(w, indent),
            None => w.write_value_indented(&YamlValue::Null, indent),
        }
    }

    #[inline]
    fn yaml_is_block(&self) -> bool {
        self.as_ref().is_some_and(T::yaml_is_block)
    }
}

impl<'a, T: YamlDecode<'a>> YamlDecode<'a> for Option<T> {
    #[inline]
    fn yaml_decode(val: &YamlValue<'a>) -> Result<Self, YamlError> {
        if val.is_null() {
            Ok(None)
        } else {
            Ok(Some(T::yaml_decode(val)?))
        }
    }

    #[inline]
    fn yaml_missing_default() -> Option<Self> {
        Some(None)
    }
}

impl<T: YamlEncode, const N: usize> YamlEncode for InlineVec<T, N> {
    fn yaml_encode(&self, w: &mut YamlWriter<'_, '_>, indent: usize) -> Result<(), YamlError> {
        if self.is_empty() {
            let _ = w.out.put_slice(b"[]")?;
            return Ok(());
        }

        for (i, item) in self.as_slice().iter().enumerate() {
            if i > 0 {
                w.write_nl()?;
                w.write_indent_pub(indent)?;
            }

            let _ = w.out.put_slice(b"- ")?;
            item.yaml_encode(w, indent + 2)?;
        }

        Ok(())
    }

    #[inline]
    fn yaml_is_block(&self) -> bool {
        !self.is_empty()
    }
}

impl<'a, T: YamlDecode<'a>, const N: usize> YamlDecode<'a> for InlineVec<T, N> {
    fn yaml_decode(val: &YamlValue<'a>) -> Result<Self, YamlError> {
        let items = val
            .as_seq()
            .ok_or_else(|| YamlError::at(YamlErrorKind::TypeMismatch, 0))?;
        let mut out = Self::new();
        for item in items {
            let v = T::yaml_decode(item)?;
            if out.try_push(v).is_err() {
                return Err(YamlError::at(YamlErrorKind::Capacity, 0));
            }
        }

        Ok(out)
    }
}

/// Encodes a Layer C [`YamlEncode`] struct into `out`.
pub fn to_byte_buf<T: YamlEncode>(value: &T, out: &mut ByteBuf<'_>) -> Result<(), YamlError> {
    let mut w = YamlWriter::new(out);
    value.yaml_encode(&mut w, 0)?;
    w.write_nl()
}

/// Decodes a Layer C [`YamlDecode`] struct from `input` using caller `arena` and `scratch`.
pub fn from_bytes_in<'a, T: YamlDecode<'a>>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    input: &'a [u8],
    limits: YamlLimits,
) -> Result<T, YamlError> {
    let doc = parse_document_in(arena, scratch, input, limits)?;
    T::yaml_decode(&doc)
}

/// Declarative Layer C `macro_rules!` generating [`YamlEncode`] and [`YamlDecode`] for a struct.
#[macro_export]
macro_rules! yaml_struct {
    (@key $field:ident) => {
        stringify!($field)
    };
    (@key $field:ident => $wire_name:literal) => {
        $wire_name
    };
    (
        $name:ident {
            $( $field:ident : $ty:ty $( => $wire_name:literal )? ),* $(,)?
        }
    ) => {
        impl $crate::yaml::YamlEncode for $name {
            fn yaml_encode(
                &self,
                w: &mut $crate::yaml::YamlWriter<'_, '_>,
                indent: usize,
            ) -> core::result::Result<(), $crate::yaml::YamlError> {
                let mut first = true;
                $(
                    if !first {
                        w.write_nl()?;
                        w.write_indent_pub(indent)?;
                    }
                    first = false;
                    w.write_str($crate::yaml_struct!(@key $field $( => $wire_name )?))?;
                    if <$ty as $crate::yaml::YamlEncode>::yaml_is_block(&self.$field) {
                        w.write_colon_nl()?;
                        w.write_indent_pub(indent + 2)?;
                        <$ty as $crate::yaml::YamlEncode>::yaml_encode(&self.$field, w, indent + 2)?;
                    } else {
                        w.write_kv_sep()?;
                        <$ty as $crate::yaml::YamlEncode>::yaml_encode(&self.$field, w, indent + 2)?;
                    }
                )*
                let _ = first;
                core::result::Result::Ok(())
            }

            #[inline]
            fn yaml_is_block(&self) -> bool {
                true
            }
        }

        impl<'a> $crate::yaml::YamlDecode<'a> for $name {
            fn yaml_decode(
                val: &$crate::yaml::YamlValue<'a>,
            ) -> core::result::Result<Self, $crate::yaml::YamlError> {
                if val.as_map().is_none() {
                    return core::result::Result::Err($crate::yaml::YamlError::at(
                        $crate::yaml::YamlErrorKind::TypeMismatch,
                        0,
                    ));
                }
                core::result::Result::Ok(Self {
                    $(
                        $field: match val.get($crate::yaml_struct!(@key $field $( => $wire_name )?)) {
                            core::option::Option::Some(v) => {
                                <$ty as $crate::yaml::YamlDecode<'a>>::yaml_decode(v)?
                            }
                            core::option::Option::None => {
                                <$ty as $crate::yaml::YamlDecode<'a>>::yaml_missing_default()
                                    .ok_or_else(|| $crate::yaml::YamlError::at(
                                        $crate::yaml::YamlErrorKind::MissingField,
                                        0,
                                    ))?
                            }
                        },
                    )*
                })
            }
        }
    };
}
