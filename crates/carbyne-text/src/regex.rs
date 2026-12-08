//! Arena-backed linear-time Thompson NFA & `PikeVM` regular expression engine (`#![forbid(unsafe_code)]`).
//!
//! Guarantees `O(n * m)` worst-case time complexity (RE2 semantics, zero `ReDoS`, zero exponential
//! backtracking, zero heap allocation). Accelerates unanchored searches via SIMD literal-prefix
//! scanning (`memchr` / `memmem`) when the compiled pattern starts with a mandatory literal.

use core::fmt;
use core::ops::Range;

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, FixedVec, InlineVec, SmallBitSet};

use crate::search::{memchr, memmem};

/// Maximum compiled NFA instructions supported by the stack-resident Thompson/PikeVM workspace.
pub const MAX_STATES: usize = 512;

/// Maximum number of capturing groups (group 0 = full match + up to 15 parenthesized groups).
pub const MAX_CAPTURES: usize = 16;

/// Maximum parser nesting depth (parentheses).
pub const MAX_PARSE_DEPTH: usize = 64;

/// Hard ceiling on bounded `{m,n}` repetition expansion to prevent Arena exhaustion.
pub const MAX_REPEAT: usize = 256;

const STATE_WORDS: usize = MAX_STATES / 64; // 8 words = 64 bytes on stack

/// Error returned while compiling a [`Regex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegexError {
    /// Arena lacked space for the compiled NFA bytecode.
    Alloc(AllocError),

    /// Compiled pattern exceeded [`MAX_STATES`] instructions.
    TooLarge,

    /// Parenthesis nesting exceeded [`MAX_PARSE_DEPTH`].
    MaxDepth,

    /// Invalid syntax at byte offset `offset`.
    Syntax { offset: usize },

    /// Unclosed group, class, or escape at byte offset `offset`.
    Unclosed { offset: usize },

    /// Bounded repetition `{m,n}` exceeded [`MAX_REPEAT`] or had `m > n`.
    InvalidRepeat { offset: usize },

    /// Too many capturing groups (`> MAX_CAPTURES - 1`).
    TooManyCaptures,
}

impl From<AllocError> for RegexError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alloc(e) => write!(f, "regex arena allocation failed: {e}"),
            Self::TooLarge => f.write_str("compiled regex exceeds state limit"),
            Self::MaxDepth => f.write_str("regex group nesting exceeds max depth"),
            Self::Syntax { offset } => write!(f, "regex syntax error at byte {offset}"),
            Self::Unclosed { offset } => write!(f, "unclosed regex construct at byte {offset}"),
            Self::InvalidRepeat { offset } => {
                write!(f, "invalid regex repetition at byte {offset}")
            }
            Self::TooManyCaptures => f.write_str("regex exceeds capture group limit"),
        }
    }
}

impl core::error::Error for RegexError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            _ => None,
        }
    }
}

/// Byte range match returned by [`Regex::find`] and [`Regex::find_iter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Match<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

impl<'a> Match<'a> {
    #[must_use]
    #[inline]
    pub const fn start(&self) -> usize {
        self.start
    }

    #[must_use]
    #[inline]
    pub const fn end(&self) -> usize {
        self.end
    }

    #[must_use]
    #[inline]
    pub const fn range(&self) -> Range<usize> {
        self.start..self.end
    }

    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &'a str {
        self.text.get(self.start..self.end).unwrap_or("")
    }
}

/// Submatch capture spans returned by [`Regex::captures`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Captures<'a> {
    text: &'a str,
    slots: [(u32, u32); MAX_CAPTURES],
    present: u16,
    group_count: u8,
}

impl<'a> Captures<'a> {
    /// Number of capture groups (including group `0` for the overall match).
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.group_count as usize
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.group_count == 0
    }

    /// Returns the `Match` for capture group `index` (`0` is the full match).
    #[must_use]
    #[inline]
    pub fn get(&self, index: usize) -> Option<Match<'a>> {
        if index >= MAX_CAPTURES || (self.present & (1u16 << index)) == 0 {
            return None;
        }

        let &(start, end) = self.slots.get(index)?;
        Some(Match {
            text: self.text,
            start: start as usize,
            end: end as usize,
        })
    }
}

// =============================================================================
// NFA Bytecode & Character Classes
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorKind {
    StartText,
    EndText,
    StartLine,
    EndLine,
    WordBoundary,
    NonWordBoundary,
}

/// Compact character class: 128-bit ASCII bitset fast path + optional non-ASCII char range slice.
#[derive(Debug, Clone, Copy)]
struct CharClass {
    ascii: SmallBitSet<2>,
    non_ascii_start: u16,
    non_ascii_len: u16,
    negated: bool,
}

impl CharClass {
    const fn empty(negated: bool) -> Self {
        Self {
            ascii: SmallBitSet::new(),
            non_ascii_start: 0,
            non_ascii_len: 0,
            negated,
        }
    }

    #[inline]
    fn matches(&self, c: char, ranges: &[(char, char)]) -> bool {
        let hit = if c.is_ascii() {
            self.ascii.test(c as usize)
        } else {
            let start = self.non_ascii_start as usize;
            let end = start + self.non_ascii_len as usize;
            let slice = ranges.get(start..end).unwrap_or(&[]);
            slice.iter().any(|&(lo, hi)| c >= lo && c <= hi)
        };

        if self.negated { !hit } else { hit }
    }
}

#[derive(Debug, Clone, Copy)]
enum Inst {
    Match,

    Char {
        ch: char,
        fold_ascii: bool,
        next: u16,
    },

    Any {
        dot_nl: bool,
        next: u16,
    },

    Class {
        class_idx: u16,
        next: u16,
    },

    Anchor {
        kind: AnchorKind,
        next: u16,
    },

    Split {
        a: u16,
        b: u16,
    },

    Jump {
        next: u16,
    },

    Save {
        slot: u8,
        next: u16,
    },
}

#[derive(Debug, Clone, Copy)]
struct Flags {
    case_insensitive: bool,
    multiline: bool,
    dot_all: bool,
}

impl Flags {
    const DEFAULT: Self = Self {
        case_insensitive: false,
        multiline: false,
        dot_all: false,
    };
}

/// Compiled Arena-backed linear-time regular expression.
pub struct Regex<'a> {
    insts: &'a [Inst],
    classes: &'a [CharClass],
    ranges: &'a [(char, char)],
    prefix: &'a [u8],
    start: u16,
    group_count: usize,
    anchored_start: bool,
}

impl fmt::Debug for Regex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Regex")
            .field("states", &self.insts.len())
            .field("groups", &self.group_count)
            .field("prefix_len", &self.prefix.len())
            .finish()
    }
}

// =============================================================================
// Recursive-Descent Parser & NFA Compiler (Bounded Depth)
// =============================================================================

struct Compiler<'a, 'b> {
    pat: &'b str,
    pos: usize,
    insts: InlineVec<Inst, MAX_STATES>,
    classes: InlineVec<CharClass, 128>,
    ranges: InlineVec<(char, char), 256>,
    group_count: usize,
    depth: usize,
    flags: Flags,
    _marker: core::marker::PhantomData<&'a ()>,
}

#[derive(Clone, Copy)]
struct Frag {
    start: u16,
    end: u16, // Single dangling out-edge index (all fragments end in a placeholder Jump or single next)
}

const PATCH_NONE: u16 = u16::MAX;

impl<'b> Compiler<'_, 'b> {
    const fn new(pat: &'b str) -> Self {
        Self {
            pat,
            pos: 0,
            insts: InlineVec::new(),
            classes: InlineVec::new(),
            ranges: InlineVec::new(),
            group_count: 1,
            depth: 0,
            flags: Flags::DEFAULT,
            _marker: core::marker::PhantomData,
        }
    }

    #[inline]
    fn peek_char(&self) -> Option<char> {
        self.pat.get(self.pos..)?.chars().next()
    }

    #[inline]
    fn bump_char(&mut self) -> Option<char> {
        let c = self.peek_char()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn emit(&mut self, inst: Inst) -> Result<u16, RegexError> {
        let idx = self.insts.len();
        if idx >= MAX_STATES {
            return Err(RegexError::TooLarge);
        }

        let _ = self
            .insts
            .try_push(inst)
            .map_err(|_| RegexError::TooLarge)?;
        Ok(idx as u16)
    }

    fn set_next(&mut self, idx: u16, target: u16) {
        if let Some(inst) = self.insts.as_mut_slice().get_mut(idx as usize) {
            match inst {
                Inst::Char { next, .. }
                | Inst::Any { next, .. }
                | Inst::Class { next, .. }
                | Inst::Anchor { next, .. }
                | Inst::Jump { next }
                | Inst::Save { next, .. } => *next = target,
                Inst::Split { b, .. } => *b = target,
                Inst::Match => {}
            }
        }
    }

    fn emit_single(&mut self, inst: Inst) -> Result<Frag, RegexError> {
        let idx = self.emit(inst)?;
        Ok(Frag {
            start: idx,
            end: idx,
        })
    }

    fn concat(&mut self, a: Frag, b: Frag) -> Frag {
        self.set_next(a.end, b.start);
        Frag {
            start: a.start,
            end: b.end,
        }
    }

    fn emit_empty(&mut self) -> Result<Frag, RegexError> {
        self.emit_single(Inst::Jump { next: PATCH_NONE })
    }

    fn parse_alternation(&mut self) -> Result<Frag, RegexError> {
        let mut lhs = self.parse_concat()?;
        while self.peek_char() == Some('|') {
            let _ = self.bump_char();
            let rhs = self.parse_concat()?;
            let split = self.emit(Inst::Split {
                a: lhs.start,
                b: rhs.start,
            })?;

            let join = self.emit(Inst::Jump { next: PATCH_NONE })?;
            self.set_next(lhs.end, join);
            self.set_next(rhs.end, join);

            lhs = Frag {
                start: split,
                end: join,
            };
        }

        Ok(lhs)
    }

    fn parse_concat(&mut self) -> Result<Frag, RegexError> {
        let mut acc: Option<Frag> = None;
        while let Some(c) = self.peek_char() {
            if c == '|' || c == ')' {
                break;
            }

            let atom_start_pos = self.pos;
            let atom_start_groups = self.group_count;
            let atom = self.parse_atom()?;
            let atom_end_pos = self.pos;
            let piece =
                self.parse_quantifier(atom, atom_start_pos, atom_end_pos, atom_start_groups)?;
            acc = Some(acc.map_or(piece, |prev| self.concat(prev, piece)));
        }

        acc.map_or_else(|| self.emit_empty(), Ok)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_quantifier(
        &mut self,
        frag: Frag,
        atom_start_pos: usize,
        atom_end_pos: usize,
        atom_start_groups: usize,
    ) -> Result<Frag, RegexError> {
        let Some(q) = self.peek_char() else {
            return Ok(frag);
        };

        match q {
            '*' | '+' | '?' => {
                let _ = self.bump_char();
                let non_greedy = if self.peek_char() == Some('?') {
                    let _ = self.bump_char();
                    true
                } else {
                    false
                };

                match q {
                    '*' => {
                        let join = self.emit(Inst::Jump { next: PATCH_NONE })?;
                        let split = if non_greedy {
                            self.emit(Inst::Split {
                                a: join,
                                b: frag.start,
                            })?
                        } else {
                            self.emit(Inst::Split {
                                a: frag.start,
                                b: join,
                            })?
                        };

                        self.set_next(frag.end, split);
                        Ok(Frag {
                            start: split,
                            end: join,
                        })
                    }
                    '+' => {
                        let join = self.emit(Inst::Jump { next: PATCH_NONE })?;
                        let split = if non_greedy {
                            self.emit(Inst::Split {
                                a: join,
                                b: frag.start,
                            })?
                        } else {
                            self.emit(Inst::Split {
                                a: frag.start,
                                b: join,
                            })?
                        };

                        self.set_next(frag.end, split);
                        Ok(Frag {
                            start: frag.start,
                            end: join,
                        })
                    }
                    '?' => {
                        let join = self.emit(Inst::Jump { next: PATCH_NONE })?;
                        let split = if non_greedy {
                            self.emit(Inst::Split {
                                a: join,
                                b: frag.start,
                            })?
                        } else {
                            self.emit(Inst::Split {
                                a: frag.start,
                                b: join,
                            })?
                        };

                        self.set_next(frag.end, join);
                        Ok(Frag {
                            start: split,
                            end: join,
                        })
                    }
                    _ => Ok(frag),
                }
            }
            '{' => {
                let brace_pos = self.pos;
                let Some((min_rep, max_rep, after_brace)) = self.try_parse_braced_repeat() else {
                    return Ok(frag);
                };

                if min_rep > MAX_REPEAT || max_rep.is_some_and(|mx| mx > MAX_REPEAT || mx < min_rep)
                {
                    return Err(RegexError::InvalidRepeat { offset: brace_pos });
                }

                self.pos = after_brace;
                let non_greedy = if self.peek_char() == Some('?') {
                    let _ = self.bump_char();
                    true
                } else {
                    false
                };

                self.expand_repeat(
                    frag,
                    atom_start_pos,
                    atom_end_pos,
                    atom_start_groups,
                    min_rep,
                    max_rep,
                    non_greedy,
                )
            }
            _ => Ok(frag),
        }
    }

    fn try_parse_braced_repeat(&self) -> Option<(usize, Option<usize>, usize)> {
        let bytes = self.pat.as_bytes();
        let mut i = self.pos + 1;
        let mut min_val = 0usize;
        let mut has_min = false;

        while let Some(&b) = bytes.get(i) {
            if !b.is_ascii_digit() {
                break;
            }

            has_min = true;
            min_val = min_val
                .saturating_mul(10)
                .saturating_add(usize::from(b - b'0'));
            i += 1;
        }

        if !has_min {
            return None;
        }

        match bytes.get(i) {
            Some(b'}') => Some((min_val, Some(min_val), i + 1)),
            Some(b',') => {
                i += 1;
                if bytes.get(i) == Some(&b'}') {
                    return Some((min_val, None, i + 1));
                }

                let mut max_val = 0usize;
                let mut has_max = false;
                while let Some(&b) = bytes.get(i) {
                    if !b.is_ascii_digit() {
                        break;
                    }

                    has_max = true;
                    max_val = max_val
                        .saturating_mul(10)
                        .saturating_add(usize::from(b - b'0'));
                    i += 1;
                }

                if has_max && bytes.get(i) == Some(&b'}') {
                    Some((min_val, Some(max_val), i + 1))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Re-parses the atom slice `atom_start..atom_end` to emit fresh NFA copies for `{m,n}`.
    fn clone_atom(
        &mut self,
        atom_start: usize,
        atom_end: usize,
        atom_start_groups: usize,
    ) -> Result<Frag, RegexError> {
        let saved_pos = self.pos;
        let saved_groups = self.group_count;
        self.pos = atom_start;
        self.group_count = atom_start_groups;
        let f = self.parse_atom()?;
        self.pos = saved_pos;
        let _ = atom_end;
        self.group_count = saved_groups;
        Ok(f)
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_repeat(
        &mut self,
        first_frag: Frag,
        atom_start: usize,
        atom_end: usize,
        atom_start_groups: usize,
        min_rep: usize,
        max_rep: Option<usize>,
        non_greedy: bool,
    ) -> Result<Frag, RegexError> {
        if min_rep == 0 && max_rep == Some(0) {
            // `{0}` matches empty string (first_frag becomes dead bytecode).
            return self.emit_empty();
        }

        let mut acc: Option<Frag> = None;
        let mut used_first = false;

        for _ in 0..min_rep {
            let piece = if used_first {
                self.clone_atom(atom_start, atom_end, atom_start_groups)?
            } else {
                used_first = true;
                first_frag
            };

            acc = Some(acc.map_or(piece, |prev| self.concat(prev, piece)));
        }

        if let Some(mx) = max_rep {
            for _ in min_rep..mx {
                let piece = if used_first {
                    self.clone_atom(atom_start, atom_end, atom_start_groups)?
                } else {
                    used_first = true;
                    first_frag
                };

                let join = self.emit(Inst::Jump { next: PATCH_NONE })?;
                let split = if non_greedy {
                    self.emit(Inst::Split {
                        a: join,
                        b: piece.start,
                    })?
                } else {
                    self.emit(Inst::Split {
                        a: piece.start,
                        b: join,
                    })?
                };

                self.set_next(piece.end, join);
                let opt = Frag {
                    start: split,
                    end: join,
                };

                acc = Some(acc.map_or(opt, |prev| self.concat(prev, opt)));
            }
        } else {
            // `{min,}`: append `atom*`.
            let piece = if used_first {
                self.clone_atom(atom_start, atom_end, atom_start_groups)?
            } else {
                first_frag
            };

            let join = self.emit(Inst::Jump { next: PATCH_NONE })?;
            let split = if non_greedy {
                self.emit(Inst::Split {
                    a: join,
                    b: piece.start,
                })?
            } else {
                self.emit(Inst::Split {
                    a: piece.start,
                    b: join,
                })?
            };

            self.set_next(piece.end, split);
            let star = Frag {
                start: split,
                end: join,
            };

            acc = Some(acc.map_or(star, |prev| self.concat(prev, star)));
        }

        acc.map_or_else(|| self.emit_empty(), Ok)
    }

    fn parse_atom(&mut self) -> Result<Frag, RegexError> {
        let start_pos = self.pos;
        let Some(c) = self.bump_char() else {
            return Err(RegexError::Syntax { offset: start_pos });
        };

        match c {
            '.' => self.emit_single(Inst::Any {
                dot_nl: self.flags.dot_all,
                next: PATCH_NONE,
            }),
            '^' => self.emit_single(Inst::Anchor {
                kind: if self.flags.multiline {
                    AnchorKind::StartLine
                } else {
                    AnchorKind::StartText
                },
                next: PATCH_NONE,
            }),
            '$' => self.emit_single(Inst::Anchor {
                kind: if self.flags.multiline {
                    AnchorKind::EndLine
                } else {
                    AnchorKind::EndText
                },
                next: PATCH_NONE,
            }),
            '(' => self.parse_group(start_pos),
            '[' => self.parse_char_class(start_pos),
            '\\' => self.parse_escape(start_pos),
            '*' | '+' | '?' => Err(RegexError::Syntax { offset: start_pos }),
            lit => self.emit_single(Inst::Char {
                ch: lit,
                fold_ascii: self.flags.case_insensitive && lit.is_ascii_alphabetic(),
                next: PATCH_NONE,
            }),
        }
    }

    fn parse_group(&mut self, open_pos: usize) -> Result<Frag, RegexError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(RegexError::MaxDepth);
        }

        self.depth += 1;
        let saved_flags = self.flags;

        let res = if self.peek_char() == Some('?') {
            let _ = self.bump_char();
            if self.peek_char() == Some(':') {
                let _ = self.bump_char();
                let inner = self.parse_alternation()?;
                if self.bump_char() != Some(')') {
                    return Err(RegexError::Unclosed { offset: open_pos });
                }

                Ok(inner)
            } else {
                // Inline flags `(?ims)` or scoped `(?ims:...)`
                let mut neg = false;
                let mut new_flags = self.flags;
                loop {
                    match self.bump_char() {
                        Some('i') => new_flags.case_insensitive = !neg,
                        Some('m') => new_flags.multiline = !neg,
                        Some('s') => new_flags.dot_all = !neg,
                        Some('-') if !neg => neg = true,
                        Some(':') => break,
                        Some(')') => {
                            self.flags = new_flags;
                            self.depth -= 1;
                            return self.emit_empty();
                        }
                        _ => return Err(RegexError::Syntax { offset: self.pos }),
                    }
                }

                self.flags = new_flags;
                let inner = self.parse_alternation()?;
                self.flags = saved_flags;
                if self.bump_char() != Some(')') {
                    return Err(RegexError::Unclosed { offset: open_pos });
                }

                Ok(inner)
            }
        } else {
            let group_id = self.group_count;
            if group_id >= MAX_CAPTURES {
                return Err(RegexError::TooManyCaptures);
            }

            self.group_count += 1;
            let inner = self.parse_alternation()?;
            if self.bump_char() != Some(')') {
                return Err(RegexError::Unclosed { offset: open_pos });
            }

            #[allow(clippy::cast_possible_truncation)]
            let open_slot = (group_id * 2) as u8;
            let close_slot = open_slot + 1;
            let s_open = self.emit_single(Inst::Save {
                slot: open_slot,
                next: PATCH_NONE,
            })?;

            let s_close = self.emit_single(Inst::Save {
                slot: close_slot,
                next: PATCH_NONE,
            })?;

            let a = self.concat(s_open, inner);
            Ok(self.concat(a, s_close))
        };

        self.depth -= 1;
        res
    }

    fn parse_escape(&mut self, esc_pos: usize) -> Result<Frag, RegexError> {
        let Some(c) = self.bump_char() else {
            return Err(RegexError::Unclosed { offset: esc_pos });
        };

        match c {
            'A' => self.emit_single(Inst::Anchor {
                kind: AnchorKind::StartText,
                next: PATCH_NONE,
            }),
            'z' => self.emit_single(Inst::Anchor {
                kind: AnchorKind::EndText,
                next: PATCH_NONE,
            }),
            'b' => self.emit_single(Inst::Anchor {
                kind: AnchorKind::WordBoundary,
                next: PATCH_NONE,
            }),
            'B' => self.emit_single(Inst::Anchor {
                kind: AnchorKind::NonWordBoundary,
                next: PATCH_NONE,
            }),
            'd' | 'D' | 'w' | 'W' | 's' | 'S' => {
                let mut cls = CharClass::empty(matches!(c, 'D' | 'W' | 'S'));
                add_shorthand_ascii(&mut cls.ascii, c.to_ascii_lowercase());
                let idx = self.push_class(cls)?;

                self.emit_single(Inst::Class {
                    class_idx: idx,
                    next: PATCH_NONE,
                })
            }
            _ => {
                let ch = self.parse_escaped_char(c, esc_pos)?;
                self.emit_single(Inst::Char {
                    ch,
                    fold_ascii: self.flags.case_insensitive && ch.is_ascii_alphabetic(),
                    next: PATCH_NONE,
                })
            }
        }
    }

    fn parse_escaped_char(&mut self, c: char, esc_pos: usize) -> Result<char, RegexError> {
        match c {
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            'f' => Ok('\x0C'),
            'v' => Ok('\x0B'),
            '0' => Ok('\0'),
            'x' => {
                let h0 = self.bump_hex(esc_pos)?;
                let h1 = self.bump_hex(esc_pos)?;
                let v = (h0 << 4) | h1;
                char::from_u32(v).ok_or(RegexError::Syntax { offset: esc_pos })
            }
            'u' => {
                if self.peek_char() == Some('{') {
                    let _ = self.bump_char();
                    let mut val = 0u32;
                    let mut digits = 0usize;

                    while let Some(ch) = self.peek_char() {
                        if ch == '}' {
                            let _ = self.bump_char();
                            break;
                        }

                        let d = hex_val(ch).ok_or(RegexError::Syntax { offset: self.pos })?;
                        let _ = self.bump_char();
                        val = val
                            .checked_shl(4)
                            .ok_or(RegexError::Syntax { offset: esc_pos })?
                            | d;
                        digits += 1;
                        if digits > 6 {
                            return Err(RegexError::Syntax { offset: esc_pos });
                        }
                    }

                    if digits == 0 {
                        return Err(RegexError::Syntax { offset: esc_pos });
                    }

                    char::from_u32(val).ok_or(RegexError::Syntax { offset: esc_pos })
                } else {
                    let mut val = 0u32;
                    for _ in 0..4 {
                        val = (val << 4) | self.bump_hex(esc_pos)?;
                    }

                    char::from_u32(val).ok_or(RegexError::Syntax { offset: esc_pos })
                }
            }
            other => Ok(other),
        }
    }

    fn bump_hex(&mut self, err_pos: usize) -> Result<u32, RegexError> {
        let ch = self
            .bump_char()
            .ok_or(RegexError::Unclosed { offset: err_pos })?;
        hex_val(ch).ok_or(RegexError::Syntax { offset: err_pos })
    }

    #[allow(clippy::cast_possible_truncation)]
    fn push_class(&mut self, cls: CharClass) -> Result<u16, RegexError> {
        let idx = self.classes.len();
        let _ = self
            .classes
            .try_push(cls)
            .map_err(|_| RegexError::TooLarge)?;
        Ok(idx as u16)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn parse_char_class(&mut self, open_pos: usize) -> Result<Frag, RegexError> {
        let negated = if self.peek_char() == Some('^') {
            let _ = self.bump_char();
            true
        } else {
            false
        };

        let mut cls = CharClass::empty(negated);
        let range_start = self.ranges.len() as u16;
        let mut first = true;

        loop {
            let item_pos = self.pos;
            let Some(c) = self.bump_char() else {
                return Err(RegexError::Unclosed { offset: open_pos });
            };

            if c == ']' && !first {
                break;
            }

            first = false;

            if c == '\\' {
                let Some(ec) = self.bump_char() else {
                    return Err(RegexError::Unclosed { offset: open_pos });
                };

                if matches!(ec, 'd' | 'D' | 'w' | 'W' | 's' | 'S') {
                    add_shorthand_in_class(&mut cls.ascii, ec);
                    continue;
                }

                let start_ch = self.parse_escaped_char(ec, item_pos)?;
                self.parse_class_item_or_range(start_ch, &mut cls, open_pos)?;
                continue;
            }

            self.parse_class_item_or_range(c, &mut cls, open_pos)?;
        }

        cls.non_ascii_start = range_start;
        cls.non_ascii_len = (self.ranges.len() as u16) - range_start;
        let idx = self.push_class(cls)?;

        self.emit_single(Inst::Class {
            class_idx: idx,
            next: PATCH_NONE,
        })
    }

    fn parse_class_item_or_range(
        &mut self,
        start_ch: char,
        cls: &mut CharClass,
        open_pos: usize,
    ) -> Result<(), RegexError> {
        if self.peek_char() == Some('-') {
            let dash_pos = self.pos;
            let _ = self.bump_char();
            if self.peek_char() == Some(']') {
                // Trailing `-` is literal.
                self.add_class_char(cls, start_ch)?;
                self.add_class_char(cls, '-')?;
                return Ok(());
            }

            let Some(end_raw) = self.bump_char() else {
                return Err(RegexError::Unclosed { offset: open_pos });
            };

            let end_ch = if end_raw == '\\' {
                let ec = self
                    .bump_char()
                    .ok_or(RegexError::Unclosed { offset: open_pos })?;
                self.parse_escaped_char(ec, dash_pos)?
            } else {
                end_raw
            };

            if start_ch > end_ch {
                return Err(RegexError::Syntax { offset: dash_pos });
            }

            self.add_class_range(cls, start_ch, end_ch)?;
        } else {
            self.add_class_char(cls, start_ch)?;
        }

        Ok(())
    }

    fn add_class_char(&mut self, cls: &mut CharClass, ch: char) -> Result<(), RegexError> {
        if ch.is_ascii() {
            let _ = cls.ascii.try_set(ch as usize);
            if self.flags.case_insensitive && ch.is_ascii_alphabetic() {
                let _ = cls.ascii.try_set((ch as u8 ^ 0x20) as usize);
            }
        } else {
            let _ = self
                .ranges
                .try_push((ch, ch))
                .map_err(|_| RegexError::TooLarge)?;
        }

        Ok(())
    }

    fn add_class_range(
        &mut self,
        cls: &mut CharClass,
        lo: char,
        hi: char,
    ) -> Result<(), RegexError> {
        if hi.is_ascii() {
            for b in (lo as u8)..=(hi as u8) {
                let _ = cls.ascii.try_set(usize::from(b));
                if self.flags.case_insensitive && b.is_ascii_alphabetic() {
                    let _ = cls.ascii.try_set(usize::from(b ^ 0x20));
                }
            }
        } else if lo.is_ascii() {
            for b in (lo as u8)..=127u8 {
                let _ = cls.ascii.try_set(usize::from(b));
                if self.flags.case_insensitive && b.is_ascii_alphabetic() {
                    let _ = cls.ascii.try_set(usize::from(b ^ 0x20));
                }
            }

            let _ = self
                .ranges
                .try_push(('\u{80}', hi))
                .map_err(|_| RegexError::TooLarge)?;
        } else {
            let _ = self
                .ranges
                .try_push((lo, hi))
                .map_err(|_| RegexError::TooLarge)?;
        }

        Ok(())
    }
}

#[inline]
const fn hex_val(c: char) -> Option<u32> {
    match c {
        '0'..='9' => Some((c as u32) - ('0' as u32)),
        'a'..='f' => Some((c as u32) - ('a' as u32) + 10),
        'A'..='F' => Some((c as u32) - ('A' as u32) + 10),
        _ => None,
    }
}

fn add_shorthand_ascii(bits: &mut SmallBitSet<2>, kind: char) {
    match kind {
        'd' => {
            for b in b'0'..=b'9' {
                let _ = bits.try_set(usize::from(b));
            }
        }
        'w' => {
            for b in b'0'..=b'9' {
                let _ = bits.try_set(usize::from(b));
            }

            for b in b'A'..=b'Z' {
                let _ = bits.try_set(usize::from(b));
            }

            for b in b'a'..=b'z' {
                let _ = bits.try_set(usize::from(b));
            }

            let _ = bits.try_set(usize::from(b'_'));
        }
        's' => {
            for b in [b' ', b'\t', b'\n', b'\r', 0x0B, 0x0C] {
                let _ = bits.try_set(usize::from(b));
            }
        }
        _ => {}
    }
}

fn add_shorthand_in_class(bits: &mut SmallBitSet<2>, kind: char) {
    if kind.is_ascii_lowercase() {
        add_shorthand_ascii(bits, kind);
    } else {
        let mut tmp = SmallBitSet::<2>::new();
        add_shorthand_ascii(&mut tmp, kind.to_ascii_lowercase());
        for b in 0..128usize {
            if !tmp.test(b) {
                let _ = bits.try_set(b);
            }
        }
    }
}

#[inline]
const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn check_anchor(kind: AnchorKind, text: &[u8], pos: usize) -> bool {
    match kind {
        AnchorKind::StartText => pos == 0,
        AnchorKind::EndText => pos == text.len(),
        AnchorKind::StartLine => pos == 0 || text.get(pos - 1) == Some(&b'\n'),
        AnchorKind::EndLine => pos == text.len() || text.get(pos) == Some(&b'\n'),
        AnchorKind::WordBoundary => {
            let left = pos > 0 && text.get(pos - 1).is_some_and(|&b| is_word_byte(b));
            let right = text.get(pos).is_some_and(|&b| is_word_byte(b));
            left != right
        }
        AnchorKind::NonWordBoundary => {
            let left = pos > 0 && text.get(pos - 1).is_some_and(|&b| is_word_byte(b));
            let right = text.get(pos).is_some_and(|&b| is_word_byte(b));
            left == right
        }
    }
}

/// Extracts a mandatory literal UTF-8 prefix from a compiled NFA (stops at branches/classes/folds).
fn extract_literal_prefix(insts: &[Inst], start: u16, out: &mut InlineVec<u8, 64>) -> bool {
    let mut cur = start;
    let mut anchored = false;
    let mut steps = 0usize;

    while steps < 128 {
        steps += 1;
        let Some(&inst) = insts.get(cur as usize) else {
            break;
        };

        match inst {
            Inst::Jump { next } | Inst::Save { next, .. } => {
                cur = next;
            }
            Inst::Anchor {
                kind: AnchorKind::StartText,
                next,
            } => {
                if out.is_empty() {
                    anchored = true;
                }

                cur = next;
            }
            Inst::Char {
                ch,
                fold_ascii: false,
                next,
            } => {
                let mut tmp = [0u8; 4];
                let bytes = ch.encode_utf8(&mut tmp).as_bytes();
                if bytes.len() > out.remaining() {
                    break;
                }

                for &b in bytes {
                    let _ = out.try_push(b);
                }

                cur = next;
            }
            _ => break,
        }
    }

    anchored
}

impl<'a> Regex<'a> {
    /// Compiles `pattern` into a linear-time NFA carved permanently from `arena`.
    pub fn compile_in(arena: &mut Arena<'a>, pattern: &str) -> Result<Self, RegexError> {
        let mut compiler = Compiler::new(pattern);
        let body = compiler.parse_alternation()?;
        if compiler.pos != pattern.len() {
            return Err(RegexError::Syntax {
                offset: compiler.pos,
            });
        }

        // Wrap pattern in group 0 save slots: `Save(0) -> body -> Save(1) -> Match`.
        let s0 = compiler.emit_single(Inst::Save {
            slot: 0,
            next: PATCH_NONE,
        })?;

        let s1 = compiler.emit_single(Inst::Save {
            slot: 1,
            next: PATCH_NONE,
        })?;

        let m = compiler.emit(Inst::Match)?;
        let f0 = compiler.concat(s0, body);
        let full = compiler.concat(f0, s1);
        compiler.set_next(full.end, m);

        let mut prefix_buf = InlineVec::<u8, 64>::new();
        let anchored_start =
            extract_literal_prefix(compiler.insts.as_slice(), full.start, &mut prefix_buf);

        let mut inst_vec = FixedVec::new_in(arena, compiler.insts.len())?;
        let _ = inst_vec.try_extend_copied(compiler.insts.as_slice());
        let insts = inst_vec.into_slice();

        let mut cls_vec = FixedVec::new_in(arena, compiler.classes.len())?;
        let _ = cls_vec.try_extend_copied(compiler.classes.as_slice());
        let classes = cls_vec.into_slice();

        let mut rng_vec = FixedVec::new_in(arena, compiler.ranges.len())?;
        let _ = rng_vec.try_extend_copied(compiler.ranges.as_slice());
        let ranges = rng_vec.into_slice();

        let mut pfx_vec = FixedVec::new_in(arena, prefix_buf.len())?;
        let _ = pfx_vec.try_extend_copied(prefix_buf.as_slice());
        let prefix = pfx_vec.into_slice();

        Ok(Self {
            insts,
            classes,
            ranges,
            prefix,
            start: full.start,
            group_count: compiler.group_count,
            anchored_start,
        })
    }

    /// Number of capturing groups (including group `0`).
    #[must_use]
    #[inline]
    pub const fn captures_len(&self) -> usize {
        self.group_count
    }

    /// Returns `true` if `text` matches anywhere (guaranteed `O(n * m)` worst-case).
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        self.run_thompson_is_match(text)
    }

    /// Finds the leftmost-first match in `text` (guaranteed `O(n * m)` worst-case).
    #[must_use]
    pub fn find<'t>(&self, text: &'t str) -> Option<Match<'t>> {
        self.find_at(text, 0)
    }

    /// Finds the leftmost-first match starting at or after byte offset `start_pos`.
    #[must_use]
    pub fn find_at<'t>(&self, text: &'t str, start_pos: usize) -> Option<Match<'t>> {
        if start_pos > text.len() || !text.is_char_boundary(start_pos) {
            return None;
        }

        if self.anchored_start && start_pos > 0 {
            return None;
        }

        self.run_pikevm_find(text, start_pos)
    }

    /// Finds the leftmost-first match and all capture groups in `text`.
    #[must_use]
    pub fn captures<'t>(&self, text: &'t str) -> Option<Captures<'t>> {
        self.captures_at(text, 0)
    }

    /// Finds the leftmost-first match and all capture groups starting at or after `start_pos`.
    #[must_use]
    pub fn captures_at<'t>(&self, text: &'t str, start_pos: usize) -> Option<Captures<'t>> {
        if start_pos > text.len() || !text.is_char_boundary(start_pos) {
            return None;
        }

        if self.anchored_start && start_pos > 0 {
            return None;
        }

        self.run_pikevm(text, start_pos)
    }

    /// Iterates over all non-overlapping leftmost-first matches in `text`.
    #[must_use]
    #[inline]
    pub const fn find_iter<'r, 't>(&'r self, text: &'t str) -> FindIter<'r, 'a, 't> {
        FindIter {
            re: self,
            text,
            pos: 0,
            done: false,
        }
    }

    /// Replaces all non-overlapping matches in `text` with literal `replacement`, writing into `out`.
    pub fn replace_all_into(
        &self,
        text: &str,
        replacement: &str,
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, CapError> {
        let saved = out.len();
        let mut last = 0usize;
        for m in self.find_iter(text) {
            if let Some(before) = text.as_bytes().get(last..m.start())
                && out.put_slice(before).is_err()
            {
                out.truncate(saved);
                return Err(CapError);
            }

            if out.put_slice(replacement.as_bytes()).is_err() {
                out.truncate(saved);
                return Err(CapError);
            }

            last = m.end();
        }

        if let Some(tail) = text.as_bytes().get(last..)
            && out.put_slice(tail).is_err()
        {
            out.truncate(saved);
            return Err(CapError);
        }

        Ok(out.len() - saved)
    }

    // -------------------------------------------------------------------------
    // Fast Thompson NFA Boolean Matcher (Zero Capture Overhead + SIMD Prefix)
    // -------------------------------------------------------------------------

    #[inline]
    fn add_thompson_state(
        &self,
        pc: u16,
        text: &[u8],
        pos: usize,
        list: &mut InlineVec<u16, MAX_STATES>,
        visited: &mut SmallBitSet<STATE_WORDS>,
    ) -> bool {
        let mut stack = InlineVec::<u16, MAX_STATES>::new();
        let _ = stack.try_push(pc);
        while let Some(cur) = stack.pop() {
            if visited.test(cur as usize) {
                continue;
            }

            let _ = visited.try_set(cur as usize);
            let Some(&inst) = self.insts.get(cur as usize) else {
                continue;
            };

            match inst {
                Inst::Match => return true,
                Inst::Jump { next } | Inst::Save { next, .. } => {
                    let _ = stack.try_push(next);
                }
                Inst::Split { a, b } => {
                    let _ = stack.try_push(b);
                    let _ = stack.try_push(a);
                }
                Inst::Anchor { kind, next } => {
                    if check_anchor(kind, text, pos) {
                        let _ = stack.try_push(next);
                    }
                }
                Inst::Char { .. } | Inst::Any { .. } | Inst::Class { .. } => {
                    let _ = list.try_push(cur);
                }
            }
        }

        false
    }

    #[inline]
    fn next_char_fast(text: &str, bytes: &[u8], pos: usize) -> Option<(char, usize)> {
        let &b = bytes.get(pos)?;
        if b < 0x80 {
            Some((char::from(b), pos + 1))
        } else {
            let ch = text.get(pos..)?.chars().next()?;
            Some((ch, pos + ch.len_utf8()))
        }
    }

    fn run_thompson_is_match(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        let mut buf_a = InlineVec::<u16, MAX_STATES>::new();
        let mut buf_b = InlineVec::<u16, MAX_STATES>::new();
        let mut vis_a = SmallBitSet::<STATE_WORDS>::new();
        let mut vis_b = SmallBitSet::<STATE_WORDS>::new();
        let mut cur = &mut buf_a;
        let mut next_list = &mut buf_b;
        let mut cur_vis = &mut vis_a;
        let mut next_vis = &mut vis_b;

        let mut pos = 0usize;
        loop {
            // SIMD literal prefix skip when no NFA threads are active.
            if cur.is_empty() && !self.prefix.is_empty() {
                let tail = bytes.get(pos..).unwrap_or(&[]);
                let found = if self.prefix.len() == 1 {
                    self.prefix.first().and_then(|&b| memchr(tail, b))
                } else {
                    memmem(tail, self.prefix)
                };

                let Some(rel) = found else {
                    return false;
                };

                if self.anchored_start && pos + rel > 0 {
                    return false;
                }

                pos += rel;
            }

            if (!self.anchored_start || pos == 0)
                && self.add_thompson_state(self.start, bytes, pos, cur, cur_vis)
            {
                return true;
            }

            let Some((ch, next_pos)) = Self::next_char_fast(text, bytes, pos) else {
                return false;
            };

            next_list.clear();
            next_vis.clear_all();
            for &pc in cur.as_slice() {
                let Some(&inst) = self.insts.get(pc as usize) else {
                    continue;
                };

                let matched_next = match inst {
                    Inst::Char {
                        ch: expected,
                        fold_ascii,
                        next: target,
                    } => {
                        let ok = if fold_ascii {
                            ch.eq_ignore_ascii_case(&expected)
                        } else {
                            ch == expected
                        };

                        ok.then_some(target)
                    }
                    Inst::Any {
                        dot_nl,
                        next: target,
                    } => (dot_nl || ch != '\n').then_some(target),
                    Inst::Class {
                        class_idx,
                        next: target,
                    } => self
                        .classes
                        .get(class_idx as usize)
                        .is_some_and(|c| c.matches(ch, self.ranges))
                        .then_some(target),
                    _ => None,
                };

                if let Some(target) = matched_next
                    && self.add_thompson_state(target, bytes, next_pos, next_list, next_vis)
                {
                    return true;
                }
            }

            (cur, next_list) = (next_list, cur);
            (cur_vis, next_vis) = (next_vis, cur_vis);
            pos = next_pos;

            if self.anchored_start && cur.is_empty() {
                return false;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Lightweight PikeVM Leftmost-First Span Finder (16 bytes/thread, zero capture array)
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn run_pikevm_find<'t>(&self, text: &'t str, start_pos: usize) -> Option<Match<'t>> {
        #[derive(Clone, Copy)]
        struct FindThread {
            pc: u16,
            start: usize,
        }

        let bytes = text.as_bytes();
        let mut buf_a = InlineVec::<FindThread, MAX_STATES>::new();
        let mut buf_b = InlineVec::<FindThread, MAX_STATES>::new();
        let mut vis_a = SmallBitSet::<STATE_WORDS>::new();
        let mut vis_b = SmallBitSet::<STATE_WORDS>::new();
        let mut stack = InlineVec::<FindThread, MAX_STATES>::new();
        let mut cur = &mut buf_a;
        let mut next_list = &mut buf_b;
        let mut cur_vis = &mut vis_a;
        let mut next_vis = &mut vis_b;
        let mut best: Option<(usize, usize)> = None;

        let add_thread = |start_pc: u16,
                          match_start: usize,
                          pos: usize,
                          stack: &mut InlineVec<FindThread, MAX_STATES>,
                          list: &mut InlineVec<FindThread, MAX_STATES>,
                          vis: &mut SmallBitSet<STATE_WORDS>,
                          best_match: &mut Option<(usize, usize)>|
         -> bool {
            stack.clear();
            let _ = stack.try_push(FindThread {
                pc: start_pc,
                start: match_start,
            });

            while let Some(mut th) = stack.pop() {
                if vis.test(th.pc as usize) {
                    continue;
                }

                let _ = vis.try_set(th.pc as usize);
                let Some(&inst) = self.insts.get(th.pc as usize) else {
                    continue;
                };

                match inst {
                    Inst::Match => {
                        *best_match = Some((th.start, pos));
                        return true;
                    }
                    Inst::Jump { next: target } | Inst::Save { next: target, .. } => {
                        th.pc = target;
                        let _ = stack.try_push(th);
                    }
                    Inst::Split { a, b } => {
                        let _ = stack.try_push(FindThread {
                            pc: b,
                            start: th.start,
                        });

                        let _ = stack.try_push(FindThread {
                            pc: a,
                            start: th.start,
                        });
                    }
                    Inst::Anchor { kind, next: target } => {
                        if check_anchor(kind, bytes, pos) {
                            th.pc = target;
                            let _ = stack.try_push(th);
                        }
                    }
                    Inst::Char { .. } | Inst::Any { .. } | Inst::Class { .. } => {
                        let _ = list.try_push(th);
                    }
                }
            }

            false
        };

        let mut pos = start_pos;
        loop {
            if cur.is_empty() && best.is_none() && !self.prefix.is_empty() {
                let tail = bytes.get(pos..).unwrap_or(&[]);
                let found = if self.prefix.len() == 1 {
                    self.prefix.first().and_then(|&b| memchr(tail, b))
                } else {
                    memmem(tail, self.prefix)
                };

                let Some(rel) = found else {
                    break;
                };

                if self.anchored_start && pos + rel > 0 {
                    break;
                }

                pos += rel;
            }

            if best.is_none() && (!self.anchored_start || pos == 0) {
                let _ = add_thread(self.start, pos, pos, &mut stack, cur, cur_vis, &mut best);
            }

            if cur.is_empty() {
                if best.is_some() || self.anchored_start {
                    break;
                }

                cur_vis.clear_all();
                let Some((_, next_pos)) = Self::next_char_fast(text, bytes, pos) else {
                    break;
                };

                pos = next_pos;
                continue;
            }

            let Some((ch, next_pos)) = Self::next_char_fast(text, bytes, pos) else {
                break;
            };

            next_list.clear();
            next_vis.clear_all();
            for th in cur.as_slice() {
                let Some(&inst) = self.insts.get(th.pc as usize) else {
                    continue;
                };

                let matched_next = match inst {
                    Inst::Char {
                        ch: expected,
                        fold_ascii,
                        next: target,
                    } => {
                        let ok = if fold_ascii {
                            ch.eq_ignore_ascii_case(&expected)
                        } else {
                            ch == expected
                        };

                        ok.then_some(target)
                    }
                    Inst::Any {
                        dot_nl,
                        next: target,
                    } => (dot_nl || ch != '\n').then_some(target),
                    Inst::Class {
                        class_idx,
                        next: target,
                    } => self
                        .classes
                        .get(class_idx as usize)
                        .is_some_and(|c| c.matches(ch, self.ranges))
                        .then_some(target),
                    _ => None,
                };

                if let Some(target) = matched_next
                    && add_thread(
                        target, th.start, next_pos, &mut stack, next_list, next_vis, &mut best,
                    )
                {
                    break;
                }
            }

            (cur, next_list) = (next_list, cur);
            (cur_vis, next_vis) = (next_vis, cur_vis);
            pos = next_pos;
        }

        let (start, end) = best?;
        Some(Match { text, start, end })
    }

    // -------------------------------------------------------------------------
    // PikeVM Leftmost-First Capture Engine (Guaranteed O(n * m))
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
    fn run_pikevm<'t>(&self, text: &'t str, start_pos: usize) -> Option<Captures<'t>> {
        const TOTAL_SLOTS: usize = MAX_CAPTURES * 2;
        const UNSET: u32 = u32::MAX;
        const MAX_CAP_THREADS: usize = 128;

        #[derive(Clone, Copy)]
        struct Thread {
            pc: u16,
            saves: [u32; TOTAL_SLOTS],
        }

        if text.len() >= u32::MAX as usize {
            return None;
        }

        let bytes = text.as_bytes();
        let active_slots = self.group_count * 2;
        let mut buf_a = InlineVec::<Thread, MAX_CAP_THREADS>::new();
        let mut buf_b = InlineVec::<Thread, MAX_CAP_THREADS>::new();
        let mut vis_a = SmallBitSet::<STATE_WORDS>::new();
        let mut vis_b = SmallBitSet::<STATE_WORDS>::new();
        let mut stack = InlineVec::<Thread, 64>::new();
        let mut cur = &mut buf_a;
        let mut next_list = &mut buf_b;
        let mut cur_vis = &mut vis_a;
        let mut next_vis = &mut vis_b;
        let mut best: Option<[u32; TOTAL_SLOTS]> = None;

        // Iterative epsilon closure preserving exact leftmost-first thread priority.
        let add_thread = |start_pc: u16,
                          init_saves: [u32; TOTAL_SLOTS],
                          pos: usize,
                          stack: &mut InlineVec<Thread, 64>,
                          list: &mut InlineVec<Thread, MAX_CAP_THREADS>,
                          vis: &mut SmallBitSet<STATE_WORDS>,
                          best_match: &mut Option<[u32; TOTAL_SLOTS]>|
         -> bool {
            stack.clear();
            let _ = stack.try_push(Thread {
                pc: start_pc,
                saves: init_saves,
            });

            while let Some(mut th) = stack.pop() {
                if vis.test(th.pc as usize) {
                    continue;
                }

                let _ = vis.try_set(th.pc as usize);
                let Some(&inst) = self.insts.get(th.pc as usize) else {
                    continue;
                };

                match inst {
                    Inst::Match => {
                        *best_match = Some(th.saves);
                        // Leftmost-first: lower-priority threads in this generation are pruned.
                        return true;
                    }
                    Inst::Jump { next: target } => {
                        th.pc = target;
                        let _ = stack.try_push(th);
                    }
                    Inst::Save { slot, next: target } => {
                        if let Some(s) = th.saves.get_mut(usize::from(slot)) {
                            *s = pos as u32;
                        }

                        th.pc = target;
                        let _ = stack.try_push(th);
                    }
                    Inst::Split { a, b } => {
                        let _ = stack.try_push(Thread {
                            pc: b,
                            saves: th.saves,
                        });

                        let _ = stack.try_push(Thread {
                            pc: a,
                            saves: th.saves,
                        });
                    }
                    Inst::Anchor { kind, next: target } => {
                        if check_anchor(kind, bytes, pos) {
                            th.pc = target;
                            let _ = stack.try_push(th);
                        }
                    }
                    Inst::Char { .. } | Inst::Any { .. } | Inst::Class { .. } => {
                        let _ = list.try_push(th);
                    }
                }
            }

            false
        };

        let mut pos = start_pos;
        loop {
            // Fast SIMD prefix skip when no higher-priority thread is active and no match yet.
            if cur.is_empty() && best.is_none() && !self.prefix.is_empty() {
                let tail = bytes.get(pos..).unwrap_or(&[]);
                let found = if self.prefix.len() == 1 {
                    self.prefix.first().and_then(|&b| memchr(tail, b))
                } else {
                    memmem(tail, self.prefix)
                };

                let Some(rel) = found else {
                    break;
                };

                if self.anchored_start && pos + rel > 0 {
                    break;
                }

                pos += rel;
            }

            // Spawn a new unanchored search thread at `pos` only if we haven't already found a
            // leftmost match at an earlier starting offset.
            if best.is_none() && (!self.anchored_start || pos == 0) {
                let _ = add_thread(
                    self.start,
                    [UNSET; TOTAL_SLOTS],
                    pos,
                    &mut stack,
                    cur,
                    cur_vis,
                    &mut best,
                );
            }

            if cur.is_empty() {
                if best.is_some() || self.anchored_start {
                    break;
                }

                cur_vis.clear_all();
                let Some((_, next_pos)) = Self::next_char_fast(text, bytes, pos) else {
                    break;
                };

                pos = next_pos;
                continue;
            }

            let Some((ch, next_pos)) = Self::next_char_fast(text, bytes, pos) else {
                break;
            };

            next_list.clear();
            next_vis.clear_all();
            for th in cur.as_slice() {
                let Some(&inst) = self.insts.get(th.pc as usize) else {
                    continue;
                };

                let matched_next = match inst {
                    Inst::Char {
                        ch: expected,
                        fold_ascii,
                        next: target,
                    } => {
                        let ok = if fold_ascii {
                            ch.eq_ignore_ascii_case(&expected)
                        } else {
                            ch == expected
                        };

                        ok.then_some(target)
                    }
                    Inst::Any {
                        dot_nl,
                        next: target,
                    } => (dot_nl || ch != '\n').then_some(target),
                    Inst::Class {
                        class_idx,
                        next: target,
                    } => self
                        .classes
                        .get(class_idx as usize)
                        .is_some_and(|c| c.matches(ch, self.ranges))
                        .then_some(target),
                    _ => None,
                };

                if let Some(target) = matched_next
                    && add_thread(
                        target, th.saves, next_pos, &mut stack, next_list, next_vis, &mut best,
                    )
                {
                    // Highest-priority thread matched at `next_pos`; prune lower-priority threads.
                    break;
                }
            }

            (cur, next_list) = (next_list, cur);
            (cur_vis, next_vis) = (next_vis, cur_vis);
            pos = next_pos;
        }

        let raw = best?;
        let mut slots = [(0u32, 0u32); MAX_CAPTURES];
        let mut present = 0u16;

        for g in 0..(active_slots / 2) {
            let s = raw.get(g * 2).copied().unwrap_or(UNSET);
            let e = raw.get(g * 2 + 1).copied().unwrap_or(UNSET);
            if s != UNSET
                && e != UNSET
                && s <= e
                && (e as usize) <= text.len()
                && let Some(dst) = slots.get_mut(g)
            {
                *dst = (s, e);
                present |= 1u16 << g;
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        Some(Captures {
            text,
            slots,
            present,
            group_count: self.group_count as u8,
        })
    }
}

/// Iterator over non-overlapping [`Match`]es in a string slice.
#[derive(Debug)]
pub struct FindIter<'r, 'a, 't> {
    re: &'r Regex<'a>,
    text: &'t str,
    pos: usize,
    done: bool,
}

impl<'t> Iterator for FindIter<'_, '_, 't> {
    type Item = Match<'t>;

    fn next(&mut self) -> Option<Match<'t>> {
        if self.done {
            return None;
        }

        let m = self.re.find_at(self.text, self.pos)?;
        if m.end() > m.start() {
            self.pos = m.end();
        } else if let Some(ch) = self.text.get(m.end()..).and_then(|s| s.chars().next()) {
            self.pos = m.end() + ch.len_utf8();
        } else {
            self.done = true;
        }

        Some(m)
    }
}
