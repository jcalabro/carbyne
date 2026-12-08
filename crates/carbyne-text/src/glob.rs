//! Zero-allocation iterative linear/polynomial-bounded glob matcher (`#![forbid(unsafe_code)]`).
//!
//! Uses a two-pointer single-bookmark algorithm guaranteeing `O(n * m)` worst-case runtime
//! (zero recursion, zero exponential backtracking on pathological patterns like `a*a*a*...b`).
//!
//! Supported syntax:
//! - `*`: matches zero or more characters (in path mode, does not cross `/`)
//! - `**`: in path mode, matches zero or more path segments including `/`
//! - `?`: matches any single Unicode scalar (in path mode, does not match `/`)
//! - `[abc]`, `[a-z]`, `[!a-z]` / `[^a-z]`: character classes
//! - `\x`: escapes the following character literally

/// Matches `text` against flat glob `pattern` (`*`, `?`, `[...]`, `\x`).
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_impl(pattern, text, false)
}

/// Matches `path` against path-aware glob `pattern` (`*` stops at `/`, `**` crosses `/`).
#[must_use]
pub fn glob_match_path(pattern: &str, path: &str) -> bool {
    glob_match_impl(pattern, path, true)
}

/// Decodes one UTF-8 scalar from `s[pos..]`, returning `(char, next_pos)`.
#[inline]
fn next_char(s: &str, pos: usize) -> Option<(char, usize)> {
    let tail = s.get(pos..)?;
    let c = tail.chars().next()?;
    Some((c, pos + c.len_utf8()))
}

/// Attempts to parse and match a `[...]` character class starting right after `[`.
/// Returns `Some((matched, pos_after_closing_bracket))` if valid, or `None` if unclosed `[`.
fn match_char_class(pat: &str, mut p: usize, target: char) -> Option<(bool, usize)> {
    let mut negate = false;
    if let Some((c, np)) = next_char(pat, p)
        && (c == '!' || c == '^')
    {
        negate = true;
        p = np;
    }

    let mut matched = false;
    let mut first = true;
    while let Some((c, np)) = next_char(pat, p) {
        if c == ']' && !first {
            return Some((if negate { !matched } else { matched }, np));
        }

        first = false;
        let (start_c, after_start) = if c == '\\' {
            next_char(pat, np)?
        } else {
            (c, np)
        };

        p = after_start;

        // Check for `start-end` range (unless `-` is immediately followed by `]`).
        if let Some(('-', after_dash)) = next_char(pat, p)
            && let Some((end_raw, after_end)) = next_char(pat, after_dash)
            && end_raw != ']'
        {
            let (end_c, after_range) = if end_raw == '\\' {
                next_char(pat, after_end)?
            } else {
                (end_raw, after_end)
            };

            p = after_range;
            if start_c <= target && target <= end_c {
                matched = true;
            }

            continue;
        }

        if start_c == target {
            matched = true;
        }
    }

    None
}

fn glob_match_impl(pat: &str, text: &str, path_mode: bool) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;

    // Single star bookmark (`*` or `**`): `(pat_after_star, text_pos, crosses_slash)`.
    let mut star: Option<(usize, usize, bool)> = None;
    // Separate `**` bookmark when a `*` appears inside a `**` suffix in path mode.
    let mut dstar: Option<(usize, usize)> = None;

    loop {
        if let Some((pc, next_p)) = next_char(pat, p) {
            if pc == '*' {
                if path_mode && pat.get(next_p..).is_some_and(|r| r.starts_with('*')) {
                    let mut after = next_p + 1;
                    // Collapse consecutive `*` runs.
                    while pat.get(after..).is_some_and(|r| r.starts_with('*')) {
                        after += 1;
                    }

                    // Handle `/**/` matching zero intermediate directories (e.g. `a/**/b` == `a/b`).
                    let at_seg_start = p == 0 || pat.as_bytes().get(p - 1) == Some(&b'/');
                    if at_seg_start && pat.get(after..).is_some_and(|r| r.starts_with('/')) {
                        dstar = Some((after, t));
                        star = None;
                        p = after + 1;
                        continue;
                    }

                    dstar = Some((after, t));
                    star = None;
                    p = after;
                    continue;
                }

                // Collapse consecutive `*` in flat mode.
                let mut after = next_p;
                if !path_mode {
                    while pat.get(after..).is_some_and(|r| r.starts_with('*')) {
                        after += 1;
                    }
                }

                star = Some((after, t, !path_mode));
                p = after;
                continue;
            }

            if let Some((tc, next_t)) = next_char(text, t) {
                match pc {
                    '?' if !(path_mode && tc == '/') => {
                        p = next_p;
                        t = next_t;
                        continue;
                    }
                    '\\' => {
                        if let Some((esc, after_esc)) = next_char(pat, next_p)
                            && esc == tc
                        {
                            p = after_esc;
                            t = next_t;
                            continue;
                        }
                    }
                    '[' => {
                        if let Some((ok, after_cls)) = match_char_class(pat, next_p, tc) {
                            if ok && !(path_mode && tc == '/') {
                                p = after_cls;
                                t = next_t;
                                continue;
                            }
                        } else if tc == '[' {
                            // Unclosed `[` falls back to literal match.
                            p = next_p;
                            t = next_t;
                            continue;
                        }
                    }
                    _ if pc == tc => {
                        p = next_p;
                        t = next_t;
                        continue;
                    }
                    _ => {}
                }
            }
        } else if t == text.len() {
            return true;
        }

        // Backtrack to `*` bookmark if possible.
        if let Some((sp, st, crosses_slash)) = star
            && let Some((tc, next_st)) = next_char(text, st)
            && (crosses_slash || tc != '/')
        {
            star = Some((sp, next_st, crosses_slash));
            p = sp;
            t = next_st;
            continue;
        }

        // Otherwise backtrack to `**` bookmark if possible.
        if let Some((dp, dt)) = dstar
            && let Some((_, next_dt)) = next_char(text, dt)
        {
            dstar = Some((dp, next_dt));
            star = None;
            p = dp;
            t = next_dt;
            continue;
        }

        return false;
    }
}
