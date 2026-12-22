// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `utils` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: lines and words split where
// Python's `str` splits them.

//! Text taken apart as Python's `str` takes it: lines at every line break
//! `str.splitlines()` knows, and words at runs of what Python calls space --
//! so that `|indent`, `|wordcount` and `|split` cut where Jinja2 cuts.

/// Whether `c` ends a line, as Python's `str.splitlines()` reads lines.
pub(crate) fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\u{b}'
            | '\u{c}'
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// The lines of `text` as Python's `str.splitlines()` has them: apart at
/// every line break it knows -- `\r\n` one of them -- and none after a
/// break at the end.
pub(crate) fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let found = rest.char_indices().find(|&(_, c)| is_line_break(c));
        let Some((at, c)) = found else {
            return Some(std::mem::take(&mut rest));
        };
        let line = &rest[..at];
        let mut after = at + c.len_utf8();
        if c == '\r' && rest[after..].starts_with('\n') {
            after += 1;
        }
        rest = &rest[after..];
        Some(line)
    })
}

/// `s` split at runs of whitespace into at most `maxsplits` pieces, the last
/// the rest as it stands: Python's `str.split(None, maxsplit)`, by Python's
/// reading of what whitespace is.
pub(crate) fn splitn_whitespace(s: &str, maxsplits: usize) -> impl Iterator<Item = &str> + '_ {
    let mut splits = 1;
    let mut skip_ws = true;
    let mut split_start = None;
    let mut last_split_end = 0;
    let mut chars = s.char_indices();

    std::iter::from_fn(move || {
        for (index, c) in chars.by_ref() {
            if splits >= maxsplits && !skip_ws {
                continue;
            }
            if crate::unicode::is_space(c) {
                if let Some(old) = split_start {
                    let rv = &s[old..index];
                    split_start = None;
                    last_split_end = index;
                    splits += 1;
                    skip_ws = true;
                    return Some(rv);
                }
            } else {
                skip_ws = false;
                if split_start.is_none() {
                    split_start = Some(index);
                    last_split_end = index;
                }
            }
        }

        // What is left after the last piece is one piece more, unless it is
        // only space: Python drops that, as it drops space before the first.
        let rest = &s[last_split_end..];
        if rest.chars().all(crate::unicode::is_space) {
            None
        } else {
            last_split_end = s.len();
            Some(rest)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::splitn_whitespace;

    #[test]
    fn splitting_on_whitespace_gives_at_most_n_parts_and_keeps_the_last_whole() {
        fn s(s: &str, n: usize) -> Vec<&str> {
            splitn_whitespace(s, n).collect::<Vec<_>>()
        }

        assert_eq!(s("a b c", 1), vec!["a b c"]);
        assert_eq!(s("a b c", 2), vec!["a", "b c"]);
        assert_eq!(s("a    b c", 2), vec!["a", "b c"]);
        assert_eq!(s("a    b c   ", 2), vec!["a", "b c   "]);
        assert_eq!(s("a   b   c", 3), vec!["a", "b", "c"]);
        assert_eq!(s("a   b   c", 4), vec!["a", "b", "c"]);
        assert_eq!(s("   a   b   c", 3), vec!["a", "b", "c"]);
        assert_eq!(s("   a   b   c", 4), vec!["a", "b", "c"]);
        // A word longer than a character is one piece, wherever it stands.
        assert_eq!(s("ab  cd ef", 2), vec!["ab", "cd ef"]);
        assert_eq!(s(" ab cd ", 3), vec!["ab", "cd"]);
    }
}
