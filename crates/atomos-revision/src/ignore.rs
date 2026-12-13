// SPDX-License-Identifier: Apache-2.0

//! The paths a repository ignores, as Git decides it (`gitignore(5)`): the
//! patterns of an exclude file -- a `.gitignore`, or the repository's own
//! `info/exclude` -- and whether one of them says a path is ignored, or
//! that it is not.
//!
//! A pattern is matched as Git's `wildmatch` matches it, ported here rule
//! for rule: `*` and `?` stop at a `/` where the pattern names a path, `**`
//! between slashes crosses any number of directories, `[...]` is a class
//! with ranges and the POSIX names, and `\` takes the next byte as it is.
//! A pattern with no `/` but a trailing one is matched against a path's
//! last part at any depth below its file; any other is matched against the
//! path from its file's directory. The last pattern of a file that matches
//! decides, and a `!` before it says the path is not ignored.

/// One pattern of an exclude file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern {
    /// The pattern, without its `!`, its leading `/` or its trailing one.
    glob: Vec<u8>,
    /// Whether it says the paths it matches are not ignored: `!`.
    negated: bool,
    /// Whether it matches directories alone: a trailing `/`.
    directory_only: bool,
    /// Whether it is matched against the path from its file's directory
    /// rather than against a path's last part: a `/` before its end.
    anchored: bool,
}

/// The patterns of one exclude file, and the directory they are of.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Patterns {
    /// The directory, from the top of the tree, with its `/`; empty for the
    /// top itself.
    base: Vec<u8>,
    /// The patterns, in the file's order.
    patterns: Vec<Pattern>,
}

impl Patterns {
    /// The patterns of the exclude file `file`, of the directory `base` --
    /// its path from the top of the tree, `/` after it, or nothing for the
    /// top -- as Git reads one: a line a pattern, a byte-order mark before
    /// the first ignored, a carriage return before a line's end and spaces
    /// at its end taken off unless `\` escapes them, an empty line and one
    /// that begins with `#` no pattern.
    #[must_use]
    pub fn read(base: &[u8], file: &[u8]) -> Self {
        let file = file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(file);
        let patterns = file
            .split(|byte| *byte == b'\n')
            .filter_map(|line| {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                // Git reads a line as a string, which ends at a nought.
                let line = line.split(|byte| *byte == 0).next().unwrap_or(line);
                if line.starts_with(b"#") {
                    return None;
                }
                pattern(trimmed(line))
            })
            .collect();
        Self {
            base: base.to_vec(),
            patterns,
        }
    }

    /// What the last pattern that matches `path` -- from the top of the
    /// tree, a directory's where `directory` -- says of it: ignored, not
    /// ignored, or none where no pattern matches it.
    #[must_use]
    pub fn verdict(&self, path: &[u8], directory: bool) -> Option<bool> {
        let name = path
            .iter()
            .rposition(|byte| *byte == b'/')
            .map_or(path, |slash| &path[slash + 1..]);
        let below = path.strip_prefix(self.base.as_slice());
        self.patterns
            .iter()
            .rev()
            .filter(|pattern| directory || !pattern.directory_only)
            .find(|pattern| {
                if pattern.anchored {
                    below.is_some_and(|below| anchored(&pattern.glob, below))
                } else {
                    matches(&pattern.glob, name, false)
                }
            })
            .map(|pattern| !pattern.negated)
    }
}

/// Whether the anchored pattern `glob` matches `path`, from its file's
/// directory, as Git's `match_pathname` matches it: the part before the
/// first wildcard compared as it is, and only the rest by `wildmatch` -- so
/// that a `**` right after that part is one at the start, which crosses
/// directories (`x**/y` matches `x/a/y`).
fn anchored(glob: &[u8], path: &[u8]) -> bool {
    let literal = glob
        .iter()
        .position(|byte| special(*byte))
        .unwrap_or(glob.len());
    path.get(..literal) == Some(&glob[..literal])
        && matches(&glob[literal..], &path[literal..], true)
}

/// A line without the spaces at its end that no `\` escapes.
fn trimmed(line: &[u8]) -> &[u8] {
    let mut end = 0;
    let mut at = 0;
    while at < line.len() {
        match line[at] {
            b' ' => {}
            b'\\' => {
                at += 1;
                end = (at + 1).min(line.len());
            }
            _ => end = at + 1,
        }
        at += 1;
    }
    &line[..end]
}

/// The pattern a line says, if it says one.
fn pattern(line: &[u8]) -> Option<Pattern> {
    let (negated, rest) = match line.strip_prefix(b"!") {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let (directory_only, rest) = match rest.strip_suffix(b"/") {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let anchored = rest.contains(&b'/');
    let glob = if anchored {
        rest.strip_prefix(b"/").unwrap_or(rest)
    } else {
        rest
    };
    (!glob.is_empty() || anchored).then(|| Pattern {
        glob: glob.to_vec(),
        negated,
        directory_only,
        anchored,
    })
}

/// Whether `glob` matches `text` as Git's `wildmatch` matches it, with
/// `WM_PATHNAME` where `path`: `*` and `?` then never match a `/`.
#[must_use]
pub fn matches(glob: &[u8], text: &[u8], path: bool) -> bool {
    wild(glob, text, path) == Outcome::Match
}

/// What `wildmatch` concludes of a pattern and a text, and of the patterns
/// before a star that called it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The text matches.
    Match,
    /// It does not.
    NoMatch,
    /// Nor does any text further along: every star before may give up.
    AbortAll,
    /// Nor can the star before, unless it is a `**`, which may go on.
    AbortToStarStar,
}

/// The byte at `at`, or nought past the end -- as `wildmatch` reads a
/// string that ends in one.
fn byte(bytes: &[u8], at: usize) -> u8 {
    bytes.get(at).copied().unwrap_or(0)
}

/// Whether `byte` begins what is no literal in a pattern.
fn special(byte: u8) -> bool {
    matches!(byte, b'*' | b'?' | b'[' | b'\\')
}

/// `wildmatch`'s `dowild`: the pattern `p` against the text `t`.
fn wild(p: &[u8], t: &[u8], path: bool) -> Outcome {
    let mut pi = 0;
    let mut ti = 0;
    while pi < p.len() {
        let mut p_ch = p[pi];
        let t_ch = byte(t, ti);
        if t_ch == 0 && p_ch != b'*' {
            return Outcome::AbortAll;
        }
        match p_ch {
            b'\\' => {
                pi += 1;
                p_ch = byte(p, pi);
                if t_ch != p_ch {
                    return Outcome::NoMatch;
                }
            }
            b'?' => {
                if path && t_ch == b'/' {
                    return Outcome::NoMatch;
                }
            }
            b'*' => match star(p, pi, t, ti, path) {
                Star::Concluded(outcome) => return outcome,
                Star::Slash(slash, at) => {
                    pi = at;
                    ti = slash;
                }
            },
            b'[' => match class(p, pi, t_ch, path) {
                Ok(end) => pi = end,
                Err(outcome) => return outcome,
            },
            _ => {
                if t_ch != p_ch {
                    return Outcome::NoMatch;
                }
            }
        }
        pi += 1;
        ti += 1;
    }
    if ti < t.len() {
        Outcome::NoMatch
    } else {
        Outcome::Match
    }
}

/// What a star does: conclude, or take the text up to its next `/` and
/// go on from the `/` in the pattern.
enum Star {
    /// The outcome of the whole.
    Concluded(Outcome),
    /// Go on: the text's `/` at the first, the pattern's at the second.
    Slash(usize, usize),
}

/// The star at `pi` of `p`, the text at `ti` of `t`.
fn star(p: &[u8], pi: usize, t: &[u8], ti: usize, path: bool) -> Star {
    let mut pi = pi + 1;
    let match_slash = if byte(p, pi) == b'*' {
        let before = pi.checked_sub(2);
        while byte(p, pi + 1) == b'*' {
            pi += 1;
        }
        pi += 1;
        let after = byte(p, pi);
        let alone = before.is_none_or(|before| p[before] == b'/')
            && (after == 0 || after == b'/' || (after == b'\\' && byte(p, pi + 1) == b'/'));
        if alone {
            // `**/` matches nothing as well as any directories: the rest
            // of the pattern is tried against the text as it is.
            if after == b'/' && wild(&p[pi + 1..], &t[ti..], path) == Outcome::Match {
                return Star::Concluded(Outcome::Match);
            }
            true
        } else {
            !path
        }
    } else {
        !path
    };
    let rest = &t[ti.min(t.len())..];
    if pi >= p.len() {
        // A trailing star matches everything, a single one only up to a `/`.
        if !match_slash && rest.contains(&b'/') {
            return Star::Concluded(Outcome::AbortToStarStar);
        }
        return Star::Concluded(Outcome::Match);
    }
    if !match_slash && p[pi] == b'/' {
        // One star before a `/` takes the rest of one directory's name.
        return match rest.iter().position(|byte| *byte == b'/') {
            Some(slash) => Star::Slash(ti + slash, pi),
            None => Star::Concluded(Outcome::AbortAll),
        };
    }
    let mut at = ti;
    loop {
        if at >= t.len() {
            break;
        }
        if !special(p[pi]) {
            // A literal after the star: what is before its next place is
            // the star's.
            let literal = p[pi];
            while at < t.len() && (match_slash || t[at] != b'/') && t[at] != literal {
                at += 1;
            }
            if byte(t, at) != literal {
                return Star::Concluded(if match_slash {
                    Outcome::AbortAll
                } else {
                    Outcome::AbortToStarStar
                });
            }
        }
        let matched = wild(&p[pi..], &t[at..], path);
        if matched != Outcome::NoMatch {
            if !match_slash || matched != Outcome::AbortToStarStar {
                return Star::Concluded(matched);
            }
        } else if !match_slash && byte(t, at) == b'/' {
            return Star::Concluded(Outcome::AbortToStarStar);
        }
        at += 1;
    }
    Star::Concluded(Outcome::AbortAll)
}

/// The class `[...]` at `pi` of `p` against the byte `t_ch`: where it
/// ends, its `]`, where `t_ch` is in it.
///
/// # Errors
///
/// [`Outcome::NoMatch`] where it is not, [`Outcome::AbortAll`] for a class
/// that does not end or names no class.
fn class(p: &[u8], pi: usize, t_ch: u8, path: bool) -> Result<usize, Outcome> {
    let mut pi = pi + 1;
    let mut p_ch = byte(p, pi);
    if p_ch == b'^' {
        p_ch = b'!';
    }
    let negated = p_ch == b'!';
    if negated {
        pi += 1;
        p_ch = byte(p, pi);
    }
    let mut previous = 0u8;
    let mut matched = false;
    loop {
        if p_ch == 0 {
            return Err(Outcome::AbortAll);
        }
        if p_ch == b'\\' {
            pi += 1;
            p_ch = byte(p, pi);
            if p_ch == 0 {
                return Err(Outcome::AbortAll);
            }
            matched |= t_ch == p_ch;
        } else if p_ch == b'-' && previous != 0 && byte(p, pi + 1) != 0 && byte(p, pi + 1) != b']' {
            pi += 1;
            p_ch = byte(p, pi);
            if p_ch == b'\\' {
                pi += 1;
                p_ch = byte(p, pi);
                if p_ch == 0 {
                    return Err(Outcome::AbortAll);
                }
            }
            matched |= (previous..=p_ch).contains(&t_ch);
            p_ch = 0;
        } else if p_ch == b'[' && byte(p, pi + 1) == b':' {
            let start = pi + 2;
            let mut end = start;
            while byte(p, end) != 0 && byte(p, end) != b']' {
                end += 1;
            }
            if byte(p, end) == 0 {
                return Err(Outcome::AbortAll);
            }
            if end == start || byte(p, end - 1) != b':' {
                // No `:]`: the `[` is one of the class's bytes.
                matched |= t_ch == b'[';
                p_ch = b'[';
            } else {
                matched |= named(&p[start..end - 1], t_ch).ok_or(Outcome::AbortAll)?;
                pi = end;
                p_ch = 0;
            }
        } else {
            matched |= t_ch == p_ch;
        }
        previous = p_ch;
        pi += 1;
        p_ch = byte(p, pi);
        if p_ch == b']' {
            break;
        }
    }
    if matched == negated || (path && t_ch == b'/') {
        return Err(Outcome::NoMatch);
    }
    Ok(pi)
}

/// Whether `t_ch` is of the POSIX class `name`, as Git's own character
/// table says -- ASCII alone; none for a name that is no class.
fn named(name: &[u8], t_ch: u8) -> Option<bool> {
    Some(match name {
        b"alnum" => t_ch.is_ascii_alphanumeric(),
        b"alpha" => t_ch.is_ascii_alphabetic(),
        b"blank" => matches!(t_ch, b' ' | b'\t'),
        b"cntrl" => t_ch.is_ascii_control(),
        b"digit" => t_ch.is_ascii_digit(),
        b"graph" => t_ch.is_ascii_graphic(),
        b"lower" => t_ch.is_ascii_lowercase(),
        b"print" => (0x20..=0x7e).contains(&t_ch),
        b"punct" => t_ch.is_ascii_punctuation(),
        b"space" => matches!(t_ch, b' ' | b'\t' | b'\n' | b'\r'),
        b"upper" => t_ch.is_ascii_uppercase(),
        b"xdigit" => t_ch.is_ascii_hexdigit(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{Patterns, matches, trimmed};

    /// Cases of Git's own `t3070-wildmatch.sh`, matched as a path is:
    /// the pattern, the text, and whether it matches.
    const PATHS: &[(&str, &str, bool)] = &[
        ("foo", "foo", true),
        ("bar", "foo", false),
        ("", "", true),
        ("???", "foo", true),
        ("??", "foo", false),
        ("*", "foo", true),
        ("f*", "foo", true),
        ("*f", "foo", false),
        ("*foo*", "foo", true),
        ("*ob*a*r*", "foobar", true),
        ("*ab", "aaaaaaabababab", true),
        ("foo\\*", "foo*", true),
        ("foo\\*bar", "foobar", false),
        ("f\\\\oo", "f\\oo", true),
        ("*[al]?", "ball", true),
        ("[ten]", "ten", false),
        ("**[!te]", "ten", true),
        ("**[!ten]", "ten", false),
        ("t[a-g]n", "ten", true),
        ("t[!a-g]n", "ten", false),
        ("t[!a-g]n", "ton", true),
        ("t[^a-g]n", "ton", true),
        ("a[]]b", "a]b", true),
        ("a[]-]b", "a-b", true),
        ("a[]-]b", "a]b", true),
        ("a[]-]b", "aab", false),
        ("a[]a-]b", "aab", true),
        ("]", "]", true),
        ("foo*bar", "foo/baz/bar", false),
        ("foo**bar", "foo/baz/bar", false),
        ("foo**bar", "foobazbar", true),
        ("foo/**/bar", "foo/baz/bar", true),
        ("foo/**/**/bar", "foo/baz/bar", true),
        ("foo/**/bar", "foo/b/a/z/bar", true),
        ("foo/**/bar", "foo/bar", true),
        ("foo?bar", "foo/bar", false),
        ("foo[/]bar", "foo/bar", false),
        ("foo[^a-z]bar", "foo/bar", false),
        ("f[^eiu][^eiu][^eiu][^eiu][^eiu]r", "foo/bar", false),
        ("f[^eiu][^eiu][^eiu][^eiu][^eiu]r", "foo-bar", true),
        ("**/foo", "foo", true),
        ("**/foo", "XXX/foo", true),
        ("**/foo", "bar/baz/foo", true),
        ("*/foo", "bar/baz/foo", false),
        ("**/bar*", "foo/bar/baz", false),
        ("**/bar/*", "deep/foo/bar/baz", true),
        ("**/bar/*", "deep/foo/bar/baz/", false),
        ("**/bar/**", "deep/foo/bar/baz/", true),
        ("**/bar/*", "deep/foo/bar", false),
        ("**/bar/**", "deep/foo/bar/", true),
        ("**/bar**", "foo/bar/baz", false),
        ("*/bar/**", "foo/bar/baz/x", true),
        ("*/bar/**", "deep/foo/bar/baz/x", false),
        ("**/bar/*/*", "deep/foo/bar/baz/x", true),
        ("a/**/b", "a/b", true),
        ("x**/y", "x/a/y", false),
        ("x\\/**/y", "x/a/y", true),
        ("[[:alpha:]][[:digit:]][[:upper:]]", "a1B", true),
        ("[[:digit:][:upper:][:space:]]", "a", false),
        ("[[:digit:][:upper:][:space:]]", "A", true),
        ("[[:digit:][:upper:][:space:]]", "1", true),
        ("[[:digit:][:upper:][:spaci:]]", "1", false),
        ("[[:digit:][:upper:][:space:]]", " ", true),
        ("[[:digit:][:upper:][:space:]]", ".", false),
        ("[[:digit:][:punct:][:space:]]", ".", true),
        ("[[:xdigit:]]", "5", true),
        ("[[:xdigit:]]", "f", true),
        ("[[:xdigit:]]", "D", true),
        (
            "[[:alnum:][:alpha:][:blank:][:cntrl:][:digit:][:graph:][:lower:][:print:][:punct:][:space:][:upper:][:xdigit:]]",
            "_",
            true,
        ),
        ("[[:cntrl:]]", "\x01", true),
        ("[[:lower:]]", "a", true),
        ("[[:print:]]", " ", true),
        ("[[:graph:]]", " ", false),
        ("[[:blank:]]", "\t", true),
        ("[a-c[:digit:]x-z]", "5", true),
        ("[a-c[:digit:]x-z]", "b", true),
        ("[a-c[:digit:]x-z]", "y", true),
        ("[a-c[:digit:]x-z]", "q", false),
        ("[:]", ":", true),
        ("[[:]", "[", true),
        ("[[:]x", "[x", true),
        ("[a-\\z]", "y", true),
        ("[\\]]", "]", true),
        ("[\\-_]", "-", true),
        ("[", "[", false),
        ("[!", "a", false),
        ("[\\", "a", false),
        ("[a-\\", "a", false),
        ("[[:alpha:", "a", false),
        ("a*", "a/b", false),
        ("*a", "b/a", false),
        ("*/b", "a", false),
        ("a*c", "abd", false),
        ("a*/c", "ab/d", false),
        ("**/c", "a/b", false),
        ("a**", "a/b", false),
        ("a**/b", "ax/b", true),
        ("foo/***/bar", "foo/a/b/bar", true),
        ("*?", "ab/c", false),
    ];

    #[test]
    fn a_pattern_matches_as_git_s_wildmatch_matches_it() {
        for (pattern, text, expected) in PATHS {
            assert_eq!(
                matches(pattern.as_bytes(), text.as_bytes(), true),
                *expected,
                "{pattern:?} against {text:?}"
            );
        }
        // Without a path's rules, a star and a question mark cross a `/`.
        assert!(matches(b"foo*bar", b"foo/baz/bar", false));
        assert!(matches(b"foo?bar", b"foo/bar", false));
        assert!(matches(b"*", b"a/b", false));
    }

    #[test]
    fn spaces_at_a_line_s_end_go_unless_escaped() {
        assert_eq!(trimmed(b"a  "), b"a");
        assert_eq!(trimmed(b"a\\ "), b"a\\ ");
        assert_eq!(trimmed(b"a\\  "), b"a\\ ");
        assert_eq!(trimmed(b"a b"), b"a b");
        assert_eq!(trimmed(b"   "), b"");
        assert_eq!(trimmed(b"a\\"), b"a\\");
    }

    #[test]
    fn the_last_pattern_that_matches_decides_and_a_negation_unignores() {
        let patterns = Patterns::read(
            b"",
            b"\xef\xbb\xbf# a comment\r\n*.o\r\n!keep.o\n\n\\#hash\n\\!bang\nbuild/\n/top\nmid/x\n!\n/\n",
        );
        assert_eq!(patterns.verdict(b"a.o", false), Some(true));
        assert_eq!(patterns.verdict(b"d/a.o", false), Some(true));
        assert_eq!(patterns.verdict(b"d/keep.o", false), Some(false));
        assert_eq!(patterns.verdict(b"#hash", false), Some(true));
        assert_eq!(patterns.verdict(b"!bang", false), Some(true));
        assert_eq!(patterns.verdict(b"# a comment", false), None);
        assert_eq!(patterns.verdict(b"build", false), None, "a file");
        assert_eq!(patterns.verdict(b"d/build", true), Some(true));
        assert_eq!(patterns.verdict(b"top", false), Some(true));
        assert_eq!(patterns.verdict(b"d/top", false), None, "anchored");
        assert_eq!(patterns.verdict(b"mid/x", false), Some(true));
        assert_eq!(patterns.verdict(b"d/mid/x", false), None, "anchored");
        // A nought ends a line as it ends Git's string.
        let cut = Patterns::read(b"", b"a.c\0ignored\n");
        assert_eq!(cut.verdict(b"a.c", false), Some(true));
        assert_eq!(cut.verdict(b"a.cignored", false), None);
    }

    #[test]
    fn a_file_s_patterns_are_of_its_own_directory() {
        let patterns = Patterns::read(b"sub/", b"/local\nx/**/y\nname\n");
        assert_eq!(patterns.verdict(b"sub/local", false), Some(true));
        assert_eq!(patterns.verdict(b"local", false), None);
        assert_eq!(patterns.verdict(b"other/local", false), None);
        assert_eq!(patterns.verdict(b"sub/x/a/b/y", false), Some(true));
        assert_eq!(patterns.verdict(b"sub/deep/name", false), Some(true));
    }

    #[test]
    fn what_comes_before_an_anchored_pattern_s_first_wildcard_is_compared_as_it_is() {
        // Git compares `x` and hands `**/y` to wildmatch, where the `**` is
        // one at the start: it crosses directories, `a/` and `a/b/`.
        let patterns = Patterns::read(b"", b"/x**/y\n/lit\\eral\n");
        assert_eq!(patterns.verdict(b"x/a/y", false), Some(true));
        assert_eq!(patterns.verdict(b"xa/b/y", false), Some(true));
        assert_eq!(patterns.verdict(b"z/a/y", false), None);
        assert_eq!(patterns.verdict(b"x", false), None);
        assert_eq!(patterns.verdict(b"literal", false), Some(true));
    }
}
