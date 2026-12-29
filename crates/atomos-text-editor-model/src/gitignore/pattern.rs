// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! One line of a `.gitignore` file read as the pattern it is, and matched
//! against an entry's name or its path: gitignore(5) of Git 2.47, with the
//! wildcards of its wildmatch.c, decided byte by byte as Git decides them.
//!
//! | Pattern | Matches |
//! | --- | --- |
//! | `*` | any bytes but `/` |
//! | `?` | one byte but `/` |
//! | `[set]`, `[!set]`, `[^set]` | one byte but `/` of the set, or not of it |
//! | `**/` after a `/` or at the start | no directory, or any directories |
//! | `/**` at the end | everything below |
//! | `\c` | the byte `c` itself |
//!
//! A set holds bytes, ranges `a-z` and the classes `[:alnum:]`,
//! `[:alpha:]`, `[:blank:]`, `[:cntrl:]`, `[:digit:]`, `[:graph:]`,
//! `[:lower:]`, `[:print:]`, `[:punct:]`, `[:space:]`, `[:upper:]` and
//! `[:xdigit:]`, each of ASCII alone, as Git's own character table has
//! them -- its `[:space:]` the blank, the tab, the line feed and the
//! carriage return, without the vertical tab and the form feed. Where the
//! manual page is silent, the reader does as wildmatch.c and dir.c do:
//!
//! - a `]` first in a set is one of it; a `-` first, last, or right after
//!   a range or a class is itself; a range's first byte is in the set
//!   even where its last comes before it; a `\` takes the byte after it,
//!   which may begin or end a range;
//! - a `[:` without its `:]` before the next `]` is the bytes `[` and `:`
//!   and what follows them in the set;
//! - a set without its `]`, a class of another name, and a `\` at the end
//!   of the pattern make a pattern that matches nothing;
//! - wildcards match bytes, not characters: `?` is one byte of a name's
//!   UTF-8, and a set of a letter beyond ASCII is a set of its bytes;
//! - two asterisks or more are `**` only between a `/`, or the pattern's
//!   start, and a `/`, an escaped `\/`, or its end, and elsewhere one `*`;
//!   `**\/` is any bytes and a `/`, never no directory; and a pattern with
//!   a `/` starts, for this test, where its leading bytes without a
//!   wildcard end -- dir.c compares them before wildmatch.c is asked of
//!   the rest -- so that in `ab**/c` the asterisks are `**`, and it
//!   matches `abc` and `abx/y/c`.
//!
//! A pattern is read into a list of elements -- one byte of a set, none or
//! more of a set, `**/` -- and matched by a simulation of every way it can
//! match at once, never by trying one way after another: each byte of the
//! path is weighed once against each element reached, so the work is at
//! most the path's length times one more than the elements, which are no
//! more than the pattern's bytes, however its asterisks are combined.

/// A set of bytes, a bit each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bytes([u64; 4]);

impl Bytes {
    /// No byte.
    const NONE: Self = Self([0; 4]);

    /// Every byte.
    const EVERY: Self = Self([u64::MAX; 4]);

    /// The one byte.
    fn single(byte: u8) -> Self {
        let mut set = Self::NONE;
        set.insert(byte);
        set
    }

    /// The bytes for which `predicate` holds.
    fn of(predicate: impl Fn(u8) -> bool) -> Self {
        let mut set = Self::NONE;
        for byte in u8::MIN..=u8::MAX {
            if predicate(byte) {
                set.insert(byte);
            }
        }
        set
    }

    /// The byte added.
    fn insert(&mut self, byte: u8) {
        self.0[usize::from(byte / 64)] |= 1 << (byte % 64);
    }

    /// Whether it holds the byte.
    fn contains(self, byte: u8) -> bool {
        self.0[usize::from(byte / 64)] & (1 << (byte % 64)) != 0
    }

    /// The bytes of either.
    fn union(self, other: Self) -> Self {
        Self(std::array::from_fn(|index| self.0[index] | other.0[index]))
    }

    /// The bytes it does not hold.
    fn complement(self) -> Self {
        Self(self.0.map(|word| !word))
    }

    /// The same without the byte.
    fn without(self, byte: u8) -> Self {
        let mut other = Self::NONE;
        other.insert(byte);
        Self(std::array::from_fn(|index| self.0[index] & !other.0[index]))
    }
}

/// An element of a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Element {
    /// One byte of the set.
    One(Bytes),
    /// None or more bytes of the set.
    Many(Bytes),
    /// `**/`, before the none or more bytes of any kind and the `/` it
    /// is followed by: no byte of its own, it goes on to them, or past
    /// both, for no directory.
    Directories,
}

/// One line of a `.gitignore` file, read as a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pattern {
    /// Whether it began with `!`: an entry it matches is not ignored.
    negated: bool,
    /// Whether it ended with `/`: it matches directories alone.
    directory_only: bool,
    /// Whether it holds a `/` but at its end: it is matched against the
    /// path from the file's directory, and otherwise against the name.
    by_path: bool,
    /// Its elements, or none where it can match nothing.
    elements: Option<Vec<Element>>,
    /// The fewest bytes it matches.
    shortest: usize,
    /// The most bytes it matches, where it has no element of many bytes:
    /// then exactly as many as it has elements.
    longest: Option<usize>,
}

impl Pattern {
    /// A line of a file, its comment, line end and trailing blanks already
    /// passed over, read as a pattern (dir.c's `parse_path_pattern`).
    pub(super) fn of(line: &[u8]) -> Self {
        let (negated, body) = match line.strip_prefix(b"!") {
            Some(body) => (true, body),
            None => (false, line),
        };
        let (directory_only, body) = match body.strip_suffix(b"/") {
            Some(body) => (true, body),
            None => (false, body),
        };
        let by_path = body.contains(&b'/');
        let literal = body
            .iter()
            .take_while(|byte| !matches!(byte, b'*' | b'?' | b'[' | b'\\'))
            .count();
        let (text, start) = match body.strip_prefix(b"/") {
            Some(text) if by_path => (text, literal - 1),
            _ if by_path => (body, literal),
            _ => (body, 0),
        };
        let elements = elements(text, start);
        let (shortest, longest) = elements.as_deref().map_or((0, None), |elements| {
            let count = |kind: fn(&Element) -> bool| {
                elements.iter().filter(|element| kind(element)).count()
            };
            let ones = count(|element| matches!(element, Element::One(_)));
            // The `/` of each `**/` is passed over where it matches no
            // directory.
            let shortest = ones - count(|element| *element == Element::Directories);
            (shortest, (ones == elements.len()).then_some(ones))
        });
        Self {
            negated,
            directory_only,
            by_path,
            elements,
            shortest,
            longest,
        }
    }

    /// Whether an entry it matches is not ignored: it began with `!`.
    pub(super) fn is_negated(&self) -> bool {
        self.negated
    }

    /// Whether it matches the entry `name` of a directory, a directory
    /// itself where `is_directory`, whose path from the pattern's file's
    /// directory is `path`.
    pub(super) fn matches(&self, name: &[u8], path: &[u8], is_directory: bool) -> bool {
        if self.directory_only && !is_directory {
            return false;
        }
        let subject = if self.by_path { path } else { name };
        self.matched(subject).0
    }

    /// Whether it matches the bytes, and how many times an element reached
    /// was weighed against a byte on the way.
    fn matched(&self, text: &[u8]) -> (bool, usize) {
        let Some(elements) = &self.elements else {
            return (false, 0);
        };
        if text.len() < self.shortest || self.longest.is_some_and(|longest| text.len() > longest) {
            return (false, 0);
        }
        if self.longest.is_some() {
            // One byte to each element, in order: no way but one.
            let matched = elements
                .iter()
                .zip(text)
                .all(|(element, byte)| matches!(element, Element::One(set) if set.contains(*byte)));
            return (matched, text.len());
        }
        simulate(elements, text)
    }
}

/// Every way the elements can match the text followed at once: the
/// elements reached before each byte, each once, then those the byte
/// takes them to. An element reached is recorded with the position it
/// was reached at, so that none is followed twice at one position.
fn simulate(elements: &[Element], text: &[u8]) -> (bool, usize) {
    let end = elements.len();
    let mut reached = vec![usize::MAX; end + 1];
    let mut current = Vec::new();
    let mut next = Vec::new();
    let mut pending = Vec::new();
    let mut weighed = 0;
    reach(elements, 0, 0, &mut reached, &mut current, &mut pending);
    for (position, &byte) in text.iter().enumerate() {
        for &state in &current {
            weighed += 1;
            let target = match elements.get(state) {
                Some(Element::One(set)) if set.contains(byte) => state + 1,
                Some(Element::Many(set)) if set.contains(byte) => state,
                _ => continue,
            };
            reach(
                elements,
                target,
                position + 1,
                &mut reached,
                &mut next,
                &mut pending,
            );
        }
        std::mem::swap(&mut current, &mut next);
        next.clear();
    }
    (reached[end] == text.len(), weighed)
}

/// The element `state` reached at `position`, and every one after it that
/// may match nothing: after none or more bytes, the next; after `**/`, its
/// bytes, and what follows its `/`.
fn reach(
    elements: &[Element],
    state: usize,
    position: usize,
    reached: &mut [usize],
    list: &mut Vec<usize>,
    pending: &mut Vec<usize>,
) {
    let mut state = state;
    loop {
        if reached[state] != position {
            reached[state] = position;
            list.push(state);
            match elements.get(state) {
                Some(Element::Many(_)) => pending.push(state + 1),
                Some(Element::Directories) => pending.extend([state + 1, state + 3]),
                _ => {}
            }
        }
        match pending.pop() {
            Some(next) => state = next,
            None => return,
        }
    }
}

/// The elements of a pattern, `start` the byte where wildmatch.c is asked
/// of it, or none where it can match nothing.
fn elements(pattern: &[u8], start: usize) -> Option<Vec<Element>> {
    let separator = Bytes::EVERY.without(b'/');
    let mut elements = Vec::new();
    let mut at = 0;
    while at < pattern.len() {
        match pattern[at] {
            b'\\' => {
                elements.push(Element::One(Bytes::single(*pattern.get(at + 1)?)));
                at += 2;
            }
            b'?' => {
                elements.push(Element::One(separator));
                at += 1;
            }
            b'*' => {
                let first = at;
                while pattern.get(at) == Some(&b'*') {
                    at += 1;
                }
                let rest = &pattern[at..];
                let double = at - first > 1
                    && (first == start || pattern[..first].ends_with(b"/"))
                    && (rest.is_empty() || rest.starts_with(b"/") || rest.starts_with(b"\\/"));
                if double && rest.starts_with(b"/") {
                    elements.extend([
                        Element::Directories,
                        Element::Many(Bytes::EVERY),
                        Element::One(Bytes::single(b'/')),
                    ]);
                    at += 1;
                } else if double {
                    elements.push(Element::Many(Bytes::EVERY));
                } else {
                    elements.push(Element::Many(separator));
                }
            }
            b'[' => {
                let (set, after) = bracket(pattern, at)?;
                elements.push(Element::One(set));
                at = after;
            }
            byte => {
                elements.push(Element::One(Bytes::single(byte)));
                at += 1;
            }
        }
    }
    Some(elements)
}

/// The set of the bracket expression whose `[` is at `open`, and where
/// what follows it begins; none where it makes the pattern match nothing.
fn bracket(pattern: &[u8], open: usize) -> Option<(Bytes, usize)> {
    let mut at = open + 1;
    let negated = matches!(pattern.get(at), Some(b'!' | b'^'));
    if negated {
        at += 1;
    }
    let mut members = Bytes::NONE;
    // The byte a `-` after it begins a range at; nought after a range or a
    // class, as in wildmatch.c, where no byte of a pattern is nought.
    let mut previous = 0;
    loop {
        let byte = *pattern.get(at)?;
        let mut current = byte;
        if byte == b'\\' {
            at += 1;
            current = *pattern.get(at)?;
            members.insert(current);
        } else if byte == b'-'
            && previous != 0
            && pattern.get(at + 1).is_some_and(|next| *next != b']')
        {
            at += 1;
            let mut last = pattern[at];
            if last == b'\\' {
                at += 1;
                last = *pattern.get(at)?;
            }
            members = members.union(Bytes::of(|member| (previous..=last).contains(&member)));
            current = 0;
        } else if byte == b'[' && pattern.get(at + 1) == Some(&b':') {
            let name = at + 2;
            let close = name + pattern[name..].iter().position(|byte| *byte == b']')?;
            if close > name && pattern[close - 1] == b':' {
                members = members.union(class(&pattern[name..close - 1])?);
                at = close;
                current = 0;
            } else {
                members.insert(b'[');
            }
        } else {
            members.insert(byte);
        }
        previous = current;
        at += 1;
        if pattern.get(at) == Some(&b']') {
            break;
        }
    }
    let members = if negated {
        members.complement()
    } else {
        members
    };
    Some((members.without(b'/'), at + 1))
}

/// The bytes of a class `[:name:]`, as Git's character table has them, or
/// none for a name of no class.
fn class(name: &[u8]) -> Option<Bytes> {
    let predicate: fn(u8) -> bool = match name {
        b"alnum" => |byte| byte.is_ascii_alphanumeric(),
        b"alpha" => |byte| byte.is_ascii_alphabetic(),
        b"blank" => |byte| matches!(byte, b' ' | b'\t'),
        b"cntrl" => |byte| byte.is_ascii_control(),
        b"digit" => |byte| byte.is_ascii_digit(),
        b"graph" => |byte| byte.is_ascii_graphic(),
        b"lower" => |byte| byte.is_ascii_lowercase(),
        b"print" => |byte| (b' '..=b'~').contains(&byte),
        b"punct" => |byte| byte.is_ascii_punctuation(),
        b"space" => |byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'),
        b"upper" => |byte| byte.is_ascii_uppercase(),
        b"xdigit" => |byte| byte.is_ascii_hexdigit(),
        _ => return None,
    };
    Some(Bytes::of(predicate))
}

#[cfg(test)]
mod tests {
    mod work {
        use crate::gitignore::pattern::Pattern;

        /// The number of elements a pattern was read into.
        fn elements(pattern: &Pattern) -> usize {
            pattern.elements.as_ref().map_or(0, Vec::len)
        }

        /// The bound of the module's documentation, held by a count:
        /// gitignore(5)'s wildcards matched without backtracking. The
        /// technique is a worst case made to be slow -- `*a` repeated,
        /// which a matcher that tries one way after another takes
        /// exponential time over, and `**/` repeated, whose every split is
        /// a way -- against a path of the longest Linux names (`PATH_MAX`)
        /// that almost matches; the oracle is the bound itself: the
        /// elements weighed are at most the path's length times one more
        /// than the pattern's elements.
        #[test]
        fn matching_weighs_each_byte_once_against_each_element_reached() {
            let star = Pattern::of("*a".repeat(2048).as_bytes());
            let path = format!("{}b", "a".repeat(4095));
            let (matched, weighed) = star.matched(path.as_bytes());
            assert!(!matched, "a path that ends in another byte is not matched");
            assert!(
                weighed <= path.len() * (elements(&star) + 1),
                "{weighed} weighings for {} elements",
                elements(&star)
            );
            assert!(weighed > path.len(), "the case is a slow one: {weighed}");

            let directories = Pattern::of(format!("{}b", "**/".repeat(1365)).as_bytes());
            let path = format!("{}c", "a/".repeat(2047));
            let (matched, weighed) = directories.matched(path.as_bytes());
            assert!(!matched, "the last name differs");
            assert!(
                weighed <= path.len() * (elements(&directories) + 1),
                "{weighed} weighings for {} elements",
                elements(&directories)
            );
            assert!(
                directories
                    .matched(format!("{}b", "a/".repeat(2047)).as_bytes())
                    .0
            );
        }

        /// A literal pattern of another length than the name is answered
        /// before any element is weighed (gitignore(5): a pattern without
        /// a wildcard matches its own bytes alone). The technique is a
        /// count of the work; the oracle the length of the pattern.
        #[test]
        fn a_name_of_another_length_is_refused_unweighed() {
            let literal = Pattern::of(b"target");
            assert_eq!(literal.matched(b"targets"), (false, 0));
            assert_eq!(literal.matched(b"tar"), (false, 0));
            assert!(literal.matched(b"target").0);
            let star = Pattern::of(b"*.o");
            assert_eq!(star.matched(b"o"), (false, 0));
            assert!(star.matched(b".o").0);
        }
    }
}
