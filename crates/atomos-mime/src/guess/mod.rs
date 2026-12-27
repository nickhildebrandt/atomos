// SPDX-License-Identifier: Apache-2.0

//! A file's type guessed in the specification's "Recommended checking
//! order": a glob match of the name -- the literal names before all
//! others, else every suffix and pattern that matches it, a glob that is
//! not case-sensitive matching the name in lower case -- keeping only the
//! globs of the biggest weight and, where their patterns differ, those of
//! the longest pattern; where they all name one type, that one.
//! Else magic sniffing of the content's first [`Database::sniff_length`]
//! bytes, `text/plain` for textual data and `application/octet-stream` for
//! binary data where no rule matches or no content is known; with no glob,
//! that is the answer; else the first of the globs' types that is the
//! sniffed type or a subclass of it, else the first of them.
//!
//! Where the specification leaves the choice, the crate takes the one that
//! serves a person best, and says so:
//!
//! - **A case-sensitive glob before one of any case**, where both are as
//!   heavy and as long: the specification's own example, `main.C` a C++
//!   file though `*.c` matches it in lower case too.
//! - **Text by its first 128 bytes**, the specification's note: no ASCII
//!   control character among them -- a delete is one -- but those text
//!   itself holds: a backspace, the white space ones from a tab to a
//!   carriage return, and an escape, which colours a terminal's log.
//! - **Every rule of magic matches**, of priority 0 too, as the
//!   specification counts priorities from 0.
//!
//! One choice departs from the specification's letter, for safety:
//! **content never makes a named file a desktop entry**. A desktop entry
//! is a program a launcher starts by its `Exec` line, so a file named
//! `photo.jpg` that holds one would start a program where its owner thinks
//! to open a picture; its content is taken for text instead, as GIO does
//! ("for security reasons", its `g_content_type_guess`). A file named
//! `*.desktop` is one by its glob, and content with no name is one by its
//! magic. The specification's sentence this departs from: "If there was
//! no glob match, use the magic match as the result."
//!
//! GIO decides otherwise in four places (its `g_content_type_guess`, held
//! by the GIO comparison, tests/gio.rs, each by its name): it keeps the
//! lighter globs too, and the longest suffix before the heaviest glob; it
//! takes a rule of magic of priority 80 or more over the name's types; it
//! calls no content `application/x-zerosize`; and it compares a `host16` or `host32` value
//! big-endian, where the specification compares it in the machine's
//! order.

use std::borrow::Cow;

use crate::database::{Database, Glob, Magic, Matchlet, TEXT, TEXT_SNIFFED, UNKNOWN};

/// A desktop entry's type, which content gives no named file.
const DESKTOP_ENTRY: &str = "application/x-desktop";

impl Database {
    /// The type of a file named `name` whose content starts with
    /// `content` -- of which the first [`Database::sniff_length`] bytes
    /// are looked at -- either of them unknown where it is `None`: by the
    /// name where its heaviest and, of them, longest globs name one type;
    /// else by the content's magic, the first of the globs' types that is
    /// the sniffed type or a subclass of it, else the first of the globs'
    /// types; with no glob, the sniffed type -- `text/plain` or
    /// `application/octet-stream` where no rule matches, and `text/plain`
    /// where the content of a named file is a desktop entry's.
    #[must_use]
    pub fn guess<'a>(&'a self, name: Option<&str>, content: Option<&[u8]>) -> &'a str {
        let types = name.map_or_else(Vec::new, |name| self.named_types(name));
        if let [only] = types.as_slice() {
            return only;
        }
        let sniffed = content.map_or(UNKNOWN, |content| {
            let content = &content[..content.len().min(self.sniff_length())];
            match self.by_content(content) {
                Some(magic) if name.is_some() && magic.mime_type == DESKTOP_ENTRY => TEXT,
                Some(magic) => magic.mime_type.as_str(),
                None if is_text(content) => TEXT,
                None => UNKNOWN,
            }
        });
        let Some(first) = types.first().copied() else {
            return sniffed;
        };
        types
            .into_iter()
            .find(|mime_type| self.is_a(mime_type, sniffed))
            .unwrap_or(first)
    }

    /// The globs that match `name` -- the literal names where any does,
    /// else the suffixes and patterns --: those of the biggest weight, of them
    /// those of the longest pattern, and of them the case-sensitive ones
    /// where any is; in the database's order.
    fn by_name(&self, name: &str) -> Vec<&Glob> {
        let lookup = self.arranged.of(&self.globs);
        let lower = name.to_ascii_lowercase();
        // A glob that is not case-sensitive is held in lower case and
        // matches the name in lower case; one that is, the name as it is.
        let mut matched: Vec<usize> = Vec::new();
        let take = |matched: &mut Vec<usize>, indices: Option<&Vec<usize>>, sensitive: bool| {
            matched.extend(
                indices
                    .into_iter()
                    .flatten()
                    .filter(|index| self.globs[**index].case_sensitive == sensitive),
            );
        };
        take(&mut matched, lookup.literal.get(&lower), false);
        take(&mut matched, lookup.literal.get(name), true);
        // A literal name is matched before all others.
        let literal = !matched.is_empty();
        // Each suffix of the name, the whole of it to none of it; lower
        // case keeps an ASCII name's bytes where they are.
        for (at, _) in name
            .char_indices()
            .chain([(name.len(), ' ')])
            .filter(|_| !literal)
        {
            take(&mut matched, lookup.suffix.get(&lower[at..]), false);
            take(&mut matched, lookup.suffix.get(&name[at..]), true);
        }
        if !literal && !lookup.full.is_empty() {
            let characters: Vec<char> = name.chars().collect();
            let folded: Vec<char> = lower.chars().collect();
            for (pattern, index) in &lookup.full {
                let sensitive = self.globs[*index].case_sensitive;
                if fnmatch(pattern, if sensitive { &characters } else { &folded }) {
                    matched.push(*index);
                }
            }
        }
        matched.sort_unstable();
        matched.dedup();
        let mut globs: Vec<&Glob> = matched
            .into_iter()
            .map(|index| &self.globs[index])
            .collect();
        let heaviest = globs.iter().map(|glob| glob.weight).max().unwrap_or(0);
        globs.retain(|glob| glob.weight == heaviest);
        let longest = globs
            .iter()
            .map(|glob| glob.pattern.chars().count())
            .max()
            .unwrap_or(0);
        globs.retain(|glob| glob.pattern.chars().count() == longest);
        if globs.iter().any(|glob| glob.case_sensitive) {
            globs.retain(|glob| glob.case_sensitive);
        }
        globs
    }

    /// The types `name`'s globs give: those of the heaviest and, of them,
    /// the longest, each once, in the order [`Database::guess`] takes them;
    /// one where the name alone decides, more where the content is to, none
    /// where no glob matches.
    #[must_use]
    pub fn named_types(&self, name: &str) -> Vec<&str> {
        let mut types: Vec<&str> = Vec::new();
        for glob in self.by_name(name) {
            if !types.contains(&glob.mime_type.as_str()) {
                types.push(&glob.mime_type);
            }
        }
        types
    }

    /// The first rule of magic that matches `content`, tried in priority
    /// order; none where none does.
    fn by_content(&self, content: &[u8]) -> Option<&Magic> {
        self.magic
            .iter()
            .filter(|magic| !magic.deletes())
            .find(|magic| matches(magic, content))
    }
}

/// Whether `magic` matches `content`: any of its matchlets.
fn matches(magic: &Magic, content: &[u8]) -> bool {
    magic
        .matchlets
        .iter()
        .any(|matchlet| matchlet_matches(matchlet, content))
}

/// Whether `matchlet` matches `content`: its value at an offset of its
/// range, through its mask, and, where it has children, one of them.
fn matchlet_matches(matchlet: &Matchlet, content: &[u8]) -> bool {
    let value = swapped(&matchlet.value, matchlet.word_size);
    let mask = matchlet
        .mask
        .as_ref()
        .map(|mask| swapped(mask, matchlet.word_size));
    let first = matchlet.offset as usize;
    let found = (first..first.saturating_add(matchlet.range as usize))
        .take_while(|start| start.saturating_add(value.len()) <= content.len())
        .any(|start| {
            let window = &content[start..start + value.len()];
            match &mask {
                Some(mask) => window
                    .iter()
                    .zip(value.iter())
                    .zip(mask.iter())
                    .all(|((byte, wanted), bits)| byte & bits == wanted & bits),
                None => window == &*value,
            }
        });
    found
        && (matchlet.children.is_empty()
            || matchlet
                .children
                .iter()
                .any(|child| matchlet_matches(child, content)))
}

/// `value` as this machine holds it: on a little-endian one each group of
/// `word_size` bytes reversed, as the specification asks of a `host16` or
/// `host32` value (update-mime-database writes it big-endian); borrowed
/// where nothing is reversed, as for every value but a host one.
fn swapped(value: &[u8], word_size: u32) -> Cow<'_, [u8]> {
    let size = word_size as usize;
    if cfg!(target_endian = "big") || size < 2 || !value.len().is_multiple_of(size) {
        return Cow::Borrowed(value);
    }
    Cow::Owned(
        value
            .chunks(size)
            .flat_map(|group| group.iter().rev().copied())
            .collect(),
    )
}

/// Whether `content` reads as text, by the specification's note: none of
/// its first [`TEXT_SNIFFED`] bytes is an ASCII control character, a
/// delete among them, but those text holds -- a backspace, the white space
/// ones from a tab to a carriage return, and an escape. A byte above
/// ASCII's is text, as UTF-8's are.
fn is_text(content: &[u8]) -> bool {
    content
        .iter()
        .take(TEXT_SNIFFED)
        .all(|byte| !byte.is_ascii_control() || matches!(byte, 0x08..=0x0d | 0x1b))
}

/// Whether `name` matches `pattern` as fnmatch(3) with no flags matches
/// it, by characters: `*` any run, `?` any one, `[...]` one of a set or a
/// range, `[!...]` or `[^...]` one outside it, `\` the next as itself.
fn fnmatch(pattern: &[char], name: &[char]) -> bool {
    let (mut at, mut on) = (0, 0);
    // Where the last `*` was, and where in the name it matched up to.
    let mut star: Option<(usize, usize)> = None;
    while on < name.len() {
        let step = match pattern.get(at) {
            Some('*') => {
                star = Some((at, on));
                at += 1;
                continue;
            }
            Some('?') => Some(at + 1),
            Some('[') => match bracket(pattern, at) {
                Some((end, set)) => set.holds(name[on]).then_some(end + 1),
                None => ('[' == name[on]).then_some(at + 1),
            },
            Some('\\') if at + 1 < pattern.len() => (pattern[at + 1] == name[on]).then_some(at + 2),
            Some(character) => (*character == name[on]).then_some(at + 1),
            None => None,
        };
        match (step, star) {
            (Some(next), _) => {
                at = next;
                on += 1;
            }
            (None, Some((starred, matched))) => {
                at = starred + 1;
                on = matched + 1;
                star = Some((starred, matched + 1));
            }
            (None, None) => return false,
        }
    }
    pattern[at..].iter().all(|character| *character == '*')
}

/// A bracket expression's set: its ranges, each a single character where
/// it is one, and whether it holds the characters outside them.
struct Set {
    /// The ranges, low and high.
    ranges: Vec<(char, char)>,
    /// Whether it is negated, by `!` or `^`.
    negated: bool,
}

impl Set {
    /// Whether `character` is in it.
    fn holds(&self, character: char) -> bool {
        self.ranges
            .iter()
            .any(|(low, high)| (*low..=*high).contains(&character))
            != self.negated
    }
}

/// The bracket expression at `at`: the index of its closing `]` and its
/// set; none where no `]` closes it, and the `[` stands for itself. A `]`
/// first in the set is one of it, and `\` makes the next character one.
fn bracket(pattern: &[char], at: usize) -> Option<(usize, Set)> {
    let mut index = at + 1;
    let negated = matches!(pattern.get(index), Some('!' | '^'));
    if negated {
        index += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let current = *pattern.get(index)?;
        if current == ']' && !first {
            return Some((index, Set { ranges, negated }));
        }
        first = false;
        let (low, after) = match current {
            '\\' => (*pattern.get(index + 1)?, index + 2),
            other => (other, index + 1),
        };
        let (high, after) = match (pattern.get(after), pattern.get(after + 1)) {
            (Some('-'), Some(high)) if *high != ']' => (*high, after + 2),
            _ => (low, after),
        };
        ranges.push((low, high));
        index = after;
    }
}

#[cfg(test)]
mod tests;
