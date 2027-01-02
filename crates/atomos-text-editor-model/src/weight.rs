// SPDX-License-Identifier: GPL-3.0-or-later

//! What the large-file policy weighs of a text (measurement 0202): how many
//! characters it has, and how many its longest line has -- counted over the
//! slices the text comes in, as a read moves them into the document, so
//! that weighing a text read costs no walk of its own over it.
//!
//! Lines end as GTK's text buffer ends them, by Pango's paragraph
//! delimiters (`pango_find_paragraph_boundary`): a line feed, a carriage
//! return, a carriage return and a line feed together, and U+2029
//! PARAGRAPH SEPARATOR; a line's length is its characters without its end.
//! The weight is the same however the text is sliced: a slice that ends
//! between the two characters of `\r\n` -- which the slices a read moves
//! never do -- counts an empty line between them, no longer than any.
//!
//! A line the view is given has [`LINE_BOUND`] characters at most (the
//! desktop's rule R12.7): a text read with a longer line is shown with a
//! [`BREAK`] put into such a line every [`LINE_BOUND`] characters, found
//! slice by slice as the text comes in ([`Wrapping`]), and where the breaks
//! stand is kept ([`Wrapped`]), so that the text is written as it was read,
//! never as it is shown.

use std::borrow::Cow;

/// The most characters a line of a text read is shown with (the desktop's
/// rule R12.7), the Text Editor's one bound on a line its view is given:
/// a text with a longer line is shown with its lines wrapped at this many
/// characters ([`Wrapping`]), and read-only. GTK lays a line out whole, as
/// one paragraph, every time it is drawn or edited, and measurement 0202
/// found both costs linear in the line's characters: a line of no language
/// held 3,212 KiB in the view at 10,000 characters, 18,860 at 100,000 and
/// 171,440 at 1,000,000 -- about 170 bytes a character --, and a keystroke
/// at its end was answered in 68 ms at 100,000 and 492 ms at 1,000,000.
/// Measurement 0614 chose the figure as the length at which a page of the
/// large size (`document::LARGE`, 10 MiB) in long lines costs about what
/// one of prose does. A page of 10 MiB in lines of 10,000 characters that
/// its view does not wrap -- a person's preference, each line laid out
/// whole -- held 41.1 to 41.8 MiB, the read and the view (23.0 and 18.6 at
/// the median), against 39.3 to 40.5 for prose (35.4 and 4.5); lines of
/// 20,000 held 65.8 to 67.0. A view that wraps them, the default, held no
/// more for any length up to 50,000. With the 128.4 MiB the app holds at
/// rest (measurement 0535), a page of the large size passes the app's
/// 165 MiB budget (measurement 0186) whatever its lines -- about 168 MiB
/// in prose, 170 in lines of 10,000, 195 in lines of 20,000 --: no bound
/// on a line keeps it within, and this one keeps long lines from costing
/// much more than prose. A line of the bound stays editable: a keystroke
/// at its end was answered within 12 ms but once (48 ms, on a loaded
/// machine), within 100 ms.
pub const LINE_BOUND: u64 = 10_000;

/// The character a line longer than [`LINE_BOUND`] is broken with where it
/// is shown: a line feed, which GTK's buffer ends a line at as any.
pub const BREAK: char = '\n';

/// The weight of a text: its characters and its longest line's, counted
/// slice by slice ([`Weight::add`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Weight {
    /// The characters counted.
    characters: u64,
    /// The characters of the longest line ended so far.
    longest: u64,
    /// The characters of the line not ended yet.
    open: u64,
}

impl Weight {
    /// The weight of `text`, whole.
    #[must_use]
    pub fn of(text: &str) -> Self {
        let mut weight = Self::default();
        weight.add(text);
        weight
    }

    /// Counts `text`, the slice that follows those counted.
    pub fn add(&mut self, text: &str) {
        let mut rest = text;
        while let Some((line, after)) = split_line(rest) {
            self.open = self.open.saturating_add(characters(line));
            self.longest = self.longest.max(self.open);
            self.open = 0;
            rest = after;
        }
        self.open = self.open.saturating_add(characters(rest));
        self.characters = self.characters.saturating_add(characters(text));
    }

    /// The characters counted.
    #[must_use]
    pub const fn characters(self) -> u64 {
        self.characters
    }

    /// The characters of the longest line counted, its end not counted.
    #[must_use]
    pub const fn longest_line(self) -> u64 {
        if self.open > self.longest {
            self.open
        } else {
            self.longest
        }
    }
}

/// Where the first `count` lines of `text` end, in bytes, their line ends
/// taken with them: where a read's step of lines ends, never between the
/// two characters of `\r\n`; `None` where `text` has fewer line ends.
#[must_use]
pub fn end_of_lines(text: &str, count: usize) -> Option<usize> {
    let mut rest = text;
    for _ in 0..count {
        rest = split_line(rest)?.1;
    }
    Some(text.len() - rest.len())
}

/// Where the lines of a text longer than [`LINE_BOUND`] are broken to be
/// shown, found slice by slice as a read moves the text in
/// ([`Wrapping::wrap`]): a [`BREAK`] before every character that would
/// make a shown line longer than [`LINE_BOUND`]. The text shown is the same
/// however the text is sliced, as its [`Weight`] is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Wrapping {
    /// The characters of the line not ended yet shown since its start or
    /// its last break: never more than [`LINE_BOUND`].
    shown: u64,
    /// The characters of the text shown so far, breaks among them.
    given: u64,
    /// The lines of the text read ended so far.
    lines: u64,
    /// The breaks put into the line not ended yet.
    broken: u64,
    /// Where the breaks stand, in ascending order.
    breaks: Vec<Break>,
}

/// Where a break stands: in the text shown, and in the line of the text
/// read that it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Break {
    /// The break's character offset in the text shown.
    at: u64,
    /// The line of the text read it breaks, counted from zero.
    line: u64,
    /// How many breaks its line holds up to it, itself counted: the
    /// character that follows it is character `nth * LINE_BOUND` of its
    /// line, counted from zero, each break following [`LINE_BOUND`]
    /// characters.
    nth: u64,
}

/// A place in a text: its line and its character in that line, both
/// counted from zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Place {
    /// The line, counted from zero.
    pub line: u64,
    /// The character of the line, counted from zero.
    pub column: u64,
}

impl Wrapping {
    /// `slice`, the slice of the text that follows those wrapped, as it is
    /// shown: as it is where no line of it passes [`LINE_BOUND`], else
    /// with a [`BREAK`] before each character that would.
    pub fn wrap<'a>(&mut self, slice: &'a str) -> Cow<'a, str> {
        // Where the breaks go in `slice`, in bytes.
        let mut places = Vec::new();
        let mut rest = slice;
        while !rest.is_empty() {
            let (line, after) = split_line(rest).unwrap_or((rest, ""));
            self.wrap_line(line, slice.len() - rest.len(), &mut places);
            let end = &rest[line.len()..rest.len() - after.len()];
            if !end.is_empty() {
                self.given = self.given.saturating_add(characters(end));
                self.shown = 0;
                self.lines = self.lines.saturating_add(1);
                self.broken = 0;
            }
            rest = after;
        }
        if places.is_empty() {
            return Cow::Borrowed(slice);
        }
        let mut shown = String::with_capacity(slice.len() + places.len());
        let mut from = 0;
        for place in places {
            shown.push_str(&slice[from..place]);
            shown.push(BREAK);
            from = place;
        }
        shown.push_str(&slice[from..]);
        Cow::Owned(shown)
    }

    /// Wraps `line`, a part of a line without its end that begins `at`
    /// bytes into its slice: notes a break before each of its characters
    /// that would make the line shown longer than [`LINE_BOUND`], its place
    /// in the slice in `places` and its offset in the text shown.
    fn wrap_line(&mut self, line: &str, at: usize, places: &mut Vec<usize>) {
        let length = characters(line);
        if self.shown.saturating_add(length) <= LINE_BOUND {
            self.shown = self.shown.saturating_add(length);
            self.given = self.given.saturating_add(length);
            return;
        }
        for (place, _) in line.char_indices() {
            if self.shown == LINE_BOUND {
                places.push(at + place);
                self.broken = self.broken.saturating_add(1);
                self.breaks.push(Break {
                    at: self.given,
                    line: self.lines,
                    nth: self.broken,
                });
                self.given = self.given.saturating_add(1);
                self.shown = 0;
            }
            self.shown += 1;
            self.given = self.given.saturating_add(1);
        }
    }

    /// Where the breaks stand, once the whole text is wrapped; `None` where
    /// no line passed [`LINE_BOUND`], whose text is shown as it is.
    /// `weight` is the text's, whose longest line the wrapped text names.
    #[must_use]
    pub fn ended(self, weight: Weight) -> Option<Wrapped> {
        (!self.breaks.is_empty()).then(|| Wrapped {
            breaks: self.breaks,
            longest: weight.longest_line(),
        })
    }
}

/// A text shown wrapped ([`Wrapping`]): where its breaks stand, and the
/// characters of its longest line as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrapped {
    /// Where the breaks stand, in ascending order; never empty.
    breaks: Vec<Break>,
    /// The characters of the text's longest line, as it was read.
    longest: u64,
}

impl Wrapped {
    /// The characters of the text's longest line as it was read, more than
    /// [`LINE_BOUND`].
    #[must_use]
    pub const fn longest(&self) -> u64 {
        self.longest
    }

    /// How many breaks stand in the text shown.
    #[must_use]
    pub const fn breaks(&self) -> usize {
        self.breaks.len()
    }

    /// Whether a break stands at character `offset` of the text shown.
    #[must_use]
    pub fn breaks_at(&self, offset: u64) -> bool {
        self.breaks
            .binary_search_by_key(&offset, |each| each.at)
            .is_ok()
    }

    /// The place in the text as it was read of `shown`, a place in the text
    /// shown whose character offset is `at`: its line less the breaks
    /// before it, and its column with the characters of its line before
    /// the last break before it.
    #[must_use]
    pub fn read_place(&self, at: u64, shown: Place) -> Place {
        let before = self.breaks.partition_point(|each| each.at < at);
        let line = shown
            .line
            .saturating_sub(u64::try_from(before).unwrap_or(u64::MAX));
        // The line feed that ends the line shown before: a break where the
        // line shown follows one, the line read going on.
        let started = at.checked_sub(shown.column.saturating_add(1));
        let column = match before.checked_sub(1).map(|last| self.breaks[last]) {
            Some(last) if Some(last.at) == started => shown
                .column
                .saturating_add(last.nth.saturating_mul(LINE_BOUND)),
            _ => shown.column,
        };
        Place { line, column }
    }

    /// The place in the text shown of `read`, a place in the text as it was
    /// read: its line with the breaks before it, the breaks before its
    /// column in its own line among them, and its column within the line
    /// shown it falls in. A column past its line's end stays past the end
    /// of the line shown last, as it was past the line's.
    #[must_use]
    pub fn shown_place(&self, read: Place) -> Place {
        let first = self.breaks.partition_point(|each| each.line < read.line);
        let own = self.breaks[first..].partition_point(|each| each.line == read.line);
        let inside = (read.column / LINE_BOUND).min(u64::try_from(own).unwrap_or(u64::MAX));
        Place {
            line: read
                .line
                .saturating_add(u64::try_from(first).unwrap_or(u64::MAX))
                .saturating_add(inside),
            column: read.column - inside * LINE_BOUND,
        }
    }

    /// `slice`, the part of the text shown that begins at its character
    /// `from`, without the breaks that stand in it: the text as it was
    /// read.
    #[must_use]
    pub fn unwrapped<'a>(&self, slice: &'a str, from: u64) -> Cow<'a, str> {
        let first = self.breaks.partition_point(|each| each.at < from);
        let length = characters(slice);
        let inside = self.breaks[first..]
            .iter()
            .map(|each| each.at)
            .take_while(|offset| *offset < from.saturating_add(length));
        let mut offsets = inside.peekable();
        if offsets.peek().is_none() {
            return Cow::Borrowed(slice);
        }
        let mut read = String::with_capacity(slice.len());
        let mut next = offsets.next();
        for (offset, character) in (from..).zip(slice.chars()) {
            if next == Some(offset) {
                next = offsets.next();
            } else {
                read.push(character);
            }
        }
        Cow::Owned(read)
    }
}

/// The characters of `text`.
fn characters(text: &str) -> u64 {
    u64::try_from(text.chars().count()).unwrap_or(u64::MAX)
}

/// `text` parted at its first line end: the line before it and the text
/// after it, where it has one.
fn split_line(text: &str) -> Option<(&str, &str)> {
    let at = text.find(['\n', '\r', '\u{2029}'])?;
    let (line, end) = text.split_at(at);
    let length = match end.as_bytes() {
        [b'\r', b'\n', ..] => 2,
        [b'\r' | b'\n', ..] => 1,
        _ => '\u{2029}'.len_utf8(),
    };
    Some((line, &end[length..]))
}
