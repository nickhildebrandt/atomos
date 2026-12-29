// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/modelines/modeline-parser.c`,
//! `src/modelines/language-mappings`, `src/modelines/editor-modeline-settings-provider.c`;
//! ported to Rust, every number bounded and five of upstream's defects mended.
//!
//! The settings a document's modelines give: src/modelines/modeline-parser.c,
//! src/modelines/language-mappings and
//! src/modelines/editor-modeline-settings-provider.c of GNOME Text Editor,
//! which took the parser from gedit's modelines plugin.
//!
//! A modeline is a line of the document that tells an editor how to show
//! it, written for one of three editors:
//!
//! - Vim's: `vim: ts=4 sw=4 et`, or `vim: set ts=4 sw=4 et:` with text
//!   after its closing colon; `vi:` and `ex:` begin one too. It is read on
//!   the first three and the last three lines.
//! - Emacs's: `-*- mode: c; tab-width: 8 -*-`, on the first two lines.
//! - Kate's: `kate: tab-width 4; indent-width 4;`, on the first ten and
//!   the last ten lines.
//!
//! Each begins at the start of a line or after a blank; a line may hold
//! several, and a later option overrides an earlier one, as the lines are
//! read from the first to the last. Of a document, upstream reads its first
//! ten lines and its last ten, or every line of a document of 21 lines or
//! fewer ([`scanned_lines`]). The options upstream understands, and so this
//! port, are:
//!
//! | Setting | Vim | Emacs | Kate |
//! | --- | --- | --- | --- |
//! | language | `ft`, `filetype` | `mode` (any case) | `hl`, `syntax` |
//! | `insert_spaces_instead_of_tabs` | `et`, `expandtab`, `noet` | `indent-tabs-mode` (`nil` inserts spaces) | `space-indent` |
//! | `tab_width` | `ts`, `tabstop` | `tab-width` | `tab-width` |
//! | `indent_width` | `sw`, `shiftwidth` | `indent-offset`, `c-basic-offset`, `js-indent-level` | `indent-width` |
//! | `wrap_text` | `wrap`, `nowrap` | `autowrap` (`nil` does not wrap) | `word-wrap` |
//! | `right_margin_position` and `show_right_margin` | `tw`, `textwidth` | -- | `word-wrap-column` |
//!
//! A Kate value is true when it is `on`, `true` or `1`. A number is read
//! as C's `atoi` reads it: its leading digits, so that `ts=4x` is 4.
//!
//! What this port does differently, each a defect of upstream's:
//!
//! - A number is bounded: a tab width and an indent width of 1 to 32, a
//!   right margin of 1 to 1000 ([`crate::settings`]); upstream took any
//!   number, a negative one as four billion, and handed GtkSourceView what
//!   its properties refuse. A number of more digits than 32 bits hold,
//!   whose `atoi` C leaves undefined, is no number.
//! - Kate's `indent-width` sets the indent width: upstream stored it
//!   without marking it set, so that it was never used.
//! - Vim's `sw=0`, which Vim reads as "as wide as a tab", is
//!   [`IndentWidth::TabWidth`]; upstream passed over a zero.
//! - In Vim's `set` form a colon ends the options wherever it stands, as
//!   Vim reads it; upstream passed over a colon after a blank and read the
//!   text behind it as options.
//! - The answer is the document's alone: upstream's provider kept an
//!   indent width a removed modeline had set, since it never unset it.
//!
//! A line longer than [`MAXIMUM_LINE_LENGTH`] bytes is passed over whole,
//! so that no modeline is read from a line cut short. Every other bound
//! follows: at most twenty-one lines are read, each once, and the reading of a
//! line is linear in its length.

use std::borrow::Cow;
use std::ops::Range;

use crate::settings::{IndentWidth, Layer, MarginPosition, Width};

/// The longest line, in bytes, a modeline is looked for in; a longer line
/// is passed over.
pub const MAXIMUM_LINE_LENGTH: usize = 4096;

/// The lines at the start of a document upstream reads.
pub const HEAD_LINES: usize = 10;

/// The lines at the end of a document upstream reads, where the document
/// is longer than the head and these together and one more.
pub const TAIL_LINES: usize = 10;

/// The most lines a document may have for every line of it to be read:
/// the head, the tail and the one between.
const SHORT_DOCUMENT: usize = HEAD_LINES + TAIL_LINES + 1;

/// The longest language identifier a modeline may name; a longer one is
/// passed over.
pub const MAXIMUM_LANGUAGE_LENGTH: usize = 64;

/// The lines from the start within which Vim's modelines are read, and
/// those from the end.
const VIM_LINES: usize = 3;

/// The lines from the start within which Emacs's modelines are read.
const EMACS_LINES: usize = 2;

/// The lines from the start within which Kate's modelines are read, and
/// those from the end.
const KATE_LINES: usize = 10;

/// The longest number of digits a number is read with: more than 32 bits
/// hold is no number.
const MAXIMUM_DIGITS: usize = 10;

/// The editor a modeline is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dialect {
    /// Vim's, and vi's and ex's.
    Vim,
    /// Emacs's.
    Emacs,
    /// Kate's.
    Kate,
}

impl Dialect {
    /// The word upstream's language mappings name the dialect's group with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Vim => "vim",
            Self::Emacs => "emacs",
            Self::Kate => "kate",
        }
    }
}

/// One of upstream's language mappings: the name a dialect gives a
/// language, and GtkSourceView's identifier of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mapping {
    /// The dialect that names it so.
    pub dialect: Dialect,
    /// The name, in lower case.
    pub name: &'static str,
    /// GtkSourceView's identifier.
    pub language: &'static str,
}

/// src/modelines/language-mappings, a key file of a group per dialect,
/// whose rows this table holds in its order. A name no row maps is taken
/// for GtkSourceView's identifier as it is, lowered; upstream's group of
/// Kate's names is empty.
pub const LANGUAGE_MAPPINGS: &[Mapping] = &[
    Mapping {
        dialect: Dialect::Vim,
        name: "cs",
        language: "c-sharp",
    },
    Mapping {
        dialect: Dialect::Vim,
        name: "docbk",
        language: "docbook",
    },
    Mapping {
        dialect: Dialect::Vim,
        name: "javascript",
        language: "js",
    },
    Mapping {
        dialect: Dialect::Vim,
        name: "lhaskell",
        language: "haskell-literate",
    },
    Mapping {
        dialect: Dialect::Vim,
        name: "spec",
        language: "rpmspec",
    },
    Mapping {
        dialect: Dialect::Vim,
        name: "tex",
        language: "latex",
    },
    Mapping {
        dialect: Dialect::Vim,
        name: "xhtml",
        language: "html",
    },
    Mapping {
        dialect: Dialect::Emacs,
        name: "c++",
        language: "cpp",
    },
];

/// The language a modeline names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Language {
    /// `text`: no language, the document shown as plain text.
    PlainText,
    /// GtkSourceView's identifier of a language, which the program looks
    /// up; upstream leaves the language as it was where GtkSourceView knows
    /// none of that identifier.
    Identifier(String),
}

/// What a document's modelines say.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Modeline {
    /// The settings they answer: at most the tab width, the indent width,
    /// whether spaces are inserted, whether lines wrap, and the right
    /// margin, shown, at its column.
    pub settings: Layer,
    /// The language they name, if any.
    pub language: Option<Language>,
}

impl Modeline {
    /// What the modelines of a document's text say: its lines as
    /// [`scanned_lines`] chooses them, each line ending at a line feed, a
    /// carriage return, both together, or a paragraph separator, as
    /// `GtkTextBuffer` ends them. Only the lines read and the line ends
    /// before them are looked at, and nothing is copied.
    #[must_use]
    pub fn of_text(text: &str) -> Self {
        let mut options = Options::default();
        let mut leading = Lines { text, at: Some(0) };
        let first: Vec<&str> = leading.by_ref().take(SHORT_DOCUMENT + 1).collect();
        if first.len() <= SHORT_DOCUMENT {
            let count = first.len();
            for (index, line) in first.into_iter().enumerate() {
                options.scan(
                    line,
                    Position {
                        from_start: Some(index + 1),
                        from_end: Some(count - index),
                    },
                );
            }
        } else {
            for (index, line) in first.into_iter().take(HEAD_LINES).enumerate() {
                options.scan(
                    line,
                    Position {
                        from_start: Some(index + 1),
                        from_end: None,
                    },
                );
            }
            let mut trailing = last_lines(text, TAIL_LINES);
            trailing.reverse();
            let count = trailing.len();
            for (index, line) in trailing.into_iter().enumerate() {
                options.scan(
                    line,
                    Position {
                        from_start: None,
                        from_end: Some(count - index),
                    },
                );
            }
        }
        options.modeline()
    }

    /// What the modelines of a document of `line_count` lines say, of the
    /// lines the program hands, each with its index from 0: those
    /// [`scanned_lines`] names, taken from `GtkTextBuffer` without copying
    /// the document. A line it does not name is passed over, and of two
    /// with one index the later is read; they are read in the order of
    /// their indices.
    #[must_use]
    pub fn of_lines<'a>(
        line_count: usize,
        lines: impl IntoIterator<Item = (usize, &'a str)>,
    ) -> Self {
        let [head, tail] = scanned_lines(line_count);
        let mut slots: [Option<&str>; SHORT_DOCUMENT] = [None; SHORT_DOCUMENT];
        for (index, line) in lines {
            let slot = if head.contains(&index) {
                Some(index - head.start)
            } else if tail.contains(&index) {
                Some(head.len() + index - tail.start)
            } else {
                None
            };
            if let Some(slot) = slot {
                slots[slot] = Some(line);
            }
        }
        let mut options = Options::default();
        for (index, slot) in head.chain(tail).zip(slots) {
            if let Some(line) = slot {
                options.scan(
                    line,
                    Position {
                        from_start: Some(index + 1),
                        from_end: Some(line_count - index),
                    },
                );
            }
        }
        options.modeline()
    }
}

/// The lines of a document of `line_count` lines that upstream reads for
/// modelines, by their indices from 0: the first ten, and the last ten
/// where more than eleven follow them, every one after the first ten
/// otherwise (`modeline_parser_apply_modeline`).
#[must_use]
pub fn scanned_lines(line_count: usize) -> [Range<usize>; 2] {
    let head = 0..line_count.min(HEAD_LINES);
    let tail = if line_count > SHORT_DOCUMENT {
        line_count - TAIL_LINES..line_count
    } else {
        head.end..line_count
    };
    [head, tail]
}

/// Whether a byte is a blank as C's `isspace` in the C locale, GLib's
/// `g_ascii_isspace`, says: a space, a tab, a line feed, a vertical tab, a
/// form feed or a carriage return.
pub(crate) const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The lines of a text from a byte on, as `GtkTextBuffer` divides them.
struct Lines<'a> {
    /// The text.
    text: &'a str,
    /// Where the next line begins, or `None` once the last was given.
    at: Option<usize>,
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let start = self.at?;
        let bytes = self.text.as_bytes();
        let mut at = start;
        while at < bytes.len() {
            let delimiter = delimiter_at(&bytes[at..]);
            if delimiter > 0 {
                self.at = Some(at + delimiter);
                return Some(self.text.get(start..at).unwrap_or_default());
            }
            at += 1;
        }
        self.at = None;
        Some(self.text.get(start..).unwrap_or_default())
    }
}

/// How long the line end at the start of some bytes is: 2 for a carriage
/// return and a line feed, 3 for a paragraph separator, 1 for either of
/// the first alone, 0 where no line ends there.
fn delimiter_at(bytes: &[u8]) -> usize {
    [b"\r\n".as_slice(), PARAGRAPH_SEPARATOR, b"\n", b"\r"]
        .into_iter()
        .find(|delimiter| bytes.starts_with(delimiter))
        .map_or(0, <[u8]>::len)
}

/// U+2029, which ends a line in `GtkTextBuffer`, in UTF-8.
const PARAGRAPH_SEPARATOR: &[u8] = "\u{2029}".as_bytes();

/// The last `count` lines of a text of more lines than that, the last
/// first, found from behind: each runs from after a line end to where the
/// line end after it begins.
fn last_lines(text: &str, count: usize) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::with_capacity(count);
    let mut end = bytes.len();
    for at in (0..bytes.len()).rev() {
        if lines.len() == count {
            break;
        }
        if at >= end {
            continue;
        }
        if let Some(delimiter) = delimiter_ending_at(bytes, at) {
            lines.push(text.get(at + 1..end).unwrap_or_default());
            end = delimiter;
        }
    }
    lines
}

/// Where the line end whose last byte is at `at` begins, if one ends
/// there: a line feed after a carriage return belongs to it, and the last
/// byte of a paragraph separator to the two before it.
fn delimiter_ending_at(bytes: &[u8], at: usize) -> Option<usize> {
    let before = bytes.get(..=at).unwrap_or_default();
    if before.ends_with(b"\r\n") {
        Some(at - 1)
    } else if before.ends_with(PARAGRAPH_SEPARATOR) {
        Some(at - 2)
    } else if before.ends_with(b"\n") || before.ends_with(b"\r") {
        Some(at)
    } else {
        None
    }
}

/// Where a line stands in its document, counted from 1 from either end,
/// `None` where it is too far from that end for any modeline to count.
#[derive(Debug, Clone, Copy)]
struct Position {
    /// Its number from the first line.
    from_start: Option<usize>,
    /// Its number from the last line.
    from_end: Option<usize>,
}

impl Position {
    /// Whether it is among the first or the last `lines` lines.
    fn within(self, lines: usize) -> bool {
        self.from_start.is_some_and(|number| number <= lines)
            || self.from_end.is_some_and(|number| number <= lines)
    }

    /// Whether it is among the first `lines` lines.
    fn within_start(self, lines: usize) -> bool {
        self.from_start.is_some_and(|number| number <= lines)
    }
}

/// What the modelines read so far said: upstream's `ModelineOptions`.
#[derive(Debug, Default)]
struct Options {
    /// The language named, mapped and lowered; empty where a modeline
    /// named none after its key.
    language: Option<String>,
    /// Whether spaces are inserted.
    insert_spaces: Option<bool>,
    /// The tab width.
    tab_width: Option<Width>,
    /// The indent width.
    indent_width: Option<IndentWidth>,
    /// Whether lines wrap.
    wrap: Option<bool>,
    /// The right margin, which a modeline also shows.
    right_margin: Option<MarginPosition>,
}

impl Options {
    /// What they say, as the provider answers it.
    fn modeline(self) -> Modeline {
        let language = self.language.and_then(|language| match language.as_str() {
            "" => None,
            "text" => Some(Language::PlainText),
            _ => Some(Language::Identifier(language)),
        });
        Modeline {
            settings: Layer {
                insert_spaces_instead_of_tabs: self.insert_spaces,
                tab_width: self.tab_width,
                indent_width: self.indent_width,
                wrap_text: self.wrap,
                right_margin_position: self.right_margin,
                show_right_margin: self.right_margin.map(|_| true),
                ..Layer::default()
            },
            language,
        }
    }

    /// One line read for every modeline its position allows
    /// (`parse_modeline`).
    fn scan(&mut self, line: &str, position: Position) {
        let bytes = line.as_bytes();
        if bytes.len() > MAXIMUM_LINE_LENGTH {
            return;
        }
        let mut at = 0;
        while at < bytes.len() {
            if at > 0 && !is_space(bytes[at - 1]) {
                at += 1;
                continue;
            }
            let rest = &bytes[at..];
            let vim = [b"ex:".as_slice(), b"vi:", b"vim:"]
                .into_iter()
                .find(|prefix| rest.starts_with(prefix));
            match vim {
                Some(prefix) if position.within(VIM_LINES) => {
                    at = self.vim(bytes, at + prefix.len());
                }
                _ if position.within_start(EMACS_LINES) && rest.starts_with(b"-*-") => {
                    at = self.emacs(bytes, at + 3);
                }
                _ if position.within(KATE_LINES) && rest.starts_with(b"kate:") => {
                    at = self.kate(bytes, at + 5);
                }
                _ => at += 1,
            }
        }
    }

    /// Vim's options from `at`, after the colon of `vim:`; where the
    /// reading stopped (`parse_vim_modeline`).
    fn vim(&mut self, bytes: &[u8], mut at: usize) -> usize {
        let mut in_set = false;
        while at < bytes.len() {
            while at < bytes.len() && (bytes[at] == b':' || is_space(bytes[at])) {
                if in_set && bytes[at] == b':' {
                    return at;
                }
                at += 1;
            }
            let rest = &bytes[at..];
            if rest.starts_with(b"set ") {
                at += 4;
                in_set = true;
            } else if rest.starts_with(b"se ") {
                at += 3;
                in_set = true;
            }
            let negated = bytes[at..].starts_with(b"no");
            if negated {
                at += 2;
            }
            let key = at;
            while at < bytes.len() && !matches!(bytes[at], b':' | b'=') && !is_space(bytes[at]) {
                at += 1;
            }
            let key = &bytes[key..at];
            let mut value: &[u8] = &[];
            if bytes.get(at) == Some(&b'=') {
                at += 1;
                let start = at;
                while at < bytes.len() && bytes[at] != b':' && !is_space(bytes[at]) {
                    at += 1;
                }
                value = &bytes[start..at];
            }
            self.vim_option(key, value, negated);
        }
        at
    }

    /// One of Vim's options.
    fn vim_option(&mut self, key: &[u8], value: &[u8], negated: bool) {
        match key {
            b"ft" | b"filetype" => self.name_language(Dialect::Vim, value),
            b"et" | b"expandtab" => self.insert_spaces = Some(!negated),
            b"ts" | b"tabstop" => self.set_tab_width(value),
            b"sw" | b"shiftwidth" => {
                if leading_number(value) == Some(0) {
                    self.indent_width = Some(IndentWidth::TabWidth);
                } else {
                    self.set_indent_width(value);
                }
            }
            b"wrap" => self.wrap = Some(!negated),
            b"textwidth" | b"tw" => self.set_right_margin(value),
            _ => {}
        }
    }

    /// Emacs's options from `at`, after the opening `-*-`; where the
    /// reading stopped, within the closing `-*-` if there is one
    /// (`parse_emacs_modeline`).
    fn emacs(&mut self, bytes: &[u8], mut at: usize) -> usize {
        while at < bytes.len() {
            while at < bytes.len() && (bytes[at] == b';' || is_space(bytes[at])) {
                at += 1;
            }
            if at >= bytes.len() || bytes[at..].starts_with(b"-*-") {
                break;
            }
            let key = at;
            while at < bytes.len() && !matches!(bytes[at], b':' | b';') && !is_space(bytes[at]) {
                at += 1;
            }
            let key = &bytes[key..at];
            at = skip_spaces(bytes, at);
            if at >= bytes.len() {
                break;
            }
            if bytes[at] != b':' {
                continue;
            }
            at = skip_spaces(bytes, at + 1);
            if at >= bytes.len() {
                break;
            }
            let value = at;
            while at < bytes.len() && bytes[at] != b';' && !is_space(bytes[at]) {
                at += 1;
            }
            self.emacs_option(key, &bytes[value..at]);
        }
        if at >= bytes.len() { at } else { at + 2 }
    }

    /// One of Emacs's options.
    fn emacs_option(&mut self, key: &[u8], value: &[u8]) {
        match key {
            _ if key.eq_ignore_ascii_case(b"mode") => self.name_language(Dialect::Emacs, value),
            b"tab-width" => self.set_tab_width(value),
            b"indent-offset" | b"c-basic-offset" | b"js-indent-level" => {
                self.set_indent_width(value);
            }
            b"indent-tabs-mode" => self.insert_spaces = Some(value == b"nil"),
            b"autowrap" => self.wrap = Some(value != b"nil"),
            _ => {}
        }
    }

    /// Kate's options from `at`, after `kate:`; where the reading stopped,
    /// at the line's end (`parse_kate_modeline`).
    fn kate(&mut self, bytes: &[u8], mut at: usize) -> usize {
        while at < bytes.len() {
            while at < bytes.len() && (bytes[at] == b';' || is_space(bytes[at])) {
                at += 1;
            }
            let key = at;
            while at < bytes.len() && bytes[at] != b';' && !is_space(bytes[at]) {
                at += 1;
            }
            let key = &bytes[key..at];
            at = skip_spaces(bytes, at);
            if at >= bytes.len() {
                break;
            }
            if bytes[at] == b';' {
                continue;
            }
            let value = at;
            while at < bytes.len() && bytes[at] != b';' && !is_space(bytes[at]) {
                at += 1;
            }
            self.kate_option(key, &bytes[value..at]);
        }
        at
    }

    /// One of Kate's options.
    fn kate_option(&mut self, key: &[u8], value: &[u8]) {
        let true_value = matches!(value, b"on" | b"true" | b"1");
        match key {
            b"hl" | b"syntax" => self.name_language(Dialect::Kate, value),
            b"tab-width" => self.set_tab_width(value),
            b"indent-width" => self.set_indent_width(value),
            b"space-indent" => self.insert_spaces = Some(true_value),
            b"word-wrap" => self.wrap = Some(true_value),
            b"word-wrap-column" => self.set_right_margin(value),
            _ => {}
        }
    }

    /// The language a dialect names: lowered, and mapped where upstream's
    /// mappings map it; passed over where it is longer than an identifier
    /// may be.
    fn name_language(&mut self, dialect: Dialect, value: &[u8]) {
        if value.len() > MAXIMUM_LANGUAGE_LENGTH {
            return;
        }
        let name = String::from_utf8_lossy(value).to_ascii_lowercase();
        let mapped = LANGUAGE_MAPPINGS
            .iter()
            .find(|mapping| mapping.dialect == dialect && mapping.name == name)
            .map_or(Cow::Owned(name), |mapping| Cow::Borrowed(mapping.language));
        self.language = Some(mapped.into_owned());
    }

    /// The tab width of a number of 1 to 32.
    fn set_tab_width(&mut self, value: &[u8]) {
        if let Some(width) = leading_number(value).and_then(Width::new) {
            self.tab_width = Some(width);
        }
    }

    /// The indent width of a number of 1 to 32, the provider's bound.
    fn set_indent_width(&mut self, value: &[u8]) {
        if let Some(width) = leading_number(value).and_then(Width::new) {
            self.indent_width = Some(IndentWidth::Columns(width));
        }
    }

    /// The right margin of a number of 1 to 1000, shown.
    fn set_right_margin(&mut self, value: &[u8]) {
        if let Some(position) = leading_number(value).and_then(MarginPosition::new) {
            self.right_margin = Some(position);
        }
    }
}

/// Where the blanks from `at` end.
fn skip_spaces(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && is_space(bytes[at]) {
        at += 1;
    }
    at
}

/// The number C's `atoi` reads of a value: its leading digits after a
/// plus. `None` where there are no digits -- a minus stands before none,
/// since no setting is negative -- and where the digits are more than 32
/// bits hold.
fn leading_number(value: &[u8]) -> Option<u32> {
    let digits = value.strip_prefix(b"+").unwrap_or(value);
    let length = digits
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(digits.len());
    if length == 0 || length > MAXIMUM_DIGITS {
        return None;
    }
    digits[..length].iter().try_fold(0_u32, |number, digit| {
        number
            .checked_mul(10)
            .and_then(|number| number.checked_add(u32::from(digit - b'0')))
    })
}
