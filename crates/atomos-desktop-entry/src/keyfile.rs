// SPDX-License-Identifier: Apache-2.0

//! The key file of the freedesktop.org specifications -- a desktop entry
//! (Desktop Entry Specification 1.5, "Basic format of the file"), a
//! `mimeapps.list` (MIME Applications Associations 1.0.1), a
//! `mimeinfo.cache` -- read as GLib's `GKeyFile` reads it, which is how
//! GIO reads every one of them, and written back.
//!
//! A file is its lines, in their order ([`Line`]): blank lines, `#`
//! comments, a group's header `[name]`, and a key's line `Key=Value` or
//! `Key[locale]=Value` ([`Pair`]). What GLib reads, this reads alike:
//!
//! - a line ends at a line feed, and a carriage return before the line
//!   feed ends it with it;
//! - the blanks before a line are passed over (GLib's `g_ascii_isspace`:
//!   space, tab, line feed, form feed, carriage return -- not the vertical
//!   tab, which GLib's table leaves out where C's `isspace` has it); a
//!   line of blanks is blank, one that then begins with `#` a comment;
//! - a group's header is `[`, the name, `]`, and spaces or tabs at most;
//!   a name is not empty and holds no bracket and no control character;
//! - a key's line is the key, `=` and the value: the key's trailing blanks
//!   and the value's leading ones passed over, the value's trailing ones
//!   kept; a key is not empty, holds no `=`, `[` or `]`, neither begins nor
//!   ends with a space, and may be followed by its locale in brackets,
//!   letters, digits, `-`, `_`, `.` and `@`;
//! - in the first group, an `Encoding` other than `UTF-8` is refused, and
//!   so are a key before any group and every other line, at its number;
//! - a group named twice is one group, its keys gathered in the file's
//!   order, and of a key given twice in a group the last one counts, as
//!   GLib looks a key up.
//!
//! Where this is stricter than GLib, it says so: a file longer than
//! [`LONGEST`], a NUL character (which ends GLib's strings within a line)
//! and a carriage return that ends no line (a control character no value
//! of the specifications holds) are refused. Every locale's keys are kept,
//! as GLib keeps them with `G_KEY_FILE_KEEP_TRANSLATIONS`.
//!
//! A value is kept as written ([`Value`]) and decoded as its type asks: a
//! string with its escapes `\s`, `\n`, `\t`, `\r` and `\\` taken out, a
//! list split at every `;` no backslash escapes, an escaped `;` part of its
//! element; an escape of anything else, or a backslash that ends the
//! value, is refused, as GLib refuses it.
//!
//! What is read is written back by [`KeyFile`]'s `Display`, and what is
//! written reads back to the lines it was written from: each line as GLib
//! writes it -- a comment as `#` and its text, a header as `[name]`, a key
//! as `Key[locale]=` and its value as written -- a blank line empty, every
//! line ended by a line feed. A line enters a file only through
//! [`KeyFile::push`] or [`read`], and a value only escaped, by
//! [`Value::from_string`] and its kin, so that no file holds a line that
//! would read back otherwise.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// The longest key file read, in bytes: a mebibyte, thirty times the
/// longest desktop entry of a GNOME workstation's (34,434 bytes, the
/// accessibility panel's, every language's name and keywords in it;
/// measured 2026-12-24), so that a file nobody bounded is never read whole
/// into memory.
pub const LONGEST: usize = 1 << 20;

/// A key file: its lines, in their order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyFile {
    /// Every line, each of which reads back as itself once written.
    lines: Vec<Line>,
}

/// One line of a key file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A blank line, or one of blanks.
    Blank,
    /// A comment: the text after its `#`.
    Comment(String),
    /// A group's header: the group's name.
    Group(String),
    /// A key, its locale and its value.
    Pair(Pair),
}

/// A key's line: the key, its locale where it has one, and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// The key, without its locale.
    key: String,
    /// The locale in the brackets after the key.
    locale: Option<String>,
    /// The value.
    value: Value,
}

/// A value as it is written, escapes and all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Value {
    /// The value as written: no line break, and no blank at its start.
    raw: String,
}

/// A locale as the Desktop Entry Specification matches one ("Localized
/// values for keys"): `lang_COUNTRY.ENCODING@MODIFIER`, the encoding
/// dropped, the country and the modifier each optional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locale {
    /// The language.
    language: String,
    /// The country, after `_`.
    country: Option<String>,
    /// The modifier, after `@`.
    modifier: Option<String>,
}

/// Why a text is no key file, at the line, counted from one, where GLib
/// refuses it (or this reader does, where it is stricter).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Longer than [`LONGEST`].
    #[error("the file is {length} bytes long, and a key file is read up to {LONGEST}")]
    TooLong {
        /// Its length in bytes.
        length: usize,
    },
    /// A NUL character, which no text file holds.
    #[error("line {line}: a NUL character")]
    Nul {
        /// The line.
        line: usize,
    },
    /// A carriage return that ends no line.
    #[error("line {line}: a carriage return that ends no line")]
    CarriageReturn {
        /// The line.
        line: usize,
    },
    /// A key before the first group.
    #[error("line {line}: a key before any group")]
    Ungrouped {
        /// The line.
        line: usize,
    },
    /// A group's name that is empty or holds a bracket or a control
    /// character.
    #[error("line {line}: a group's name that is empty or holds a bracket or a control character")]
    GroupName {
        /// The line.
        line: usize,
    },
    /// A key that is empty, holds `=`, `[` or `]`, begins or ends with a
    /// space, or whose locale holds anything but letters, digits, `-`,
    /// `_`, `.` and `@`.
    #[error(
        "line {line}: a key that is empty, holds `=`, `[` or `]` or begins or ends with a space, \
         or a locale of other than letters, digits, `-`, `_`, `.` and `@`"
    )]
    KeyName {
        /// The line.
        line: usize,
    },
    /// An `Encoding` other than `UTF-8` in the first group.
    #[error("line {line}: the encoding {encoding:?}, and a key file is UTF-8")]
    Encoding {
        /// The line.
        line: usize,
        /// The encoding named.
        encoding: String,
    },
    /// A line that is no group's header, no key's line, no comment and not
    /// blank.
    #[error("line {line}: neither a group, a key nor a comment")]
    Unreadable {
        /// The line.
        line: usize,
    },
}

/// Why a value does not read as the type it is read as.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A backslash before a character no escape begins with.
    #[error("the escape \\{0} is none of a key file's")]
    Escape(char),
    /// A backslash that ends the value.
    #[error("a backslash ends the value")]
    Trailing,
    /// No boolean: `true`, `false`, `1` or `0`.
    #[error("{0:?} is no boolean")]
    Boolean(String),
    /// No integer: a decimal number in the range of C's `int`, followed by
    /// nothing or by a blank.
    #[error("{0:?} is no integer")]
    Integer(String),
    /// No locale: a language, then `_COUNTRY`, `.ENCODING` and
    /// `@MODIFIER`, each optional, none empty.
    #[error("{0:?} is no locale")]
    Locale(String),
}

/// Why a line or a value cannot be written so that it reads back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// A control character but a tab, a line feed and a carriage return,
    /// which no escape writes, in a value's text.
    #[error("the control character {0:?} has no escape in a key file")]
    Control(char),
    /// A comment with a line break, a carriage return or a NUL character.
    #[error("a comment is one line without a carriage return or a NUL character")]
    Comment,
    /// A group's name that is empty or holds a bracket or a control
    /// character.
    #[error("the group's name {0:?} is empty or holds a bracket or a control character")]
    GroupName(String),
    /// A key or a locale [`Error::KeyName`] would refuse, or that begins
    /// with `#` or a blank and so would be read as something else.
    #[error("the key {0:?} or its locale is none a key file reads back")]
    KeyName(String),
    /// A key's line before any group.
    #[error("a key's line before any group")]
    Ungrouped,
    /// An `Encoding` other than `UTF-8` in the first group.
    #[error("an encoding other than UTF-8 in the first group")]
    Encoding,
    /// A place past the file's last line.
    #[error("there is no line {0} to put a line before")]
    Index(usize),
}

impl Error {
    /// The line the file is refused at, counted from one: none for a file
    /// refused whole, as too long.
    #[must_use]
    pub const fn line(&self) -> Option<usize> {
        match self {
            Self::TooLong { .. } => None,
            Self::Nul { line }
            | Self::CarriageReturn { line }
            | Self::Ungrouped { line }
            | Self::GroupName { line }
            | Self::KeyName { line }
            | Self::Encoding { line, .. }
            | Self::Unreadable { line } => Some(*line),
        }
    }
}

/// The key file `text`.
///
/// # Errors
///
/// [`Error`] at the first line GLib's `GKeyFile` refuses, or this reader
/// does where it is stricter.
pub fn read(text: &str) -> Result<KeyFile, Error> {
    if text.len() > LONGEST {
        return Err(Error::TooLong { length: text.len() });
    }
    let mut file = KeyFile::default();
    let mut pieces = text.split('\n').peekable();
    let mut number = 0;
    // The first group's name, and whether the group read now is it: where
    // a key's line may stand, known without a second look at the lines.
    let mut first: Option<String> = None;
    let mut in_first: Option<bool> = None;
    while let Some(piece) = pieces.next() {
        number += 1;
        let ended = pieces.peek().is_some();
        if !ended && piece.is_empty() {
            break;
        }
        let line = if ended {
            piece.strip_suffix('\r').unwrap_or(piece)
        } else {
            piece
        };
        if line.contains('\0') {
            return Err(Error::Nul { line: number });
        }
        if line.contains('\r') {
            return Err(Error::CarriageReturn { line: number });
        }
        let read = read_line(line, number)?;
        match &read {
            Line::Group(name) => {
                let first = first.get_or_insert_with(|| name.clone());
                in_first = Some(first == name);
            }
            Line::Pair(pair) => match misplaced(in_first, pair) {
                Some(Misplaced::Ungrouped) => return Err(Error::Ungrouped { line: number }),
                Some(Misplaced::Encoding) => {
                    return Err(Error::Encoding {
                        line: number,
                        encoding: pair.value.raw.clone(),
                    });
                }
                None => {}
            },
            Line::Blank | Line::Comment(_) => {}
        }
        file.lines.push(read);
    }
    Ok(file)
}

/// Why a key's line may not stand where it does.
enum Misplaced {
    /// No group's header stands before it.
    Ungrouped,
    /// It says an encoding other than UTF-8 in the file's first group.
    Encoding,
}

/// Why `pair` may not stand in a group that is the file's first one or
/// not, by `in_first`, none where no group's header stands before it.
fn misplaced(in_first: Option<bool>, pair: &Pair) -> Option<Misplaced> {
    match in_first {
        None => Some(Misplaced::Ungrouped),
        Some(true) if !pair.encodes() => Some(Misplaced::Encoding),
        Some(_) => None,
    }
}

/// The line `line`, the `number`th, as GLib reads it.
fn read_line(line: &str, number: usize) -> Result<Line, Error> {
    let line = line.trim_start_matches(blank);
    if line.is_empty() {
        return Ok(Line::Blank);
    }
    if let Some(comment) = line.strip_prefix('#') {
        return Ok(Line::Comment(comment.to_owned()));
    }
    if let Some(rest) = line.strip_prefix('[')
        && let Some((name, after)) = rest.split_once(']')
        && after
            .chars()
            .all(|character| matches!(character, ' ' | '\t'))
    {
        if !a_group_name(name) {
            return Err(Error::GroupName { line: number });
        }
        return Ok(Line::Group(name.to_owned()));
    }
    match line.split_once('=') {
        Some((key, value)) if !key.is_empty() => {
            let key = key.trim_end_matches(blank);
            let (key, locale) = split_key(key).ok_or(Error::KeyName { line: number })?;
            Ok(Line::Pair(Pair {
                key: key.to_owned(),
                locale: locale.map(str::to_owned),
                value: Value {
                    raw: value.trim_start_matches(blank).to_owned(),
                },
            }))
        }
        _ => Err(Error::Unreadable { line: number }),
    }
}

/// Whether `character` is a blank GLib passes over (`g_ascii_isspace`):
/// Rust's ASCII whitespace, the same five.
const fn blank(character: char) -> bool {
    character.is_ascii_whitespace()
}

/// Whether `name` is a group's name GLib takes (`g_key_file_is_group_name`).
fn a_group_name(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|character| matches!(character, '[' | ']') || character.is_ascii_control())
}

/// The key `written` -- as it stands before `=` -- split into its name and
/// its locale, where GLib takes it as a key (`g_key_file_is_key_name`).
fn split_key(written: &str) -> Option<(&str, Option<&str>)> {
    let (key, locale) = match written.split_once('[') {
        Some((key, rest)) => (key, Some(rest.strip_suffix(']')?)),
        None => (written, None),
    };
    let fits = !key.is_empty()
        && !key.starts_with(' ')
        && !key.ends_with(' ')
        && !key.contains(['=', ']'])
        && locale.is_none_or(|locale| {
            locale.chars().all(|character| {
                character.is_alphanumeric() || matches!(character, '-' | '_' | '.' | '@')
            })
        });
    fits.then_some((key, locale))
}

impl KeyFile {
    /// A file of the one group `group` holding each of `pairs` -- a key
    /// without a locale and its value -- in order: the file a program
    /// writes that makes one, the trash's information file, a cache, an
    /// entry of its own.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] where the group's name or a key would not read back
    /// as itself.
    pub fn of_group<'a>(
        group: &str,
        pairs: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Result<Self, Unwritable> {
        let mut file = Self::default();
        file.push(Line::Group(group.to_owned()))?;
        for (key, value) in pairs {
            file.push(Line::Pair(Pair::new(key, None, value)?))?;
        }
        Ok(file)
    }

    /// Every line, in the file's order.
    #[must_use]
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// Adds `line` at the end.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] where the line would not read back as itself: a
    /// comment of more than one line or with a carriage return or a NUL
    /// character, a group's name GLib refuses, a key's line before any
    /// group, an encoding other than UTF-8 in the first group.
    pub fn push(&mut self, line: Line) -> Result<(), Unwritable> {
        match &line {
            Line::Blank => {}
            Line::Comment(text) => {
                if text.contains(['\n', '\r', '\0']) {
                    return Err(Unwritable::Comment);
                }
            }
            Line::Group(name) => {
                if !a_group_name(name) {
                    return Err(Unwritable::GroupName(name.clone()));
                }
            }
            Line::Pair(pair) => self.fits(self.lines.len(), pair)?,
        }
        self.lines.push(line);
        Ok(())
    }

    /// Puts `pair` before the line at `index`, or at the end where `index`
    /// is the number of lines: a translation before the key it translates.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Index`] where there are fewer lines;
    /// [`Unwritable::Ungrouped`] where no group's header stands before
    /// `index`; [`Unwritable::Encoding`] where the pair says an encoding
    /// other than UTF-8 in the file's first group.
    pub fn insert(&mut self, index: usize, pair: Pair) -> Result<(), Unwritable> {
        if index > self.lines.len() {
            return Err(Unwritable::Index(index));
        }
        self.fits(index, &pair)?;
        self.lines.insert(index, Line::Pair(pair));
        Ok(())
    }

    /// Whether `pair` reads back as itself before the line at `index`: a
    /// group's header stands before it, and in the first group it says no
    /// encoding but UTF-8.
    fn fits(&self, index: usize, pair: &Pair) -> Result<(), Unwritable> {
        let mut named = self.lines[..index].iter().filter_map(|line| match line {
            Line::Group(name) => Some(name.as_str()),
            Line::Blank | Line::Comment(_) | Line::Pair(_) => None,
        });
        let in_first = named
            .next()
            .map(|first| named.next_back().unwrap_or(first) == first);
        match misplaced(in_first, pair) {
            Some(Misplaced::Ungrouped) => Err(Unwritable::Ungrouped),
            Some(Misplaced::Encoding) => Err(Unwritable::Encoding),
            None => Ok(()),
        }
    }

    /// The comments that stand directly above the line at `index`, no
    /// other line between, in the file's order: the translator's note
    /// `xgettext` takes for the key on that line.
    #[must_use]
    pub fn comments_above(&self, index: usize) -> Vec<&str> {
        let mut comments: Vec<&str> = self.lines[..index.min(self.lines.len())]
            .iter()
            .rev()
            .map_while(|line| match line {
                Line::Comment(comment) => Some(comment.as_str()),
                Line::Blank | Line::Group(_) | Line::Pair(_) => None,
            })
            .collect();
        comments.reverse();
        comments
    }

    /// The name of the file's first group: the one a desktop entry's must
    /// be.
    #[must_use]
    pub fn start_group(&self) -> Option<&str> {
        self.groups_named().next()
    }

    /// Every group's name, once, in the order the file first names it.
    #[must_use]
    pub fn groups(&self) -> Vec<&str> {
        let mut named = BTreeSet::new();
        self.groups_named()
            .filter(|name| named.insert(*name))
            .collect()
    }

    /// Every key's line with the name of the group it stands in, in the
    /// file's order.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &Pair)> {
        let mut group = "";
        self.lines.iter().filter_map(move |line| match line {
            Line::Group(name) => {
                group = name;
                None
            }
            Line::Pair(pair) => Some((group, pair)),
            Line::Blank | Line::Comment(_) => None,
        })
    }

    /// The value of `key` without a locale in `group`: the last one the
    /// file gives, as GLib looks one up.
    #[must_use]
    pub fn value(&self, group: &str, key: &str) -> Option<&Value> {
        self.exact(group, key, None)
    }

    /// The value of `key` in `group` for `locale`, as the Desktop Entry
    /// Specification matches one: `lang_COUNTRY@MODIFIER`, then
    /// `lang_COUNTRY`, `lang@MODIFIER`, `lang`, and the key without a
    /// locale, the first the file gives.
    #[must_use]
    pub fn localised(&self, group: &str, key: &str, locale: &Locale) -> Option<&Value> {
        locale
            .candidates()
            .iter()
            .find_map(|candidate| self.exact(group, key, Some(candidate)))
            .or_else(|| self.value(group, key))
    }

    /// The string `key` holds in `group`, its escapes taken out.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where the value holds an escape GLib refuses.
    pub fn string(&self, group: &str, key: &str) -> Result<Option<String>, Malformed> {
        self.value(group, key).map(Value::string).transpose()
    }

    /// The list `key` holds in `group`: none where it is not there.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where the value holds an escape GLib refuses.
    pub fn list(&self, group: &str, key: &str) -> Result<Vec<String>, Malformed> {
        self.value(group, key)
            .map_or_else(|| Ok(Vec::new()), Value::list)
    }

    /// The line, counted from one, of the value [`KeyFile::value`] gives
    /// for `key` without a locale in `group`: where a reader of the value
    /// says it refuses it.
    #[must_use]
    pub fn line_of(&self, group: &str, key: &str) -> Option<usize> {
        let mut named = "";
        let mut found = None;
        for (index, line) in self.lines.iter().enumerate() {
            match line {
                Line::Group(name) => named = name,
                Line::Pair(pair) if named == group && pair.key == key && pair.locale.is_none() => {
                    found = Some(index + 1);
                }
                Line::Blank | Line::Comment(_) | Line::Pair(_) => {}
            }
        }
        found
    }

    /// The value of `key` in `group` with exactly `locale`.
    fn exact(&self, group: &str, key: &str, locale: Option<&str>) -> Option<&Value> {
        self.pairs()
            .filter(|(named, pair)| {
                *named == group && pair.key == key && pair.locale.as_deref() == locale
            })
            .last()
            .map(|(_, pair)| &pair.value)
    }

    /// Every group's header, in the file's order, a name named twice twice.
    fn groups_named(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().filter_map(|line| match line {
            Line::Group(name) => Some(name.as_str()),
            Line::Blank | Line::Comment(_) | Line::Pair(_) => None,
        })
    }
}

impl fmt::Display for KeyFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            match line {
                Line::Blank => {}
                Line::Comment(text) => write!(formatter, "#{text}")?,
                Line::Group(name) => write!(formatter, "[{name}]")?,
                Line::Pair(pair) => write!(formatter, "{pair}")?,
            }
            formatter.write_str("\n")?;
        }
        Ok(())
    }
}

impl Pair {
    /// The key `key`, with the locale `locale` where it is given, holding
    /// `value`.
    ///
    /// # Errors
    ///
    /// [`Unwritable::KeyName`] where the key or the locale is none a key
    /// file reads back as it.
    pub fn new(key: &str, locale: Option<&str>, value: Value) -> Result<Self, Unwritable> {
        let written = locale.map_or_else(|| key.to_owned(), |locale| format!("{key}[{locale}]"));
        let readable = !written.starts_with(['#', '['])
            && !written.starts_with(blank)
            && !written.ends_with(blank)
            && !written.contains(['\0', '\n', '\r'])
            && split_key(&written) == Some((key, locale));
        if !readable {
            return Err(Unwritable::KeyName(written));
        }
        Ok(Self {
            key: key.to_owned(),
            locale: locale.map(str::to_owned),
            value,
        })
    }

    /// The key, without its locale.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The locale, where the key has one.
    #[must_use]
    pub fn locale(&self) -> Option<&str> {
        self.locale.as_deref()
    }

    /// The value.
    #[must_use]
    pub const fn value(&self) -> &Value {
        &self.value
    }

    /// Whether this line, standing in a file's first group, says an
    /// encoding GLib reads: none, or `UTF-8` in any case.
    fn encodes(&self) -> bool {
        self.key != "Encoding"
            || self.locale.is_some()
            || self.value.raw.eq_ignore_ascii_case("UTF-8")
    }
}

impl fmt::Display for Pair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.key)?;
        if let Some(locale) = &self.locale {
            write!(formatter, "[{locale}]")?;
        }
        write!(formatter, "={}", self.value.raw)
    }
}

/// How a value is read as one text, or written from one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// A string: an escaped `;` is refused.
    String,
    /// A list's element: an escaped `;` is a `;` of the element.
    Element,
    /// A list as one text, as GNU gettext reads and writes a list it
    /// translates whole: an escaped `;` stays escaped.
    Whole,
}

impl Value {
    /// The value as it is written, escapes and all.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// The value read as a string, its escapes taken out.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where an escape is none of a string's or a backslash
    /// ends the value.
    pub fn string(&self) -> Result<String, Malformed> {
        decoded(&self.raw, Form::String).map(|mut elements| elements.remove(0))
    }

    /// The value read as a list: each element between unescaped `;`, its
    /// escapes taken out, an escaped `;` part of it, an empty element where
    /// two separators stand together, and none after the last separator.
    ///
    /// # Errors
    ///
    /// As [`Value::string`], an escaped `;` taken.
    pub fn list(&self) -> Result<Vec<String>, Malformed> {
        let mut elements = decoded(&self.raw, Form::Element)?;
        if elements.last().is_some_and(String::is_empty) {
            elements.pop();
        }
        Ok(elements)
    }

    /// The value read as a list kept whole, as GNU gettext takes a list it
    /// translates as one message (`xgettext`'s and `msgfmt --desktop`'s
    /// `Keywords`): the escapes taken out but an escaped `;`, which stays.
    ///
    /// # Errors
    ///
    /// As [`Value::list`].
    pub fn whole_list(&self) -> Result<String, Malformed> {
        decoded(&self.raw, Form::Whole).map(|mut elements| elements.remove(0))
    }

    /// The value read as a boolean as GLib reads one: `true` or `1`,
    /// `false` or `0`, blanks after it passed over.
    ///
    /// # Errors
    ///
    /// [`Malformed::Boolean`] where it is none of the four.
    pub fn boolean(&self) -> Result<bool, Malformed> {
        match self.raw.trim_end_matches(blank) {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(Malformed::Boolean(self.raw.clone())),
        }
    }

    /// The value read as an integer as GLib reads one
    /// (`g_key_file_get_integer`): the value as written, C's blanks before
    /// it passed over, an optional sign and decimal digits, as `strtol`
    /// reads them, then nothing or a blank and anything after it -- so
    /// that `152  # a note` is 152 -- in the range of C's `int`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Integer`] where there are no digits, something but a
    /// blank follows them, or the number is out of range.
    pub fn integer(&self) -> Result<i32, Malformed> {
        let refused = || Malformed::Integer(self.raw.clone());
        // strtol(3) passes over isspace(3)'s blanks: GLib's and the
        // vertical tab.
        let text = self
            .raw
            .trim_start_matches(|character: char| blank(character) || character == '\u{b}');
        let (negative, unsigned) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        let digits = unsigned.bytes().take_while(u8::is_ascii_digit).count();
        let after = &unsigned[digits..];
        if digits == 0 || after.chars().next().is_some_and(|next| !blank(next)) {
            return Err(refused());
        }
        let magnitude: i64 = unsigned[..digits].parse().map_err(|_| refused())?;
        let signed = if negative { -magnitude } else { magnitude };
        i32::try_from(signed).map_err(|_| refused())
    }

    /// The string `text`, escaped as GNU gettext's `msgfmt --desktop`
    /// escapes one: a blank that begins it -- the one a reader passes over
    /// -- as `\s` or `\t`, every line feed, carriage return and backslash.
    /// GLib's writer escapes every blank that begins a text; both read back
    /// alike.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Control`] where the text holds another control
    /// character, which no escape writes.
    pub fn from_string(text: &str) -> Result<Self, Unwritable> {
        let mut raw = String::with_capacity(text.len());
        escape(text, Form::String, &mut raw)?;
        Ok(Self { raw })
    }

    /// The list of `elements`, each escaped as [`Value::from_string`]
    /// escapes and its `;` as `\;`, each ended by `;`.
    ///
    /// # Errors
    ///
    /// As [`Value::from_string`].
    pub fn from_list<S: AsRef<str>>(elements: &[S]) -> Result<Self, Unwritable> {
        let mut raw = String::new();
        for element in elements {
            escape(element.as_ref(), Form::Element, &mut raw)?;
            raw.push(';');
        }
        Ok(Self { raw })
    }

    /// The list kept whole `text`, escaped as [`Value::from_string`]
    /// escapes, but an escaped `;`, which is written as it stands: the
    /// inverse of [`Value::whole_list`].
    ///
    /// # Errors
    ///
    /// As [`Value::from_string`].
    pub fn from_whole_list(text: &str) -> Result<Self, Unwritable> {
        let mut raw = String::with_capacity(text.len());
        escape(text, Form::Whole, &mut raw)?;
        Ok(Self { raw })
    }
}

/// `raw` read in `form`: one text, or for [`Form::Element`] each element
/// between unescaped separators, the last one after the last separator.
fn decoded(raw: &str, form: Form) -> Result<Vec<String>, Malformed> {
    let mut elements = Vec::new();
    let mut element = String::new();
    let mut characters = raw.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => match characters.next() {
                Some('s') => element.push(' '),
                Some('n') => element.push('\n'),
                Some('t') => element.push('\t'),
                Some('r') => element.push('\r'),
                Some('\\') => element.push('\\'),
                Some(';') if form == Form::Element => element.push(';'),
                Some(';') if form == Form::Whole => element.push_str("\\;"),
                Some(other) => return Err(Malformed::Escape(other)),
                None => return Err(Malformed::Trailing),
            },
            ';' if form == Form::Element => elements.push(std::mem::take(&mut element)),
            other => element.push(other),
        }
    }
    elements.push(element);
    Ok(elements)
}

/// `text` escaped in `form` onto `raw`.
fn escape(text: &str, form: Form, raw: &mut String) -> Result<(), Unwritable> {
    let mut first = true;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let leading = std::mem::replace(&mut first, false);
        match character {
            ' ' if leading => raw.push_str("\\s"),
            '\t' if leading => raw.push_str("\\t"),
            '\n' => raw.push_str("\\n"),
            '\r' => raw.push_str("\\r"),
            '\\' if form == Form::Whole && characters.peek() == Some(&';') => {
                characters.next();
                raw.push_str("\\;");
            }
            '\\' => raw.push_str("\\\\"),
            ';' if form == Form::Element => raw.push_str("\\;"),
            control if control.is_control() && control != '\t' => {
                return Err(Unwritable::Control(control));
            }
            other => raw.push(other),
        }
    }
    Ok(())
}

impl Locale {
    /// The names a key's locale is matched against, in the specification's
    /// order of preference.
    fn candidates(&self) -> Vec<String> {
        let language = &self.language;
        let mut candidates = Vec::new();
        match (&self.country, &self.modifier) {
            (Some(country), Some(modifier)) => {
                candidates.push(format!("{language}_{country}@{modifier}"));
                candidates.push(format!("{language}_{country}"));
                candidates.push(format!("{language}@{modifier}"));
            }
            (Some(country), None) => candidates.push(format!("{language}_{country}")),
            (None, Some(modifier)) => candidates.push(format!("{language}@{modifier}")),
            (None, None) => {}
        }
        candidates.push(language.clone());
        candidates
    }
}

impl FromStr for Locale {
    type Err = Malformed;

    /// A locale as `LC_MESSAGES` names it, `lang_COUNTRY.ENCODING@MODIFIER`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let refused = || Malformed::Locale(text.to_owned());
        let (rest, modifier) = match text.split_once('@') {
            Some((rest, modifier)) => (rest, Some(modifier)),
            None => (text, None),
        };
        let rest = match rest.split_once('.') {
            Some((rest, encoding)) if !encoding.is_empty() => rest,
            Some(_) => return Err(refused()),
            None => rest,
        };
        let (language, country) = match rest.split_once('_') {
            Some((language, country)) => (language, Some(country)),
            None => (rest, None),
        };
        let part = |part: &str| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|character| character.is_alphanumeric() || character == '-')
        };
        if !part(language) || !country.is_none_or(part) || !modifier.is_none_or(part) {
            return Err(refused());
        }
        Ok(Self {
            language: language.to_owned(),
            country: country.map(str::to_owned),
            modifier: modifier.map(str::to_owned),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, KeyFile, Line, Locale, Malformed, Pair, Unwritable, Value, read};

    /// Verifies: REQ-SEC-18, REQ-SEC-19. Technique: scenario. Oracle: relation.
    #[test]
    fn a_file_is_its_lines_and_reads_back_from_what_it_writes() {
        let text = "# a comment\n\n[Desktop Entry]\nType = Application\nName=Chromium\n\
                    Name[de]=Chromium-Webbrowser\n  \n[Desktop Action new-window]\n\
                    Exec=/usr/bin/chromium --new-window\n";
        let file = read(text).expect("read");
        assert_eq!(file.lines().len(), 9);
        assert_eq!(file.lines()[0], Line::Comment(" a comment".to_owned()));
        assert_eq!(file.lines()[6], Line::Blank);
        assert_eq!(
            file.to_string(),
            "# a comment\n\n[Desktop Entry]\nType=Application\nName=Chromium\n\
             Name[de]=Chromium-Webbrowser\n\n[Desktop Action new-window]\n\
             Exec=/usr/bin/chromium --new-window\n"
        );
        assert_eq!(read(&file.to_string()), Ok(file));
    }

    /// Verifies: REQ-SEC-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_named_twice_is_one_and_a_key_given_twice_is_the_last() {
        let file = read("[A]\nk=1\n[B]\nk=2\n[A]\nk=3\nj=4\n").expect("read");
        assert_eq!(file.groups(), ["A", "B"]);
        assert_eq!(file.start_group(), Some("A"));
        assert_eq!(file.value("A", "k").map(Value::raw), Some("3"));
        assert_eq!(file.value("C", "k"), None);
    }

    /// Verifies: REQ-SEC-19. Technique: partition. Oracle: relation.
    #[test]
    fn a_file_of_one_group_is_written_as_its_pairs_in_order_or_refused() {
        let file = KeyFile::of_group(
            "Trash Info",
            [
                ("Path", Value::from_string("/a%20b").expect("a value")),
                (
                    "DeletionDate",
                    Value::from_string("2026-12-24T11:50:00").expect("a value"),
                ),
            ],
        )
        .expect("written");
        assert_eq!(
            file.to_string(),
            "[Trash Info]\nPath=/a%20b\nDeletionDate=2026-12-24T11:50:00\n"
        );
        assert_eq!(read(&file.to_string()), Ok(file));
        assert_eq!(
            KeyFile::of_group("a]b", []),
            Err(Unwritable::GroupName("a]b".to_owned()))
        );
        assert_eq!(
            KeyFile::of_group("G", [("a=b", Value::default())]),
            Err(Unwritable::KeyName("a=b".to_owned()))
        );
    }

    /// Verifies: REQ-SEC-18. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_comments_above_a_line_are_those_no_other_line_parts_from_it() {
        let file = read("# far\n\n# one\n#two\n[A]\n# three\nk=v\nj=w\n").expect("read");
        assert_eq!(file.comments_above(6), [" three"]);
        assert_eq!(file.comments_above(4), [" one", "two"]);
        assert_eq!(file.comments_above(7), Vec::<&str>::new());
        assert_eq!(file.comments_above(0), Vec::<&str>::new());
        assert_eq!(file.comments_above(99), Vec::<&str>::new());
    }

    /// Verifies: REQ-SEC-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_ends_at_a_line_feed_and_a_carriage_return_before_it() {
        let file = read("[A]\r\nk=v \r\nl=w").expect("read");
        assert_eq!(file.string("A", "k"), Ok(Some("v ".to_owned())));
        assert_eq!(file.string("A", "l"), Ok(Some("w".to_owned())));
        assert_eq!(
            read("[A]\nk=v\rw\n"),
            Err(Error::CarriageReturn { line: 2 })
        );
        assert_eq!(read("[A]\nk=v\r"), Err(Error::CarriageReturn { line: 2 }));
        assert_eq!(read("[A]\nk=\0\n"), Err(Error::Nul { line: 2 }));
    }

    /// Verifies: REQ-SEC-18. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn what_gkeyfile_refuses_is_refused_at_its_line() {
        assert_eq!(read("Key=value\n"), Err(Error::Ungrouped { line: 1 }));
        assert_eq!(read("[G]\n[Unclosed\n"), Err(Error::Unreadable { line: 2 }));
        assert_eq!(read("[]\n"), Err(Error::GroupName { line: 1 }));
        assert_eq!(read("[a\tb]\n"), Err(Error::GroupName { line: 1 }));
        assert_eq!(read("[a[b]\n"), Err(Error::GroupName { line: 1 }));
        assert_eq!(read("[G] x\n"), Err(Error::Unreadable { line: 1 }));
        assert_eq!(
            read("[G]\nno equals sign\n"),
            Err(Error::Unreadable { line: 2 })
        );
        assert_eq!(read("[G]\n=value\n"), Err(Error::Unreadable { line: 2 }));
        assert_eq!(read("[G]\nk]=v\n"), Err(Error::KeyName { line: 2 }));
        assert_eq!(read("[G]\nName [de]=v\n"), Err(Error::KeyName { line: 2 }));
        assert_eq!(read("[G]\nName[d e]=v\n"), Err(Error::KeyName { line: 2 }));
        assert_eq!(read("[G]\nName[de]x=v\n"), Err(Error::KeyName { line: 2 }));
        assert_eq!(
            read("[G]\nEncoding=Latin-1\n"),
            Err(Error::Encoding {
                line: 2,
                encoding: "Latin-1".to_owned()
            })
        );
        assert!(read("[G]\nEncoding=utf-8\n[H]\nEncoding=Latin-1\n").is_ok());
        assert_eq!(
            read(&"#".repeat(super::LONGEST + 1)),
            Err(Error::TooLong {
                length: super::LONGEST + 1
            })
        );
        assert_eq!(
            Error::Unreadable { line: 2 }.to_string(),
            "line 2: neither a group, a key nor a comment"
        );
        assert_eq!(Error::Unreadable { line: 2 }.line(), Some(2));
        assert_eq!(Error::TooLong { length: 1 }.line(), None);
    }

    /// Verifies: REQ-SEC-18. Technique: partition. Oracle: specification.
    #[test]
    fn blanks_around_a_line_a_key_and_a_value_are_passed_over_as_glib_passes_them() {
        let file = read(" \t[G] \t\n \u{c}# c\n\tk \t=\u{c} v \n").expect("read");
        assert_eq!(file.lines()[1], Line::Comment(" c".to_owned()));
        assert_eq!(file.value("G", "k").map(Value::raw), Some("v "));
        // A vertical tab is no blank of GLib's.
        assert_eq!(read("\u{b}#\n"), Err(Error::Unreadable { line: 1 }));
    }

    /// Verifies: REQ-SEC-18. Technique: syntax. Oracle: specification.
    #[test]
    fn escapes_are_taken_out_and_an_escaped_separator_stays_in_its_element() {
        let file = read("[G]\nA=a\\sb\\nc\\td\\re\\\\f\nL=x\\;y;z;;\nW=x\\;y;z\n").expect("read");
        assert_eq!(
            file.string("G", "A"),
            Ok(Some("a b\nc\td\re\\f".to_owned()))
        );
        assert_eq!(
            file.list("G", "L"),
            Ok(vec!["x;y".to_owned(), "z".to_owned(), String::new()])
        );
        assert_eq!(
            file.list("G", "W"),
            Ok(vec!["x;y".to_owned(), "z".to_owned()])
        );
        assert_eq!(file.list("G", "none"), Ok(Vec::new()));
        assert_eq!(
            file.value("G", "W").map(Value::whole_list),
            Some(Ok("x\\;y;z".to_owned()))
        );
        assert_eq!(file.string("G", "L"), Err(Malformed::Escape(';')));
        let refused = read("[G]\nA=a\\q\nB=b\\\n").expect("read");
        assert_eq!(refused.string("G", "A"), Err(Malformed::Escape('q')));
        assert_eq!(refused.list("G", "B"), Err(Malformed::Trailing));
        assert_eq!(
            Malformed::Escape('q').to_string(),
            "the escape \\q is none of a key file's"
        );
    }

    /// Verifies: REQ-SEC-18. Technique: boundary (no digits, a sign alone,
    /// a blank and a note after the number, a letter after it, C's `int`
    /// at and past its ends, a vertical tab before it). Oracle:
    /// specification (GLib's `g_key_file_parse_value_as_integer` over
    /// `strtol`).
    #[test]
    fn an_integer_is_read_as_glib_reads_one_a_note_after_a_blank_passed_over() {
        let file = read(
            "[G]\na=152  # autogenerated value, please fix\nb=-2147483648\nc=2147483647\n\
             d=2147483648\ne=12a\nf=-\ng=\nh=\u{b}+7\ni=99999999999999999999\nj=7\u{b}\n",
        )
        .expect("read");
        let integer = |key| file.value("G", key).map(Value::integer);
        assert_eq!(integer("a"), Some(Ok(152)));
        assert_eq!(integer("b"), Some(Ok(i32::MIN)));
        assert_eq!(integer("c"), Some(Ok(i32::MAX)));
        assert_eq!(integer("h"), Some(Ok(7)));
        for key in ["d", "e", "f", "g", "i", "j"] {
            let raw = file.value("G", key).expect("there").raw().to_owned();
            assert_eq!(integer(key), Some(Err(Malformed::Integer(raw))), "{key}");
        }
        assert_eq!(
            Malformed::Integer("x".to_owned()).to_string(),
            "\"x\" is no integer"
        );
    }

    /// Verifies: REQ-SEC-18. Technique: partition (a key given once, twice,
    /// with a locale only, in another group, and not at all). Oracle:
    /// specification (the line of the value `value` gives, the last one).
    #[test]
    fn the_line_of_a_value_is_the_line_of_the_one_a_lookup_gives() {
        let file = read("# c\n[G]\nA=1\n\nA=2\nB[de]=3\n[H]\nA=4\n[G]\nC=5\n").expect("read");
        assert_eq!(file.line_of("G", "A"), Some(5));
        assert_eq!(file.line_of("H", "A"), Some(8));
        assert_eq!(file.line_of("G", "C"), Some(10));
        assert_eq!(file.line_of("G", "B"), None);
        assert_eq!(file.line_of("X", "A"), None);
    }

    /// Verifies: REQ-SEC-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_boolean_is_true_false_one_or_nought_as_glib_reads_it() {
        let file = read("[G]\na=true\nb=0 \nc=yes\n").expect("read");
        let boolean = |key| file.value("G", key).map(Value::boolean);
        assert_eq!(boolean("a"), Some(Ok(true)));
        assert_eq!(boolean("b"), Some(Ok(false)));
        assert_eq!(
            boolean("c"),
            Some(Err(Malformed::Boolean("yes".to_owned())))
        );
    }

    /// Verifies: REQ-SEC-19. Technique: partition. Oracle: relation.
    #[test]
    fn a_text_is_escaped_so_that_it_reads_back_as_itself() {
        let text = "  lead\ttab\nline\rreturn\\back;semi";
        let value = Value::from_string(text).expect("escaped");
        assert_eq!(value.raw(), "\\s lead\ttab\\nline\\rreturn\\\\back;semi");
        assert_eq!(value.string().as_deref(), Ok(text));
        assert_eq!(
            Value::from_string("\ta").map(|value| value.raw().to_owned()),
            Ok("\\ta".to_owned())
        );
        let list = Value::from_list(&[" a;b", "", "c"]).expect("escaped");
        assert_eq!(list.raw(), "\\sa\\;b;;c;");
        assert_eq!(
            list.list(),
            Ok(vec![" a;b".to_owned(), String::new(), "c".to_owned()])
        );
        assert_eq!(
            Value::from_list::<&str>(&[]).map(|value| value.raw().to_owned()),
            Ok(String::new())
        );
        let whole = Value::from_whole_list("sum;add\\;more;back\\").expect("escaped");
        assert_eq!(whole.raw(), "sum;add\\;more;back\\\\");
        assert_eq!(whole.whole_list().as_deref(), Ok("sum;add\\;more;back\\"));
        assert_eq!(
            Value::from_string("a\u{7}"),
            Err(Unwritable::Control('\u{7}'))
        );
    }

    /// Verifies: REQ-SEC-19. Technique: decision-table. Oracle: relation.
    #[test]
    fn a_line_is_added_only_where_it_reads_back_as_itself() {
        let mut file = KeyFile::default();
        let pair = |key, locale| Pair::new(key, locale, Value::default());
        assert_eq!(
            file.push(Line::Pair(pair("k", None).expect("a key"))),
            Err(Unwritable::Ungrouped)
        );
        assert_eq!(
            file.push(Line::Comment("a\nb".to_owned())),
            Err(Unwritable::Comment)
        );
        assert_eq!(
            file.push(Line::Group("a]".to_owned())),
            Err(Unwritable::GroupName("a]".to_owned()))
        );
        file.push(Line::Comment(" first".to_owned()))
            .expect("a comment");
        file.push(Line::Group("G".to_owned())).expect("a group");
        file.push(Line::Blank).expect("a blank line");
        let encoding = Pair::new(
            "Encoding",
            None,
            Value::from_string("Latin-1").expect("escaped"),
        )
        .expect("a key");
        assert_eq!(
            file.push(Line::Pair(encoding.clone())),
            Err(Unwritable::Encoding)
        );
        file.push(Line::Pair(pair("Name", Some("de")).expect("a key")))
            .expect("a key's line");
        file.push(Line::Group("H".to_owned())).expect("a group");
        file.push(Line::Pair(encoding))
            .expect("another group's encoding");
        assert_eq!(
            file.to_string(),
            "# first\n[G]\n\nName[de]=\n[H]\nEncoding=Latin-1\n"
        );
        assert_eq!(read(&file.to_string()), Ok(file.clone()));
        for refused in ["#k", " k", "k ", "[k", "k=", "a\rb", ""] {
            assert_eq!(
                pair(refused, None),
                Err(Unwritable::KeyName(refused.to_owned())),
                "{refused:?}"
            );
        }
        assert_eq!(
            pair("k", Some("d e")),
            Err(Unwritable::KeyName("k[d e]".to_owned()))
        );
        file.insert(4, pair("Name", None).expect("a key"))
            .expect("before its translation");
        assert_eq!(
            file.insert(0, pair("Name", None).expect("a key")),
            Err(Unwritable::Ungrouped)
        );
        let latin = Value::from_string("Latin-1").expect("escaped");
        assert_eq!(
            file.insert(3, Pair::new("Encoding", None, latin).expect("a key")),
            Err(Unwritable::Encoding)
        );
        assert_eq!(
            file.insert(9, pair("Name", None).expect("a key")),
            Err(Unwritable::Index(9))
        );
        assert_eq!(
            file.to_string(),
            "# first\n[G]\n\nName[de]=\nName=\n[H]\nEncoding=Latin-1\n"
        );
        let named = pair("Name", Some("sr@latin")).expect("a key");
        assert_eq!((named.key(), named.locale()), ("Name", Some("sr@latin")));
    }

    /// Verifies: REQ-SEC-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_locale_falls_back_as_the_specification_orders_it() {
        let file = read(
            "[G]\nName=C\nName[sr]=sr\nName[sr@latin]=sr latin\nName[sr_RS]=sr RS\n\
             Name[sr_RS@latin]=sr RS latin\n",
        )
        .expect("read");
        let name = |locale: &str| {
            let locale: Locale = locale.parse().expect("a locale");
            file.localised("G", "Name", &locale)
                .map(|value| value.raw().to_owned())
        };
        assert_eq!(name("sr_RS.UTF-8@latin").as_deref(), Some("sr RS latin"));
        assert_eq!(name("sr_RS").as_deref(), Some("sr RS"));
        assert_eq!(name("sr_ME@latin").as_deref(), Some("sr latin"));
        assert_eq!(name("sr_ME").as_deref(), Some("sr"));
        assert_eq!(name("sr@latin").as_deref(), Some("sr latin"));
        assert_eq!(name("sr@ijekavian").as_deref(), Some("sr"));
        assert_eq!(name("de_DE").as_deref(), Some("C"));
        assert_eq!(
            file.localised("G", "Comment", &"de".parse().expect("a locale")),
            None
        );
        for refused in ["", "_DE", "de_", "de.", "de@", "d e"] {
            assert_eq!(
                refused.parse::<Locale>(),
                Err(Malformed::Locale(refused.to_owned())),
                "{refused:?}"
            );
        }
    }
}
