// SPDX-License-Identifier: Apache-2.0

//! The file read as Git reads it: `config.c`'s parser, character by
//! character, and the assignment Git takes for a variable.

use std::iter::Peekable;
use std::str::Chars;

/// The longest text read, in bytes: a repository's configuration is a few
/// hundred, and a text past this is refused before it is read.
pub const MOST_BYTES: usize = 1 << 20;

/// A configuration file, read: every assignment it makes, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// The assignments, in the file's order.
    assignments: Vec<Assignment>,
}

/// One assignment of a variable, as Git reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The section, in lower case: empty for a variable before any section.
    pub section: String,
    /// The subsection, as Git keeps it: written in quotes, as written; in
    /// the deprecated `[section.subsection]`, in lower case.
    pub subsection: Option<String>,
    /// The variable's name, in lower case.
    pub key: String,
    /// The value, its quotes and escapes read; none where the variable
    /// stands alone, which Git reads as true.
    pub value: Option<String>,
    /// The line its name begins on, counted from 1.
    pub line: usize,
}

/// A text that is not Git's configuration: what Git refuses, at the line
/// Git names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {kind}")]
pub struct Error {
    /// The line, counted from 1, as Git's "bad config line" counts it.
    pub line: usize,
    /// What is wrong there.
    pub kind: Kind,
}

/// What a refused text holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Kind {
    /// It is longer than [`MOST_BYTES`].
    #[error(
        "the configuration goes on past {} bytes, more than a repository's configuration holds",
        MOST_BYTES
    )]
    Long,
    /// It holds a NUL character.
    #[error("a NUL character, which Git reads a value only up to")]
    Null,
    /// A section header Git does not read.
    #[error("a section header that is neither `[section]` nor `[section \"subsection\"]`")]
    Section,
    /// A line that begins with none of what a line may begin with.
    #[error("a line that is no section header, no variable and no comment")]
    Line,
    /// A variable's name followed by something else than `=` or the line's
    /// end.
    #[error("a variable's name followed by neither `=` nor the line's end")]
    Assignment,
    /// A value whose quotes are open at the line's end.
    #[error("a value whose quotes are not closed by the line's end")]
    Quote,
    /// An escape Git does not know.
    #[error("an escape other than `\\\\`, `\\\"`, `\\n`, `\\t` and `\\b`")]
    Escape,
}

impl Configuration {
    /// The configuration `text` holds, read as Git reads it.
    ///
    /// # Errors
    ///
    /// [`Error`]: a text longer than [`MOST_BYTES`], one holding a NUL
    /// character, and every text Git refuses, at the line Git names.
    pub fn read(text: &str) -> Result<Self, Error> {
        if text.len() > MOST_BYTES {
            return Err(Error {
                line: line_of(text.as_bytes(), MOST_BYTES),
                kind: Kind::Long,
            });
        }
        if let Some(at) = text.find('\0') {
            return Err(Error {
                line: line_of(text.as_bytes(), at),
                kind: Kind::Null,
            });
        }
        let mut source = Source {
            characters: text
                .strip_prefix('\u{feff}')
                .unwrap_or(text)
                .chars()
                .peekable(),
            line: 1,
            end: false,
        };
        let mut section: Option<String> = None;
        let mut assignments = Vec::new();
        let mut comment = false;
        loop {
            let character = source.next();
            if character == '\n' {
                if source.end {
                    return Ok(Self { assignments });
                }
                comment = false;
                continue;
            }
            if comment || space(character) {
                continue;
            }
            if matches!(character, '#' | ';') {
                comment = true;
                continue;
            }
            if character == '[' {
                section = Some(header(&mut source)?);
                continue;
            }
            if !character.is_ascii_alphabetic() {
                return Err(source.refused(Kind::Line));
            }
            assignments.push(assignment(&mut source, section.as_deref(), character)?);
        }
    }

    /// Every assignment, in the file's order.
    #[must_use]
    pub fn assignments(&self) -> &[Assignment] {
        &self.assignments
    }

    /// The assignment Git takes for `variable` -- `section.key` or
    /// `section.subsection.key`, split at the first and the last dot,
    /// section and key compared without case, the subsection exactly: the
    /// last of them in the file. None where none assigns it, or `variable`
    /// is no name Git looks up.
    #[must_use]
    pub fn last(&self, variable: &str) -> Option<&Assignment> {
        let (section, rest) = variable.split_once('.')?;
        let (subsection, key) = match rest.rsplit_once('.') {
            Some((subsection, key)) => (Some(subsection), key),
            None => (None, rest),
        };
        if section.is_empty() || !section.chars().all(key_character) || !name(key) {
            return None;
        }
        self.assignments.iter().rev().find(|assignment| {
            assignment.section.eq_ignore_ascii_case(section)
                && assignment.subsection.as_deref() == subsection
                && assignment.key.eq_ignore_ascii_case(key)
        })
    }
}

/// The line of the byte at `at` of `text`, counted from 1.
fn line_of(text: &[u8], at: usize) -> usize {
    // One line more than line feeds before it: the pieces between them.
    text[..at].split(|byte| *byte == b'\n').count()
}

/// Whether Git reads `character` as white space: its own `isspace`.
const fn space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

/// Whether `character` may stand in a section's or a variable's name.
const fn key_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '-'
}

/// Whether `text` is a variable's name: a letter, then letters, digits and
/// `-`.
fn name(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_alphabetic()) && text.chars().all(key_character)
}

/// The text, character by character, as Git's `get_next_char` gives it.
struct Source<'a> {
    /// What is left.
    characters: Peekable<Chars<'a>>,
    /// The line, as Git counts it: one more at every line feed, and at
    /// every read past the end.
    line: usize,
    /// Whether the text has ended.
    end: bool,
}

impl Source<'_> {
    /// The next character: a carriage return before a line feed read as
    /// the line feed, and the end of the text as a line feed.
    fn next(&mut self) -> char {
        let character = match self.characters.next() {
            Some('\r') if self.characters.next_if_eq(&'\n').is_some() => '\n',
            Some(character) => character,
            None => {
                self.end = true;
                self.line += 1;
                return '\n';
            }
        };
        if character == '\n' {
            self.line += 1;
        }
        character
    }

    /// `kind`, refused at the line Git names.
    fn refused(&self, kind: Kind) -> Error {
        Error {
            line: self.line,
            kind,
        }
    }

    /// `kind`, refused at the line before: where Git takes back the line
    /// feed it read.
    fn refused_before(&mut self, kind: Kind) -> Error {
        self.line -= 1;
        self.refused(kind)
    }
}

/// The section a header after its `[` names, as Git builds it -- its name
/// in lower case, a dot and a quoted subsection as written -- up to its
/// `]`: `get_base_var`.
fn header(source: &mut Source<'_>) -> Result<String, Error> {
    let mut name = String::new();
    loop {
        let character = source.next();
        if source.end {
            return Err(source.refused(Kind::Section));
        }
        if character == ']' {
            break;
        }
        if space(character) {
            subsection(source, &mut name, character)?;
            break;
        }
        if !key_character(character) && character != '.' {
            return Err(source.refused(Kind::Section));
        }
        name.push(character.to_ascii_lowercase());
    }
    if name.is_empty() {
        return Err(source.refused(Kind::Section));
    }
    Ok(name)
}

/// The quoted subsection after the white space `character` in a header,
/// added to `name` after a dot, and the `]` after it:
/// `get_extended_base_var`.
fn subsection(source: &mut Source<'_>, name: &mut String, character: char) -> Result<(), Error> {
    let mut character = character;
    while space(character) {
        if character == '\n' {
            return Err(source.refused_before(Kind::Section));
        }
        character = source.next();
    }
    if character != '"' {
        return Err(source.refused(Kind::Section));
    }
    name.push('.');
    loop {
        let mut character = source.next();
        if character == '"' {
            break;
        }
        if character == '\\' {
            character = source.next();
        }
        if character == '\n' {
            return Err(source.refused_before(Kind::Section));
        }
        name.push(character);
    }
    if source.next() != ']' {
        return Err(source.refused(Kind::Section));
    }
    Ok(())
}

/// The assignment whose name begins with `first`, in the section
/// `section` names as Git builds it: `get_value`.
fn assignment(
    source: &mut Source<'_>,
    section: Option<&str>,
    first: char,
) -> Result<Assignment, Error> {
    let line = source.line;
    let mut key = String::from(first.to_ascii_lowercase());
    let mut character = source.next();
    while key_character(character) {
        key.push(character.to_ascii_lowercase());
        character = source.next();
    }
    while matches!(character, ' ' | '\t') {
        character = source.next();
    }
    let value = match character {
        '\n' => None,
        '=' => Some(value(source)?),
        _ => return Err(source.refused(Kind::Assignment)),
    };
    // Git's name is the section's, a dot and the variable's; the section
    // is what stands before the first dot, the subsection what stands
    // between it and the variable.
    let (section, subsection) = match section.map(|section| (section, section.split_once('.'))) {
        None => (String::new(), None),
        Some((section, None)) => (section.to_owned(), None),
        Some((_, Some((section, subsection)))) => (section.to_owned(), Some(subsection.to_owned())),
    };
    Ok(Assignment {
        section,
        subsection,
        key,
        value,
        line,
    })
}

/// The value after an `=`, to its line's end: `parse_value`.
fn value(source: &mut Source<'_>) -> Result<String, Error> {
    let mut value = String::new();
    let (mut quoted, mut comment) = (false, false);
    // Where white space at the end begins, while it is all there is since:
    // Git's `trim_len`.
    let mut trailing: Option<usize> = None;
    loop {
        let character = source.next();
        if character == '\n' {
            if quoted {
                return Err(source.refused_before(Kind::Quote));
            }
            if let Some(length) = trailing {
                value.truncate(length);
            }
            return Ok(value);
        }
        if comment {
            continue;
        }
        if space(character) && !quoted {
            if !value.is_empty() {
                trailing.get_or_insert(value.len());
                value.push(character);
            }
            continue;
        }
        if !quoted && matches!(character, '#' | ';') {
            comment = true;
            continue;
        }
        trailing = None;
        match character {
            '\\' => match source.next() {
                '\n' => {}
                't' => value.push('\t'),
                'b' => value.push('\u{8}'),
                'n' => value.push('\n'),
                escaped @ ('\\' | '"') => value.push(escaped),
                _ => return Err(source.refused(Kind::Escape)),
            },
            '"' => quoted = !quoted,
            other => value.push(other),
        }
    }
}
