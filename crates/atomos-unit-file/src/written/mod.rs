// SPDX-License-Identifier: Apache-2.0

//! A unit file written: its typed form -- its sections in order, each
//! directive a name and a value, a comment or a blank line between them --
//! and the one rendering of it to text, which [`crate::UnitFile::read`]
//! reads back to the same assignments in the same sections. And how a
//! value says a word so that systemd reads back exactly that word:
//! systemd.syntax(7)'s quoting and the `%` of a specifier escaped, once,
//! for every writer of a unit.
//!
//! The text is fixed by the form: a section's header on its own line, a
//! blank line before every section but the first, each directive
//! `Name=value` on one line, a comment `# text`. So the same form gives the
//! same bytes (CONTRIBUTING §13), and a value or a comment that the text
//! could not carry as it is -- one that spans lines, one systemd would
//! strip or continue -- is refused ([`Unsayable`]), never written so that
//! systemd reads another.

use std::fmt::Write as _;

use crate::read::{BLANKS, LONGEST_LINE, header_safe};

/// A unit file, a drop-in or a manager's configuration to write: what comes
/// before its first section, and its sections, in order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Unit {
    /// Comments before the first section.
    opening: Vec<String>,
    /// The sections, in order.
    sections: Vec<Part>,
}

/// A section of a unit file to write: its name and its lines, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The name its header gives it.
    name: String,
    /// Its lines, in order.
    lines: Vec<Line>,
}

/// A line of a section to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A directive: its name and its value, as the value says it.
    Directive {
        /// The name.
        name: String,
        /// The value, as written ([`command_line`], [`quoted`], [`listed`],
        /// [`literal`] say a word in it).
        value: String,
    },
    /// A comment, written `# ` and its text, or `#` alone where it is
    /// empty.
    Comment(String),
    /// A blank line.
    Blank,
}

/// Why a unit's form cannot be written as text systemd reads back as it
/// is: the section's name, and what in it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("in [{section}], {what}")]
pub struct Unsayable {
    /// The section's name: empty before the first.
    pub section: String,
    /// What cannot be said.
    pub what: Unsaid,
}

/// What a unit's form holds that its text cannot carry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsaid {
    /// A section's name with a control character, a quote, a backslash, a
    /// `]` or a blank at an end, or a header past [`LONGEST_LINE`].
    #[error("the section's name {0:?} is no header systemd reads as it is")]
    Section(String),
    /// A directive's name that is empty, holds `=`, a line's end or a
    /// blank at an end, or begins as a header, a comment or with a byte
    /// order mark.
    #[error("the directive {0:?} is no name systemd reads as it is")]
    Name(String),
    /// A value that spans lines, has a blank at an end, ends in a
    /// backslash that continues it, or makes its line [`LONGEST_LINE`] long
    /// or longer.
    #[error("the value {value:?} of {name} is no value systemd reads as it is")]
    Value {
        /// The directive's name.
        name: String,
        /// The value.
        value: String,
    },
    /// A comment that spans lines or is [`LONGEST_LINE`] long or longer. One
    /// that ends in a backslash continues nothing: systemd drops a comment
    /// before it joins lines.
    #[error("the comment {0:?} is no line of its own")]
    Comment(String),
}

impl Unit {
    /// A unit with nothing in it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A comment before the first section, after those before it.
    pub fn opening(&mut self, comment: impl Into<String>) -> &mut Self {
        self.opening.push(comment.into());
        self
    }

    /// The section `part`, after the others.
    pub fn push(&mut self, part: Part) -> &mut Self {
        self.sections.push(part);
        self
    }

    /// Its sections, in order.
    #[must_use]
    pub fn sections(&self) -> &[Part] {
        &self.sections
    }

    /// Its text: the opening comments, then each section -- a blank line
    /// before every one but the first --, its header, then its lines.
    ///
    /// # Errors
    ///
    /// [`Unsayable`] for a name, a value or a comment the text cannot carry
    /// as it is.
    pub fn text(&self) -> Result<String, Unsayable> {
        let mut out = String::new();
        for comment in &self.opening {
            said_comment("", comment, &mut out)?;
        }
        for (index, part) in self.sections.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            part.said(&mut out)?;
        }
        Ok(out)
    }
}

impl Line {
    /// The directive `name`, said `value`.
    #[must_use]
    pub fn directive(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self::Directive {
            name: name.into(),
            value: value.into(),
        }
    }

    /// The line as a unit's text says it, without its line's end -- the one
    /// rendering of a line, the unit's own ([`Unit::text`]) and a claim's
    /// that compares one: `Name=value`, `# text` (`#` alone for an empty
    /// comment), nothing for a blank line. What it cannot carry is
    /// [`Unit::text`]'s to refuse.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Directive { name, value } => format!("{name}={value}"),
            Self::Comment(text) if text.is_empty() => "#".to_owned(),
            Self::Comment(text) => format!("# {text}"),
            Self::Blank => String::new(),
        }
    }
}

impl Part {
    /// A section `name` with no lines yet.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            lines: Vec::new(),
        }
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its lines, in order.
    #[must_use]
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// The directive `name`, said `value`, after its other lines.
    pub fn directive(&mut self, name: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.lines.push(Line::Directive {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// A comment, after its other lines.
    pub fn comment(&mut self, text: impl Into<String>) -> &mut Self {
        self.lines.push(Line::Comment(text.into()));
        self
    }

    /// The line `line`, after its other lines.
    pub fn line(&mut self, line: Line) -> &mut Self {
        self.lines.push(line);
        self
    }

    /// A blank line, after its other lines.
    pub fn blank(&mut self) -> &mut Self {
        self.lines.push(Line::Blank);
        self
    }

    /// Its header and its lines, said into `out`.
    fn said(&self, out: &mut String) -> Result<(), Unsayable> {
        let refused = |what| {
            Err(Unsayable {
                section: self.name.clone(),
                what,
            })
        };
        if !header_safe(&self.name)
            || self.name.contains(']')
            || !stripped(&self.name)
            || self.name.len() + 2 >= LONGEST_LINE
        {
            return refused(Unsaid::Section(self.name.clone()));
        }
        let _ = writeln!(out, "[{}]", self.name);
        for line in &self.lines {
            match line {
                Line::Directive { name, value } => {
                    if let Some(unsaid) = unsayable(name, value) {
                        return refused(unsaid);
                    }
                    let _ = writeln!(out, "{}", line.text());
                }
                Line::Comment(text) => said_comment(&self.name, text, out)?,
                Line::Blank => out.push('\n'),
            }
        }
        Ok(())
    }
}

/// What of the directive `name`, said `value`, a unit's text cannot carry
/// so that systemd reads it back as it is, if anything: the one check every
/// directive written passes ([`Unit::text`]), and what a typed unit's
/// realiser holds a declared value to before it is rendered. A name that
/// is empty, holds `=`, a line's end or a blank at an end, or begins as a
/// header, a comment or with a byte order mark; a value that spans lines,
/// has a blank at an end, ends in a backslash that continues it, or makes
/// its line [`LONGEST_LINE`] long or longer.
#[must_use]
pub fn unsayable(name: &str, value: &str) -> Option<Unsaid> {
    if name.is_empty()
        || name.contains('=')
        || !one_line(name)
        || !stripped(name)
        || name.starts_with(['[', '#', ';', '\u{feff}'])
    {
        return Some(Unsaid::Name(name.to_owned()));
    }
    if !one_line(value)
        || !stripped(value)
        || continues(value)
        || name.len() + 1 + value.len() >= LONGEST_LINE
    {
        return Some(Unsaid::Value {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    None
}

/// The comment `text`, of the section `section`, said into `out`.
fn said_comment(section: &str, text: &str, out: &mut String) -> Result<(), Unsayable> {
    if !one_line(text) || text.len() + 2 >= LONGEST_LINE {
        return Err(Unsayable {
            section: section.to_owned(),
            what: Unsaid::Comment(text.to_owned()),
        });
    }
    let _ = writeln!(out, "{}", Line::Comment(text.to_owned()).text());
    Ok(())
}

/// Whether `text` is on one line as systemd ends lines: no line feed,
/// carriage return or NUL.
fn one_line(text: &str) -> bool {
    !text.contains(['\n', '\r', '\0'])
}

/// Whether `text` has no blank at either end, which systemd would strip.
fn stripped(text: &str) -> bool {
    text.trim_matches(BLANKS) == text
}

/// Whether `text` ends in a backslash not itself escaped, which continues
/// its line in the next.
fn continues(text: &str) -> bool {
    (text.len() - text.trim_end_matches('\\').len()) % 2 == 1
}

/// A command as systemd reads it back ([`crate::command::word`]): the same
/// words, in the same order.
#[must_use]
pub fn command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|part| command_word(part))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One word of a command line, escaped so that systemd hands the program
/// exactly this word.
///
/// systemd does five things to a command line that a list of words does not
/// want: it splits it on whitespace, takes quotes away, resolves C escapes,
/// replaces `%` specifiers when it loads the unit and `$` variables when it
/// starts it, and reads a `;` on its own as the end of one command and the
/// start of the next. Each of them is undone here, and nothing else is
/// changed, so a word nobody would have to escape is written as it is.
fn command_word(text: &str) -> String {
    if text == ";" {
        return "\\;".to_owned();
    }
    quoted(text, true)
}

/// A word as systemd reads one that it unquotes and resolves C escapes in: a
/// command's, and an `Environment=` assignment.
///
/// Quoted when it holds a space or is empty, with every quote, backslash and
/// control character escaped and `%` doubled. `$` is doubled only where
/// systemd expands variables, which is a command line and not an assignment.
#[must_use]
pub fn quoted(text: &str, expanded: bool) -> String {
    let quoted = text.is_empty() || text.contains(' ');
    let mut out = String::with_capacity(text.len() + 2);
    if quoted {
        out.push('"');
    }
    for c in text.chars() {
        match c {
            '\\' | '"' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            '%' => out.push_str("%%"),
            '$' if expanded => out.push_str("$$"),
            // A line break would end the directive; any control character is
            // written as the escape systemd resolves back into it. `\x` names
            // a byte, so the ones beyond ASCII are named as characters.
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    if quoted {
        out.push('"');
    }
    out
}

/// Paths, or the names of directories, as `ReadWritePaths=` and
/// `StateDirectory=` and its siblings read them.
///
/// Each is unquoted, and a backslash takes the meaning away from the
/// character after it, so a quote, a backslash or a colon -- which separates a
/// directory from its link -- is escaped. Quoted whenever it holds a space or
/// anything escaped: a directory's name is read a second time, and there an
/// escaped single quote is refused unless it was inside double ones. Neither
/// resolves C escapes the way a command does, so a control character cannot be
/// written at all: its writer refuses it before.
#[must_use]
pub fn listed(paths: &[String]) -> String {
    let mut out = String::new();
    for (n, path) in paths.iter().enumerate() {
        if n > 0 {
            out.push(' ');
        }
        let quoted = path.contains([' ', '\\', '"', '\'', ':']);
        if quoted {
            out.push('"');
        }
        for c in path.chars() {
            match c {
                '\\' | '"' | '\'' | ':' => {
                    out.push('\\');
                    out.push(c);
                }
                '%' => out.push_str("%%"),
                c => out.push(c),
            }
        }
        if quoted {
            out.push('"');
        }
    }
    out
}

/// A value systemd reads as it stands but for its specifiers, as a
/// condition's or a path's: a `%` it holds doubled, so that systemd reads it
/// as it is and no specifier.
#[must_use]
pub fn literal(value: &str) -> String {
    value.replace('%', "%%")
}

#[cfg(test)]
mod tests;
