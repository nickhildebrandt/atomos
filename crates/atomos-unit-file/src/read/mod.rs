// SPDX-License-Identifier: Apache-2.0

//! A unit file read as systemd's parser reads it (`config_parse` and
//! `parse_line` of systemd 257, systemd.syntax(7)): its lines ended as
//! `read_line_full` ends them, a comment dropped wherever it stands, a
//! continued line joined, and each whole line a section's header, an
//! assignment, or a line systemd warns of and passes over -- or the unit
//! refused, where systemd loads none of it.
//!
//! What systemd 257 does, as measured on Debian 13's (`systemd --test`,
//! 2026-12-28, the oracle `systemd_reads_each_line_as_the_reader_does`):
//!
//! - A line ends at a line feed, a carriage return or a NUL; `\r\n`,
//!   `\n\r`, `\n\0` and `\r\n\0` are one end each.
//! - A line of a mebibyte or more (`LONG_LINE_MAX`) is refused, a comment
//!   too; so is a continued line that grows past it.
//! - A line whose first character past its blanks is `#` or `;` is a
//!   comment, inside a continued line too, where it neither ends nor
//!   continues it: `# a \` continues nothing.
//! - The first line besides a comment that begins with a byte order mark
//!   is read without it, the first line of the file or a later one; a
//!   later mark is the line's own. A comment behind a mark is none: the
//!   mark is taken off after comments are known.
//! - A line that ends in a backslash not itself escaped -- an odd run of
//!   them, with nothing after it, a blank either -- goes on in the next,
//!   the backslash a blank and the next line appended as written, its
//!   indentation kept: `Description=a\` and `   b` are `a    b`.
//! - A whole line is stripped of blanks at both ends; an empty one says
//!   nothing.
//! - `[` opens a section's header, which must end the line in `]`; its name
//!   is what lies between, blanks kept (`[ Unit ]` is the section
//!   ` Unit `, which systemd does not know). A header that does not end in
//!   `]`, or whose name holds a control character, a quote or a backslash,
//!   is refused.
//! - Before any header, a line is passed over ("Assignment outside of
//!   section"), `.include` too, which systemd 257 no longer knows; a line
//!   without `=` is passed over, and one with nothing before its `=`.
//! - A key and its value are each stripped of blanks: `Key = a  b ` is
//!   `Key` and `a  b`; an empty value is kept, which empties a list.
//!
//! A refusal ends the reading. Of a unit's own file systemd then loads
//! nothing ([`UnitFile::read`]); of a drop-in or a manager's configuration
//! it keeps what came before the refusal and reads the next file
//! ([`statements`]).

use atomos_text_location::{Lines, Location};

/// `LONG_LINE_MAX`, a mebibyte: a line of the file is refused at this
/// length, a continued line past it.
pub const LONGEST_LINE: usize = 1024 * 1024;

/// The blanks systemd strips a line, a key and a value of, and parts a
/// command's words at (`WHITESPACE`).
pub const BLANKS: [char; 4] = [' ', '\t', '\n', '\r'];

/// A unit file, a drop-in or a manager's configuration, as systemd reads
/// it: its sections in order, each with its assignments, and every line
/// systemd passes over with a warning.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnitFile {
    /// Its sections, in order; a name may come twice, and the assignments
    /// of both count, in order.
    sections: Vec<Section>,
    /// The lines systemd warns of and passes over, in order.
    passed_over: Vec<PassedOver>,
}

/// A section of a unit file: its name and its assignments, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Its name, between its header's brackets, as written.
    pub name: String,
    /// Where its header's `[` is.
    pub at: Location,
    /// Its assignments, in order.
    pub assignments: Vec<Assignment>,
}

/// An assignment of a section: its key, its value -- each stripped of
/// blanks, the value's continuations joined -- and where its key begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The key, as written.
    pub key: String,
    /// The value, as written: quoting, escapes and specifiers are the
    /// key's own, read by its caller ([`crate::command`] for a command
    /// line's).
    pub value: String,
    /// Where its key's first character is.
    pub at: Location,
}

/// A line systemd warns of and passes over, and where it begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassedOver {
    /// Where the line's first character past its blanks is.
    pub at: Location,
    /// Why systemd passes over it.
    pub why: Passing,
}

/// Why systemd passes over a line, in its own warning's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Passing {
    /// A line before the first section's header.
    #[error("an assignment outside of any section")]
    Outside,
    /// A line in a section with no `=`.
    #[error("a line without `=`")]
    Unassigned,
    /// A line in a section that begins with its `=`.
    #[error("no key before `=`")]
    Keyless,
}

/// Why a unit file is refused: what systemd refuses to load, and where.
/// Said as a compiler says a fault, `3:1: ...`; a caller that knows the
/// file names it before (C-REFUSALS-1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}:{}: {why}", at.line(), at.column())]
pub struct Refused {
    /// Where: the header's `[`, the long line's first character.
    pub at: Location,
    /// What systemd refuses there.
    pub why: Refusal,
}

/// What systemd refuses to load a unit file for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A section's header that does not end its line in `]`.
    #[error("the section header {header:?} does not end in `]`")]
    Header {
        /// The line, as stripped.
        header: String,
    },
    /// A section's header whose name holds a control character, a quote or
    /// a backslash (systemd's `string_is_safe`).
    #[error("the section header {header:?} holds a control character, a quote or a backslash")]
    Characters {
        /// The line, as stripped.
        header: String,
    },
    /// A line of [`LONGEST_LINE`] bytes or more, or a continued line that
    /// grows past it.
    #[error("a line of {bytes} bytes, past systemd's {LONGEST_LINE}")]
    Long {
        /// Its length, its continuations joined.
        bytes: usize,
    },
}

/// One whole line of a unit file, as systemd's parser takes it: a section's
/// header, an assignment, a line passed over, or a refusal -- in order,
/// each where it begins ([`statements`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// A section's header: the name between its brackets.
    Header {
        /// The name.
        name: String,
        /// Where its `[` is.
        at: Location,
    },
    /// An assignment of the section the last header opened.
    Assigned(Assignment),
    /// A line systemd passes over.
    PassedOver(PassedOver),
    /// What systemd refuses the file for.
    Refused(Refused),
}

impl UnitFile {
    /// The unit file `text`, as systemd reads it.
    ///
    /// # Errors
    ///
    /// [`Refused`] for what systemd loads no unit with: a section's header
    /// that does not end in `]` or whose name holds a character systemd
    /// refuses there, a line past [`LONGEST_LINE`] -- the first one, where
    /// it is. A drop-in's or a manager's configuration's lines before it
    /// count all the same: [`statements`] gives them.
    pub fn read(text: &str) -> Result<Self, Refused> {
        let mut file = Self::default();
        for statement in statements(text) {
            match statement {
                Statement::Header { name, at } => file.sections.push(Section {
                    name,
                    at,
                    assignments: Vec::new(),
                }),
                // An assignment is one only after a header ([`statements`]):
                // the last section's.
                Statement::Assigned(assignment) => file
                    .sections
                    .last_mut()
                    .map_or((), |section| section.assignments.push(assignment)),
                Statement::PassedOver(line) => file.passed_over.push(line),
                Statement::Refused(refused) => return Err(refused),
            }
        }
        Ok(file)
    }

    /// Its sections, in order.
    #[must_use]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// The lines systemd warns of and passes over, in order.
    #[must_use]
    pub fn passed_over(&self) -> &[PassedOver] {
        &self.passed_over
    }

    /// Every assignment of the sections named `section`, in order -- an
    /// empty value too, which takes back what a list held before it.
    pub fn assigned<'a>(&'a self, section: &'a str) -> impl Iterator<Item = &'a Assignment> {
        self.sections
            .iter()
            .filter(move |own| own.name == section)
            .flat_map(|own| own.assignments.iter())
    }

    /// The value of the last assignment of `key` in the sections named
    /// `section`: none where nothing assigns it.
    #[must_use]
    pub fn last<'a>(&'a self, section: &str, key: &str) -> Option<&'a str> {
        self.sections
            .iter()
            .filter(|own| own.name == section)
            .flat_map(|own| own.assignments.iter())
            .rfind(|assignment| assignment.key == key)
            .map(|assignment| assignment.value.as_str())
    }
}

/// Each whole line of the unit file `text` as systemd's parser takes it,
/// in order; after a refusal, none. The statements before a refusal are
/// what systemd applies of a drop-in or a manager's configuration.
#[must_use]
pub fn statements(text: &str) -> Vec<Statement> {
    let places = Lines::of(text);
    let mut out = Vec::new();
    let mut in_section = false;
    for whole in joined(text) {
        let whole = match whole {
            Ok(whole) => whole,
            Err(Long { offset, bytes }) => {
                out.push(Statement::Refused(Refused {
                    at: places.location(offset),
                    why: Refusal::Long { bytes },
                }));
                return out;
            }
        };
        let statement = statement(&whole, &places, in_section);
        match &statement {
            Some(Statement::Header { .. }) => in_section = true,
            Some(Statement::Refused(_)) => {
                out.extend(statement);
                return out;
            }
            _ => {}
        }
        out.extend(statement);
    }
    out
}

/// One line of a file as systemd joins them: its text, and for each byte
/// of it the byte of the file it stands for -- a continuation's blank, the
/// backslash it was.
struct Whole {
    /// The text, continuations joined.
    text: String,
    /// The file's offset of each of its runs: from a byte of the text on,
    /// the file's bytes from this offset on.
    runs: Vec<(usize, usize)>,
}

impl Whole {
    /// The file's offset of the text's byte `at`.
    fn offset(&self, at: usize) -> usize {
        let index = self.runs.partition_point(|(start, _)| *start <= at);
        self.runs
            .get(index.saturating_sub(1))
            .map_or(at, |(start, file)| file + (at - start))
    }
}

/// The lines of `text` as systemd's `read_line_full` ends them, each with
/// its offset: at a run of a line feed, a carriage return and a NUL, each
/// at most once and a NUL last -- `\n\r`, `\r\n`, `\n\0` and `\r\n\0` are
/// one end each, `\n\n` two.
fn ended(text: &str) -> Vec<(usize, &str)> {
    let mut lines = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let end = rest.find(['\n', '\r', '\0']).unwrap_or(rest.len());
        lines.push((at, &rest[..end]));
        let mut seen: Vec<char> = Vec::new();
        let ending = rest[end..]
            .chars()
            .take_while(|character| {
                let ends = matches!(character, '\n' | '\r' | '\0')
                    && !seen.contains(character)
                    && !seen.contains(&'\0');
                seen.push(*character);
                ends
            })
            .count();
        at += end + ending;
    }
    lines
}

/// The lines of `text` as systemd's `read_line_full` ends them, at a run
/// of a line feed, a carriage return and a NUL, each at most once and a NUL
/// last: a unit file's, udev's rules', which udev reads with the same
/// function, and a `tmpfiles.d` file's (`atomos_engine::tmpfiles`), as
/// systemd's do.
#[must_use]
pub fn lines(text: &str) -> Vec<&str> {
    ended(text).into_iter().map(|(_, line)| line).collect()
}

/// A line systemd reads no further than: where it begins in the file, and
/// its length, its continuations joined.
struct Long {
    /// The file's offset of the line's first byte.
    offset: usize,
    /// Its length.
    bytes: usize,
}

/// The whole lines of `text`, as systemd's `config_parse` joins them: a
/// line of [`LONGEST_LINE`] or more refused, a comment dropped wherever it
/// stands, the first byte order mark that begins a line besides a comment
/// taken off, and a line that ends in a backslash not itself escaped
/// continued in the next, the backslash a blank; after a line too long,
/// none.
fn joined(text: &str) -> Vec<Result<Whole, Long>> {
    let mut wholes = Vec::new();
    let mut continued: Option<Whole> = None;
    let mut marked = false;
    for (mut offset, mut line) in ended(text) {
        if line.len() >= LONGEST_LINE {
            wholes.push(Err(Long {
                offset,
                bytes: line.len(),
            }));
            return wholes;
        }
        if line.trim_start_matches(BLANKS).starts_with(['#', ';']) {
            continue;
        }
        if !marked && let Some(unmarked) = line.strip_prefix('\u{feff}') {
            marked = true;
            offset += '\u{feff}'.len_utf8();
            line = unmarked;
        }
        let mut whole = continued.take().unwrap_or(Whole {
            text: String::new(),
            runs: Vec::new(),
        });
        if whole.text.len() + line.len() > LONGEST_LINE {
            wholes.push(Err(Long {
                offset,
                bytes: whole.text.len() + line.len(),
            }));
            return wholes;
        }
        whole.runs.push((whole.text.len(), offset));
        whole.text.push_str(line);
        let backslashes = whole.text.len() - whole.text.trim_end_matches('\\').len();
        if backslashes % 2 == 1 {
            // The backslash is one byte: a blank stands in it.
            whole.text.pop();
            whole.text.push(' ');
            continued = Some(whole);
            continue;
        }
        wholes.push(Ok(whole));
    }
    wholes.extend(continued.map(Ok));
    wholes
}

/// Whether systemd takes `name` for a section's name (`string_is_safe`):
/// no control character, no quote, no backslash.
pub(crate) fn header_safe(name: &str) -> bool {
    !name.contains(|character: char| {
        character.is_ascii_control() || matches!(character, '"' | '\'' | '\\')
    })
}

/// The specifiers systemd replaces in a unit's value as it loads the unit,
/// each the character after its `%` (systemd.unit(5), "Specifiers": the
/// unit's names, its directories, its user's, the machine's and the
/// system's), `%` itself among them for a percent sign. The three the
/// manual calls deprecated (`%c`, `%r`, `%R`) and those it names for newer
/// versions than the image's are not taken: a value is never written to say
/// what systemd may stop reading or does not read yet.
pub const SPECIFIERS: &str = "aAbBCdEfgGhHiIjJlLmMnNopPsStTuUvVwWyY%";

/// The first specifier of `value` systemd would not read as one it knows
/// ([`SPECIFIERS`]), as written -- a `%` and the character after it, or a
/// `%` at the end alone --; none where every `%` begins one, `%%` a percent
/// sign. systemd refuses to load a value whose specifier it cannot resolve,
/// so that a unit saying one would run without the directive.
#[must_use]
pub fn unknown_specifier(value: &str) -> Option<String> {
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            continue;
        }
        match characters.next() {
            Some(specifier) if SPECIFIERS.contains(specifier) => {}
            Some(other) => return Some(format!("%{other}")),
            None => return Some("%".to_owned()),
        }
    }
    None
}

/// What systemd's `parse_line` takes the whole line `whole` for, a section
/// opened before it or not; none for a line that says nothing.
fn statement(whole: &Whole, places: &Lines<'_>, in_section: bool) -> Option<Statement> {
    let start = whole.text.len() - whole.text.trim_start_matches(BLANKS).len();
    let line = whole.text.trim_matches(BLANKS);
    let at = places.location(whole.offset(start));
    // No whole line begins with `#` or `;`: a line that does is a comment,
    // dropped before lines are joined ([`joined`]).
    if line.is_empty() {
        return None;
    }
    if let Some(header) = line.strip_prefix('[') {
        let header_line = line.to_owned();
        return Some(match header.strip_suffix(']') {
            Some(name) if header_safe(name) => Statement::Header {
                name: name.to_owned(),
                at,
            },
            Some(_) => Statement::Refused(Refused {
                at,
                why: Refusal::Characters {
                    header: header_line,
                },
            }),
            None => Statement::Refused(Refused {
                at,
                why: Refusal::Header {
                    header: header_line,
                },
            }),
        });
    }
    let passed = |why| Some(Statement::PassedOver(PassedOver { at, why }));
    if !in_section {
        return passed(Passing::Outside);
    }
    match line.split_once('=') {
        None => passed(Passing::Unassigned),
        Some(("", _)) => passed(Passing::Keyless),
        Some((key, value)) => Some(Statement::Assigned(Assignment {
            key: key.trim_matches(BLANKS).to_owned(),
            value: value.trim_matches(BLANKS).to_owned(),
            at,
        })),
    }
}

#[cfg(test)]
mod tests;
