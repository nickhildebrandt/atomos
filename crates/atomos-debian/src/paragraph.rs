// SPDX-License-Identifier: Apache-2.0

//! A control file's paragraphs, as Debian Policy 5.1 defines them: the one
//! syntax of the archive's `Packages` and `Release` files, dpkg's `status`
//! and a package's `control`.
//!
//! - **A paragraph** is a run of lines that are not blank; paragraphs are
//!   apart by blank lines -- empty, or of spaces and tabs alone, which
//!   Policy lets a parser take for empty.
//! - **A field** starts a line: its name, a colon, its value. A name is
//!   printable ASCII but space and colon, and starts with neither `#` nor
//!   `-`; it is read whatever its case, and a paragraph holds it once.
//! - **A continuation line** starts with a space or a tab and belongs to
//!   the field above it. Whether it may be there is the field's: a simple
//!   field is one line, a folded field one logical line whose white space
//!   means nothing ([`Value::folded`]), a multiline field lines that each
//!   mean what they say ([`Value::lines`]).
//!
//! A line that is none of these is refused at its number, as dpkg
//! refuses it. Nothing is copied: a paragraph is slices of the text.

use std::borrow::Cow;
use std::fmt::Write as _;

atomos_error::error! {
    /// Why a text is not a control file's paragraphs.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line that starts neither with white space nor with a field.
        #[error("line {line}: neither a field nor a continuation line: there is no colon")]
        NoColon {
            /// The line, counted from one.
            line: usize,
        },
        /// A field whose name Policy does not allow.
        #[error("line {line}: {name:?} is not a field's name as Debian Policy 5.1 allows one")]
        Name {
            /// The line, counted from one.
            line: usize,
            /// The name, as written.
            name: String,
        },
        /// A continuation line with no field above it in its paragraph.
        #[error("line {line}: a continuation line that no field of its paragraph comes before")]
        Continuation {
            /// The line, counted from one.
            line: usize,
        },
        /// A field written a second time in one paragraph.
        #[error("line {line}: {name} a second time in one paragraph")]
        Repeated {
            /// The line, counted from one.
            line: usize,
            /// The field, as the second time writes it.
            name: String,
        },
    }
}

/// One paragraph: its fields, in the order they are written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paragraph<'a> {
    fields: Vec<(&'a str, Value<'a>)>,
    line: usize,
}

impl<'a> Paragraph<'a> {
    /// The field `name`, whatever the case either is written in; none
    /// where the paragraph does not have it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Value<'a>> {
        self.fields
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    }

    /// Every field, by its name as written, in the paragraph's order.
    pub fn fields(&self) -> impl Iterator<Item = (&'a str, Value<'a>)> + '_ {
        self.fields.iter().copied()
    }

    /// The line the paragraph starts on, counted from one: what a refusal
    /// of one of its fields names.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }
}

/// A field's value: its first line, and the continuation lines after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Value<'a> {
    first: &'a str,
    /// The continuation lines as written, each with the space or tab it
    /// starts with, apart by line feeds; empty where there are none.
    continued: &'a str,
}

impl<'a> Value<'a> {
    /// The first line, without the white space around it: what follows
    /// the colon.
    #[must_use]
    pub fn first(&self) -> &'a str {
        self.first
    }

    /// The value of a simple field: its one line. None where continuation
    /// lines follow it, which a simple field may not have.
    #[must_use]
    pub fn simple(&self) -> Option<&'a str> {
        self.continued.is_empty().then_some(self.first)
    }

    /// The continuation lines of a multiline field, each without the space
    /// or tab that makes it one: the white space after that is the line's.
    pub fn lines(&self) -> impl Iterator<Item = &'a str> + 'a {
        let continued = self.continued;
        continued
            .split('\n')
            .filter(move |_| !continued.is_empty())
            .map(|line| line.get(1..).unwrap_or_default())
    }

    /// The value of a folded field: one logical line, each run of white
    /// space -- a line break among it -- one space, none at either end.
    #[must_use]
    pub fn folded(&self) -> Cow<'a, str> {
        let plain =
            self.continued.is_empty() && !self.first.contains(['\t']) && !self.first.contains("  ");
        if plain {
            return Cow::Borrowed(self.first);
        }
        let words: Vec<&str> = self
            .first
            .split(BLANK)
            .chain(self.continued.split(['\n', ' ', '\t']))
            .filter(|word| !word.is_empty())
            .collect();
        Cow::Owned(words.join(" "))
    }
}

/// The white space of a control file's line: a space and a tab.
const BLANK: [char; 2] = [' ', '\t'];

/// Every paragraph of `text`, in order.
///
/// # Errors
///
/// [`Error`], at the first line that is no part of a paragraph.
pub fn read(text: &str) -> Result<Vec<Paragraph<'_>>, Error> {
    paragraphs(text).collect()
}

/// The paragraphs of `text` one after another, each read as it is reached:
/// the archive's index of a suite is tens of megabytes, which [`read`]
/// would hold as paragraphs whole. After a refusal, nothing more.
#[must_use]
pub fn paragraphs(text: &str) -> Paragraphs<'_> {
    Paragraphs {
        text,
        at: 0,
        line: 1,
    }
}

/// The paragraphs of a text, read one at a time ([`paragraphs`]).
#[derive(Debug, Clone)]
pub struct Paragraphs<'a> {
    text: &'a str,
    /// Where the next line starts.
    at: usize,
    /// Its number.
    line: usize,
}

impl<'a> Paragraphs<'a> {
    /// The next line and its number, moving past it; none at the end.
    fn next_line(&mut self) -> Option<(usize, usize, &'a str)> {
        let rest = self.text.get(self.at..).filter(|rest| !rest.is_empty())?;
        let length = rest.find('\n').unwrap_or(rest.len());
        let start = self.at;
        let number = self.line;
        self.at += (length + 1).min(rest.len());
        self.line += 1;
        Some((number, start, &rest[..length]))
    }

    /// The line after the blank ones before it, without moving past it.
    fn skip_blank(&mut self) {
        while let Some(rest) = self.text.get(self.at..).filter(|rest| !rest.is_empty()) {
            let line = rest.split('\n').next().unwrap_or_default();
            if !line.trim_matches(BLANK).is_empty() {
                return;
            }
            self.next_line();
        }
    }

    /// The next paragraph, which [`Iterator::next`] stops after a refusal.
    fn paragraph(&mut self) -> Option<Result<Paragraph<'a>, Error>> {
        self.skip_blank();
        let first = self.line;
        let mut fields: Vec<(&'a str, Value<'a>)> = Vec::new();
        // Where the continuation lines of the last field start.
        let mut continued_from = 0;
        while let Some((number, start, line)) = self.next_line() {
            if line.trim_matches(BLANK).is_empty() {
                break;
            }
            if line.starts_with(BLANK) {
                let Some((_, value)) = fields.last_mut() else {
                    return Some(Err(Error::Continuation { line: number }));
                };
                if value.continued.is_empty() {
                    continued_from = start;
                }
                value.continued = &self.text[continued_from..start + line.len()];
                continue;
            }
            let Some((name, first)) = line.split_once(':') else {
                return Some(Err(Error::NoColon { line: number }));
            };
            if !allowed(name) {
                return Some(Err(Error::Name {
                    line: number,
                    name: name.to_owned(),
                }));
            }
            if fields
                .iter()
                .any(|(field, _)| field.eq_ignore_ascii_case(name))
            {
                return Some(Err(Error::Repeated {
                    line: number,
                    name: name.to_owned(),
                }));
            }
            fields.push((
                name,
                Value {
                    first: first.trim_matches(BLANK),
                    continued: "",
                },
            ));
        }
        (!fields.is_empty()).then_some(Ok(Paragraph {
            fields,
            line: first,
        }))
    }
}

impl<'a> Iterator for Paragraphs<'a> {
    type Item = Result<Paragraph<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.paragraph();
        if matches!(next, Some(Err(_))) {
            self.at = self.text.len();
        }
        next
    }
}

/// Whether `name` is a field's name as Policy 5.1 allows one: printable
/// ASCII but space and colon, not starting with `#` or `-`.
fn allowed(name: &str) -> bool {
    !name.starts_with(['#', '-'])
        && !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
}

atomos_error::error! {
    /// Why a field could not be written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unwritable {
        /// A name Policy does not allow.
        #[error("{name:?} is not a field's name as Debian Policy 5.1 allows one")]
        Name {
            /// The name.
            name: String,
        },
        /// A field written a second time.
        #[error("{name} a second time in one paragraph")]
        Repeated {
            /// The name.
            name: String,
        },
        /// A value that would not read back as itself: a line break in it, or
        /// white space at either end, which a reader takes away.
        #[error("{name}: {value:?} does not read back as itself as a field's line")]
        Line {
            /// The field.
            name: String,
            /// The value.
            value: String,
        },
        /// A continuation line that is blank, which would end the paragraph,
        /// or holds a line break.
        #[error("{name}: {line:?} is no continuation line: blank, or more than one line")]
        Continuation {
            /// The field.
            name: String,
            /// The line.
            line: String,
        },
    }
}

/// A paragraph written a field at a time, each one held to read back as
/// itself.
#[derive(Debug, Default)]
pub struct Writer {
    text: String,
    names: Vec<String>,
}

impl Writer {
    /// A paragraph with no field yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A field of one line.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a name Policy does not allow or written already, or
    /// a value that would not read back as itself.
    pub fn simple(&mut self, name: &str, value: &str) -> Result<&mut Self, Unwritable> {
        self.multiline(name, value, &[])
    }

    /// A field of a first line and the continuation lines after it, each
    /// written after a space.
    ///
    /// # Errors
    ///
    /// As [`Writer::simple`], and a continuation line that is blank or
    /// holds a line break.
    pub fn multiline(
        &mut self,
        name: &str,
        first: &str,
        lines: &[&str],
    ) -> Result<&mut Self, Unwritable> {
        if !allowed(name) {
            return Err(Unwritable::Name {
                name: name.to_owned(),
            });
        }
        if self
            .names
            .iter()
            .any(|written| written.eq_ignore_ascii_case(name))
        {
            return Err(Unwritable::Repeated {
                name: name.to_owned(),
            });
        }
        if first.contains('\n') || first.trim_matches(BLANK) != first {
            return Err(Unwritable::Line {
                name: name.to_owned(),
                value: first.to_owned(),
            });
        }
        if let Some(line) = lines
            .iter()
            .find(|line| line.contains('\n') || line.trim_matches(BLANK).is_empty())
        {
            return Err(Unwritable::Continuation {
                name: name.to_owned(),
                line: (*line).to_owned(),
            });
        }
        self.names.push(name.to_owned());
        if first.is_empty() {
            let _ = writeln!(self.text, "{name}:");
        } else {
            let _ = writeln!(self.text, "{name}: {first}");
        }
        for line in lines {
            let _ = writeln!(self.text, " {line}");
        }
        Ok(self)
    }

    /// The paragraph, each field a line and its continuation lines.
    #[must_use]
    pub fn finished(self) -> String {
        self.text
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Unwritable, Value, Writer, read};

    // Technique: equivalence partitioning of Policy 5.1's line kinds;
    // oracle: the specification's own definitions.

    #[test]
    fn a_paragraph_s_fields_are_read_whatever_their_case() {
        let all = read("Package: curl\nversion:  8.14 \n").expect("a paragraph");
        assert_eq!(all.len(), 1);
        assert_eq!(
            all[0].get("Version").map(|value| value.first()),
            Some("8.14")
        );
        assert_eq!(
            all[0].get("PACKAGE").and_then(|value| value.simple()),
            Some("curl")
        );
        assert_eq!(all[0].get("Depends"), None);
        assert_eq!(all[0].line(), 1);
    }

    #[test]
    fn blank_lines_and_lines_of_white_space_part_paragraphs() {
        let all = read("\n\nA: 1\n \t\nB: 2\n\n\n").expect("two paragraphs");
        let starts: Vec<usize> = all.iter().map(super::Paragraph::line).collect();
        assert_eq!(starts, [3, 5]);
    }

    #[test]
    fn continuation_lines_belong_to_the_field_above_them() {
        let all = read("Description: one\n two\n .\n\tthree\nNext: x").expect("a paragraph");
        let description = all[0].get("description").expect("the field");
        assert_eq!(description.simple(), None);
        assert_eq!(
            description.lines().collect::<Vec<_>>(),
            ["two", ".", "three"]
        );
        assert_eq!(description.folded(), "one two . three");
        assert_eq!(all[0].get("Next").and_then(|next| next.simple()), Some("x"));
    }

    #[test]
    fn a_folded_value_is_one_line_with_one_space_between_words() {
        let value = |first, continued| Value { first, continued };
        assert_eq!(value("a, b", "").folded(), "a, b");
        assert_eq!(value("a,\tb", "").folded(), "a, b");
        assert_eq!(value("a,  b", "").folded(), "a, b");
        assert_eq!(value("a,", " b,\n\t c").folded(), "a, b, c");
        assert_eq!(value("", " a").folded(), "a");
        assert_eq!(value("", "").lines().count(), 0);
    }

    #[test]
    fn a_line_that_is_no_part_of_a_paragraph_is_refused_at_its_number() {
        for (text, refused) in [
            ("A: 1\nnothing\n", Error::NoColon { line: 2 }),
            (" orphan\n", Error::Continuation { line: 1 }),
            ("A: 1\n\n continued\n", Error::Continuation { line: 3 }),
            (
                "A: 1\na: 2\n",
                Error::Repeated {
                    line: 2,
                    name: "a".to_owned(),
                },
            ),
            (
                "#A: 1\n",
                Error::Name {
                    line: 1,
                    name: "#A".to_owned(),
                },
            ),
            (
                "-A: 1\n",
                Error::Name {
                    line: 1,
                    name: "-A".to_owned(),
                },
            ),
            (
                ": 1\n",
                Error::Name {
                    line: 1,
                    name: String::new(),
                },
            ),
            (
                "A B: 1\n",
                Error::Name {
                    line: 1,
                    name: "A B".to_owned(),
                },
            ),
            (
                "\u{e9}: 1\n",
                Error::Name {
                    line: 1,
                    name: "\u{e9}".to_owned(),
                },
            ),
        ] {
            assert_eq!(read(text), Err(refused), "{text:?}");
        }
    }

    #[test]
    fn nothing_is_read_after_a_refusal() {
        let mut paragraphs = super::paragraphs("A: 1\n\nnothing\n\nB: 2\n");
        assert!(matches!(paragraphs.next(), Some(Ok(_))));
        assert!(matches!(
            paragraphs.next(),
            Some(Err(Error::NoColon { line: 3 }))
        ));
        assert_eq!(paragraphs.next(), None);
    }

    #[test]
    fn an_empty_text_holds_no_paragraph() {
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(read("\n \n\t\n"), Ok(Vec::new()));
    }

    #[test]
    fn a_written_paragraph_reads_back_as_its_fields() {
        let mut writer = Writer::new();
        writer
            .simple("Package", "atomos-openzfs")
            .and_then(|writer| writer.multiline("Description", "ZFS", &["one", "."]))
            .and_then(|writer| writer.multiline("Conffiles", "", &["/etc/a 0"]))
            .expect("written");
        let text = writer.finished();
        assert_eq!(
            text,
            "Package: atomos-openzfs\nDescription: ZFS\n one\n .\nConffiles:\n /etc/a 0\n"
        );
        let all = read(&text).expect("it reads");
        let fields: Vec<(&str, &str, Vec<&str>)> = all[0]
            .fields()
            .map(|(name, value)| (name, value.first(), value.lines().collect()))
            .collect();
        assert_eq!(
            fields,
            [
                ("Package", "atomos-openzfs", vec![]),
                ("Description", "ZFS", vec!["one", "."]),
                ("Conffiles", "", vec!["/etc/a 0"]),
            ]
        );
    }

    #[test]
    fn a_field_that_would_not_read_back_is_not_written() {
        let refused = |result: Result<&mut Writer, Unwritable>| result.err();
        let mut writer = Writer::new();
        writer.simple("A", "1").expect("written");
        assert_eq!(
            refused(writer.simple("a", "2")),
            Some(Unwritable::Repeated {
                name: "a".to_owned()
            })
        );
        assert_eq!(
            refused(writer.simple("B:", "2")),
            Some(Unwritable::Name {
                name: "B:".to_owned()
            })
        );
        for value in ["two\nlines", " leading", "trailing\t"] {
            assert_eq!(
                refused(writer.simple("C", value)),
                Some(Unwritable::Line {
                    name: "C".to_owned(),
                    value: value.to_owned()
                })
            );
        }
        for line in ["", " \t", "a\nb"] {
            assert_eq!(
                refused(writer.multiline("D", "", &[line])),
                Some(Unwritable::Continuation {
                    name: "D".to_owned(),
                    line: line.to_owned()
                })
            );
        }
        assert_eq!(writer.finished(), "A: 1\n");
    }
}
