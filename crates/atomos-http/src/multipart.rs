// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `multipart/form-data` (RFC 7578, on RFC 2046 section 5.1) read over a
//! stream, without input or output: a [`Reader`] takes the bytes of a body
//! as its driver receives them and says what it found -- a part's head, a
//! run of the part's content, the closing delimiter -- and how many bytes it
//! took, so that a body is never held whole: what it leaves untaken is at
//! most a part's head that has not ended, or the few bytes at the end of
//! its input that may begin a delimiter. A part's content is named where it
//! lies in the input, never copied.
//!
//! The reading is strict, so that the parts it hands its caller are the
//! parts every server reads from the same bytes: a web guard that reads a
//! body otherwise than the application behind it is how an attack passes
//! it (WAFFLED, ACSAC 2025: twelve classes of multipart bodies read
//! differently by guards and by the frameworks behind them). What readers
//! in use read differently is refused ([`Error`], each at its byte):
//! - the body's own content type with a parameter other than `boundary`
//!   and `charset`, a boundary given twice, or one that is not one to 70
//!   of RFC 2046's characters without a space ([`Undeclared`]);
//! - anything before the first delimiter (a preamble), white space or
//!   anything else after a delimiter (transport padding), anything after
//!   the closing delimiter and its line's end (an epilogue), and a body
//!   that ends without its closing delimiter;
//! - the boundary, after its two dashes, anywhere in a part's head or
//!   content but as its delimiter after a carriage return and a line feed;
//! - a part's head that does not read as HTTP's fields are read
//!   ([`crate::Error`]): a line feed or a carriage return alone, a field
//!   folded over lines, white space before a colon, a control character;
//! - a part without exactly one `Content-Disposition: form-data` with a
//!   `name`, a name or file name given twice, `name*` or `filename*` (RFC
//!   7578 section 4.2), a parameter other than `name` and `filename`, an
//!   escape in a quoted string (`\"`) or the HTML Standard's escape of a
//!   quote or a line's end (`%22`, `%0D`, `%0A`) in a name or a file name,
//!   which some readers keep and others take away, and a name or a file
//!   name that begins with `'`, which PHP reads as a quote;
//! - a part's `Content-Type` given twice, of a `multipart` type (nested
//!   parts, which RFC 7578 section 4.3 no longer sends), or with a
//!   `charset` other than UTF-8 or US-ASCII, and a `_charset_` field
//!   naming another (section 4.6): what a backend decodes otherwise than
//!   the inspection read (a `_charset_` of UTF-8, which browsers fill a
//!   hidden field with and every backend decodes alike, is read);
//! - an empty parameter (`;;`, or a `;` last) in the body's content type
//!   or a part's `Content-Disposition`, which Go's reader refuses and the
//!   others pass over;
//! - `Content-Transfer-Encoding` (section 4.7) and every field of a part's
//!   head but `Content-Disposition` and `Content-Type`;
//! - a file name with a path's separator, `.` or `..`, a trailing space or
//!   dot, or a colon (an NTFS stream, `a.php:.jpg`, `::$DATA`), each read
//!   by some servers as another file than the name says; `filename=""`, as
//!   a browser sends an empty file input, only with no content;
//! - a zero byte in a field's value, at which a reader in C ends it, and a
//!   value that is not UTF-8.
//!
//! The parts, the head's lines, fields and bytes, a name's bytes and each
//! part's content, a field's and a file's apart, are bounded by the
//! caller's [`Limits`], each a refusal of its own past it.
//!
//! Said, not refused, as forms use it everywhere: PHP rewrites a `.`, a
//! space and a lone `[` of a name as `_` (its arrays' syntax), so that
//! `a.b` reaches a PHP application as `a_b`. A rule keyed on a name, before
//! an application in PHP, holds the rewritten name too.

use std::ops::Range;

use memchr::memmem::{self, Finder};

use crate::grammar::Lines;
use crate::parameter::{parameters_from, token_end};
use crate::{Fields, MediaType, Unreadable};

/// The most bytes a boundary holds (RFC 2046 section 5.1.1).
const BOUNDARY_MOST: usize = 70;

/// The most bytes of a `_charset_` field's value held to judge it.
const CHARSET_MOST: usize = 16;

/// How much of a body a reader takes before it refuses: the caller's
/// values, none taken for granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most parts.
    pub parts: usize,
    /// Each part's head: its lines, its fields and its bytes.
    pub head: crate::Limits,
    /// The most bytes of a part's name, and of a file's name.
    pub name: usize,
    /// The most bytes of a part that is a field's value.
    pub value: u64,
    /// The most bytes of a part that is a file.
    pub file: u64,
}

/// A body's boundary, read from its `Content-Type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boundary {
    /// The boundary after its two dashes, as a delimiter begins.
    dashed: Box<[u8]>,
}

impl Boundary {
    /// The boundary the content type `text` declares: `multipart/form-data`
    /// with a `boundary` and, if any, a `charset` of UTF-8 or US-ASCII.
    ///
    /// # Errors
    ///
    /// [`Undeclared`]: the content type does not read, is another, carries
    /// another parameter or another charset, or no boundary that reads.
    pub fn read(text: &str) -> Result<Self, Undeclared> {
        if text.contains('\\') {
            return Err(Undeclared::Escaped);
        }
        let media_type = MediaType::read(text).map_err(Undeclared::Type)?;
        if !media_type.is("multipart", "form-data") {
            return Err(Undeclared::Form);
        }
        if empty_parameter(text) {
            return Err(Undeclared::Empty);
        }
        let mut boundary = None;
        for parameter in media_type.parameters() {
            if parameter.name.eq_ignore_ascii_case("boundary") {
                boundary = Some(parameter.value.as_str());
            } else if parameter.name.eq_ignore_ascii_case("charset") {
                if !plain_charset(&parameter.value) {
                    return Err(Undeclared::Charset);
                }
            } else {
                return Err(Undeclared::Parameter {
                    name: parameter.name.clone(),
                });
            }
        }
        let boundary = boundary
            .filter(|boundary| {
                (1..=BOUNDARY_MOST).contains(&boundary.len())
                    && boundary.bytes().all(boundary_character)
            })
            .ok_or(Undeclared::Boundary)?;
        let mut dashed = Vec::with_capacity(boundary.len() + 2);
        dashed.extend_from_slice(b"--");
        dashed.extend_from_slice(boundary.as_bytes());
        Ok(Self {
            dashed: dashed.into_boxed_slice(),
        })
    }
}

atomos_error::error! {
    /// Why a body's content type declares no boundary a reader takes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Undeclared {
        /// A content type that does not read as a media type.
        #[error("the content type does not read as a media type")]
        Type(#[source] Unreadable),
        /// A content type other than `multipart/form-data`.
        #[error("the content type is not multipart/form-data")]
        Form,
        /// A parameter other than `boundary` and `charset`.
        #[error("the content type carries the parameter {name}, which multipart/form-data does not")]
        Parameter {
            /// The parameter's name, as it was given.
            name: String,
        },
        /// A `charset` other than UTF-8 or US-ASCII.
        #[error("the content type names a charset other than UTF-8 or US-ASCII")]
        Charset,
        /// No boundary, or one that is not one to 70 of RFC 2046's
        /// characters without a space.
        #[error(
            "the content type declares no boundary of one to 70 of RFC 2046's characters without a space (section 5.1.1)"
        )]
        Boundary,
        /// An escape in a quoted string, which some readers keep.
        #[error("the content type holds an escape, which some readers keep and others take away")]
        Escaped,
        /// An empty parameter (`;;`, or a `;` last), which Go's reader refuses
        /// and the others pass over.
        #[error(
            "the content type holds an empty parameter, which some readers refuse and others pass over"
        )]
        Empty,
    }
}

/// A part's head, read: the name of the field it carries, the name of the
/// file where it carries one, its media type where its head gives one,
/// and its fields as they were written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    name: String,
    filename: Option<String>,
    media_type: Option<MediaType>,
    head: Fields,
}

impl Part {
    /// The name of the field it carries, never empty.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The name of the file it carries: none where it is a field's value,
    /// empty where a browser sent an empty file input, whose part holds no
    /// content.
    #[must_use]
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// Its media type, where its head gives one.
    #[must_use]
    pub fn media_type(&self) -> Option<&MediaType> {
        self.media_type.as_ref()
    }

    /// Its head's fields, in the order written: a `Content-Disposition` and
    /// at most one `Content-Type`.
    #[must_use]
    pub fn head(&self) -> &Fields {
        &self.head
    }
}

/// What one reading found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Nothing more before more input: what is left untaken comes again,
    /// with what follows it.
    Wanting,
    /// A part's head: its content follows.
    Part(Part),
    /// Where in the input a run of the last part's content lies, never
    /// empty.
    Content(Range<usize>),
    /// The closing delimiter: every part has ended, and the body ends with
    /// its line's end or at once.
    Closed,
}

/// What one reading took, and what it found among the bytes taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// How many bytes of the input were taken.
    pub taken: usize,
    /// What they held.
    pub found: Found,
}

atomos_error::error! {
    /// Why a body is refused, named by the byte of the body it stands at, the
    /// first byte 0.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A body that does not begin with its first delimiter.
        #[error("the body does not begin with its first delimiter")]
        Preamble,
        /// A delimiter followed by neither a line's end nor `--`.
        #[error("the delimiter before byte {at} is followed by neither a line's end nor `--`")]
        Delimiter {
            /// The byte after the delimiter.
            at: u64,
        },
        /// The boundary, after its dashes, where no delimiter stands.
        #[error("byte {at} begins the boundary where no delimiter stands")]
        Stray {
            /// Where its dashes begin.
            at: u64,
        },
        /// Bytes after the closing delimiter and its line's end.
        #[error("byte {at} follows the closing delimiter")]
        After {
            /// The first of them.
            at: u64,
        },
        /// A body that ended before its closing delimiter.
        #[error("the body ends at byte {at} before its closing delimiter")]
        Unclosed {
            /// Where it ended.
            at: u64,
        },
        /// More parts than the limit.
        #[error("the body holds more than {most} parts")]
        Parts {
            /// The limit.
            most: usize,
        },
        /// A part's head that does not read as fields.
        #[error("the head of the part at byte {at} does not read as fields")]
        Head {
            /// Where the head begins.
            at: u64,
            /// Why.
            #[source]
            source: crate::Error,
        },
        /// A field of a part's head other than `Content-Disposition` and
        /// `Content-Type`.
        #[error(
            "the head of the part at byte {at} holds {name}, which a part of a form does not carry"
        )]
        Field {
            /// Where the head begins.
            at: u64,
            /// The field's name, as it was given.
            name: String,
        },
        /// A `Content-Transfer-Encoding` (RFC 7578 section 4.7).
        #[error(
            "the head of the part at byte {at} holds Content-Transfer-Encoding, which RFC 7578 section 4.7 no longer uses"
        )]
        TransferEncoding {
            /// Where the head begins.
            at: u64,
        },
        /// Not exactly one `Content-Disposition` of `form-data`.
        #[error("the head of the part at byte {at} holds no one Content-Disposition of form-data")]
        Disposition {
            /// Where the head begins.
            at: u64,
        },
        /// Two `Content-Type` fields.
        #[error("the head of the part at byte {at} holds Content-Type twice")]
        Types {
            /// Where the head begins.
            at: u64,
        },
        /// A field's value that is not UTF-8, or holds an escape in a quoted
        /// string, or a name or a file's name holds the HTML Standard's escape
        /// of a quote or a line's end (`%22`, `%0D`, `%0A`): escapes some
        /// readers keep and others take away; or a name or a file's name
        /// begins with `'`, which PHP reads as a quote.
        #[error("the head of the part at byte {at} holds a value that is not UTF-8 or holds an escape")]
        Escaped {
            /// Where the head begins.
            at: u64,
        },
        /// Parameters, or a media type, that do not read.
        #[error("the head of the part at byte {at} holds parameters that do not read")]
        Parameters {
            /// Where the head begins.
            at: u64,
            /// Why.
            #[source]
            source: Unreadable,
        },
        /// A parameter other than `name` and `filename`.
        #[error(
            "the head of the part at byte {at} names the parameter {name}, which a part of a form does not carry"
        )]
        Parameter {
            /// Where the head begins.
            at: u64,
            /// The parameter's name, as it was given.
            name: String,
        },
        /// An empty parameter in a part's `Content-Disposition` (`;;`, or a
        /// `;` last), which Go's reader refuses with the part and the others
        /// pass over.
        #[error(
            "the head of the part at byte {at} holds an empty parameter, which some readers refuse and others pass over"
        )]
        Empty {
            /// Where the head begins.
            at: u64,
        },
        /// `name*` or `filename*`, RFC 2231's and RFC 5987's forms, which RFC
        /// 7578 section 4.2 does not use.
        #[error(
            "the head of the part at byte {at} names a parameter in RFC 2231's form, which RFC 7578 section 4.2 does not use"
        )]
        Extended {
            /// Where the head begins.
            at: u64,
        },
        /// No name, or an empty one.
        #[error("the part at byte {at} names no field")]
        Unnamed {
            /// Where the head begins.
            at: u64,
        },
        /// A name, or a file's name, longer than the limit.
        #[error("the part at byte {at} names a field or a file in more than {most} bytes")]
        Name {
            /// Where the head begins.
            at: u64,
            /// The limit.
            most: usize,
        },
        /// A file's name some servers read as another file.
        #[error(
            "the part at byte {at} names a file with a path, a stream, `.` or `..`, or a trailing space or dot"
        )]
        Filename {
            /// Where the head begins.
            at: u64,
        },
        /// A part of a `multipart` type.
        #[error("the part at byte {at} is itself multipart, which RFC 7578 section 4.3 no longer uses")]
        Nested {
            /// Where the head begins.
            at: u64,
        },
        /// A `charset` other than UTF-8 or US-ASCII, given in a part's type or
        /// as a `_charset_` field.
        #[error("the part at byte {at} names a charset other than UTF-8 or US-ASCII")]
        Charset {
            /// Where the head, or the field's value, begins.
            at: u64,
        },
        /// Content in a part whose file's name is empty.
        #[error("byte {at} is content of a part whose file's name is empty")]
        Unchosen {
            /// The first byte of the content.
            at: u64,
        },
        /// A part's content longer than the limit.
        #[error("the part whose content begins at byte {at} holds more than {most} bytes")]
        Long {
            /// Where the content begins.
            at: u64,
            /// The limit.
            most: u64,
        },
        /// A zero byte in a field's value.
        #[error("byte {at} is a zero byte in a field's value")]
        Zero {
            /// The byte.
            at: u64,
        },
        /// A field's value that is not UTF-8.
        #[error("byte {at} begins no UTF-8 character of a field's value")]
        Utf8 {
            /// The first byte of the sequence that is no character.
            at: u64,
        },
    }
}

/// A reader of a `multipart/form-data` body over a stream.
#[derive(Debug, Clone)]
pub struct Reader {
    /// The boundary after its two dashes.
    dashed: Box<[u8]>,
    /// Finds `dashed`.
    finder: Finder<'static>,
    limits: Limits,
    reading: Reading,
    /// The body's bytes taken so far.
    taken: u64,
    /// The parts begun so far.
    parts: usize,
}

/// Where a body's reading stands.
#[derive(Debug, Clone)]
enum Reading {
    /// The first delimiter comes next.
    First,
    /// A part's head comes next, searched for its end so far.
    Head {
        /// The bytes searched for the head's end without finding it.
        scanned: usize,
    },
    /// A part's content, to the next delimiter.
    Content(Content),
    /// The closing delimiter was read; its line's end may follow.
    Closed,
    /// The body has ended.
    Ended,
    /// The body was refused, for good.
    Refused(Error),
}

/// What one turn of a reading did.
enum Turn {
    /// It took bytes and reads on.
    On(usize, Reading),
    /// It took bytes and found something to hand over.
    Found(usize, Found),
    /// It took so many bytes of content.
    Content(usize),
    /// It wants more input.
    Wanting,
}

impl Reader {
    /// A reader of a body whose content type declared `boundary`, held to
    /// `limits`.
    #[must_use]
    pub fn new(boundary: &Boundary, limits: Limits) -> Self {
        Self {
            dashed: boundary.dashed.clone(),
            finder: Finder::new(&boundary.dashed).into_owned(),
            limits,
            reading: Reading::First,
            taken: 0,
            parts: 0,
        }
    }

    /// What begins `input`, the body's bytes that follow those taken
    /// before: how many bytes were taken, and what they held. A reading
    /// that finds [`Found::Wanting`] has taken all it can and waits for
    /// what it left with the rest of the body after it; every other one is
    /// followed by another on what is left.
    ///
    /// # Errors
    ///
    /// [`Error`]: the body is refused. A reader that refused refuses every
    /// later reading alike.
    pub fn read(&mut self, input: &[u8]) -> Result<Step, Error> {
        if let Reading::Refused(error) = &self.reading {
            return Err(error.clone());
        }
        let mut taken = 0;
        loop {
            let at = self.taken + taken as u64;
            let turn = match self.turn(&input[taken..], at) {
                Ok(turn) => turn,
                Err(error) => {
                    self.taken = at;
                    self.reading = Reading::Refused(error.clone());
                    return Err(error);
                }
            };
            let found = match turn {
                Turn::On(length, reading) => {
                    taken += length;
                    let closed = matches!(reading, Reading::Closed);
                    self.reading = reading;
                    if !closed {
                        continue;
                    }
                    Found::Closed
                }
                Turn::Found(length, found) => {
                    taken += length;
                    found
                }
                Turn::Content(length) => {
                    taken += length;
                    Found::Content(taken - length..taken)
                }
                Turn::Wanting => Found::Wanting,
            };
            self.taken += taken as u64;
            return Ok(Step { taken, found });
        }
    }

    /// Whether the body ends well with `rest`, what the readings left
    /// untaken when the body's last byte had come: after its closing
    /// delimiter, with its line's end or at once.
    ///
    /// # Errors
    ///
    /// [`Error`]: the body ended before its closing delimiter, or bytes
    /// follow it, or it was refused before.
    pub fn end(&self, rest: &[u8]) -> Result<(), Error> {
        match &self.reading {
            Reading::Refused(error) => Err(error.clone()),
            Reading::Closed if rest.is_empty() || rest == b"\r\n" => Ok(()),
            Reading::Ended if rest.is_empty() => Ok(()),
            Reading::Closed if rest.starts_with(b"\r\n") => {
                Err(Error::After { at: self.taken + 2 })
            }
            Reading::Closed | Reading::Ended => Err(Error::After { at: self.taken }),
            Reading::First | Reading::Head { .. } | Reading::Content(_) => Err(Error::Unclosed {
                at: self.taken + rest.len() as u64,
            }),
        }
    }

    /// One turn of the reading on `rest`, which begins at the body's byte
    /// `at`.
    fn turn(&mut self, rest: &[u8], at: u64) -> Result<Turn, Error> {
        let dashed = self.dashed.len();
        match &mut self.reading {
            Reading::First => {
                if rest.len() < dashed + 2 {
                    if !self.dashed.starts_with(&rest[..rest.len().min(dashed)]) {
                        return Err(Error::Preamble);
                    }
                    return Ok(Turn::Wanting);
                }
                if !rest.starts_with(&self.dashed) {
                    return Err(Error::Preamble);
                }
                let next = after_delimiter(&rest[dashed..dashed + 2], at + dashed as u64)?;
                Ok(Turn::On(dashed + 2, next))
            }
            Reading::Head { scanned } => {
                // The head is read once it has ended or reached its limit,
                // each time on the same bytes whatever runs it came in;
                // what was searched for its end is not searched again.
                let most = self.limits.head.head;
                let end = if rest.starts_with(b"\r\n") {
                    Some(2)
                } else {
                    let from = scanned.saturating_sub(3);
                    rest.get(from..)
                        .and_then(|unsearched| memmem::find(unsearched, b"\r\n\r\n"))
                        .map(|found| from + found + 4)
                };
                let length = match end {
                    Some(end) if end <= most => end,
                    _ if rest.len() >= most => most,
                    _ => {
                        *scanned = rest.len();
                        return Ok(Turn::Wanting);
                    }
                };
                let fields = Lines::new(&rest[..length], &self.limits.head)
                    .fields()
                    .and_then(|fields| fields.ok_or(crate::Error::Large { most }))
                    .map_err(|source| Error::Head { at, source })?;
                if let Some(stray) = self.finder.find(&rest[..length]) {
                    return Err(Error::Stray {
                        at: at + stray as u64,
                    });
                }
                if self.parts == self.limits.parts {
                    return Err(Error::Parts {
                        most: self.limits.parts,
                    });
                }
                let part = judged(fields, at, &self.limits)?;
                self.parts += 1;
                self.reading = Reading::Content(Content::of(&part, at + length as u64));
                Ok(Turn::Found(length, Found::Part(part)))
            }
            Reading::Content(content) => {
                let Some(found) = self.finder.find(rest) else {
                    // What may begin a delimiter -- its line's end and the
                    // boundary but its last byte -- is held back, so that
                    // every boundary found later has the two bytes before
                    // it in the input it is found in.
                    let end = rest.len().saturating_sub(dashed + 1);
                    if end == 0 {
                        return Ok(Turn::Wanting);
                    }
                    content.take(&rest[..end], at, &self.limits)?;
                    return Ok(Turn::Content(end));
                };
                if found < 2 || &rest[found - 2..found] != b"\r\n" {
                    // A fault of the content before it is named first, as a
                    // reading in shorter runs would have.
                    if found > 0 {
                        content.take(&rest[..found], at, &self.limits)?;
                    }
                    return Err(Error::Stray {
                        at: at + found as u64,
                    });
                }
                let end = found - 2;
                if end > 0 {
                    content.take(&rest[..end], at, &self.limits)?;
                    return Ok(Turn::Content(end));
                }
                if rest.len() < found + dashed + 2 {
                    return Ok(Turn::Wanting);
                }
                content.close()?;
                let line = found + dashed;
                let next = after_delimiter(&rest[line..line + 2], at + line as u64)?;
                Ok(Turn::On(line + 2, next))
            }
            Reading::Closed => match rest {
                [] | [b'\r'] => Ok(Turn::Wanting),
                [b'\r', b'\n', ..] => Ok(Turn::On(2, Reading::Ended)),
                _ => Err(Error::After { at }),
            },
            Reading::Ended if rest.is_empty() => Ok(Turn::Wanting),
            Reading::Ended | Reading::Refused(_) => Err(Error::After { at }),
        }
    }
}

/// Where the reading goes after a delimiter, from the two bytes after it
/// (at the body's byte `at`): a part's head after a line's end, the close
/// after `--`.
fn after_delimiter(after: &[u8], at: u64) -> Result<Reading, Error> {
    match after {
        b"\r\n" => Ok(Reading::Head { scanned: 0 }),
        b"--" => Ok(Reading::Closed),
        _ => Err(Error::Delimiter { at }),
    }
}

/// The part `fields`, a head that begins at the body's byte `at`, carries,
/// or why it is refused.
fn judged(fields: Fields, at: u64, limits: &Limits) -> Result<Part, Error> {
    let mut disposition = None;
    let mut media_type = None;
    for field in &fields {
        if field.named("Content-Disposition") {
            if disposition.is_some() {
                return Err(Error::Disposition { at });
            }
            disposition = Some(field.value());
        } else if field.named("Content-Type") {
            if media_type.is_some() {
                return Err(Error::Types { at });
            }
            media_type = Some(field.value());
        } else if field.named("Content-Transfer-Encoding") {
            return Err(Error::TransferEncoding { at });
        } else {
            return Err(Error::Field {
                at,
                name: field.name().to_owned(),
            });
        }
    }
    let disposition = disposition.ok_or(Error::Disposition { at })?;
    let (name, filename) = disposition_read(unescaped(disposition, at)?, at, limits)?;
    let media_type = media_type
        .map(|value| part_type(unescaped(value, at)?, at))
        .transpose()?;
    Ok(Part {
        name,
        filename,
        media_type,
        head: fields,
    })
}

/// `value` as text, where it is UTF-8 and holds no backslash, the escape of
/// a quoted string.
fn unescaped(value: &[u8], at: u64) -> Result<&str, Error> {
    std::str::from_utf8(value)
        .ok()
        .filter(|text| !text.contains('\\'))
        .ok_or(Error::Escaped { at })
}

/// The name and the file's name a `Content-Disposition` of `form-data`
/// gives.
fn disposition_read(
    text: &str,
    at: u64,
    limits: &Limits,
) -> Result<(String, Option<String>), Error> {
    let end = token_end(text.as_bytes(), 0);
    if !text[..end].eq_ignore_ascii_case("form-data") {
        return Err(Error::Disposition { at });
    }
    let parameters =
        parameters_from(text, end).map_err(|source| Error::Parameters { at, source })?;
    if empty_parameter(text) {
        return Err(Error::Empty { at });
    }
    let mut name = None;
    let mut filename = None;
    for parameter in parameters {
        if parameter.name.contains('*') {
            return Err(Error::Extended { at });
        } else if parameter.name.eq_ignore_ascii_case("name") {
            name = Some(parameter.value);
        } else if parameter.name.eq_ignore_ascii_case("filename") {
            filename = Some(parameter.value);
        } else {
            return Err(Error::Parameter {
                at,
                name: parameter.name,
            });
        }
    }
    let name = name
        .filter(|name| !name.is_empty())
        .ok_or(Error::Unnamed { at })?;
    if read_otherwise(&name) || filename.as_deref().is_some_and(read_otherwise) {
        return Err(Error::Escaped { at });
    }
    if name.len() > limits.name
        || filename
            .as_ref()
            .is_some_and(|file| file.len() > limits.name)
    {
        return Err(Error::Name {
            at,
            most: limits.name,
        });
    }
    if filename
        .as_deref()
        .is_some_and(|file| !file.is_empty() && !plain_filename(file))
    {
        return Err(Error::Filename { at });
    }
    Ok((name, filename))
}

/// Whether a name or a file's name `text` is read otherwise by some
/// readers: it begins with `'`, which PHP reads as a quote, or holds the
/// escape the HTML Standard writes for a quote or a line's end (`%22`,
/// `%0D`, `%0A`), which the Fetch Standard's reader and Werkzeug take away
/// and the others keep.
fn read_otherwise(text: &str) -> bool {
    text.starts_with('\'')
        || text.as_bytes().windows(3).any(|three| {
            matches!(
                three,
                [b'%', b'2', b'2'] | [b'%', b'0', b'a' | b'A' | b'd' | b'D']
            )
        })
}

/// Whether `text`, a media type or a disposition without escapes, holds an
/// empty parameter: a `;` that only white space follows to the next `;`
/// or to its end. RFC 9110 section 5.6.6 lets a parameter be left out;
/// Go's reader refuses the type, the others pass it over.
fn empty_parameter(text: &str) -> bool {
    let mut quoted = false;
    let mut empty = false;
    for byte in text.bytes() {
        match byte {
            b'"' => {
                quoted = !quoted;
                empty = false;
            }
            _ if quoted => {}
            b';' if empty => return true,
            b';' => empty = true,
            b' ' | b'\t' => {}
            _ => empty = false,
        }
    }
    empty
}

/// The media type a part's `Content-Type` gives: none of a `multipart`
/// type, and no `charset` but UTF-8's or US-ASCII's.
fn part_type(text: &str, at: u64) -> Result<MediaType, Error> {
    let media_type = MediaType::read(text).map_err(|source| Error::Parameters { at, source })?;
    if media_type.top_level().eq_ignore_ascii_case("multipart") {
        return Err(Error::Nested { at });
    }
    if media_type
        .parameter("charset")
        .is_some_and(|charset| !plain_charset(charset))
    {
        return Err(Error::Charset { at });
    }
    Ok(media_type)
}

/// Whether `charset` names UTF-8 or US-ASCII, case aside: the charsets
/// whose bytes every reader decodes alike.
fn plain_charset(charset: &str) -> bool {
    charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("us-ascii")
}

/// Whether `filename` names a file as every server takes it: no path's
/// separator, not `.` or `..`, no trailing space or dot (which Windows
/// takes away), no colon (which NTFS reads as naming a stream).
fn plain_filename(filename: &str) -> bool {
    !filename.contains(['/', '\\', ':'])
        && filename != "."
        && filename != ".."
        && !filename.ends_with([' ', '.'])
}

/// Whether `byte` may stand in a boundary as atomos reads one: RFC 2046's
/// `bcharsnospace` (section 5.1.1), a space, which readers trim
/// differently, left out.
fn boundary_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&byte)
}

/// A part's content as it is read.
#[derive(Debug, Clone)]
struct Content {
    /// Where it begins in the body.
    at: u64,
    /// Its bytes so far.
    length: u64,
    /// What kind of part it is.
    kind: Kind,
}

/// What a part's content is held to.
#[derive(Debug, Clone)]
enum Kind {
    /// A file's bytes.
    File,
    /// None: its file's name is empty.
    Unchosen,
    /// A field's value: UTF-8 without a zero byte, and a `_charset_`
    /// field's held to judge it.
    Value {
        /// The bytes of a character not yet ended.
        utf8: Utf8,
        /// A `_charset_` field's value so far.
        charset: Option<Vec<u8>>,
    },
}

impl Content {
    /// The content of `part`, which begins at the body's byte `at`.
    fn of(part: &Part, at: u64) -> Self {
        let kind = match part.filename() {
            Some("") => Kind::Unchosen,
            Some(_) => Kind::File,
            None => Kind::Value {
                utf8: Utf8::default(),
                charset: (part.name() == "_charset_").then(Vec::new),
            },
        };
        Self {
            at,
            length: 0,
            kind,
        }
    }

    /// `bytes`, which begin at the body's byte `at`, taken as more of it.
    /// Of the faults they hold, the one made certain by the first byte is
    /// named -- each by a byte of the run it is found in -- so that a body
    /// is refused alike whatever runs it comes in.
    fn take(&mut self, bytes: &[u8], at: u64, limits: &Limits) -> Result<(), Error> {
        let begins = self.at;
        let length = self.length + bytes.len() as u64;
        let (most, mut faults) = match &mut self.kind {
            Kind::Unchosen => return Err(Error::Unchosen { at }),
            Kind::File => (limits.file, Vec::new()),
            Kind::Value { utf8, charset } => {
                let mut faults = Vec::new();
                if let Some(zero) = memchr::memchr(0, bytes) {
                    let zero = at + zero as u64;
                    faults.push((zero, Error::Zero { at: zero }));
                }
                if let Err((invalid, certain)) = utf8.take(bytes, at) {
                    faults.push((certain, Error::Utf8 { at: invalid }));
                }
                if let Some(held) = charset {
                    let room = CHARSET_MOST + 1 - held.len();
                    held.extend_from_slice(&bytes[..bytes.len().min(room)]);
                    if held.len() > CHARSET_MOST {
                        faults.push((begins + CHARSET_MOST as u64, Error::Charset { at: begins }));
                    }
                }
                (limits.value, faults)
            }
        };
        if length > most {
            faults.push((begins + most, Error::Long { at: begins, most }));
        }
        if let Some((_, fault)) = faults.into_iter().min_by_key(|(at, _)| *at) {
            return Err(fault);
        }
        self.length = length;
        Ok(())
    }

    /// Whether it ended well: a value's last character ended, and a
    /// `_charset_` field's value UTF-8 or US-ASCII.
    fn close(&self) -> Result<(), Error> {
        if let Kind::Value { utf8, charset } = &self.kind {
            utf8.ended()
                .map_err(|unended| Error::Utf8 { at: unended })?;
            if charset
                .as_deref()
                .is_some_and(|held| !std::str::from_utf8(held).is_ok_and(plain_charset))
            {
                return Err(Error::Charset { at: self.at });
            }
        }
        Ok(())
    }
}

/// UTF-8 judged over runs of bytes: the bytes of a character a run ended
/// inside, held for the next, and where in the body it begins.
#[derive(Debug, Clone, Copy, Default)]
struct Utf8 {
    held: [u8; 4],
    count: usize,
    at: u64,
}

impl Utf8 {
    /// Whether `bytes`, which begin at the body's byte `at`, are UTF-8 so
    /// far after those held: where not, the byte that begins the first
    /// sequence that is no character, and the byte that made it certain
    /// (the sequence's own where it can begin none, else the one after
    /// the bytes that still could).
    fn take(&mut self, bytes: &[u8], at: u64) -> Result<(), (u64, u64)> {
        let mut bytes = bytes;
        let mut at = at;
        if self.count > 0 {
            let given = (sequence_length(self.held[0]) - self.count).min(bytes.len());
            self.held[self.count..self.count + given].copy_from_slice(&bytes[..given]);
            match std::str::from_utf8(&self.held[..self.count + given]) {
                Ok(_) => self.count = 0,
                Err(error) if error.error_len().is_none() => {
                    self.count += given;
                    return Ok(());
                }
                Err(error) => {
                    let certain = self.at + certain(&self.held, error.error_len()) as u64;
                    return Err((self.at, certain));
                }
            }
            bytes = &bytes[given..];
            at += given as u64;
        }
        match std::str::from_utf8(bytes) {
            Ok(_) => Ok(()),
            Err(error) if error.error_len().is_none() => {
                let tail = &bytes[error.valid_up_to()..];
                self.held[..tail.len()].copy_from_slice(tail);
                self.count = tail.len();
                self.at = at + error.valid_up_to() as u64;
                Ok(())
            }
            Err(error) => {
                let begins = error.valid_up_to();
                let certain = begins + certain(&bytes[begins..], error.error_len());
                Err((at + begins as u64, at + certain as u64))
            }
        }
    }

    /// Whether the last character has ended: where not, the byte it
    /// begins at.
    fn ended(self) -> Result<(), u64> {
        if self.count == 0 {
            Ok(())
        } else {
            Err(self.at)
        }
    }
}

/// Where in `sequence`, which begins no character, the byte stands that
/// made that certain, of `invalid` bytes as the standard library counts
/// them: the first where it can begin none, else the one after them.
fn certain(sequence: &[u8], invalid: Option<usize>) -> usize {
    match sequence.first() {
        Some(0xc2..=0xf4) => invalid.unwrap_or(0),
        _ => 0,
    }
}

/// How many bytes the UTF-8 sequence that `lead` begins holds, where it
/// begins one of more than a byte.
fn sequence_length(lead: u8) -> usize {
    match lead {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::{Utf8, boundary_character, plain_filename, sequence_length};

    /// Verifies: REQ-FORMAT-274. Technique: exhaustive, every cut of every
    /// sequence. Oracle: reference, the standard library's UTF-8 check of
    /// the whole.
    #[test]
    fn utf8_cut_anywhere_is_judged_as_the_whole_is() {
        let texts: [&[u8]; 6] = [
            "a\u{e9}\u{20ac}\u{1f600}z".as_bytes(),
            b"\xc3",
            b"\xe2\x82",
            b"\xf0\x9f\x98",
            b"a\xc0\xafb",
            b"\xed\xa0\x80",
        ];
        for text in texts {
            let whole = std::str::from_utf8(text)
                .map(|_| ())
                .map_err(|error| error.valid_up_to() as u64);
            let made = Utf8::default().take(text, 0).err().map(|(_, made)| made);
            if let Some(made) = made {
                let made = usize::try_from(made).expect("a short text");
                let before = std::str::from_utf8(&text[..made]);
                assert!(before.err().is_none_or(|error| error.error_len().is_none()));
                let with = std::str::from_utf8(&text[..=made]);
                assert!(with.err().is_some_and(|error| error.error_len().is_some()));
            }
            for first in 0..=text.len() {
                for second in first..=text.len() {
                    let mut utf8 = Utf8::default();
                    let mut judged = Ok(());
                    let mut certain = None;
                    for (at, run) in [
                        (0, &text[..first]),
                        (first, &text[first..second]),
                        (second, &text[second..]),
                    ] {
                        if !run.is_empty() && judged.is_ok() {
                            judged = utf8.take(run, at as u64).map_err(|(begins, made)| {
                                certain = Some(made);
                                begins
                            });
                        }
                    }
                    let judged = judged.and_then(|()| utf8.ended());
                    assert_eq!(judged, whole, "{text:?} cut at {first}, {second}");
                    assert_eq!(certain, made, "{text:?} cut at {first}, {second}");
                }
            }
        }
    }

    /// Verifies: REQ-FORMAT-274. Technique: exhaustive, every lead byte of
    /// a sequence longer than one. Oracle: specification, RFC 3629's table.
    #[test]
    fn a_lead_byte_says_how_long_its_sequence_is() {
        for lead in 0xc2..=0xf4_u8 {
            let length = sequence_length(lead);
            let expected = if lead < 0xe0 {
                2
            } else if lead < 0xf0 {
                3
            } else {
                4
            };
            assert_eq!(length, expected, "{lead:#x}");
        }
    }

    /// Verifies: REQ-FORMAT-275. Technique: exhaustive, every byte.
    /// Oracle: specification, RFC 2046 section 5.1.1's `bcharsnospace`.
    #[test]
    fn a_boundary_holds_rfc_2046_s_characters_but_the_space() {
        let held: Vec<u8> = (0..=u8::MAX)
            .filter(|byte| boundary_character(*byte))
            .collect();
        assert_eq!(
            held,
            b"'()+,-./0123456789:=?ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
        );
    }

    /// Verifies: REQ-FORMAT-275. Technique: partition, each name some
    /// server reads as another file. Oracle: specification, the module's
    /// list.
    #[test]
    fn a_file_s_name_with_a_path_a_stream_or_a_trailing_dot_is_no_plain_name() {
        for plain in [
            "a.txt",
            "R\u{e9}sum\u{e9} 2026.pdf",
            "...a",
            ".profile",
            "a b",
        ] {
            assert!(plain_filename(plain), "{plain}");
        }
        for unplain in [
            "../a",
            "a/b",
            "a\\b",
            ".",
            "..",
            "a.php ",
            "a.php.",
            "a.asp::$DATA",
            "a::$data.txt",
            "a.php:.jpg",
        ] {
            assert!(!plain_filename(unplain), "{unplain}");
        }
    }
}
