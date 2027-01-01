// SPDX-License-Identifier: Apache-2.0

//! The reader: one data item of definite length (RFC 8949 section 3), held
//! to what its caller admits, and the forms its encoding is in.

use std::cmp::Ordering;

use crate::float::{Float, Width};
use crate::form::Form;
use crate::map::Map;
use crate::value::{Integer, Simple, Value};
use crate::{Departure, Error, Fault};

/// What a reader admits, every bound stated by its caller: CTAP2 admits
/// four levels and the authenticator's message size (CTAP 2.1 section 8,
/// [`Admission::ctap2`]), WebAuthn what its authenticator data holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission<'a> {
    /// The most arrays, maps and tags nested in one another, the outermost
    /// counted: 0 admits none, and CTAP2's "four levels" is 4.
    pub depth: u8,
    /// The most bytes the item may take.
    pub length: usize,
    /// The tag numbers admitted; a tag of any other is refused.
    pub tags: &'a [u64],
    /// Whether floating-point values are admitted.
    pub floats: bool,
    /// The form the input must be in, if any.
    pub form: Option<Form>,
}

impl Admission<'static> {
    /// What CTAP2 admits of a message of at most `length` bytes, the size
    /// the authenticator states (CTAP 2.1 section 8): four levels, no tag,
    /// its canonical form required, and no float, which no command or
    /// response of CTAP 2.1 carries. The one statement of it, so that no
    /// two readers of CTAP2 admit different things.
    #[must_use]
    pub const fn ctap2(length: usize) -> Self {
        Self {
            depth: 4,
            length,
            tags: &[],
            floats: false,
            form: Some(Form::Ctap2Canonical),
        }
    }
}

/// An item read: its value, and the forms its encoding is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The value.
    pub value: Value,
    /// Where its encoding departs from each form.
    pub forms: Forms,
}

/// The first departure from each form a reader found, if it found one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Forms {
    /// The first departure from the deterministic form found.
    deterministic: Option<Error>,
    /// The first departure from CTAP2's canonical form found.
    ctap2_canonical: Option<Error>,
}

impl Forms {
    /// The first departure from `form` found, reading in the input's order
    /// -- an item's head and all inside it before its place among a map's
    /// keys, so not always the lowest byte that departs -- as the error a
    /// reader that required it would have refused the input with; none
    /// where the input is in it.
    #[must_use]
    pub const fn departure(self, form: Form) -> Option<Error> {
        match form {
            Form::Deterministic => self.deterministic,
            Form::Ctap2Canonical => self.ctap2_canonical,
        }
    }
}

/// The one item `input` holds, all of it.
///
/// # Errors
///
/// Where `input` is longer than `admission.length` -- refused before it
/// is read -- is no well-formed item of definite length, holds more bytes
/// than the item, or breaks what `admission` admits: the [`Fault`] and the
/// byte it was found at -- the first fault found, reading in the input's
/// order, but for a map's key equivalent to another, which is found once
/// the map has been read.
pub fn read(input: &[u8], admission: &Admission<'_>) -> Result<Decoded, Error> {
    read_discarding(input, admission, &mut |_| {})
}

/// As [`read`], but each value read and then let go of where the input is
/// refused -- the items of an array or the pairs of a map read before the
/// fault, the whole item before trailing bytes -- is handed to `discard`
/// before it is dropped: a caller whose input may hold a secret wipes its
/// texts and bytes there, which no copy of the reader's outlives.
///
/// # Errors
///
/// As [`read`]'s.
pub fn read_discarding(
    input: &[u8],
    admission: &Admission<'_>,
    discard: &mut dyn FnMut(&mut Value),
) -> Result<Decoded, Error> {
    if input.len() > admission.length {
        return Err(Error::new(admission.length, Fault::TooLong));
    }
    let (mut decoded, end) = first(input, admission, discard)?;
    if end < input.len() {
        discard(&mut decoded.value);
        return Err(Error::new(end, Fault::TrailingBytes));
    }
    Ok(decoded)
}

/// The first item `input` holds, and the offset of the byte after it.
///
/// # Errors
///
/// As [`read`]'s, but for bytes after the item, which are not this
/// reader's; an item that would end past `admission.length` is
/// [`Fault::TooLong`] where the input holds those bytes.
pub fn read_first(input: &[u8], admission: &Admission<'_>) -> Result<(Decoded, usize), Error> {
    first(input, admission, &mut |_| {})
}

/// The first item `input` holds and the offset after it, each value let go
/// of on a refusal handed to `discard`.
fn first(
    input: &[u8],
    admission: &Admission<'_>,
    discard: &mut dyn FnMut(&mut Value),
) -> Result<(Decoded, usize), Error> {
    let bounded = input.get(..admission.length).unwrap_or(input);
    let mut reader = Reader {
        input: bounded,
        cut: bounded.len() < input.len(),
        at: 0,
        admission,
        forms: Forms::default(),
        discard,
    };
    let value = reader.item(0)?;
    Ok((
        Decoded {
            value,
            forms: reader.forms,
        },
        reader.at,
    ))
}

/// The keys and values of a map's pairs as read, in their order.
fn pair_values(pairs: Vec<(usize, Value, Value)>) -> impl Iterator<Item = Value> {
    pairs.into_iter().flat_map(|(_, key, value)| [key, value])
}

/// An item's head (RFC 8949 section 3): where it begins, its major type,
/// its additional information and the argument that follows.
#[derive(Debug, Clone, Copy)]
struct Head {
    /// The offset of its initial byte.
    start: usize,
    /// Its major type.
    major: u8,
    /// Its additional information.
    information: u8,
    /// Its argument: the value of the additional information, or of the
    /// bytes after it.
    argument: u64,
}

impl Head {
    /// Whether the argument is written in the fewest bytes that hold it
    /// (RFC 8949 section 4.2.1).
    const fn shortest(self) -> bool {
        match self.information {
            24 => self.argument > 23,
            25 => self.argument > 0xff,
            26 => self.argument > 0xffff,
            27 => self.argument > 0xffff_ffff,
            _ => true,
        }
    }
}

/// One reading of one input.
struct Reader<'a, 'b> {
    /// The input, cut at the admitted length.
    input: &'a [u8],
    /// Whether the input went on past the admitted length.
    cut: bool,
    /// The offset of the next byte to read.
    at: usize,
    /// What the caller admits.
    admission: &'b Admission<'b>,
    /// The departures from each form found so far.
    forms: Forms,
    /// What each value read is handed to before it is dropped on a
    /// refusal.
    discard: &'b mut dyn FnMut(&mut Value),
}

impl<'a> Reader<'a, '_> {
    /// `error`, once each of `values` -- read, and let go of by the
    /// refusal -- has been handed to the caller's discarding.
    fn discarded(&mut self, values: impl IntoIterator<Item = Value>, error: Error) -> Error {
        for mut value in values {
            (self.discard)(&mut value);
        }
        error
    }

    /// The error of an item that needs bytes past the end: too long where
    /// the input held them past the admitted length, else cut short.
    const fn past_end(&self) -> Error {
        if self.cut {
            Error::new(self.input.len(), Fault::TooLong)
        } else {
            Error::new(self.input.len(), Fault::CutShort)
        }
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Error> {
        let byte = *self.input.get(self.at).ok_or_else(|| self.past_end())?;
        self.at += 1;
        Ok(byte)
    }

    /// The next `count` bytes.
    fn take(&mut self, count: u64) -> Result<&'a [u8], Error> {
        let start = self.at;
        let bytes = usize::try_from(count)
            .ok()
            .and_then(|count| start.checked_add(count))
            .and_then(|end| self.input.get(start..end))
            .ok_or_else(|| self.past_end())?;
        self.at += bytes.len();
        Ok(bytes)
    }

    /// The next head.
    fn head(&mut self) -> Result<Head, Error> {
        let start = self.at;
        let initial = self.byte()?;
        let major = initial >> 5;
        let information = initial & 0x1f;
        let argument = match information {
            0..=23 => u64::from(information),
            24 => u64::from(self.byte()?),
            25 => self.argument(2)?,
            26 => self.argument(4)?,
            27 => self.argument(8)?,
            28..=30 => return Err(Error::new(start, Fault::ReservedAdditionalInformation)),
            _ => {
                let fault = match major {
                    2..=5 => Fault::IndefiniteLength,
                    7 => Fault::StrayBreak,
                    _ => Fault::IndefiniteIntegerOrTag,
                };
                return Err(Error::new(start, fault));
            }
        };
        Ok(Head {
            start,
            major,
            information,
            argument,
        })
    }

    /// An argument of `count` bytes, in network byte order.
    fn argument(&mut self, count: u64) -> Result<u64, Error> {
        Ok(self
            .take(count)?
            .iter()
            .fold(0, |argument, &byte| argument << 8 | u64::from(byte)))
    }

    /// Notes that the encoding departs from `form` at `at`; or refuses it
    /// there, where the caller requires `form`.
    fn depart(&mut self, at: usize, departure: Departure, form: Form) -> Result<(), Error> {
        let error = Error::new(at, Fault::NotInForm { form, departure });
        if self.admission.form == Some(form) {
            return Err(error);
        }
        let first = match form {
            Form::Deterministic => &mut self.forms.deterministic,
            Form::Ctap2Canonical => &mut self.forms.ctap2_canonical,
        };
        first.get_or_insert(error);
        Ok(())
    }

    /// The level inside an array, a map or a tag that begins with `head`
    /// at `level`, if the caller admits it.
    const fn inside(&self, head: Head, level: u8) -> Result<u8, Error> {
        if level < self.admission.depth {
            Ok(level + 1)
        } else {
            Err(Error::new(head.start, Fault::TooDeep))
        }
    }

    /// The next item, at `level` arrays, maps and tags deep.
    fn item(&mut self, level: u8) -> Result<Value, Error> {
        let head = self.head()?;
        if head.major == 6 {
            if !self.admission.tags.contains(&head.argument) {
                return Err(Error::new(head.start, Fault::TagNotAdmitted(head.argument)));
            }
            self.depart(head.start, Departure::Tag, Form::Ctap2Canonical)?;
        }
        if head.major != 7 && !head.shortest() {
            self.depart(head.start, Departure::LongerArgument, Form::Deterministic)?;
            self.depart(head.start, Departure::LongerArgument, Form::Ctap2Canonical)?;
        }
        match head.major {
            0 => Ok(Value::Integer(Integer::unsigned(head.argument))),
            1 => Ok(Value::Integer(Integer::negative(head.argument))),
            2 => Ok(Value::Bytes(self.take(head.argument)?.to_vec())),
            3 => self.text(head),
            4 => self.array(head, level),
            5 => self.map(head, level),
            6 => {
                let level = self.inside(head, level)?;
                Ok(Value::Tag(head.argument, Box::new(self.item(level)?)))
            }
            _ => self.simple_or_float(head),
        }
    }

    /// A text string's bytes, held to UTF-8.
    fn text(&mut self, head: Head) -> Result<Value, Error> {
        let start = self.at;
        let bytes = self.take(head.argument)?;
        match std::str::from_utf8(bytes) {
            Ok(text) => Ok(Value::Text(text.to_owned())),
            Err(error) => Err(Error::new(start + error.valid_up_to(), Fault::TextNotUtf8)),
        }
    }

    /// An array's items.
    fn array(&mut self, head: Head, level: u8) -> Result<Value, Error> {
        let level = self.inside(head, level)?;
        // No room is made for the count the head states: each container
        // of a nesting would make it at once, the bytes left over and
        // over. The items grow as they are read.
        let mut items = Vec::new();
        for _ in 0..head.argument {
            match self.item(level) {
                Ok(item) => items.push(item),
                Err(error) => return Err(self.discarded(items, error)),
            }
        }
        Ok(Value::Array(items))
    }

    /// A map's pairs, their keys held to each form's order and none twice.
    fn map(&mut self, head: Head, level: u8) -> Result<Value, Error> {
        let level = self.inside(head, level)?;
        let mut pairs = Vec::new();
        let mut before: Option<(usize, usize)> = None;
        for _ in 0..head.argument {
            let start = self.at;
            let key = match self.item(level) {
                Ok(key) => key,
                Err(error) => return Err(self.discarded(pair_values(pairs), error)),
            };
            let ordered = match before {
                Some(earlier) => self.order(earlier, (start, self.at)),
                None => Ok(()),
            };
            before = Some((start, self.at));
            let value = ordered.and_then(|()| self.item(level));
            match value {
                Ok(value) => pairs.push((start, key, value)),
                Err(error) => {
                    let taken = pair_values(pairs).chain([key]);
                    return Err(self.discarded(taken, error));
                }
            }
        }
        Map::from_pairs_read(pairs)
            .map(Value::Map)
            .map_err(|(at, pairs)| {
                let error = Error::new(at, Fault::DuplicateKey);
                self.discarded(pair_values(pairs), error)
            })
    }

    /// Holds the key encoded at `key` to come after the one encoded at
    /// `earlier` in each form's order. Keys encoded alike are no question
    /// of order: they are the same key twice, which the map refuses.
    fn order(&mut self, earlier: (usize, usize), key: (usize, usize)) -> Result<(), Error> {
        let input = self.input;
        let (earlier, later) = (&input[earlier.0..earlier.1], &input[key.0..key.1]);
        for form in [Form::Deterministic, Form::Ctap2Canonical] {
            if form.compare_keys(earlier, later) == Ordering::Greater {
                self.depart(key.0, Departure::KeyOutOfOrder, form)?;
            }
        }
        Ok(())
    }

    /// A simple value or a floating-point value, major type 7; its
    /// additional information 28 to 31 never reaches here.
    fn simple_or_float(&mut self, head: Head) -> Result<Value, Error> {
        match head.information {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            23 => Ok(Value::Undefined),
            25 => self.float(head, Width::Half),
            26 => self.float(head, Width::Single),
            27 => self.float(head, Width::Double),
            // 0 to 19 in the initial byte, or 24 and the value in the next:
            // one of 32 to 255 there, as no value has two writings.
            _ => match u8::try_from(head.argument).ok().and_then(Simple::new) {
                Some(simple) if head.information < 24 || simple.value() >= 32 => {
                    Ok(Value::Simple(simple))
                }
                _ => Err(Error::new(head.start, Fault::SimpleValueInTwoBytes)),
            },
        }
    }

    /// A floating-point value of `width`, read exactly.
    fn float(&mut self, head: Head, width: Width) -> Result<Value, Error> {
        if !self.admission.floats {
            return Err(Error::new(head.start, Fault::FloatNotAdmitted));
        }
        let float = Float::new(width.widened(head.argument));
        if float.narrowest().0 != width {
            self.depart(head.start, Departure::LongerFloat, Form::Deterministic)?;
            self.depart(head.start, Departure::LongerFloat, Form::Ctap2Canonical)?;
        }
        Ok(Value::Float(float))
    }
}
