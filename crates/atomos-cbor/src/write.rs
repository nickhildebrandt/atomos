// SPDX-License-Identifier: Apache-2.0

//! The writer: a value in a form -- the preferred serialisation, definite
//! lengths, and a map's keys in the form's order (RFC 8949 section 4.2.1;
//! CTAP 2.1 section 8).
//!
//! A writing is made in one allocation of its exact length, measured from
//! the value before a byte is written ([`written_length`]): a vector that
//! grew as it was written would leave each of its smaller predecessors
//! behind in freed memory, every byte written so far in it, and a caller
//! that writes a secret -- a PIN, a password -- wipes the one writing it is
//! handed, never the copies it was not.

use crate::form::Form;
use crate::value::Value;
use crate::{Departure, Error, Fault};

/// `value`, written in `form`.
///
/// # Errors
///
/// Where `value` holds a tag and `form` is [`Form::Ctap2Canonical`], which
/// allows none: [`Fault::NotInForm`], at the byte the first tag's head
/// would be written at. Every value has a writing in the deterministic
/// form.
pub fn write(value: &Value, form: Form) -> Result<Vec<u8>, Error> {
    let written = Writing::of(value, form);
    match (form, written.first_tag) {
        (Form::Ctap2Canonical, Some(at)) => Err(Error::new(
            at,
            Fault::NotInForm {
                form,
                departure: Departure::Tag,
            },
        )),
        _ => Ok(written.bytes),
    }
}

/// An encoding being written, and where its first tag's head is.
struct Writing {
    /// The bytes written.
    bytes: Vec<u8>,
    /// The offset of the first tag's head, if any is written.
    first_tag: Option<usize>,
}

impl Writing {
    /// `value` written in `form`, in one allocation of its length.
    fn of(value: &Value, form: Form) -> Self {
        let mut writing = Self {
            bytes: Vec::with_capacity(written_length(value)),
            first_tag: None,
        };
        writing.put(value, form);
        writing
    }

    /// Writes `value` in `form`.
    fn put(&mut self, value: &Value, form: Form) {
        match value {
            Value::Integer(integer) => {
                let (major, argument) = integer.head();
                self.head(major, argument);
            }
            Value::Bytes(bytes) => {
                self.head(2, length(bytes.len()));
                self.bytes.extend_from_slice(bytes);
            }
            Value::Text(text) => {
                self.head(3, length(text.len()));
                self.bytes.extend_from_slice(text.as_bytes());
            }
            Value::Array(items) => {
                self.head(4, length(items.len()));
                for item in items {
                    self.put(item, form);
                }
            }
            Value::Map(map) => {
                // Each key written alone first, as the form orders keys by
                // their encodings.
                let mut pairs: Vec<(Self, &Value)> = map
                    .iter()
                    .map(|(key, value)| (Self::of(key, form), value))
                    .collect();
                pairs.sort_by(|(left, _), (right, _)| form.compare_keys(&left.bytes, &right.bytes));
                self.head(5, length(pairs.len()));
                for (key, value) in &pairs {
                    self.append(key);
                    self.put(value, form);
                }
            }
            Value::Tag(number, content) => {
                self.first_tag.get_or_insert(self.bytes.len());
                self.head(6, *number);
                self.put(content, form);
            }
            Value::Bool(false) => self.bytes.push(0xf4),
            Value::Bool(true) => self.bytes.push(0xf5),
            Value::Null => self.bytes.push(0xf6),
            Value::Undefined => self.bytes.push(0xf7),
            Value::Simple(simple) => self.head(7, u64::from(simple.value())),
            Value::Float(float) => {
                let (width, bits) = float.narrowest();
                self.bytes.push(0xe0 | width.information());
                self.bytes
                    .extend_from_slice(&bits.to_be_bytes()[8 - width.bytes()..]);
            }
        }
    }

    /// Writes a head of major type `major` whose argument is `argument`, in
    /// the fewest bytes that hold it.
    fn head(&mut self, major: u8, argument: u64) {
        let bytes = argument.to_be_bytes();
        let (information, following) = match argument {
            0..=23 => (bytes[7], 0),
            24..=0xff => (24, 1),
            0x100..=0xffff => (25, 2),
            0x1_0000..=0xffff_ffff => (26, 4),
            _ => (27, 8),
        };
        self.bytes.push(major << 5 | information);
        self.bytes.extend_from_slice(&bytes[8 - following..]);
    }

    /// Appends `other`, written apart, where this writing stands.
    fn append(&mut self, other: &Self) {
        if let Some(at) = other.first_tag {
            self.first_tag.get_or_insert(self.bytes.len() + at);
        }
        self.bytes.extend_from_slice(&other.bytes);
    }
}

/// A length as a head's argument: a `usize` is never wider than 64 bits on
/// the targets atomos builds for.
fn length(length: usize) -> u64 {
    length as u64
}

/// The bytes the writing of `value` takes, in either form: the forms order
/// a map's pairs differently and write each the same. Every summand is the
/// length of bytes, text or items the value already holds in memory, so
/// the sum is below the address space.
fn written_length(value: &Value) -> usize {
    match value {
        Value::Integer(integer) => head_length(integer.head().1),
        Value::Bytes(bytes) => head_length(length(bytes.len())) + bytes.len(),
        Value::Text(text) => head_length(length(text.len())) + text.len(),
        Value::Array(items) => {
            head_length(length(items.len())) + items.iter().map(written_length).sum::<usize>()
        }
        Value::Map(map) => {
            head_length(length(map.len()))
                + map
                    .iter()
                    .map(|(key, value)| written_length(key) + written_length(value))
                    .sum::<usize>()
        }
        Value::Tag(number, content) => head_length(*number) + written_length(content),
        Value::Bool(_) | Value::Null | Value::Undefined => 1,
        Value::Simple(simple) => head_length(u64::from(simple.value())),
        Value::Float(float) => 1 + float.narrowest().0.bytes(),
    }
}

/// The bytes a head whose argument is `argument` takes, in the fewest that
/// hold it: one, and one, two, four or eight after it.
const fn head_length(argument: u64) -> usize {
    match argument {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}
