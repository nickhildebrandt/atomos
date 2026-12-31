// SPDX-License-Identifier: Apache-2.0

//! Protocol buffers' binary wire format, once for the workspace (decision
//! 0384, moved here from atomos-node's OTLP, decision 0122 §4): a field's
//! key, a varint, eight fixed bytes and a length-delimited run written, and
//! a message read field by field, every place counted from the start of the
//! whole input so that an error says where
//! (<https://protobuf.dev/programming-guides/encoding/>).
//!
//! A field's key is a varint of its number shifted left by three and its
//! wire type below: 0 a varint, 1 eight fixed bytes (`fixed64`), 2 a length
//! and that many bytes (a string, bytes or a message), 5 four fixed bytes
//! (`fixed32`). Wire types 3 and 4 open and close a group, which proto3
//! does not write; 6 and 7 are undefined. A varint is seven bits a byte,
//! least significant first, the top bit set on every byte but the last: ten
//! bytes at most for 64 bits -- LEB128, written and read by `atomos-leb128`,
//! the one variable-length integer of the workspace, in the form protobuf's
//! decoders take: any encoding within ten bytes, padded or not.
//!
//! What a message is -- its fields' numbers and types, and what a reader
//! does with a field given twice or one it does not know -- is its
//! caller's, written by hand against the message's `.proto` file: no code
//! generator and no runtime (`prost`, `protobuf`) stand between a schema
//! and the bytes. The reader is pure and bounded: it takes nothing but the
//! input, recurses into nothing by itself, and holds every length to what
//! remains of the message it is in before it takes a byte.
//!
//! A message of a varint field and a string field, written and read back:
//!
//! ```
//! let mut message = Vec::new();
//! atomos_protobuf::put_varint_field(&mut message, 1, 150);
//! atomos_protobuf::put_delimited(&mut message, 2, b"etcd");
//! let mut fields = atomos_protobuf::Fields::of(&message, "the example");
//! let first = fields.next_field()?.expect("the first field");
//! assert_eq!((first.number(), first.varint()?), (1, 150));
//! let second = fields.next_field()?.expect("the second field");
//! assert_eq!(second.text("the name")?, "etcd");
//! assert!(fields.next_field()?.is_none());
//! # Ok::<(), atomos_protobuf::Error>(())
//! ```

#![forbid(unsafe_code)]

use atomos_leb128::{Fault, Form, read_unsigned, unsigned_length, write_unsigned};

/// Why bytes are no protocol buffer a reader takes. Each says where, as the
/// message it is in and the byte it begins at, counted from 0 at the start
/// of the whole input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The input ends inside a field.
    #[error("{within} ends inside {inside} begun at byte {at}")]
    Truncated {
        /// The message the field is in.
        within: &'static str,
        /// Where the cut part begins.
        at: usize,
        /// What it is: a varint, eight fixed bytes, four fixed bytes.
        inside: &'static str,
    },
    /// A varint is longer than ten bytes or 64 bits.
    #[error("{within} has a varint at byte {at} longer than ten bytes or 64 bits")]
    Overlong {
        /// The message the varint is in.
        within: &'static str,
        /// Where it begins.
        at: usize,
    },
    /// A length reaches past the end of the message it is in.
    #[error("{within} has a length of {length} bytes at byte {at}, where {remaining} remain")]
    Beyond {
        /// The message the length is in.
        within: &'static str,
        /// Where the length begins.
        at: usize,
        /// The length it says.
        length: u64,
        /// The bytes left in the message after it.
        remaining: usize,
    },
    /// A field's number is 0 or above 2^29 - 1, which protobuf does not
    /// allow.
    #[error("{within} has field number {number} at byte {at}, outside 1 to 536870911")]
    FieldNumber {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// The number.
        number: u64,
    },
    /// A field is a group's start or end (wire types 3 and 4), which proto3
    /// does not write.
    #[error(
        "{within} has a group at byte {at} (wire type {wire_type}), which proto3 does not write"
    )]
    Group {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// 3 or 4.
        wire_type: u64,
    },
    /// A field's wire type is 6 or 7, which protobuf does not define.
    #[error("{within} has wire type {wire_type} at byte {at}, which protobuf does not define")]
    UndefinedWireType {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// 6 or 7.
        wire_type: u64,
    },
    /// A known field has a wire type its schema does not give it.
    #[error("{within} has field {number} at byte {at} as {found}, where its schema has {expected}")]
    Mistyped {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// The field's number.
        number: u32,
        /// What it is on the wire.
        found: &'static str,
        /// What its schema says it is.
        expected: &'static str,
    },
    /// A string field's bytes are not UTF-8.
    #[error("{within} is not UTF-8 from byte {at}")]
    NotUtf8 {
        /// The field.
        within: &'static str,
        /// Where its first byte that is not UTF-8 is.
        at: usize,
    },
}

/// A varint's wire type.
const VARINT: u64 = 0;

/// Eight fixed bytes' wire type: `fixed64`, `sfixed64`, `double`.
const FIXED64: u64 = 1;

/// A length-delimited run's wire type: a string, bytes, a message.
const LENGTH_DELIMITED: u64 = 2;

/// Four fixed bytes' wire type: `fixed32`, `sfixed32`, `float`.
const FIXED32: u64 = 5;

/// The largest field number protobuf allows, 2^29 - 1.
const LARGEST_FIELD_NUMBER: u64 = (1 << 29) - 1;

/// What the readers say a varint is, in an error.
const A_VARINT: &str = "a varint";

/// What the readers say eight fixed bytes are, in an error.
const EIGHT_FIXED_BYTES: &str = "eight fixed bytes";

/// What the readers say a length-delimited run is, in an error.
const A_LENGTH_DELIMITED_RUN: &str = "a length-delimited run";

/// What the readers say a repeated field of eight fixed bytes is, in an
/// error.
const PACKED_EIGHT_FIXED_BYTES: &str = "eight fixed bytes, or a packed run of them";

/// What the readers say four fixed bytes are, in an error.
const FOUR_FIXED_BYTES: &str = "four fixed bytes";

/// How many bytes the key of field `number` takes.
#[must_use]
pub fn key_len(number: u32) -> usize {
    unsigned_length(u64::from(number) << 3)
}

/// How many bytes field `number` takes as a length-delimited run of `len`
/// bytes: its key, the length, the bytes.
#[must_use]
pub fn delimited_len(number: u32, len: usize) -> usize {
    key_len(number) + unsigned_length(len as u64) + len
}

/// How many bytes field `number` takes as a varint of `value`: its key and
/// the value.
#[must_use]
pub fn varint_field_len(number: u32, value: u64) -> usize {
    key_len(number) + unsigned_length(value)
}

/// Field `number` appended as a length-delimited run of `bytes`.
pub fn put_delimited(out: &mut Vec<u8>, number: u32, bytes: &[u8]) {
    put_delimited_head(out, number, bytes.len());
    out.extend_from_slice(bytes);
}

/// The key and the length of field `number` appended, a run of `len` bytes
/// the caller appends next: how a message is written inside another.
pub fn put_delimited_head(out: &mut Vec<u8>, number: u32, len: usize) {
    write_unsigned(out, (u64::from(number) << 3) | LENGTH_DELIMITED);
    write_unsigned(out, len as u64);
}

/// Field `number` appended as a varint of `value`.
pub fn put_varint_field(out: &mut Vec<u8>, number: u32, value: u64) {
    write_unsigned(out, (u64::from(number) << 3) | VARINT);
    write_unsigned(out, value);
}

/// Field `number` appended as eight fixed bytes of `value`, little-endian.
pub fn put_fixed64(out: &mut Vec<u8>, number: u32, value: u64) {
    write_unsigned(out, (u64::from(number) << 3) | FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

/// How many bytes field `number` takes as a packed run of `count` values
/// of eight fixed bytes each -- a repeated `fixed64` or `double`, which
/// proto3 packs -- with its key and length: none where there is no value,
/// as protobuf's own writers leave an empty repeated field out.
#[must_use]
pub fn packed_fixed64_len(number: u32, count: usize) -> usize {
    if count == 0 {
        0
    } else {
        delimited_len(number, count * 8)
    }
}

/// Field `number` appended as a packed run of `values`, eight fixed bytes
/// each, little-endian, unless there is none.
pub fn put_packed_fixed64(out: &mut Vec<u8>, number: u32, values: &[u64]) {
    if values.is_empty() {
        return;
    }
    put_delimited_head(out, number, values.len() * 8);
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

/// A message's bytes, read field by field.
#[derive(Debug)]
pub struct Fields<'a> {
    /// The message's bytes alone.
    bytes: &'a [u8],
    /// Where they begin in the whole input.
    start: usize,
    /// How far they are read.
    position: usize,
    /// What the message is, as an error names it.
    within: &'static str,
}

/// One field of a message, its payload read past.
#[derive(Debug)]
pub struct Field<'a> {
    /// The field's number.
    number: u32,
    /// Where its key begins in the whole input.
    at: usize,
    /// What the message it is in is, as an error names it.
    within: &'static str,
    /// What the field holds.
    payload: Payload<'a>,
}

/// What a field holds, by its wire type.
#[derive(Debug)]
enum Payload<'a> {
    /// A varint's value.
    Varint(u64),
    /// Eight fixed bytes, as the little-endian number they are.
    Fixed64(u64),
    /// A length-delimited run: its bytes, and where they begin in the whole
    /// input.
    Delimited(&'a [u8], usize),
    /// Four fixed bytes, which nothing here reads.
    Fixed32,
}

impl Payload<'_> {
    /// The words for the payload's wire type.
    fn kind(&self) -> &'static str {
        match self {
            Self::Varint(_) => A_VARINT,
            Self::Fixed64(_) => EIGHT_FIXED_BYTES,
            Self::Delimited(..) => A_LENGTH_DELIMITED_RUN,
            Self::Fixed32 => FOUR_FIXED_BYTES,
        }
    }
}

impl<'a> Fields<'a> {
    /// The whole input as the message `within` names.
    #[must_use]
    pub fn of(bytes: &'a [u8], within: &'static str) -> Self {
        Self {
            bytes,
            start: 0,
            position: 0,
            within,
        }
    }

    /// Where the message begins in the whole input.
    #[must_use]
    pub fn start(&self) -> usize {
        self.start
    }

    /// The next field, or `None` at the message's end. A field of any wire
    /// type protobuf defines but a group is read past whole, so that a
    /// caller skips a field it does not know by ignoring it.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] where the message ends inside a field,
    /// [`Error::Overlong`] for a varint of more than ten bytes or 64 bits,
    /// [`Error::Beyond`] for a length past the message's end,
    /// [`Error::FieldNumber`] for a field number protobuf does not allow,
    /// [`Error::Group`] for wire types 3 and 4 and
    /// [`Error::UndefinedWireType`] for 6 and 7.
    pub fn next_field(&mut self) -> Result<Option<Field<'a>>, Error> {
        if self.position == self.bytes.len() {
            return Ok(None);
        }
        let at = self.here();
        let key = self.varint()?;
        let number = u32::try_from(key >> 3)
            .ok()
            .filter(|number| (1..=LARGEST_FIELD_NUMBER).contains(&u64::from(*number)))
            .ok_or(Error::FieldNumber {
                within: self.within,
                at,
                number: key >> 3,
            })?;
        let payload = match key & 0b111 {
            VARINT => Payload::Varint(self.varint()?),
            FIXED64 => {
                let mut eight = [0; 8];
                eight.copy_from_slice(self.take(8, EIGHT_FIXED_BYTES)?);
                Payload::Fixed64(u64::from_le_bytes(eight))
            }
            LENGTH_DELIMITED => {
                let length_at = self.here();
                let length = self.varint()?;
                let remaining = self.bytes.len() - self.position;
                let len = usize::try_from(length)
                    .ok()
                    .filter(|len| *len <= remaining)
                    .ok_or(Error::Beyond {
                        within: self.within,
                        at: length_at,
                        length,
                        remaining,
                    })?;
                let begins = self.here();
                Payload::Delimited(self.take(len, A_LENGTH_DELIMITED_RUN)?, begins)
            }
            FIXED32 => {
                self.take(4, FOUR_FIXED_BYTES)?;
                Payload::Fixed32
            }
            wire_type @ (3 | 4) => {
                return Err(Error::Group {
                    within: self.within,
                    at,
                    wire_type,
                });
            }
            wire_type => {
                return Err(Error::UndefinedWireType {
                    within: self.within,
                    at,
                    wire_type,
                });
            }
        };
        Ok(Some(Field {
            number,
            at,
            within: self.within,
            payload,
        }))
    }

    /// Where the next byte is in the whole input.
    fn here(&self) -> usize {
        self.start + self.position
    }

    /// The next `count` bytes, which `inside` names should they not all be
    /// there.
    fn take(&mut self, count: usize, inside: &'static str) -> Result<&'a [u8], Error> {
        let at = self.here();
        let taken = self
            .bytes
            .get(self.position..self.position.saturating_add(count))
            .ok_or(Error::Truncated {
                within: self.within,
                at,
                inside,
            })?;
        self.position += count;
        Ok(taken)
    }

    /// The next varint, in any of the forms protobuf's decoders take: up to
    /// ten bytes, padded or not, by the one reader of LEB128.
    fn varint(&mut self) -> Result<u64, Error> {
        let at = self.here();
        let rest = self.bytes.get(self.position..).unwrap_or_default();
        let (value, length) = read_unsigned(rest, 64, Form::Any).map_err(|fault| match fault {
            // Ten bytes and more to come: longer than any varint, as a
            // tenth byte that goes on is, wherever the input ends.
            Fault::CutShort if rest.len() < atomos_leb128::LONGEST => Error::Truncated {
                within: self.within,
                at,
                inside: A_VARINT,
            },
            // `Form::Any` takes a longer form than the shortest: only a
            // number past ten bytes or 64 bits is refused.
            Fault::CutShort | Fault::Overflow { .. } | Fault::Overlong => Error::Overlong {
                within: self.within,
                at,
            },
        })?;
        self.position += length;
        Ok(value)
    }
}

impl<'a> Field<'a> {
    /// The field's number.
    #[must_use]
    pub fn number(&self) -> u32 {
        self.number
    }

    /// Where its key begins in the whole input.
    #[must_use]
    pub fn at(&self) -> usize {
        self.at
    }

    /// The field's varint.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is no varint.
    pub fn varint(&self) -> Result<u64, Error> {
        match self.payload {
            Payload::Varint(value) => Ok(value),
            _ => Err(self.mistyped(A_VARINT)),
        }
    }

    /// The field's eight fixed bytes, as the number they are.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is not eight fixed bytes.
    pub fn fixed64(&self) -> Result<u64, Error> {
        match self.payload {
            Payload::Fixed64(value) => Ok(value),
            _ => Err(self.mistyped(EIGHT_FIXED_BYTES)),
        }
    }

    /// The field's values of eight fixed bytes appended to `values`, as a
    /// reader of a repeated `fixed64` or `double` takes them: packed in one
    /// run, or one value a field, which protobuf requires a reader to take
    /// alike.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is neither, and
    /// [`Error::Truncated`] where a packed run ends inside a value.
    pub fn fixed64s(&self, values: &mut Vec<u64>) -> Result<(), Error> {
        match self.payload {
            Payload::Fixed64(value) => values.push(value),
            Payload::Delimited(bytes, start) => {
                let (chunks, rest) = bytes.as_chunks::<8>();
                if !rest.is_empty() {
                    return Err(Error::Truncated {
                        within: self.within,
                        at: start + bytes.len() - rest.len(),
                        inside: EIGHT_FIXED_BYTES,
                    });
                }
                values.extend(chunks.iter().map(|chunk| u64::from_le_bytes(*chunk)));
            }
            _ => return Err(self.mistyped(PACKED_EIGHT_FIXED_BYTES)),
        }
        Ok(())
    }

    /// The field's run as the message `within` names.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is no length-delimited run.
    pub fn message(&self, within: &'static str) -> Result<Fields<'a>, Error> {
        let (bytes, start) = self.run()?;
        Ok(Fields {
            bytes,
            start,
            position: 0,
            within,
        })
    }

    /// The field's run as a string, which `within` names.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is no length-delimited run, and
    /// [`Error::NotUtf8`] where its bytes are not UTF-8.
    pub fn text(&self, within: &'static str) -> Result<String, Error> {
        let (bytes, start) = self.run()?;
        let text = std::str::from_utf8(bytes).map_err(|error| Error::NotUtf8 {
            within,
            at: start + error.valid_up_to(),
        })?;
        Ok(text.to_owned())
    }

    /// The field's run as bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is no length-delimited run.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.run()?.0.to_vec())
    }

    /// The field's run as bytes of the input itself, copied nowhere: what a
    /// caller takes a secret by, straight into the box it is kept in.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is no length-delimited run.
    pub fn borrowed(&self) -> Result<&'a [u8], Error> {
        Ok(self.run()?.0)
    }

    /// The field's run and where it begins.
    fn run(&self) -> Result<(&'a [u8], usize), Error> {
        match self.payload {
            Payload::Delimited(bytes, start) => Ok((bytes, start)),
            _ => Err(self.mistyped(A_LENGTH_DELIMITED_RUN)),
        }
    }

    /// The error for a field whose wire type is not the `expected` its
    /// schema gives it.
    fn mistyped(&self, expected: &'static str) -> Error {
        Error::Mistyped {
            within: self.within,
            at: self.at,
            number: self.number,
            found: self.payload.kind(),
            expected,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_leb128::{unsigned_length, write_unsigned};

    use super::{
        Error, Fields, delimited_len, key_len, packed_fixed64_len, put_delimited,
        put_delimited_head, put_fixed64, put_packed_fixed64, put_varint_field, varint_field_len,
    };

    /// What `bytes` read as a message named "m" holds, field by field, or
    /// the first error.
    fn read_all(bytes: &[u8]) -> Result<Vec<(u32, usize)>, Error> {
        let mut fields = Fields::of(bytes, "m");
        let mut read = Vec::new();
        while let Some(field) = fields.next_field()? {
            read.push((field.number(), field.at()));
        }
        Ok(read)
    }

    /// Verifies: REQ-FORMAT-253. Technique: boundary. Oracle: specification.
    /// protobuf's encoding guide: seven bits a byte, ten bytes for 64 bits;
    /// 300 is `ac 02`.
    #[test]
    fn a_varint_takes_one_byte_per_seven_bits() {
        for (value, len) in [
            (0, 1),
            (1, 1),
            (0x7f, 1),
            (0x80, 2),
            (0x3fff, 2),
            (0x4000, 3),
            (u64::from(u32::MAX), 5),
            (u64::MAX >> 1, 9),
            (u64::MAX, 10),
        ] {
            let mut out = Vec::new();
            write_unsigned(&mut out, value);
            assert_eq!(out.len(), len, "{value}");
            assert_eq!(unsigned_length(value), len, "{value}");
        }
        let mut out = Vec::new();
        write_unsigned(&mut out, 300);
        assert_eq!(out, [0xac, 0x02]);
    }

    /// Verifies: REQ-FORMAT-252, REQ-FORMAT-253. Technique: boundary. Oracle: relation.
    /// A varint written reads back as itself, and a longer form than the
    /// shortest still reads as its value.
    #[test]
    fn a_varint_written_reads_back_whole() {
        for value in [0, 1, 150, 1 << 35, u64::MAX >> 1, u64::MAX] {
            // Field 1 as a varint: the key 0x08 and the value.
            let mut out = vec![0x08];
            write_unsigned(&mut out, value);
            let mut fields = Fields::of(&out, "a test's message");
            let field = fields.next_field().expect("a field").expect("one");
            assert_eq!((field.number(), field.at()), (1, 0));
            assert_eq!(field.varint(), Ok(value));
            assert!(fields.next_field().expect("the end").is_none());
        }
        // Not the shortest form, and still the value: protobuf allows it.
        let mut fields = Fields::of(&[0x08, 0x81, 0x80, 0x00], "a test's message");
        let field = fields.next_field().expect("a field").expect("one");
        assert_eq!(field.varint(), Ok(1));
        assert_eq!(fields.start(), 0);
    }

    /// Verifies: REQ-FORMAT-253. Technique: partition. Oracle: specification.
    /// protobuf's encoding guide: each wire type written as its key and its
    /// payload, and read back by number, place and type.
    #[test]
    fn every_wire_type_written_reads_back_where_it_was() {
        let mut out = Vec::new();
        put_varint_field(&mut out, 1, 150);
        put_fixed64(&mut out, 2, 0x0102_0304_0506_0708);
        put_delimited(&mut out, 3, b"text");
        put_delimited_head(&mut out, 4, 2);
        put_varint_field(&mut out, 1, 7);
        // Four fixed bytes of field 5, which is read past.
        out.extend_from_slice(&[0x2d, 1, 2, 3, 4]);
        assert_eq!(out[..3], [0x08, 0x96, 0x01], "150 as the guide writes it");
        assert_eq!(key_len(15), 1);
        assert_eq!(key_len(16), 2);
        assert_eq!(delimited_len(3, 4), 6);
        assert_eq!(varint_field_len(1, 150), 3);
        assert_eq!(varint_field_len(16, 1), 3);
        let mut fields = Fields::of(&out, "m");
        let varint = fields.next_field().expect("read").expect("a field");
        assert_eq!(
            (varint.number(), varint.at(), varint.varint()),
            (1, 0, Ok(150))
        );
        let fixed = fields.next_field().expect("read").expect("a field");
        assert_eq!(fixed.fixed64(), Ok(0x0102_0304_0506_0708));
        let text = fields.next_field().expect("read").expect("a field");
        assert_eq!(text.text("the text"), Ok("text".to_owned()));
        assert_eq!(text.bytes(), Ok(b"text".to_vec()));
        assert_eq!(text.borrowed(), Ok(&b"text"[..]));
        let inner = fields.next_field().expect("read").expect("a field");
        let mut message = inner.message("the inner message").expect("a run");
        assert_eq!(message.start(), 20);
        let field = message.next_field().expect("read").expect("a field");
        assert_eq!((field.number(), field.at(), field.varint()), (1, 20, Ok(7)));
        assert!(message.next_field().expect("the end").is_none());
        let four = fields.next_field().expect("read").expect("a field");
        assert_eq!((four.number(), four.at()), (5, 22));
        assert!(fields.next_field().expect("the end").is_none());
    }

    /// Verifies: REQ-FORMAT-253. Technique: partition. Oracle: specification.
    /// A field of a wire type its schema does not give it is refused by
    /// every accessor, naming what it is and what was asked.
    #[test]
    fn a_field_of_another_wire_type_is_refused_by_its_accessor() {
        let bytes = [
            0x08, 0x01, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0x1a, 0x00, 0x25, 0, 0, 0, 0,
        ];
        let mut fields = Fields::of(&bytes, "m");
        let varint = fields.next_field().expect("read").expect("a field");
        let fixed = fields.next_field().expect("read").expect("a field");
        let run = fields.next_field().expect("read").expect("a field");
        let four = fields.next_field().expect("read").expect("a field");
        let said = |error: Error| error.to_string();
        assert_eq!(
            varint.bytes().map_err(said),
            Err(
                "m has field 1 at byte 0 as a varint, where its schema has a length-delimited run"
                    .to_owned()
            )
        );
        assert_eq!(
            fixed.varint().map_err(said),
            Err(
                "m has field 2 at byte 2 as eight fixed bytes, where its schema has a varint"
                    .to_owned()
            )
        );
        assert_eq!(
            run.fixed64().map_err(said),
            Err(
                "m has field 3 at byte 11 as a length-delimited run, where its schema has eight \
                 fixed bytes"
                    .to_owned()
            )
        );
        assert_eq!(
            four.message("x").map(|_| ()).map_err(said),
            Err(
                "m has field 4 at byte 13 as four fixed bytes, where its schema has a \
                 length-delimited run"
                    .to_owned()
            )
        );
        assert!(matches!(
            four.borrowed(),
            Err(Error::Mistyped { number: 4, .. })
        ));
        assert!(matches!(
            four.text("x"),
            Err(Error::Mistyped { number: 4, .. })
        ));
    }

    /// Verifies: REQ-FORMAT-252. Technique: partition, boundary. Oracle: specification.
    /// protobuf's encoding guide: every input that is no message is refused
    /// at the byte it begins, saying why.
    #[test]
    fn what_is_no_message_is_refused_where_it_is() {
        let cases: [(&[u8], &str); 13] = [
            (&[0x08], "m ends inside a varint begun at byte 1"),
            (&[0x80], "m ends inside a varint begun at byte 0"),
            (
                &[0x09, 1, 2],
                "m ends inside eight fixed bytes begun at byte 1",
            ),
            (&[0x0d, 1], "m ends inside four fixed bytes begun at byte 1"),
            (
                &[0x0a, 0x03, 1],
                "m has a length of 3 bytes at byte 1, where 1 remain",
            ),
            (
                &[
                    0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
                ],
                "m has a length of 18446744073709551615 bytes at byte 1, where 0 remain",
            ),
            (
                &[
                    0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
                ],
                "m has a varint at byte 1 longer than ten bytes or 64 bits",
            ),
            (
                &[
                    0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
                ],
                "m has a varint at byte 1 longer than ten bytes or 64 bits",
            ),
            (
                &[
                    0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
                ],
                "m has a varint at byte 1 longer than ten bytes or 64 bits",
            ),
            (
                &[0x00],
                "m has field number 0 at byte 0, outside 1 to 536870911",
            ),
            (
                &[0x80, 0x80, 0x80, 0x80, 0x10],
                "m has field number 536870912 at byte 0, outside 1 to 536870911",
            ),
            (
                &[0x0c],
                "m has a group at byte 0 (wire type 4), which proto3 does not write",
            ),
            (
                &[0x0e],
                "m has wire type 6 at byte 0, which protobuf does not define",
            ),
        ];
        for (bytes, said) in cases {
            assert_eq!(
                read_all(bytes).map_err(|error| error.to_string()),
                Err(said.to_owned()),
                "{bytes:02x?}"
            );
        }
        // The largest field number protobuf allows, and the end of a
        // message exactly at a run's end.
        assert_eq!(
            read_all(&[0xf8, 0xff, 0xff, 0xff, 0x0f, 0x00]),
            Ok(vec![(536_870_911, 0)])
        );
        assert_eq!(read_all(&[0x0a, 0x01, 0x07]), Ok(vec![(1, 0)]));
        // A string that is not UTF-8, at its first byte that is not.
        let mut fields = Fields::of(&[0x0a, 0x03, b'a', 0xc3, b'b'], "m");
        let field = fields.next_field().expect("read").expect("a field");
        assert_eq!(
            field.text("the string").map_err(|error| error.to_string()),
            Err("the string is not UTF-8 from byte 3".to_owned())
        );
    }

    /// Verifies: REQ-FORMAT-253. Technique: partition, boundary. Oracle:
    /// specification -- protobuf's encoding guide, "Packed Repeated
    /// Fields": a repeated `fixed64` packed in one run of eight bytes a
    /// value, none written where there is no value, and a reader that takes
    /// a value a field alike; a run that ends inside a value refused where
    /// the value begins.
    #[test]
    fn eight_byte_values_are_packed_and_read_packed_or_one_a_field() {
        let mut out = Vec::new();
        put_packed_fixed64(&mut out, 6, &[]);
        assert_eq!(out, Vec::<u8>::new());
        assert_eq!(packed_fixed64_len(6, 0), 0);
        put_packed_fixed64(&mut out, 6, &[1, u64::MAX]);
        assert_eq!(out.len(), packed_fixed64_len(6, 2));
        assert_eq!(
            out,
            [
                [0x32, 16].as_slice(),
                &1_u64.to_le_bytes(),
                &u64::MAX.to_le_bytes()
            ]
            .concat()
        );
        put_fixed64(&mut out, 6, 7);
        let mut values = Vec::new();
        let mut fields = Fields::of(&out, "m");
        while let Some(field) = fields.next_field().expect("a field") {
            field.fixed64s(&mut values).expect("eight-byte values");
        }
        assert_eq!(values, [1, u64::MAX, 7]);
        let mut cut = Vec::new();
        put_delimited(&mut cut, 6, &[0; 12]);
        let field = Fields::of(&cut, "m")
            .next_field()
            .expect("a field")
            .expect("one");
        assert_eq!(
            field.fixed64s(&mut values),
            Err(Error::Truncated {
                within: "m",
                at: 10,
                inside: "eight fixed bytes"
            })
        );
        let mut varint = Vec::new();
        put_varint_field(&mut varint, 6, 1);
        let field = Fields::of(&varint, "m")
            .next_field()
            .expect("a field")
            .expect("one");
        assert!(matches!(
            field.fixed64s(&mut values),
            Err(Error::Mistyped {
                expected: "eight fixed bytes, or a packed run of them",
                ..
            })
        ));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-FORMAT-252. Technique: property. Oracle: invariant.
        /// Any bytes are read field by field or refused, never past their
        /// end, every field and every error at a byte within them.
        #[test]
        fn any_bytes_are_read_or_refused_within_themselves(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
        ) {
            match read_all(&bytes) {
                Ok(read) => {
                    for (_, at) in read {
                        proptest::prop_assert!(at < bytes.len());
                    }
                }
                Err(error) => proptest::prop_assert!(!error.to_string().is_empty()),
            }
        }

        /// Verifies: REQ-FORMAT-253. Technique: property. Oracle: relation.
        /// Fields written read back as their numbers, places and values.
        #[test]
        fn fields_written_read_back(
            values in proptest::collection::vec(
                (1..=536_870_911_u32, proptest::prelude::any::<u64>(),
                 proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8)),
                0..8,
            ),
        ) {
            let mut out = Vec::new();
            for (number, value, run) in &values {
                put_varint_field(&mut out, *number, *value);
                put_delimited(&mut out, *number, run);
            }
            let mut fields = Fields::of(&out, "m");
            for (number, value, run) in &values {
                let varint = fields.next_field().expect("read").expect("a field");
                proptest::prop_assert_eq!((varint.number(), varint.varint()), (*number, Ok(*value)));
                let delimited = fields.next_field().expect("read").expect("a field");
                proptest::prop_assert_eq!(delimited.number(), *number);
                proptest::prop_assert_eq!(delimited.borrowed(), Ok(run.as_slice()));
            }
            proptest::prop_assert!(fields.next_field().expect("the end").is_none());
        }
    }
}
