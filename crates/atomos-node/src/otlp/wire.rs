// SPDX-License-Identifier: Apache-2.0

//! Protocol buffers' binary wire format, as much of it as OpenTelemetry's
//! logs take: a field's key, a varint, eight fixed bytes and a
//! length-delimited run written, and a message read field by field, every
//! place counted from the start of the whole input so that an error says
//! where (<https://protobuf.dev/programming-guides/encoding/>).
//!
//! A field's key is a varint of its number shifted left by three and its
//! wire type below: 0 a varint, 1 eight fixed bytes (`fixed64`), 2 a length
//! and that many bytes (a string, bytes or a message), 5 four fixed bytes
//! (`fixed32`). Wire types 3 and 4 open and close a group, which proto3
//! does not write; 6 and 7 are undefined. A varint is seven bits a byte,
//! least significant first, the top bit set on every byte but the last: ten
//! bytes at most for 64 bits.

use super::Error;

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

/// The most bytes a varint of 64 bits takes.
const LONGEST_VARINT: usize = 10;

/// What the readers say a varint is, in an error.
const A_VARINT: &str = "a varint";

/// What the readers say eight fixed bytes are, in an error.
const EIGHT_FIXED_BYTES: &str = "eight fixed bytes";

/// What the readers say a length-delimited run is, in an error.
const A_LENGTH_DELIMITED_RUN: &str = "a length-delimited run";

/// What the readers say four fixed bytes are, in an error.
const FOUR_FIXED_BYTES: &str = "four fixed bytes";

/// How many bytes `value` takes as a varint.
pub(super) fn varint_len(value: u64) -> usize {
    // One byte per seven significant bits, and one for zero.
    let mut len = 1;
    let mut rest = value >> 7;
    while rest != 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// `value` appended as a varint.
pub(super) fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    // The low byte of what is left, its top bit the continuation's.
    while value >= 0x80 {
        out.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    out.push(value.to_le_bytes()[0]);
}

/// How many bytes the key of field `number` takes.
pub(super) fn key_len(number: u32) -> usize {
    varint_len(u64::from(number) << 3)
}

/// How many bytes field `number` takes as a length-delimited run of `len`
/// bytes: its key, the length, the bytes.
pub(super) fn delimited_len(number: u32, len: usize) -> usize {
    key_len(number) + varint_len(len as u64) + len
}

/// Field `number` appended as a length-delimited run of `bytes`.
pub(super) fn put_delimited(out: &mut Vec<u8>, number: u32, bytes: &[u8]) {
    put_delimited_head(out, number, bytes.len());
    out.extend_from_slice(bytes);
}

/// The key and the length of field `number` appended, a run of `len` bytes
/// the caller appends next: how a message is written inside another.
pub(super) fn put_delimited_head(out: &mut Vec<u8>, number: u32, len: usize) {
    put_varint(out, (u64::from(number) << 3) | LENGTH_DELIMITED);
    put_varint(out, len as u64);
}

/// Field `number` appended as a varint of `value`.
pub(super) fn put_varint_field(out: &mut Vec<u8>, number: u32, value: u64) {
    put_varint(out, (u64::from(number) << 3) | VARINT);
    put_varint(out, value);
}

/// Field `number` appended as eight fixed bytes of `value`, little-endian.
pub(super) fn put_fixed64(out: &mut Vec<u8>, number: u32, value: u64) {
    put_varint(out, (u64::from(number) << 3) | FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

/// A message's bytes, read field by field.
#[derive(Debug)]
pub(super) struct Fields<'a> {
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
pub(super) struct Field<'a> {
    /// The field's number.
    pub(super) number: u32,
    /// Where its key begins in the whole input.
    pub(super) at: usize,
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
    pub(super) fn of(bytes: &'a [u8], within: &'static str) -> Self {
        Self {
            bytes,
            start: 0,
            position: 0,
            within,
        }
    }

    /// Where the message begins in the whole input.
    pub(super) fn start(&self) -> usize {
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
    pub(super) fn next(&mut self) -> Result<Option<Field<'a>>, Error> {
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

    /// The next varint.
    fn varint(&mut self) -> Result<u64, Error> {
        let at = self.here();
        let mut value = 0_u64;
        for index in 0..LONGEST_VARINT {
            let byte = *self.bytes.get(self.position).ok_or(Error::Truncated {
                within: self.within,
                at,
                inside: A_VARINT,
            })?;
            self.position += 1;
            // The tenth byte carries bit 63 alone.
            if index == LONGEST_VARINT - 1 && byte > 1 {
                break;
            }
            value |= u64::from(byte & 0x7f) << (7 * index);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::Overlong {
            within: self.within,
            at,
        })
    }
}

impl<'a> Field<'a> {
    /// The field's varint.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is no varint.
    pub(super) fn varint(&self) -> Result<u64, Error> {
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
    pub(super) fn fixed64(&self) -> Result<u64, Error> {
        match self.payload {
            Payload::Fixed64(value) => Ok(value),
            _ => Err(self.mistyped(EIGHT_FIXED_BYTES)),
        }
    }

    /// The field's run as the message `within` names.
    ///
    /// # Errors
    ///
    /// [`Error::Mistyped`] where the field is no length-delimited run.
    pub(super) fn message(&self, within: &'static str) -> Result<Fields<'a>, Error> {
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
    pub(super) fn text(&self, within: &'static str) -> Result<String, Error> {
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
    pub(super) fn bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.run()?.0.to_vec())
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
    use super::{Fields, put_varint, varint_len};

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
            put_varint(&mut out, value);
            assert_eq!(out.len(), len, "{value}");
            assert_eq!(varint_len(value), len, "{value}");
        }
        let mut out = Vec::new();
        put_varint(&mut out, 300);
        assert_eq!(out, [0xac, 0x02]);
    }

    #[test]
    fn a_varint_written_reads_back_whole() {
        for value in [0, 1, 150, 1 << 35, u64::MAX >> 1, u64::MAX] {
            // Field 1 as a varint: the key 0x08 and the value.
            let mut out = vec![0x08];
            put_varint(&mut out, value);
            let mut fields = Fields::of(&out, "a test's message");
            let field = fields.next().expect("a field").expect("one");
            assert_eq!((field.number, field.at), (1, 0));
            assert_eq!(field.varint(), Ok(value));
            assert!(fields.next().expect("the end").is_none());
        }
        // Not the shortest form, and still the value: protobuf allows it.
        let mut fields = Fields::of(&[0x08, 0x81, 0x80, 0x00], "a test's message");
        let field = fields.next().expect("a field").expect("one");
        assert_eq!(field.varint(), Ok(1));
        assert_eq!(fields.start(), 0);
    }
}
