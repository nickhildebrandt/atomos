// SPDX-License-Identifier: Apache-2.0

//! A message's body read field by field -- the integers in network byte
//! order and the strings ended by a zero byte that every message is made
//! of -- and why one that does not read is refused.
//!
//! A reader takes exactly the fields its message has and then insists that
//! nothing is left: a body with bytes after its last field is refused as
//! malformed, never read in part.

use std::fmt;

atomos_error::error! {
    /// Why a message's body was refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The body ended before one of its fields.
        #[error("{tag} ends before its {field}")]
        Truncated {
            /// The message's type.
            tag: Tag,
            /// The field it ended before.
            field: &'static str,
        },
        /// A string ran to the end of the body without its zero byte.
        #[error("{tag} has a {field} without the zero byte that ends it")]
        Unterminated {
            /// The message's type.
            tag: Tag,
            /// The string.
            field: &'static str,
        },
        /// Bytes followed the last field.
        #[error("{tag} has {bytes} bytes after its last field")]
        Trailing {
            /// The message's type.
            tag: Tag,
            /// How many bytes were left.
            bytes: usize,
        },
        /// The type byte is none of those this side of the protocol sends.
        #[error("{tag} is no message of this side of the protocol")]
        Unknown {
            /// The type byte.
            tag: Tag,
        },
        /// A field holds a value outside what the protocol defines for it.
        #[error("{tag} has a {field} outside what the protocol defines")]
        Value {
            /// The message's type.
            tag: Tag,
            /// The field.
            field: &'static str,
        },
    }
}

/// A message's type byte, said as the protocol's documentation writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag(pub u8);

impl fmt::Display for Tag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_ascii_graphic() {
            write!(formatter, "the message '{}'", char::from(self.0))
        } else {
            write!(formatter, "the message of type byte {}", self.0)
        }
    }
}

/// A body being read, from its first field to its last.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    tag: Tag,
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// The body of the message `tag`.
    pub(crate) fn new(tag: u8, body: &'a [u8]) -> Self {
        Self {
            tag: Tag(tag),
            rest: body,
        }
    }

    /// The message's type, for an error of the caller's.
    pub(crate) fn tag(&self) -> Tag {
        self.tag
    }

    /// The next `count` bytes.
    pub(crate) fn bytes(&mut self, count: usize, field: &'static str) -> Result<&'a [u8], Error> {
        if self.rest.len() < count {
            return Err(Error::Truncated {
                tag: self.tag,
                field,
            });
        }
        let (taken, rest) = self.rest.split_at(count);
        self.rest = rest;
        Ok(taken)
    }

    /// The next byte.
    pub(crate) fn byte(&mut self, field: &'static str) -> Result<u8, Error> {
        Ok(self.bytes(1, field)?[0])
    }

    /// The next two bytes, an unsigned integer in network byte order.
    pub(crate) fn u16(&mut self, field: &'static str) -> Result<u16, Error> {
        let bytes = self.bytes(2, field)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// The next four bytes, an unsigned integer in network byte order.
    pub(crate) fn u32(&mut self, field: &'static str) -> Result<u32, Error> {
        let bytes = self.bytes(4, field)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// The next four bytes, a signed integer in network byte order.
    pub(crate) fn i32(&mut self, field: &'static str) -> Result<i32, Error> {
        Ok(self.u32(field)?.cast_signed())
    }

    /// A count of two bytes. The protocol documents it as a signed 16-bit
    /// integer, and PostgreSQL reads and writes it unsigned: a statement
    /// takes up to 65535 parameters.
    pub(crate) fn count(&mut self, field: &'static str) -> Result<usize, Error> {
        Ok(usize::from(self.u16(field)?))
    }

    /// The next string, its zero byte taken but not returned.
    pub(crate) fn string(&mut self, field: &'static str) -> Result<&'a [u8], Error> {
        let Some(end) = self.rest.iter().position(|&byte| byte == 0) else {
            return Err(Error::Unterminated {
                tag: self.tag,
                field,
            });
        };
        let string = &self.rest[..end];
        self.rest = &self.rest[end + 1..];
        Ok(string)
    }

    /// Whatever is left, taken whole.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.rest)
    }

    /// Whether nothing is left.
    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The refusal of a value outside the protocol's.
    pub(crate) fn value(&self, field: &'static str) -> Error {
        Error::Value {
            tag: self.tag,
            field,
        }
    }

    /// The end of the body: nothing may be left.
    pub(crate) fn end(&self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Trailing {
                tag: self.tag,
                bytes: self.rest.len(),
            })
        }
    }
}

/// A body being written, field by field.
#[derive(Debug, Clone, Default)]
pub(crate) struct Writer {
    body: Vec<u8>,
}

impl Writer {
    /// A byte.
    pub(crate) fn byte(&mut self, byte: u8) -> &mut Self {
        self.body.push(byte);
        self
    }

    /// Two bytes in network byte order.
    pub(crate) fn u16(&mut self, value: u16) -> &mut Self {
        self.body.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Four bytes in network byte order.
    pub(crate) fn u32(&mut self, value: u32) -> &mut Self {
        self.body.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// A string and the zero byte that ends it.
    pub(crate) fn string(&mut self, string: &[u8]) -> &mut Self {
        self.body.extend_from_slice(string);
        self.body.push(0);
        self
    }

    /// Bytes as they are.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.body.extend_from_slice(bytes);
        self
    }

    /// The message: its type byte, its length and the body written.
    pub(crate) fn message(&self, tag: u8) -> Vec<u8> {
        crate::frame::write(tag, &self.body)
    }

    /// The body alone.
    pub(crate) fn into_body(self) -> Vec<u8> {
        self.body
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Reader, Tag, Writer};

    #[test]
    fn a_tag_is_said_as_the_documentation_writes_it() {
        assert_eq!(Tag(b'Q').to_string(), "the message 'Q'");
        assert_eq!(Tag(0).to_string(), "the message of type byte 0");
    }

    #[test]
    fn every_field_kind_is_read_back() {
        let mut writer = Writer::default();
        writer
            .byte(7)
            .u16(0xFFFF)
            .u32(0x8000_0000)
            .string(b"name")
            .bytes(b"rest");
        let body = writer.into_body();
        let mut reader = Reader::new(b'X', &body);
        assert_eq!(reader.tag(), Tag(b'X'));
        assert_eq!(reader.byte("byte"), Ok(7));
        assert_eq!(reader.i32("negative").map(|_| ()), Ok(()));
        let mut reader = Reader::new(b'X', &body[1..]);
        assert_eq!(reader.u16("two"), Ok(0xFFFF));
        assert_eq!(reader.i32("four"), Ok(i32::MIN));
        assert_eq!(reader.string("name"), Ok(&b"name"[..]));
        assert!(!reader.is_empty());
        assert_eq!(
            reader.end(),
            Err(Error::Trailing {
                tag: Tag(b'X'),
                bytes: 4
            })
        );
        assert_eq!(reader.rest(), b"rest");
        assert!(reader.is_empty());
        assert_eq!(reader.end(), Ok(()));
    }

    #[test]
    fn a_body_that_ends_early_names_its_field() {
        let mut reader = Reader::new(b'Z', b"\x01");
        assert_eq!(
            reader.u32("length"),
            Err(Error::Truncated {
                tag: Tag(b'Z'),
                field: "length"
            })
        );
        assert_eq!(
            reader.string("name"),
            Err(Error::Unterminated {
                tag: Tag(b'Z'),
                field: "name"
            })
        );
        assert_eq!(
            Error::Unterminated {
                tag: Tag(b'Z'),
                field: "name"
            }
            .to_string(),
            "the message 'Z' has a name without the zero byte that ends it"
        );
    }

    #[test]
    fn a_count_is_read_unsigned_as_postgresql_reads_it() {
        let mut reader = Reader::new(b'B', b"\xff\xff");
        assert_eq!(reader.count("count of formats"), Ok(65_535));
        let mut reader = Reader::new(b'B', b"\x00\x02");
        assert_eq!(reader.count("count"), Ok(2));
        let mut reader = Reader::new(b'B', b"\x00");
        assert!(reader.count("count").is_err());
    }

    #[test]
    fn a_written_message_carries_its_type_and_length() {
        let mut writer = Writer::default();
        writer.string(b"x");
        assert_eq!(writer.message(b'C'), b"C\0\0\0\x06x\0");
    }
}
