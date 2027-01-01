// SPDX-License-Identifier: Apache-2.0

//! `GVariant`'s serialisation, read: the format GLib writes a value in to a
//! file -- a dconf database's values and a compiled schema's defaults are
//! `GVariants` inside a GVDB file ([`crate::gvdb`]) -- and the reader that
//! turns one into the D-Bus value the portal answers with.
//!
//! **The standard.** GLib's "`GVariant` Serialisation" (Desrosiers' and
//! Lortie's paper, `docs/reference/glib/gvariant-specification-1.0`) and
//! `glib/gvariant-serialiser.c`: every type has an alignment and is of a
//! fixed size or not; a container lays its children out in order, each at
//! its alignment, padding zero, and says where those of a variable size end
//! by framing offsets at its own end, each as wide as the container's size
//! needs (one byte up to 255 bytes, two up to 65,535, then four and eight);
//! a variant is its child's bytes, a zero byte and the child's type.
//!
//! **Only the normal form is read.** GLib reads any bytes, and where they
//! break the format it hands back a default value -- an empty string, a
//! zero -- that the file never said. A dconf database and a compiled schema
//! are written by GLib in the normal form, so bytes that are not are a
//! damaged file, and a value that is refused rather than guessed: padding
//! that is not zero, a boolean other than 0 or 1, a string without its
//! closing zero or with one inside, offsets that point outside their
//! container or backwards, and a fixed-size value of another size.
//!
//! **What D-Bus has no form for is refused**, as [`Error::Unrepresentable`]:
//! a maybe (`m`), which D-Bus has no type for, the empty tuple `()`, which
//! no D-Bus signature can say, and a handle (`h`), which in a file is a
//! number that indexes no descriptor. So is a value D-Bus's own rules
//! refuse though `GVariant`'s allow it -- a dictionary entry outside an
//! array, more than 32 arrays or structures nested, more than 64
//! containers with the variants around them -- held by atomos-dbus's own
//! writer: a value read is one the portal can send inside the
//! [`AROUND`] containers an answer puts around it. The portal serves a
//! setting of such a value as its default.

use atomos_dbus::marshalling::Endianness;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::{Signature, Type};
use atomos_dbus::value::{Array, Value};

/// How deep types may nest, containers and variants together: GLib's own
/// bound, `G_VARIANT_MAX_RECURSION_DEPTH`.
pub const DEEPEST: usize = 128;

/// The containers an answer may put around a value read, which D-Bus counts
/// towards its 64: `ReadAll`'s `a{sa{sv}}` puts five, and three are spare.
pub const AROUND: usize = 8;

atomos_error::error! {
    /// Why bytes are no value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A type that breaks the grammar of `GVariant`'s types.
        #[error("{0:?} is no complete GVariant type")]
        Type(String),
        /// Types or values nested deeper than [`DEEPEST`].
        #[error("the value nests deeper than {DEEPEST}")]
        TooDeep,
        /// A value of a fixed size whose bytes are of another.
        #[error("a value of {kind} is {size} bytes, not {expected}")]
        Size {
            /// The type.
            kind: String,
            /// The bytes there are.
            size: usize,
            /// The bytes the type has.
            expected: usize,
        },
        /// A boolean other than 0 or 1.
        #[error("a boolean is {0}, neither 0 nor 1")]
        Boolean(u8),
        /// A string without its closing zero, with a zero inside, or not UTF-8.
        #[error("a string is not closed by its one zero byte, or is not UTF-8")]
        String,
        /// An object path or a signature that breaks its grammar.
        #[error("{0:?} breaks the grammar of its type")]
        Name(String),
        /// Padding that is not zero.
        #[error("padding before a value is not zero")]
        Padding,
        /// Framing offsets that point outside their container or backwards, or
        /// that do not fill it.
        #[error("the framing offsets of a {0} do not frame it")]
        Framing(String),
        /// A variant with no zero byte before its type.
        #[error("a variant names no type")]
        Untyped,
        /// A value D-Bus has no form for.
        #[error("a value of {0} has no D-Bus form")]
        Unrepresentable(String),
    }
}

/// A `GVariant` type: D-Bus's, and the maybe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `b`.
    Boolean,
    /// `y`.
    Byte,
    /// `n`.
    Int16,
    /// `q`.
    Uint16,
    /// `i`.
    Int32,
    /// `u`.
    Uint32,
    /// `x`.
    Int64,
    /// `t`.
    Uint64,
    /// `h`.
    Handle,
    /// `d`.
    Double,
    /// `s`.
    String,
    /// `o`.
    ObjectPath,
    /// `g`.
    Signature,
    /// `v`.
    Variant,
    /// `m`: nothing, or one value of its type.
    Maybe(Box<Kind>),
    /// `a`.
    Array(Box<Kind>),
    /// `(...)`, of no member or more.
    Tuple(Vec<Kind>),
    /// `{..}`: a basic key and a value.
    DictEntry(Box<Kind>, Box<Kind>),
}

impl Kind {
    /// The one complete type `text` says, whole.
    ///
    /// # Errors
    ///
    /// [`Error::Type`] for text that is not exactly one complete type, and
    /// [`Error::TooDeep`] for one nested deeper than [`DEEPEST`].
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut rest = text.as_bytes();
        let kind = Self::next(&mut rest, text, 0)?;
        if rest.is_empty() {
            Ok(kind)
        } else {
            Err(Error::Type(text.to_owned()))
        }
    }

    /// The next complete type at the start of `rest`, taken off it.
    fn next(rest: &mut &[u8], text: &str, depth: usize) -> Result<Self, Error> {
        if depth > DEEPEST {
            return Err(Error::TooDeep);
        }
        let unexpected = || Error::Type(text.to_owned());
        let (&first, tail) = rest.split_first().ok_or_else(unexpected)?;
        *rest = tail;
        Ok(match first {
            b'b' => Self::Boolean,
            b'y' => Self::Byte,
            b'n' => Self::Int16,
            b'q' => Self::Uint16,
            b'i' => Self::Int32,
            b'u' => Self::Uint32,
            b'x' => Self::Int64,
            b't' => Self::Uint64,
            b'h' => Self::Handle,
            b'd' => Self::Double,
            b's' => Self::String,
            b'o' => Self::ObjectPath,
            b'g' => Self::Signature,
            b'v' => Self::Variant,
            b'm' => Self::Maybe(Box::new(Self::next(rest, text, depth + 1)?)),
            b'a' => Self::Array(Box::new(Self::next(rest, text, depth + 1)?)),
            b'(' => {
                let mut members = Vec::new();
                loop {
                    match rest.first() {
                        Some(b')') => {
                            *rest = &rest[1..];
                            break Self::Tuple(members);
                        }
                        Some(_) => members.push(Self::next(rest, text, depth + 1)?),
                        None => return Err(unexpected()),
                    }
                }
            }
            b'{' => {
                let key = Self::next(rest, text, depth + 1)?;
                if !key.is_basic() {
                    return Err(unexpected());
                }
                let value = Self::next(rest, text, depth + 1)?;
                match rest.split_first() {
                    Some((b'}', tail)) => *rest = tail,
                    _ => return Err(unexpected()),
                }
                Self::DictEntry(Box::new(key), Box::new(value))
            }
            _ => return Err(unexpected()),
        })
    }

    /// Whether it is a basic type, as a dictionary's key must be.
    const fn is_basic(&self) -> bool {
        !matches!(
            self,
            Self::Variant | Self::Maybe(_) | Self::Array(_) | Self::Tuple(_) | Self::DictEntry(..)
        )
    }

    /// The boundary a value of it begins at.
    fn alignment(&self) -> usize {
        match self {
            Self::Boolean | Self::Byte | Self::String | Self::ObjectPath | Self::Signature => 1,
            Self::Int16 | Self::Uint16 => 2,
            Self::Int32 | Self::Uint32 | Self::Handle => 4,
            Self::Int64 | Self::Uint64 | Self::Double | Self::Variant => 8,
            Self::Maybe(element) | Self::Array(element) => element.alignment(),
            Self::Tuple(members) => members.iter().map(Self::alignment).max().unwrap_or(1),
            Self::DictEntry(key, value) => key.alignment().max(value.alignment()),
        }
    }

    /// The size every value of it has, where it has one.
    fn fixed_size(&self) -> Option<usize> {
        match self {
            Self::Boolean | Self::Byte => Some(1),
            Self::Int16 | Self::Uint16 => Some(2),
            Self::Int32 | Self::Uint32 | Self::Handle => Some(4),
            Self::Int64 | Self::Uint64 | Self::Double => Some(8),
            Self::String
            | Self::ObjectPath
            | Self::Signature
            | Self::Variant
            | Self::Maybe(_)
            | Self::Array(_) => None,
            Self::Tuple(members) => fixed_size_of(members, self.alignment()),
            Self::DictEntry(key, value) => {
                fixed_size_of(&[(**key).clone(), (**value).clone()], self.alignment())
            }
        }
    }

    /// The D-Bus type of a value of it: `None` for a maybe, the empty tuple
    /// and a handle, or a container of one.
    #[must_use]
    pub fn dbus(&self) -> Option<Type> {
        Some(match self {
            Self::Boolean => Type::Boolean,
            Self::Byte => Type::Byte,
            Self::Int16 => Type::Int16,
            Self::Uint16 => Type::Uint16,
            Self::Int32 => Type::Int32,
            Self::Uint32 => Type::Uint32,
            Self::Int64 => Type::Int64,
            Self::Uint64 => Type::Uint64,
            Self::Double => Type::Double,
            Self::String => Type::String,
            Self::ObjectPath => Type::ObjectPath,
            Self::Signature => Type::Signature,
            Self::Variant => Type::Variant,
            Self::Handle | Self::Maybe(_) => return None,
            Self::Array(element) => Type::Array(Box::new(element.dbus()?)),
            Self::Tuple(members) if members.is_empty() => return None,
            Self::Tuple(members) => {
                Type::Struct(members.iter().map(Self::dbus).collect::<Option<_>>()?)
            }
            Self::DictEntry(key, value) => {
                Type::DictEntry(Box::new(key.dbus()?), Box::new(value.dbus()?))
            }
        })
    }
}

impl std::fmt::Display for Kind {
    /// The type as `GVariant` writes it: `a{sv}`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let letter = match self {
            Self::Boolean => "b",
            Self::Byte => "y",
            Self::Int16 => "n",
            Self::Uint16 => "q",
            Self::Int32 => "i",
            Self::Uint32 => "u",
            Self::Int64 => "x",
            Self::Uint64 => "t",
            Self::Handle => "h",
            Self::Double => "d",
            Self::String => "s",
            Self::ObjectPath => "o",
            Self::Signature => "g",
            Self::Variant => "v",
            Self::Maybe(element) => return write!(formatter, "m{element}"),
            Self::Array(element) => return write!(formatter, "a{element}"),
            Self::Tuple(members) => {
                formatter.write_str("(")?;
                for member in members {
                    write!(formatter, "{member}")?;
                }
                return formatter.write_str(")");
            }
            Self::DictEntry(key, value) => return write!(formatter, "{{{key}{value}}}"),
        };
        formatter.write_str(letter)
    }
}

/// The size of a tuple of `members` aligned to `alignment`, where each of
/// them is of a fixed size: the empty tuple is one byte.
fn fixed_size_of(members: &[Kind], alignment: usize) -> Option<usize> {
    if members.is_empty() {
        return Some(1);
    }
    let mut size = 0;
    for member in members {
        size = aligned(size, member.alignment()) + member.fixed_size()?;
    }
    Some(aligned(size, alignment))
}

/// `offset` rounded up to `alignment`, a power of two.
const fn aligned(offset: usize, alignment: usize) -> usize {
    offset.next_multiple_of(alignment)
}

/// How wide a framing offset is in a container of `size` bytes.
const fn offset_size(size: usize) -> usize {
    if size > 0xffff_ffff {
        8
    } else if size > 0xffff {
        4
    } else if size > 0xff {
        2
    } else {
        1
    }
}

/// A variant's bytes, read: its type and its value as D-Bus says it.
///
/// # Errors
///
/// [`Error`] for bytes that are no variant in the normal form, or whose
/// value has no D-Bus form.
pub fn read(bytes: &[u8], endianness: Endianness) -> Result<(Kind, Value), Error> {
    let (kind, value) = variant(bytes, endianness, 0)?;
    let wrapped = (0..AROUND).fold(value.clone(), |inner, _| Value::Variant(Box::new(inner)));
    atomos_dbus::marshalling::encode(&[wrapped], Endianness::Little, 0)
        .map_err(|_| Error::Unrepresentable(kind.to_string()))?;
    Ok((kind, value))
}

/// A variant's bytes: its child's, a zero byte and its type.
fn variant(bytes: &[u8], endianness: Endianness, depth: usize) -> Result<(Kind, Value), Error> {
    let separator = bytes
        .iter()
        .rposition(|&byte| byte == 0)
        .ok_or(Error::Untyped)?;
    let text = std::str::from_utf8(&bytes[separator + 1..])
        .map_err(|_| Error::Type(String::from_utf8_lossy(&bytes[separator + 1..]).into_owned()))?;
    let kind = Kind::read(text)?;
    let value = value(&kind, &bytes[..separator], endianness, depth + 1)?;
    Ok((kind, value))
}

/// The value of `kind` that `bytes` hold, whole.
///
/// # Errors
///
/// As [`read`].
pub fn value(
    kind: &Kind,
    bytes: &[u8],
    endianness: Endianness,
    depth: usize,
) -> Result<Value, Error> {
    if depth > DEEPEST {
        return Err(Error::TooDeep);
    }
    if let Some(expected) = kind.fixed_size()
        && bytes.len() != expected
    {
        return Err(Error::Size {
            kind: kind.to_string(),
            size: bytes.len(),
            expected,
        });
    }
    let unrepresentable = || Error::Unrepresentable(kind.to_string());
    Ok(match kind {
        Kind::Boolean => match bytes[0] {
            0 => Value::Boolean(false),
            1 => Value::Boolean(true),
            other => return Err(Error::Boolean(other)),
        },
        Kind::Byte => Value::Byte(bytes[0]),
        Kind::Int16 => Value::Int16(i16::from_ne_bytes(ordered(bytes, endianness))),
        Kind::Uint16 => Value::Uint16(u16::from_ne_bytes(ordered(bytes, endianness))),
        Kind::Int32 => Value::Int32(i32::from_ne_bytes(ordered(bytes, endianness))),
        Kind::Uint32 => Value::Uint32(u32::from_ne_bytes(ordered(bytes, endianness))),
        Kind::Int64 => Value::Int64(i64::from_ne_bytes(ordered(bytes, endianness))),
        Kind::Uint64 => Value::Uint64(u64::from_ne_bytes(ordered(bytes, endianness))),
        Kind::Double => Value::Double(f64::from_ne_bytes(ordered(bytes, endianness))),
        Kind::String => Value::String(text(bytes)?.to_owned()),
        Kind::ObjectPath => {
            let path = text(bytes)?;
            Value::ObjectPath(ObjectPath::read(path).map_err(|_| Error::Name(path.to_owned()))?)
        }
        Kind::Signature => {
            let signature = text(bytes)?;
            Value::Signature(
                Signature::read(signature).map_err(|_| Error::Name(signature.to_owned()))?,
            )
        }
        Kind::Variant => Value::Variant(Box::new(variant(bytes, endianness, depth)?.1)),
        Kind::Handle | Kind::Maybe(_) => return Err(unrepresentable()),
        Kind::Array(element) => {
            let element_type = element.dbus().ok_or_else(unrepresentable)?;
            let items = elements(element, bytes, endianness, depth)?;
            Value::Array(Array::new(element_type, items).map_err(|_| unrepresentable())?)
        }
        Kind::Tuple(members) if members.is_empty() => return Err(unrepresentable()),
        Kind::Tuple(members) => Value::Struct(fields(members, bytes, endianness, depth, kind)?),
        Kind::DictEntry(key, value) => {
            let members = [(**key).clone(), (**value).clone()];
            // One value for each of the two members.
            let mut pair = fields(&members, bytes, endianness, depth, kind)?.into_iter();
            let entry = pair.next().zip(pair.next());
            Value::DictEntry(Box::new(
                entry.ok_or_else(|| Error::Framing(kind.to_string()))?,
            ))
        }
    })
}

/// The `N` bytes of a number, in this machine's order.
fn ordered<const N: usize>(bytes: &[u8], endianness: Endianness) -> [u8; N] {
    let mut number = [0_u8; N];
    number.copy_from_slice(bytes);
    if endianness != Endianness::NATIVE {
        number.reverse();
    }
    number
}

/// A string's bytes: its text, closed by its one zero byte.
fn text(bytes: &[u8]) -> Result<&str, Error> {
    match bytes.split_last() {
        Some((0, text)) if !text.contains(&0) => {
            std::str::from_utf8(text).map_err(|_| Error::String)
        }
        _ => Err(Error::String),
    }
}

/// The framing offset that ends at `end` in `bytes`, `size` bytes wide.
fn offset_at(bytes: &[u8], end: usize, size: usize, endianness: Endianness) -> usize {
    let mut number = [0_u8; 8];
    let field = &bytes[end - size..end];
    match endianness {
        Endianness::Little => number[..size].copy_from_slice(field),
        Endianness::Big => number[8 - size..].copy_from_slice(field),
    }
    let number = match endianness {
        Endianness::Little => u64::from_le_bytes(number),
        Endianness::Big => u64::from_be_bytes(number),
    };
    usize::try_from(number).unwrap_or(usize::MAX)
}

/// Whether `bytes` from `from` to `to` are zero, as padding must be.
fn zero(bytes: &[u8], from: usize, to: usize) -> Result<(), Error> {
    if bytes
        .get(from..to)
        .is_some_and(|padding| padding.iter().all(|&byte| byte == 0))
    {
        Ok(())
    } else {
        Err(Error::Padding)
    }
}

/// An array's elements of `element`.
fn elements(
    element: &Kind,
    bytes: &[u8],
    endianness: Endianness,
    depth: usize,
) -> Result<Vec<Value>, Error> {
    let framing = || Error::Framing(format!("a{element}"));
    if let Some(size) = element.fixed_size() {
        if !bytes.len().is_multiple_of(size) {
            return Err(framing());
        }
        return bytes
            .chunks_exact(size)
            .map(|chunk| value(element, chunk, endianness, depth + 1))
            .collect();
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    // A container is at least as long as one offset of its width.
    let width = offset_size(bytes.len());
    let table = offset_at(bytes, bytes.len(), width, endianness);
    if table > bytes.len() - width || !(bytes.len() - table).is_multiple_of(width) {
        return Err(framing());
    }
    let count = (bytes.len() - table) / width;
    let mut items = Vec::with_capacity(count);
    let mut start = 0;
    for index in 0..count {
        let end = offset_at(bytes, table + (index + 1) * width, width, endianness);
        let begin = aligned(start, element.alignment());
        if begin > end || end > table {
            return Err(framing());
        }
        zero(bytes, start, begin)?;
        items.push(value(element, &bytes[begin..end], endianness, depth + 1)?);
        start = end;
    }
    Ok(items)
}

/// A tuple's or a dictionary entry's fields, `members` in order.
fn fields(
    members: &[Kind],
    bytes: &[u8],
    endianness: Endianness,
    depth: usize,
    kind: &Kind,
) -> Result<Vec<Value>, Error> {
    let framing = || Error::Framing(kind.to_string());
    let width = offset_size(bytes.len());
    // Where the framing offsets not yet read begin: they are read from the
    // end backwards, one for each member of a variable size but the last.
    let mut offsets = bytes.len();
    let mut start = 0;
    let mut values = Vec::with_capacity(members.len());
    for (index, member) in members.iter().enumerate() {
        let begin = aligned(start, member.alignment());
        let end = if let Some(size) = member.fixed_size() {
            begin + size
        } else if index + 1 == members.len() {
            offsets
        } else {
            if offsets < width {
                return Err(framing());
            }
            let end = offset_at(bytes, offsets, width, endianness);
            offsets -= width;
            end
        };
        if begin > end || end > offsets {
            return Err(framing());
        }
        zero(bytes, start, begin)?;
        values.push(value(member, &bytes[begin..end], endianness, depth + 1)?);
        start = end;
    }
    // A tuple of a fixed size ends padded to its alignment, which its size
    // was held to; one of a variable size ends where its offsets begin.
    if kind.fixed_size().is_some() {
        zero(bytes, start, bytes.len())?;
    } else if start != offsets {
        return Err(framing());
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::marshalling::Endianness;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use proptest::prelude::*;

    use super::{Error, Kind, read};

    /// A variant of `kind` holding `bytes`, little-endian.
    fn variant(bytes: &[u8], kind: &str) -> Vec<u8> {
        let mut written = bytes.to_vec();
        written.push(0);
        written.extend_from_slice(kind.as_bytes());
        written
    }

    #[test]
    fn every_type_is_read_and_written_back_as_its_text() {
        for text in [
            "b",
            "a{sv}",
            "(ia(sb)mv)",
            "{yd}",
            "()",
            "maas",
            "h",
            "o",
            "g",
            "t",
        ] {
            assert_eq!(Kind::read(text).expect("a type").to_string(), text);
        }
        for broken in ["", "z", "a", "(i", "{vi}", "{s}", "{si", "ii", "(}"] {
            assert_eq!(Kind::read(broken), Err(Error::Type(broken.to_owned())));
        }
        assert_eq!(
            Kind::read(&format!("{}s", "a".repeat(200))),
            Err(Error::TooDeep)
        );
    }

    #[test]
    fn every_basic_type_has_its_dbus_type_and_alignment() {
        let kind = Kind::read("(bynqiuxtdsogv)").expect("a type");
        assert_eq!(kind.to_string(), "(bynqiuxtdsogv)");
        assert_eq!(
            kind.dbus().map(|kind| kind.to_string()).as_deref(),
            Some("(bynqiuxtdsogv)")
        );
        // A byte, then a 16-bit number at 2.
        assert_eq!(
            read(&variant(&[7, 0, 0x34, 0x12], "(yn)"), Endianness::Little),
            Ok((
                Kind::read("(yn)").expect("a type"),
                Value::Struct(vec![Value::Byte(7), Value::Int16(0x1234)])
            ))
        );
    }

    #[test]
    fn offsets_widen_with_their_container() {
        for (size, width) in [
            (0, 1),
            (0xff, 1),
            (0x100, 2),
            (0xffff, 2),
            (0x1_0000, 4),
            (0xffff_ffff, 4),
            (0x1_0000_0000, 8),
        ] {
            assert_eq!(super::offset_size(size), width, "{size:#x}");
        }
        // 70,000 bytes of strings, framed by offsets of four bytes.
        let mut bytes = vec![b'a'; 69_999];
        bytes.push(0);
        bytes.extend_from_slice(&70_000_u32.to_le_bytes());
        let (_, value) = read(&variant(&bytes, "as"), Endianness::Little).expect("an array");
        assert_eq!(value.type_of().to_string(), "as");
        let mut big = bytes[..70_000].to_vec();
        big.extend_from_slice(&70_000_u32.to_be_bytes());
        assert_eq!(
            read(&variant(&big, "as"), Endianness::Big)
                .expect("an array")
                .1,
            value
        );
    }

    #[test]
    fn a_tuple_that_ends_before_its_offsets_is_refused() {
        // "a\0", the byte 1, a stray byte, then the offset 2.
        assert_eq!(
            read(&variant(b"a\0\x01\0\x02", "(sy)"), Endianness::Little),
            Err(Error::Framing("(sy)".to_owned()))
        );
    }

    #[test]
    fn numbers_are_read_in_the_order_the_file_says() {
        let little = variant(&[1, 0, 0, 0], "u");
        assert_eq!(
            read(&little, Endianness::Little),
            Ok((Kind::Uint32, Value::Uint32(1)))
        );
        assert_eq!(
            read(&little, Endianness::Big),
            Ok((Kind::Uint32, Value::Uint32(1 << 24)))
        );
        let double = variant(&0.5_f64.to_le_bytes(), "d");
        assert_eq!(
            read(&double, Endianness::Little),
            Ok((Kind::Double, Value::Double(0.5)))
        );
    }

    #[test]
    fn a_boolean_is_zero_or_one_and_nothing_else() {
        assert_eq!(
            read(&variant(&[1], "b"), Endianness::Little),
            Ok((Kind::Boolean, Value::Boolean(true)))
        );
        assert_eq!(
            read(&variant(&[2], "b"), Endianness::Little),
            Err(Error::Boolean(2))
        );
        assert_eq!(
            read(&variant(&[1, 0], "b"), Endianness::Little),
            Err(Error::Size {
                kind: "b".to_owned(),
                size: 2,
                expected: 1
            })
        );
    }

    #[test]
    fn a_string_ends_at_its_one_zero_byte() {
        assert_eq!(
            read(&variant(b"dark\0", "s"), Endianness::Little),
            Ok((Kind::String, Value::from("dark")))
        );
        for broken in [&b"dark"[..], b"da\0rk\0", b"\xff\0"] {
            assert_eq!(
                read(&variant(broken, "s"), Endianness::Little),
                Err(Error::String)
            );
        }
        assert_eq!(
            read(&variant(b"no path\0", "o"), Endianness::Little),
            Err(Error::Name("no path".to_owned()))
        );
        assert_eq!(
            read(&variant(b"a{\0", "g"), Endianness::Little),
            Err(Error::Name("a{".to_owned()))
        );
        assert!(read(&variant(b"/a/b\0", "o"), Endianness::Little).is_ok());
        assert!(read(&variant(b"a{sv}\0", "g"), Endianness::Little).is_ok());
    }

    #[test]
    fn a_variant_without_a_type_or_with_a_broken_one_is_refused() {
        assert_eq!(read(b"abc", Endianness::Little), Err(Error::Untyped));
        assert_eq!(
            read(b"\0\xff", Endianness::Little),
            Err(Error::Type("\u{fffd}".to_owned()))
        );
        assert_eq!(
            read(b"\0", Endianness::Little),
            Err(Error::Type(String::new()))
        );
    }

    #[test]
    fn arrays_of_a_fixed_size_are_cut_into_their_elements() {
        assert_eq!(
            read(&variant(&[1, 0, 2, 0], "aq"), Endianness::Little).map(|read| read.1),
            Ok(Value::Array(
                atomos_dbus::value::Array::new(
                    atomos_dbus::signature::Type::Uint16,
                    vec![Value::Uint16(1), Value::Uint16(2)]
                )
                .expect("an array")
            ))
        );
        assert_eq!(
            read(&variant(&[1, 0, 2], "aq"), Endianness::Little),
            Err(Error::Framing("aq".to_owned()))
        );
    }

    #[test]
    fn arrays_of_strings_are_framed_by_their_offsets() {
        // "a\0", "bc\0", then the offsets 2 and 5.
        let bytes = variant(b"a\0bc\0\x02\x05", "as");
        let (_, value) = read(&bytes, Endianness::Little).expect("an array");
        let Value::Array(array) = value else {
            panic!("an array")
        };
        assert_eq!(array.items(), &[Value::from("a"), Value::from("bc")]);
        assert!(read(&variant(b"", "as"), Endianness::Little).is_ok());
        for broken in [
            &b"a\0bc\0\x02\x09"[..],
            b"a\0bc\0\x06\x05",
            b"a\0bc\0\x02",
            b"\x07",
        ] {
            assert_eq!(
                read(&variant(broken, "as"), Endianness::Little),
                Err(Error::Framing("as".to_owned())),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn tuples_lay_their_members_out_with_padding_and_offsets() {
        // (si): "ab\0", one zero to align to 4, 7 as an i32: no offset, the
        // string is not the last member but the next is fixed -- so it has
        // one: 3, at the end.
        let bytes = variant(b"ab\0\0\x07\0\0\0\x03", "(si)");
        assert_eq!(
            read(&bytes, Endianness::Little).map(|read| read.1),
            Ok(Value::Struct(vec![Value::from("ab"), Value::Int32(7)]))
        );
        let padded = variant(b"ab\0\x01\x07\0\0\0\x03", "(si)");
        assert_eq!(read(&padded, Endianness::Little), Err(Error::Padding));
        let short = variant(b"ab\0\0\x07\0\0\0\x09", "(si)");
        assert_eq!(
            read(&short, Endianness::Little),
            Err(Error::Framing("(si)".to_owned()))
        );
        // (ddd): three doubles, 24 bytes, no offsets.
        let mut colour = Vec::new();
        for part in [0.25_f64, 0.5, 1.0] {
            colour.extend_from_slice(&part.to_le_bytes());
        }
        assert_eq!(
            read(&variant(&colour, "(ddd)"), Endianness::Little).map(|read| read.1),
            Ok(Value::Struct(vec![
                Value::Double(0.25),
                Value::Double(0.5),
                Value::Double(1.0)
            ]))
        );
        // (yi): the fixed tuple is padded to 8 bytes, the padding zero.
        assert!(
            read(
                &variant(&[1, 0, 0, 0, 2, 0, 0, 0], "(yi)"),
                Endianness::Little
            )
            .is_ok()
        );
        assert_eq!(
            read(
                &variant(&[1, 9, 0, 0, 2, 0, 0, 0], "(yi)"),
                Endianness::Little
            ),
            Err(Error::Padding)
        );
        // (ss): the first string's end is the one offset, the last's is
        // where the offsets begin.
        let two = variant(b"a\0b\0\x02", "(ss)");
        assert_eq!(
            read(&two, Endianness::Little).map(|read| read.1),
            Ok(Value::Struct(vec![Value::from("a"), Value::from("b")]))
        );
        assert_eq!(
            read(&variant(b"", "(ss)"), Endianness::Little),
            Err(Error::Framing("(ss)".to_owned()))
        );
    }

    #[test]
    fn dictionaries_and_variants_nest() {
        // a{sv} of one entry: {"k", <uint32 5>}. The entry: "k\0", pad to 8,
        // the variant 5,0,0,0,\0,'u', then the key's end, 2, as its offset.
        let entry = b"k\0\0\0\0\0\0\0\x05\0\0\0\0u\x02";
        let mut array = entry.to_vec();
        array.push(u8::try_from(entry.len()).expect("small"));
        let (kind, value) = read(&variant(&array, "a{sv}"), Endianness::Little).expect("read");
        assert_eq!(kind.to_string(), "a{sv}");
        let Value::Array(array) = value else {
            panic!("an array")
        };
        assert_eq!(
            array.entry("k"),
            Some(&Value::Variant(Box::new(Value::Uint32(5))))
        );
    }

    #[test]
    fn what_dbus_cannot_say_is_refused_by_its_type() {
        for (bytes, kind) in [
            (&b""[..], "ms"),
            (&[0][..], "()"),
            (&[0, 0, 0, 0][..], "h"),
            (b"", "ams"),
        ] {
            assert_eq!(
                read(&variant(bytes, kind), Endianness::Little),
                Err(Error::Unrepresentable(kind.to_owned())),
                "{kind}"
            );
        }
        assert_eq!(
            read(&variant(&[0, 0], "a()"), Endianness::Little),
            Err(Error::Unrepresentable("a()".to_owned()))
        );
        // A dictionary entry alone, which GVariant has and D-Bus has not.
        assert_eq!(
            read(&variant(b"a\0b\0\x02", "{ss}"), Endianness::Little),
            Err(Error::Unrepresentable("{ss}".to_owned()))
        );
        // 33 arrays nested, past D-Bus's 32; and 32, within it.
        let deep = format!("{}s", "a".repeat(33));
        assert_eq!(
            read(&variant(b"", &deep), Endianness::Little),
            Err(Error::Unrepresentable(deep.clone()))
        );
        assert!(read(&variant(b"", &deep[1..]), Endianness::Little).is_ok());
        // Variants in variants: with an answer's containers around them,
        // 64 containers are D-Bus's most.
        let nested = |levels: usize| {
            let mut bytes = b"\x01\0y".to_vec();
            for _ in 0..levels {
                bytes.extend_from_slice(b"\0v");
            }
            variant(&bytes, "v")
        };
        let most = 64 - super::AROUND - 1;
        assert!(read(&nested(most), Endianness::Little).is_ok());
        assert_eq!(
            read(&nested(most + 1), Endianness::Little),
            Err(Error::Unrepresentable("v".to_owned()))
        );
    }

    #[test]
    fn variants_nested_past_the_bound_are_refused() {
        let mut bytes = variant(&[1], "b");
        for _ in 0..200 {
            bytes = variant(&bytes, "v");
        }
        assert_eq!(read(&bytes, Endianness::Little), Err(Error::TooDeep));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn strings_framed_as_glib_frames_them_read_back_whole(
            texts in proptest::collection::vec("[^\\x00]{0,40}", 0..40)
        ) {
            let mut bytes = Vec::new();
            let mut ends = Vec::new();
            for text in &texts {
                bytes.extend_from_slice(text.as_bytes());
                bytes.push(0);
                ends.push(bytes.len());
            }
            // GLib's width: the narrowest whose offsets the whole holds.
            let mut width = 1;
            while super::offset_size(bytes.len() + ends.len() * width) != width {
                width *= 2;
            }
            for end in ends {
                bytes.extend_from_slice(&end.to_le_bytes()[..width]);
            }
            let items = texts.iter().map(|text| Value::from(text.as_str())).collect();
            let expected = Value::Array(Array::new(Type::String, items).expect("strings"));
            prop_assert_eq!(
                read(&variant(&bytes, "as"), Endianness::Little).map(|(_, value)| value),
                Ok(expected)
            );
        }

        #[test]
        fn arbitrary_bytes_read_or_are_refused_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
            kind in "[bynqiuxthdsogvma(){}]{1,8}",
        ) {
            for order in [Endianness::Little, Endianness::Big] {
                if let Ok((read_kind, _)) = read(&variant(&bytes, &kind), order) {
                    prop_assert_eq!(read_kind.to_string(), kind.clone());
                }
                let _ = read(&bytes, order);
            }
        }
    }
}
