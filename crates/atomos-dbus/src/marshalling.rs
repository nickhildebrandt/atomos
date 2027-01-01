// SPDX-License-Identifier: Apache-2.0

//! Values written as D-Bus's wire format and read back, in either byte
//! order ("Marshaling (Wire Format)" of the D-Bus Specification 0.43), and
//! held to it in full on the way in.
//!
//! Every value begins at the boundary its type names, counted from the
//! start of the message -- a body begins at a multiple of eight, so its
//! own start counts alike -- and the bytes before it are zero. What a value
//! read is held to, as the reference implementation holds it
//! (`dbus-marshal-validate.c`, `validate_body_helper`), and the writer to
//! the same:
//!
//! - every padding byte zero, an empty array's padding to its element too;
//! - a truth 0 or 1;
//! - text UTF-8, with no NUL inside and the one NUL after it;
//! - an object path and a signature their grammars;
//! - an array no longer than 64 MiB, and its elements ending exactly at its
//!   end;
//! - a descriptor's index below the number the message carries;
//! - a variant's signature one complete type;
//! - no more than 64 containers -- arrays, structs, entries and variants
//!   -- inside one another.

use crate::names::{self, ObjectPath};
use crate::signature::{self, Signature, Type};
use crate::value::{Array, Value};

/// The longest an array is, in bytes: 64 MiB.
pub const LONGEST_ARRAY: usize = 1 << 26;

/// The longest a message is, in bytes, its header and its body together:
/// 128 MiB. No text in it can be longer.
pub const LONGEST_MESSAGE: usize = 1 << 27;

/// The most containers inside one another at run time, variants counted.
pub const DEEPEST: usize = 64;

/// The byte order of a message, which its first byte says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endianness {
    /// `l`, least significant byte first.
    Little,
    /// `B`, most significant byte first.
    Big,
}

impl Endianness {
    /// The order of the machine this runs on, which a message is written in
    /// unless asked otherwise.
    pub const NATIVE: Self = if cfg!(target_endian = "big") {
        Self::Big
    } else {
        Self::Little
    };

    /// The first byte of a message in this order.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Little => b'l',
            Self::Big => b'B',
        }
    }

    /// The order a message's first byte says, or `None` for a byte that
    /// says none.
    #[must_use]
    pub const fn of(byte: u8) -> Option<Self> {
        match byte {
            b'l' => Some(Self::Little),
            b'B' => Some(Self::Big),
            _ => None,
        }
    }
}

atomos_error::error! {
    /// Why a value could not be written or read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The data ends inside a value.
        #[error("the data ends inside a value, at byte {at}")]
        Truncated {
            /// Where.
            at: usize,
        },
        /// A padding byte is not zero.
        #[error("the padding at byte {at} is not zero")]
        Padding {
            /// Where.
            at: usize,
        },
        /// A truth is neither 0 nor 1.
        #[error("the truth at byte {at} is {value}, neither 0 nor 1")]
        Boolean {
            /// Where.
            at: usize,
            /// What it says.
            value: u32,
        },
        /// Text that is not UTF-8.
        #[error("the text at byte {at} is not UTF-8")]
        Utf8 {
            /// Where.
            at: usize,
        },
        /// Text with a NUL inside it, or none after it.
        #[error("the text at byte {at} has a NUL inside it or none after it")]
        Nul {
            /// Where.
            at: usize,
        },
        /// Text longer than a message can be.
        #[error("a text of {length} bytes is longer than the 128 MiB a message may have")]
        TextTooLong {
            /// Its length.
            length: usize,
        },
        /// An array longer than [`LONGEST_ARRAY`].
        #[error("an array of {length} bytes is longer than the 64 MiB one may have")]
        ArrayTooLong {
            /// Its length.
            length: usize,
        },
        /// An element that runs past its array's end.
        #[error("the array that ends at byte {end} has an element running past it")]
        ArrayOverrun {
            /// Where the array ends.
            end: usize,
        },
        /// A descriptor's index the message carries none for.
        #[error("the descriptor index {index} is not below the {count} the message carries")]
        UnixFd {
            /// The index.
            index: u32,
            /// How many the message carries.
            count: u32,
        },
        /// Too many containers inside one another.
        #[error("more than 64 containers are inside one another")]
        TooDeep,
        /// A signature, or a variant's, that breaks its grammar.
        #[error("a signature in the data breaks the grammar")]
        Signature(#[source] signature::Error),
        /// An object path that breaks its grammar.
        #[error("an object path in the data breaks the grammar")]
        ObjectPath(#[source] names::Error),
        /// Bytes left after the last value.
        #[error("{length} bytes are left after the last value")]
        TrailingData {
            /// How many.
            length: usize,
        },
    }
}

/// Values written in one byte order, from a boundary of eight.
#[derive(Debug)]
pub(crate) struct Writer {
    bytes: Vec<u8>,
    endianness: Endianness,
    /// How many descriptors the message carries.
    fds: u32,
}

impl Writer {
    /// A writer of values in `endianness`, for a message carrying `fds`
    /// descriptors.
    pub(crate) const fn new(endianness: Endianness, fds: u32) -> Self {
        Self {
            bytes: Vec::new(),
            endianness,
            fds,
        }
    }

    /// The bytes written.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// How many bytes are written.
    pub(crate) const fn length(&self) -> usize {
        self.bytes.len()
    }

    /// One byte.
    pub(crate) fn byte(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    /// Zeros up to the next multiple of `alignment`.
    pub(crate) fn pad(&mut self, alignment: usize) {
        let padded = self.bytes.len().next_multiple_of(alignment);
        self.bytes.resize(padded, 0);
    }

    /// A 32-bit number, aligned.
    pub(crate) fn uint32(&mut self, number: u32) {
        self.pad(4);
        let bytes = match self.endianness {
            Endianness::Little => number.to_le_bytes(),
            Endianness::Big => number.to_be_bytes(),
        };
        self.bytes.extend_from_slice(&bytes);
    }

    /// The bytes of a number, in the writer's order.
    fn number<const N: usize>(&mut self, little: [u8; N], big: [u8; N]) {
        self.pad(N);
        self.bytes.extend_from_slice(match self.endianness {
            Endianness::Little => &little,
            Endianness::Big => &big,
        });
    }

    /// Text after its 32-bit length, and its NUL.
    fn text(&mut self, text: &str) -> Result<(), Error> {
        if text.contains('\0') {
            return Err(Error::Nul {
                at: self.bytes.len(),
            });
        }
        if text.len() > LONGEST_MESSAGE {
            return Err(Error::TextTooLong { length: text.len() });
        }
        // At most 128 MiB, so it fits.
        self.uint32(u32::try_from(text.len()).unwrap_or(u32::MAX));
        self.bytes.extend_from_slice(text.as_bytes());
        self.bytes.push(0);
        Ok(())
    }

    /// A signature after its one byte of length, and its NUL.
    fn signature(&mut self, signature: &str) {
        // A signature is held to 255 bytes by its type.
        self.bytes
            .push(u8::try_from(signature.len()).unwrap_or(u8::MAX));
        self.bytes.extend_from_slice(signature.as_bytes());
        self.bytes.push(0);
    }

    /// `value`, inside `depth` containers.
    pub(crate) fn value(&mut self, value: &Value, depth: usize) -> Result<(), Error> {
        match value {
            Value::Byte(byte) => self.byte(*byte),
            Value::Boolean(truth) => self.uint32(u32::from(*truth)),
            Value::Int16(number) => self.number(number.to_le_bytes(), number.to_be_bytes()),
            Value::Uint16(number) => self.number(number.to_le_bytes(), number.to_be_bytes()),
            Value::Int32(number) => self.number(number.to_le_bytes(), number.to_be_bytes()),
            Value::Uint32(number) => self.uint32(*number),
            Value::Int64(number) => self.number(number.to_le_bytes(), number.to_be_bytes()),
            Value::Uint64(number) => self.number(number.to_le_bytes(), number.to_be_bytes()),
            Value::Double(number) => self.number(number.to_le_bytes(), number.to_be_bytes()),
            Value::String(text) => self.text(text)?,
            Value::ObjectPath(path) => self.text(path)?,
            Value::Signature(signature) => self.signature(signature.as_ref()),
            Value::UnixFd(index) => {
                if *index >= self.fds {
                    return Err(Error::UnixFd {
                        index: *index,
                        count: self.fds,
                    });
                }
                self.uint32(*index);
            }
            Value::Array(array) => self.array(array, deeper(depth)?)?,
            Value::Struct(fields) => {
                let depth = deeper(depth)?;
                self.pad(8);
                for field in fields {
                    self.value(field, depth)?;
                }
            }
            Value::DictEntry(entry) => {
                let depth = deeper(depth)?;
                self.pad(8);
                self.value(&entry.0, depth)?;
                self.value(&entry.1, depth)?;
            }
            Value::Variant(inner) => {
                let depth = deeper(depth)?;
                let signature = Signature::of(&[inner.type_of()]).map_err(Error::Signature)?;
                self.signature(signature.as_ref());
                self.value(inner, depth)?;
            }
        }
        Ok(())
    }

    /// An array's length, the padding to its element, and its elements.
    fn array(&mut self, array: &Array, depth: usize) -> Result<(), Error> {
        self.uint32(0);
        let length_at = self.bytes.len() - 4;
        self.pad(array.element().alignment());
        let start = self.bytes.len();
        for item in array.items() {
            self.value(item, depth)?;
        }
        let length = self.bytes.len() - start;
        if length > LONGEST_ARRAY {
            return Err(Error::ArrayTooLong { length });
        }
        // At most 64 MiB, so it fits.
        let written = u32::try_from(length).unwrap_or(u32::MAX);
        let bytes = match self.endianness {
            Endianness::Little => written.to_le_bytes(),
            Endianness::Big => written.to_be_bytes(),
        };
        self.bytes[length_at..length_at + 4].copy_from_slice(&bytes);
        Ok(())
    }
}

/// How many of a body's first values the check before a bus forwards a
/// body ([`Message::check_body`](crate::message::Message::check_body))
/// says where they are: as many as a match rule can name (`arg0` to
/// `arg63`).
pub const INDEXED: usize = 64;

/// One of a body's first [`INDEXED`] values, where it is: its type's code
/// and its bytes -- of a text or a path, the text without its length and
/// its NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Located {
    /// Its type's code.
    pub(crate) code: u8,
    /// Where its bytes begin.
    pub(crate) start: usize,
    /// Where they end.
    pub(crate) end: usize,
}

impl<'a> Reader<'a> {
    /// The complete type at `at` in `signature` -- a grammar already held --
    /// checked in the bytes, inside `depth` containers, every rule of the
    /// module held as [`Reader::value`] holds it and nothing allocated:
    /// `at` moved past it.
    fn check(&mut self, signature: &[u8], at: &mut usize, depth: usize) -> Result<(), Error> {
        let code = signature.get(*at).copied().unwrap_or(b'y');
        *at += 1;
        match code {
            b'y' => drop(self.byte()?),
            b'b' => {
                let at = self.at.next_multiple_of(4);
                match self.uint32()? {
                    0 | 1 => {}
                    value => return Err(Error::Boolean { at, value }),
                }
            }
            b'n' | b'q' => drop(self.number::<2>()?),
            b'i' | b'u' => drop(self.number::<4>()?),
            b'x' | b't' | b'd' => drop(self.number::<8>()?),
            b's' => drop(self.text_in_place()?),
            b'o' => {
                let (start, end) = self.text_in_place()?;
                names::check_path(self.str_at(start, end)).map_err(Error::ObjectPath)?;
            }
            b'g' => {
                let (start, end) = self.signature_in_place()?;
                signature::check(self.str_at(start, end)).map_err(Error::Signature)?;
            }
            b'h' => {
                let index = self.uint32()?;
                if index >= self.fds {
                    return Err(Error::UnixFd {
                        index,
                        count: self.fds,
                    });
                }
            }
            b'v' => {
                let depth = deeper(depth)?;
                let (start, end) = self.signature_in_place()?;
                let inner = self.str_at(start, end);
                signature::check_single(inner).map_err(Error::Signature)?;
                let bytes = self.bytes;
                self.check(&bytes[start..end], &mut 0, depth)?;
            }
            b'a' => {
                let depth = deeper(depth)?;
                let element = *at;
                let after = skip(signature, element);
                let length = usize::try_from(self.uint32()?).unwrap_or(usize::MAX);
                if length > LONGEST_ARRAY {
                    return Err(Error::ArrayTooLong { length });
                }
                let code = signature.get(element).copied().unwrap_or(b'y');
                self.align(alignment(code))?;
                let end = self.at + length;
                if end > self.bytes.len() {
                    return Err(Error::Truncated { at: self.at });
                }
                if let Some(width) = unruled(code) {
                    // Numbers with no rule of their own and no padding
                    // between them: past every whole one at once, and a
                    // part of one left to the loop, which refuses it as
                    // reading one by one does.
                    self.at = end - length % width;
                }
                while self.at < end {
                    self.check(signature, &mut element.clone(), depth)?;
                    if self.at > end {
                        return Err(Error::ArrayOverrun { end });
                    }
                }
                *at = after;
            }
            // A struct's or an entry's fields up to its closing code.
            _ => {
                let depth = deeper(depth)?;
                self.align(8)?;
                while !matches!(signature.get(*at), Some(b')' | b'}') | None) {
                    self.check(signature, at, depth)?;
                }
                *at += 1;
            }
        }
        Ok(())
    }

    /// Text after its 32-bit length, and its NUL, held to UTF-8 without a
    /// NUL inside: where its bytes are.
    fn text_in_place(&mut self) -> Result<(usize, usize), Error> {
        let length = usize::try_from(self.uint32()?).unwrap_or(usize::MAX);
        self.in_place(length)
    }

    /// A signature after its one byte of length, and its NUL, held as a
    /// text is: where its bytes are.
    fn signature_in_place(&mut self) -> Result<(usize, usize), Error> {
        let length = self.byte()?;
        self.in_place(usize::from(length))
    }

    /// `length` bytes of UTF-8 without a NUL inside, and the NUL after them.
    fn in_place(&mut self, length: usize) -> Result<(usize, usize), Error> {
        let start = self.at;
        let bytes = self.take(length)?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Utf8 { at: start })?;
        if text.contains('\0') || self.take(1)? != [0] {
            return Err(Error::Nul { at: start });
        }
        Ok((start, start + length))
    }

    /// The text between `start` and `end`, which [`Reader::in_place`] held
    /// to UTF-8.
    fn str_at(&self, start: usize, end: usize) -> &'a str {
        std::str::from_utf8(&self.bytes[start..end]).unwrap_or_default()
    }
}

/// Where the complete type at `at` in `signature` -- a grammar already
/// held -- ends.
fn skip(signature: &[u8], at: usize) -> usize {
    match signature.get(at) {
        Some(b'a') => skip(signature, at + 1),
        Some(b'(' | b'{') => {
            let mut next = at + 1;
            while !matches!(signature.get(next), Some(b')' | b'}') | None) {
                next = skip(signature, next);
            }
            next + 1
        }
        _ => at + 1,
    }
}

/// The width of a number of the type `code` whose every value of its width
/// is one -- not a boolean, held to 0 and 1, nor a descriptor's index,
/// held to the message's count.
const fn unruled(code: u8) -> Option<usize> {
    match code {
        b'y' => Some(1),
        b'n' | b'q' => Some(2),
        b'i' | b'u' => Some(4),
        b'x' | b't' | b'd' => Some(8),
        _ => None,
    }
}

/// The boundary a value of the type that begins with `code` begins at.
const fn alignment(code: u8) -> usize {
    match code {
        b'y' | b'g' | b'v' => 1,
        b'n' | b'q' => 2,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 4,
    }
}

/// The body `bytes` held to `signature` in `endianness`, for a message
/// carrying `fds` descriptors, every byte of them and every rule of the
/// module, as [`decode`] holds it -- without making a value: what a bus
/// forwards a body after. It says where the first [`INDEXED`] values are,
/// so that a match rule reads a text argument in place.
///
/// # Errors
///
/// [`Error`] where the bytes break a rule of the module, as [`decode`]
/// says it.
pub(crate) fn check(
    bytes: &[u8],
    signature: &Signature,
    endianness: Endianness,
    fds: u32,
) -> Result<Vec<Located>, Error> {
    let text = signature.as_ref().as_bytes();
    let mut reader = Reader::new(bytes, endianness, fds);
    let mut located = Vec::with_capacity(signature.types().len().min(INDEXED));
    let mut at = 0;
    while at < text.len() {
        let code = text[at];
        // A text begins past its length, which is aligned to four.
        let start = reader.at().next_multiple_of(4) + 4;
        reader.check(text, &mut at, 0)?;
        if located.len() < INDEXED {
            located.push(match code {
                // The text without its NUL.
                b's' | b'o' => Located {
                    code,
                    start,
                    end: reader.at() - 1,
                },
                _ => Located {
                    code,
                    start: 0,
                    end: 0,
                },
            });
        }
    }
    match bytes.len() - reader.at() {
        0 => Ok(located),
        length => Err(Error::TrailingData { length }),
    }
}

/// One container more than `depth`, refused past [`DEEPEST`].
const fn deeper(depth: usize) -> Result<usize, Error> {
    if depth >= DEEPEST {
        return Err(Error::TooDeep);
    }
    Ok(depth + 1)
}

/// Values read from bytes in one byte order, every rule of the module held.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    endianness: Endianness,
    /// How many descriptors the message carries.
    fds: u32,
}

impl<'a> Reader<'a> {
    /// A reader of `bytes` in `endianness`, from their first, which is at a
    /// boundary of eight, for a message carrying `fds` descriptors.
    pub(crate) const fn new(bytes: &'a [u8], endianness: Endianness, fds: u32) -> Self {
        Self {
            bytes,
            at: 0,
            endianness,
            fds,
        }
    }

    /// Where it is, in bytes from the start.
    pub(crate) const fn at(&self) -> usize {
        self.at
    }

    /// Past `count` bytes the caller read otherwise.
    pub(crate) const fn skip(&mut self, count: usize) {
        self.at += count;
    }

    /// The next byte.
    pub(crate) fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let taken = self
            .at
            .checked_add(count)
            .and_then(|end| self.bytes.get(self.at..end))
            .ok_or(Error::Truncated { at: self.at })?;
        self.at += count;
        Ok(taken)
    }

    /// The padding up to the next multiple of `alignment`, every byte zero.
    pub(crate) fn align(&mut self, alignment: usize) -> Result<(), Error> {
        let padded = self.at.next_multiple_of(alignment);
        let start = self.at;
        let padding = self.take(padded - start)?;
        if let Some(offset) = padding.iter().position(|&byte| byte != 0) {
            return Err(Error::Padding { at: start + offset });
        }
        Ok(())
    }

    /// The next `N` bytes of a number, aligned, in the reader's order as
    /// little-endian bytes.
    fn number<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.align(N)?;
        let mut bytes = [0_u8; N];
        bytes.copy_from_slice(self.take(N)?);
        if self.endianness == Endianness::Big {
            bytes.reverse();
        }
        Ok(bytes)
    }

    /// A 32-bit number, aligned.
    pub(crate) fn uint32(&mut self) -> Result<u32, Error> {
        self.number().map(u32::from_le_bytes)
    }

    /// Text of `length` bytes and its NUL.
    fn text_of(&mut self, length: usize) -> Result<String, Error> {
        let at = self.at;
        let bytes = self.take(length)?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Utf8 { at })?;
        if text.contains('\0') || self.take(1)? != [0] {
            return Err(Error::Nul { at });
        }
        Ok(text.to_owned())
    }

    /// Text after its 32-bit length.
    fn text(&mut self) -> Result<String, Error> {
        let length = self.uint32()?;
        self.text_of(usize::try_from(length).unwrap_or(usize::MAX))
    }

    /// A signature after its one byte of length.
    fn signature(&mut self) -> Result<String, Error> {
        let length = self.byte()?;
        self.text_of(usize::from(length))
    }

    /// A value of `kind`, inside `depth` containers.
    pub(crate) fn value(&mut self, kind: &Type, depth: usize) -> Result<Value, Error> {
        Ok(match kind {
            Type::Byte => Value::Byte(self.byte()?),
            Type::Boolean => {
                let at = self.at.next_multiple_of(4);
                match self.uint32()? {
                    0 => Value::Boolean(false),
                    1 => Value::Boolean(true),
                    value => return Err(Error::Boolean { at, value }),
                }
            }
            Type::Int16 => Value::Int16(i16::from_le_bytes(self.number()?)),
            Type::Uint16 => Value::Uint16(u16::from_le_bytes(self.number()?)),
            Type::Int32 => Value::Int32(i32::from_le_bytes(self.number()?)),
            Type::Uint32 => Value::Uint32(self.uint32()?),
            Type::Int64 => Value::Int64(i64::from_le_bytes(self.number()?)),
            Type::Uint64 => Value::Uint64(u64::from_le_bytes(self.number()?)),
            Type::Double => Value::Double(f64::from_le_bytes(self.number()?)),
            Type::String => Value::String(self.text()?),
            Type::ObjectPath => {
                Value::ObjectPath(ObjectPath::read(&self.text()?).map_err(Error::ObjectPath)?)
            }
            Type::Signature => {
                Value::Signature(Signature::read(&self.signature()?).map_err(Error::Signature)?)
            }
            Type::UnixFd => {
                let index = self.uint32()?;
                if index >= self.fds {
                    return Err(Error::UnixFd {
                        index,
                        count: self.fds,
                    });
                }
                Value::UnixFd(index)
            }
            Type::Array(element) => self.array(element, deeper(depth)?)?,
            Type::Struct(fields) => {
                let depth = deeper(depth)?;
                self.align(8)?;
                let mut values = Vec::with_capacity(fields.len());
                for field in fields {
                    values.push(self.value(field, depth)?);
                }
                Value::Struct(values)
            }
            Type::DictEntry(key, value) => {
                let depth = deeper(depth)?;
                self.align(8)?;
                let key = self.value(key, depth)?;
                let value = self.value(value, depth)?;
                Value::DictEntry(Box::new((key, value)))
            }
            Type::Variant => Value::Variant(Box::new(self.variant(depth)?)),
        })
    }

    /// The value a variant holds, the variant inside `depth` containers:
    /// its signature, one single complete type, and a value of that type.
    pub(crate) fn variant(&mut self, depth: usize) -> Result<Value, Error> {
        let depth = deeper(depth)?;
        let inner = Signature::single(&self.signature()?).map_err(Error::Signature)?;
        self.value(&inner, depth)
    }

    /// An array of `element`s inside `depth` containers.
    fn array(&mut self, element: &Type, depth: usize) -> Result<Value, Error> {
        let items = self.array_of(element.alignment(), |reader| reader.value(element, depth))?;
        Ok(Value::Array(Array::decoded(element.clone(), items)))
    }

    /// An array's elements, each read by `each`: its length, the padding to
    /// its elements' `alignment`, and its elements up to exactly its end.
    pub(crate) fn array_of<T>(
        &mut self,
        alignment: usize,
        mut each: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let length = usize::try_from(self.uint32()?).unwrap_or(usize::MAX);
        if length > LONGEST_ARRAY {
            return Err(Error::ArrayTooLong { length });
        }
        self.align(alignment)?;
        let end = self.at + length;
        if end > self.bytes.len() {
            return Err(Error::Truncated { at: self.at });
        }
        let mut items = Vec::new();
        while self.at < end {
            items.push(each(self)?);
            if self.at > end {
                return Err(Error::ArrayOverrun { end });
            }
        }
        Ok(items)
    }
}

/// `values` written in `endianness`, for a message carrying `fds`
/// descriptors, from a boundary of eight.
///
/// # Errors
///
/// [`Error::Signature`] where the values' types are no signature -- a
/// structure with no field, a dictionary entry outside an array, a key
/// that is no basic type -- and [`Error`] where a value breaks another
/// rule of the module.
pub fn encode(values: &[Value], endianness: Endianness, fds: u32) -> Result<Vec<u8>, Error> {
    let types: Vec<Type> = values.iter().map(Value::type_of).collect();
    Signature::of(&types).map_err(Error::Signature)?;
    let mut writer = Writer::new(endianness, fds);
    for value in values {
        writer.value(value, 0)?;
    }
    Ok(writer.into_bytes())
}

/// The values of `types` read from `bytes` in `endianness`, for a message
/// carrying `fds` descriptors, every byte of them.
///
/// # Errors
///
/// [`Error`] where the bytes break a rule of the module, or more bytes are
/// left after the last value.
pub fn decode(
    bytes: &[u8],
    types: &[Type],
    endianness: Endianness,
    fds: u32,
) -> Result<Vec<Value>, Error> {
    let mut reader = Reader::new(bytes, endianness, fds);
    let mut values = Vec::with_capacity(types.len());
    for kind in types {
        values.push(reader.value(kind, 0)?);
    }
    match bytes.len() - reader.at() {
        0 => Ok(values),
        length => Err(Error::TrailingData { length }),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{
        BoxedStrategy, Just, Strategy, any, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{DEEPEST, Endianness, Error, INDEXED, Located, encode};
    use crate::names::ObjectPath;
    use crate::signature::{Signature, Type};
    use crate::value::{Array, Value};

    /// The types of `signature`.
    fn types(signature: &str) -> Vec<Type> {
        Signature::read(signature).expect("good").types().to_vec()
    }

    /// The module's `decode`, and its check in place held to say the very
    /// same of the bytes: every test of what the reader takes and refuses
    /// holds the check to it too.
    fn decode(
        bytes: &[u8],
        kinds: &[Type],
        order: Endianness,
        fds: u32,
    ) -> Result<Vec<Value>, Error> {
        let decoded = super::decode(bytes, kinds, order, fds);
        let signature = Signature::of(kinds).expect("a signature");
        assert_eq!(
            super::check(bytes, &signature, order, fds).map(drop),
            decoded.as_ref().map(drop).map_err(Clone::clone),
            "{signature}"
        );
        decoded
    }

    #[test]
    fn the_check_says_where_the_first_texts_and_paths_are() {
        let values: Vec<Value> = (0..=INDEXED)
            .map(|index| match index % 3 {
                0 => Value::from(format!("text{index}")),
                1 => ObjectPath::read("/a").expect("good").into(),
                _ => Value::Uint32(7),
            })
            .collect();
        let bytes = encode(&values, Endianness::Little, 0).expect("written");
        let kinds: Vec<Type> = values.iter().map(Value::type_of).collect();
        let located = super::check(
            &bytes,
            &Signature::of(&kinds).expect("a signature"),
            Endianness::Little,
            0,
        )
        .expect("checked");
        // As many as a rule can name, not one more.
        assert_eq!(located.len(), INDEXED);
        let Located { code, start, end } = located[0];
        assert_eq!((code, &bytes[start..end]), (b's', &b"text0"[..]));
        let Located { code, start, end } = located[1];
        assert_eq!((code, &bytes[start..end]), (b'o', &b"/a"[..]));
        assert_eq!(located[2].code, b'u');
        // Arrays of every alignment there is, held as decode holds them.
        let arrays: Vec<Value> = [
            (Type::Byte, Value::Byte(1)),
            (Type::Signature, Signature::read("s").expect("good").into()),
            (Type::Variant, Value::Variant(Box::new(Value::Byte(1)))),
            (Type::Int16, Value::Int16(-1)),
            (Type::Uint16, Value::Uint16(1)),
            (Type::Uint32, Value::Uint32(1)),
            (Type::Uint64, Value::Uint64(1)),
        ]
        .into_iter()
        .map(|(element, item)| Array::new(element, vec![item]).expect("an array").into())
        .collect();
        let bytes = encode(&arrays, Endianness::Big, 0).expect("written");
        let kinds: Vec<Type> = arrays.iter().map(Value::type_of).collect();
        assert_eq!(decode(&bytes, &kinds, Endianness::Big, 0), Ok(arrays));
    }

    #[test]
    fn the_spec_s_example_is_written_byte_for_byte_in_both_orders() {
        // An array of two 64-bit numbers: the length counts no padding,
        // the padding before the first element is there all the same.
        let array = Array::new(Type::Uint64, vec![5_u64.into(), 6_u64.into()]).expect("good");
        let values = [Value::Byte(1), array.into()];
        let little = encode(&values, Endianness::Little, 0).expect("written");
        assert_eq!(
            little,
            [
                1, 0, 0, 0, 16, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        let big = encode(&values, Endianness::Big, 0).expect("written");
        assert_eq!(
            big,
            [
                1, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 6
            ]
        );
        for (bytes, order) in [(little, Endianness::Little), (big, Endianness::Big)] {
            assert_eq!(
                decode(&bytes, &types("yat"), order, 0).as_deref(),
                Ok(&values[..])
            );
        }
    }

    #[test]
    fn every_type_reads_back_as_written() {
        let values = vec![
            Value::Byte(255),
            Value::Boolean(true),
            Value::Int16(-300),
            Value::Uint16(65_000),
            Value::Int32(-70_000),
            Value::Uint32(4_000_000_000),
            Value::Int64(i64::MIN),
            Value::Uint64(u64::MAX),
            Value::Double(-2.5),
            Value::from("gr\u{fc}\u{df}e"),
            ObjectPath::read("/org/a").expect("good").into(),
            Signature::read("a{sv}").expect("good").into(),
            Value::UnixFd(1),
            Array::dictionary(
                Type::String,
                Type::Variant,
                vec![("a".into(), Value::Variant(Box::new(Value::Int16(1))))],
            )
            .expect("good")
            .into(),
            Value::Struct(vec![Value::Byte(1), Value::from(""), Value::Boolean(false)]),
            Value::Variant(Box::new(Value::Variant(Box::new(Value::Byte(2))))),
            Array::new(Type::Struct(vec![Type::Byte]), Vec::new())
                .expect("empty")
                .into(),
        ];
        let kinds: Vec<Type> = values.iter().map(Value::type_of).collect();
        for order in [Endianness::Little, Endianness::Big] {
            let bytes = encode(&values, order, 2).expect("written");
            assert_eq!(decode(&bytes, &kinds, order, 2), Ok(values.clone()));
        }
    }

    #[test]
    fn the_first_byte_says_the_order() {
        assert_eq!(Endianness::of(b'l'), Some(Endianness::Little));
        assert_eq!(Endianness::of(b'B'), Some(Endianness::Big));
        assert_eq!(Endianness::of(b'b'), None);
        assert_eq!(Endianness::Little.byte(), b'l');
        assert_eq!(Endianness::Big.byte(), b'B');
        assert_eq!(Endianness::NATIVE, Endianness::Little);
    }

    #[test]
    fn what_the_reader_refuses_it_says_where() {
        let little = Endianness::Little;
        for (bytes, signature, error) in [
            (&[1_u8, 0, 0][..], "u", Error::Truncated { at: 0 }),
            (&[1, 1, 0, 0, 0, 0, 0, 0], "yu", Error::Padding { at: 1 }),
            (&[2, 0, 0, 0], "b", Error::Boolean { at: 0, value: 2 }),
            (&[1, 0, 0, 0, 0xff, 0], "s", Error::Utf8 { at: 4 }),
            (&[1, 0, 0, 0, b'a', 1], "s", Error::Nul { at: 4 }),
            (&[2, 0, 0, 0, b'a', 0, 0], "s", Error::Nul { at: 4 }),
            (&[0, 0, 0, 0, 0], "u", Error::TrailingData { length: 1 }),
            (&[0, 0, 0, 0], "h", Error::UnixFd { index: 0, count: 0 }),
            (
                &[0, 0, 0, 5],
                "aaaaay",
                Error::ArrayTooLong {
                    length: 0x0500_0000,
                },
            ),
            (&[8, 0, 0, 0, 0, 0, 0, 0], "at", Error::Truncated { at: 8 }),
            (
                &[3, 0, 0, 0, 1, 0, 0, 0],
                "au",
                Error::ArrayOverrun { end: 7 },
            ),
            // Part of a number at an array's end, past the bytes or not.
            (&[3, 0, 0, 0, 1, 0, 0], "au", Error::Truncated { at: 4 }),
            (
                &[5, 0, 0, 0, 1, 0, 2, 0, 3],
                "an",
                Error::Truncated { at: 8 },
            ),
            (
                &[5, 0, 0, 0, 1, 0, 2, 0, 3, 0],
                "an",
                Error::ArrayOverrun { end: 9 },
            ),
            (
                &[1, b'm', 0],
                "v",
                Error::Signature(crate::signature::Error::UnknownCode {
                    signature: "m".to_owned(),
                    code: 'm',
                }),
            ),
            (
                &[2, b's', b's', 0],
                "v",
                Error::Signature(crate::signature::Error::NotSingle {
                    signature: "ss".to_owned(),
                }),
            ),
            (
                &[1, b'm', 0],
                "g",
                Error::Signature(crate::signature::Error::UnknownCode {
                    signature: "m".to_owned(),
                    code: 'm',
                }),
            ),
        ] {
            assert_eq!(
                decode(bytes, &types(signature), little, 0),
                Err(error),
                "{signature}: {bytes:?}"
            );
        }
        assert!(matches!(
            decode(&[1, 0, 0, 0, b'a', 0], &types("o"), little, 0),
            Err(Error::ObjectPath(_))
        ));
        // A truncated signature, and one longer than its bytes.
        assert_eq!(
            decode(&[], &types("g"), little, 0),
            Err(Error::Truncated { at: 0 })
        );
        assert_eq!(
            decode(&[5, b'y'], &types("g"), little, 0),
            Err(Error::Truncated { at: 1 })
        );
    }

    #[test]
    fn an_empty_array_still_pads_to_its_element() {
        let empty = Array::new(Type::Uint64, Vec::new()).expect("empty");
        let bytes = encode(&[empty.clone().into()], Endianness::Little, 0).expect("written");
        assert_eq!(bytes, [0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode(&bytes, &types("at"), Endianness::Little, 0),
            Ok(vec![empty.into()])
        );
        assert_eq!(
            decode(
                &[0, 0, 0, 0, 0, 0, 0, 1],
                &types("at"),
                Endianness::Little,
                0
            ),
            Err(Error::Padding { at: 7 })
        );
    }

    #[test]
    fn sixty_four_containers_are_the_most_variants_counted() {
        let mut deep = Value::Byte(0);
        for _ in 0..DEEPEST {
            deep = Value::Variant(Box::new(deep));
        }
        let bytes = encode(std::slice::from_ref(&deep), Endianness::Little, 0).expect("64");
        assert_eq!(
            decode(&bytes, &types("v"), Endianness::Little, 0),
            Ok(vec![deep.clone()])
        );
        let deeper = Value::Variant(Box::new(deep));
        assert_eq!(
            encode(std::slice::from_ref(&deeper), Endianness::Little, 0),
            Err(Error::TooDeep)
        );
        // What another writer made of it is refused as well.
        let mut bytes = Vec::new();
        for _ in 0..=DEEPEST {
            bytes.extend_from_slice(&[1, b'v', 0]);
        }
        bytes.extend_from_slice(&[1, b'y', 0, 0]);
        assert_eq!(
            decode(&bytes, &types("v"), Endianness::Little, 0),
            Err(Error::TooDeep)
        );
    }

    #[test]
    fn the_writer_refuses_what_the_reader_would() {
        assert_eq!(
            encode(&[Value::from("a\0b")], Endianness::Little, 0),
            Err(Error::Nul { at: 0 })
        );
        assert_eq!(
            encode(&[Value::UnixFd(1)], Endianness::Little, 1),
            Err(Error::UnixFd { index: 1, count: 1 })
        );
        // Sixty-five texts of a mebibyte: an array past its 64 MiB, held in
        // little more than its bytes.
        let mebibyte = Value::from("a".repeat(1 << 20));
        let huge = Array::new(Type::String, vec![mebibyte; 65]).expect("texts");
        assert!(matches!(
            encode(&[huge.into()], Endianness::Little, 0),
            Err(Error::ArrayTooLong { length }) if length > super::LONGEST_ARRAY
        ));
        let longest = "a".repeat(super::LONGEST_MESSAGE + 1);
        assert_eq!(
            encode(&[Value::String(longest)], Endianness::Little, 0),
            Err(Error::TextTooLong {
                length: super::LONGEST_MESSAGE + 1
            })
        );
        let empty_struct = Value::Variant(Box::new(Value::Struct(Vec::new())));
        assert!(matches!(
            encode(&[empty_struct], Endianness::Little, 0),
            Err(Error::Signature(_))
        ));
        let loose_entry = Value::DictEntry(Box::new((Value::Byte(1), Value::Byte(2))));
        for refused in [Value::Struct(Vec::new()), loose_entry] {
            assert!(matches!(
                encode(&[refused], Endianness::Little, 0),
                Err(Error::Signature(_))
            ));
        }
    }

    #[test]
    fn each_error_says_what_and_where() {
        let said: Vec<String> = [
            Error::Truncated { at: 3 },
            Error::Padding { at: 1 },
            Error::Boolean { at: 0, value: 2 },
            Error::Utf8 { at: 4 },
            Error::Nul { at: 4 },
            Error::TextTooLong { length: 9 },
            Error::ArrayTooLong { length: 9 },
            Error::ArrayOverrun { end: 7 },
            Error::UnixFd { index: 2, count: 1 },
            Error::TooDeep,
            Error::TrailingData { length: 1 },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the data ends inside a value, at byte 3",
                "the padding at byte 1 is not zero",
                "the truth at byte 0 is 2, neither 0 nor 1",
                "the text at byte 4 is not UTF-8",
                "the text at byte 4 has a NUL inside it or none after it",
                "a text of 9 bytes is longer than the 128 MiB a message may have",
                "an array of 9 bytes is longer than the 64 MiB one may have",
                "the array that ends at byte 7 has an element running past it",
                "the descriptor index 2 is not below the 1 the message carries",
                "more than 64 containers are inside one another",
                "1 bytes are left after the last value",
            ]
        );
    }

    /// Any value of a few levels: what the property below writes and reads.
    fn any_value() -> BoxedStrategy<Value> {
        let leaf = prop_oneof![
            any::<u8>().prop_map(Value::Byte),
            any::<bool>().prop_map(Value::Boolean),
            any::<i16>().prop_map(Value::Int16),
            any::<u64>().prop_map(Value::Uint64),
            any::<i32>().prop_map(Value::Int32),
            "[^\\x00]{0,8}".prop_map(Value::String),
            Just(Value::ObjectPath(ObjectPath::root())),
        ];
        leaf.prop_recursive(4, 32, 4, |inner| {
            prop_oneof![
                inner
                    .clone()
                    .prop_map(|value| Value::Variant(Box::new(value))),
                proptest::collection::vec(inner.clone(), 1..4).prop_map(Value::Struct),
                proptest::collection::vec(any::<u32>(), 0..4).prop_map(|items| {
                    Value::Array(
                        Array::new(Type::Uint32, items.into_iter().map(Value::Uint32).collect())
                            .expect("one type"),
                    )
                }),
            ]
        })
        .boxed()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_value_reads_back_as_written_in_both_orders(
            values in proptest::collection::vec(any_value(), 0..4)
        ) {
            let kinds: Vec<Type> = values.iter().map(Value::type_of).collect();
            for order in [Endianness::Little, Endianness::Big] {
                let bytes = encode(&values, order, 0).expect("written");
                prop_assert_eq!(decode(&bytes, &kinds, order, 0), Ok(values.clone()));
            }
        }

        #[test]
        fn arbitrary_bytes_decode_or_are_refused_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
            signature in "[ybnqiuxtdsoghva(){}]{1,8}",
        ) {
            if let Ok(read) = Signature::read(&signature) {
                for order in [Endianness::Little, Endianness::Big] {
                    if let Ok(values) = decode(&bytes, read.types(), order, 4) {
                        prop_assert_eq!(encode(&values, order, 4), Ok(bytes.clone()));
                    }
                }
            }
        }
    }
}
