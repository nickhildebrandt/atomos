// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/read.rs` by Erick Tryzelaar and David
// Tolnay, under the MIT or Apache-2.0 licence; adopted and changed for
// atomos as roadmap M3.104 records.

//! The inputs a deserializer reads from -- a reader, a byte slice and a
//! string -- each through the sealed trait `Read`, and the decoding of a
//! string's escapes.

use std::cmp;
use std::io;
use std::mem;
use std::ops::Deref;
use std::str;

use atomos_text_location::Location;

use crate::error::{Error, ErrorCode};
use crate::iter::LineColIterator;

/// Trait used by the deserializer for iterating over input. This is manually
/// "specialized" for iterating over `&[u8]`. Once feature(specialization) is
/// stable we can use actual specialization.
///
/// This trait is sealed and cannot be implemented for types outside of
/// `atomos_json`.
pub trait Read<'de>: private::Sealed {
    #[doc(hidden)]
    fn next(&mut self) -> Result<Option<u8>, Error>;
    #[doc(hidden)]
    fn peek(&mut self) -> Result<Option<u8>, Error>;

    /// Only valid after a call to peek(). Discards the peeked byte.
    #[doc(hidden)]
    fn discard(&mut self);

    /// Position of the most recent call to next().
    ///
    /// The most recent call was probably next() and not peek(), but this method
    /// should try to return a sensible result if the most recent call was
    /// actually peek() because we don't always know.
    ///
    /// Only called in case of an error, so performance is not important.
    #[doc(hidden)]
    fn position(&self) -> Location;

    /// Position of the most recent call to peek().
    ///
    /// The most recent call was probably peek() and not next(), but this method
    /// should try to return a sensible result if the most recent call was
    /// actually next() because we don't always know.
    ///
    /// Only called in case of an error, so performance is not important.
    #[doc(hidden)]
    fn peek_position(&self) -> Location;

    /// Assumes the previous byte was a quotation mark. Parses a JSON-escaped
    /// string until the next quotation mark using the given scratch space if
    /// necessary. The scratch space is initially empty.
    #[doc(hidden)]
    fn parse_str<'s>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
    ) -> Result<Reference<'de, 's, str>, Error>;

    /// Assumes the previous byte was a quotation mark. Parses a JSON-escaped
    /// string until the next quotation mark using the given scratch space if
    /// necessary. The scratch space is initially empty.
    ///
    /// This function returns the raw bytes in the string with escape sequences
    /// expanded but without performing unicode validation.
    #[doc(hidden)]
    fn parse_str_raw<'s>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
    ) -> Result<Reference<'de, 's, [u8]>, Error>;

    /// Assumes the previous byte was a quotation mark. Parses a JSON-escaped
    /// string until the next quotation mark but discards the data.
    #[doc(hidden)]
    fn ignore_str(&mut self) -> Result<(), Error>;

    /// Assumes the previous byte was a hex escape sequence ('\u') in a string.
    /// Parses next hexadecimal sequence.
    ///
    /// Byte by byte, as an I/O stream reads it; a slice overrides it with
    /// its four bytes at once, and a `&str` never reads one by this path,
    /// its strings being read by its slice's (upstream gave each reader
    /// its own copy).
    #[doc(hidden)]
    fn decode_hex_escape(&mut self) -> Result<u16, Error> {
        let a = next_or_eof(self)?;
        let b = next_or_eof(self)?;
        let c = next_or_eof(self)?;
        let d = next_or_eof(self)?;
        match decode_four_hex_digits(a, b, c, d) {
            Some(val) => Ok(val),
            None => error(self, ErrorCode::InvalidEscape),
        }
    }
}

/// A string read: borrowed from the input itself, or copied to the scratch
/// space where escapes had to be resolved.
#[derive(Debug)]
pub enum Reference<'b, 'c, T>
where
    T: ?Sized + 'static,
{
    /// Borrowed from the input, for as long as the input lives.
    Borrowed(&'b T),
    /// Copied to the scratch space, for as long as it is not written again.
    Copied(&'c T),
}

/// Where a string read from a slice is: the slice's own bytes, from the
/// first index to before the second, or the scratch space it was copied to.
enum Place {
    Borrowed(usize, usize),
    Copied,
}

impl<T> Deref for Reference<'_, '_, T>
where
    T: ?Sized + 'static,
{
    type Target = T;

    fn deref(&self) -> &Self::Target {
        match *self {
            Reference::Borrowed(b) => b,
            Reference::Copied(c) => c,
        }
    }
}

/// JSON input source that reads from a `std::io` input stream.
#[derive(Debug)]
pub struct IoRead<R>
where
    R: io::Read,
{
    iter: LineColIterator<io::Bytes<R>>,
    /// Temporary storage of peeked byte.
    ch: Option<u8>,
}

/// JSON input source that reads from a slice of bytes.
///
/// This is more efficient than other iterators because `peek()` can be read-only
/// and we can compute line/col position only if an error happens.
#[derive(Debug)]
pub struct SliceRead<'a> {
    slice: &'a [u8],
    /// Index of the *next* byte that will be returned by `next()` or `peek()`.
    index: usize,
}

/// JSON input source that reads from a UTF-8 string.
///
/// Able to elide UTF-8 checks by assuming that the input is valid UTF-8.
#[derive(Debug)]
pub struct StrRead<'a> {
    delegate: SliceRead<'a>,
    text: &'a str,
    /// A string with escapes, decoded: the runs between them taken as the
    /// input's text and each escape as a character, so that what is read
    /// is text without being checked again.
    decoded: String,
}

/// Where a string's content is gathered once it has an escape: the bytes
/// of a slice or a stream, or the text of a `&str`. `Source` is what a run
/// between escapes is taken from.
trait Scratch {
    /// The input a run is copied from.
    type Source: ?Sized;
    /// Emptied, for a string's first escape: an earlier string's content
    /// goes.
    fn clear(&mut self);
    /// The input's run from `start` to before `end`, whose ends lie between
    /// characters: after a quotation mark or an escape, before a quotation
    /// mark or a backslash.
    fn run(&mut self, source: &Self::Source, start: usize, end: usize);
    /// An escape's ASCII character.
    fn ascii(&mut self, byte: u8);
    /// An escape's code point; a surrogate only where a reader that does
    /// not validate passes it on.
    fn code_point(&mut self, n: u32);
}

impl Scratch for Vec<u8> {
    type Source = [u8];

    #[inline]
    fn clear(&mut self) {
        Vec::clear(self);
    }

    #[inline]
    fn run(&mut self, source: &[u8], start: usize, end: usize) {
        self.extend_from_slice(&source[start..end]);
    }

    #[inline]
    fn ascii(&mut self, byte: u8) {
        self.push(byte);
    }

    /// Inlined, an ASCII code point pushed as its byte: a call of its own
    /// for each `\u` escape cost one of control characters 13 instructions
    /// more than `serde_json`, which inlines it (measurement 0444, the
    /// profile of 2026-12-28).
    #[expect(
        clippy::inline_always,
        reason = "measured: left to the optimiser, it stays a call of its own in the cold escape's reader"
    )]
    #[inline(always)]
    fn code_point(&mut self, n: u32) {
        match u8::try_from(n) {
            Ok(byte) if byte.is_ascii() => self.push(byte),
            _ => push_wtf8_codepoint(n, self),
        }
    }
}

impl Scratch for String {
    type Source = str;

    #[inline]
    fn clear(&mut self) {
        String::clear(self);
    }

    #[inline]
    fn run(&mut self, source: &str, start: usize, end: usize) {
        self.push_str(&source[start..end]);
    }

    #[inline]
    fn ascii(&mut self, byte: u8) {
        self.push(char::from(byte));
    }

    #[inline]
    fn code_point(&mut self, n: u32) {
        // Text is read validating: a surrogate is refused before it comes.
        self.push(char::from_u32(n).unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}

// Prevent users from implementing the Read trait.
mod private {
    /// Implemented by the crate's readers alone, so that no other type is one.
    pub trait Sealed {}
}

//////////////////////////////////////////////////////////////////////////////

impl<R> IoRead<R>
where
    R: io::Read,
{
    /// Create a JSON input source to read from a `std::io` input stream.
    ///
    /// When reading from a source against which short reads are not efficient, such
    /// as a [`File`], you will want to apply your own buffering because `atomos_json`
    /// will not buffer the input. See [`std::io::BufReader`].
    ///
    /// [`File`]: std::fs::File
    #[expect(
        clippy::unbuffered_bytes,
        reason = "the reader is read byte by byte, as serde_json reads it; a caller that reads a file hands it buffered"
    )]
    pub fn new(reader: R) -> Self {
        IoRead {
            iter: LineColIterator::new(reader.bytes()),
            ch: None,
        }
    }
}

impl<R> private::Sealed for IoRead<R> where R: io::Read {}

impl<R> IoRead<R>
where
    R: io::Read,
{
    fn parse_str_bytes<'s, T, F>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
        validate: bool,
        result: F,
    ) -> Result<T, Error>
    where
        T: 's,
        F: FnOnce(&'s Self, &'s [u8]) -> Result<T, Error>,
    {
        let start = scratch.len();
        let mut escapes = Escapes {
            continued: 0,
            raw: start,
        };
        match self.string_bytes(scratch, validate, &mut escapes) {
            Ok(()) => {
                self.iter.continued(escapes.continued(scratch, start));
                result(self, scratch)
            }
            Err(error) => Err(escapes.in_string(scratch, start).place(error)),
        }
    }

    /// A string's content, up to and with its closing quotation mark, into
    /// `scratch`, what its escapes decode to noted in `escapes`.
    #[inline]
    fn string_bytes(
        &mut self,
        scratch: &mut Vec<u8>,
        validate: bool,
        escapes: &mut Escapes,
    ) -> Result<(), Error> {
        loop {
            let ch = next_or_eof(self)?;
            if !is_escape(ch, true) {
                scratch.push(ch);
                continue;
            }
            match ch {
                b'"' => return Ok(()),
                b'\\' => {
                    let decoded = scratch.len();
                    let unescaped = parse_escape(self, validate, scratch);
                    escapes.decoded(scratch, decoded);
                    unescaped?;
                }
                _ => {
                    if validate {
                        // The control character, read last, is a character
                        // of its own: the refusal names it, not the
                        // character before it.
                        escapes.raw = scratch.len();
                        return error(self, ErrorCode::ControlCharacterWhileParsingString);
                    }
                    scratch.push(ch);
                }
            }
        }
    }

    /// A string passed over, up to and with its closing quotation mark,
    /// each byte that continues a character counted in `text`.
    fn ignore_string(&mut self, text: &mut InString) -> Result<(), Error> {
        loop {
            let ch = next_or_eof(self)?;
            if !is_escape(ch, true) {
                text.byte(ch);
                continue;
            }
            match ch {
                b'"' => return Ok(()),
                b'\\' => {
                    text.escape();
                    ignore_escape(self)?;
                }
                _ => {
                    text.escape();
                    return error(self, ErrorCode::ControlCharacterWhileParsingString);
                }
            }
        }
    }
}

/// A stream's string as it is read: only inside a string may a byte beyond
/// ASCII stand, so the stream's counter counts bytes and the string's
/// reader the bytes that continue a character, handed to the counter when
/// the string ends; a refusal inside it is moved back by them. Measured by
/// measurement 0444: the counter taking every byte apart made reading a
/// stream up to 11 % slower than `serde_json`. A string read is counted
/// once it is in the scratch space, its bytes at once (`Escapes`); a
/// string passed over, byte by byte as it is read.
#[derive(Default)]
struct InString {
    /// The string's bytes so far that continue a character.
    continued: usize,
    /// Those of them at its end so far: the bytes after the start of the
    /// character read last.
    trailing: usize,
}

impl InString {
    /// A byte of the string as it stands in the input.
    #[inline]
    fn byte(&mut self, byte: u8) {
        let continues = is_continuation(byte);
        self.continued += usize::from(continues);
        self.trailing = if continues { self.trailing + 1 } else { 0 };
    }

    /// An escape, or a control character, read: ASCII, a character of its
    /// own.
    #[inline]
    fn escape(&mut self) {
        self.trailing = 0;
    }

    /// `error`, refused inside the string, at the character read last.
    #[cold]
    fn place(&self, error: Error) -> Error {
        error.within_string(self.continued, self.trailing)
    }
}

/// What the escapes of a stream's string read into the scratch space
/// decoded to: the scratch space holds the string's own bytes but where an
/// escape stood, so the string is counted there, in one pass when it ends,
/// less the escapes' bytes, rather than byte by byte as it is read (which
/// cost reading a stream a twelfth more instructions than `serde_json`'s,
/// measurement 0444, the profile of 2026-12-28).
struct Escapes {
    /// The bytes the escapes decoded to that continue a character.
    continued: usize,
    /// Where in the scratch space the string's bytes after its last
    /// escape begin.
    raw: usize,
}

impl Escapes {
    /// An escape read, or refused, into `scratch` from `decoded` on. What
    /// one byte holds is ASCII and continues nothing; only a `\u` escape
    /// beyond ASCII decodes to more, and is counted.
    #[inline]
    fn decoded(&mut self, scratch: &[u8], decoded: usize) {
        let escape = &scratch[decoded..];
        if escape.len() > 1 {
            self.continued += continuations(escape);
        }
        self.raw = scratch.len();
    }

    /// The bytes of the string in `scratch` from `start` on that continue
    /// a character as it stands in the input.
    #[inline]
    fn continued(&self, scratch: &[u8], start: usize) -> usize {
        continuations(&scratch[start..]) - self.continued
    }

    /// The string in `scratch` from `start` on, counted as it stands in
    /// the input, for a refusal inside it.
    #[cold]
    fn in_string(&self, scratch: &[u8], start: usize) -> InString {
        InString {
            continued: self.continued(scratch, start),
            trailing: scratch[self.raw..]
                .iter()
                .rev()
                .take_while(|byte| is_continuation(**byte))
                .count(),
        }
    }
}

/// The bytes of `bytes` that continue a character of UTF-8, summed with
/// no check of overflow, which the count, at most the slice's length,
/// cannot: checked, as the workspace's profile checks `count`'s sum, the
/// sum is not vectorised, and counting cost a stream's string seven
/// instructions a byte (the profile of measurement 0444, 2026-12-28).
#[inline]
fn continuations(bytes: &[u8]) -> usize {
    bytes.iter().fold(0, |count: usize, byte| {
        count.wrapping_add(usize::from(is_continuation(*byte)))
    })
}

impl<'de, R> Read<'de> for IoRead<R>
where
    R: io::Read,
{
    #[inline]
    fn next(&mut self) -> Result<Option<u8>, Error> {
        match self.ch.take() {
            Some(ch) => Ok(Some(ch)),
            None => match self.iter.next() {
                Some(Err(error)) => Err(Error::io(error)),
                Some(Ok(ch)) => Ok(Some(ch)),
                None => Ok(None),
            },
        }
    }

    #[inline]
    fn peek(&mut self) -> Result<Option<u8>, Error> {
        match self.ch {
            Some(ch) => Ok(Some(ch)),
            None => match self.iter.next() {
                Some(Err(error)) => Err(Error::io(error)),
                Some(Ok(ch)) => {
                    self.ch = Some(ch);
                    Ok(self.ch)
                }
                None => Ok(None),
            },
        }
    }

    #[inline]
    fn discard(&mut self) {
        self.ch = None;
    }

    fn position(&self) -> Location {
        self.iter.location()
    }

    fn peek_position(&self) -> Location {
        // The LineColIterator updates its position during peek() so it has the
        // right one here.
        self.position()
    }

    fn parse_str<'s>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
    ) -> Result<Reference<'de, 's, str>, Error> {
        self.parse_str_bytes(scratch, true, as_str)
            .map(Reference::Copied)
    }

    fn parse_str_raw<'s>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
    ) -> Result<Reference<'de, 's, [u8]>, Error> {
        self.parse_str_bytes(scratch, false, |_, bytes| Ok(bytes))
            .map(Reference::Copied)
    }

    fn ignore_str(&mut self) -> Result<(), Error> {
        let mut text = InString::default();
        match self.ignore_string(&mut text) {
            Ok(()) => {
                self.iter.continued(text.continued);
                Ok(())
            }
            Err(error) => Err(text.place(error)),
        }
    }
}

//////////////////////////////////////////////////////////////////////////////

impl<'a> SliceRead<'a> {
    /// Create a JSON input source to read from a slice of bytes.
    pub fn new(slice: &'a [u8]) -> Self {
        SliceRead { slice, index: 0 }
    }

    /// The place of the byte before `i`, the one read last: its line, its
    /// column in characters -- the bytes that begin one, so that a
    /// character of several bytes is one column -- and the offset of the
    /// character that holds it; column 0, at the line's start, where `i`
    /// is the first byte of a line.
    fn position_of_index(&self, i: usize) -> Location {
        let read = &self.slice[..i];
        // A line ends with a line feed, a carriage return and a line feed,
        // or a carriage return alone, as `Lines` ends one; a carriage return
        // read last ends its line until a line feed is read after it, as
        // the stream's counter has it.
        let start_of_line = memchr::memrchr2(b'\n', b'\r', read).map_or(0, |position| position + 1);
        let line = 1 + memchr::memchr2_iter(b'\n', b'\r', &read[..start_of_line])
            .filter(|&at| read[at] == b'\n' || read.get(at + 1) != Some(&b'\n'))
            .count();
        let column = self.slice[start_of_line..i]
            .iter()
            .filter(|byte| !is_continuation(**byte))
            .count();
        let offset = (start_of_line..i)
            .rev()
            .find(|&at| !is_continuation(self.slice[at]))
            .unwrap_or(start_of_line);
        place(line, column, offset)
    }

    fn skip_to_escape(&mut self, forbid_control_characters: bool) {
        type Chunk = u64;

        const STEP: usize = mem::size_of::<Chunk>();
        const ONE_BYTES: Chunk = Chunk::MAX / 255; // 0x0101...01

        // Immediately bail-out on empty strings and consecutive escapes (e.g. \u041b\u0435)
        if self.index == self.slice.len()
            || is_escape(self.slice[self.index], forbid_control_characters)
        {
            return;
        }
        self.index += 1;

        let rest = &self.slice[self.index..];

        if !forbid_control_characters {
            self.index += memchr::memchr2(b'"', b'\\', rest).unwrap_or(rest.len());
            return;
        }

        // We wish to find the first byte in range 0x00..=0x1F or " or \. Ideally, we'd use
        // something akin to memchr3, but the memchr crate does not support this at the moment.
        // Therefore, we use a variation on Mycroft's algorithm [1] to provide performance better
        // than a naive loop. It runs faster than equivalent two-pass memchr2+SWAR code on
        // benchmarks and it's cross-platform, so probably the right fit.
        // [1]: https://groups.google.com/forum/#!original/comp.lang.c/2HtQXvg7iKc/xOJeipH6KLMJ

        let start = self.index;
        let (chunks, _) = rest.as_chunks::<STEP>();
        for (number, chunk) in chunks.iter().enumerate() {
            let chars = Chunk::from_le_bytes(*chunk);
            let contains_ctrl = chars.wrapping_sub(ONE_BYTES * 0x20) & !chars;
            let chars_quote = chars ^ (ONE_BYTES * Chunk::from(b'"'));
            let contains_quote = chars_quote.wrapping_sub(ONE_BYTES) & !chars_quote;
            let chars_backslash = chars ^ (ONE_BYTES * Chunk::from(b'\\'));
            let contains_backslash = chars_backslash.wrapping_sub(ONE_BYTES) & !chars_backslash;
            let masked = (contains_ctrl | contains_quote | contains_backslash) & (ONE_BYTES << 7);
            if masked != 0 {
                self.index = start + number * STEP + masked.trailing_zeros() as usize / 8;
                return;
            }
        }

        self.index += rest.len() / STEP * STEP;
        self.skip_to_escape_slow();
    }

    #[cold]
    #[inline(never)]
    fn skip_to_escape_slow(&mut self) {
        while self.index < self.slice.len() && !is_escape(self.slice[self.index], true) {
            self.index += 1;
        }
    }

    /// The big optimization here over `IoRead` is that if the string contains no
    /// backslash escape sequences, the returned &str is a slice of the raw JSON
    /// data so we avoid copying into the scratch space.
    fn parse_str_bytes<'s, T, F>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
        validate: bool,
        result: F,
    ) -> Result<Reference<'a, 's, T>, Error>
    where
        T: ?Sized + 's,
        F: for<'f> FnOnce(&'s Self, &'f [u8]) -> Result<&'f T, Error>,
    {
        let slice = self.slice;
        match self.parse_str_place(slice, scratch, validate)? {
            Place::Borrowed(start, end) => {
                result(self, &slice[start..end]).map(Reference::Borrowed)
            }
            Place::Copied => result(self, scratch).map(Reference::Copied),
        }
    }

    /// Reads a string's content up to its closing quotation mark, and says
    /// where it is: the input's own bytes where it has no escape, else
    /// `scratch`, which it is copied into from `source`, the input, with its
    /// escapes decoded. Inlined
    /// into each reader's `parse_str`, as `serde_json`'s `parse_str_bytes`
    /// is: called, and its place returned through memory, it made reading a
    /// `&str` 4 to 6 % slower than `serde_json` (measurement 0444).
    #[expect(
        clippy::inline_always,
        reason = "measured: left to the optimiser, it stays a call of its own"
    )]
    #[inline(always)]
    fn parse_str_place<S: Scratch>(
        &mut self,
        source: &S::Source,
        scratch: &mut S,
        validate: bool,
    ) -> Result<Place, Error> {
        // Index of the first byte not yet copied into the scratch space.
        let mut start = self.index;
        // Whether an escape was met, and the string is copied: `scratch`,
        // which may hold an earlier string, is emptied then and only then,
        // so that a string with no escape costs it nothing.
        let mut copied = false;

        loop {
            self.skip_to_escape(validate);
            if self.index == self.slice.len() {
                return error(self, ErrorCode::EofWhileParsingString);
            }
            match self.slice[self.index] {
                b'"' => {
                    let end = self.index;
                    self.index += 1;
                    if !copied {
                        // Fast path: a slice of the raw JSON without any
                        // copying.
                        return Ok(Place::Borrowed(start, end));
                    }
                    scratch.run(source, start, end);
                    return Ok(Place::Copied);
                }
                b'\\' => {
                    if !copied {
                        scratch.clear();
                        copied = true;
                    }
                    // Between two escapes there is no run to copy: in a
                    // string of escapes alone, copying the empty runs cost
                    // a `&str`'s reader a sixth more instructions than
                    // `serde_json`'s (measurement 0444, 2026-12-28).
                    if start < self.index {
                        scratch.run(source, start, self.index);
                    }
                    self.index += 1;
                    parse_escape(self, validate, scratch)?;
                    start = self.index;
                }
                _ => {
                    self.index += 1;
                    return error(self, ErrorCode::ControlCharacterWhileParsingString);
                }
            }
        }
    }
}

impl private::Sealed for SliceRead<'_> {}

impl<'a> Read<'a> for SliceRead<'a> {
    #[inline]
    fn next(&mut self) -> Result<Option<u8>, Error> {
        // `Ok(self.slice.get(self.index).map(|ch| { self.index += 1; *ch }))`
        // is about 10% slower.
        Ok(if self.index < self.slice.len() {
            let ch = self.slice[self.index];
            self.index += 1;
            Some(ch)
        } else {
            None
        })
    }

    #[inline]
    fn peek(&mut self) -> Result<Option<u8>, Error> {
        // `Ok(self.slice.get(self.index).map(|ch| *ch))` is about 10% slower
        // for some reason.
        Ok(if self.index < self.slice.len() {
            Some(self.slice[self.index])
        } else {
            None
        })
    }

    #[inline]
    fn discard(&mut self) {
        self.index += 1;
    }

    fn position(&self) -> Location {
        self.position_of_index(self.index)
    }

    fn peek_position(&self) -> Location {
        // Cap it at slice.len() just in case the most recent call was next()
        // and it returned the last byte.
        self.position_of_index(cmp::min(self.slice.len(), self.index + 1))
    }

    fn parse_str<'s>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
    ) -> Result<Reference<'a, 's, str>, Error> {
        self.parse_str_bytes(scratch, true, as_str)
    }

    fn parse_str_raw<'s>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
    ) -> Result<Reference<'a, 's, [u8]>, Error> {
        self.parse_str_bytes(scratch, false, |_, bytes| Ok(bytes))
    }

    fn ignore_str(&mut self) -> Result<(), Error> {
        loop {
            self.skip_to_escape(true);
            if self.index == self.slice.len() {
                return error(self, ErrorCode::EofWhileParsingString);
            }
            match self.slice[self.index] {
                b'"' => {
                    self.index += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.index += 1;
                    ignore_escape(self)?;
                }
                _ => {
                    return error(self, ErrorCode::ControlCharacterWhileParsingString);
                }
            }
        }
    }

    #[inline]
    fn decode_hex_escape(&mut self) -> Result<u16, Error> {
        if let [a, b, c, d, ..] = self.slice[self.index..] {
            self.index += 4;
            match decode_four_hex_digits(a, b, c, d) {
                Some(val) => Ok(val),
                None => error(self, ErrorCode::InvalidEscape),
            }
        } else {
            self.index = self.slice.len();
            error(self, ErrorCode::EofWhileParsingString)
        }
    }
}

//////////////////////////////////////////////////////////////////////////////

impl<'a> StrRead<'a> {
    /// Create a JSON input source to read from a UTF-8 string.
    pub fn new(s: &'a str) -> Self {
        StrRead {
            delegate: SliceRead::new(s.as_bytes()),
            text: s,
            decoded: String::new(),
        }
    }
}

impl private::Sealed for StrRead<'_> {}

impl<'a> Read<'a> for StrRead<'a> {
    #[inline]
    fn next(&mut self) -> Result<Option<u8>, Error> {
        self.delegate.next()
    }

    #[inline]
    fn peek(&mut self) -> Result<Option<u8>, Error> {
        self.delegate.peek()
    }

    #[inline]
    fn discard(&mut self) {
        self.delegate.discard();
    }

    fn position(&self) -> Location {
        self.delegate.position()
    }

    fn peek_position(&self) -> Location {
        self.delegate.peek_position()
    }

    /// A string, read without a check of its text: one with no escape is
    /// the input's own text, its bounds quotation marks, ASCII, so sliced
    /// between characters; one with escapes is decoded into a `String` of
    /// the reader's own, its runs the input's text and each escape a
    /// character, where `scratch`'s bytes would need checking again
    /// (measurement 0444).
    fn parse_str<'s>(&'s mut self, _: &'s mut Vec<u8>) -> Result<Reference<'a, 's, str>, Error> {
        match self
            .delegate
            .parse_str_place(self.text, &mut self.decoded, true)?
        {
            Place::Borrowed(start, end) => Ok(Reference::Borrowed(&self.text[start..end])),
            Place::Copied => Ok(Reference::Copied(&self.decoded)),
        }
    }

    fn parse_str_raw<'s>(
        &'s mut self,
        scratch: &'s mut Vec<u8>,
    ) -> Result<Reference<'a, 's, [u8]>, Error> {
        self.delegate.parse_str_raw(scratch)
    }

    fn ignore_str(&mut self) -> Result<(), Error> {
        self.delegate.ignore_str()
    }
}

//////////////////////////////////////////////////////////////////////////////

fn is_escape(ch: u8, including_control_characters: bool) -> bool {
    ch == b'"' || ch == b'\\' || (including_control_characters && ch < 0x20)
}

/// The next byte of a string, its end refused. Inlined into each loop
/// that reads a string: left a call of its own, it cost reading a stream
/// thirteen instructions a byte more than `serde_json`'s (measurement
/// 0444, the profile of 2026-12-28).
#[expect(
    clippy::inline_always,
    reason = "measured: left to the optimiser, it stays a call of its own for the stream"
)]
#[inline(always)]
fn next_or_eof<'de, R>(read: &mut R) -> Result<u8, Error>
where
    R: ?Sized + Read<'de>,
{
    match read.next()? {
        Some(b) => Ok(b),
        None => error(read, ErrorCode::EofWhileParsingString),
    }
}

fn peek_or_eof<'de, R>(read: &mut R) -> Result<u8, Error>
where
    R: ?Sized + Read<'de>,
{
    match read.peek()? {
        Some(b) => Ok(b),
        None => error(read, ErrorCode::EofWhileParsingString),
    }
}

/// Whether `byte` continues a character of UTF-8 rather than begins one: a
/// column counts the bytes that begin one.
pub(crate) const fn is_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

/// The place of a line, a column and an offset a reader counted.
pub(crate) fn place(line: usize, column: usize, offset: usize) -> Location {
    Location::new(
        u64::try_from(line).unwrap_or(u64::MAX),
        u64::try_from(column).unwrap_or(u64::MAX),
        offset,
    )
}

fn error<'de, R, T>(read: &R, reason: ErrorCode) -> Result<T, Error>
where
    R: ?Sized + Read<'de>,
{
    Err(Error::syntax(reason, read.position()))
}

fn as_str<'de, 's, R: Read<'de>>(read: &R, slice: &'s [u8]) -> Result<&'s str, Error> {
    match str::from_utf8(slice) {
        Ok(s) => Ok(s),
        Err(error) => {
            // Point at the first invalid UTF-8 byte. `read` is positioned at
            // the closing quote of the string whose content is `slice`: the
            // bad byte's column is the quote's less the characters begun from
            // the bad byte on, as the reader counted them, so that a byte
            // that is no character's start is a column of its own. If the
            // JSON string contained escape sequences, the place is
            // approximate.
            let position = read.position();
            let tail = &slice[error.valid_up_to()..];
            let begun = tail.iter().filter(|byte| !is_continuation(**byte)).count();
            Err(Error::syntax(
                ErrorCode::InvalidUnicodeCodePoint,
                Location::new(
                    position.line(),
                    position
                        .column()
                        .saturating_sub(u64::try_from(begun).unwrap_or(u64::MAX)),
                    position.offset().saturating_sub(tail.len()),
                ),
            ))
        }
    }
}

/// Parses a JSON escape sequence and appends it into the scratch space. Assumes
/// the previous byte read was a backslash.
fn parse_escape<'de, R: Read<'de>, S: Scratch + ?Sized>(
    read: &mut R,
    validate: bool,
    scratch: &mut S,
) -> Result<(), Error> {
    let ch = next_or_eof(read)?;

    match ch {
        b'"' => scratch.ascii(b'"'),
        b'\\' => scratch.ascii(b'\\'),
        b'/' => scratch.ascii(b'/'),
        b'b' => scratch.ascii(b'\x08'),
        b'f' => scratch.ascii(b'\x0c'),
        b'n' => scratch.ascii(b'\n'),
        b'r' => scratch.ascii(b'\r'),
        b't' => scratch.ascii(b'\t'),
        b'u' => return parse_unicode_escape(read, validate, scratch),
        _ => return error(read, ErrorCode::InvalidEscape),
    }

    Ok(())
}

/// Parses a JSON \u escape and appends it into the scratch space. Assumes `\u`
/// has just been read.
#[cold]
fn parse_unicode_escape<'de, R: Read<'de>, S: Scratch + ?Sized>(
    read: &mut R,
    validate: bool,
    scratch: &mut S,
) -> Result<(), Error> {
    let mut n = read.decode_hex_escape()?;

    // Non-BMP characters are encoded as a sequence of two hex escapes,
    // representing UTF-16 surrogates. If deserializing a utf-8 string the
    // surrogates are required to be paired, whereas deserializing a byte string
    // accepts lone surrogates.
    if validate && (0xDC00..=0xDFFF).contains(&n) {
        // XXX: This is actually a trailing surrogate.
        return error(read, ErrorCode::LoneLeadingSurrogateInHexEscape);
    }

    loop {
        if !(0xD800..=0xDBFF).contains(&n) {
            // Every u16 outside of the surrogate ranges is guaranteed to be a
            // legal char.
            scratch.code_point(u32::from(n));
            return Ok(());
        }

        // n is a leading surrogate, we now expect a trailing surrogate.
        let n1 = n;

        if peek_or_eof(read)? == b'\\' {
            read.discard();
        } else {
            return if validate {
                read.discard();
                error(read, ErrorCode::UnexpectedEndOfHexEscape)
            } else {
                scratch.code_point(u32::from(n1));
                Ok(())
            };
        }

        if peek_or_eof(read)? == b'u' {
            read.discard();
        } else {
            return if validate {
                read.discard();
                error(read, ErrorCode::UnexpectedEndOfHexEscape)
            } else {
                scratch.code_point(u32::from(n1));
                // The \ prior to this byte started an escape sequence, so we
                // need to parse that now. This recursive call does not blow the
                // stack on malicious input because the escape is not \u, so it
                // will be handled by one of the easy nonrecursive cases.
                parse_escape(read, validate, scratch)
            };
        }

        let n2 = read.decode_hex_escape()?;

        if !(0xDC00..=0xDFFF).contains(&n2) {
            if validate {
                return error(read, ErrorCode::LoneLeadingSurrogateInHexEscape);
            }
            scratch.code_point(u32::from(n1));
            // If n2 is a leading surrogate, we need to restart.
            n = n2;
            continue;
        }

        // This value is in range U+10000..=U+10FFFF, which is always a valid
        // codepoint.
        let n = ((u32::from(n1 - 0xD800) << 10) | u32::from(n2 - 0xDC00)) + 0x1_0000;
        scratch.code_point(n);
        return Ok(());
    }
}

/// Adds a WTF-8 code point beyond ASCII to the end of the buffer, an ASCII
/// one being its byte (`Scratch::code_point`). This is a more efficient
/// implementation of `String::push`. The code point may be a surrogate.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "each cast takes bits UTF-8 puts in one byte, shifted and masked below 256 first"
)]
fn push_wtf8_codepoint(n: u32, scratch: &mut Vec<u8>) {
    // UTF-8's encoding, applied to every code point from 0x80 to below
    // 0x11_0000 -- surrogates too, which only a reader that does not
    // validate passes on (WTF-8).
    let encoded: &[u8] = match n {
        ..=0x7FF => &[
            (n >> 6) as u8 | 0b1100_0000,
            (n & 0b0011_1111) as u8 | 0b1000_0000,
        ],
        0x800..=0xFFFF => &[
            (n >> 12) as u8 | 0b1110_0000,
            ((n >> 6) & 0b0011_1111) as u8 | 0b1000_0000,
            (n & 0b0011_1111) as u8 | 0b1000_0000,
        ],
        _ => &[
            ((n >> 18) & 0b0000_0111) as u8 | 0b1111_0000,
            ((n >> 12) & 0b0011_1111) as u8 | 0b1000_0000,
            ((n >> 6) & 0b0011_1111) as u8 | 0b1000_0000,
            (n & 0b0011_1111) as u8 | 0b1000_0000,
        ],
    };
    scratch.extend_from_slice(encoded);
}

/// Parses a JSON escape sequence and discards the value. Assumes the previous
/// byte read was a backslash.
fn ignore_escape<'de, R>(read: &mut R) -> Result<(), Error>
where
    R: ?Sized + Read<'de>,
{
    let ch = next_or_eof(read)?;

    match ch {
        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
        b'u' => {
            // At this point we don't care if the codepoint is valid. We just
            // want to consume it. We don't actually know what is valid or not
            // at this point, because that depends on if this string will
            // ultimately be parsed into a string or a byte buffer in the "real"
            // parse.

            read.decode_hex_escape()?;
        }
        _ => {
            return error(read, ErrorCode::InvalidEscape);
        }
    }

    Ok(())
}

/// Each byte's value as a hexadecimal digit, or -1 where it is none, for
/// the less significant digit of a byte: a literal table, so no part of it
/// is computed at compile time alone (upstream built both tables by a
/// `const fn`).
#[rustfmt::skip]
static HEX: [i16; 256] = {
    const __: i16 = -1;
    [
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
         0,  1,  2,  3,  4,  5,  6,  7,  8,  9, __, __, __, __, __, __,
        __, 10, 11, 12, 13, 14, 15, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, 10, 11, 12, 13, 14, 15, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
        __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __,
    ]
};

/// [`HEX`] for the more significant digit of a byte: each value 16 times
/// as great, or -1. Two tables, as upstream has them, combine four digits
/// in three operations of a bit where one table shifted each digit: that
/// cost a `\u` escape six instructions more than `serde_json` (measurement
/// 0444, the profile of 2026-12-28).
#[rustfmt::skip]
static HEX_HIGH: [i16; 256] = {
    const ___: i16 = -1;
    [
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
          0,  16,  32,  48,  64,  80,  96, 112, 128, 144, ___, ___, ___, ___, ___, ___,
        ___, 160, 176, 192, 208, 224, 240, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, 160, 176, 192, 208, 224, 240, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
        ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___, ___,
    ]
};

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "four hex digits make at most 16 bits, and the cast is on the branch where no digit was invalid, the sign clear"
)]
fn decode_four_hex_digits(a: u8, b: u8, c: u8, d: u8) -> Option<u16> {
    let a = i32::from(HEX_HIGH[usize::from(a)]);
    let b = i32::from(HEX[usize::from(b)]);
    let c = i32::from(HEX_HIGH[usize::from(c)]);
    let d = i32::from(HEX[usize::from(d)]);

    let codepoint = ((a | b) << 8) | c | d;

    // A single sign bit check: a digit that is none is -1, all bits set,
    // which stays negative whatever it is combined with or shifted by.
    if codepoint >= 0 {
        Some(codepoint as u16)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{Read as _, Reference, StrRead};

    #[test]
    fn a_str_s_string_with_escapes_is_decoded_as_text_of_its_own() {
        // Technique: example. Oracle: measurement 0444, item 2 -- a `&str`'s
        // string with escapes is decoded into text, never into the bytes'
        // scratch that would be checked as UTF-8 again; one without is the
        // input's own text; each string read anew.
        let mut read = StrRead::new("\u{e9}\\u00e9\\ud83d\\ude00\\n\" \"c\\td\" \"plain\"");
        let mut scratch = Vec::new();
        let first = read.parse_str(&mut scratch).expect("text");
        assert!(
            matches!(first, Reference::Copied("\u{e9}\u{e9}\u{1f600}\n")),
            "{first:?}"
        );
        assert!(scratch.is_empty(), "the bytes' scratch stays unused");
        for skipped in *b" \"" {
            assert_eq!(read.next().expect("read"), Some(skipped));
        }
        let second = read.parse_str(&mut scratch).expect("text");
        assert!(matches!(second, Reference::Copied("c\td")), "{second:?}");
        for skipped in *b" \"" {
            assert_eq!(read.next().expect("read"), Some(skipped));
        }
        let third = read.parse_str(&mut scratch).expect("text");
        assert!(matches!(third, Reference::Borrowed("plain")), "{third:?}");
    }
}
