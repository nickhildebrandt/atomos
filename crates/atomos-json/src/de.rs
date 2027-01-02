// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `src/de.rs`; changed for atomos, which reads a
//! refusal's place in characters and keeps no stream of values.
//!
//! JSON read into any Rust type that implements serde's `Deserialize`: the
//! deserializer over a reader, a byte slice or a string, and the functions
//! that read a whole input with it.

use std::marker::PhantomData;
use std::result;
use std::str::FromStr;

use serde::de::value::StrDeserializer;
use serde::de::{self, Expected, Unexpected};
use serde::forward_to_deserialize_any;

use crate::error::{Error, ErrorCode};
use crate::lexical;
use crate::number::Number;
use crate::read::{self, Reference};
use crate::scratch::Bytes;

pub(crate) use crate::read::Read;

//////////////////////////////////////////////////////////////////////////////

/// How deep arrays and objects nest, each `[` and `{` a level, before a
/// reader refuses the level that reaches it and a writer refuses to open
/// it: 127 levels are read and written, the 128th is refused. The bound of
/// the recursion that reads and writes them, so that no input and no value
/// exhausts the stack; one bound for both, so that what atomos writes it
/// reads back.
pub(crate) const NESTING: u8 = 128;

/// A structure that deserializes JSON into Rust values.
#[derive(Debug)]
pub struct Deserializer<R> {
    read: R,
    /// What a string or a number's digits are copied into, wiped before it
    /// is written again and when the deserializer goes.
    scratch: Bytes,
    remaining_depth: u8,
    single_precision: bool,
    /// Whether the caller asked for numbers as written
    /// ([`Deserializer::numbers_as_written`]).
    numbers_as_written: bool,
    /// Whether the number being read is recorded in `written`.
    recording: bool,
    /// The text of the number being read, up to one byte past
    /// [`MOST_WRITTEN`].
    written: Vec<u8>,
}

impl<'de, R> Deserializer<R>
where
    R: read::Read<'de>,
{
    /// Create a JSON deserializer from one of the possible `atomos_json` input
    /// sources.
    ///
    /// When reading from a source against which short reads are not efficient, such
    /// as a [`File`], you will want to apply your own buffering because `atomos_json`
    /// will not buffer the input. See [`std::io::BufReader`].
    ///
    /// A caller uses [`Deserializer::from_slice`] or
    /// [`Deserializer::from_reader`].
    ///
    /// [`File`]: std::fs::File
    pub(crate) fn new(read: R) -> Self {
        Deserializer {
            read,
            scratch: Bytes::default(),
            remaining_depth: NESTING,
            single_precision: false,
            numbers_as_written: false,
            recording: false,
            written: Vec::new(),
        }
    }

    /// Asks for each number that no `i64`, no `u64` and no `f64` holds to
    /// be handed to the visitor as it was written, rather than as the
    /// double nearest it or a refusal where no double is near it: an
    /// integer beyond 64 bits, a fraction with more digits than a double
    /// keeps, `1e400`, `1e-400`. A double holds a number where the shortest
    /// text that reads back to it is that number: `0.1` and `1e2` are read
    /// as doubles still, `1.000000000000000000001` is not.
    ///
    /// Such a number comes to [`Visitor::visit_newtype_struct`] (JSON has
    /// no newtype of its own, so nothing else comes there), with a
    /// deserializer of its text as a string, which the reader has held to
    /// JSON's grammar of a number (RFC 8259 §6): as written, sign,
    /// zeros and exponent and all. A number written longer than 4,096
    /// bytes is read as without the asking, its text never kept. Only a
    /// visitor that takes any value (`deserialize_any`) is asked; one
    /// that asks for a type of number is handed that type as before, and
    /// a reader that does not ask reads every number as before.
    ///
    /// [`Visitor::visit_newtype_struct`]: de::Visitor::visit_newtype_struct
    #[must_use]
    pub fn numbers_as_written(mut self) -> Self {
        self.numbers_as_written = true;
        self
    }
}

impl<R> Deserializer<read::IoRead<R>>
where
    R: std::io::Read,
{
    /// Creates a JSON deserializer from an `io::Read`.
    ///
    /// Reader-based deserializers do not support deserializing borrowed types
    /// like `&str`, since the `std::io::Read` trait has no non-copying methods
    /// -- everything it does involves copying bytes out of the data source.
    pub fn from_reader(reader: R) -> Self {
        Deserializer::new(read::IoRead::new(reader))
    }
}

impl<'a> Deserializer<read::SliceRead<'a>> {
    /// Creates a JSON deserializer from a `&[u8]`.
    #[must_use]
    pub fn from_slice(bytes: &'a [u8]) -> Self {
        Deserializer::new(read::SliceRead::new(bytes))
    }
}

impl<'a> Deserializer<read::StrRead<'a>> {
    /// Creates a JSON deserializer from a `&str`.
    pub(crate) fn from_str(s: &'a str) -> Self {
        Deserializer::new(read::StrRead::new(s))
    }
}

/// Whether `double`, read from `text`, holds the number `text` writes:
/// whether the shortest text that reads back to the double, as atomos-json
/// writes it, is that number, whatever the zeros and the exponent either is
/// written with. `0.1`, `1e2` and `-0` are held; `1.000000000000000000001`,
/// `18446744073709551616` (2^64, which a double holds, written back as
/// `1.8446744073709552e19`) and `1e-400` (nearest 0) are not.
fn holds(double: f64, text: &[u8]) -> bool {
    let mut buffer = zmij::Buffer::new();
    Decimal::of(buffer.format_finite(double).as_bytes()) == Decimal::of(text)
}

/// A number as its value: its sign, its digits without the zeros before
/// and after them, and the power of ten of the last of them; zero as no
/// digits and no sign.
#[derive(Debug, PartialEq, Eq)]
struct Decimal {
    negative: bool,
    digits: Vec<u8>,
    exponent: i64,
}

impl Decimal {
    /// The value of `text`, a number the reader has held to JSON's
    /// grammar, or one atomos-json writes: an exponent beyond an `i64`
    /// saturates, where no double is near the number anyway.
    fn of(text: &[u8]) -> Self {
        let (negative, text) = match text.split_first() {
            Some((b'-', rest)) => (true, rest),
            _ => (false, text),
        };
        let mark = text.iter().position(|byte| matches!(byte, b'e' | b'E'));
        let (significand, written) = text.split_at(mark.unwrap_or(text.len()));
        let mut exponent: i64 = 0;
        let mut exponent_negative = false;
        for &byte in written.iter().skip(1) {
            match byte {
                b'-' => exponent_negative = true,
                b'0'..=b'9' => {
                    exponent = exponent
                        .saturating_mul(10)
                        .saturating_add(i64::from(byte - b'0'));
                }
                _ => {}
            }
        }
        if exponent_negative {
            exponent = -exponent;
        }
        let point = significand.iter().position(|&byte| byte == b'.');
        let fraction = point.map_or(0, |point| significand.len() - point - 1);
        let mut digits: Vec<u8> = significand
            .iter()
            .copied()
            .filter(u8::is_ascii_digit)
            .skip_while(|&digit| digit == b'0')
            .collect();
        exponent = exponent.saturating_sub(i64::try_from(fraction).unwrap_or(i64::MAX));
        while digits.last() == Some(&b'0') {
            digits.pop();
            exponent = exponent.saturating_add(1);
        }
        if digits.is_empty() {
            return Self {
                negative: false,
                digits,
                exponent: 0,
            };
        }
        Self {
            negative,
            digits,
            exponent,
        }
    }
}

/// Whether `text` is one number by JSON's grammar (RFC 8259 §6), nothing
/// before or after it, of any length and magnitude: read by the one reader
/// of numbers, as a number written as it was read must be
/// ([`NUMBER_AS_WRITTEN`](crate::NUMBER_AS_WRITTEN)).
pub(crate) fn is_number(text: &str) -> bool {
    let mut deserializer = Deserializer::from_str(text);
    let positive = match deserializer.peek() {
        Ok(Some(b'-')) => {
            deserializer.eat_char();
            false
        }
        Ok(Some(_)) => true,
        _ => return false,
    };
    deserializer.parse_written_digits(positive).is_ok() && matches!(deserializer.peek(), Ok(None))
}

/// The longest number in bytes a reader that asks for numbers as written
/// ([`Deserializer::numbers_as_written`]) hands on as its text: a longer
/// one is read as the reader that does not ask reads it, so that what a
/// visitor keeps of one number is bounded, and the record of it as well.
const MOST_WRITTEN: usize = 4096;

/// Whether `value * 10 + digit` exceeds `u64::MAX`, the significand's bound.
#[inline]
fn significand_overflows(value: u64, digit: u64) -> bool {
    value >= u64::MAX / 10 && (value > u64::MAX / 10 || digit > u64::MAX % 10)
}

/// A number's exponent, kept in an `i64` while it is read, as the parser
/// hands it to `lexical`: saturating at `i32::MIN` and `i32::MAX`, where a
/// value other than zero is nearer zero or farther from it than a float
/// holds, and is refused as the number's own is.
///
/// A fraction's count of digits, negated, is the exponent the digits give;
/// a written exponent is added to it in the `i64`, and the sum saturated
/// once, so that `0.`, 2^31 + 1 zeros, a one and `e2147483647` reads as
/// 0.001. An `i32` count stopped the program at the 2^31st digit (the
/// workspace's profile checks overflows) or wrapped (upstream's build,
/// which then read such a number as out of range); a count saturated
/// before the exponent was added read it as 0.1.
///
/// The count is an `i64` rather than an `i32` saturating at each digit:
/// its overflow needs 2^63 digits, more than any input holds, so the loop
/// over the digits decrements it as upstream's does and saturates nothing.
/// Measured (0444, jsonspeed 2026-12-28, one build VM, ten rounds of each
/// in turn): reading floats from a `&str` at 0.956 of `serde_json`'s speed
/// with a count saturating at each digit, 0.984 with this one; from a
/// `&[u8]` 0.960 and 1.008.
#[inline]
fn saturated_exponent(wide: i64) -> i32 {
    i32::try_from(wide).unwrap_or(if wide < 0 { i32::MIN } else { i32::MAX })
}

/// A written exponent, `exponent` so far, with its next digit `digit` (an
/// ASCII digit), in the `i64` the count of a fraction's digits is kept in,
/// saturating at `i64::MAX`. The exponent and the count are summed in the
/// one wide integer before either is bounded, so that a number's value is
/// never lost to its exponent's width: `0.`, 2^31 + 10 zeros, a one and
/// `e2147483650` is 1e-9, and `1`, 2^31 + 1 zeros and `e-2147483649` is 1,
/// where an exponent judged past `i32::MAX` alone, as upstream judges it,
/// refused the one and read the other as 0. Saturating holds the value:
/// the count of digits the exponent is summed with stays below 2^62 for any
/// input of fewer than 2^62 bytes, so an exponent of 2^63 or more puts the
/// sum beyond an `i32` on the exponent's own side, where the value is
/// beyond a float or below its least as the exponent written whole puts
/// it.
#[inline]
fn exponent_digit(exponent: i64, digit: u8) -> i64 {
    exponent
        .saturating_mul(10)
        .saturating_add(i64::from(digit - b'0'))
}

/// Whether a number whose digits, a significand that is not nought, are
/// scaled by `shift` and then by the positive `exponent` written after
/// them is beyond every float, as soon as the exponent's digit read last
/// tells: the sum past the greatest `i32` scales a digit that is not
/// nought past 10^309 whatever the digits are. Refused there, where
/// upstream refused an exponent past the greatest `i32` with no regard to
/// the digits before it, so that a number too large is refused where
/// upstream refuses it, and a fraction of 2^31 digits is read.
#[inline]
fn beyond_every_float(shift: i64, exponent: i64) -> bool {
    shift.saturating_add(exponent) > i64::from(i32::MAX)
}

/// The point of a number's `digits` on the long path, after the
/// integer's `integer_end` of them, moved `exponent` places -- as far as
/// the digits reach -- and the exponent left past them, bounded by
/// [`saturated_exponent`]: the same value, in the form `lexical` takes,
/// whose exponent is an `i32`. A number of more than 2^31 digits and an
/// exponent beyond an `i32` of the other sign make a value within a
/// float's range -- `1`, 2^31 + 1 zeros and `e-2147483649` is 1 -- which
/// the exponent bounded alone read as 0. Past the digits, what is left
/// beyond an `i32` is a value beyond a float or below its least, as its
/// bound is: the first digit on the long path is never a zero.
fn point_moved(integer_end: usize, digits: usize, exponent: i64) -> (usize, i32) {
    let point = i64::try_from(integer_end)
        .unwrap_or(i64::MAX)
        .saturating_add(exponent);
    let moved = point.clamp(0, i64::try_from(digits).unwrap_or(i64::MAX));
    (
        usize::try_from(moved).unwrap_or(digits),
        saturated_exponent(point - moved),
    )
}

/// A number as the parser reads it, before a visitor takes it.
pub(crate) enum ParserNumber {
    F64(f64),
    U64(u64),
    I64(i64),
}

impl ParserNumber {
    fn visit<'de, V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        match self {
            ParserNumber::F64(x) => visitor.visit_f64(x),
            ParserNumber::U64(x) => visitor.visit_u64(x),
            ParserNumber::I64(x) => visitor.visit_i64(x),
        }
    }

    fn invalid_type(self, exp: &dyn Expected) -> Error {
        match self {
            ParserNumber::F64(x) => de::Error::invalid_type(Unexpected::Float(x), exp),
            ParserNumber::U64(x) => de::Error::invalid_type(Unexpected::Unsigned(x), exp),
            ParserNumber::I64(x) => de::Error::invalid_type(Unexpected::Signed(x), exp),
        }
    }
}

impl<'de, R: Read<'de>> Deserializer<R> {
    /// The `Deserializer::end` method should be called after a value has been fully deserialized.
    /// This allows the `Deserializer` to validate that the input stream is at the end or that it
    /// only has trailing whitespace.
    ///
    /// # Errors
    ///
    /// [`Error`], of the category `Syntax`, where anything but whitespace
    /// follows the value; of the category `Io` where the reader fails.
    pub fn end(&mut self) -> Result<(), Error> {
        match self.parse_whitespace()? {
            Some(_) => Err(self.peek_error(ErrorCode::TrailingCharacters)),
            None => Ok(()),
        }
    }

    /// Turns the deserializer into an iterator over the JSON texts of its
    /// input, one after another with white space between them or none --
    /// a stream such as jq reads (roadmap M24.46): each text deserialized
    /// as a `T`, and nothing after the first error.
    pub fn into_stream<T>(self) -> StreamDeserializer<'de, R, T>
    where
        T: de::Deserialize<'de>,
    {
        StreamDeserializer {
            de: self,
            failed: false,
            output: PhantomData,
            lifetime: PhantomData,
        }
    }

    /// Goes one level deeper into nested arrays and objects: refused at
    /// the 128th, [`NESTING`], the bound of the recursion that reads them,
    /// the depth left as it was, so that a deserializer read again after
    /// the refusal refuses again rather than counting below its bound.
    /// See `serde_json` pull request 1409.
    #[inline]
    fn descend(&mut self) -> Result<(), Error> {
        if self.remaining_depth <= 1 {
            return Err(self.peek_error(ErrorCode::RecursionLimitExceeded));
        }
        self.remaining_depth -= 1;
        Ok(())
    }

    /// Comes back up the level [`Deserializer::descend`] went down.
    #[inline]
    fn ascend(&mut self) {
        self.remaining_depth += 1;
    }

    /// The next byte of the input, not consumed; `None` at its end.
    #[inline]
    pub(crate) fn peek(&mut self) -> Result<Option<u8>, Error> {
        self.read.peek()
    }

    #[inline]
    fn peek_or_null(&mut self) -> Result<u8, Error> {
        Ok(self.peek()?.unwrap_or(b'\x00'))
    }

    #[inline]
    fn eat_char(&mut self) {
        self.read.discard();
    }

    #[inline]
    fn next_char(&mut self) -> Result<Option<u8>, Error> {
        self.read.next()
    }

    fn next_char_or_null(&mut self) -> Result<u8, Error> {
        Ok(self.next_char()?.unwrap_or(b'\x00'))
    }

    /// Consumes the next byte of a number, peeked before, recorded where
    /// the number's text is.
    #[inline]
    fn eat_number_char(&mut self) {
        if self.recording
            && let Ok(Some(byte)) = self.read.peek()
        {
            self.record(byte);
        }
        self.read.discard();
    }

    /// The next byte of a number, consumed, recorded where the number's
    /// text is.
    #[inline]
    fn next_number_char(&mut self) -> Result<Option<u8>, Error> {
        let next = self.next_char()?;
        if self.recording
            && let Some(byte) = next
        {
            self.record(byte);
        }
        Ok(next)
    }

    /// `byte` added to the number's text, up to one byte past
    /// [`MOST_WRITTEN`], which tells that the number is longer.
    #[inline]
    fn record(&mut self, byte: u8) {
        if self.written.len() <= MOST_WRITTEN {
            self.written.push(byte);
        }
    }

    /// Error caused by a byte from `next_char()`.
    #[cold]
    fn error(&self, reason: ErrorCode) -> Error {
        Error::syntax(reason, self.read.position())
    }

    /// Error caused by a byte from `peek()`.
    #[cold]
    fn peek_error(&self, reason: ErrorCode) -> Error {
        Error::syntax(reason, self.read.peek_position())
    }

    /// Returns the first non-whitespace byte without consuming it, or `None` if
    /// EOF is encountered.
    #[inline]
    pub(crate) fn parse_whitespace(&mut self) -> Result<Option<u8>, Error> {
        loop {
            match self.peek()? {
                Some(b' ' | b'\n' | b'\t' | b'\r') => {
                    self.eat_char();
                }
                other => {
                    return Ok(other);
                }
            }
        }
    }

    #[cold]
    fn peek_invalid_type(&mut self, exp: &dyn Expected) -> Error {
        let error = match self.peek_or_null().unwrap_or(b'\x00') {
            b'n' => {
                self.eat_char();
                if let Err(error) = self.parse_ident(b"ull") {
                    return error;
                }
                de::Error::invalid_type(Unexpected::Unit, exp)
            }
            b't' => {
                self.eat_char();
                if let Err(error) = self.parse_ident(b"rue") {
                    return error;
                }
                de::Error::invalid_type(Unexpected::Bool(true), exp)
            }
            b'f' => {
                self.eat_char();
                if let Err(error) = self.parse_ident(b"alse") {
                    return error;
                }
                de::Error::invalid_type(Unexpected::Bool(false), exp)
            }
            b'-' => {
                self.eat_char();
                match self.parse_any_number(false) {
                    Ok(n) => n.invalid_type(exp),
                    Err(error) => return error,
                }
            }
            b'0'..=b'9' => match self.parse_any_number(true) {
                Ok(n) => n.invalid_type(exp),
                Err(error) => return error,
            },
            b'"' => {
                self.eat_char();
                self.scratch.clear();
                match self.read.parse_str(&mut self.scratch) {
                    Ok(s) => de::Error::invalid_type(Unexpected::Str(&s), exp),
                    Err(error) => return error,
                }
            }
            b'[' => de::Error::invalid_type(Unexpected::Seq, exp),
            b'{' => de::Error::invalid_type(Unexpected::Map, exp),
            _ => self.peek_error(ErrorCode::ExpectedSomeValue),
        };

        self.fix_position(error)
    }

    /// Reads a number, whitespace before it skipped, and hands it to `visitor`.
    pub(crate) fn deserialize_number<'any, V>(&mut self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'any>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'-' => {
                self.eat_char();
                self.parse_integer(false)?.visit(visitor)
            }
            b'0'..=b'9' => self.parse_integer(true)?.visit(visitor),
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    /// Reads a number as an `f32`, rounded from its digits once, not through an `f64`.
    pub(crate) fn do_deserialize_f32<'any, V>(&mut self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'any>,
    {
        self.single_precision = true;
        let val = self.deserialize_number(visitor);
        self.single_precision = false;
        val
    }

    /// Reads an integer as an `i128`, beyond the 64 bits of a `Number`.
    pub(crate) fn do_deserialize_i128<'any, V>(&mut self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'any>,
    {
        let mut digits = String::new();

        match self.parse_whitespace()? {
            Some(b'-') => {
                self.eat_char();
                digits.push('-');
            }
            Some(_) => {}
            None => {
                return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
            }
        }

        self.scan_integer128(&mut digits)?;

        let value = match digits.parse() {
            Ok(int) => visitor.visit_i128(int),
            Err(_) => {
                return Err(self.error(ErrorCode::NumberOutOfRange));
            }
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    /// Reads a non-negative integer as a `u128`, beyond the 64 bits of a `Number`.
    pub(crate) fn do_deserialize_u128<'any, V>(&mut self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'any>,
    {
        match self.parse_whitespace()? {
            Some(b'-') => {
                return Err(self.peek_error(ErrorCode::NumberOutOfRange));
            }
            Some(_) => {}
            None => {
                return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
            }
        }

        let mut digits = String::new();
        self.scan_integer128(&mut digits)?;

        let value = match digits.parse() {
            Ok(int) => visitor.visit_u128(int),
            Err(_) => {
                return Err(self.error(ErrorCode::NumberOutOfRange));
            }
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    fn scan_integer128(&mut self, digits: &mut String) -> Result<(), Error> {
        match self.next_char_or_null()? {
            b'0' => {
                digits.push('0');
                // There can be only one leading '0'.
                match self.peek_or_null()? {
                    b'0'..=b'9' => Err(self.peek_error(ErrorCode::InvalidNumber)),
                    _ => Ok(()),
                }
            }
            c @ b'1'..=b'9' => {
                digits.push(c as char);
                while let c @ b'0'..=b'9' = self.peek_or_null()? {
                    self.eat_char();
                    digits.push(c as char);
                }
                Ok(())
            }
            _ => Err(self.error(ErrorCode::InvalidNumber)),
        }
    }

    #[cold]
    fn fix_position(&self, error: Error) -> Error {
        error.fix_position(move |code| self.error(code))
    }

    fn parse_ident(&mut self, ident: &[u8]) -> Result<(), Error> {
        for expected in ident {
            match self.next_char()? {
                None => {
                    return Err(self.error(ErrorCode::EofWhileParsingValue));
                }
                Some(next) => {
                    if next != *expected {
                        return Err(self.error(ErrorCode::ExpectedSomeIdent));
                    }
                }
            }
        }

        Ok(())
    }

    fn parse_integer(&mut self, positive: bool) -> Result<ParserNumber, Error> {
        let Some(next) = self.next_number_char()? else {
            return Err(self.error(ErrorCode::EofWhileParsingValue));
        };

        match next {
            b'0' => {
                // There can be only one leading '0'.
                match self.peek_or_null()? {
                    b'0'..=b'9' => Err(self.peek_error(ErrorCode::InvalidNumber)),
                    _ => self.parse_number(positive, 0),
                }
            }
            c @ b'1'..=b'9' => {
                let mut significand = u64::from(c - b'0');

                loop {
                    match self.peek_or_null()? {
                        c @ b'0'..=b'9' => {
                            let digit = u64::from(c - b'0');

                            // We need to be careful with overflow. If we can,
                            // try to keep the number as a `u64` until we grow
                            // too large. At that point, switch to parsing the
                            // value as a `f64`.
                            if significand_overflows(significand, digit) {
                                return Ok(ParserNumber::F64(
                                    self.parse_long_integer(positive, significand)?,
                                ));
                            }

                            self.eat_number_char();
                            significand = significand * 10 + digit;
                        }
                        _ => {
                            return self.parse_number(positive, significand);
                        }
                    }
                }
            }
            _ => Err(self.error(ErrorCode::InvalidNumber)),
        }
    }

    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_precision_loss,
        reason = "a negative integer is the two's complement of its significand, and one below i64::MIN the nearest f64, as JSON numbers are read"
    )]
    fn parse_number(&mut self, positive: bool, significand: u64) -> Result<ParserNumber, Error> {
        Ok(match self.peek_or_null()? {
            b'.' => ParserNumber::F64(self.parse_decimal(positive, significand)?),
            b'e' | b'E' => ParserNumber::F64(self.parse_exponent(positive, significand, 0)?),
            _ => {
                if positive {
                    ParserNumber::U64(significand)
                } else {
                    let neg = (significand as i64).wrapping_neg();

                    // Convert into a float if we underflow, or on `-0`.
                    if neg >= 0 {
                        ParserNumber::F64(-(significand as f64))
                    } else {
                        ParserNumber::I64(neg)
                    }
                }
            }
        })
    }

    /// Reads a number's fraction, its decimal point next, into the
    /// significand of the integer before it.
    fn parse_decimal(&mut self, positive: bool, significand: u64) -> Result<f64, Error> {
        self.eat_number_char();
        self.parse_fraction(positive, significand, 0)
    }

    /// Reads a fraction's digits into `significand`, each counted down
    /// from `read`, the count of the fraction's digits before them, in the
    /// count that [`saturated_exponent`] makes the exponent. A number
    /// starts it at none; the tests of the bound start it beside
    /// `i32::MIN`, as 2^31 digits would leave it, without reading them.
    #[inline]
    fn parse_fraction(
        &mut self,
        positive: bool,
        mut significand: u64,
        read: i64,
    ) -> Result<f64, Error> {
        let mut count = read;
        while let c @ b'0'..=b'9' = self.peek_or_null()? {
            let digit = u64::from(c - b'0');

            if significand_overflows(significand, digit) {
                return self.parse_decimal_overflow(positive, significand, count);
            }

            self.eat_number_char();
            significand = significand * 10 + digit;
            count -= 1;
        }

        // Error if there is not at least one digit after the decimal point.
        if count == read {
            match self.peek()? {
                Some(_) => return Err(self.peek_error(ErrorCode::InvalidNumber)),
                None => return Err(self.peek_error(ErrorCode::EofWhileParsingValue)),
            }
        }

        match self.peek_or_null()? {
            b'e' | b'E' => self.parse_exponent(positive, significand, count),
            _ => self.f64_from_parts(positive, significand, count),
        }
    }

    /// Reads a number's written exponent, added to `starting_exp`, the
    /// exponent its fraction gave, before [`saturated_exponent`] bounds
    /// the sum.
    fn parse_exponent(
        &mut self,
        positive: bool,
        significand: u64,
        starting_exp: i64,
    ) -> Result<f64, Error> {
        self.eat_number_char();

        let positive_exp = match self.peek_or_null()? {
            b'+' => {
                self.eat_number_char();
                true
            }
            b'-' => {
                self.eat_number_char();
                false
            }
            _ => true,
        };

        let Some(next) = self.next_number_char()? else {
            return Err(self.error(ErrorCode::EofWhileParsingValue));
        };

        // Make sure a digit follows the exponent place.
        let mut exp = match next {
            c @ b'0'..=b'9' => i64::from(c - b'0'),
            _ => {
                return Err(self.error(ErrorCode::InvalidNumber));
            }
        };

        while let c @ b'0'..=b'9' = self.peek_or_null()? {
            self.eat_number_char();
            exp = exponent_digit(exp, c);
            if positive_exp && significand != 0 && beyond_every_float(starting_exp, exp) {
                return Err(self.error(ErrorCode::NumberOutOfRange));
            }
        }

        let final_exp = if positive_exp {
            starting_exp.saturating_add(exp)
        } else {
            starting_exp.saturating_sub(exp)
        };

        self.f64_from_parts(positive, significand, final_exp)
    }

    /// The float of a significand that fits 64 bits and its exponent, as
    /// read, bounded here once by [`saturated_exponent`], so that every
    /// way a number ends -- with a written exponent or none -- hands on
    /// its exponent unbounded.
    fn f64_from_parts(
        &mut self,
        positive: bool,
        significand: u64,
        exponent: i64,
    ) -> Result<f64, Error> {
        let exponent = saturated_exponent(exponent);
        let f = if self.single_precision {
            f64::from(lexical::parse_concise_float::<f32>(significand, exponent))
        } else {
            lexical::parse_concise_float::<f64>(significand, exponent)
        };

        if f.is_infinite() {
            Err(self.error(ErrorCode::NumberOutOfRange))
        } else if f == 0.0 && significand != 0 {
            Err(self.error(ErrorCode::NumberUnderflows))
        } else {
            Ok(if positive { f } else { -f })
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_long_integer(
        &mut self,
        positive: bool,
        partial_significand: u64,
    ) -> Result<f64, Error> {
        // To deserialize floats we'll first push the integer and fraction
        // parts, both as byte strings, into the scratch buffer and then feed
        // both slices to lexical's parser. For example if the input is
        // `12.34e5` we'll push b"1234" into scratch and then pass b"12" and
        // b"34" to lexical. `integer_end` will be used to track where to split
        // the scratch buffer.
        //
        // Note that lexical expects the integer part to contain *no* leading
        // zeroes and the fraction part to contain *no* trailing zeroes. The
        // first requirement is already handled by the integer parsing logic.
        // The second requirement will be enforced just before passing the
        // slices to lexical in f64_long_from_parts.
        //
        // The integer's zeros after its last other digit are counted rather
        // than written, and kept as a shift of the exponent where no
        // fraction follows, as a fraction's leading zeros are: `1`, 2^31
        // zeros and `e-2147483647` costs the scratch space 20 bytes, not
        // 2 GiB. Zeros another digit or a fraction follows are written.
        self.scratch.clear();
        self.scratch
            .extend_from_slice(itoa::Buffer::new().format(partial_significand).as_bytes());
        let mut zeros: usize = 0;

        loop {
            match self.peek_or_null()? {
                b'0' => {
                    zeros += 1;
                    self.eat_number_char();
                }
                c @ b'1'..=b'9' => {
                    self.zeros_written(&mut zeros);
                    self.scratch.push(c);
                    self.eat_number_char();
                }
                b'.' => {
                    self.eat_number_char();
                    self.zeros_written(&mut zeros);
                    return self.parse_long_decimal(positive, self.scratch.len(), 0);
                }
                b'e' | b'E' => {
                    let shift = i64::try_from(zeros).unwrap_or(i64::MAX);
                    return self.parse_long_exponent(positive, self.scratch.len(), shift);
                }
                _ => {
                    let shift = i64::try_from(zeros).unwrap_or(i64::MAX);
                    return self.f64_long_from_parts(positive, self.scratch.len(), shift);
                }
            }
        }
    }

    /// The integer's `zeros` counted and not yet written, written into the
    /// scratch space after its digits, and none left counted.
    fn zeros_written(&mut self, zeros: &mut usize) {
        self.scratch.extend_repeated(b'0', *zeros);
        *zeros = 0;
    }

    /// Reads the rest of a fraction whose digits no longer fit the
    /// significand into the scratch space, after the digits there, which
    /// `shift` scales: the fraction's leading zeros, kept as a power of ten
    /// rather than as digits.
    #[cold]
    fn parse_long_decimal(
        &mut self,
        positive: bool,
        integer_end: usize,
        shift: i64,
    ) -> Result<f64, Error> {
        let mut at_least_one_digit = integer_end < self.scratch.len();
        while let c @ b'0'..=b'9' = self.peek_or_null()? {
            self.scratch.push(c);
            self.eat_number_char();
            at_least_one_digit = true;
        }

        if !at_least_one_digit {
            match self.peek()? {
                Some(_) => return Err(self.peek_error(ErrorCode::InvalidNumber)),
                None => return Err(self.peek_error(ErrorCode::EofWhileParsingValue)),
            }
        }

        match self.peek_or_null()? {
            b'e' | b'E' => self.parse_long_exponent(positive, integer_end, shift),
            _ => self.f64_long_from_parts(positive, integer_end, shift),
        }
    }

    /// Reads the exponent of a number whose digits are in the scratch
    /// space, scaled by `shift` as [`Deserializer::parse_long_decimal`]
    /// and [`Deserializer::parse_long_integer`] have it: the written
    /// exponent added to it in the `i64` ([`exponent_digit`]), the sum
    /// bounded once by [`Deserializer::f64_long_from_parts`].
    fn parse_long_exponent(
        &mut self,
        positive: bool,
        integer_end: usize,
        shift: i64,
    ) -> Result<f64, Error> {
        self.eat_number_char();

        let positive_exp = match self.peek_or_null()? {
            b'+' => {
                self.eat_number_char();
                true
            }
            b'-' => {
                self.eat_number_char();
                false
            }
            _ => true,
        };

        let Some(next) = self.next_number_char()? else {
            return Err(self.error(ErrorCode::EofWhileParsingValue));
        };

        // Make sure a digit follows the exponent place.
        let mut exp = match next {
            c @ b'0'..=b'9' => i64::from(c - b'0'),
            _ => {
                return Err(self.error(ErrorCode::InvalidNumber));
            }
        };

        while let c @ b'0'..=b'9' = self.peek_or_null()? {
            self.eat_number_char();
            exp = exponent_digit(exp, c);
            // The digits on the long path begin with one that is not nought.
            if positive_exp && beyond_every_float(shift, exp) {
                return Err(self.error(ErrorCode::NumberOutOfRange));
            }
        }

        let final_exp = if positive_exp { exp } else { -exp };
        let exponent = final_exp.saturating_add(shift);

        self.f64_long_from_parts(positive, integer_end, exponent)
    }

    /// Goes on with a fraction whose next digit no longer fits the
    /// significand, on the long path. The significand's digits go to the
    /// scratch space, the integer's before `integer_end`; where the
    /// fraction read so far, `count`'s digits, is longer than the
    /// significand, its leading zeros are kept as a shift of the exponent,
    /// never written out: a fraction of 2^31 zeros and 20 digits costs the
    /// scratch space 20 bytes, not 2 GiB. Cold, and never inlined into the
    /// middle of the hot loop of `parse_decimal`.
    #[cold]
    #[inline(never)]
    fn parse_decimal_overflow(
        &mut self,
        positive: bool,
        significand: u64,
        count: i64,
    ) -> Result<f64, Error> {
        let mut buffer = itoa::Buffer::new();
        let significand = buffer.format(significand);
        self.scratch.clear();
        self.scratch.extend_from_slice(significand.as_bytes());
        let fraction_digits = usize::try_from(count.unsigned_abs()).unwrap_or(usize::MAX);
        let (integer_end, shift) = match fraction_digits.checked_sub(significand.len()) {
            None => (significand.len() - fraction_digits, 0),
            Some(zeros) => (0, -i64::try_from(zeros).unwrap_or(i64::MAX)),
        };
        self.parse_long_decimal(positive, integer_end, shift)
    }

    /// The float of the digits in the scratch space, the integer's before
    /// `integer_end`, and their exponent, as read: the point moved by it
    /// ([`point_moved`]), and what is left bounded there once, as
    /// [`Deserializer::f64_from_parts`] bounds its own.
    fn f64_long_from_parts(
        &mut self,
        positive: bool,
        integer_end: usize,
        exponent: i64,
    ) -> Result<f64, Error> {
        let (integer_end, exponent) = point_moved(integer_end, self.scratch.len(), exponent);
        let integer = &self.scratch[..integer_end];
        let fraction = &self.scratch[integer_end..];

        let f = if self.single_precision {
            f64::from(lexical::parse_truncated_float::<f32>(
                integer, fraction, exponent,
            ))
        } else {
            lexical::parse_truncated_float::<f64>(integer, fraction, exponent)
        };

        if f.is_infinite() {
            Err(self.error(ErrorCode::NumberOutOfRange))
        } else if f == 0.0 && self.scratch.iter().any(|&digit| digit != b'0') {
            Err(self.error(ErrorCode::NumberUnderflows))
        } else {
            Ok(if positive { f } else { -f })
        }
    }

    /// Reads a number for a reader that asks for numbers as written
    /// ([`Deserializer::numbers_as_written`]), its minus sign, if any,
    /// read: by the one reader of numbers, its text recorded as it goes.
    /// A number that an `i64` or a `u64` holds, or the `f64` it is read as
    /// (see [`holds`]), goes to `visitor` as the reader that does not ask
    /// hands it on, and so does a number longer than [`MOST_WRITTEN`];
    /// any other goes to `visit_newtype_struct`, as its text.
    fn parse_written_number<'any, V>(
        &mut self,
        positive: bool,
        visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'any>,
    {
        self.written.clear();
        if !positive {
            self.written.push(b'-');
        }
        self.recording = true;
        let read = self.parse_written_digits(positive);
        self.recording = false;
        let read = read?;
        let held = match &read {
            Ok(ParserNumber::U64(_) | ParserNumber::I64(_)) => true,
            Ok(ParserNumber::F64(double)) => holds(*double, &self.written),
            Err(_) => false,
        };
        if held || self.written.len() > MOST_WRITTEN {
            return read?.visit(visitor);
        }
        match std::str::from_utf8(&self.written) {
            Ok(text) => visitor.visit_newtype_struct(StrDeserializer::<Error>::new(text)),
            // The reader recorded the digits, signs, points and exponent
            // marks of JSON's grammar of a number, all ASCII.
            Err(_) => Err(self.error(ErrorCode::InvalidNumber)),
        }
    }

    /// Reads a number to its last digit, its text recorded: the number
    /// read, or the refusal of one that no double is near, its exponent's
    /// last digits read after the refusal, so that the whole text is
    /// recorded and the input goes on after it.
    fn parse_written_digits(
        &mut self,
        positive: bool,
    ) -> Result<Result<ParserNumber, Error>, Error> {
        match self.parse_integer(positive) {
            Err(refusal) if refusal.is_out_of_range() => {
                while let b'0'..=b'9' = self.peek_or_null()? {
                    self.eat_number_char();
                }
                Ok(Err(refusal))
            }
            read => read.map(Ok),
        }
    }

    fn parse_any_signed_number(&mut self) -> Result<ParserNumber, Error> {
        let Some(peek) = self.peek()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'-' => {
                self.eat_char();
                self.parse_any_number(false)
            }
            b'0'..=b'9' => self.parse_any_number(true),
            _ => Err(self.peek_error(ErrorCode::InvalidNumber)),
        };

        let value = match self.peek()? {
            Some(_) => Err(self.peek_error(ErrorCode::InvalidNumber)),
            None => value,
        };

        match value {
            Ok(value) => Ok(value),
            // The de::Error impl creates errors with unknown line and column.
            // Fill in the position here by looking at the current index in the
            // input. There is no way to tell whether this should call `error`
            // or `peek_error` so pick the one that seems correct more often.
            // Worst case, the position is off by one character.
            Err(error) => Err(self.fix_position(error)),
        }
    }

    fn parse_any_number(&mut self, positive: bool) -> Result<ParserNumber, Error> {
        self.parse_integer(positive)
    }

    fn parse_object_colon(&mut self) -> Result<(), Error> {
        match self.parse_whitespace()? {
            Some(b':') => {
                self.eat_char();
                Ok(())
            }
            Some(_) => Err(self.peek_error(ErrorCode::ExpectedColon)),
            None => Err(self.peek_error(ErrorCode::EofWhileParsingObject)),
        }
    }

    fn end_seq(&mut self) -> Result<(), Error> {
        match self.parse_whitespace()? {
            Some(b']') => {
                self.eat_char();
                Ok(())
            }
            Some(b',') => {
                self.eat_char();
                match self.parse_whitespace() {
                    Ok(Some(b']')) => Err(self.peek_error(ErrorCode::TrailingComma)),
                    _ => Err(self.peek_error(ErrorCode::TrailingCharacters)),
                }
            }
            Some(_) => Err(self.peek_error(ErrorCode::TrailingCharacters)),
            None => Err(self.peek_error(ErrorCode::EofWhileParsingList)),
        }
    }

    fn end_map(&mut self) -> Result<(), Error> {
        match self.parse_whitespace()? {
            Some(b'}') => {
                self.eat_char();
                Ok(())
            }
            Some(b',') => Err(self.peek_error(ErrorCode::TrailingComma)),
            Some(_) => Err(self.peek_error(ErrorCode::TrailingCharacters)),
            None => Err(self.peek_error(ErrorCode::EofWhileParsingObject)),
        }
    }
}

impl FromStr for Number {
    type Err = Error;

    fn from_str(s: &str) -> result::Result<Self, Self::Err> {
        Deserializer::from_str(s)
            .parse_any_signed_number()
            .map(Into::into)
    }
}

macro_rules! deserialize_number {
    ($method:ident) => {
        deserialize_number!($method, deserialize_number);
    };

    ($method:ident, $using:ident) => {
        fn $method<V>(self, visitor: V) -> Result<V::Value, Error>
        where
            V: de::Visitor<'de>,
        {
            self.$using(visitor)
        }
    };
}

impl<'de, R: Read<'de>> de::Deserializer<'de> for &mut Deserializer<R> {
    type Error = Error;

    #[inline]
    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'n' => {
                self.eat_char();
                self.parse_ident(b"ull")?;
                visitor.visit_unit()
            }
            b't' => {
                self.eat_char();
                self.parse_ident(b"rue")?;
                visitor.visit_bool(true)
            }
            b'f' => {
                self.eat_char();
                self.parse_ident(b"alse")?;
                visitor.visit_bool(false)
            }
            b'-' => {
                self.eat_char();
                if self.numbers_as_written {
                    self.parse_written_number(false, visitor)
                } else {
                    self.parse_any_number(false)?.visit(visitor)
                }
            }
            b'0'..=b'9' if self.numbers_as_written => self.parse_written_number(true, visitor),
            b'0'..=b'9' => self.parse_any_number(true)?.visit(visitor),
            b'"' => {
                self.eat_char();
                self.scratch.clear();
                match self.read.parse_str(&mut self.scratch)? {
                    Reference::Borrowed(s) => visitor.visit_borrowed_str(s),
                    Reference::Copied(s) => visitor.visit_str(s),
                }
            }
            b'[' => {
                self.descend()?;
                self.eat_char();
                let ret = visitor.visit_seq(SeqAccess::new(self));
                self.ascend();

                match (ret, self.end_seq()) {
                    (Ok(ret), Ok(())) => Ok(ret),
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            b'{' => {
                self.descend()?;
                self.eat_char();
                let ret = visitor.visit_map(MapAccess::new(self));
                self.ascend();

                match (ret, self.end_map()) {
                    (Ok(ret), Ok(())) => Ok(ret),
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            _ => Err(self.peek_error(ErrorCode::ExpectedSomeValue)),
        };

        match value {
            Ok(value) => Ok(value),
            // The de::Error impl creates errors with unknown line and column.
            // Fill in the position here by looking at the current index in the
            // input. There is no way to tell whether this should call `error`
            // or `peek_error` so pick the one that seems correct more often.
            // Worst case, the position is off by one character.
            Err(error) => Err(self.fix_position(error)),
        }
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b't' => {
                self.eat_char();
                self.parse_ident(b"rue")?;
                visitor.visit_bool(true)
            }
            b'f' => {
                self.eat_char();
                self.parse_ident(b"alse")?;
                visitor.visit_bool(false)
            }
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    deserialize_number!(deserialize_i8);
    deserialize_number!(deserialize_i16);
    deserialize_number!(deserialize_i32);
    deserialize_number!(deserialize_i64);
    deserialize_number!(deserialize_u8);
    deserialize_number!(deserialize_u16);
    deserialize_number!(deserialize_u32);
    deserialize_number!(deserialize_u64);
    deserialize_number!(deserialize_f64);

    deserialize_number!(deserialize_f32, do_deserialize_f32);
    deserialize_number!(deserialize_i128, do_deserialize_i128);
    deserialize_number!(deserialize_u128, do_deserialize_u128);

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'"' => {
                self.eat_char();
                self.scratch.clear();
                match self.read.parse_str(&mut self.scratch)? {
                    Reference::Borrowed(s) => visitor.visit_borrowed_str(s),
                    Reference::Copied(s) => visitor.visit_str(s),
                }
            }
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    /// Parses a JSON string as bytes. Note that this function does not check
    /// whether the bytes represent a valid UTF-8 string.
    ///
    /// The relevant part of the JSON specification is Section 8.2 of [RFC
    /// 8259]:
    ///
    /// > When all the strings represented in a JSON text are composed entirely
    /// > of Unicode characters (however escaped), then that JSON text is
    /// > interoperable in the sense that all software implementations that
    /// > parse it will agree on the contents of names and of string values in
    /// > objects and arrays.
    /// >
    /// > However, the ABNF in this specification allows member names and string
    /// > values to contain bit sequences that cannot encode Unicode characters;
    /// > for example, "\uDEAD" (a single unpaired UTF-16 surrogate). Instances
    /// > of this have been observed, for example, when a library truncates a
    /// > UTF-16 string without checking whether the truncation split a
    /// > surrogate pair.  The behavior of software that receives JSON texts
    /// > containing such values is unpredictable; for example, implementations
    /// > might return different values for the length of a string value or even
    /// > suffer fatal runtime exceptions.
    ///
    /// [RFC 8259]: https://tools.ietf.org/html/rfc8259
    ///
    /// The behavior of `atomos_json` is specified to fail on non-UTF-8 strings
    /// when deserializing into Rust UTF-8 string types such as String, and
    /// succeed with the bytes representing the [WTF-8] encoding of code points
    /// when deserializing using this method.
    ///
    /// [WTF-8]: https://simonsapin.github.io/wtf-8
    ///
    /// Escape sequences are processed as usual, and for `\uXXXX` escapes it is
    /// still checked if the hex number represents a valid Unicode code point.
    ///
    /// So a JSON string with invalid UTF-8 bytes, or an unpaired surrogate,
    /// reads into bytes: `"some bytes: \xe5\x00\xe5"` into its bytes as they
    /// stand, and `"lone surrogate: \uD801"` into `lone surrogate: ` and the
    /// surrogate's three bytes `ED A0 81`. Backslash escape sequences like
    /// `\n` are still interpreted and required to be valid; a `\u` escape is
    /// required to be a valid Unicode code point or a lone surrogate.
    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'"' => {
                self.eat_char();
                self.scratch.clear();
                match self.read.parse_str_raw(&mut self.scratch)? {
                    Reference::Borrowed(b) => visitor.visit_borrowed_bytes(b),
                    Reference::Copied(b) => visitor.visit_bytes(b),
                }
            }
            b'[' => self.deserialize_seq(visitor),
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    #[inline]
    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.deserialize_bytes(visitor)
    }

    /// Parses a `null` as a None, and any other values as a `Some(...)`.
    #[inline]
    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        match self.parse_whitespace()? {
            Some(b'n') => {
                self.eat_char();
                self.parse_ident(b"ull")?;
                visitor.visit_none()
            }
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'n' => {
                self.eat_char();
                self.parse_ident(b"ull")?;
                visitor.visit_unit()
            }
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    fn deserialize_unit_struct<V>(self, _name: &'static str, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.deserialize_unit(visitor)
    }

    /// Parses a newtype struct as the underlying value.
    #[inline]
    fn deserialize_newtype_struct<V>(self, name: &str, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let _ = name;
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'[' => {
                self.descend()?;
                self.eat_char();
                let ret = visitor.visit_seq(SeqAccess::new(self));
                self.ascend();

                match (ret, self.end_seq()) {
                    (Ok(ret), Ok(())) => Ok(ret),
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    fn deserialize_tuple<V>(self, _len: usize, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'{' => {
                self.descend()?;
                self.eat_char();
                let ret = visitor.visit_map(MapAccess::new(self));
                self.ascend();

                match (ret, self.end_map()) {
                    (Ok(ret), Ok(())) => Ok(ret),
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let Some(peek) = self.parse_whitespace()? else {
            return Err(self.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b'[' => {
                self.descend()?;
                self.eat_char();
                let ret = visitor.visit_seq(SeqAccess::new(self));
                self.ascend();

                match (ret, self.end_seq()) {
                    (Ok(ret), Ok(())) => Ok(ret),
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            b'{' => {
                self.descend()?;
                self.eat_char();
                let ret = visitor.visit_map(MapAccess::new(self));
                self.ascend();

                match (ret, self.end_map()) {
                    (Ok(ret), Ok(())) => Ok(ret),
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            _ => Err(self.peek_invalid_type(&visitor)),
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.fix_position(error)),
        }
    }

    /// Parses an enum as an object like `{"$KEY":$VALUE}`, where $VALUE is either a straight
    /// value, a `[..]`, or a `{..}`.
    #[inline]
    fn deserialize_enum<V>(
        self,
        _name: &str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        match self.parse_whitespace()? {
            Some(b'{') => {
                self.descend()?;
                self.eat_char();
                let ret = visitor.visit_enum(VariantAccess::new(self));
                self.ascend();
                let value = ret?;

                match self.parse_whitespace()? {
                    Some(b'}') => {
                        self.eat_char();
                        Ok(value)
                    }
                    Some(_) => Err(self.error(ErrorCode::ExpectedSomeValue)),
                    None => Err(self.error(ErrorCode::EofWhileParsingObject)),
                }
            }
            Some(b'"') => visitor.visit_enum(UnitVariantAccess::new(self)),
            Some(_) => Err(self.peek_error(ErrorCode::ExpectedSomeValue)),
            None => Err(self.peek_error(ErrorCode::EofWhileParsingValue)),
        }
    }

    fn deserialize_identifier<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    /// A value passed over, read as a value is read to be kept: the one
    /// way a value is read, so that a value passed over is refused exactly
    /// where the same value kept is -- text that is no UTF-8, a lone
    /// surrogate, a number beyond a float, nesting 128 deep -- and read
    /// past where it is not. Upstream's own way over a value, which took
    /// all four, is gone: a document its first typed reader took, a later
    /// strict reader of the same bytes refused.
    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        de::Deserializer::deserialize_any(&mut *self, de::IgnoredAny)?;
        visitor.visit_unit()
    }
}

struct SeqAccess<'a, R: 'a> {
    de: &'a mut Deserializer<R>,
    first: bool,
}

impl<'a, R: 'a> SeqAccess<'a, R> {
    fn new(de: &'a mut Deserializer<R>) -> Self {
        SeqAccess { de, first: true }
    }
}

impl<'de, 'a, R: Read<'de> + 'a> de::SeqAccess<'de> for SeqAccess<'a, R> {
    type Error = Error;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Error>
    where
        T: de::DeserializeSeed<'de>,
    {
        fn has_next_element<'de, 'a, R: Read<'de> + 'a>(
            seq: &mut SeqAccess<'a, R>,
        ) -> Result<bool, Error> {
            let Some(peek) = seq.de.parse_whitespace()? else {
                return Err(seq.de.peek_error(ErrorCode::EofWhileParsingList));
            };

            if peek == b']' {
                Ok(false)
            } else if seq.first {
                seq.first = false;
                Ok(true)
            } else if peek == b',' {
                seq.de.eat_char();
                match seq.de.parse_whitespace()? {
                    Some(b']') => Err(seq.de.peek_error(ErrorCode::TrailingComma)),
                    Some(_) => Ok(true),
                    None => Err(seq.de.peek_error(ErrorCode::EofWhileParsingValue)),
                }
            } else {
                Err(seq.de.peek_error(ErrorCode::ExpectedListCommaOrEnd))
            }
        }

        if has_next_element(self)? {
            Ok(Some(seed.deserialize(&mut *self.de)?))
        } else {
            Ok(None)
        }
    }
}

struct MapAccess<'a, R: 'a> {
    de: &'a mut Deserializer<R>,
    first: bool,
}

impl<'a, R: 'a> MapAccess<'a, R> {
    fn new(de: &'a mut Deserializer<R>) -> Self {
        MapAccess { de, first: true }
    }
}

impl<'de, 'a, R: Read<'de> + 'a> de::MapAccess<'de> for MapAccess<'a, R> {
    type Error = Error;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Error>
    where
        K: de::DeserializeSeed<'de>,
    {
        fn has_next_key<'de, 'a, R: Read<'de> + 'a>(
            map: &mut MapAccess<'a, R>,
        ) -> Result<bool, Error> {
            let Some(peek) = map.de.parse_whitespace()? else {
                return Err(map.de.peek_error(ErrorCode::EofWhileParsingObject));
            };

            if peek == b'}' {
                Ok(false)
            } else if map.first {
                map.first = false;
                if peek == b'"' {
                    Ok(true)
                } else {
                    Err(map.de.peek_error(ErrorCode::KeyMustBeAString))
                }
            } else if peek == b',' {
                map.de.eat_char();
                match map.de.parse_whitespace()? {
                    Some(b'"') => Ok(true),
                    Some(b'}') => Err(map.de.peek_error(ErrorCode::TrailingComma)),
                    Some(_) => Err(map.de.peek_error(ErrorCode::KeyMustBeAString)),
                    None => Err(map.de.peek_error(ErrorCode::EofWhileParsingValue)),
                }
            } else {
                Err(map.de.peek_error(ErrorCode::ExpectedObjectCommaOrEnd))
            }
        }

        if has_next_key(self)? {
            Ok(Some(seed.deserialize(MapKey { de: &mut *self.de })?))
        } else {
            Ok(None)
        }
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Error>
    where
        V: de::DeserializeSeed<'de>,
    {
        self.de.parse_object_colon()?;

        seed.deserialize(&mut *self.de)
    }
}

struct VariantAccess<'a, R: 'a> {
    de: &'a mut Deserializer<R>,
}

impl<'a, R: 'a> VariantAccess<'a, R> {
    fn new(de: &'a mut Deserializer<R>) -> Self {
        VariantAccess { de }
    }
}

impl<'de, 'a, R: Read<'de> + 'a> de::EnumAccess<'de> for VariantAccess<'a, R> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self), Error>
    where
        V: de::DeserializeSeed<'de>,
    {
        match self.de.parse_whitespace()? {
            Some(b'"') => {}
            Some(b'}') => return Err(self.de.peek_error(ErrorCode::ExpectedSomeValue)),
            Some(_) => return Err(self.de.peek_error(ErrorCode::KeyMustBeAString)),
            None => return Err(self.de.peek_error(ErrorCode::EofWhileParsingObject)),
        }

        let val = match seed.deserialize(MapKey { de: &mut *self.de }) {
            Ok(value) => value,
            Err(error) => return Err(self.de.fix_position(error)),
        };
        self.de.parse_object_colon()?;
        Ok((val, self))
    }
}

impl<'de, 'a, R: Read<'de> + 'a> de::VariantAccess<'de> for VariantAccess<'a, R> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        de::Deserialize::deserialize(self.de)
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Error>
    where
        T: de::DeserializeSeed<'de>,
    {
        seed.deserialize(self.de)
    }

    fn tuple_variant<V>(self, _len: usize, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        de::Deserializer::deserialize_seq(self.de, visitor)
    }

    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        de::Deserializer::deserialize_struct(self.de, "", fields, visitor)
    }
}

struct UnitVariantAccess<'a, R: 'a> {
    de: &'a mut Deserializer<R>,
}

impl<'a, R: 'a> UnitVariantAccess<'a, R> {
    fn new(de: &'a mut Deserializer<R>) -> Self {
        UnitVariantAccess { de }
    }
}

impl<'de, 'a, R: Read<'de> + 'a> de::EnumAccess<'de> for UnitVariantAccess<'a, R> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self), Error>
    where
        V: de::DeserializeSeed<'de>,
    {
        let variant = seed.deserialize(&mut *self.de)?;
        Ok((variant, self))
    }
}

impl<'de, 'a, R: Read<'de> + 'a> de::VariantAccess<'de> for UnitVariantAccess<'a, R> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        Ok(())
    }

    fn newtype_variant_seed<T>(self, _seed: T) -> Result<T::Value, Error>
    where
        T: de::DeserializeSeed<'de>,
    {
        Err(de::Error::invalid_type(
            Unexpected::UnitVariant,
            &"newtype variant",
        ))
    }

    fn tuple_variant<V>(self, _len: usize, _visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        Err(de::Error::invalid_type(
            Unexpected::UnitVariant,
            &"tuple variant",
        ))
    }

    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        Err(de::Error::invalid_type(
            Unexpected::UnitVariant,
            &"struct variant",
        ))
    }
}

/// Only deserialize from this after peeking a '"' byte! Otherwise it may
/// deserialize invalid JSON successfully.
struct MapKey<'a, R: 'a> {
    de: &'a mut Deserializer<R>,
}

macro_rules! deserialize_numeric_key {
    ($method:ident) => {
        fn $method<V>(self, visitor: V) -> Result<V::Value, Error>
        where
            V: de::Visitor<'de>,
        {
            self.deserialize_number(visitor)
        }
    };

    ($method:ident, $delegate:ident) => {
        fn $method<V>(self, visitor: V) -> Result<V::Value, Error>
        where
            V: de::Visitor<'de>,
        {
            self.de.eat_char();

            match self.de.peek()? {
                Some(b'0'..=b'9' | b'-') => {}
                _ => return Err(self.de.error(ErrorCode::ExpectedNumericKey)),
            }

            let value = (self.de.$delegate(visitor))?;

            match self.de.peek()? {
                Some(b'"') => self.de.eat_char(),
                _ => return Err(self.de.peek_error(ErrorCode::ExpectedDoubleQuote)),
            }

            Ok(value)
        }
    };
}

impl<'de, R> MapKey<'_, R>
where
    R: Read<'de>,
{
    deserialize_numeric_key!(deserialize_number, deserialize_number);
}

impl<'de, R> de::Deserializer<'de> for MapKey<'_, R>
where
    R: Read<'de>,
{
    type Error = Error;

    #[inline]
    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.de.eat_char();
        self.de.scratch.clear();
        match self.de.read.parse_str(&mut self.de.scratch)? {
            Reference::Borrowed(s) => visitor.visit_borrowed_str(s),
            Reference::Copied(s) => visitor.visit_str(s),
        }
    }

    deserialize_numeric_key!(deserialize_i8);
    deserialize_numeric_key!(deserialize_i16);
    deserialize_numeric_key!(deserialize_i32);
    deserialize_numeric_key!(deserialize_i64);
    deserialize_numeric_key!(deserialize_i128, deserialize_i128);
    deserialize_numeric_key!(deserialize_u8);
    deserialize_numeric_key!(deserialize_u16);
    deserialize_numeric_key!(deserialize_u32);
    deserialize_numeric_key!(deserialize_u64);
    deserialize_numeric_key!(deserialize_u128, deserialize_u128);
    deserialize_numeric_key!(deserialize_f32, deserialize_f32);
    deserialize_numeric_key!(deserialize_f64);

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.de.eat_char();

        let Some(peek) = self.de.peek()? else {
            return Err(self.de.peek_error(ErrorCode::EofWhileParsingValue));
        };

        let value = match peek {
            b't' => {
                self.de.eat_char();
                self.de.parse_ident(b"rue\"")?;
                visitor.visit_bool(true)
            }
            b'f' => {
                self.de.eat_char();
                self.de.parse_ident(b"alse\"")?;
                visitor.visit_bool(false)
            }
            _ => {
                self.de.scratch.clear();
                let s = self.de.read.parse_str(&mut self.de.scratch)?;
                Err(de::Error::invalid_type(Unexpected::Str(&s), &visitor))
            }
        };

        match value {
            Ok(value) => Ok(value),
            Err(error) => Err(self.de.fix_position(error)),
        }
    }

    #[inline]
    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        // Map keys cannot be null.
        visitor.visit_some(self)
    }

    #[inline]
    fn deserialize_newtype_struct<V>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        let _ = name;
        visitor.visit_newtype_struct(self)
    }

    #[inline]
    fn deserialize_enum<V>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.de.deserialize_enum(name, variants, visitor)
    }

    #[inline]
    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.de.deserialize_bytes(visitor)
    }

    #[inline]
    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: de::Visitor<'de>,
    {
        self.de.deserialize_bytes(visitor)
    }

    forward_to_deserialize_any! {
        char str string unit unit_struct seq tuple tuple_struct map struct
        identifier ignored_any
    }
}

//////////////////////////////////////////////////////////////////////////////

fn from_trait<'de, R, T>(read: R) -> Result<T, Error>
where
    R: Read<'de>,
    T: de::Deserialize<'de>,
{
    let mut de = Deserializer::new(read);
    let value = de::Deserialize::deserialize(&mut de)?;

    // Make sure the whole stream has been consumed.
    de.end()?;
    Ok(value)
}

/// The JSON texts of a stream, one after another: what
/// [`Deserializer::into_stream`] gives. A text that is not an array, an
/// object or a string must end where white space, a bracket, a brace, a quotation mark,
/// a comma or a colon begins or the stream ends, so that `12` is never read
/// as `1` and `2`; after the first error it gives nothing more.
#[derive(Debug)]
pub struct StreamDeserializer<'de, R, T> {
    de: Deserializer<R>,
    failed: bool,
    output: PhantomData<T>,
    lifetime: PhantomData<&'de ()>,
}

impl<'de, R, T> StreamDeserializer<'de, R, T>
where
    R: Read<'de>,
    T: de::Deserialize<'de>,
{
    /// Whether the text just read ends where it may.
    fn peek_end_of_value(&mut self) -> Result<(), Error> {
        match self.de.peek()? {
            Some(b' ' | b'\n' | b'\t' | b'\r' | b'"' | b'[' | b']' | b'{' | b'}' | b',' | b':')
            | None => Ok(()),
            Some(_) => Err(self.de.peek_error(ErrorCode::TrailingCharacters)),
        }
    }
}

impl<'de, R, T> Iterator for StreamDeserializer<'de, R, T>
where
    R: Read<'de>,
    T: de::Deserialize<'de>,
{
    type Item = Result<T, Error>;

    fn next(&mut self) -> Option<Result<T, Error>> {
        if self.failed {
            return None;
        }
        let read = match self.de.parse_whitespace() {
            Ok(None) => return None,
            Ok(Some(first)) => T::deserialize(&mut self.de).and_then(|value| {
                if matches!(first, b'[' | b'{' | b'"') {
                    Ok(value)
                } else {
                    self.peek_end_of_value().map(|()| value)
                }
            }),
            Err(error) => Err(error),
        };
        self.failed = read.is_err();
        Some(read)
    }
}

/// Deserialize an instance of type `T` from an I/O stream of JSON.
///
/// The content of the I/O stream is deserialized directly from the stream
/// without being buffered in memory by `atomos_json`.
///
/// When reading from a source against which short reads are not efficient, such
/// as a [`File`], you will want to apply your own buffering because `atomos_json`
/// will not buffer the input. See [`std::io::BufReader`].
///
/// It is expected that the input stream ends after the deserialized object.
/// If the stream does not end, such as in the case of a persistent socket connection,
/// this function will not return. It is possible instead to deserialize from a prefix of an input
/// stream without looking for EOF by managing your own [`Deserializer`].
///
/// Note that counter to intuition, this function is usually slower than
/// reading a file completely into memory and then applying [`from_str`]
/// or [`from_slice`] on it. See `serde_json` issue 160.
///
/// [`File`]: std::fs::File
///
/// # Example
///
/// Reading the contents of a file.
///
/// ```
/// use serde::Deserialize;
///
/// use std::error::Error;
/// use std::fs::File;
/// use std::io::BufReader;
/// use std::path::Path;
///
/// #[derive(Deserialize, Debug)]
/// struct User {
///     fingerprint: String,
///     location: String,
/// }
///
/// fn read_user_from_file<P: AsRef<Path>>(path: P) -> Result<User, Box<dyn Error>> {
///     // Open the file in read-only mode with buffer.
///     let file = File::open(path)?;
///     let reader = BufReader::new(file);
///
///     // Read the JSON contents of the file as an instance of `User`.
///     let u = atomos_json::from_reader(reader)?;
///
///     // Return the `User`.
///     Ok(u)
/// }
///
/// fn main() {
/// # }
/// # fn fake_main() {
///     let u = read_user_from_file("test.json").unwrap();
///     println!("{:#?}", u);
/// }
/// ```
///
/// Reading from a persistent socket connection.
///
/// ```
/// use serde::Deserialize;
///
/// use std::error::Error;
/// use std::io::BufReader;
/// use std::net::{TcpListener, TcpStream};
///
/// #[derive(Deserialize, Debug)]
/// struct User {
///     fingerprint: String,
///     location: String,
/// }
///
/// fn read_user_from_stream(stream: &mut BufReader<TcpStream>) -> Result<User, Box<dyn Error>> {
///     let mut de = atomos_json::Deserializer::from_reader(stream);
///     let u = User::deserialize(&mut de)?;
///
///     Ok(u)
/// }
///
/// fn main() {
/// # }
/// # fn fake_main() {
///     let listener = TcpListener::bind("127.0.0.1:4000").unwrap();
///
///     for tcp_stream in listener.incoming() {
///         let mut buffered = BufReader::new(tcp_stream.unwrap());
///         println!("{:#?}", read_user_from_stream(&mut buffered));
///     }
/// }
/// ```
///
/// # Errors
///
/// This conversion can fail if the structure of the input does not match the
/// structure expected by `T`, for example if `T` is a struct type but the input
/// contains something other than a JSON map. It can also fail if the structure
/// is correct but `T`'s implementation of `Deserialize` decides that something
/// is wrong with the data, for example required struct fields are missing from
/// the JSON map or some number is too big to fit in the expected primitive
/// type.
pub fn from_reader<R, T>(rdr: R) -> Result<T, Error>
where
    R: std::io::Read,
    T: de::DeserializeOwned,
{
    from_trait(read::IoRead::new(rdr))
}

/// Deserialize an instance of type `T` from bytes of JSON text.
///
/// # Example
///
/// ```
/// use serde::Deserialize;
///
/// #[derive(Deserialize, Debug)]
/// struct User {
///     fingerprint: String,
///     location: String,
/// }
///
/// fn main() {
///     // The type of `j` is `&[u8]`
///     let j = b"
///         {
///             \"fingerprint\": \"0xF9BA143B95FF6D82\",
///             \"location\": \"Menlo Park, CA\"
///         }";
///
///     let u: User = atomos_json::from_slice(j).unwrap();
///     println!("{:#?}", u);
/// }
/// ```
///
/// # Errors
///
/// This conversion can fail if the structure of the input does not match the
/// structure expected by `T`, for example if `T` is a struct type but the input
/// contains something other than a JSON map. It can also fail if the structure
/// is correct but `T`'s implementation of `Deserialize` decides that something
/// is wrong with the data, for example required struct fields are missing from
/// the JSON map or some number is too big to fit in the expected primitive
/// type.
pub fn from_slice<'a, T>(v: &'a [u8]) -> Result<T, Error>
where
    T: de::Deserialize<'a>,
{
    from_trait(read::SliceRead::new(v))
}

/// Deserialize an instance of type `T` from a string of JSON text.
///
/// # Example
///
/// ```
/// use serde::Deserialize;
///
/// #[derive(Deserialize, Debug)]
/// struct User {
///     fingerprint: String,
///     location: String,
/// }
///
/// fn main() {
///     // The type of `j` is `&str`
///     let j = "
///         {
///             \"fingerprint\": \"0xF9BA143B95FF6D82\",
///             \"location\": \"Menlo Park, CA\"
///         }";
///
///     let u: User = atomos_json::from_str(j).unwrap();
///     println!("{:#?}", u);
/// }
/// ```
///
/// # Errors
///
/// This conversion can fail if the structure of the input does not match the
/// structure expected by `T`, for example if `T` is a struct type but the input
/// contains something other than a JSON map. It can also fail if the structure
/// is correct but `T`'s implementation of `Deserialize` decides that something
/// is wrong with the data, for example required struct fields are missing from
/// the JSON map or some number is too big to fit in the expected primitive
/// type.
pub fn from_str<'a, T>(s: &'a str) -> Result<T, Error>
where
    T: de::Deserialize<'a>,
{
    from_trait(read::StrRead::new(s))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize as _;

    use super::{
        Deserializer, exponent_digit, point_moved, saturated_exponent, significand_overflows,
    };
    use crate::Value;

    /// The count of a fraction's digits after 2^31 + 1 of them: one past
    /// the least `i32`, where an `i32` count stopped the program.
    const PAST_THE_LEAST: i64 = -(1 << 31) - 1;

    /// Requirement: R96-9 and M3.333 -- a fraction's count of digits holds
    /// past `i32::MIN`, and the written exponent is added to it before the
    /// sum is bounded, on the short path, where the significand fits 64
    /// bits. Technique: boundary value, the count started two digits
    /// before it is one past the least `i32`, as `0.`, 2^31 - 1 zeros would
    /// leave it, then `001e2147483647`; the greatest exponent. Oracle: the
    /// value written short, 10^-(2^31 + 2) * 10^(2^31 - 1). Each breaker of
    /// M3.333 on this path fails it: an `i32` count stops at its overflow,
    /// and a count bounded before the exponent reads 0.1.
    #[test]
    fn a_fraction_counted_past_the_least_i32_scales_by_its_exponent() {
        let mut deserializer = Deserializer::from_str("001e2147483647");
        let read = deserializer
            .parse_fraction(true, 0, PAST_THE_LEAST + 2)
            .unwrap();
        assert_eq!(read, 1e-3);
    }

    /// Requirement: R96-9 and M3.333 -- on the long path, where the
    /// fraction's digits no longer fit 64 bits, its leading zeros are kept
    /// as a shift of the exponent, never written out, counted past
    /// `i32::MIN` and added to the written exponent before the sum is
    /// bounded. Technique: boundary value, the significand of 20 digits
    /// the 21st no longer fits, after 2^31 + 1 zeros, then
    /// `123e2147483647`. Oracle: `str::parse` of the value written short,
    /// 0.12345678901234567890123 * 10^-2, and the 23 digits alone in the
    /// scratch space. Each breaker of M3.333 on this path fails it: the
    /// count bounded where the digits overflow, and the shift bounded
    /// before the written exponent.
    #[test]
    fn a_long_fraction_counted_past_the_least_i32_scales_by_its_exponent() {
        let mut deserializer = Deserializer::from_str("123e2147483647");
        let read = deserializer
            .parse_decimal_overflow(true, 12_345_678_901_234_567_890, PAST_THE_LEAST - 20)
            .unwrap();
        assert_eq!(read, "1.2345678901234567890123e-3".parse::<f64>().unwrap());
        assert_eq!(&*deserializer.scratch, b"12345678901234567890123");
    }

    #[test]
    fn a_number_s_exponent_saturates_at_the_bounds_of_an_i32() {
        // Technique: boundary values at `i32::MIN` and `i32::MAX`. Oracle:
        // the bound, where the exponent of a fraction longer than 2^31
        // digits stays (R96-9: an `i32` count that overflowed stopped the
        // program); the wide exponent's own bounds, `i64::MIN` and
        // `i64::MAX`, as far as it goes.
        let least = i64::from(i32::MIN);
        let most = i64::from(i32::MAX);
        assert_eq!(saturated_exponent(0), 0);
        assert_eq!(saturated_exponent(-1), -1);
        assert_eq!(saturated_exponent(least + 1), i32::MIN + 1);
        assert_eq!(saturated_exponent(least), i32::MIN);
        assert_eq!(saturated_exponent(least - 1), i32::MIN);
        assert_eq!(saturated_exponent(i64::MIN), i32::MIN);
        assert_eq!(saturated_exponent(most - 1), i32::MAX - 1);
        assert_eq!(saturated_exponent(most), i32::MAX);
        assert_eq!(saturated_exponent(most + 1), i32::MAX);
        assert_eq!(saturated_exponent(i64::MAX), i32::MAX);
    }

    #[test]
    fn a_significand_overflows_exactly_past_its_bound() {
        // Technique: boundary values. Oracle: `checked_mul` and
        // `checked_add` of the standard library.
        for (value, digit) in [
            (u64::MAX / 10, u64::MAX % 10),
            (u64::MAX / 10, u64::MAX % 10 + 1),
            (u64::MAX / 10 - 1, 9),
            (u64::MAX / 10 + 1, 0),
        ] {
            let checked = value
                .checked_mul(10)
                .and_then(|tens| tens.checked_add(digit));
            assert_eq!(
                significand_overflows(value, digit),
                checked.is_none(),
                "{value} {digit}"
            );
        }
    }

    /// Requirement: R173-3 (c) and M3.104 -- a written exponent is read
    /// into the one wide integer whole, past `i32::MAX`, and saturates only
    /// at `i64::MAX`, where no sum with a count of digits comes back within
    /// an `i32`. Technique: boundary values, `i32::MAX` and one past it,
    /// and the last digit before `i64::MAX` and past it. Oracle:
    /// `checked_mul` and `checked_add`, and the bound where they fail.
    #[test]
    fn a_written_exponent_is_read_whole_and_saturates_past_the_greatest_i64() {
        let greatest_i32 = i64::from(i32::MAX);
        assert_eq!(exponent_digit(greatest_i32 / 10, b'7'), greatest_i32);
        assert_eq!(exponent_digit(greatest_i32 / 10, b'8'), greatest_i32 + 1);
        assert_eq!(exponent_digit(0, b'0'), 0);
        assert_eq!(exponent_digit(i64::MAX / 10, b'7'), i64::MAX);
        assert_eq!(exponent_digit(i64::MAX / 10, b'8'), i64::MAX);
        assert_eq!(exponent_digit(i64::MAX, b'9'), i64::MAX);
        for (value, digit) in [(12_i64, b'3'), (i64::MAX / 10 - 1, b'9')] {
            assert_eq!(
                Some(exponent_digit(value, digit)),
                value
                    .checked_mul(10)
                    .and_then(|tens| tens.checked_add(i64::from(digit - b'0'))),
            );
        }
    }

    /// Requirement: R173-3 (c) and M3.104 -- a fraction of 2^31 digits and
    /// more scales by a written exponent at `i32::MAX` and past it, the
    /// two summed before either is bounded, so that its value is read,
    /// never refused as out of range. Technique: boundary value, the count
    /// started as `0.` and 2^31, 2^31 + 1 or 2^31 + 9 zeros would leave
    /// it, then `1e2147483647`, `1e2147483648` and `1e2147483650`. Oracle:
    /// the values written short, 10^-(2^31 + 1) * 10^(2^31 - 1) = 0.01,
    /// 10^-(2^31 + 1) * 10^(2^31) = 0.1, 10^-(2^31 + 2) * 10^(2^31 + 2) =
    /// 1 and 10^-(2^31 + 10) * 10^(2^31 + 2) = 1e-8; past every float,
    /// 10^-2^31 * 10^42949672960, refused where the sum passes the
    /// greatest `i32`. The breaker, an exponent judged past `i32::MAX`
    /// alone, refuses all but the first.
    #[test]
    fn a_fraction_of_2_31_digits_scales_by_an_exponent_past_the_greatest_i32() {
        let zeros = 1_i64 << 31;
        for (exponent, count, expected) in [
            ("1e2147483647", -zeros, 1e-2),
            ("1e2147483648", -zeros, 1e-1),
            ("1e2147483650", -zeros - 1, 1.0),
            ("1e2147483650", -zeros - 9, 1e-8),
        ] {
            let mut deserializer = Deserializer::from_str(exponent);
            let read = deserializer.parse_fraction(true, 0, count).unwrap();
            assert_eq!(read, expected, "{exponent}");
        }
        // Past every float: refused at the exponent's digit that puts the
        // sum past the greatest `i32`, the tenth, not at the number's end.
        let mut deserializer = Deserializer::from_str("1e42949672960");
        let refused = deserializer.parse_fraction(true, 0, 1 - zeros).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "number out of range at line 1 column 12"
        );
    }

    /// Requirement: R173-3 (c) and M3.104 -- an integer of 2^31 digits and
    /// more, its zeros after its last other digit kept as a shift of the
    /// exponent and never written, scales by a written exponent at
    /// `-i32::MAX` and past it to the value it is. Technique: boundary
    /// value, the scratch space and the shift as `1`, 2^31 + 1 zeros would
    /// leave them -- the significand's 20 digits written, the 2^31 - 18
    /// zeros after them a shift -- then `e-2147483647`, `e-2147483648`,
    /// `e-2147483649` and `e-2147483650`. Oracle: the values written short,
    /// 10^(2^31 + 1) * 10^-(2^31 - 1) = 100 and on to 0.1. The breaker, an
    /// exponent judged past `i32::MAX` alone, reads the last two as 0.
    #[test]
    fn an_integer_of_2_31_digits_scales_by_an_exponent_past_the_least_i32() {
        let shift = (1_i64 << 31) - 18;
        for (exponent, expected) in [
            ("e-2147483647", 1e2),
            ("e-2147483648", 1e1),
            ("e-2147483649", 1.0),
            ("e-2147483650", 1e-1),
        ] {
            let mut deserializer = Deserializer::from_str(exponent);
            deserializer
                .scratch
                .extend_from_slice(b"10000000000000000000");
            let read = deserializer.parse_long_exponent(true, 20, shift).unwrap();
            assert_eq!(read, expected, "{exponent}");
        }
    }

    /// Requirement: R173-3 (c) and M3.104 -- the long path's point moved
    /// by the exponent, within the digits and past either end, and only
    /// what is left past them bounded by an `i32`. Technique: equivalence
    /// classes -- within, past the last digit, before the first -- and the
    /// boundary of 2^31 + 2 digits and an exponent of -(2^31 + 1); the
    /// bounds of the wide exponent. Oracle: the digits and the point,
    /// counted by hand.
    #[test]
    fn the_long_point_moves_by_the_exponent_before_what_is_left_is_bounded() {
        let digits = (1_usize << 31) + 2;
        assert_eq!(point_moved(digits, digits, -(1_i64 << 31) - 1), (1, 0));
        assert_eq!(point_moved(3, 5, 1), (4, 0));
        assert_eq!(point_moved(3, 5, 2), (5, 0));
        assert_eq!(point_moved(3, 5, 10), (5, 8));
        assert_eq!(point_moved(3, 5, -3), (0, 0));
        assert_eq!(point_moved(3, 5, -10), (0, -7));
        assert_eq!(point_moved(0, 5, 0), (0, 0));
        assert_eq!(point_moved(1, 20, i64::MAX), (20, i32::MAX));
        assert_eq!(point_moved(1, 20, i64::MIN), (0, i32::MIN));
    }

    /// Requirement: forgottenjoin J0858 (B7-42) and M3.104 -- a frame with
    /// an escaped password, a member named twice and a malformed tail
    /// leaves no copy of the password in the reader's scratch: what one
    /// string left there is wiped before the next is written, by the
    /// reader of a slice, which copies a string with escapes, and by the
    /// stream's, which copies every string. Technique: example, the frame
    /// atomos-varlink reads a person's password in. Oracle: the password's
    /// bytes, found nowhere in the scratch's room, which holds the last
    /// string read and zeros.
    #[test]
    fn a_frame_s_password_leaves_no_copy_in_the_reader_s_scratch() {
        let frame = br#"{"answer":"p\u0061ssw\u00f6rd","answer":"other","x":[1,"#;
        let password = "passw\u{f6}rd";
        let mut slice = Deserializer::from_slice(frame);
        assert!(Value::deserialize(&mut slice).is_err());
        let mut stream = Deserializer::from_reader(&frame[..]);
        assert!(Value::deserialize(&mut stream).is_err());
        for room in [slice.scratch.room(), stream.scratch.room()] {
            assert_ne!(room, [0_u8; 0]);
            assert!(
                !room
                    .windows(password.len())
                    .any(|window| window == password.as_bytes()),
                "{room:02x?}"
            );
            assert!(
                room.windows(3).all(|window| window != b"ssw"),
                "{room:02x?}"
            );
        }
    }
}
