// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `src/ser.rs`; changed for atomos, writing text through
//! `Output` without `unsafe`.
//!
//! JSON written from any Rust type that implements serde's `Serialize`:
//! compact or pretty, into a writer, a byte vector or a string.

use std::fmt::{self, Display};
use std::io;
use std::str;

use atomos_text_location::Location;
use serde::ser::{self, Impossible, Serialize};

use crate::de::NESTING;
use crate::error::{Error, ErrorCode, NonFinite, Step};

/// A structure for serializing Rust values into JSON.
pub(crate) struct Serializer<W, F = CompactFormatter> {
    writer: W,
    formatter: F,
    /// The arrays and objects open around what is written next.
    depth: u8,
}

impl<W> Serializer<W>
where
    W: Output,
{
    /// Creates a new JSON serializer.
    #[inline]
    pub(crate) fn new(writer: W) -> Self {
        Serializer::with_formatter(writer, CompactFormatter)
    }
}

impl<W> Serializer<W, PrettyFormatter<'_>>
where
    W: Output,
{
    /// Creates a new JSON pretty print serializer.
    #[inline]
    pub(crate) fn pretty(writer: W) -> Self {
        Serializer::with_formatter(writer, PrettyFormatter::new())
    }
}

impl<W, F> Serializer<W, F>
where
    W: Output,
    F: Formatter,
{
    /// Creates a new JSON visitor whose output will be written to the writer
    /// specified.
    #[inline]
    pub(crate) fn with_formatter(writer: W, formatter: F) -> Self {
        Serializer {
            writer,
            formatter,
            depth: 0,
        }
    }

    /// Whether an array or an object may be opened here: refused where it
    /// is the 128th level, [`NESTING`], as the reader refuses it, so that
    /// what is written reads back and no value nested deeper by code
    /// exhausts the stack that writes it. The openings and closings that
    /// count the level are calls of their own, never inlined, which kept
    /// the writers at the speed they had before the bound (the block
    /// jsonstreamplace's measurement, 2027-01-01, four rounds beside the
    /// base on one build VM).
    #[inline]
    fn may_open(&self) -> Result<(), Error> {
        if self.depth >= NESTING - 1 {
            return Err(nested_too_deep());
        }
        Ok(())
    }

    /// One level deeper, where it may be opened.
    #[inline]
    fn deeper(&mut self) -> Result<(), Error> {
        self.may_open()?;
        self.depth += 1;
        Ok(())
    }

    /// An array begun, one level deeper.
    #[inline(never)]
    fn open_array(&mut self) -> Result<(), Error> {
        self.deeper()?;
        self.formatter
            .begin_array(&mut self.writer)
            .map_err(Error::io)
    }

    /// An array ended, the level it opened closed.
    #[inline(never)]
    fn close_array(&mut self) -> Result<(), Error> {
        self.depth = self.depth.saturating_sub(1);
        self.formatter
            .end_array(&mut self.writer)
            .map_err(Error::io)
    }

    /// An object begun, one level deeper.
    #[inline(never)]
    fn open_object(&mut self) -> Result<(), Error> {
        self.deeper()?;
        self.formatter
            .begin_object(&mut self.writer)
            .map_err(Error::io)
    }

    /// An object ended, the level it opened closed.
    #[inline(never)]
    fn close_object(&mut self) -> Result<(), Error> {
        self.depth = self.depth.saturating_sub(1);
        self.formatter
            .end_object(&mut self.writer)
            .map_err(Error::io)
    }
}

/// The refusal of an array or an object nested [`NESTING`] deep, the
/// reader's own words; a call of its own, never inlined, so that the
/// error's making stays out of each opening.
#[cold]
#[inline(never)]
pub(crate) fn nested_too_deep() -> Error {
    Error::syntax(ErrorCode::RecursionLimitExceeded, Location::UNKNOWN)
}

impl<'a, W, F> ser::Serializer for &'a mut Serializer<W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    type SerializeSeq = Compound<'a, W, F>;
    type SerializeTuple = Compound<'a, W, F>;
    type SerializeTupleStruct = Compound<'a, W, F>;
    type SerializeTupleVariant = Compound<'a, W, F>;
    type SerializeMap = Compound<'a, W, F>;
    type SerializeStruct = Compound<'a, W, F>;
    type SerializeStructVariant = Compound<'a, W, F>;

    #[inline]
    fn serialize_bool(self, value: bool) -> Result<(), Error> {
        self.formatter
            .write_bool(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_i8(self, value: i8) -> Result<(), Error> {
        self.formatter
            .write_i8(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_i16(self, value: i16) -> Result<(), Error> {
        self.formatter
            .write_i16(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_i32(self, value: i32) -> Result<(), Error> {
        self.formatter
            .write_i32(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_i64(self, value: i64) -> Result<(), Error> {
        self.formatter
            .write_i64(&mut self.writer, value)
            .map_err(Error::io)
    }

    fn serialize_i128(self, value: i128) -> Result<(), Error> {
        self.formatter
            .write_i128(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_u8(self, value: u8) -> Result<(), Error> {
        self.formatter
            .write_u8(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_u16(self, value: u16) -> Result<(), Error> {
        self.formatter
            .write_u16(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_u32(self, value: u32) -> Result<(), Error> {
        self.formatter
            .write_u32(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_u64(self, value: u64) -> Result<(), Error> {
        self.formatter
            .write_u64(&mut self.writer, value)
            .map_err(Error::io)
    }

    fn serialize_u128(self, value: u128) -> Result<(), Error> {
        self.formatter
            .write_u128(&mut self.writer, value)
            .map_err(Error::io)
    }

    /// A NaN or an infinity refused, which JSON has no text of and
    /// `serde_json` wrote as `null`, a text that reads back as no number.
    #[inline]
    fn serialize_f32(self, value: f32) -> Result<(), Error> {
        if let Some(float) = NonFinite::of(f64::from(value)) {
            return Err(Error::not_finite(float));
        }
        self.formatter
            .write_f32(&mut self.writer, value)
            .map_err(Error::io)
    }

    /// A NaN or an infinity refused, as [`Self::serialize_f32`] refuses it.
    #[inline]
    fn serialize_f64(self, value: f64) -> Result<(), Error> {
        if let Some(float) = NonFinite::of(value) {
            return Err(Error::not_finite(float));
        }
        self.formatter
            .write_f64(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_char(self, value: char) -> Result<(), Error> {
        // A char encoded as UTF-8 takes 4 bytes at most.
        let mut utf8 = [0; 4];
        self.serialize_str(value.encode_utf8(&mut utf8))
    }

    #[inline]
    fn serialize_str(self, value: &str) -> Result<(), Error> {
        format_escaped_str(&mut self.writer, &mut self.formatter, value).map_err(Error::io)
    }

    #[inline]
    fn serialize_bytes(self, value: &[u8]) -> Result<(), Error> {
        // An array of integers, a level as every array is.
        self.may_open()?;
        self.formatter
            .write_byte_array(&mut self.writer, value)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_unit(self) -> Result<(), Error> {
        self.formatter
            .write_null(&mut self.writer)
            .map_err(Error::io)
    }

    #[inline]
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Error> {
        self.serialize_unit()
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<(), Error> {
        self.serialize_str(variant)
    }

    /// Serialize newtypes without an object wrapper; one named
    /// [`NUMBER_AS_WRITTEN`] as the number its text is.
    #[inline]
    fn serialize_newtype_struct<T>(self, name: &'static str, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        if name == NUMBER_AS_WRITTEN {
            let text = number_text(value)?;
            return self
                .formatter
                .write_number_str(&mut self.writer, &text)
                .map_err(Error::io);
        }
        value.serialize(self)
    }

    #[inline]
    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        self.open_object()?;
        (self
            .formatter
            .begin_object_key(&mut self.writer, true)
            .map_err(Error::io))?;
        self.serialize_str(variant)?;
        (self
            .formatter
            .end_object_key(&mut self.writer)
            .map_err(Error::io))?;
        (self
            .formatter
            .begin_object_value(&mut self.writer)
            .map_err(Error::io))?;
        value
            .serialize(&mut *self)
            .map_err(|error| error.within(Step::Field(variant)))?;
        (self
            .formatter
            .end_object_value(&mut self.writer)
            .map_err(Error::io))?;
        self.close_object()
    }

    #[inline]
    fn serialize_none(self) -> Result<(), Error> {
        self.serialize_unit()
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        value.serialize(self)
    }

    #[inline]
    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        self.open_array()?;
        if len == Some(0) {
            self.close_array()?;
            Ok(Compound::Map {
                ser: self,
                state: State::Empty,
                written: 0,
                variant: None,
            })
        } else {
            Ok(Compound::Map {
                ser: self,
                state: State::First,
                written: 0,
                variant: None,
            })
        }
    }

    #[inline]
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Error> {
        self.serialize_seq(Some(len))
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Error> {
        self.serialize_seq(Some(len))
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        self.open_object()?;
        (self
            .formatter
            .begin_object_key(&mut self.writer, true)
            .map_err(Error::io))?;
        self.serialize_str(variant)?;
        (self
            .formatter
            .end_object_key(&mut self.writer)
            .map_err(Error::io))?;
        (self
            .formatter
            .begin_object_value(&mut self.writer)
            .map_err(Error::io))?;
        self.serialize_seq(Some(len))
            .map(|compound| compound.of_variant(variant))
    }

    #[inline]
    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Error> {
        self.open_object()?;
        if len == Some(0) {
            self.close_object()?;
            Ok(Compound::Map {
                ser: self,
                state: State::Empty,
                written: 0,
                variant: None,
            })
        } else {
            Ok(Compound::Map {
                ser: self,
                state: State::First,
                written: 0,
                variant: None,
            })
        }
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Error> {
        self.serialize_map(Some(len))
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        self.open_object()?;
        (self
            .formatter
            .begin_object_key(&mut self.writer, true)
            .map_err(Error::io))?;
        self.serialize_str(variant)?;
        (self
            .formatter
            .end_object_key(&mut self.writer)
            .map_err(Error::io))?;
        (self
            .formatter
            .begin_object_value(&mut self.writer)
            .map_err(Error::io))?;
        self.serialize_map(Some(len))
            .map(|compound| compound.of_variant(variant))
    }

    fn collect_str<T>(self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Display,
    {
        use self::fmt::Write;

        struct Adapter<'ser, W: 'ser, F: 'ser> {
            writer: &'ser mut W,
            formatter: &'ser mut F,
            error: Option<io::Error>,
        }

        impl<W, F> Write for Adapter<'_, W, F>
        where
            W: Output,
            F: Formatter,
        {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                debug_assert!(self.error.is_none());
                match format_escaped_str_contents(self.writer, self.formatter, s) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        self.error = Some(error);
                        Err(fmt::Error)
                    }
                }
            }
        }

        (self
            .formatter
            .begin_string(&mut self.writer)
            .map_err(Error::io))?;
        let mut adapter = Adapter {
            writer: &mut self.writer,
            formatter: &mut self.formatter,
            error: None,
        };
        match write!(adapter, "{value}") {
            Ok(()) => debug_assert!(adapter.error.is_none()),
            Err(fmt::Error) => {
                // A writer's failure is kept by the adapter; a value whose
                // `Display` fails of itself has none.
                return Err(match adapter.error {
                    Some(error) => Error::io(error),
                    None => ser::Error::custom("the value's Display failed"),
                });
            }
        }
        self.formatter
            .end_string(&mut self.writer)
            .map_err(Error::io)
    }
}

/// Not public API. Should be pub(crate).
#[doc(hidden)]
#[derive(PartialEq, Eq)]
pub(crate) enum State {
    Empty,
    First,
    Rest,
}

/// Not public API. Should be pub(crate).
#[doc(hidden)]
pub(crate) enum Compound<'a, W: 'a, F: 'a> {
    Map {
        ser: &'a mut Serializer<W, F>,
        state: State,
        /// How many elements an array has had written: the index of the
        /// next, which names its place where a value in it is refused.
        written: usize,
        /// The variant of an enum whose fields it writes, the step
        /// outward from them where a value among them is refused.
        variant: Option<&'static str>,
    },
}

impl<W, F> Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    /// The compound as the fields of the enum's `variant`.
    fn of_variant(self, variant: &'static str) -> Self {
        match self {
            Compound::Map {
                ser,
                state,
                written,
                ..
            } => Compound::Map {
                ser,
                state,
                written,
                variant: Some(variant),
            },
        }
    }

    /// `value` written as a member's value, a value refused in it placed
    /// at `step`.
    fn member_value<T>(&mut self, value: &T, step: Step) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        match self {
            Compound::Map { ser, .. } => {
                (ser.formatter
                    .begin_object_value(&mut ser.writer)
                    .map_err(Error::io))?;
                value
                    .serialize(&mut **ser)
                    .map_err(|error| error.within(step))?;
                ser.formatter
                    .end_object_value(&mut ser.writer)
                    .map_err(Error::io)
            }
        }
    }

    /// A value refused among the fields of an enum's variant placed at
    /// the variant too.
    fn of_its_variant(&self, error: Error) -> Error {
        match self {
            Compound::Map { variant, .. } => variant
                .iter()
                .fold(error, |error, variant| error.within(Step::Field(variant))),
        }
    }
}

impl<W, F> ser::SerializeSeq for Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        match self {
            Compound::Map {
                ser,
                state,
                written,
                ..
            } => {
                (ser.formatter
                    .begin_array_value(&mut ser.writer, *state == State::First)
                    .map_err(Error::io))?;
                *state = State::Rest;
                value
                    .serialize(&mut **ser)
                    .map_err(|error| error.within(Step::Element(*written)))?;
                *written += 1;
                ser.formatter
                    .end_array_value(&mut ser.writer)
                    .map_err(Error::io)
            }
        }
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        match self {
            Compound::Map { ser, state, .. } => match state {
                State::Empty => Ok(()),
                _ => ser.close_array(),
            },
        }
    }
}

impl<W, F> ser::SerializeTuple for Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        ser::SerializeSeq::serialize_element(self, value)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        ser::SerializeSeq::end(self)
    }
}

impl<W, F> ser::SerializeTupleStruct for Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        ser::SerializeSeq::serialize_element(self, value)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        ser::SerializeSeq::end(self)
    }
}

impl<W, F> ser::SerializeTupleVariant for Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        ser::SerializeSeq::serialize_element(self, value)
            .map_err(|error| self.of_its_variant(error))
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        match self {
            Compound::Map { ser, state, .. } => {
                match state {
                    State::Empty => {}
                    _ => ser.close_array()?,
                }
                (ser.formatter
                    .end_object_value(&mut ser.writer)
                    .map_err(Error::io))?;
                ser.close_object()
            }
        }
    }
}

impl<W, F> ser::SerializeMap for Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_key<T>(&mut self, key: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        match self {
            Compound::Map { ser, state, .. } => {
                (ser.formatter
                    .begin_object_key(&mut ser.writer, *state == State::First)
                    .map_err(Error::io))?;
                *state = State::Rest;

                key.serialize(MapKeySerializer { ser: *ser })?;

                ser.formatter
                    .end_object_key(&mut ser.writer)
                    .map_err(Error::io)
            }
        }
    }

    #[inline]
    fn serialize_value<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        self.member_value(value, Step::Member)
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        match self {
            Compound::Map { ser, state, .. } => match state {
                State::Empty => Ok(()),
                _ => ser.close_object(),
            },
        }
    }
}

impl<W, F> ser::SerializeStruct for Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        ser::SerializeMap::serialize_key(self, key)?;
        self.member_value(value, Step::Field(key))
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        match self {
            Compound::Map { .. } => ser::SerializeMap::end(self),
        }
    }
}

impl<W, F> ser::SerializeStructVariant for Compound<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        ser::SerializeStruct::serialize_field(self, key, value)
            .map_err(|error| self.of_its_variant(error))
    }

    #[inline]
    fn end(self) -> Result<(), Error> {
        match self {
            Compound::Map { ser, state, .. } => {
                match state {
                    State::Empty => {}
                    _ => ser.close_object()?,
                }
                (ser.formatter
                    .end_object_value(&mut ser.writer)
                    .map_err(Error::io))?;
                ser.close_object()
            }
        }
    }
}

struct MapKeySerializer<'a, W: 'a, F: 'a> {
    ser: &'a mut Serializer<W, F>,
}

fn key_must_be_a_string() -> Error {
    Error::syntax(ErrorCode::KeyMustBeAString, Location::UNKNOWN)
}

fn float_key_must_be_finite() -> Error {
    Error::syntax(ErrorCode::FloatKeyMustBeFinite, Location::UNKNOWN)
}

impl<W, F> ser::Serializer for MapKeySerializer<'_, W, F>
where
    W: Output,
    F: Formatter,
{
    type Ok = ();
    type Error = Error;

    #[inline]
    fn serialize_str(self, value: &str) -> Result<(), Error> {
        self.ser.serialize_str(value)
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<(), Error> {
        self.ser.serialize_str(variant)
    }

    #[inline]
    fn serialize_newtype_struct<T>(self, _name: &'static str, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        value.serialize(self)
    }

    type SerializeSeq = Impossible<(), Error>;
    type SerializeTuple = Impossible<(), Error>;
    type SerializeTupleStruct = Impossible<(), Error>;
    type SerializeTupleVariant = Impossible<(), Error>;
    type SerializeMap = Impossible<(), Error>;
    type SerializeStruct = Impossible<(), Error>;
    type SerializeStructVariant = Impossible<(), Error>;

    fn serialize_bool(self, value: bool) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_bool(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_i8(self, value: i8) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_i8(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_i16(self, value: i16) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_i16(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_i32(self, value: i32) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_i32(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_i64(self, value: i64) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_i64(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_i128(self, value: i128) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_i128(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_u8(self, value: u8) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_u8(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_u16(self, value: u16) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_u16(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_u32(self, value: u32) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_u32(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_u64(self, value: u64) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_u64(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_u128(self, value: u128) -> Result<(), Error> {
        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_u128(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_f32(self, value: f32) -> Result<(), Error> {
        if !value.is_finite() {
            return Err(float_key_must_be_finite());
        }

        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_f32(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_f64(self, value: f64) -> Result<(), Error> {
        if !value.is_finite() {
            return Err(float_key_must_be_finite());
        }

        (self
            .ser
            .formatter
            .begin_string(&mut self.ser.writer)
            .map_err(Error::io))?;
        (self
            .ser
            .formatter
            .write_f64(&mut self.ser.writer, value)
            .map_err(Error::io))?;
        self.ser
            .formatter
            .end_string(&mut self.ser.writer)
            .map_err(Error::io)
    }

    fn serialize_char(self, value: char) -> Result<(), Error> {
        self.ser.serialize_str(value.encode_utf8(&mut [0u8; 4]))
    }

    fn serialize_bytes(self, _value: &[u8]) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_unit(self) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        Err(key_must_be_a_string())
    }

    fn serialize_none(self) -> Result<(), Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_some<T>(self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        value.serialize(self)
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        Err(key_must_be_a_string())
    }

    fn collect_str<T>(self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Display,
    {
        self.ser.collect_str(value)
    }
}

/// The name of a newtype that a writer writes as the number its text is, as
/// it was read (`Deserializer::numbers_as_written`): `1E+400`, not the
/// string `"1E+400"`. Its text must be one number by JSON's grammar (RFC
/// 8259 §6), of any length and magnitude, nothing before or after it; any
/// other is refused. A [`Value`](crate::Value), and so the canonical form,
/// takes no such number and refuses it.
pub const NUMBER_AS_WRITTEN: &str = "$atomos_json::number_as_written";

/// The text of a number written as [`NUMBER_AS_WRITTEN`] asks, held to
/// JSON's grammar of a number by the one reader.
fn number_text<T>(value: &T) -> Result<String, Error>
where
    T: ?Sized + Serialize,
{
    let refused =
        || <Error as ser::Error>::custom("a number as written is the text of one JSON number");
    let text = value
        .serialize(crate::value::MapKeySerializer)
        .map_err(|_| refused())?;
    if crate::de::is_number(&text) {
        Ok(text)
    } else {
        Err(refused())
    }
}

/// This trait abstracts away serializing the JSON control characters, which allows the user to
/// optionally pretty print the JSON output.
pub(crate) trait Formatter {
    /// Writes a `null` value to the specified writer.
    #[inline]
    fn write_null<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str("null")
    }

    /// Writes a `true` or `false` value to the specified writer.
    #[inline]
    fn write_bool<W>(&mut self, writer: &mut W, value: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(if value { "true" } else { "false" })
    }

    /// Writes a number as its text, a number by JSON's grammar, as
    /// [`NUMBER_AS_WRITTEN`] asks.
    #[inline]
    fn write_number_str<W>(&mut self, writer: &mut W, value: &str) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(value)
    }

    /// Writes an integer value like `-123` to the specified writer.
    #[inline]
    fn write_i8<W>(&mut self, writer: &mut W, value: i8) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `-123` to the specified writer.
    #[inline]
    fn write_i16<W>(&mut self, writer: &mut W, value: i16) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `-123` to the specified writer.
    #[inline]
    fn write_i32<W>(&mut self, writer: &mut W, value: i32) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `-123` to the specified writer.
    #[inline]
    fn write_i64<W>(&mut self, writer: &mut W, value: i64) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `-123` to the specified writer.
    #[inline]
    fn write_i128<W>(&mut self, writer: &mut W, value: i128) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `123` to the specified writer.
    #[inline]
    fn write_u8<W>(&mut self, writer: &mut W, value: u8) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `123` to the specified writer.
    #[inline]
    fn write_u16<W>(&mut self, writer: &mut W, value: u16) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `123` to the specified writer.
    #[inline]
    fn write_u32<W>(&mut self, writer: &mut W, value: u32) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `123` to the specified writer.
    #[inline]
    fn write_u64<W>(&mut self, writer: &mut W, value: u64) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes an integer value like `123` to the specified writer.
    #[inline]
    fn write_u128<W>(&mut self, writer: &mut W, value: u128) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = itoa::Buffer::new();
        let s = buffer.format(value);
        writer.write_str(s)
    }

    /// Writes a floating point value like `-31.26e+12` to the specified writer.
    ///
    /// # Special cases
    ///
    /// This function **does not** check for NaN or infinity. If the input
    /// number is not a finite float, the printed representation will be some
    /// correctly formatted but unspecified numerical value.
    ///
    /// Please check [`is_finite`] yourself before calling this function, or
    /// check [`is_nan`] and [`is_infinite`] and handle those cases yourself
    /// with a different `Formatter` method.
    ///
    /// [`is_finite`]: f32::is_finite
    /// [`is_nan`]: f32::is_nan
    /// [`is_infinite`]: f32::is_infinite
    #[inline]
    fn write_f32<W>(&mut self, writer: &mut W, value: f32) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = zmij::Buffer::new();
        let s = buffer.format_finite(value);
        writer.write_str(s)
    }

    /// Writes a floating point value like `-31.26e+12` to the specified writer.
    ///
    /// # Special cases
    ///
    /// This function **does not** check for NaN or infinity. If the input
    /// number is not a finite float, the printed representation will be some
    /// correctly formatted but unspecified numerical value.
    ///
    /// Please check [`is_finite`] yourself before calling this function, or
    /// check [`is_nan`] and [`is_infinite`] and handle those cases yourself
    /// with a different `Formatter` method.
    ///
    /// [`is_finite`]: f64::is_finite
    /// [`is_nan`]: f64::is_nan
    /// [`is_infinite`]: f64::is_infinite
    #[inline]
    fn write_f64<W>(&mut self, writer: &mut W, value: f64) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let mut buffer = zmij::Buffer::new();
        let s = buffer.format_finite(value);
        writer.write_str(s)
    }

    /// Called before each series of `write_string_fragment` and
    /// `write_char_escape`.  Writes a `"` to the specified writer.
    #[inline]
    fn begin_string<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str("\"")
    }

    /// Called after each series of `write_string_fragment` and
    /// `write_char_escape`.  Writes a `"` to the specified writer.
    #[inline]
    fn end_string<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str("\"")
    }

    /// Writes a string fragment that doesn't need any escaping to the
    /// specified writer.
    #[inline]
    fn write_string_fragment<W>(&mut self, writer: &mut W, fragment: &str) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(fragment)
    }

    /// Writes a character's escape, as the escape table gives its text.
    #[inline]
    fn write_char_escape<W>(&mut self, writer: &mut W, escape: &str) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(escape)
    }

    /// Writes the representation of a byte array. Formatters can choose whether
    /// to represent bytes as a JSON array of integers (the default), or some
    /// JSON string encoding like hex or base64.
    fn write_byte_array<W>(&mut self, writer: &mut W, value: &[u8]) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.begin_array(writer)?;
        let mut first = true;
        for byte in value {
            self.begin_array_value(writer, first)?;
            self.write_u8(writer, *byte)?;
            self.end_array_value(writer)?;
            first = false;
        }
        self.end_array(writer)
    }

    /// Called before every array.  Writes a `[` to the specified
    /// writer.
    #[inline]
    fn begin_array<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str("[")
    }

    /// Called after every array.  Writes a `]` to the specified
    /// writer.
    #[inline]
    fn end_array<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str("]")
    }

    /// Called before every array value.  Writes a `,` if needed to
    /// the specified writer.
    #[inline]
    fn begin_array_value<W>(&mut self, writer: &mut W, first: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        if first { Ok(()) } else { writer.write_str(",") }
    }

    /// Called after every array value.
    #[inline]
    fn end_array_value<W>(&mut self, _writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        Ok(())
    }

    /// Called before every object.  Writes a `{` to the specified
    /// writer.
    #[inline]
    fn begin_object<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str("{")
    }

    /// Called after every object.  Writes a `}` to the specified
    /// writer.
    #[inline]
    fn end_object<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str("}")
    }

    /// Called before every object key.
    #[inline]
    fn begin_object_key<W>(&mut self, writer: &mut W, first: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        if first { Ok(()) } else { writer.write_str(",") }
    }

    /// Called after every object key.  A `:` should be written to the
    /// specified writer by either this method or
    /// `begin_object_value`.
    #[inline]
    fn end_object_key<W>(&mut self, _writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        Ok(())
    }

    /// Called before every object value.  A `:` should be written to
    /// the specified writer by either this method or
    /// `end_object_key`.
    #[inline]
    fn begin_object_value<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(":")
    }

    /// Called after every object value.
    #[inline]
    fn end_object_value<W>(&mut self, _writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        Ok(())
    }
}

/// This structure compacts a JSON value with no extra whitespace.
#[derive(Debug, Clone, Default)]
pub(crate) struct CompactFormatter;

impl Formatter for CompactFormatter {}

/// This structure pretty prints a JSON value to make it human readable.
#[derive(Debug, Clone)]
pub(crate) struct PrettyFormatter<'a> {
    current_indent: usize,
    has_value: bool,
    indent: &'a str,
}

impl<'a> PrettyFormatter<'a> {
    /// Construct a pretty printer formatter that defaults to using two spaces for indentation.
    pub(crate) fn new() -> Self {
        PrettyFormatter::with_indent("  ")
    }

    /// Construct a pretty printer formatter that uses the `indent` string for indentation.
    pub(crate) fn with_indent(indent: &'a str) -> Self {
        PrettyFormatter {
            current_indent: 0,
            has_value: false,
            indent,
        }
    }
}

impl Formatter for PrettyFormatter<'_> {
    #[inline]
    fn begin_array<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.current_indent += 1;
        self.has_value = false;
        writer.write_str("[")
    }

    #[inline]
    fn end_array<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.current_indent -= 1;

        if self.has_value {
            writer.write_str("\n")?;
            indent(writer, self.current_indent, self.indent)?;
        }

        writer.write_str("]")
    }

    #[inline]
    fn begin_array_value<W>(&mut self, writer: &mut W, first: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(if first { "\n" } else { ",\n" })?;
        indent(writer, self.current_indent, self.indent)
    }

    #[inline]
    fn end_array_value<W>(&mut self, _writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.has_value = true;
        Ok(())
    }

    #[inline]
    fn begin_object<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.current_indent += 1;
        self.has_value = false;
        writer.write_str("{")
    }

    #[inline]
    fn end_object<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.current_indent -= 1;

        if self.has_value {
            writer.write_str("\n")?;
            indent(writer, self.current_indent, self.indent)?;
        }

        writer.write_str("}")
    }

    #[inline]
    fn begin_object_key<W>(&mut self, writer: &mut W, first: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(if first { "\n" } else { ",\n" })?;
        indent(writer, self.current_indent, self.indent)
    }

    #[inline]
    fn begin_object_value<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        writer.write_str(": ")
    }

    #[inline]
    fn end_object_value<W>(&mut self, _writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.has_value = true;
        Ok(())
    }
}

/// Appends `value` to `text` as a JSON string: quoted, the quotation mark
/// and the reverse solidus escaped, the five control characters that have a
/// short escape by it, every other one as `\u` and four lower-case
/// hexadecimal digits -- which is how ECMAScript's `JSON.stringify` writes a
/// string, and so RFC 8785's form too (its section 3.2.2.2).
pub(crate) fn quoted(text: &mut String, value: &str) {
    // A string never refuses text: only an I/O stream fails.
    let _ = format_escaped_str(text, &mut CompactFormatter, value);
}

fn format_escaped_str<W, F>(writer: &mut W, formatter: &mut F, value: &str) -> Result<(), io::Error>
where
    W: ?Sized + Output,
    F: ?Sized + Formatter,
{
    formatter.begin_string(writer)?;
    format_escaped_str_contents(writer, formatter, value)?;
    formatter.end_string(writer)
}

fn format_escaped_str_contents<W, F>(
    writer: &mut W,
    formatter: &mut F,
    value: &str,
) -> Result<(), io::Error>
where
    W: ?Sized + Output,
    F: ?Sized + Formatter,
{
    let bytes = value.as_bytes();
    let mut start = 0;
    while let Some(index) = next_escaped(bytes, start) {
        // Each byte escaped is ASCII, so `index` and `start` lie between
        // characters.
        if start < index {
            formatter.write_string_fragment(writer, &value[start..index])?;
        }
        // A run of escaped bytes is written byte by byte, the scan entered
        // again only after it, not for each byte (measurement 0444, the
        // escape-dense rows).
        start = index;
        while let Some(&byte) = bytes.get(start) {
            let escape = ESCAPE[usize::from(byte)];
            if escape == __ {
                break;
            }
            write_escape(writer, formatter, escape, byte)?;
            start += 1;
        }
    }
    if start < value.len() {
        formatter.write_string_fragment(writer, &value[start..])?;
    }
    Ok(())
}

/// The index of the first byte at or after `from` that a string escapes --
/// a quotation mark, a reverse solidus or a control character -- found
/// eight bytes at a time, as the slice reader's `skip_to_escape` finds the
/// end of a string (measurement 0444: a loop over every byte made writing a
/// string a quarter slower than `serde_json`'s).
#[inline]
fn next_escaped(bytes: &[u8], from: usize) -> Option<usize> {
    type Chunk = u64;

    const STEP: usize = size_of::<Chunk>();
    const ONE_BYTES: Chunk = Chunk::MAX / 255; // 0x0101...01

    let rest = bytes.get(from..)?;
    let (chunks, tail) = rest.as_chunks::<STEP>();
    for (number, chunk) in chunks.iter().enumerate() {
        // Mycroft's test for a zero byte, applied to the byte less 0x20 and
        // to the byte's difference from each of the two marks: a borrow
        // runs to the more significant bytes only, so the least significant
        // byte it marks is the first one escaped.
        let chars = Chunk::from_le_bytes(*chunk);
        let contains_control = chars.wrapping_sub(ONE_BYTES * 0x20) & !chars;
        let chars_quote = chars ^ (ONE_BYTES * Chunk::from(b'"'));
        let contains_quote = chars_quote.wrapping_sub(ONE_BYTES) & !chars_quote;
        let chars_solidus = chars ^ (ONE_BYTES * Chunk::from(b'\\'));
        let contains_solidus = chars_solidus.wrapping_sub(ONE_BYTES) & !chars_solidus;
        let masked = (contains_control | contains_quote | contains_solidus) & (ONE_BYTES << 7);
        if masked != 0 {
            return Some(from + number * STEP + masked.trailing_zeros() as usize / 8);
        }
    }
    let tail_start = from + chunks.len() * STEP;
    tail.iter()
        .position(|&byte| ESCAPE[usize::from(byte)] != __)
        .map(|at| tail_start + at)
}

/// Writes the escape the table gives `byte` as `escape`: a control
/// character without a short escape as the six bytes [`CONTROLS`] holds at
/// six times its value, any other as the two [`SHORT_ESCAPES`] holds at
/// twice its value -- each a slice of a length the compiler knows, chosen
/// by one branch. An escape's text taken from a table of texts of any
/// length was copied by a call of `memcpy` of its own, and writing a
/// string of quotation marks and reverse solidi cost 53 instructions a
/// character against `serde_json`'s 31; chosen by a branch for each kind,
/// it was mispredicted six times as often (measurement 0444, the profile
/// of 2026-12-28).
#[inline]
fn write_escape<W, F>(
    writer: &mut W,
    formatter: &mut F,
    escape: u8,
    byte: u8,
) -> Result<(), io::Error>
where
    W: ?Sized + Output,
    F: ?Sized + Formatter,
{
    if escape == UU {
        let at = usize::from(byte & 0x1F) * 6;
        formatter.write_char_escape(writer, &CONTROLS[at..at + 6])
    } else {
        let at = usize::from(byte) * 2;
        formatter.write_char_escape(writer, &SHORT_ESCAPES[at..at + 2])
    }
}

/// The escape of each control character, `\u` and four lower-case
/// hexadecimal digits, one after the other, in the order of the characters.
const CONTROLS: &str = concat!(
    "\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007",
    "\\u0008\\u0009\\u000a\\u000b\\u000c\\u000d\\u000e\\u000f",
    "\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017",
    "\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f",
);

/// The short escape of each byte that has one -- backspace, tab, line
/// feed, form feed, carriage return, quotation mark and reverse solidus --
/// a reverse solidus and its letter at twice the byte's value, from U+0000
/// to U+005C, sixteen bytes a line; two spaces at every other byte's place.
const SHORT_ESCAPES: &str = concat!(
    "                \\b\\t\\n  \\f\\r    ",
    "                                ",
    "    \\\"                          ",
    "                                ",
    "                                ",
    "                        \\\\",
);

const BB: u8 = b'b'; // \x08
const TT: u8 = b't'; // \x09
const NN: u8 = b'n'; // \x0A
const FF: u8 = b'f'; // \x0C
const RR: u8 = b'r'; // \x0D
const QU: u8 = b'"'; // \x22
const BS: u8 = b'\\'; // \x5C
const UU: u8 = b'u'; // \x00...\x1F except the ones above
const __: u8 = 0;

// Lookup table of escape sequences. A value of b'x' at index i means that byte
// i is escaped as "\x" in JSON. A value of 0 means that byte i is not escaped.
static ESCAPE: [u8; 256] = [
    //   1   2   3   4   5   6   7   8   9   A   B   C   D   E   F
    UU, UU, UU, UU, UU, UU, UU, UU, BB, TT, NN, UU, FF, RR, UU, UU, // 0
    UU, UU, UU, UU, UU, UU, UU, UU, UU, UU, UU, UU, UU, UU, UU, UU, // 1
    __, __, QU, __, __, __, __, __, __, __, __, __, __, __, __, __, // 2
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // 3
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // 4
    __, __, __, __, __, __, __, __, __, __, __, __, BS, __, __, __, // 5
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // 6
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // 7
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // 8
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // 9
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // A
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // B
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // C
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // D
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // E
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, // F
];

/// Where the serializer's text goes, a fragment at a time: every fragment is
/// text, so that what is written to a string needs no check that it is.
pub(crate) trait Output {
    /// Appends `text`.
    fn write_str(&mut self, text: &str) -> Result<(), io::Error>;
}

impl Output for String {
    #[inline]
    fn write_str(&mut self, text: &str) -> Result<(), io::Error> {
        self.push_str(text);
        Ok(())
    }
}

impl<O> Output for &mut O
where
    O: ?Sized + Output,
{
    #[inline]
    fn write_str(&mut self, text: &str) -> Result<(), io::Error> {
        (**self).write_str(text)
    }
}

/// An I/O stream as the serializer's output: each fragment's bytes.
pub(crate) struct Bytes<W>(pub(crate) W);

impl<W> Output for Bytes<W>
where
    W: io::Write,
{
    #[inline]
    fn write_str(&mut self, text: &str) -> Result<(), io::Error> {
        self.0.write_all(text.as_bytes())
    }
}

/// Serialize the given data structure as JSON into the I/O stream.
///
/// # Errors
///
/// Serialization can fail if `T`'s implementation of `Serialize` decides to
/// fail, if `T` contains a map with non-string keys, if it nests arrays and
/// objects 128 deep, which the reader refuses, or if the stream fails.
#[inline]
pub fn to_writer<W, T>(writer: W, value: &T) -> Result<(), Error>
where
    W: io::Write,
    T: ?Sized + Serialize,
{
    write(Bytes(writer), value)
}

/// Serialize the given data structure as pretty-printed JSON into the I/O
/// stream.
///
/// # Errors
///
/// Serialization can fail if `T`'s implementation of `Serialize` decides to
/// fail, if `T` contains a map with non-string keys, if it nests arrays and
/// objects 128 deep, which the reader refuses, or if the stream fails.
#[inline]
pub fn to_writer_pretty<W, T>(writer: W, value: &T) -> Result<(), Error>
where
    W: io::Write,
    T: ?Sized + Serialize,
{
    write_pretty(Bytes(writer), value)
}

/// Writes `value` as compact JSON to `output`.
pub(crate) fn write<O, T>(output: O, value: &T) -> Result<(), Error>
where
    O: Output,
    T: ?Sized + Serialize,
{
    value.serialize(&mut Serializer::new(output))
}

/// Writes `value` as pretty-printed JSON to `output`.
pub(crate) fn write_pretty<O, T>(output: O, value: &T) -> Result<(), Error>
where
    O: Output,
    T: ?Sized + Serialize,
{
    value.serialize(&mut Serializer::pretty(output))
}

/// Serialize the given data structure as a JSON byte vector.
///
/// # Errors
///
/// Serialization can fail if `T`'s implementation of `Serialize` decides to
/// fail, if `T` contains a map with non-string keys, or if it nests arrays
/// and objects 128 deep, which the reader refuses.
#[inline]
pub fn to_vec<T>(value: &T) -> Result<Vec<u8>, Error>
where
    T: ?Sized + Serialize,
{
    to_string(value).map(String::into_bytes)
}

/// Serialize the given data structure as a pretty-printed JSON byte vector.
///
/// # Errors
///
/// Serialization can fail if `T`'s implementation of `Serialize` decides to
/// fail, if `T` contains a map with non-string keys, or if it nests arrays
/// and objects 128 deep, which the reader refuses.
#[inline]
pub fn to_vec_pretty<T>(value: &T) -> Result<Vec<u8>, Error>
where
    T: ?Sized + Serialize,
{
    to_string_pretty(value).map(String::into_bytes)
}

/// Serialize the given data structure as a String of JSON.
///
/// # Errors
///
/// Serialization can fail if `T`'s implementation of `Serialize` decides to
/// fail, if `T` contains a map with non-string keys, or if it nests arrays
/// and objects 128 deep, which the reader refuses.
#[inline]
pub fn to_string<T>(value: &T) -> Result<String, Error>
where
    T: ?Sized + Serialize,
{
    let mut text = String::with_capacity(128);
    write(&mut text, value)?;
    Ok(text)
}

/// Serialize the given data structure as a pretty-printed String of JSON.
///
/// # Errors
///
/// Serialization can fail if `T`'s implementation of `Serialize` decides to
/// fail, if `T` contains a map with non-string keys, or if it nests arrays
/// and objects 128 deep, which the reader refuses.
#[inline]
pub fn to_string_pretty<T>(value: &T) -> Result<String, Error>
where
    T: ?Sized + Serialize,
{
    let mut text = String::with_capacity(128);
    write_pretty(&mut text, value)?;
    Ok(text)
}

fn indent<W>(wr: &mut W, n: usize, s: &str) -> Result<(), io::Error>
where
    W: ?Sized + Output,
{
    for _ in 0..n {
        wr.write_str(s)?;
    }

    Ok(())
}
