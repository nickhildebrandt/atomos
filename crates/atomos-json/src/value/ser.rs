// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `src/value/ser.rs`; changed for atomos, with the
//! canonical form's refusals.
//!
//! A [`Value`] written through serde: as the serialisation of itself, and as
//! what the serializer that makes a [`Value`] of any type produces.

use std::fmt::Display;
use std::result;
use std::string::{String, ToString};

use atomos_text_location::Location;
use serde::ser::{self, Impossible, Serialize};

use crate::de::NESTING;
use crate::error::{Error, ErrorCode, NonFinite, Step};
use crate::map::Map;
use crate::value::Value;

impl Serialize for Value {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> result::Result<S::Ok, S::Error>
    where
        S: ::serde::Serializer,
    {
        match self {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Number(n) => n.serialize(serializer),
            Value::String(s) => serializer.serialize_str(s),
            Value::Array(v) => v.serialize(serializer),
            Value::Object(m) => {
                use serde::ser::SerializeMap;

                let mut map = serializer.serialize_map(Some(m.len()))?;
                for (k, v) in m {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

/// Serializer whose output is a `Value`.
///
/// This is the serializer that backs [`atomos_json::to_value`][crate::to_value].
/// Unlike the crate's serializer of text, which goes from some serializable
/// value of type `T` to JSON text, this one goes from `T` to
/// `atomos_json::Value`.
#[derive(Clone, Copy)]
pub(crate) struct Serializer {
    /// Which values it refuses that a `Value` could hold otherwise.
    form: Form,
    /// The arrays and objects open around the value it makes.
    depth: u8,
}

/// What [`Serializer`] makes of what JSON's grammar has no text of, or
/// what canonical JSON holds once.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// [`json!`](crate::json)'s alone, as `serde_json` makes it: a NaN or an
    /// infinity `null`, and of a member a `Serialize` writes twice the last
    /// -- `json!` has no way to say an error but to end the program.
    Lenient,
    /// [`to_value`](crate::to_value)'s: a NaN or an infinity refused at its
    /// place, as the writer refuses it, which JSON has no text of (RFC 8259
    /// section 6) and whose `null` would read back as no number; of a member
    /// a `Serialize` writes twice the last.
    Value,
    /// Canonical JSON's: a NaN or an infinity refused, which it has no
    /// text of (RFC 8785 §3.2.2.3), and a member written twice refused,
    /// which it names once in its object (§3.1, by I-JSON's rule) -- so
    /// that the text written is the value the `Serialize` gave, and reads
    /// back as it.
    Canonical,
}

impl Serializer {
    /// A serializer of a value in no array or object, refusing what `form`
    /// refuses.
    pub(crate) fn new(form: Form) -> Self {
        Serializer { form, depth: 0 }
    }

    /// Whether an array or an object may be made here: refused where it
    /// is the 128th level, [`NESTING`], as the reader and the writer of
    /// text refuse it, so that what is made is written and read back, and
    /// no value nested deeper by code exhausts the stack that makes it; in
    /// canonical JSON where it is the 65th, past [`DEPTH`], as its reader
    /// refuses it.
    ///
    /// [`DEPTH`]: crate::canonical::DEPTH
    #[inline]
    fn may_open(self) -> Result<(), Error> {
        let levels = match self.form {
            Form::Lenient | Form::Value => usize::from(NESTING - 1),
            Form::Canonical => crate::canonical::DEPTH,
        };
        if usize::from(self.depth) >= levels {
            return Err(crate::ser::nested_too_deep());
        }
        Ok(())
    }

    /// The serializer of what an array or an object made here holds, one
    /// level deeper, where it may be made.
    #[inline]
    fn deeper(self) -> Result<Self, Error> {
        self.may_open()?;
        Ok(Serializer {
            depth: self.depth + 1,
            ..self
        })
    }

    /// `value` kept in `map` as its member `name`; refused where canonical
    /// JSON is written and `map` holds that member already.
    fn member(self, map: &mut Map<String, Value>, name: String, value: Value) -> Result<(), Error> {
        if self.form == Form::Canonical && map.contains_key(&name) {
            return Err(serde::ser::Error::custom(format_args!(
                "the member {name:?} is written twice in its object, which canonical JSON names \
                 once (RFC 8785 3.1)"
            )));
        }
        map.insert(name, value);
        Ok(())
    }

    /// The float written, or refused where it is not finite and the
    /// serializer refuses it.
    fn float(self, float: f64, value: Value) -> Result<Value, Error> {
        match (self.form, NonFinite::of(float)) {
            (Form::Canonical, Some(_)) => Err(serde::ser::Error::custom(format_args!(
                "{float} is no number JSON writes, so canonical JSON holds no text of it \
                 (RFC 8785 3.2.2.3)"
            ))),
            (Form::Value, Some(float)) => Err(Error::not_finite(float)),
            (_, _) => Ok(value),
        }
    }
}

impl serde::Serializer for Serializer {
    type Ok = Value;
    type Error = Error;

    type SerializeSeq = SerializeVec;
    type SerializeTuple = SerializeVec;
    type SerializeTupleStruct = SerializeVec;
    type SerializeTupleVariant = SerializeTupleVariant;
    type SerializeMap = SerializeMap;
    type SerializeStruct = SerializeMap;
    type SerializeStructVariant = SerializeStructVariant;

    #[inline]
    fn serialize_bool(self, value: bool) -> Result<Value, Error> {
        Ok(Value::Bool(value))
    }

    #[inline]
    fn serialize_i8(self, value: i8) -> Result<Value, Error> {
        self.serialize_i64(i64::from(value))
    }

    #[inline]
    fn serialize_i16(self, value: i16) -> Result<Value, Error> {
        self.serialize_i64(i64::from(value))
    }

    #[inline]
    fn serialize_i32(self, value: i32) -> Result<Value, Error> {
        self.serialize_i64(i64::from(value))
    }

    fn serialize_i64(self, value: i64) -> Result<Value, Error> {
        Ok(Value::Number(value.into()))
    }

    fn serialize_i128(self, value: i128) -> Result<Value, Error> {
        {
            if let Ok(value) = u64::try_from(value) {
                Ok(Value::Number(value.into()))
            } else if let Ok(value) = i64::try_from(value) {
                Ok(Value::Number(value.into()))
            } else {
                Err(Error::syntax(
                    ErrorCode::NumberOutOfRange,
                    Location::UNKNOWN,
                ))
            }
        }
    }

    #[inline]
    fn serialize_u8(self, value: u8) -> Result<Value, Error> {
        self.serialize_u64(u64::from(value))
    }

    #[inline]
    fn serialize_u16(self, value: u16) -> Result<Value, Error> {
        self.serialize_u64(u64::from(value))
    }

    #[inline]
    fn serialize_u32(self, value: u32) -> Result<Value, Error> {
        self.serialize_u64(u64::from(value))
    }

    #[inline]
    fn serialize_u64(self, value: u64) -> Result<Value, Error> {
        Ok(Value::Number(value.into()))
    }

    fn serialize_u128(self, value: u128) -> Result<Value, Error> {
        {
            if let Ok(value) = u64::try_from(value) {
                Ok(Value::Number(value.into()))
            } else {
                Err(Error::syntax(
                    ErrorCode::NumberOutOfRange,
                    Location::UNKNOWN,
                ))
            }
        }
    }

    #[inline]
    fn serialize_f32(self, float: f32) -> Result<Value, Error> {
        self.float(f64::from(float), Value::from(float))
    }

    #[inline]
    fn serialize_f64(self, float: f64) -> Result<Value, Error> {
        self.float(float, Value::from(float))
    }

    #[inline]
    fn serialize_char(self, value: char) -> Result<Value, Error> {
        let mut s = String::new();
        s.push(value);
        Ok(Value::String(s))
    }

    #[inline]
    fn serialize_str(self, value: &str) -> Result<Value, Error> {
        Ok(Value::String(value.to_owned()))
    }

    fn serialize_bytes(self, value: &[u8]) -> Result<Value, Error> {
        // An array of integers, a level as every array is.
        self.may_open()?;
        let vec = value.iter().map(|&b| Value::Number(b.into())).collect();
        Ok(Value::Array(vec))
    }

    #[inline]
    fn serialize_unit(self) -> Result<Value, Error> {
        Ok(Value::Null)
    }

    #[inline]
    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, Error> {
        self.serialize_unit()
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Value, Error> {
        self.serialize_str(variant)
    }

    /// A newtype as the value it wraps; a number as written
    /// ([`NUMBER_AS_WRITTEN`](crate::NUMBER_AS_WRITTEN)) is refused, as a
    /// value holds no number but one of 64 bits or a double, and turning it
    /// into another would change it unasked.
    #[inline]
    fn serialize_newtype_struct<T>(self, name: &'static str, value: &T) -> Result<Value, Error>
    where
        T: ?Sized + Serialize,
    {
        if name == crate::NUMBER_AS_WRITTEN {
            return Err(<Error as serde::ser::Error>::custom(
                "a number as written has no place in a value: write it as text",
            ));
        }
        value.serialize(self)
    }

    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Value, Error>
    where
        T: ?Sized + Serialize,
    {
        let mut values = Map::new();
        let value = value
            .serialize(self.deeper()?)
            .map_err(|error| error.within(Step::Field(variant)))?;
        values.insert(String::from(variant), value);
        Ok(Value::Object(values))
    }

    #[inline]
    fn serialize_none(self) -> Result<Value, Error> {
        self.serialize_unit()
    }

    #[inline]
    fn serialize_some<T>(self, value: &T) -> Result<Value, Error>
    where
        T: ?Sized + Serialize,
    {
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        Ok(SerializeVec {
            serializer: self.deeper()?,
            vec: Vec::with_capacity(len.unwrap_or(0)),
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        // An object of the variant's name, and in it an array.
        Ok(SerializeTupleVariant {
            serializer: self.deeper()?.deeper()?,
            name: variant,
            vec: Vec::with_capacity(len),
        })
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Error> {
        Ok(SerializeMap::Map {
            serializer: self.deeper()?,
            map: Map::with_capacity(len.unwrap_or(0)),
            next_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Error> {
        self.serialize_map(Some(len))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        // An object of the variant's name, and in it an object.
        Ok(SerializeStructVariant {
            serializer: self.deeper()?.deeper()?,
            name: variant,
            map: Map::new(),
        })
    }

    fn collect_str<T>(self, value: &T) -> Result<Value, Error>
    where
        T: ?Sized + Display,
    {
        Ok(Value::String(value.to_string()))
    }
}

/// An array being serialised into a `Value`.
pub(crate) struct SerializeVec {
    serializer: Serializer,
    vec: Vec<Value>,
}

/// A tuple variant being serialised into a `Value`: an object of its name and its array.
pub(crate) struct SerializeTupleVariant {
    serializer: Serializer,
    name: &'static str,
    vec: Vec<Value>,
}

/// A map or struct being serialised into a `Value`.
pub(crate) enum SerializeMap {
    Map {
        serializer: Serializer,
        map: Map<String, Value>,
        next_key: Option<String>,
    },
}

/// A struct variant being serialised into a `Value`: an object of its name and its fields.
pub(crate) struct SerializeStructVariant {
    serializer: Serializer,
    name: &'static str,
    map: Map<String, Value>,
}

impl serde::ser::SerializeSeq for SerializeVec {
    type Ok = Value;
    type Error = Error;

    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        let element = value
            .serialize(self.serializer)
            .map_err(|error| error.within(Step::Element(self.vec.len())))?;
        self.vec.push(element);
        Ok(())
    }

    fn end(self) -> Result<Value, Error> {
        Ok(Value::Array(self.vec))
    }
}

impl serde::ser::SerializeTuple for SerializeVec {
    type Ok = Value;
    type Error = Error;

    fn serialize_element<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        serde::ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, Error> {
        serde::ser::SerializeSeq::end(self)
    }
}

impl serde::ser::SerializeTupleStruct for SerializeVec {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        serde::ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, Error> {
        serde::ser::SerializeSeq::end(self)
    }
}

impl serde::ser::SerializeTupleVariant for SerializeTupleVariant {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        let element = value.serialize(self.serializer).map_err(|error| {
            error
                .within(Step::Element(self.vec.len()))
                .within(Step::Field(self.name))
        })?;
        self.vec.push(element);
        Ok(())
    }

    fn end(self) -> Result<Value, Error> {
        let mut object = Map::new();

        object.insert(String::from(self.name), Value::Array(self.vec));

        Ok(Value::Object(object))
    }
}

impl serde::ser::SerializeMap for SerializeMap {
    type Ok = Value;
    type Error = Error;

    fn serialize_key<T>(&mut self, key: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        match self {
            SerializeMap::Map { next_key, .. } => {
                *next_key = Some(key.serialize(MapKeySerializer)?);
                Ok(())
            }
        }
    }

    fn serialize_value<T>(&mut self, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        match self {
            SerializeMap::Map {
                serializer,
                map,
                next_key,
            } => {
                // A value before its key is a fault of the `Serialize`
                // implementation that calls, said as its error.
                let Some(key) = next_key.take() else {
                    return Err(ser::Error::custom(
                        "serialize_value called before serialize_key",
                    ));
                };
                let value = value
                    .serialize(*serializer)
                    .map_err(|error| error.within(Step::Member))?;
                serializer.member(map, key, value)
            }
        }
    }

    fn end(self) -> Result<Value, Error> {
        match self {
            SerializeMap::Map { map, .. } => Ok(Value::Object(map)),
        }
    }
}

/// A map's key as its text, and the text of a number written as
/// [`NUMBER_AS_WRITTEN`](crate::NUMBER_AS_WRITTEN) asks.
pub(crate) struct MapKeySerializer;

fn key_must_be_a_string() -> Error {
    Error::syntax(ErrorCode::KeyMustBeAString, Location::UNKNOWN)
}

fn float_key_must_be_finite() -> Error {
    Error::syntax(ErrorCode::FloatKeyMustBeFinite, Location::UNKNOWN)
}

impl serde::Serializer for MapKeySerializer {
    type Ok = String;
    type Error = Error;

    type SerializeSeq = Impossible<String, Error>;
    type SerializeTuple = Impossible<String, Error>;
    type SerializeTupleStruct = Impossible<String, Error>;
    type SerializeTupleVariant = Impossible<String, Error>;
    type SerializeMap = Impossible<String, Error>;
    type SerializeStruct = Impossible<String, Error>;
    type SerializeStructVariant = Impossible<String, Error>;

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<String, Error> {
        Ok(variant.to_owned())
    }

    #[inline]
    fn serialize_newtype_struct<T>(self, _name: &'static str, value: &T) -> Result<String, Error>
    where
        T: ?Sized + Serialize,
    {
        value.serialize(self)
    }

    fn serialize_bool(self, value: bool) -> Result<String, Error> {
        Ok(if value { "true" } else { "false" }.to_owned())
    }

    fn serialize_i8(self, value: i8) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_i16(self, value: i16) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_i32(self, value: i32) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_i64(self, value: i64) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_i128(self, value: i128) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_u8(self, value: u8) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_u16(self, value: u16) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_u32(self, value: u32) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_u64(self, value: u64) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_u128(self, value: u128) -> Result<String, Error> {
        Ok(itoa::Buffer::new().format(value).to_owned())
    }

    fn serialize_f32(self, value: f32) -> Result<String, Error> {
        if value.is_finite() {
            Ok(zmij::Buffer::new().format_finite(value).to_owned())
        } else {
            Err(float_key_must_be_finite())
        }
    }

    fn serialize_f64(self, value: f64) -> Result<String, Error> {
        if value.is_finite() {
            Ok(zmij::Buffer::new().format_finite(value).to_owned())
        } else {
            Err(float_key_must_be_finite())
        }
    }

    #[inline]
    fn serialize_char(self, value: char) -> Result<String, Error> {
        Ok({
            let mut s = String::new();
            s.push(value);
            s
        })
    }

    #[inline]
    fn serialize_str(self, value: &str) -> Result<String, Error> {
        Ok(value.to_owned())
    }

    fn serialize_bytes(self, _value: &[u8]) -> Result<String, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_unit(self) -> Result<String, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<String, Error> {
        Err(key_must_be_a_string())
    }

    fn serialize_newtype_variant<T>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, Error>
    where
        T: ?Sized + Serialize,
    {
        Err(key_must_be_a_string())
    }

    fn serialize_none(self) -> Result<String, Error> {
        Err(key_must_be_a_string())
    }

    /// A key that is present, the key it holds: made as the writer of
    /// text writes it, so that a map whose keys are `Some` makes the value
    /// whose text `to_string` writes, and has the canonical text of that
    /// value. See `serde_json` pull request 1408.
    fn serialize_some<T>(self, value: &T) -> Result<String, Error>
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

    fn collect_str<T>(self, value: &T) -> Result<String, Error>
    where
        T: ?Sized + Display,
    {
        Ok(value.to_string())
    }
}

impl serde::ser::SerializeStruct for SerializeMap {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        match self {
            SerializeMap::Map {
                serializer, map, ..
            } => {
                let value = value
                    .serialize(*serializer)
                    .map_err(|error| error.within(Step::Field(key)))?;
                serializer.member(map, String::from(key), value)
            }
        }
    }

    fn end(self) -> Result<Value, Error> {
        match self {
            SerializeMap::Map { .. } => serde::ser::SerializeMap::end(self),
        }
    }
}

impl serde::ser::SerializeStructVariant for SerializeStructVariant {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T>(&mut self, key: &'static str, value: &T) -> Result<(), Error>
    where
        T: ?Sized + Serialize,
    {
        let value = value.serialize(self.serializer).map_err(|error| {
            error
                .within(Step::Field(key))
                .within(Step::Field(self.name))
        })?;
        self.serializer
            .member(&mut self.map, String::from(key), value)
    }

    fn end(self) -> Result<Value, Error> {
        let mut object = Map::new();

        object.insert(String::from(self.name), Value::Object(self.map));

        Ok(Value::Object(object))
    }
}
