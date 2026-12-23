// SPDX-License-Identifier: Apache-2.0

//! A CBOR data item as a value (RFC 8949 section 2): its integers, strings,
//! arrays, maps, tags, simple values and floating-point values.

use std::cmp::Ordering;
use std::num::TryFromIntError;

use crate::float::Float;
use crate::map::Map;

/// A CBOR data item's value. Two values are equal as RFC 8949 section 5.6.1
/// says two map keys are; the order is one of the crate's own, which
/// agrees with that equality and which a [`Map`] keeps its keys in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    /// An integer, major type 0 or 1.
    Integer(Integer),
    /// A byte string, major type 2.
    Bytes(Vec<u8>),
    /// A text string, major type 3: UTF-8.
    Text(String),
    /// An array, major type 4.
    Array(Vec<Value>),
    /// A map, major type 5.
    Map(Map),
    /// A tag's number and its content, major type 6.
    Tag(u64, Box<Value>),
    /// `false` or `true`, simple values 20 and 21.
    Bool(bool),
    /// `null`, simple value 22.
    Null,
    /// `undefined`, simple value 23.
    Undefined,
    /// A simple value with no meaning of RFC 8949's own.
    Simple(Simple),
    /// A floating-point value.
    Float(Float),
}

impl Value {
    /// The integer, if this is one.
    #[must_use]
    pub const fn as_integer(&self) -> Option<Integer> {
        match self {
            Self::Integer(integer) => Some(*integer),
            _ => None,
        }
    }

    /// The bytes, if this is a byte string.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The text, if this is a text string.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The items, if this is an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The map, if this is one.
    #[must_use]
    pub const fn as_map(&self) -> Option<&Map> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    /// `false` or `true`, if this is either.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }
}

impl From<Integer> for Value {
    fn from(integer: Integer) -> Self {
        Self::Integer(integer)
    }
}

impl From<u64> for Value {
    fn from(value: u64) -> Self {
        Self::Integer(Integer::from(value))
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Integer(Integer::from(value))
    }
}

impl From<&[u8]> for Value {
    fn from(bytes: &[u8]) -> Self {
        Self::Bytes(bytes.to_vec())
    }
}

impl From<Vec<u8>> for Value {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<Vec<Self>> for Value {
    fn from(items: Vec<Self>) -> Self {
        Self::Array(items)
    }
}

impl From<Map> for Value {
    fn from(map: Map) -> Self {
        Self::Map(map)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<Simple> for Value {
    fn from(simple: Simple) -> Self {
        Self::Simple(simple)
    }
}

impl From<Float> for Value {
    fn from(float: Float) -> Self {
        Self::Float(float)
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Self::Float(Float::new(value))
    }
}

/// An integer CBOR holds: from -2^64 to 2^64 - 1, as major type 0 holds
/// the non-negative ones and major type 1 the negative ones (RFC 8949
/// section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Integer {
    /// Whether it is negative: major type 1.
    negative: bool,
    /// The head's argument: the integer itself, or -1 minus it.
    argument: u64,
}

impl Integer {
    /// The least, -2^64.
    pub const MIN: Self = Self::negative(u64::MAX);

    /// The greatest, 2^64 - 1.
    pub const MAX: Self = Self::unsigned(u64::MAX);

    /// `value`, if CBOR holds it.
    #[must_use]
    pub fn new(value: i128) -> Option<Self> {
        if value < 0 {
            u64::try_from(-1 - value).ok().map(Self::negative)
        } else {
            u64::try_from(value).ok().map(Self::unsigned)
        }
    }

    /// The integer.
    #[must_use]
    pub fn value(self) -> i128 {
        if self.negative {
            -1 - i128::from(self.argument)
        } else {
            i128::from(self.argument)
        }
    }

    /// The integer of major type 0 whose argument is `argument`.
    pub(crate) const fn unsigned(argument: u64) -> Self {
        Self {
            negative: false,
            argument,
        }
    }

    /// The integer of major type 1 whose argument is `argument`: -1 minus
    /// it.
    pub(crate) const fn negative(argument: u64) -> Self {
        Self {
            negative: true,
            argument,
        }
    }

    /// The major type and the argument it is written with.
    pub(crate) const fn head(self) -> (u8, u64) {
        (if self.negative { 1 } else { 0 }, self.argument)
    }
}

impl PartialOrd for Integer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Integer {
    /// As numbers.
    fn cmp(&self, other: &Self) -> Ordering {
        self.value().cmp(&other.value())
    }
}

impl From<u64> for Integer {
    fn from(value: u64) -> Self {
        Self::unsigned(value)
    }
}

impl From<i64> for Integer {
    fn from(value: i64) -> Self {
        u64::try_from(value).map_or_else(
            // -1 - value is at most 2^63 - 1 for a negative value, and so
            // never negative.
            |_| Self::negative(value.unsigned_abs() - 1),
            Self::unsigned,
        )
    }
}

impl TryFrom<Integer> for u64 {
    type Error = TryFromIntError;

    fn try_from(integer: Integer) -> Result<Self, Self::Error> {
        Self::try_from(integer.value())
    }
}

impl TryFrom<Integer> for i64 {
    type Error = TryFromIntError;

    fn try_from(integer: Integer) -> Result<Self, Self::Error> {
        Self::try_from(integer.value())
    }
}

/// A simple value with no meaning of RFC 8949's own: 0 to 19, and 32 to
/// 255 (section 3.3). 20 to 23 are `false`, `true`, `null` and `undefined`,
/// each a [`Value`] of its own, and 24 to 31 are reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Simple(u8);

impl Simple {
    /// The simple value `value`, if it is one of those this type holds.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        match value {
            20..=31 => None,
            _ => Some(Self(value)),
        }
    }

    /// Its number.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::{Integer, Simple, Value};
    use crate::float::Float;
    use crate::map::Map;

    /// The integers CBOR holds are those from -2^64 to 2^64 - 1, each
    /// written with the major type and argument RFC 8949 section 3.1 gives
    /// it, and each kept whole.
    ///
    /// Verifies: REQ-CBOR-1. Technique: boundary. Oracle: specification.
    #[test]
    fn an_integer_is_held_from_minus_two_to_the_64_to_two_to_the_64_less_one() {
        let least = -(1i128 << 64);
        let greatest = (1i128 << 64) - 1;
        assert_eq!(Integer::new(least), Some(Integer::MIN));
        assert_eq!(Integer::new(greatest), Some(Integer::MAX));
        assert_eq!(Integer::new(least - 1), None);
        assert_eq!(Integer::new(greatest + 1), None);
        assert_eq!(Integer::MIN.value(), least);
        assert_eq!(Integer::MAX.value(), greatest);
        for (value, head) in [
            (0, (0, 0)),
            (23, (0, 23)),
            (-1, (1, 0)),
            (-24, (1, 23)),
            (-1000, (1, 999)),
        ] {
            let integer = Integer::new(value).expect("an integer CBOR holds");
            assert_eq!(integer.head(), head, "{value}");
            assert_eq!(integer.value(), value);
        }
        assert_eq!(Integer::from(i64::MIN).value(), i128::from(i64::MIN));
        assert_eq!(Integer::from(-1i64).head(), (1, 0));
        assert_eq!(Integer::from(7i64).head(), (0, 7));
        assert_eq!(Integer::from(u64::MAX), Integer::MAX);
        assert_eq!(u64::try_from(Integer::MAX), Ok(u64::MAX));
        assert!(u64::try_from(Integer::from(-1i64)).is_err());
        assert_eq!(i64::try_from(Integer::from(i64::MIN)), Ok(i64::MIN));
        assert!(i64::try_from(Integer::MAX).is_err());
    }

    /// Integers are ordered as numbers, the negative ones below the others.
    ///
    /// Verifies: REQ-CBOR-1. Technique: partition. Oracle: specification.
    #[test]
    fn integers_are_ordered_as_numbers() {
        let mut integers = [
            Integer::MAX,
            Integer::from(-2i64),
            Integer::MIN,
            Integer::from(0u64),
        ];
        integers.sort();
        let values: Vec<i128> = integers.iter().map(|integer| integer.value()).collect();
        assert_eq!(values, [-(1i128 << 64), -2, 0, (1i128 << 64) - 1]);
        assert_eq!(
            Integer::from(1u64).partial_cmp(&Integer::from(-1i64)),
            Some(std::cmp::Ordering::Greater)
        );
    }

    /// A simple value of this type is one of 0 to 19 or 32 to 255: those
    /// RFC 8949 gives a meaning of their own, 20 to 23, are values of their
    /// own, and 24 to 31 are reserved.
    ///
    /// Verifies: REQ-CBOR-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_simple_value_is_one_without_a_meaning_of_its_own() {
        for value in [0, 19, 32, 255] {
            assert_eq!(Simple::new(value).map(Simple::value), Some(value));
        }
        for value in [20, 23, 24, 31] {
            assert_eq!(Simple::new(value), None);
        }
    }

    /// Each kind of value converts into the value of its kind, and each
    /// accessor gives what its kind holds and nothing for another kind.
    ///
    /// Verifies: REQ-CBOR-1. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_converts_and_is_read_back_by_its_accessor() {
        let simple = Simple::new(16).expect("a simple value");
        let mut map = Map::new();
        map.insert(Value::from(1u64), Value::from("one"));
        assert_eq!(Value::from(5u64).as_integer(), Some(Integer::from(5u64)));
        assert_eq!(Value::from(-5i64).as_integer(), Some(Integer::from(-5i64)));
        assert_eq!(Value::from(Integer::MAX).as_integer(), Some(Integer::MAX));
        assert_eq!(Value::from(&b"ab"[..]).as_bytes(), Some(&b"ab"[..]));
        assert_eq!(Value::from(b"cd".to_vec()).as_bytes(), Some(&b"cd"[..]));
        assert_eq!(Value::from("ef").as_text(), Some("ef"));
        assert_eq!(Value::from(String::from("gh")).as_text(), Some("gh"));
        assert_eq!(
            Value::from(vec![Value::Null]).as_array(),
            Some(&[Value::Null][..])
        );
        assert_eq!(Value::from(map.clone()).as_map(), Some(&map));
        assert_eq!(Value::from(true).as_bool(), Some(true));
        assert_eq!(Value::from(simple), Value::Simple(simple));
        assert_eq!(Value::from(Float::new(1.5)), Value::Float(Float::new(1.5)));
        assert_eq!(Value::from(1.5), Value::Float(Float::new(1.5)));
        let other = Value::Undefined;
        assert_eq!(other.as_integer(), None);
        assert_eq!(other.as_bytes(), None);
        assert_eq!(other.as_text(), None);
        assert_eq!(other.as_array(), None);
        assert_eq!(other.as_map(), None);
        assert_eq!(other.as_bool(), None);
    }
}
