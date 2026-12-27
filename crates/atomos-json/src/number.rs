// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/number.rs` by Erick Tryzelaar and David
// Tolnay, under the MIT or Apache-2.0 licence; adopted and changed for
// atomos as roadmap M3.104 records.

//! A JSON number: a non-negative integer, a negative one, or a finite float.

use std::fmt::{self, Debug, Display};
use std::hash::{Hash, Hasher};

use serde::de::{self, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer, forward_to_deserialize_any};

use crate::de::ParserNumber;
use crate::error::Error;

/// Represents a JSON number, whether integer or floating point.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Number {
    n: N,
}

#[derive(Clone, Copy)]
enum N {
    PosInt(u64),
    /// Always less than zero.
    NegInt(i64),
    /// Always finite.
    Float(f64),
}

impl PartialEq for N {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (N::PosInt(a), N::PosInt(b)) => a == b,
            (N::NegInt(a), N::NegInt(b)) => a == b,
            (N::Float(a), N::Float(b)) => a == b,
            _ => false,
        }
    }
}

// Implementing Eq is fine since any float values are always finite.
impl Eq for N {}

impl Hash for N {
    fn hash<H: Hasher>(&self, h: &mut H) {
        match *self {
            N::PosInt(i) => i.hash(h),
            N::NegInt(i) => i.hash(h),
            N::Float(f) => {
                if f == 0.0f64 {
                    // There are 2 zero representations, +0 and -0, which
                    // compare equal but have different bits. We use the +0 hash
                    // for both so that hash(+0) == hash(-0).
                    0.0f64.to_bits().hash(h);
                } else {
                    f.to_bits().hash(h);
                }
            }
        }
    }
}

impl Number {
    /// Returns true if the `Number` is an integer between `i64::MIN` and
    /// `i64::MAX`.
    ///
    /// For any Number on which `is_i64` returns true, `as_i64` is guaranteed to
    /// return the integer value.
    #[must_use]
    pub fn is_i64(&self) -> bool {
        match self.n {
            N::PosInt(v) => i64::try_from(v).is_ok(),
            N::NegInt(_) => true,
            N::Float(_) => false,
        }
    }

    /// Returns true if the `Number` is an integer between zero and `u64::MAX`.
    ///
    /// For any Number on which `is_u64` returns true, `as_u64` is guaranteed to
    /// return the integer value.
    #[must_use]
    pub fn is_u64(&self) -> bool {
        match self.n {
            N::PosInt(_) => true,
            N::NegInt(_) | N::Float(_) => false,
        }
    }

    /// If the `Number` is an integer, represent it as i64 if possible. Returns
    /// None otherwise.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self.n {
            N::PosInt(n) => i64::try_from(n).ok(),
            N::NegInt(n) => Some(n),
            N::Float(_) => None,
        }
    }

    /// If the `Number` is an integer, represent it as u64 if possible. Returns
    /// None otherwise.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self.n {
            N::PosInt(n) => Some(n),
            N::NegInt(_) | N::Float(_) => None,
        }
    }

    /// Represents the number as f64 if possible. Returns None otherwise.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "an integer beyond 2^53 is given as the nearest f64, as JSON numbers are read"
    )]
    pub fn as_f64(&self) -> Option<f64> {
        match self.n {
            N::PosInt(n) => Some(n as f64),
            N::NegInt(n) => Some(n as f64),
            N::Float(n) => Some(n),
        }
    }

    /// Converts a finite `f64` to a `Number`. Infinite or NaN values are not JSON
    /// numbers.
    ///
    /// ```
    /// # use atomos_json::Number;
    /// #
    /// assert!(Number::from_f64(256.0).is_some());
    ///
    /// assert!(Number::from_f64(f64::NAN).is_none());
    /// ```
    #[must_use]
    pub fn from_f64(f: f64) -> Option<Number> {
        if f.is_finite() {
            let n = { N::Float(f) };
            Some(Number { n })
        } else {
            None
        }
    }

    /// The `Number` of `i`, where it lies within `i64::MIN..=u64::MAX`.
    #[must_use]
    pub(crate) fn from_i128(i: i128) -> Option<Number> {
        let n = {
            {
                if let Ok(u) = u64::try_from(i) {
                    N::PosInt(u)
                } else if let Ok(i) = i64::try_from(i) {
                    N::NegInt(i)
                } else {
                    return None;
                }
            }
        };
        Some(Number { n })
    }

    /// The `Number` of `i`, where it is at most `u64::MAX`.
    #[must_use]
    pub(crate) fn from_u128(i: u128) -> Option<Number> {
        let n = {
            {
                if let Ok(u) = u64::try_from(i) {
                    N::PosInt(u)
                } else {
                    return None;
                }
            }
        };
        Some(Number { n })
    }

    /// The number as the nearest `f32`; `None` where that is infinite.
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "a number is given as the nearest f32, an infinite one refused"
    )]
    pub(crate) fn as_f32(&self) -> Option<f32> {
        match self.n {
            N::PosInt(n) => Some(n as f32),
            N::NegInt(n) => Some(n as f32),
            N::Float(n) => Some(n as f32).filter(|float| float.is_finite()),
        }
    }

    /// The `Number` of a finite `f32`; `None` for an infinite one or NaN.
    pub(crate) fn from_f32(f: f32) -> Option<Number> {
        if f.is_finite() {
            let n = { N::Float(f64::from(f)) };
            Some(Number { n })
        } else {
            None
        }
    }
}

impl Display for Number {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        match self.n {
            N::PosInt(u) => formatter.write_str(itoa::Buffer::new().format(u)),
            N::NegInt(i) => formatter.write_str(itoa::Buffer::new().format(i)),
            N::Float(f) => formatter.write_str(zmij::Buffer::new().format_finite(f)),
        }
    }
}

impl Debug for Number {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "Number({self})")
    }
}

impl Serialize for Number {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.n {
            N::PosInt(u) => serializer.serialize_u64(u),
            N::NegInt(i) => serializer.serialize_i64(i),
            N::Float(f) => serializer.serialize_f64(f),
        }
    }
}

impl<'de> Deserialize<'de> for Number {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Number, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NumberVisitor;

        impl Visitor<'_> for NumberVisitor {
            type Value = Number;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a JSON number")
            }

            fn visit_i64<E>(self, value: i64) -> Result<Number, E> {
                Ok(value.into())
            }

            fn visit_i128<E>(self, value: i128) -> Result<Number, E>
            where
                E: de::Error,
            {
                Number::from_i128(value)
                    .ok_or_else(|| de::Error::custom("JSON number out of range"))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Number, E> {
                Ok(value.into())
            }

            fn visit_u128<E>(self, value: u128) -> Result<Number, E>
            where
                E: de::Error,
            {
                Number::from_u128(value)
                    .ok_or_else(|| de::Error::custom("JSON number out of range"))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Number, E>
            where
                E: de::Error,
            {
                Number::from_f64(value).ok_or_else(|| de::Error::custom("not a JSON number"))
            }
        }

        deserializer.deserialize_any(NumberVisitor)
    }
}

/// Hands a number to `visitor` as the integer or the float it holds.
fn visit<'de, V>(n: N, visitor: V) -> Result<V::Value, Error>
where
    V: Visitor<'de>,
{
    match n {
        N::PosInt(u) => visitor.visit_u64(u),
        N::NegInt(i) => visitor.visit_i64(i),
        N::Float(f) => visitor.visit_f64(f),
    }
}

impl<'de> Deserializer<'de> for Number {
    type Error = Error;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: Visitor<'de>,
    {
        visit(self.n, visitor)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

impl<'de> Deserializer<'de> for &Number {
    type Error = Error;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Error>
    where
        V: Visitor<'de>,
    {
        visit(self.n, visitor)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

impl From<ParserNumber> for Number {
    fn from(value: ParserNumber) -> Self {
        let n = match value {
            ParserNumber::F64(f) => N::Float(f),
            ParserNumber::U64(u) => N::PosInt(u),
            ParserNumber::I64(i) => N::NegInt(i),
        };
        Number { n }
    }
}

impl N {
    /// The representation of an integer: negative ones apart, as
    /// [`N::NegInt`] holds them.
    #[expect(
        clippy::cast_sign_loss,
        reason = "the value is non-negative on the branch that casts it"
    )]
    fn signed(value: i64) -> Self {
        if value < 0 {
            N::NegInt(value)
        } else {
            N::PosInt(value as u64)
        }
    }
}

impl From<u8> for Number {
    fn from(value: u8) -> Self {
        Number {
            n: N::PosInt(u64::from(value)),
        }
    }
}

impl From<u16> for Number {
    fn from(value: u16) -> Self {
        Number {
            n: N::PosInt(u64::from(value)),
        }
    }
}

impl From<u32> for Number {
    fn from(value: u32) -> Self {
        Number {
            n: N::PosInt(u64::from(value)),
        }
    }
}

impl From<u64> for Number {
    fn from(value: u64) -> Self {
        Number {
            n: N::PosInt(value),
        }
    }
}

impl From<usize> for Number {
    fn from(value: usize) -> Self {
        Number {
            n: N::PosInt(value as u64),
        }
    }
}

impl From<i8> for Number {
    fn from(value: i8) -> Self {
        Number {
            n: N::signed(i64::from(value)),
        }
    }
}

impl From<i16> for Number {
    fn from(value: i16) -> Self {
        Number {
            n: N::signed(i64::from(value)),
        }
    }
}

impl From<i32> for Number {
    fn from(value: i32) -> Self {
        Number {
            n: N::signed(i64::from(value)),
        }
    }
}

impl From<i64> for Number {
    fn from(value: i64) -> Self {
        Number {
            n: N::signed(value),
        }
    }
}

impl From<isize> for Number {
    fn from(value: isize) -> Self {
        Number {
            n: N::signed(value as i64),
        }
    }
}

impl Number {
    /// The number as serde's error says what it found.
    #[cold]
    pub(crate) fn unexpected(&self) -> Unexpected<'_> {
        match self.n {
            N::PosInt(u) => Unexpected::Unsigned(u),
            N::NegInt(i) => Unexpected::Signed(i),
            N::Float(f) => Unexpected::Float(f),
        }
    }
}
