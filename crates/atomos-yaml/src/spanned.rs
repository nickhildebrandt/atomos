// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A value with where it is written, read by the deserializer as any field
//! is: `Spanned<String>` where a `String` would be.
//!
//! A [`Spanned`] asks its deserializer for a struct named
//! [`SPANNED_NAME`] of two fields: [`SPANNED_DEFINED`], the line, the column
//! and the byte offset as a tuple, then [`SPANNED_VALUE`]. atomos-yaml's
//! deserializer answers so; another deserializer that is to hand a
//! `Spanned` its place -- a test's walk of the schema -- answers the same.

use std::fmt;
use std::marker::PhantomData;

use atomos_text_location::Location;
use serde::de::{Deserialize, Deserializer, Error as _, IgnoredAny, MapAccess, Visitor};

/// The name the deserializer knows a [`Spanned`] by, which no type of a
/// file is called.
pub const SPANNED_NAME: &str = "$atomos_yaml::Spanned";
/// The first of its two fields: where the value is written.
pub const SPANNED_DEFINED: &str = "$defined";
/// The second: the value.
pub const SPANNED_VALUE: &str = "$value";

/// A value with where it is written: the place every refusal of it names
/// (CONTRIBUTING.md §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spanned<T> {
    /// The value.
    pub value: T,
    /// Where it is written: where its text begins, for a table its first
    /// key, for a list in a block its first `-`, for one in brackets the
    /// opening one, and for a null written as nothing the place after its
    /// `:` or `-`. [`Location::UNKNOWN`] for a value atomos made.
    pub defined: Location,
}

impl<T> Spanned<T> {
    /// `value`, written at `defined`.
    #[must_use]
    pub const fn new(value: T, defined: Location) -> Self {
        Self { value, defined }
    }

    /// The value made into another, at the same place.
    #[must_use]
    pub fn map<U>(self, change: impl FnOnce(T) -> U) -> Spanned<U> {
        Spanned {
            value: change(self.value),
            defined: self.defined,
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Spanned<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct(
            SPANNED_NAME,
            &[SPANNED_DEFINED, SPANNED_VALUE],
            SpannedVisitor(PhantomData),
        )
    }
}

impl<T: serde::Serialize> serde::Serialize for Spanned<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.serialize(serializer)
    }
}

/// What reads the two fields the deserializer hands a [`Spanned`].
struct SpannedVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for SpannedVisitor<T> {
    type Value = Spanned<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a value read by atomos-yaml, with where it is written")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (line, column, offset) = map
            .next_entry::<IgnoredAny, (u64, u64, usize)>()?
            .map(|(_, place)| place)
            .ok_or_else(|| A::Error::missing_field(SPANNED_DEFINED))?;
        let value = map
            .next_entry::<IgnoredAny, T>()?
            .map(|(_, value)| value)
            .ok_or_else(|| A::Error::missing_field(SPANNED_VALUE))?;
        Ok(Spanned {
            value,
            defined: Location::new(line, column, offset),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Location;
    use serde::Deserialize as _;
    use serde::de::value::{Error, MapDeserializer};

    use super::{SPANNED_DEFINED, SPANNED_VALUE, Spanned};

    #[test]
    fn a_spanned_value_is_its_value_and_its_place() {
        let spanned = Spanned::new(7_u8, Location::new(2, 3, 9));
        assert_eq!(spanned.value, 7);
        assert_eq!(spanned.defined.line(), 2);
        let mapped = spanned.map(|value| value.to_string());
        assert_eq!(mapped, Spanned::new("7".to_owned(), Location::new(2, 3, 9)));
    }

    #[test]
    fn a_spanned_value_is_written_as_its_value() {
        let written =
            atomos_json::to_string(&Spanned::new("x", Location::UNKNOWN)).expect("writes");
        assert_eq!(written, "\"x\"");
    }

    #[test]
    fn a_spanned_value_needs_both_of_its_fields() {
        let none = MapDeserializer::<_, Error>::new(std::iter::empty::<(&str, u8)>());
        let error = Spanned::<u8>::deserialize(none).expect_err("no place");
        assert_eq!(
            error.to_string(),
            format!("missing field `{SPANNED_DEFINED}`")
        );

        let place_alone = atomos_json::json!({ SPANNED_DEFINED: [1, 1, 0] });
        let error = Spanned::<u8>::deserialize(place_alone).expect_err("no value");
        assert_eq!(
            error.to_string(),
            format!("missing field `{SPANNED_VALUE}`")
        );
    }
}
