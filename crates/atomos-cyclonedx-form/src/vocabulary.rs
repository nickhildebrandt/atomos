// SPDX-License-Identifier: Apache-2.0

//! CycloneDX's closed enumerations as atomos writes and reads them: each
//! value by the one word its type's `word()` gives it, so that what is
//! written and what is read are one table. A word outside the table
//! refuses what holds it: a value read from a word atomos does not know
//! would be guessed.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserializer, Visitor};

/// A closed enumeration of CycloneDX's: every value, and the word each is
/// written with.
pub(crate) trait Vocabulary: Copy + 'static {
    /// Every value.
    const ALL: &'static [Self];
    /// What a value is, as a refusal names it: `a component's type`.
    const WHAT: &'static str;
    /// The word the value is written with.
    fn word(self) -> &'static str;
}

/// The value of `T` the word `deserializer` holds.
pub(crate) fn read<'de, D: Deserializer<'de>, T: Vocabulary>(
    deserializer: D,
) -> Result<T, D::Error> {
    deserializer.deserialize_str(Words(PhantomData))
}

/// The visitor of a word of `T`.
struct Words<T>(PhantomData<T>);

impl<T: Vocabulary> Visitor<'_> for Words<T> {
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "one of CycloneDX's words for {}", T::WHAT)
    }

    fn visit_str<E: de::Error>(self, word: &str) -> Result<T, E> {
        T::ALL
            .iter()
            .copied()
            .find(|value| value.word() == word)
            .ok_or_else(|| E::invalid_value(de::Unexpected::Str(word), &self))
    }
}

/// Each type named written and read by its `word()` and its `ALL`, as
/// `what` names it: the same three impls for each of CycloneDX's closed
/// enumerations.
macro_rules! by_word {
    ($($kind:ty: $what:literal),* $(,)?) => {
        $(
            impl crate::vocabulary::Vocabulary for $kind {
                const ALL: &'static [Self] = &<$kind>::ALL;
                const WHAT: &'static str = $what;

                fn word(self) -> &'static str {
                    <$kind>::word(self)
                }
            }

            impl serde::Serialize for $kind {
                fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                    serializer.serialize_str(self.word())
                }
            }

            impl<'de> serde::Deserialize<'de> for $kind {
                fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                    crate::vocabulary::read(deserializer)
                }
            }
        )*
    };
}

by_word! {
    crate::Kind: "a component's type",
    crate::Scope: "a component's scope",
    crate::Algorithm: "a hash's algorithm",
    crate::State: "an analysis's state",
    crate::Justification: "an analysis's justification",
    crate::Response: "an analysis's response",
    crate::Flow: "a direction of a service's data",
}
