// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a reader found where a type took something else, said by its kind
//! alone: the other half of what a refusal names besides its place
//! (CONTRIBUTING §6, rules C-REFUSALS-1 and C-SECRET-1).
//!
//! serde hands a refusing type's reader what it was given as an
//! [`Unexpected`], which holds the value itself -- the text, the number, the
//! bytes -- and whose own `Display` writes it out (`string "<the text>"`,
//! ``integer `300` ``). A refusal goes to terminals, logs, reports and, from
//! a server, to its peer, and what was read may be a secret written in the
//! wrong place, so every reader that implements serde's `de::Error` names
//! it by the [`ValueKind`] here instead: a closed set of kinds that carries
//! nothing of the value, so that no refusal built from it can say one.

use std::fmt;

use serde_core::de::Unexpected;

/// The kind of a value a type refused, in the terms of serde's data model,
/// and nothing of the value itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueKind {
    /// `true` or `false`.
    Boolean,
    /// A whole number, signed or not.
    Integer,
    /// A floating-point number.
    Float,
    /// Text: a string, or a single character.
    Text,
    /// A string of bytes.
    Bytes,
    /// Null: no value.
    Null,
    /// An optional value, present or not.
    Optional,
    /// A newtype struct.
    NewtypeStruct,
    /// A sequence: an array, a list.
    Sequence,
    /// A map: an object, a table.
    Map,
    /// An enum.
    Enum,
    /// A unit variant of an enum.
    UnitVariant,
    /// A newtype variant of an enum.
    NewtypeVariant,
    /// A tuple variant of an enum.
    TupleVariant,
    /// A struct variant of an enum.
    StructVariant,
    /// A kind serde names only by a description a type writes itself
    /// ([`Unexpected::Other`]), which may hold the value: said as no kind
    /// of its own.
    Other,
}

impl ValueKind {
    /// The kind of what serde says a type was handed.
    #[must_use]
    pub const fn of(found: &Unexpected<'_>) -> Self {
        match found {
            Unexpected::Bool(_) => Self::Boolean,
            Unexpected::Unsigned(_) | Unexpected::Signed(_) => Self::Integer,
            Unexpected::Float(_) => Self::Float,
            Unexpected::Char(_) | Unexpected::Str(_) => Self::Text,
            Unexpected::Bytes(_) => Self::Bytes,
            Unexpected::Unit => Self::Null,
            Unexpected::Option => Self::Optional,
            Unexpected::NewtypeStruct => Self::NewtypeStruct,
            Unexpected::Seq => Self::Sequence,
            Unexpected::Map => Self::Map,
            Unexpected::Enum => Self::Enum,
            Unexpected::UnitVariant => Self::UnitVariant,
            Unexpected::NewtypeVariant => Self::NewtypeVariant,
            Unexpected::TupleVariant => Self::TupleVariant,
            Unexpected::StructVariant => Self::StructVariant,
            Unexpected::Other(_) => Self::Other,
        }
    }

    /// The kind in the words a refusal says it with: "text", "an integer".
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Boolean => "a boolean",
            Self::Integer => "an integer",
            Self::Float => "a floating-point number",
            Self::Text => "text",
            Self::Bytes => "bytes",
            Self::Null => "null",
            Self::Optional => "an optional value",
            Self::NewtypeStruct => "a newtype struct",
            Self::Sequence => "a sequence",
            Self::Map => "a map",
            Self::Enum => "an enum",
            Self::UnitVariant => "a unit variant",
            Self::NewtypeVariant => "a newtype variant",
            Self::TupleVariant => "a tuple variant",
            Self::StructVariant => "a struct variant",
            Self::Other => "a value of another kind",
        }
    }
}

impl fmt::Display for ValueKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.words())
    }
}

#[cfg(test)]
mod tests {
    use serde_core::de::Unexpected;

    use super::ValueKind;

    /// Every kind serde's data model has, each named once, and none by the
    /// value it holds: the words are the same whatever the value.
    #[test]
    fn every_kind_is_said_by_its_kind_and_never_by_its_value() {
        let said = |found: Unexpected<'_>| ValueKind::of(&found).to_string();
        for (found, kind, words) in [
            (Unexpected::Bool(true), ValueKind::Boolean, "a boolean"),
            (Unexpected::Unsigned(300), ValueKind::Integer, "an integer"),
            (Unexpected::Signed(-7), ValueKind::Integer, "an integer"),
            (
                Unexpected::Float(2.5),
                ValueKind::Float,
                "a floating-point number",
            ),
            (Unexpected::Char('x'), ValueKind::Text, "text"),
            (Unexpected::Str("hunter2"), ValueKind::Text, "text"),
            (Unexpected::Bytes(b"hunter2"), ValueKind::Bytes, "bytes"),
            (Unexpected::Unit, ValueKind::Null, "null"),
            (Unexpected::Option, ValueKind::Optional, "an optional value"),
            (
                Unexpected::NewtypeStruct,
                ValueKind::NewtypeStruct,
                "a newtype struct",
            ),
            (Unexpected::Seq, ValueKind::Sequence, "a sequence"),
            (Unexpected::Map, ValueKind::Map, "a map"),
            (Unexpected::Enum, ValueKind::Enum, "an enum"),
            (
                Unexpected::UnitVariant,
                ValueKind::UnitVariant,
                "a unit variant",
            ),
            (
                Unexpected::NewtypeVariant,
                ValueKind::NewtypeVariant,
                "a newtype variant",
            ),
            (
                Unexpected::TupleVariant,
                ValueKind::TupleVariant,
                "a tuple variant",
            ),
            (
                Unexpected::StructVariant,
                ValueKind::StructVariant,
                "a struct variant",
            ),
            (
                Unexpected::Other("integer `5` as i128"),
                ValueKind::Other,
                "a value of another kind",
            ),
        ] {
            assert_eq!(ValueKind::of(&found), kind, "{found:?}");
            assert_eq!(said(found), words);
            assert_eq!(kind.words(), words);
        }
        assert_eq!(said(Unexpected::Str("a")), said(Unexpected::Str("b")));
        assert_eq!(said(Unexpected::Unsigned(0)), said(Unexpected::Signed(1)));
    }
}
