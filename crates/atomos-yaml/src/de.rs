// SPDX-License-Identifier: Apache-2.0

//! A type read from a text's nodes through serde, the type saying what each
//! value is.
//!
//! The field's type decides: a field of text takes any scalar as the text
//! it is written as, `on` and `2026.12` alike; a truth value is `true` or
//! `false` written plain; a number is decimal digits written plain. What a
//! field refuses is refused at the value, naming what the field takes and
//! what was found -- by its kind, never by its text, which may be anything
//! a person typed. Where a type has no say -- an untyped value, an untagged
//! choice -- a plain scalar is what [`crate::resolution`] makes of it.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::str::FromStr;

use atomos_text_location::{Lines, Location, ValueKind};
use serde::de::value::SeqDeserializer;
use serde::de::{
    self, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess,
    Visitor,
};

use crate::elsewhere::elsewhere;
use crate::error::{Error, Expected, Found, Kind, LONGEST_NAMED_WORD, Shape as Seen, Trap};
use crate::events::Style;
use crate::resolution::{Resolution, is_number_elsewhere, is_truth_elsewhere, resolution};
use crate::spanned;
use crate::tree::{Node, Shape};

/// One reading of a text's nodes as a type: the nodes it passes over, each
/// a refused one's ([`crate::document::Document::read_every`]), and the
/// table, if any, whose own refusal follows from one passed over.
#[derive(Debug, Default)]
pub(crate) struct Run {
    /// The nodes passed over, by their address in the tree: a table's entry
    /// by its key, a list's item by itself.
    pub(crate) passed: BTreeSet<usize>,
    /// The table whose own refusal -- a field it misses, its own check --
    /// came where an entry of it was passed over: the same mistake again,
    /// never said twice.
    pub(crate) follows: Cell<Option<usize>>,
    /// The table whose own refusal came where an entry of it was passed
    /// over, and is a mistake of its own all the same: a field missing that
    /// no key passed over is near.
    pub(crate) own: Cell<Option<usize>>,
}

/// A node's address in the tree: what a [`Run`] knows it by.
pub(crate) fn address(node: &Node<'_>) -> usize {
    std::ptr::from_ref(node).addr()
}

/// A node, read as the type asks.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'n, 'a> {
    pub(crate) node: &'n Node<'a>,
    pub(crate) lines: &'n Lines<'a>,
    pub(crate) run: &'n Run,
}

impl<'n, 'a> Reader<'n, 'a> {
    /// Another node of the same text.
    const fn of(&self, node: &'n Node<'a>) -> Self {
        Self {
            node,
            lines: self.lines,
            run: self.run,
        }
    }

    /// Whether this reading passes `node` over.
    fn passes(&self, node: &Node<'_>) -> bool {
        self.run.passed.contains(&address(node))
    }

    /// Where the node begins.
    fn location(&self) -> Location {
        self.lines.location(self.node.at)
    }

    /// The refusal of `kind` at the node.
    fn refuse(&self, kind: Kind) -> Error {
        Error::new(self.location(), kind)
    }

    /// `result`, a refusal of it placed at the node where it has no place.
    fn placed<T>(&self, result: Result<T, Error>) -> Result<T, Error> {
        result.map_err(|error| error.placed(self.location()))
    }

    /// The node's text and how it is written, where it is a scalar.
    fn scalar(&self) -> Option<(&'n Cow<'a, str>, Style)> {
        self.node.scalar()
    }

    /// The node's text, where it is a plain scalar.
    fn plain(&self) -> Option<&'n str> {
        match self.scalar() {
            Some((text, Style::Plain)) => Some(text),
            _ => None,
        }
    }

    /// Whether the node is a null: a plain scalar YAML resolves as one.
    fn is_null(&self) -> bool {
        self.plain()
            .is_some_and(|text| resolution(text) == Resolution::Null)
    }

    /// The kind of value the node is, as a refusal names it in place of
    /// the value: a plain scalar by what YAML resolves it as, any other
    /// scalar as text.
    pub(crate) fn kind(&self) -> ValueKind {
        match &self.node.shape {
            Shape::Mapping(_) => ValueKind::Map,
            Shape::Sequence(_) => ValueKind::Sequence,
            Shape::Scalar(text, Style::Plain) => match resolution(text) {
                Resolution::Null => ValueKind::Null,
                Resolution::Boolean(_) => ValueKind::Boolean,
                Resolution::Integer => ValueKind::Integer,
                Resolution::Float => ValueKind::Float,
                Resolution::Text => ValueKind::Text,
            },
            Shape::Scalar(..) => ValueKind::Text,
        }
    }

    /// The refusal of the node where the field takes `expected`.
    fn mismatch(&self, expected: Expected) -> Error {
        if self.is_null() {
            return self.refuse(Kind::NoValue);
        }
        let found = match (&self.node.shape, &expected) {
            (Shape::Mapping(_), _) => Found::Shaped(Seen::Mapping),
            (Shape::Sequence(_), _) => Found::Shaped(Seen::Sequence),
            (Shape::Scalar(text, Style::Plain), _) => found_plain(text, &expected),
            // Text put in as data was never in quotes, whatever it says: it
            // is text, and the advice to write it without them is no answer.
            (Shape::Scalar(..), _) if self.node.data => Found::Shaped(Seen::Text),
            (Shape::Scalar(text, _), Expected::Boolean) if is_truth(text) => {
                Found::Shaped(Seen::Quoted)
            }
            (Shape::Scalar(text, _), Expected::Integer { .. } | Expected::Number)
                if is_number(text) =>
            {
                Found::Shaped(Seen::Quoted)
            }
            (Shape::Scalar(..), _) => Found::Shaped(Seen::Text),
        };
        self.refuse(Kind::Mismatch { expected, found })
    }

    /// The node's text read as an integer of type `T`, which takes from
    /// `least` to `most`.
    fn integer<T: FromStr>(&self, least: i128, most: u128) -> Result<T, Error> {
        let expected = Expected::Integer { least, most };
        // `-0` is nought, which an unsigned type holds and reads only without
        // the sign.
        let unsigned = |text| if text == "-0" { "0" } else { text };
        match self.plain().map(unsigned) {
            Some(text) if resolution(text) == Resolution::Integer => text.parse().map_err(|_| {
                self.refuse(Kind::Mismatch {
                    expected,
                    found: Found::Shaped(Seen::OutOfRange),
                })
            }),
            _ => Err(self.mismatch(expected)),
        }
    }

    /// The integer `text` handed to `visitor` in the narrowest of the types
    /// serde knows that holds it, where no type says which.
    fn any_integer<V: Visitor<'a>>(&self, text: &str, visitor: V) -> Result<V::Value, Error> {
        if let Ok(number) = text.parse::<u64>() {
            visitor.visit_u64(number)
        } else if let Ok(number) = text.parse::<i64>() {
            visitor.visit_i64(number)
        } else if let Ok(number) = text.parse::<u128>() {
            visitor.visit_u128(number)
        } else {
            let number: i128 = self.integer(i128::MIN, u128::MAX)?;
            visitor.visit_i128(number)
        }
    }

    /// The node's text read as a number of type `T`: refused past the
    /// largest the type holds, where it would read as infinity, and a
    /// number other than zero nearer zero than the least the type holds
    /// other than zero, where it would read as zero -- neither is the
    /// number written (REQ-NUM-3's rule, REQ-FORMAT-312).
    fn float<T: Float>(&self) -> Result<T, Error> {
        match self.plain() {
            Some(text) if matches!(resolution(text), Resolution::Integer | Resolution::Float) => {
                let refused = |seen| {
                    self.refuse(Kind::Mismatch {
                        expected: Expected::Number,
                        found: Found::Shaped(seen),
                    })
                };
                match text.parse::<T>().ok().filter(T::is_finite) {
                    None => Err(refused(Seen::OutOfRange)),
                    Some(number) if number.is_zero() && writes_other_than_zero(text) => {
                        Err(refused(Seen::NearerZero))
                    }
                    Some(number) => Ok(number),
                }
            }
            _ => Err(self.mismatch(Expected::Number)),
        }
    }

    /// The node's text handed to `visitor`: borrowed from the text where it
    /// is written there as it is.
    fn text<V: Visitor<'a>>(&self, visitor: V) -> Result<V::Value, Error> {
        match self.scalar() {
            Some((Cow::Borrowed(text), _)) => visitor.visit_borrowed_str(text),
            Some((Cow::Owned(text), _)) => visitor.visit_str(text),
            None => Err(self.mismatch(Expected::Scalar)),
        }
    }

    /// The node read as a list.
    fn sequence<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        let items: &'n [Node<'a>] = match &self.node.shape {
            Shape::Sequence(items) => items,
            Shape::Scalar(..) if self.is_null() => &[],
            Shape::Scalar(..) | Shape::Mapping(_) => return Err(self.mismatch(Expected::Sequence)),
        };
        let mut access = Items {
            reader: self,
            items: items.iter(),
        };
        let value = self.placed(visitor.visit_seq(&mut access))?;
        let left = access.items.len();
        if left > 0 {
            return Err(self.refuse(Kind::Length {
                length: items.len(),
                expected: format!("a list of {}", items.len() - left),
            }));
        }
        Ok(value)
    }

    /// The node read as a table.
    fn mapping<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        let entries: &'n [(Node<'a>, Node<'a>)] = match &self.node.shape {
            Shape::Mapping(entries) => entries,
            Shape::Scalar(..) if self.is_null() => &[],
            Shape::Scalar(..) | Shape::Sequence(_) => return Err(self.mismatch(Expected::Mapping)),
        };
        let read = visitor.visit_map(Entries {
            reader: self,
            left: entries.iter(),
            value: None,
        });
        if let Err(refused) = &read
            && !refused.location().is_known()
        {
            let said = if self.follows(entries, refused.kind()) {
                &self.run.follows
            } else {
                &self.run.own
            };
            said.set(Some(address(self.node)));
        }
        self.placed(read)
    }

    /// Whether the table's own refusal `kind`, said of no place in it,
    /// follows from an entry of `entries` passed over: a field missing whose
    /// name a key passed over is near -- the key mistyped, or its value
    /// refused -- or any other refusal of a table with an entry passed over.
    /// A field missing that no key passed over is near is a mistake of its
    /// own.
    fn follows(&self, entries: &[(Node<'a>, Node<'a>)], kind: &Kind) -> bool {
        let mut passed = entries
            .iter()
            .filter(|(key, _)| self.passes(key))
            .filter_map(|(key, _)| key.scalar().map(|(text, _)| text.as_ref()));
        match kind {
            Kind::MissingField(field) => !crate::near::nearest(field, passed).is_empty(),
            _ => passed.next().is_some(),
        }
    }
}

/// What a plain scalar that the field refuses was, as the refusal says it.
fn found_plain(text: &str, expected: &Expected) -> Found {
    let numeric = matches!(expected, Expected::Integer { .. } | Expected::Number);
    match resolution(text) {
        Resolution::Boolean(_) => Found::Shaped(Seen::Boolean),
        Resolution::Integer | Resolution::Float => Found::Shaped(Seen::Number),
        _ if *expected == Expected::Boolean && is_truth_elsewhere(text) => {
            Found::Word(Trap::Truth(text.to_owned()))
        }
        _ if numeric && text.len() <= LONGEST_NAMED_WORD && is_number_elsewhere(text) => {
            Found::Word(Trap::Number {
                word: text.to_owned(),
                whole: matches!(expected, Expected::Integer { .. }),
            })
        }
        _ => Found::Shaped(Seen::Text),
    }
}

/// Whether quoted text says what a truth value would, written plain.
fn is_truth(text: &str) -> bool {
    matches!(resolution(text), Resolution::Boolean(_))
}

/// Whether quoted text says what a number would, written plain.
fn is_number(text: &str) -> bool {
    matches!(resolution(text), Resolution::Integer | Resolution::Float)
}

/// A type of number with a fraction: read from text, and finite or not.
trait Float: FromStr {
    /// Whether the number is neither infinite nor not a number.
    fn is_finite(&self) -> bool;

    /// Whether the number is zero of either sign.
    fn is_zero(&self) -> bool;
}

impl Float for f32 {
    fn is_finite(&self) -> bool {
        f32::is_finite(*self)
    }

    fn is_zero(&self) -> bool {
        *self == 0.0
    }
}

impl Float for f64 {
    fn is_finite(&self) -> bool {
        f64::is_finite(*self)
    }

    fn is_zero(&self) -> bool {
        *self == 0.0
    }
}

/// Whether a number's `text`, in JSON's grammar, writes a number other
/// than zero: a digit other than nought before its exponent.
fn writes_other_than_zero(text: &str) -> bool {
    text.split(['e', 'E'])
        .next()
        .unwrap_or_default()
        .bytes()
        .any(|byte| matches!(byte, b'1'..=b'9'))
}

/// The deserializer methods of one integer type each: read as that type,
/// within its bounds.
macro_rules! integers {
    ($($method:ident $visit:ident $type:ty),* $(,)?) => {
        $(
            fn $method<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
                let read: $type = self.integer(
                    i128::try_from(<$type>::MIN).unwrap_or(i128::MIN),
                    u128::try_from(<$type>::MAX).unwrap_or(u128::MAX),
                )?;
                visitor.$visit(read)
            }
        )*
    };
}

impl<'a> de::Deserializer<'a> for Reader<'_, 'a> {
    type Error = Error;

    integers!(
        deserialize_i8 visit_i8 i8,
        deserialize_i16 visit_i16 i16,
        deserialize_i32 visit_i32 i32,
        deserialize_i64 visit_i64 i64,
        deserialize_i128 visit_i128 i128,
        deserialize_u8 visit_u8 u8,
        deserialize_u16 visit_u16 u16,
        deserialize_u32 visit_u32 u32,
        deserialize_u64 visit_u64 u64,
        deserialize_u128 visit_u128 u128,
    );

    fn deserialize_any<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        let result = match &self.node.shape {
            Shape::Sequence(_) => return self.sequence(visitor),
            Shape::Mapping(_) => return self.mapping(visitor),
            Shape::Scalar(text, Style::Plain) => match resolution(text) {
                Resolution::Null => visitor.visit_unit(),
                Resolution::Boolean(truth) => visitor.visit_bool(truth),
                Resolution::Integer => self.any_integer(text, visitor),
                Resolution::Float => visitor.visit_f64(self.float()?),
                // Where a value of any kind goes, a word another reader of
                // YAML takes for another kind is refused (Q-525): no field
                // says what it is, and the file means another value to
                // them than to atomos.
                Resolution::Text => match elsewhere(text) {
                    Some(elsewhere) => Err(self.refuse(Kind::ReadOtherwise {
                        word: (text.chars().count() <= LONGEST_NAMED_WORD)
                            .then(|| text.to_string()),
                        elsewhere,
                    })),
                    None => self.text(visitor),
                },
            },
            Shape::Scalar(..) => self.text(visitor),
        };
        self.placed(result)
    }

    fn deserialize_bool<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.plain().map(resolution) {
            Some(Resolution::Boolean(truth)) => self.placed(visitor.visit_bool(truth)),
            _ => Err(self.mismatch(Expected::Boolean)),
        }
    }

    fn deserialize_f32<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        let number = self.float()?;
        self.placed(visitor.visit_f32(number))
    }

    fn deserialize_f64<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        let number = self.float()?;
        self.placed(visitor.visit_f64(number))
    }

    fn deserialize_char<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        let mut characters = self.scalar().map(|(text, _)| text.chars());
        match characters
            .as_mut()
            .map(|chars| (chars.next(), chars.next()))
        {
            Some((Some(character), None)) if !self.is_null() => {
                self.placed(visitor.visit_char(character))
            }
            _ => Err(self.mismatch(Expected::Character)),
        }
    }

    fn deserialize_str<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.is_null() {
            return Err(self.refuse(Kind::NoValue));
        }
        let result = self.text(visitor);
        self.placed(result)
    }

    fn deserialize_string<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.scalar() {
            Some((text, _)) if !self.is_null() => self.placed(visitor.visit_bytes(text.as_bytes())),
            _ => Err(self.mismatch(Expected::Scalar)),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.is_null() {
            self.placed(visitor.visit_none())
        } else {
            self.placed(visitor.visit_some(self))
        }
    }

    fn deserialize_unit<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.is_null() {
            self.placed(visitor.visit_unit())
        } else {
            Err(self.refuse(Kind::Invalid {
                found: self.kind(),
                expected: "nothing, `~` or `null`".to_owned(),
            }))
        }
    }

    fn deserialize_unit_struct<V: Visitor<'a>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'a>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.placed(visitor.visit_newtype_struct(self))
    }

    fn deserialize_seq<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        self.sequence(visitor)
    }

    fn deserialize_tuple<V: Visitor<'a>>(
        self,
        _length: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.sequence(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'a>>(
        self,
        _name: &'static str,
        _length: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.sequence(visitor)
    }

    fn deserialize_map<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        self.mapping(visitor)
    }

    fn deserialize_struct<V: Visitor<'a>>(
        self,
        name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        if name == spanned::SPANNED_NAME {
            return visitor.visit_map(Place {
                reader: self,
                step: 0,
            });
        }
        self.mapping(visitor)
    }

    fn deserialize_enum<V: Visitor<'a>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        let choice = match &self.node.shape {
            Shape::Scalar(..) if !self.is_null() => Choice {
                word: self,
                value: None,
            },
            Shape::Mapping(entries) => match entries.as_slice() {
                [(word, value)] => Choice {
                    word: self.of(word),
                    value: Some(self.of(value)),
                },
                _ => {
                    return Err(self.refuse(Kind::Custom(format!(
                        "expected one of the field's words here, or one `word: value` for a word \
                         that takes a value, and found a table of {} entries",
                        entries.len()
                    ))));
                }
            },
            Shape::Scalar(..) | Shape::Sequence(_) => return Err(self.mismatch(Expected::Variant)),
        };
        self.placed(visitor.visit_enum(choice))
    }

    fn deserialize_identifier<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        let result = self.text(visitor);
        self.placed(result)
    }

    fn deserialize_ignored_any<V: Visitor<'a>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }
}

/// A list's items, handed to a visitor one at a time.
struct Items<'n, 'a> {
    reader: Reader<'n, 'a>,
    items: std::slice::Iter<'n, Node<'a>>,
}

impl<'a> SeqAccess<'a> for Items<'_, 'a> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'a>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        let Some(item) = self.items.find(|item| !self.reader.passes(item)) else {
            return Ok(None);
        };
        let reader = self.reader.of(item);
        reader.placed(seed.deserialize(reader)).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.items.len())
    }
}

/// A table's entries, handed to a visitor a key and then its value: those
/// the reading passes over left out.
struct Entries<'n, 'a> {
    reader: Reader<'n, 'a>,
    left: std::slice::Iter<'n, (Node<'a>, Node<'a>)>,
    value: Option<&'n Node<'a>>,
}

impl<'a> MapAccess<'a> for Entries<'_, 'a> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'a>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        let reader = self.reader;
        let Some((key, value)) = self.left.find(|(key, _)| !reader.passes(key)) else {
            return Ok(None);
        };
        self.value = Some(value);
        let reader = self.reader.of(key);
        reader.placed(seed.deserialize(reader)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'a>>(&mut self, seed: V) -> Result<V::Value, Error> {
        // A visitor asks for a value after its key, as serde's contract has it.
        let value = self.value.take().unwrap_or(self.reader.node);
        let reader = self.reader.of(value);
        reader.placed(seed.deserialize(reader))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.left.len())
    }
}

/// The two fields of a [`spanned::Spanned`]: where the node is, then the
/// node.
struct Place<'n, 'a> {
    reader: Reader<'n, 'a>,
    step: u8,
}

impl<'a> MapAccess<'a> for Place<'_, 'a> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'a>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        let key = match self.step {
            0 => spanned::SPANNED_DEFINED,
            1 => spanned::SPANNED_VALUE,
            _ => return Ok(None),
        };
        seed.deserialize(key.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'a>>(&mut self, seed: V) -> Result<V::Value, Error> {
        self.step += 1;
        if self.step == 1 {
            let location = self.reader.location();
            let offset = u64::try_from(location.offset()).unwrap_or(u64::MAX);
            let place = [location.line(), location.column(), offset];
            return seed.deserialize(SeqDeserializer::new(place.into_iter()));
        }
        self.reader.placed(seed.deserialize(self.reader))
    }
}

/// A choice's word, and the value it carries if it carries one.
struct Choice<'n, 'a> {
    word: Reader<'n, 'a>,
    value: Option<Reader<'n, 'a>>,
}

impl<'a> EnumAccess<'a> for Choice<'_, 'a> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'a>>(self, seed: V) -> Result<(V::Value, Self), Error> {
        let word = self.word;
        let read = word.placed(seed.deserialize(word))?;
        Ok((read, self))
    }
}

impl<'a> VariantAccess<'a> for Choice<'_, 'a> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        match self.value {
            Some(value) if !value.is_null() => Err(value.refuse(Kind::Custom(format!(
                "`{}` takes no value: write the word alone",
                self.word
                    .scalar()
                    .map_or_else(String::new, |(text, _)| text.to_string())
            )))),
            _ => Ok(()),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'a>>(self, seed: T) -> Result<T::Value, Error> {
        let value = self.carried()?;
        value.placed(seed.deserialize(value))
    }

    fn tuple_variant<V: Visitor<'a>>(self, _length: usize, visitor: V) -> Result<V::Value, Error> {
        self.carried()?.sequence(visitor)
    }

    fn struct_variant<V: Visitor<'a>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.carried()?.mapping(visitor)
    }
}

impl<'n, 'a> Choice<'n, 'a> {
    /// The value the word carries; refused where it was written alone.
    fn carried(&self) -> Result<Reader<'n, 'a>, Error> {
        self.value.ok_or_else(|| {
            let word = self
                .word
                .scalar()
                .map_or_else(String::new, |(text, _)| text.to_string());
            self.word.refuse(Kind::Custom(format!(
                "`{word}` takes a value: write it as `{word}:` with the value after it"
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_text_location::ValueKind;

    use crate::document::Document;

    /// Each shape and each plain scalar's resolution is named by its kind,
    /// a quoted scalar as text whatever it says: never by what is written.
    #[test]
    fn a_node_is_named_by_its_kind() {
        for (text, kind) in [
            ("{a: 1}", ValueKind::Map),
            ("[1]", ValueKind::Sequence),
            ("~", ValueKind::Null),
            ("true", ValueKind::Boolean),
            ("300", ValueKind::Integer),
            ("2.5", ValueKind::Float),
            ("hunter2", ValueKind::Text),
            ("'300'", ValueKind::Text),
        ] {
            let document = Document::read(text).expect("reads");
            assert_eq!(document.kind(), kind, "{text}");
        }
    }
}
