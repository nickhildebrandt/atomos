// SPDX-License-Identifier: Apache-2.0

//! An object's properties, PipeWire's dictionary (`struct spa_dict`): keys
//! and their values, in the order they came, as the protocol carries them
//! in a struct of their count and then each key and value
//! (`protocol-native.c`'s `push_dict`).

use crate::pod::{Text, Value};

/// Why a struct is not a dictionary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not a struct whose first field is an `Int`.
    #[error("a dictionary is a struct that begins with the count of its items")]
    Shape,
    /// A count that is not the number of the pairs after it.
    #[error("a dictionary counts {counted} items and holds {held} fields after the count")]
    Count {
        /// The count.
        counted: i32,
        /// The fields after it.
        held: usize,
    },
    /// A key that is no string, or a value that is neither a string nor
    /// none.
    #[error("item {0} of a dictionary is not a string and its value")]
    Item(usize),
}

/// An object's properties.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Properties {
    /// Each key, and its value where it has one: the protocol's string may
    /// be none, which C reads as a null pointer.
    items: Vec<(Text, Option<Text>)>,
}

impl Properties {
    /// No properties.
    #[must_use]
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// The properties with `key` set to `value` -- the one already set
    /// replaced where it stood.
    #[must_use]
    pub fn with(mut self, key: Text, value: Text) -> Self {
        match self.items.iter_mut().find(|(held, _)| *held == key) {
            Some((_, held)) => *held = Some(value),
            None => self.items.push((key, Some(value))),
        }
        self
    }

    /// The value of `key`, where it is set to one.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Text> {
        self.items
            .iter()
            .find(|(held, _)| held.as_bytes() == key.as_bytes())
            .and_then(|(_, value)| value.as_ref())
    }

    /// Each key and its value, in their order.
    pub fn iter(&self) -> impl Iterator<Item = (&Text, Option<&Text>)> {
        self.items.iter().map(|(key, value)| (key, value.as_ref()))
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The properties as the protocol's dictionary: their count, then each
    /// key and value, a value that is none written as none.
    #[must_use]
    pub fn value(&self) -> Value {
        Value::Struct(self.fields())
    }

    /// The dictionary's fields, as [`Properties::value`] lays them out --
    /// for a struct that carries them inline among its own (a client
    /// node's information).
    #[must_use]
    pub fn fields(&self) -> Vec<Value> {
        let mut fields = Vec::with_capacity(1 + 2 * self.items.len());
        fields.push(Value::Int(
            i32::try_from(self.items.len()).unwrap_or(i32::MAX),
        ));
        for (key, value) in &self.items {
            fields.push(Value::String(key.clone()));
            fields.push(value.clone().map_or(Value::None, Value::String));
        }
        fields
    }
}

impl TryFrom<&Value> for Properties {
    type Error = Error;

    /// The properties a struct of the protocol's dictionary holds.
    fn try_from(value: &Value) -> Result<Self, Error> {
        let Value::Struct(fields) = value else {
            return Err(Error::Shape);
        };
        let Some((Value::Int(counted), pairs)) = fields.split_first() else {
            return Err(Error::Shape);
        };
        if usize::try_from(*counted)
            .ok()
            .and_then(|count| count.checked_mul(2))
            != Some(pairs.len())
        {
            return Err(Error::Count {
                counted: *counted,
                held: pairs.len(),
            });
        }
        let items = pairs
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
            .map(|(index, pair)| match pair {
                [Value::String(key), Value::String(value)] => {
                    Ok((key.clone(), Some(value.clone())))
                }
                [Value::String(key), Value::None] => Ok((key.clone(), None)),
                _ => Err(Error::Item(index)),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { items })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Properties};
    use crate::pod::{Text, Value};

    fn text(bytes: &[u8]) -> Text {
        Text::new(bytes).expect("no zero")
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: partition. Oracle: specification.
    #[test]
    fn properties_are_their_count_then_each_key_and_value() {
        let properties = Properties::new()
            .with(text(b"application.name"), text(b"agent"))
            .with(text(b"media.class"), text(b"Video/Source"));
        let value = Value::Struct(vec![
            Value::Int(2),
            Value::String(text(b"application.name")),
            Value::String(text(b"agent")),
            Value::String(text(b"media.class")),
            Value::String(text(b"Video/Source")),
        ]);
        assert_eq!(properties.value(), value);
        assert_eq!(Properties::try_from(&value), Ok(properties.clone()));
        assert_eq!(properties.len(), 2);
        assert!(!properties.is_empty());
        assert_eq!(properties.get("media.class"), Some(&text(b"Video/Source")));
        assert_eq!(properties.get("node.name"), None);
        let keys: Vec<_> = properties.iter().map(|(key, _)| key.to_string()).collect();
        assert_eq!(keys, ["application.name", "media.class"]);
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_set_again_replaces_its_value_where_it_stood() {
        let properties = Properties::new()
            .with(text(b"a"), text(b"1"))
            .with(text(b"b"), text(b"2"))
            .with(text(b"a"), text(b"3"));
        let items: Vec<_> = properties
            .iter()
            .map(|(key, value)| (key.to_string(), value.map(Text::to_string)))
            .collect();
        assert_eq!(
            items,
            [
                ("a".to_owned(), Some("3".to_owned())),
                ("b".to_owned(), Some("2".to_owned()))
            ]
        );
    }

    /// Verifies: REQ-PIPEWIRE-5, REQ-PIPEWIRE-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_that_is_none_is_carried_as_none_and_read_as_unset() {
        let value = Value::Struct(vec![
            Value::Int(1),
            Value::String(text(b"key")),
            Value::None,
        ]);
        let properties = Properties::try_from(&value).expect("a dictionary");
        assert_eq!(properties.get("key"), None);
        assert_eq!(properties.iter().next(), Some((&text(b"key"), None)));
        assert_eq!(properties.value(), value);
        assert!(Properties::new().is_empty());
    }

    /// Verifies: REQ-PIPEWIRE-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_of_any_bytes_but_zero_is_carried_as_it_came() {
        let value = Value::Struct(vec![
            Value::Int(1),
            Value::String(text(b"application.name")),
            Value::String(text(&[0xFF, 0xFE, b'x'])),
        ]);
        let properties = Properties::try_from(&value).expect("a dictionary");
        assert_eq!(
            properties.get("application.name").map(Text::as_bytes),
            Some(&[0xFF, 0xFE, b'x'][..])
        );
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: partition. Oracle: specification.
    #[test]
    fn every_struct_not_of_a_dictionary_s_shape_is_refused_by_its_cause() {
        let key = || Value::String(text(b"k"));
        for (value, error) in [
            (Value::Int(0), Error::Shape),
            (Value::Struct(Vec::new()), Error::Shape),
            (Value::Struct(vec![Value::Long(0)]), Error::Shape),
            (
                Value::Struct(vec![Value::Int(2), key(), key()]),
                Error::Count {
                    counted: 2,
                    held: 2,
                },
            ),
            (
                Value::Struct(vec![Value::Int(-1)]),
                Error::Count {
                    counted: -1,
                    held: 0,
                },
            ),
            (
                Value::Struct(vec![Value::Int(1), key(), Value::Int(1)]),
                Error::Item(0),
            ),
            (
                Value::Struct(vec![Value::Int(2), key(), key(), Value::None, key()]),
                Error::Item(1),
            ),
        ] {
            assert_eq!(Properties::try_from(&value), Err(error), "{value:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PIPEWIRE-5. Technique: property. Oracle: relation.
        #[test]
        fn any_properties_written_read_as_themselves(
            items in proptest::collection::vec(
                (proptest::collection::vec(1_u8.., 1..8), proptest::collection::vec(1_u8.., 0..8)),
                0..6,
            ),
        ) {
            let properties = items.into_iter().fold(Properties::new(), |properties, (key, value)| {
                properties.with(text(&key), text(&value))
            });
            prop_assert_eq!(Properties::try_from(&properties.value()), Ok(properties));
        }
    }
}
