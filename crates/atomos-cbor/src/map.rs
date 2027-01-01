// SPDX-License-Identifier: Apache-2.0

//! A map (RFC 8949 section 3.1, major type 5): pairs of a key and a value,
//! no key twice.

use std::slice;

use crate::value::Value;

/// A map's pairs, each key once, kept in the order of [`Value`]'s `Ord` --
/// not the order they were read in, nor the order a form writes them in,
/// which the writer puts them in itself. Two maps are equal where they hold
/// the same pairs (RFC 8949 section 5.6.1). The pairs are held in one
/// vector, which takes no more room than the pairs themselves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Map {
    /// The pairs, in their keys' order.
    entries: Vec<(Value, Value)>,
}

impl Map {
    /// A map with no pairs.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Puts `value` under `key`, and gives the value the key held before,
    /// if it held one.
    pub fn insert(&mut self, key: Value, value: Value) -> Option<Value> {
        match self.entries.binary_search_by(|(held, _)| held.cmp(&key)) {
            Ok(index) => self
                .entries
                .get_mut(index)
                .map(|(_, held)| std::mem::replace(held, value)),
            Err(index) => {
                self.entries.insert(index, (key, value));
                None
            }
        }
    }

    /// The value under `key`, if any.
    #[must_use]
    pub fn get(&self, key: &Value) -> Option<&Value> {
        self.entries
            .binary_search_by(|(held, _)| held.cmp(key))
            .ok()
            .and_then(|index| self.entries.get(index))
            .map(|(_, value)| value)
    }

    /// How many pairs it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Its pairs, in their keys' order.
    pub fn iter(&self) -> slice::Iter<'_, (Value, Value)> {
        self.entries.iter()
    }

    /// The map of `entries` -- each a key's offset in the input it was read
    /// from, the key and its value -- or the offset of the first key, in
    /// the input's order, equivalent to a key before it, and the entries
    /// given back for their reader to discard.
    pub(crate) fn from_pairs_read(mut entries: Vec<(usize, Value, Value)>) -> Result<Self, Twice> {
        // A stable sort keeps equivalent keys in the order they were read.
        entries.sort_by(|(_, left, _), (_, right, _)| left.cmp(right));
        let twice = entries
            .windows(2)
            .filter(|pair| matches!(pair, [(_, left, _), (_, right, _)] if left == right))
            .filter_map(|pair| pair.last().map(|(at, _, _)| *at))
            .min();
        match twice {
            Some(at) => Err((at, entries)),
            None => Ok(Self {
                entries: entries
                    .into_iter()
                    .map(|(_, key, value)| (key, value))
                    .collect(),
            }),
        }
    }
}

/// A key read twice: the offset of the later one, and the entries read.
pub(crate) type Twice = (usize, Vec<(usize, Value, Value)>);

impl<'a> IntoIterator for &'a Map {
    type Item = &'a (Value, Value);
    type IntoIter = slice::Iter<'a, (Value, Value)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl IntoIterator for Map {
    type Item = (Value, Value);
    type IntoIter = std::vec::IntoIter<(Value, Value)>;

    /// Its pairs, owned, in their keys' order: for a caller that takes a
    /// value apart -- one that wipes every text and byte string it held.
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::Map;
    use crate::value::Value;

    /// A key put twice holds the later value and says the earlier; a key
    /// never put holds nothing; the pairs are counted and listed in their
    /// keys' order, whatever order they were put in.
    ///
    /// Verifies: REQ-CBOR-5. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_key_holds_one_value_and_the_pairs_are_kept_in_order() {
        let mut map = Map::new();
        assert!(map.is_empty());
        assert_eq!(map.insert(Value::from("b"), Value::from(2u64)), None);
        assert_eq!(map.insert(Value::from("a"), Value::from(1u64)), None);
        assert_eq!(
            map.insert(Value::from("b"), Value::from(3u64)),
            Some(Value::from(2u64))
        );
        assert_eq!(map.len(), 2);
        assert!(!map.is_empty());
        assert_eq!(map.get(&Value::from("b")), Some(&Value::from(3u64)));
        assert_eq!(map.get(&Value::from("c")), None);
        let keys: Vec<&Value> = map.iter().map(|(key, _)| key).collect();
        assert_eq!(keys, [&Value::from("a"), &Value::from("b")]);
        let pairs: Vec<&(Value, Value)> = (&map).into_iter().collect();
        assert_eq!(pairs.len(), 2);
        let owned: Vec<(Value, Value)> = map.into_iter().collect();
        assert_eq!(
            owned,
            [
                (Value::from("a"), Value::from(1u64)),
                (Value::from("b"), Value::from(3u64)),
            ]
        );
        assert_eq!(Map::default(), Map::new());
    }

    /// Pairs read in any order make one map; of keys read twice, the error
    /// is at the earliest key read that repeats one before it.
    ///
    /// Verifies: REQ-CBOR-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_map_read_is_its_pairs_or_the_first_key_read_twice() {
        let read = Map::from_pairs_read(vec![
            (5, Value::from(2u64), Value::Null),
            (1, Value::from(1u64), Value::Null),
        ])
        .expect("two keys");
        let mut put = Map::new();
        put.insert(Value::from(1u64), Value::Null);
        put.insert(Value::from(2u64), Value::Null);
        assert_eq!(read, put);
        let twice = Map::from_pairs_read(vec![
            (1, Value::from(9u64), Value::Null),
            (3, Value::from(8u64), Value::Null),
            (5, Value::from(8u64), Value::Null),
            (7, Value::from(9u64), Value::Null),
        ]);
        assert_eq!(
            twice.map_err(|(at, entries)| (at, entries.len())),
            Err((5, 4))
        );
    }
}
