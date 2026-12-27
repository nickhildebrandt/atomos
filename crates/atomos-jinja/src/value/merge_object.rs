// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `value::merge_object` by Armin Ronacher, under the
// Apache License 2.0 (ATTRIBUTION.md); changed for atomos: each part looked
// through paid for in fuel.

//! The lazy joins of tables and of lists: what `|chain` makes of tables or of
//! lists, and `+` of two lists, without copying either side -- read through
//! when they are used.
//!
//! A list joined in a loop, `items = items + [x]`, would otherwise nest one
//! join a turn and be walked as deep; past a depth it is made flat.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use crate::value::ops::LenIterWrap;
use crate::value::{Enumerator, Object, ObjectRepr, Value, ValueKind};
use crate::vm::fuel;

/// Dictionary merging behavior - create custom object with lookup capability
#[derive(Debug)]
pub(crate) struct MergeDict {
    values: Box<[Value]>,
}

impl MergeDict {
    /// Tables merged, a merge among them taken apart: a merge of merges
    /// chained in a loop would otherwise nest as deep as the loop ran.
    pub(crate) fn new(values: Vec<Value>) -> Self {
        let mut flat = Vec::with_capacity(values.len());
        for value in values {
            match value.downcast_object_ref::<Self>() {
                Some(merged) => flat.extend(merged.values.iter().cloned()),
                None => flat.push(value),
            }
        }
        Self {
            values: flat.into_boxed_slice(),
        }
    }
}

impl Object for MergeDict {
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        // The last table that has it wins. Each looked through is paid for:
        // a chain of a hundred thousand is looked through at every lookup.
        for value in self.values.iter().rev() {
            if !fuel::step() {
                return None;
            }
            if let Ok(v) = value.get_item(key)
                && !v.is_undefined()
            {
                return Some(v);
            }
        }
        None
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        // Every table's keys, once each: a fuel for each table looked
        // through, keys or none, as for each key.
        let keys: BTreeSet<Value> = self
            .values
            .iter()
            .take_while(|_| fuel::step())
            .filter(|x| x.kind() == ValueKind::Map)
            .filter_map(|v| v.try_iter().ok())
            .flatten()
            .collect();
        Enumerator::Iter(Box::new(keys.into_iter()))
    }
}

/// List merging behavior - calculate total length for size hint
pub(crate) struct MergeSeq {
    values: Box<[Value]>,
    total_len: Option<usize>,
    repr: ObjectRepr,
    depth: usize,
}

impl fmt::Debug for MergeSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("<iterator>").finish()
    }
}

impl MergeSeq {
    /// How deep joins of joins may nest before they are made flat: past it a
    /// list built up in a loop would be walked, and dropped, one stack frame a
    /// join.
    pub(crate) const MAX_DEPTH: usize = 32;

    /// The lists `values`, joined as one list: what `|chain` makes of lists.
    pub(crate) fn new(values: Vec<Value>) -> Self {
        Self::with_repr(values, ObjectRepr::Seq)
    }

    /// The lists `values`, joined as something to go through rather than a list:
    /// what `+` makes of two, one of which may be a stream.
    pub(crate) fn new_iterable(values: Vec<Value>) -> Self {
        Self::with_repr(values, ObjectRepr::Iterable)
    }

    fn with_repr(mut values: Vec<Value>, repr: ObjectRepr) -> Self {
        let mut depth = Self::depth_for_values(&values);
        if depth > Self::MAX_DEPTH {
            let mut flattened = Vec::new();
            for value in &values {
                Self::push_flattened_value(value, &mut flattened);
            }
            values = flattened;
            depth = Self::depth_for_values(&values);
        }

        Self {
            total_len: values.iter().map(super::Value::len).sum(),
            values: values.into_boxed_slice(),
            repr,
            depth,
        }
    }

    /// How deep a join of `values` would nest: one more than the deepest join
    /// among them.
    pub(crate) fn depth_for_values(values: &[Value]) -> usize {
        values
            .iter()
            .filter_map(|value| value.downcast_object_ref::<Self>())
            .map(|seq| seq.depth)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    fn push_flattened_value(value: &Value, values: &mut Vec<Value>) {
        let mut pending = vec![value.clone()];
        while let Some(value) = pending.pop() {
            if let Some(seq) = value.downcast_object_ref::<Self>() {
                pending.extend(seq.values.iter().rev().cloned());
            } else {
                values.push(value);
            }
        }
    }
}

impl Object for MergeSeq {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        self.repr
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        if self.repr != ObjectRepr::Seq {
            return None;
        }

        if let Some(index) = key.as_usize() {
            let mut current_index = 0;
            for value in &self.values {
                if !fuel::step() {
                    return None;
                }
                let len = value.len().unwrap_or(0);
                if index < current_index + len {
                    return value.get_item(&Value::from(index - current_index)).ok();
                }
                current_index += len;
            }
        }
        None
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        // Walked lazily through a handle of its own: a sequence repeated a
        // billion times is a few characters to write.
        let this = Arc::clone(self);
        let total_len = this.total_len;
        // A fuel for each part started on, empty or not, as for each item.
        let iter = (0..this.values.len())
            .take_while(|_| fuel::step())
            .flat_map(move |index| match this.values[index].try_iter() {
                Ok(iter) => Box::new(iter) as Box<dyn Iterator<Item = Value> + Send + Sync>,
                Err(error) => Box::new(Some(Value::from(error)).into_iter())
                    as Box<dyn Iterator<Item = Value> + Send + Sync>,
            });
        match total_len {
            Some(total_len) => Enumerator::Iter(Box::new(LenIterWrap(total_len, iter))),
            None => Enumerator::Iter(Box::new(iter)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::MergeSeq;
    use crate::error::ErrorKind;
    use crate::value::{Object, Value};
    use crate::vm::fuel::{self, FuelTracker};

    /// Lists joined with a stream of unknown length print as an iterator:
    /// the join does not know its length either.
    ///
    /// Technique: partition. Oracle: specification (`ObjectRepr::Iterable`:
    /// `"<iterator>"` where the length is not known).
    #[test]
    fn a_join_with_a_stream_of_unknown_length_prints_as_an_iterator() {
        let stream = Value::make_iterable(|| (0_i64..3).filter(|n| n % 2 == 0));
        let joined = MergeSeq::new_iterable(vec![stream, Value::from(vec![9])]);
        assert_eq!(format!("{joined:?}"), "<iterator>");
        let joined = Value::from_object(joined);
        assert_eq!(joined.len(), None);
        assert_eq!(joined.to_string(), "<iterator>");
    }

    /// An item of joined lists is looked up by its index across the parts;
    /// a key that is no index, or an index past the last part, finds none.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn an_item_of_joined_lists_is_found_by_its_index_across_the_parts() {
        let joined = Arc::new(MergeSeq::new(vec![
            Value::from(vec![1, 2]),
            Value::from(vec![3]),
        ]));
        assert_eq!(joined.get_value(&Value::from(2)), Some(Value::from(3)));
        assert_eq!(joined.get_value(&Value::from(3)), None);
        assert_eq!(joined.get_value(&Value::from("a")), None);
    }

    /// Each part looked through for an item is paid a fuel: short of it the
    /// lookup finds none and the render has run out.
    ///
    /// Technique: boundary. Oracle: specification (decision 0030: the work
    /// bounded always).
    #[test]
    fn an_item_of_joined_lists_looked_up_short_of_fuel_is_none() {
        let joined = Arc::new(MergeSeq::new(vec![
            Value::from(vec![1, 2]),
            Value::from(vec![3]),
        ]));
        let _fuel = FuelTracker::new(1);
        assert_eq!(joined.get_value(&Value::from(0)), None);
        assert!(fuel::ran_out());
    }

    /// A part that cannot be gone through gives, where its items would be,
    /// one value holding why -- which fails where it is used -- and the parts
    /// after it give theirs.
    ///
    /// Technique: partition. Oracle: specification (`Object`: an iterator
    /// that must fail yields an invalid value).
    #[test]
    fn a_part_that_cannot_be_gone_through_gives_its_error_as_an_item() {
        let joined = Value::from_object(MergeSeq::new(vec![Value::from(1), Value::from(vec![2])]));
        let items: Vec<Value> = joined.try_iter().expect("a join is gone through").collect();
        let [refused, two] = items.as_slice() else {
            panic!("two items: {items:?}");
        };
        let error = refused.clone().validate().expect_err("an error held");
        assert_eq!(error.kind(), ErrorKind::InvalidOperation);
        assert_eq!(error.detail(), Some("number is not iterable"));
        assert_eq!(two, &Value::from(2));
    }
}
