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
