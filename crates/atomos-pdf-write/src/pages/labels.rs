// SPDX-License-Identifier: Apache-2.0

//! Page labels (ISO 32000-2 section 12.4.2): each page's label read from
//! the catalogue's `/PageLabels` number tree, each node once, at most
//! [`DEPTH`] deep; and a page sequence's labels written as one flat
//! `/Nums` array, a range for each run of labels that continue each
//! other.

use std::collections::{BTreeMap, BTreeSet};

use super::tree::DEPTH;
use super::{Fetch, dictionary, references, resolve, value_dictionary};
use crate::object::{self, Dictionary, Name, Object, Reference};

/// A page's label: the numbering style of its range, the range's prefix,
/// and the page's number in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Label {
    /// The style (`/S`): `D`, `R`, `r`, `A` or `a`; none for a label of
    /// the prefix alone.
    style: Option<Name>,
    /// The prefix (`/P`).
    prefix: Option<object::String>,
    /// The page's number in its range's style.
    value: i64,
}

impl Label {
    /// The label of the page at `index` of a document that labels none:
    /// its page number, in decimal.
    pub(super) fn number(index: usize) -> Self {
        Self {
            style: Some(Name::from("D")),
            prefix: None,
            value: i64::try_from(index).map_or(i64::MAX, |index| index.saturating_add(1)),
        }
    }

    /// Whether the label is the one after `before` in a range: the same
    /// style and prefix, and the next number where there is a style.
    fn continues(&self, before: &Self) -> bool {
        self.style == before.style
            && self.prefix == before.prefix
            && (self.style.is_none() || before.value.checked_add(1) == Some(self.value))
    }
}

/// The labels of the `count` pages of the document of `catalogue`, where
/// it has `/PageLabels`.
pub(super) fn read(fetch: &Fetch<'_>, catalogue: Reference, count: usize) -> Option<Vec<Label>> {
    let root = dictionary(fetch, catalogue)?
        .get(b"PageLabels")
        .and_then(|value| value_dictionary(fetch, value))?;
    let ranges = ranges(fetch, root);
    Some((0..count).map(|index| label(&ranges, index)).collect())
}

/// The ranges of the number tree of `root`, by the index of each one's
/// first page; the first a tree gives for an index kept.
fn ranges(fetch: &Fetch<'_>, root: Dictionary) -> BTreeMap<i64, Dictionary> {
    let mut ranges = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut pending = vec![(root, 0)];
    while let Some((node, depth)) = pending.pop() {
        if let Some(Object::Array(pairs)) =
            node.get(b"Nums").and_then(|value| resolve(fetch, value))
        {
            for pair in pairs.chunks(2) {
                if let [Object::Integer(key), value] = pair
                    && let Some(range) = value_dictionary(fetch, value)
                {
                    ranges.entry(*key).or_insert(range);
                }
            }
        }
        for kid in references(fetch, node.get(b"Kids"))
            .into_iter()
            .filter(|_| depth < DEPTH)
        {
            if visited.insert(kid)
                && let Some(kid) = dictionary(fetch, kid)
            {
                pending.push((kid, depth + 1));
            }
        }
    }
    ranges
}

/// The label of the page at `index`: its range's, else its number.
fn label(ranges: &BTreeMap<i64, Dictionary>, index: usize) -> Label {
    let key = i64::try_from(index).unwrap_or(i64::MAX);
    let Some((start, range)) = ranges.range(..=key).next_back() else {
        return Label::number(index);
    };
    Label {
        style: range.name(b"S").cloned(),
        prefix: match range.get(b"P") {
            Some(Object::String(prefix)) => Some(prefix.clone()),
            _ => None,
        },
        value: range
            .get(b"St")
            .and_then(Object::as_integer)
            .unwrap_or(1)
            .saturating_add(key.saturating_sub(*start)),
    }
}

/// The number tree of `labels`, one for each page in order: a range
/// where a label does not continue the one before it.
pub(super) fn tree(labels: &[Label]) -> Dictionary {
    let mut nums = Vec::new();
    let mut before: Option<&Label> = None;
    for (index, label) in labels.iter().enumerate() {
        if before.is_some_and(|before| label.continues(before)) {
            before = Some(label);
            continue;
        }
        before = Some(label);
        let mut range = Dictionary::new();
        if let Some(style) = &label.style {
            range.set("S", style.clone());
            if label.value != 1 {
                range.set("St", label.value);
            }
        }
        if let Some(prefix) = &label.prefix {
            range.set("P", prefix.clone());
        }
        nums.push(Object::Integer(i64::try_from(index).unwrap_or(i64::MAX)));
        nums.push(Object::Dictionary(range));
    }
    Dictionary::new().with("Nums", nums)
}
