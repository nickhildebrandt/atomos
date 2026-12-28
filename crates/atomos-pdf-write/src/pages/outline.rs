// SPDX-License-Identifier: Apache-2.0

//! The document outline (ISO 32000-2 section 12.3.3): its bookmarks read
//! from the catalogue's `/Outlines`, each once, at most [`DEPTH`] deep;
//! the ones a copy takes chosen and made to hold; and the copies linked
//! anew -- `/Parent`, `/First`, `/Last`, `/Prev`, `/Next`, `/Count`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::destinations::{Named, settle, target};
use super::tree::DEPTH;
use super::{Fetch, dictionary, entry, with_entry};
use crate::object::{Dictionary, Indirect, Object, Reference};

/// The entries that link a bookmark into the outline, written anew by a
/// copy; and its structure element, which a copy does not take.
const LINKS: [&[u8]; 7] = [
    b"Parent", b"First", b"Last", b"Prev", b"Next", b"Count", b"SE",
];

/// A bookmark as it was read.
#[derive(Debug)]
pub(super) struct Item {
    /// Its object.
    reference: Reference,
    /// Its dictionary.
    dictionary: Dictionary,
    /// Its bookmarks, by their index among the items.
    children: Vec<usize>,
}

/// An outline as it was read: each bookmark after the one it is under.
#[derive(Debug, Default)]
pub(super) struct Outline {
    /// The bookmarks.
    items: Vec<Item>,
    /// The bookmarks at the top, by their index.
    tops: Vec<usize>,
}

/// The copied bookmarks at the top of a copied outline, linked to each
/// other, and how many bookmarks they show open.
#[derive(Debug)]
pub(super) struct Branch {
    /// The bookmarks, in order.
    pub(super) tops: Vec<Reference>,
    /// How many bookmarks the branch shows, its tops and what each open
    /// one shows.
    pub(super) visible: i64,
}

/// The outline of the document of `catalogue`.
pub(super) fn read(fetch: &Fetch<'_>, catalogue: Reference) -> Outline {
    let mut outline = Outline::default();
    let Some((_, root)) = entry(fetch, catalogue, b"Outlines") else {
        return outline;
    };
    let mut visited = BTreeSet::new();
    let mut pending = vec![(None, root.reference(b"First"), 1)];
    while let Some((parent, first, depth)) = pending.pop() {
        let mut next = first;
        while let Some(reference) = next.filter(|reference| visited.insert(*reference)) {
            let Some(dictionary) = dictionary(fetch, reference) else {
                break;
            };
            let index = outline.items.len();
            match parent.and_then(|parent: usize| outline.items.get_mut(parent)) {
                Some(parent) => parent.children.push(index),
                None => outline.tops.push(index),
            }
            let below = (Some(index), dictionary.reference(b"First"), depth + 1);
            pending.extend((depth < DEPTH).then_some(below));
            next = dictionary.reference(b"Next");
            outline.items.push(Item {
                reference,
                dictionary,
                children: Vec::new(),
            });
        }
    }
    outline
}

/// Which bookmarks a copy of the pages `kept` takes: one that leads to a
/// page kept, one that heads a bookmark taken, and one that leads to no
/// page and heads none. Each taken is put in `overrides`, the copy's view
/// of the source, without its links, its destination made to hold.
pub(super) fn plan(
    fetch: &Fetch<'_>,
    named: &Named,
    outline: &Outline,
    kept: &BTreeSet<Reference>,
    overrides: &mut BTreeMap<Reference, Arc<Indirect>>,
) -> Vec<bool> {
    let taken = upwards(&outline.items, |item, below| {
        let leads = target(fetch, named, &item.dictionary);
        let heads = item.children.iter().any(|child| below(*child));
        leads.is_some_and(|page| kept.contains(&page))
            || heads
            || (leads.is_none() && item.children.is_empty())
    });
    for (item, _) in outline.items.iter().zip(&taken).filter(|(_, take)| **take) {
        let mut copy = item.dictionary.clone();
        for key in LINKS {
            copy.remove(key);
        }
        settle(fetch, named, &mut copy, kept, overrides);
        overrides.insert(item.reference, Arc::new(Indirect::from(copy)));
    }
    taken
}

impl Outline {
    /// The bookmarks' objects, in the order of their index.
    pub(super) fn references(&self) -> impl Iterator<Item = Reference> + '_ {
        self.items.iter().map(|item| item.reference)
    }
}

/// The copies of the bookmarks -- `copies` gives each item's, none for one
/// not taken -- linked in `objects` as the source's were, each open or
/// closed as it was; the branch of the copied tops, none where none is
/// copied. The tops' `/Parent` is the caller's to link.
pub(super) fn assemble(
    outline: &Outline,
    copies: &[Option<Reference>],
    objects: &mut BTreeMap<Reference, Indirect>,
) -> Option<Branch> {
    let copy = |index: &usize| copies.get(*index).copied().flatten();
    let open = |index: usize| {
        outline
            .items
            .get(index)
            .and_then(|item| item.dictionary.get(b"Count"))
            .and_then(Object::as_integer)
            .is_some_and(|count| count > 0)
    };
    let visible = upwards(&outline.items, |item, below| {
        item.children
            .iter()
            .filter(|child| copy(child).is_some())
            .map(|child| 1 + if open(*child) { below(*child) } else { 0 })
            .sum()
    });
    for (index, item) in outline.items.iter().enumerate() {
        let Some(own) = copy(&index) else {
            continue;
        };
        let kids: Vec<Reference> = item.children.iter().filter_map(copy).collect();
        link(objects, own, &kids);
        if let (Some(first), Some(last), Some(object)) =
            (kids.first(), kids.last(), objects.get_mut(&own))
        {
            let shown = visible.get(index).copied().unwrap_or(0);
            with_entry(object, "First", *first);
            with_entry(object, "Last", *last);
            with_entry(object, "Count", if open(index) { shown } else { -shown });
        }
    }
    let tops: Vec<Reference> = outline.tops.iter().filter_map(copy).collect();
    let visible = outline
        .tops
        .iter()
        .filter(|top| copy(top).is_some())
        .map(|top| {
            1 + if open(*top) {
                visible.get(*top).copied().unwrap_or(0)
            } else {
                0
            }
        })
        .sum();
    (!tops.is_empty()).then_some(Branch { tops, visible })
}

/// The bookmarks `siblings`, in order, under `parent`: each one's
/// `/Parent`, `/Prev` and `/Next`.
pub(super) fn link(
    objects: &mut BTreeMap<Reference, Indirect>,
    parent: Reference,
    siblings: &[Reference],
) {
    for (index, sibling) in siblings.iter().enumerate() {
        let before = index
            .checked_sub(1)
            .and_then(|before| siblings.get(before))
            .copied();
        let after = siblings.get(index + 1).copied();
        objects.entry(*sibling).and_modify(|object| {
            with_entry(object, "Parent", parent);
            with_entry(
                object,
                "Prev",
                before.map_or(Object::Null, Object::Reference),
            );
            with_entry(
                object,
                "Next",
                after.map_or(Object::Null, Object::Reference),
            );
        });
    }
}

/// A value for each item, from the last to the first, each made by
/// `value` from the item and the values of the items after it -- its
/// bookmarks among them, as [`read`] numbers them.
fn upwards<T: Copy + Default>(
    items: &[Item],
    value: impl Fn(&Item, &dyn Fn(usize) -> T) -> T,
) -> Vec<T> {
    let count = items.len();
    let mut reversed: Vec<T> = Vec::with_capacity(count);
    for item in items.iter().rev() {
        let below = |index: usize| {
            count
                .checked_sub(index + 1)
                .and_then(|at| reversed.get(at))
                .copied()
                .unwrap_or_default()
        };
        let made = value(item, &below);
        reversed.push(made);
    }
    reversed.reverse();
    reversed
}
