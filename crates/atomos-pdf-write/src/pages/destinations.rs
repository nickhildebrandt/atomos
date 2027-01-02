// SPDX-License-Identifier: Apache-2.0

//! Destinations (ISO 32000-2 section 12.3.2): explicit ones, named ones
//! looked up in the catalogue's `/Names /Dests` tree and its PDF 1.1
//! `/Dests` dictionary, and go-to actions (section 12.6.4.2) -- made
//! explicit for a copy, or removed where they lead to a page that is gone.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::tree::DEPTH;
use super::{Fetch, dictionary, entry, named_as, put_entry, references, resolve, value_dictionary};
use crate::draft::Edit;
use crate::object::{Dictionary, Indirect, Name, Object, Reference, Stream};

/// How many steps a destination is followed through -- references, names,
/// a dictionary's `/D` -- before it is taken as leading nowhere: a cycle
/// ends.
const HOPS: usize = 8;

/// The named destinations of a document.
#[derive(Debug, Default)]
pub(super) struct Named {
    /// The `/Names /Dests` tree's, by their string.
    tree: BTreeMap<Vec<u8>, Object>,
    /// The `/Dests` dictionary's, by their name.
    dictionary: BTreeMap<Vec<u8>, Object>,
}

impl Named {
    /// The named destinations of the document of `catalogue`.
    pub(super) fn read(fetch: &Fetch<'_>, catalogue: Reference) -> Self {
        let mut named = Self::default();
        if let Some((_, dests)) = entry(fetch, catalogue, b"Dests") {
            named.dictionary = dests
                .entries()
                .map(|(key, value)| (key.as_bytes().to_vec(), value.clone()))
                .collect();
        }
        if let Some((_, names)) = entry(fetch, catalogue, b"Names")
            && let Some(root) = names
                .get(b"Dests")
                .and_then(|value| value_dictionary(fetch, value))
        {
            named.tree = name_tree(fetch, root);
        }
        named
    }
}

/// The entries of the name tree of `root`, each node once, at most
/// [`DEPTH`] deep; the first a tree gives for a name kept.
fn name_tree(fetch: &Fetch<'_>, root: Dictionary) -> BTreeMap<Vec<u8>, Object> {
    let mut entries = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut pending = vec![(root, 0)];
    while let Some((node, depth)) = pending.pop() {
        if let Some(Object::Array(pairs)) =
            node.get(b"Names").and_then(|value| resolve(fetch, value))
        {
            for pair in pairs.chunks(2) {
                if let [Object::String(key), value] = pair {
                    entries
                        .entry(key.as_bytes().to_vec())
                        .or_insert_with(|| value.clone());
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
    entries
}

/// The explicit destination (an array) `value` names: itself, or what a
/// reference, a name or a destination dictionary's `/D` leads to.
fn explicit(fetch: &Fetch<'_>, named: &Named, value: &Object) -> Option<Vec<Object>> {
    let mut value = value.clone();
    for _ in 0..HOPS {
        value = match value {
            Object::Array(items) => return Some(items),
            Object::Dictionary(destination) => destination.get(b"D")?.clone(),
            Object::Reference(_) => resolve(fetch, &value)?,
            Object::Name(name) => named
                .dictionary
                .get(name.as_bytes())
                .or_else(|| named.tree.get(name.as_bytes()))?
                .clone(),
            Object::String(string) => named
                .tree
                .get(string.as_bytes())
                .or_else(|| named.dictionary.get(string.as_bytes()))?
                .clone(),
            _ => return None,
        };
    }
    None
}

/// The page the destination `value` leads to.
fn page(fetch: &Fetch<'_>, named: &Named, value: &Object) -> Option<Reference> {
    match explicit(fetch, named, value)?.first()? {
        Object::Reference(page) => Some(*page),
        _ => None,
    }
}

/// Whether the dictionary is a go-to action.
fn is_go_to(action: &Dictionary) -> bool {
    named_as(action, b"S", b"GoTo")
}

/// The page `holder` -- a bookmark, an annotation -- leads to by its
/// `/Dest`, else by its go-to action.
pub(super) fn target(fetch: &Fetch<'_>, named: &Named, holder: &Dictionary) -> Option<Reference> {
    if let Some(destination) = holder.get(b"Dest") {
        return page(fetch, named, destination);
    }
    let action = holder
        .get(b"A")
        .and_then(|action| value_dictionary(fetch, action))?;
    page(
        fetch,
        named,
        action.get(b"D").filter(|_| is_go_to(&action))?,
    )
}

/// `holder`'s `/Dest` and `/A` made to hold in a copy of the pages
/// `kept`: a destination to one of them made explicit, one to another
/// page, or one that leads nowhere, removed. An action of its own object
/// is changed in `overrides`, the copy's view of the source.
pub(super) fn settle(
    fetch: &Fetch<'_>,
    named: &Named,
    holder: &mut Dictionary,
    kept: &BTreeSet<Reference>,
    overrides: &mut BTreeMap<Reference, Arc<Indirect>>,
) {
    if let Some(destination) = holder.get(b"Dest").cloned() {
        match kept_explicit(fetch, named, &destination, kept) {
            Some(items) => holder.set("Dest", items),
            None => {
                holder.remove(b"Dest");
            }
        }
    }
    match holder.get(b"A").cloned() {
        Some(Object::Dictionary(action)) => match settled(fetch, named, action, kept) {
            Some(action) => holder.set("A", action),
            None => {
                holder.remove(b"A");
            }
        },
        Some(Object::Reference(reference)) => {
            if let Some(action) = dictionary(fetch, reference) {
                match settled(fetch, named, action, kept) {
                    Some(action) => {
                        overrides.insert(reference, Arc::new(Indirect::from(action)));
                    }
                    None => {
                        holder.remove(b"A");
                    }
                }
            }
        }
        _ => {}
    }
}

/// The explicit destination `value` names, where it leads to a page of
/// `kept`.
fn kept_explicit(
    fetch: &Fetch<'_>,
    named: &Named,
    value: &Object,
    kept: &BTreeSet<Reference>,
) -> Option<Vec<Object>> {
    let items = explicit(fetch, named, value)?;
    match items.first() {
        Some(Object::Reference(page)) if kept.contains(page) => Some(items),
        _ => None,
    }
}

/// `action` made to hold in a copy of the pages `kept`: a go-to action's
/// destination made explicit; none for one to another page.
fn settled(
    fetch: &Fetch<'_>,
    named: &Named,
    action: Dictionary,
    kept: &BTreeSet<Reference>,
) -> Option<Dictionary> {
    if !is_go_to(&action) {
        return Some(action);
    }
    let items = kept_explicit(fetch, named, action.get(b"D")?, kept)?;
    Some(action.with("D", items))
}

/// The named destinations to a page of `gone` removed from the draft:
/// the `/Names /Dests` tree written anew as one node of the names that
/// stay, the `/Dests` dictionary without them.
pub(super) fn prune_named(
    draft: &mut Edit<'_>,
    catalogue: Reference,
    named: &Named,
    gone: &BTreeSet<Reference>,
) {
    let (flat_tree, kept_dests) = {
        let fetch = |reference| draft.object(reference);
        let leads_gone =
            |value: &Object| page(&fetch, named, value).is_some_and(|page| gone.contains(&page));
        let flat_tree = named.tree.values().any(leads_gone).then(|| {
            let pairs: Vec<Object> = named
                .tree
                .iter()
                .filter(|(_, value)| !leads_gone(value))
                .flat_map(|(key, value)| {
                    [
                        Object::String(crate::object::String::new(key)),
                        value.clone(),
                    ]
                })
                .collect();
            (
                entry(&fetch, catalogue, b"Names"),
                Dictionary::new().with("Names", pairs),
            )
        });
        let kept_dests = named.dictionary.values().any(leads_gone).then(|| {
            let mut kept = Dictionary::new();
            for (key, value) in named
                .dictionary
                .iter()
                .filter(|(_, value)| !leads_gone(value))
            {
                kept.set(Name::new(key), value.clone());
            }
            (
                entry(&fetch, catalogue, b"Dests").and_then(|(at, _)| at),
                kept,
            )
        });
        (flat_tree, kept_dests)
    };
    if let Some((Some((at, holder)), root)) = flat_tree {
        put_entry(draft, catalogue, "Names", at, holder.with("Dests", root));
    }
    if let Some((at, kept)) = kept_dests {
        put_entry(draft, catalogue, "Dests", at, kept);
    }
}

/// What a deletion cuts from the live objects.
pub(super) struct Cut<'a> {
    /// The objects as they are now.
    fetch: &'a Fetch<'a>,
    /// The named destinations as they were.
    named: &'a Named,
    /// The pages deleted.
    gone: &'a BTreeSet<Reference>,
    /// Every object no live one may refer to any longer.
    dropped: &'a BTreeSet<Reference>,
}

impl<'a> Cut<'a> {
    /// What deleting the pages `gone` cuts: `dropped`.
    pub(super) fn new(
        fetch: &'a Fetch<'a>,
        named: &'a Named,
        gone: &'a BTreeSet<Reference>,
        dropped: &'a BTreeSet<Reference>,
    ) -> Self {
        Self {
            fetch,
            named,
            gone,
            dropped,
        }
    }

    /// Whether the destination `value` leads to a page that is gone.
    fn leads_gone(&self, value: &Object) -> bool {
        page(self.fetch, self.named, value).is_some_and(|page| self.gone.contains(&page))
    }

    /// Whether `value` is, as a whole, an explicit destination or a go-to
    /// action that leads to a page that is gone, or a reference of the
    /// structure tree (section 14.7.5) to what is cut: an object
    /// reference whose `/Obj` is cut, a marked-content reference whose
    /// `/Pg` is gone.
    pub(super) fn void(&self, value: &Object) -> bool {
        match value {
            Object::Array(items) => {
                matches!(items.as_slice(), [Object::Reference(page), Object::Name(_), ..] if self.gone.contains(page))
            }
            Object::Dictionary(entries) => {
                let cut = |key: &[u8], among: &BTreeSet<Reference>| {
                    entries
                        .reference(key)
                        .is_some_and(|reference| among.contains(&reference))
                };
                if named_as(entries, b"Type", b"OBJR") {
                    cut(b"Obj", self.dropped)
                } else if named_as(entries, b"Type", b"MCR") {
                    cut(b"Pg", self.gone)
                } else {
                    is_go_to(entries)
                        && entries
                            .get(b"D")
                            .is_some_and(|destination| self.leads_gone(destination))
                }
            }
            _ => false,
        }
    }

    /// `indirect` with what is cut taken out, where that changes it.
    pub(super) fn scrubbed(&self, indirect: &Indirect) -> Option<Indirect> {
        match indirect {
            Indirect::Object(object) => {
                let mut object = object.clone();
                self.scrub(&mut object).then_some(Indirect::Object(object))
            }
            Indirect::Stream(stream) => {
                let mut entries = stream.dictionary().clone();
                self.scrub_dictionary(&mut entries)
                    .then(|| Indirect::Stream(Stream::new(entries, stream.data().to_vec())))
            }
        }
    }

    /// Whether `value` goes as a whole: a reference to what is cut, or
    /// what is void.
    fn cut_away(&self, value: &Object) -> bool {
        matches!(value, Object::Reference(reference) if self.dropped.contains(reference))
            || self.void(value)
    }

    /// `value` with what is cut taken out: what goes as a whole dropped,
    /// as an array's item or a dictionary's entry; whether it changed.
    fn scrub(&self, value: &mut Object) -> bool {
        match value {
            Object::Array(items) => {
                let count = items.len();
                items.retain(|item| !self.cut_away(item));
                let mut changed = items.len() != count;
                for item in items.iter_mut() {
                    changed |= self.scrub(item);
                }
                changed
            }
            Object::Dictionary(entries) => self.scrub_dictionary(entries),
            _ => false,
        }
    }

    /// The dictionary `entries` with what is cut taken out: its `/Dest`
    /// where that leads to a page gone, and where it is a structure
    /// element whose `/Pg` is gone, what its `/K` holds of that page;
    /// whether it changed.
    fn scrub_dictionary(&self, entries: &mut Dictionary) -> bool {
        let page_gone = entries
            .reference(b"Pg")
            .is_some_and(|page| self.gone.contains(&page));
        let mut kept = Dictionary::new();
        for (key, value) in entries.entries() {
            let value = match key.as_bytes() {
                b"Dest" if self.leads_gone(value) => None,
                b"K" if page_gone => off_page(value),
                _ => Some(value.clone()),
            };
            if let Some(mut value) = value.filter(|value| !self.cut_away(value)) {
                self.scrub(&mut value);
                kept.set(key.clone(), value);
            }
        }
        let changed = kept != *entries;
        *entries = kept;
        changed
    }
}

/// A structure element's `/K` `kids` without what lies on the element's
/// own page: a marked-content identifier, or a marked-content or object
/// reference without a `/Pg` of its own (section 14.7.5); none where it
/// is one of those.
fn off_page(kids: &Object) -> Option<Object> {
    match kids {
        Object::Array(items) => Some(Object::Array(
            items
                .iter()
                .filter(|kid| !on_element_page(kid))
                .cloned()
                .collect(),
        )),
        kid => (!on_element_page(kid)).then(|| kid.clone()),
    }
}

/// Whether the item `kid` of a structure element's `/K` lies on the
/// element's own page.
fn on_element_page(kid: &Object) -> bool {
    match kid {
        Object::Integer(_) => true,
        Object::Dictionary(entries) => {
            (named_as(entries, b"Type", b"MCR") || named_as(entries, b"Type", b"OBJR"))
                && entries.get(b"Pg").is_none()
        }
        _ => false,
    }
}
