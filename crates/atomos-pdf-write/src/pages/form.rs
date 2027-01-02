// SPDX-License-Identifier: Apache-2.0

//! The interactive form (ISO 32000-2 section 12.7): its fields' tree
//! walked from `/AcroForm /Fields`, each field once, at most [`DEPTH`]
//! deep, pruned of the widgets a page operation does not keep; and the
//! forms of several documents joined into one.

use std::collections::{BTreeMap, BTreeSet};

use super::tree::DEPTH;
use super::{
    Fetch, dictionary, entry, named_as, put_entry, references, resolve, rewrite, value_dictionary,
};
use crate::draft::Edit;
use crate::object::{Dictionary, Object, Reference};

/// What a page operation does to a form.
#[derive(Debug)]
pub(super) struct Fields {
    /// Where the form is: its own object, or inline in the catalogue; and
    /// its dictionary.
    pub(super) form: (Option<Reference>, Dictionary),
    /// How many root fields the form has.
    count: usize,
    /// The root fields that stay.
    pub(super) roots: Vec<Reference>,
    /// The root fields that hold a widget of the pages kept.
    pub(super) carried: Vec<Reference>,
    /// The fields and widgets that go.
    pub(super) removed: BTreeSet<Reference>,
    /// The fields that stay with fewer kids.
    pub(super) rewrites: Vec<(Reference, Dictionary)>,
    /// The signature fields that hold a signature.
    pub(super) signed: Vec<Reference>,
}

/// What a field's walk says of it.
#[derive(Debug, Clone, Copy, Default)]
struct Status {
    /// It goes: a widget lost, or a field all of whose kids go.
    removed: bool,
    /// It is, or holds, a widget of the pages kept.
    carries: bool,
}

/// The walk of a fields' tree.
struct Pruning<'a> {
    /// The objects.
    fetch: &'a Fetch<'a>,
    /// Whether a field or widget is lost by the operation.
    lost: &'a dyn Fn(Reference, &Dictionary) -> bool,
    /// The annotations of the pages kept.
    kept: &'a BTreeSet<Reference>,
    /// What the walk said of each field reached.
    statuses: BTreeMap<Reference, Status>,
    /// The fields that stay with fewer kids.
    rewrites: Vec<(Reference, Dictionary)>,
    /// The signature fields that hold a signature.
    signed: Vec<Reference>,
}

impl Pruning<'_> {
    /// What the walk says of field `reference`, `depth` below the form.
    fn visit(&mut self, reference: Reference, depth: usize) -> Status {
        if let Some(status) = self.statuses.get(&reference) {
            return *status;
        }
        // A cycle reaches the field again as one that stays.
        self.statuses.insert(reference, Status::default());
        let Some(node) = dictionary(self.fetch, reference) else {
            return Status::default();
        };
        if named_as(&node, b"FT", b"Sig") && node.get(b"V").is_some() {
            self.signed.push(reference);
        }
        let mut status = Status {
            removed: (self.lost)(reference, &node),
            carries: self.kept.contains(&reference),
        };
        let kids: Vec<Reference> = references(self.fetch, node.get(b"Kids"))
            .into_iter()
            .filter(|_| depth < DEPTH)
            .collect();
        if !kids.is_empty() {
            let statuses: Vec<(Reference, Status)> = kids
                .iter()
                .map(|kid| (*kid, self.visit(*kid, depth + 1)))
                .collect();
            let staying: Vec<Object> = statuses
                .iter()
                .filter(|(_, status)| !status.removed)
                .map(|(kid, _)| Object::Reference(*kid))
                .collect();
            status.removed |= staying.is_empty();
            status.carries |= statuses.iter().any(|(_, status)| status.carries);
            if !status.removed && staying.len() != kids.len() {
                self.rewrites.push((reference, node.with("Kids", staying)));
            }
        }
        self.statuses.insert(reference, status);
        status
    }
}

/// The form of the document of `catalogue` pruned: a field goes where
/// `lost` says it does, or where all its kids go; `kept` are the
/// annotations of the pages kept. None where the document has no form.
pub(super) fn prune(
    fetch: &Fetch<'_>,
    catalogue: Reference,
    lost: &dyn Fn(Reference, &Dictionary) -> bool,
    kept: &BTreeSet<Reference>,
) -> Option<Fields> {
    let form = entry(fetch, catalogue, b"AcroForm")?;
    let all = references(fetch, form.1.get(b"Fields"));
    let mut pruning = Pruning {
        fetch,
        lost,
        kept,
        statuses: BTreeMap::new(),
        rewrites: Vec::new(),
        signed: Vec::new(),
    };
    let statuses: Vec<(Reference, Status)> = all
        .iter()
        .map(|root| (*root, pruning.visit(*root, 1)))
        .collect();
    Some(Fields {
        form,
        count: all.len(),
        roots: statuses
            .iter()
            .filter(|(_, status)| !status.removed)
            .map(|(root, _)| *root)
            .collect(),
        carried: statuses
            .iter()
            .filter(|(_, status)| !status.removed && status.carries)
            .map(|(root, _)| *root)
            .collect(),
        removed: pruning
            .statuses
            .iter()
            .filter(|(_, status)| status.removed)
            .map(|(field, _)| *field)
            .collect(),
        rewrites: pruning.rewrites,
        signed: pruning.signed,
    })
}

/// Whether a field is one of variable text (section 12.7.4.3), whose
/// appearance its `/DA` gives: a text field or a choice field.
pub(super) fn is_variable_text(field: &Dictionary) -> bool {
    named_as(field, b"FT", b"Tx") || named_as(field, b"FT", b"Ch")
}

/// Whether an annotation is a widget.
pub(super) fn is_widget(annotation: &Dictionary) -> bool {
    named_as(annotation, b"Subtype", b"Widget")
}

/// The pruned form written into the draft: the fields that stay with
/// fewer kids, and `/Fields` where a root field went.
pub(super) fn write_pruned(draft: &mut Edit<'_>, catalogue: Reference, fields: &Fields) {
    for (reference, field) in &fields.rewrites {
        rewrite(draft, *reference, field.clone());
    }
    if fields.roots.len() != fields.count {
        let (at, form) = fields.form.clone();
        let roots: Vec<Object> = fields
            .roots
            .iter()
            .copied()
            .map(Object::Reference)
            .collect();
        put_entry(draft, catalogue, "AcroForm", at, form.with("Fields", roots));
    }
}

/// The names (`/T`) of the root fields of `form`.
pub(super) fn root_names(fetch: &Fetch<'_>, form: &Dictionary) -> BTreeSet<Vec<u8>> {
    references(fetch, form.get(b"Fields"))
        .into_iter()
        .filter_map(|root| match dictionary(fetch, root)?.get(b"T")? {
            Object::String(name) => Some(name.as_bytes().to_vec()),
            _ => None,
        })
        .collect()
}

/// `name` with the first suffix `_2`, `_3`, ... that makes it a name not
/// `used`; a name in UTF-16 takes the suffix in UTF-16.
pub(super) fn renamed(name: &[u8], used: &BTreeSet<Vec<u8>>) -> Vec<u8> {
    // Among one more suffix than there are names, one is free: the loop
    // ends.
    let mut number = 2_usize;
    loop {
        let suffix = format!("_{number}");
        let mut candidate = name.to_vec();
        if name.starts_with(&[0xfe, 0xff]) {
            candidate.extend(suffix.encode_utf16().flat_map(u16::to_be_bytes));
        } else {
            candidate.extend_from_slice(suffix.as_bytes());
        }
        if !used.contains(&candidate) {
            return candidate;
        }
        number += 1;
    }
}

/// The form's own entries a copy takes from `form`: `/DR` with each kind
/// of resource inline, `/DA`, `/Q` and `/NeedAppearances`.
pub(super) fn entries(fetch: &Fetch<'_>, form: &Dictionary) -> Dictionary {
    let mut entries = Dictionary::new();
    if let Some(resources) = form.get(b"DR") {
        entries.set("DR", flattened(fetch, resources));
    }
    for key in ["DA", "Q", "NeedAppearances"] {
        if let Some(value) = form
            .get(key.as_bytes())
            .and_then(|value| resolve(fetch, value))
        {
            entries.set(key, value);
        }
    }
    entries
}

/// The resource dictionary `resources` with each kind of resource inline.
fn flattened(fetch: &Fetch<'_>, resources: &Object) -> Dictionary {
    let mut flat = Dictionary::new();
    for (kind, value) in value_dictionary(fetch, resources)
        .unwrap_or_default()
        .entries()
    {
        match value_dictionary(fetch, value) {
            Some(inline) => flat.set(kind.clone(), inline),
            None => flat.set(kind.clone(), value.clone()),
        }
    }
    flat
}

/// The form entries `from` joined into `into`: `/DR` merged kind by kind,
/// a name `into` already gives kept; `/NeedAppearances` set where either
/// sets it; another entry taken where `into` has none.
pub(super) fn join_entries(into: &mut Dictionary, from: &Dictionary) {
    for (key, value) in from.entries() {
        match key.as_bytes() {
            b"DR" => {
                let mut resources = match into.get(b"DR") {
                    Some(Object::Dictionary(resources)) => resources.clone(),
                    _ => Dictionary::new(),
                };
                for (kind, named) in value
                    .as_dictionary()
                    .into_iter()
                    .flat_map(Dictionary::entries)
                {
                    let joined = match (resources.get(kind.as_bytes()), named) {
                        (Some(Object::Dictionary(have)), Object::Dictionary(give)) => {
                            // What `into` names already, `unjoined` left out.
                            let mut have = have.clone();
                            for (name, resource) in give.entries() {
                                have.set(name.clone(), resource.clone());
                            }
                            Object::Dictionary(have)
                        }
                        (have, give) => have.unwrap_or(give).clone(),
                    };
                    resources.set(kind.clone(), joined);
                }
                into.set("DR", resources);
            }
            b"NeedAppearances" => {
                if *value == Object::Boolean(true) {
                    into.set("NeedAppearances", true);
                }
            }
            _ => {
                if into.get(key.as_bytes()).is_none() {
                    into.set(key.clone(), value.clone());
                }
            }
        }
    }
}

/// The form entries `entries` of a source without the resources whose
/// kind and name `joined` already gives: what joining them would add, so
/// that a copy takes no resource the joined form does not keep.
pub(super) fn unjoined(joined: &Dictionary, mut entries: Dictionary) -> Dictionary {
    let (Some(Object::Dictionary(have)), Some(Object::Dictionary(give))) =
        (joined.get(b"DR"), entries.get(b"DR"))
    else {
        return entries;
    };
    let mut kept = Dictionary::new();
    for (kind, named) in give.entries() {
        let had = have.get(kind.as_bytes());
        if let (Some(Object::Dictionary(had)), Object::Dictionary(given)) = (had, named) {
            let rest = given
                .entries()
                .filter(|(name, _)| had.get(name.as_bytes()).is_none())
                .fold(Dictionary::new(), |rest, (name, resource)| {
                    rest.with(name.clone(), resource.clone())
                });
            kept.set(kind.clone(), rest);
        } else if had.is_none() {
            kept.set(kind.clone(), named.clone());
        }
    }
    entries.set("DR", kept);
    entries
}

/// A form as the forms of several documents are joined into it.
#[derive(Debug, Default)]
pub(super) struct Joined {
    /// The names of its root fields.
    pub(super) names: BTreeSet<Vec<u8>>,
    /// Its own entries (`/DR`, `/DA`, `/Q`, `/NeedAppearances`).
    pub(super) form: Dictionary,
}

/// The root fields `fields`, copied into the draft, added to its form,
/// whose own entries are from now on `entries`; the form made where the
/// draft had none.
pub(super) fn join(
    draft: &mut Edit<'_>,
    catalogue: Reference,
    form: Option<(Option<Reference>, Dictionary)>,
    fields: &[Reference],
    entries: &Dictionary,
) {
    let (at, mut form) = form.unwrap_or_default();
    let roots: Vec<Object> = references(&|reference| draft.object(reference), form.get(b"Fields"))
        .into_iter()
        .chain(fields.iter().copied())
        .map(Object::Reference)
        .collect();
    for (key, value) in entries.entries() {
        form.set(key.clone(), value.clone());
    }
    form.set("Fields", roots);
    put_entry(draft, catalogue, "AcroForm", at, form);
}
