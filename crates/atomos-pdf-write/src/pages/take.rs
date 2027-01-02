// SPDX-License-Identifier: Apache-2.0

//! Pages copied from a source into another numbering -- a draft's, or a
//! new document's -- through [`Copier`], with what they reach and nothing
//! more: every page of the source not copied, its tree's nodes, its
//! catalogue, its structure tree, the annotations of pages not copied,
//! the fields that lose their last widget and the bookmarks not taken are
//! the copy's boundary. What the copy reads of the source is the source
//! as it is, with the changes that make it hold in the copy laid over it:
//! each link and bookmark's destination made explicit or removed, each
//! field's kids pruned, each signed field without its value, each root
//! field another source's root field has the name of renamed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::destinations::{Named, settle};
use super::labels::{self, Label};
use super::outline::{self, Branch, Outline};
use super::tree::{self, Leaf, Tree, walk};
use super::{
    Fetch, Loses, Source, Unperformed, annotations, dictionary, form, losses, resolve, say,
    with_entry,
};
use crate::copy::{Becomes, Copier};
use crate::object::{self, Dictionary, Indirect, Object, Reference};
use crate::overlay::Exhausted;
use crate::permissions::{Kind, permits};

/// The page entries a copied page leaves behind: its `/Parent`, which the
/// copy's tree gives it; its beads and its place in the structure tree,
/// which are not copied.
const LEFT: [&[u8]; 3] = [b"Parent", b"B", b"StructParents"];

/// What a copy takes besides the pages.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Wanted {
    /// The bookmarks that lead into the copy.
    pub(super) outline: bool,
    /// The document information.
    pub(super) information: bool,
}

/// What a copy made.
#[derive(Debug)]
pub(super) struct Taken {
    /// The copied pages, in order, each its `/Parent` the copy's root.
    pub(super) pages: Vec<Reference>,
    /// Every object the copy made, the pages among them.
    pub(super) objects: BTreeMap<Reference, Indirect>,
    /// The copied root fields.
    pub(super) fields: Vec<Reference>,
    /// The copied bookmarks, where any is.
    pub(super) outline: Option<Branch>,
    /// Every copied bookmark, whose links the copy writes anew.
    pub(super) bookmarks: Vec<Reference>,
    /// The copied pages' labels, where the source has any.
    pub(super) labels: Option<Vec<Label>>,
    /// The copied document information, where it was wanted.
    pub(super) information: Option<Reference>,
    /// What the copy costs.
    pub(super) loses: Vec<Loses>,
}

/// The changes laid over the source for a copy, and its boundary.
#[derive(Debug, Default)]
struct Preparation {
    /// The changed objects, by their source reference.
    overrides: BTreeMap<Reference, Arc<Indirect>>,
    /// The source objects the copy never reaches.
    boundary: Vec<Reference>,
    /// The root fields copied.
    fields: Vec<Reference>,
    /// The form's own entries the joined form does not have yet, as the
    /// source holds them.
    form: Dictionary,
    /// The source's outline.
    outline: Outline,
    /// Which of its bookmarks are taken.
    taken: Vec<bool>,
}

/// The pages `indexes` of `source` copied, numbered by `allocate`, each
/// page's `/Parent` the node `parent`, with what `wanted` names; their
/// form joined into `joined`, a root field whose name it has renamed.
/// Every way pages leave a source passes here: asked first of the
/// source's access ([`Kind::Extraction`]), before a number is taken.
pub(super) fn take(
    source: Source<'_>,
    indexes: &[usize],
    allocate: &mut dyn FnMut() -> Result<Reference, Exhausted>,
    parent: Reference,
    wanted: Wanted,
    joined: &mut form::Joined,
) -> Result<Taken, Unperformed> {
    permits(&source.restrictions(), &Kind::Extraction)?;
    let fetch = |reference| source.object(reference);
    let catalogue = source.catalogue();
    let tree = walk(&fetch, catalogue)?;
    tree.check(indexes)?;
    let chosen: Vec<&Leaf> = indexes
        .iter()
        .filter_map(|index| tree.pages.get(*index))
        .collect();
    let kept: BTreeSet<Reference> = chosen.iter().map(|leaf| leaf.reference).collect();
    let pages = allocated(allocate, chosen.len())?;
    let prepared = prepare(&fetch, catalogue, &tree, &kept, wanted, joined);
    let mut loses = losses(&source.restrictions());
    if dictionary(&fetch, catalogue).is_some_and(|entries| entries.get(b"StructTreeRoot").is_some())
    {
        say(&mut loses, Loses::Structure);
    }
    let labels = labels::read(&fetch, catalogue, tree.pages.len()).map(|labels| {
        indexes
            .iter()
            .filter_map(|index| labels.get(*index).cloned())
            .collect()
    });
    let view = |reference: Reference| {
        prepared
            .overrides
            .get(&reference)
            .cloned()
            .or_else(|| fetch(reference))
    };
    let mut copier = Copier::new(&view, allocate);
    for leaf in &tree.pages {
        copier.bound(leaf.reference, Becomes::Nothing);
    }
    for (leaf, page) in chosen.iter().zip(&pages) {
        copier.bound(leaf.reference, Becomes::Object(*page));
    }
    for reference in std::iter::once(tree.root)
        .chain(tree.nodes.iter().copied())
        .chain(prepared.boundary.iter().copied())
    {
        copier.bound(reference, Becomes::Nothing);
    }
    let mut objects = BTreeMap::new();
    for (leaf, page) in chosen.iter().zip(&pages) {
        let mut own = tree::explicit(
            &dictionary(&fetch, leaf.reference).unwrap_or_default(),
            &leaf.inherited,
        );
        for key in LEFT {
            own.remove(key);
        }
        // An annotation that does not exist is no item of the copy's.
        let present: Vec<Object> = annotations(&fetch, leaf.reference)
            .into_iter()
            .filter(|annotation| view(*annotation).is_some())
            .map(Object::Reference)
            .collect();
        let present = Some(present).filter(|present| !present.is_empty());
        own.set("Annots", present.map_or(Object::Null, Object::Array));
        let mut copy = copier.renumbered(Indirect::from(own))?;
        with_entry(&mut copy, "Parent", parent);
        objects.insert(*page, copy);
    }
    let mut fields = Vec::new();
    for root in &prepared.fields {
        fields.extend(copied(copier.reference(*root)?));
    }
    let form = copier.renumbered(Indirect::from(prepared.form.clone()))?;
    form::join_entries(
        &mut joined.form,
        form.dictionary().unwrap_or(&Dictionary::new()),
    );
    let mut bookmarks = Vec::new();
    for (reference, take) in prepared.outline.references().zip(&prepared.taken) {
        bookmarks.push(if *take {
            copied(copier.reference(reference)?)
        } else {
            None
        });
    }
    let information = match source.information().filter(|_| wanted.information) {
        Some(information) => copied(copier.reference(information)?),
        None => None,
    };
    objects.extend(copier.finish()?);
    let outline = outline::assemble(&prepared.outline, &bookmarks, &mut objects);
    Ok(Taken {
        pages,
        objects,
        fields,
        outline,
        bookmarks: bookmarks.into_iter().flatten().collect(),
        labels,
        information,
        loses,
    })
}

/// `count` numbers handed out by `allocate`.
fn allocated(
    allocate: &mut dyn FnMut() -> Result<Reference, Exhausted>,
    count: usize,
) -> Result<Vec<Reference>, Exhausted> {
    (0..count).map(|_| allocate()).collect()
}

/// The copy's reference, where there is one.
fn copied(becomes: Becomes) -> Option<Reference> {
    match becomes {
        Becomes::Object(copy) => Some(copy),
        Becomes::Nothing => None,
    }
}

/// The changes laid over the source for a copy of the pages `kept` of
/// `tree`, and its boundary.
fn prepare(
    fetch: &Fetch<'_>,
    catalogue: Reference,
    tree: &Tree,
    kept: &BTreeSet<Reference>,
    wanted: Wanted,
    joined: &mut form::Joined,
) -> Preparation {
    let mut prepared = Preparation::default();
    let mut carried = BTreeSet::new();
    let mut others = BTreeSet::new();
    for leaf in &tree.pages {
        let into = if kept.contains(&leaf.reference) {
            &mut carried
        } else {
            &mut others
        };
        into.extend(annotations(fetch, leaf.reference));
    }
    prepared.boundary.extend(others.difference(&carried));
    prepared.boundary.push(catalogue);
    if let Some(structure) =
        dictionary(fetch, catalogue).and_then(|entries| entries.reference(b"StructTreeRoot"))
    {
        prepared.boundary.push(structure);
    }
    let named = Named::read(fetch, catalogue);
    for annotation in &carried {
        amend(
            fetch,
            &mut prepared.overrides,
            *annotation,
            |holder, overrides| {
                settle(fetch, &named, holder, kept, overrides);
            },
        );
    }
    let lost = |reference: Reference, node: &Dictionary| {
        form::is_widget(node) && !carried.contains(&reference)
    };
    if let Some(fields) = form::prune(fetch, catalogue, &lost, &carried) {
        prepare_fields(fetch, &mut prepared, &fields, joined);
    }
    if wanted.outline {
        prepared.outline = outline::read(fetch, catalogue);
        prepared.taken = outline::plan(
            fetch,
            &named,
            &prepared.outline,
            kept,
            &mut prepared.overrides,
        );
        let untaken = prepared
            .outline
            .references()
            .zip(&prepared.taken)
            .filter(|(_, take)| !**take);
        prepared
            .boundary
            .extend(untaken.map(|(reference, _)| reference));
    }
    prepared
}

/// The fields' changes laid over the source: each field's kids pruned,
/// each signed field without its value, each copied root field whose name
/// `joined` has renamed; the copied root fields and the form's entries
/// noted.
fn prepare_fields(
    fetch: &Fetch<'_>,
    prepared: &mut Preparation,
    fields: &form::Fields,
    joined: &mut form::Joined,
) {
    prepared.boundary.extend(fields.removed.iter().copied());
    for (reference, field) in &fields.rewrites {
        let kids = field.get(b"Kids").cloned().unwrap_or(Object::Null);
        amend(fetch, &mut prepared.overrides, *reference, |entries, _| {
            entries.set("Kids", kids);
        });
    }
    for signed in &fields.signed {
        amend(fetch, &mut prepared.overrides, *signed, |entries, _| {
            entries.remove(b"V");
        });
    }
    if fields.carried.is_empty() {
        return;
    }
    let appearance = fields
        .form
        .1
        .get(b"DA")
        .and_then(|value| resolve(fetch, value));
    let mut names = BTreeSet::new();
    for root in &fields.carried {
        let field = dictionary(fetch, *root).unwrap_or_default();
        let name = match field.get(b"T") {
            Some(Object::String(name)) => Some(name.as_bytes().to_vec()),
            _ => None,
        };
        let clashing = name.clone().filter(|name| joined.names.contains(name));
        let renamed = clashing.map(|name| {
            let avoided: BTreeSet<Vec<u8>> = joined.names.union(&names).cloned().collect();
            form::renamed(&name, &avoided)
        });
        // A field of variable text takes the form's default appearance as
        // its own: another document's form may have another.
        let variable = form::is_variable_text(&field) && field.get(b"DA").is_none();
        let own = appearance.clone().filter(|_| variable);
        if renamed.is_some() || own.is_some() {
            let text = renamed
                .clone()
                .map(|name| Object::String(object::String::new(&name)));
            amend(fetch, &mut prepared.overrides, *root, |entries, _| {
                for (key, value) in [("T", text), ("DA", own)] {
                    if let Some(value) = value {
                        entries.set(key, value);
                    }
                }
            });
        }
        names.extend(renamed.or(name));
    }
    joined.names.extend(names);
    prepared.fields.clone_from(&fields.carried);
    prepared.form = form::unjoined(&joined.form, form::entries(fetch, &fields.form.1));
}

/// Object `reference` of the source, as `overrides` already changed it or
/// as the source holds it, changed by `change` and laid over the source.
fn amend(
    fetch: &Fetch<'_>,
    overrides: &mut BTreeMap<Reference, Arc<Indirect>>,
    reference: Reference,
    change: impl FnOnce(&mut Dictionary, &mut BTreeMap<Reference, Arc<Indirect>>),
) {
    let current = overrides
        .get(&reference)
        .and_then(|object| object.dictionary().cloned())
        .or_else(|| dictionary(fetch, reference));
    if let Some(mut entries) = current {
        change(&mut entries, overrides);
        overrides.insert(reference, Arc::new(Indirect::from(entries)));
    }
}
