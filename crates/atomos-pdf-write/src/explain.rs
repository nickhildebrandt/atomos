// SPDX-License-Identifier: Apache-2.0

//! What a change is: whether the kinds of change an object of an update
//! was written by name everything the update writes of it, read from the
//! object as the file last saved holds it and where the file holds it --
//! so that a kind is what a change is, not only what it is called (ISO
//! 32000-2 Table 257, Table 22; decision 0254 section 6).
//!
//! Each kind names what it may write of an object the file holds:
//!
//! - an annotation: an annotation that is no form field's, and a page's
//!   `/Annots`, where no field's widget leaves it; a stamp the same of a
//!   stamp;
//! - a form field's value, or a signature in an existing field: the
//!   field of that fully qualified name -- its `/V`, `/AP` and `/AS`
//!   alone, and no `/V` of a field already signed -- the objects its
//!   `/V` and `/AP` refer to, but a signed field's value, and the form's
//!   `/NeedAppearances`, `/DA`, `/DR`; a signature its `/SigFlags` too;
//! - a signature in a new field, or validation data: the form's `/Fields`
//!   and a page's `/Annots` grown at their ends by new signature fields
//!   alone, none with `/Kids` or a `/Parent` -- for validation data each
//!   a document timestamp's, its value a new document timestamp, its
//!   widget of no area and no appearance -- and the form's `/SigFlags`;
//! - validation data: the catalogue's `/DSS` added, or grown, and a DSS,
//!   a VRI dictionary, a VRI entry, their `/Certs`, `/OCSPs`, `/CRLs`,
//!   `/Cert`, `/OCSP`, `/CRL` arrays and the streams in them, and a VRI
//!   entry's `/TS`, each found by its place below the catalogue's `/DSS`
//!   and reached by nothing outside it, grown by the keys of a DSS, a
//!   VRI dictionary and a VRI entry alone, an array at its end, a stream
//!   kept; the catalogue's `/Extensions` grown;
//! - a page template: a page tree node's `/Kids` grown by new pages, each
//!   a copy of a template the catalogue's `/Names` names, its `/Count` by
//!   as many;
//! - an arrangement: the page tree's `/Kids`, `/Count`, `/Parent` and
//!   inheritable attributes, where every page keeps the resources, media
//!   box and crop box it had; a page's `/Rotate`; a page or a node
//!   deleted; the outline; and the catalogue's `/Pages`, `/Outlines` and
//!   `/PageLabels`;
//! - metadata: the document information dictionary, the catalogue's
//!   `/Metadata` and the stream it names, and the trailer's `/Info`.
//!
//! A new object -- a number the draft's counter handed out at which no
//! revision of the file holds an object and to which nothing the file
//! reaches refers -- is written by any kind: what it changes of the
//! document is the reference to it, which an object the file holds
//! takes. An object nothing reaches once the update is made is no part
//! of the document, and is written or deleted by any kind. A number the
//! file frees, or refers to with no object there, is neither: an object
//! written there is asked as [`Kind::Other`]. An object written beyond
//! what its kinds name is asked as [`Kind::Other`] too. A form field, and
//! each object its value and appearance refer to, is asked as a change
//! of the value of each field name it is read by, so that every lock of
//! each is asked; the encryption dictionary, and what it refers to, as a
//! change of the protection.
//!
//! The reading is made only for a document something restricts: where
//! nothing does, every kind is permitted, [`Kind::Other`] among them.
//! It reads the whole of what the file and the update reach, twice.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use atomos_pdf_syntax::document::Document;

use crate::incremental::Entry;
use crate::object::{Dictionary, Indirect, Name, Object, Reference, read_indirect};
use crate::pages::tree_of;
use crate::permissions::{Kind, walk_form};

/// How many objects the catalogue's `/DSS` and `/Names` `/Templates` are
/// read to: an object past is no validation data, no template.
const MOST_READ: usize = 65_536;

/// How deep the templates' name tree is read.
const DEEPEST_NAME_NODE: usize = 64;

/// The inheritable attributes an arrangement keeps of every page (section
/// 7.7.3.4): all but the rotation, which an arrangement sets.
const KEPT: [&[u8]; 3] = [b"Resources", b"MediaBox", b"CropBox"];

/// The keys a DSS, a VRI dictionary's entry or the two grow by (ISO
/// 32000-2 Table 261, Table 262), beside a VRI dictionary's keys.
const VALIDATION_KEYS: [&[u8]; 10] = [
    b"Type", b"VRI", b"Certs", b"OCSPs", b"CRLs", b"Cert", b"OCSP", b"CRL", b"TU", b"TS",
];

/// The objects of a document as the reading reads them.
type Fetch<'a> = dyn Fn(Reference) -> Option<Arc<Indirect>> + 'a;

/// The update being read: what it writes, the numbers the draft's counter
/// handed out, and the trailer's `/Info` it gives.
pub(crate) struct Update<'a> {
    /// What it writes.
    pub(crate) entries: &'a [Entry],
    /// The numbers the draft's counter handed out, from the first to the
    /// next.
    pub(crate) handed: (u32, u32),
    /// The trailer's `/Info` once it is made.
    pub(crate) information: Option<Reference>,
}

/// Where the file as last saved holds each object a kind of change may
/// write, and what the update reaches.
#[derive(Debug, Default)]
pub(crate) struct Places {
    /// The catalogue.
    catalogue: u32,
    /// The interactive form's dictionary, where the catalogue refers to it.
    form: Option<u32>,
    /// The form's `/Fields`, where it is an indirect array.
    fields_array: Option<u32>,
    /// The form's fields, each with the fully qualified names it is read
    /// by.
    fields: BTreeMap<u32, BTreeSet<Arc<str>>>,
    /// The objects a field's `/V` and `/AP` refer to, with the field's
    /// names.
    parts: BTreeMap<u32, BTreeSet<Arc<str>>>,
    /// The fields signed: a signature field holding a `/V` or inheriting
    /// one, and the objects the values they hold are.
    signed: BTreeSet<u32>,
    /// The page tree's nodes, its root among them.
    nodes: BTreeSet<u32>,
    /// Its pages.
    pages: BTreeSet<u32>,
    /// Whether every page of the page tree the update leaves is read, and
    /// keeps the attributes [`KEPT`] it had.
    kept: bool,
    /// The pages' `/Annots`, where indirect arrays.
    annotations: BTreeSet<u32>,
    /// The trailer's `/Info`.
    information: Option<u32>,
    /// The catalogue's `/Metadata`.
    metadata: Option<u32>,
    /// The validation data, found by its place.
    validation: BTreeSet<u32>,
    /// The templates, without their `/Type` and `/Parent`.
    templates: Vec<Dictionary>,
    /// The encryption dictionary and what it refers to.
    protection: BTreeSet<u32>,
    /// The numbers the draft's counter handed out, from the first to the
    /// next.
    handed: (u32, u32),
    /// The objects the file holds, by number.
    held: BTreeMap<u32, Reference>,
    /// Every number the file reaches, no object there or one.
    referenced: BTreeSet<u32>,
    /// Every number the document reaches once the update is made.
    reached: BTreeSet<u32>,
    /// The objects the update writes, by number; none for one it deletes.
    written: BTreeMap<u32, Option<Arc<Indirect>>>,
}

impl Places {
    /// The places of `base`, the file as last saved, whose catalogue is
    /// `catalogue`, and what `update` makes of it.
    pub(crate) fn of(base: &Document, catalogue: Reference, update: &Update<'_>) -> Self {
        let cross_reference = base.cross_reference();
        let read =
            |reference: Reference| read_indirect(cross_reference, reference).ok().map(Arc::new);
        let written: BTreeMap<u32, Option<Arc<Indirect>>> = update
            .entries
            .iter()
            .map(|entry| (entry.reference.number, entry.object.clone()))
            .collect();
        let now = |reference: Reference| match written.get(&reference.number) {
            Some(object) => object.clone(),
            None => read(reference),
        };
        let trailer = |key: &[u8]| {
            cross_reference
                .trailer()
                .and_then(|trailer| trailer.reference(key))
                .map(|identifier| Reference {
                    number: identifier.number,
                    generation: u16::try_from(identifier.generation).unwrap_or(u16::MAX),
                })
        };
        let (information, encryption) = (trailer(b"Info"), trailer(b"Encrypt"));
        let catalogue_dictionary = dictionary(&read, catalogue).unwrap_or_default();
        let mut places = Self {
            catalogue: catalogue.number,
            handed: update.handed,
            held: cross_reference
                .identifiers()
                .into_iter()
                .map(|identifier| {
                    let reference = Reference {
                        number: identifier.number,
                        generation: u16::try_from(identifier.generation).unwrap_or(u16::MAX),
                    };
                    (identifier.number, reference)
                })
                .collect(),
            information: information.map(|information| information.number),
            metadata: catalogue_dictionary
                .reference(b"Metadata")
                .map(|metadata| metadata.number),
            templates: templates(&read, &catalogue_dictionary),
            protection: encryption.map_or_else(BTreeSet::new, |encryption| {
                reach(&read, &[encryption], None)
            }),
            ..Self::default()
        };
        places.read_form(base, &read, &catalogue_dictionary);
        places.read_pages(&read, &now, catalogue);
        let roots: Vec<Reference> = [Some(catalogue), information, encryption]
            .into_iter()
            .flatten()
            .collect();
        let outside = reach(&read, &roots, Some(catalogue.number));
        let stored = validation_objects(&read, &catalogue_dictionary);
        places.validation = stored.difference(&outside).copied().collect();
        places.referenced = outside.union(&stored).copied().collect();
        let roots_now: Vec<Reference> = [Some(catalogue), update.information, encryption]
            .into_iter()
            .flatten()
            .collect();
        places.reached = reach(&now, &roots_now, None);
        places.written = written;
        places
    }

    /// The form's places: its dictionary, its `/Fields`, its fields and
    /// the objects their values and appearances are, and the signed.
    fn read_form(&mut self, base: &Document, read: &Fetch<'_>, catalogue: &Dictionary) {
        let cross_reference = base.cross_reference();
        self.form = catalogue.reference(b"AcroForm").map(|form| form.number);
        let form = catalogue
            .get(b"AcroForm")
            .and_then(|form| resolved_dictionary(read, form));
        self.fields_array = form
            .as_ref()
            .and_then(|form| form.reference(b"Fields"))
            .map(|fields| fields.number);
        let mut signed_fields = BTreeSet::new();
        if let Some(syntax_catalogue) = cross_reference
            .get::<atomos_pdf_syntax::object::Dictionary<'_>>(cross_reference.catalogue())
        {
            walk_form(cross_reference, &syntax_catalogue, &mut |field| {
                if let Some(number) = field.number {
                    self.fields
                        .entry(number)
                        .or_default()
                        .insert(Arc::clone(field.name));
                    if field.signature && field.valued {
                        signed_fields.insert(number);
                    }
                }
            });
        }
        let mut parts: BTreeMap<u32, BTreeSet<Arc<str>>> = BTreeMap::new();
        for (number, names) in &self.fields {
            let Some(field) = self
                .held
                .get(number)
                .and_then(|reference| dictionary(read, *reference))
            else {
                continue;
            };
            let mut referred = Vec::new();
            if let Some(Object::Reference(value)) = field.get(b"V") {
                referred.push(*value);
                if signed_fields.contains(number) {
                    self.signed.insert(value.number);
                }
            }
            if let Some(appearance) = field.get(b"AP") {
                if let Object::Reference(reference) = appearance {
                    referred.push(*reference);
                }
                for (_, state) in resolved_dictionary(read, appearance)
                    .iter()
                    .flat_map(Dictionary::entries)
                {
                    match state {
                        Object::Reference(reference) => referred.push(*reference),
                        Object::Dictionary(states) => {
                            states.entries().for_each(|(_, stream)| {
                                if let Object::Reference(reference) = stream {
                                    referred.push(*reference);
                                }
                            });
                        }
                        _ => {}
                    }
                }
            }
            for reference in referred {
                parts
                    .entry(reference.number)
                    .or_default()
                    .extend(names.iter().cloned());
            }
        }
        self.parts = parts;
        self.signed.extend(signed_fields);
    }

    /// The page tree's places as the file holds it, and whether the tree
    /// the update leaves keeps every page's attributes.
    fn read_pages(&mut self, read: &Fetch<'_>, now: &Fetch<'_>, catalogue: Reference) {
        let Some((nodes, pages)) = tree_of(read, catalogue) else {
            return;
        };
        self.nodes = nodes.iter().map(|node| node.number).collect();
        let mut had = BTreeMap::new();
        for (page, inherited) in pages {
            self.pages.insert(page.number);
            let Some(dictionary) = dictionary(read, page) else {
                continue;
            };
            if let Some(annotations) = dictionary.reference(b"Annots") {
                self.annotations.insert(annotations.number);
            }
            had.insert(page.number, kept(&dictionary, &inherited));
        }
        self.kept = tree_of(now, catalogue).is_some_and(|(_, pages)| {
            pages.iter().all(|(page, inherited)| {
                had.get(&page.number).is_none_or(|had| {
                    dictionary(now, *page).is_some_and(|now| kept(&now, inherited) == *had)
                })
            })
        });
    }

    /// The fully qualified names of the form field numbered `number`, or
    /// of the field whose value or appearance it is; none where it is
    /// neither.
    pub(crate) fn names(&self, number: u32) -> impl Iterator<Item = &Arc<str>> {
        self.fields
            .get(&number)
            .into_iter()
            .chain(self.parts.get(&number))
            .flatten()
    }

    /// Whether the object numbered `number` is the encryption dictionary
    /// or one it refers to: a change of it is one of the protection.
    pub(crate) fn protects(&self, number: u32) -> bool {
        self.protection.contains(&number)
    }

    /// The object the file holds at `number`, where it holds one.
    pub(crate) fn held(&self, number: u32) -> Option<Reference> {
        self.held.get(&number).copied()
    }

    /// Whether `number` is new: the draft's counter handed it out, the
    /// file holds no object there, and nothing the file reaches refers to
    /// it.
    fn is_new(&self, number: u32) -> bool {
        (self.handed.0..self.handed.1).contains(&number)
            && !self.held.contains_key(&number)
            && !self.referenced.contains(&number)
    }

    /// Whether the kinds `kinds` name all that an update writes at number
    /// `number`: the object the file holds there `before`, none where it
    /// holds none, written as `after`, none where it is deleted.
    pub(crate) fn explains(
        &self,
        kinds: &BTreeSet<&Kind>,
        number: u32,
        before: Option<&Indirect>,
        after: Option<&Indirect>,
    ) -> bool {
        let any = |name: &dyn Fn(&Kind) -> bool| kinds.iter().any(|kind| name(kind));
        if any(&|kind| *kind == Kind::Other) || !self.reached.contains(&number) {
            return true;
        }
        let Some(before) = before else {
            return self.is_new(number);
        };
        let dictionaries = before
            .dictionary()
            .zip(after.and_then(Indirect::dictionary));
        if number == self.catalogue {
            return dictionaries.is_some_and(|(before, after)| {
                changed_keys(before, after)
                    .all(|(key, was, is)| any(&|kind| self.catalogue_key(kind, key, was, is)))
            });
        }
        if Some(number) == self.form {
            return dictionaries.is_some_and(|(before, after)| {
                changed_keys(before, after)
                    .all(|(key, was, is)| any(&|kind| self.form_key(kind, key, was, is)))
            });
        }
        let valued = |names: &BTreeSet<Arc<str>>| {
            any(&|kind| match kind {
                Kind::FormValue(name) | Kind::Signature(Some(name)) => names.contains(name),
                _ => false,
            })
        };
        if let Some(names) = self.fields.get(&number) {
            // Filling in a field, or signing it, writes its value and its
            // appearance alone, and a signed field's value is kept.
            let signed = self.signed.contains(&number);
            return dictionaries.is_some_and(|(before, after)| {
                changed_keys(before, after).all(|(key, _, _)| match key {
                    b"V" => !signed,
                    b"AP" | b"AS" => true,
                    _ => false,
                })
            }) && valued(names);
        }
        if let Some(names) = self.parts.get(&number) {
            return !self.signed.contains(&number) && after.is_some() && valued(names);
        }
        if self.protects(number) {
            return any(&|kind| *kind == Kind::Protection);
        }
        if Some(number) == self.fields_array {
            let (Indirect::Object(was), Some(Indirect::Object(is))) = (before, after) else {
                return false;
            };
            return any(&|kind| self.grows_by_signatures(kind, Some(was), Some(is), false));
        }
        if self.annotations.contains(&number) {
            let (Indirect::Object(was), Some(Indirect::Object(is))) = (before, after) else {
                return false;
            };
            return any(&|kind| self.annotations_change(kind, Some(was), Some(is)));
        }
        if self.pages.contains(&number) || self.nodes.contains(&number) {
            let node = self.nodes.contains(&number);
            let Some((before, after)) = dictionaries else {
                return after.is_none() && any(&|kind| *kind == Kind::Arrangement);
            };
            return changed_keys(before, after)
                .all(|(key, was, is)| any(&|kind| self.page_key(kind, node, key, was, is)))
                || (node
                    && any(&|kind| *kind == Kind::PageTemplate)
                    && self.template_placed(number, before, after));
        }
        if Some(number) == self.information || Some(number) == self.metadata {
            return any(&|kind| *kind == Kind::Metadata);
        }
        self.by_type(kinds, number, before, after)
    }

    /// [`Self::explains`] of an object none of the file's places holds:
    /// an annotation, an outline item, validation data, by what it is.
    fn by_type(
        &self,
        kinds: &BTreeSet<&Kind>,
        number: u32,
        before: &Indirect,
        after: Option<&Indirect>,
    ) -> bool {
        let any = |name: &dyn Fn(&Kind) -> bool| kinds.iter().any(|kind| name(kind));
        if self.validation.contains(&number) {
            return any(&|kind| *kind == Kind::Validation)
                && after.is_some_and(|after| grows_as_validation_indirect(before, after));
        }
        let Some(dictionary) = before.dictionary() else {
            return false;
        };
        let named = |key: &[u8], value: &[u8]| named_as(dictionary, key, value);
        if dictionary.get(b"Subtype").is_some()
            && dictionary.get(b"Rect").is_some()
            && !named(b"Type", b"XObject")
        {
            let stamp = named(b"Subtype", b"Stamp");
            return !named(b"Subtype", b"Widget")
                && any(&|kind| *kind == Kind::Annotation || (stamp && *kind == Kind::Stamp));
        }
        if named(b"Type", b"Outlines")
            || (dictionary.get(b"Title").is_some() && dictionary.get(b"Parent").is_some())
        {
            return any(&|kind| *kind == Kind::Arrangement);
        }
        false
    }

    /// Whether `kind` names a change of `key` of a page, or of a node of
    /// the page tree where `node`, from `was` to `is`.
    fn page_key(
        &self,
        kind: &Kind,
        node: bool,
        key: &[u8],
        was: Option<&Object>,
        is: Option<&Object>,
    ) -> bool {
        let arranged = *kind == Kind::Arrangement;
        match key {
            b"Annots" if !node => self.annotations_change(kind, was, is),
            b"Kids" | b"Count" if node => arranged && self.kept,
            b"Parent" | b"Resources" | b"MediaBox" | b"CropBox" => arranged && self.kept,
            b"Rotate" => arranged,
            _ => false,
        }
    }

    /// Whether the node numbered `node` changes from `before` to `after`
    /// as a page template placed: `/Kids` grown by new pages alone, each a
    /// copy of a template whose parent is the node, and `/Count` by as
    /// many.
    fn template_placed(&self, node: u32, before: &Dictionary, after: &Dictionary) -> bool {
        if changed_keys(before, after).any(|(key, _, _)| !matches!(key, b"Kids" | b"Count")) {
            return false;
        }
        let (Some(Object::Array(was)), Some(Object::Array(is))) =
            (before.get(b"Kids"), after.get(b"Kids"))
        else {
            return false;
        };
        let Some(added) = inserted(was, is) else {
            return false;
        };
        let count = |dictionary: &Dictionary| dictionary.get(b"Count").and_then(Object::as_integer);
        let grown = count(before)
            .zip(count(after))
            .is_some_and(|(was, is)| i64::try_from(added.len()).ok() == is.checked_sub(was));
        grown
            && !added.is_empty()
            && added.iter().all(|kid| {
                let Object::Reference(reference) = kid else {
                    return false;
                };
                let Some(page) = self.written_dictionary(kid) else {
                    return false;
                };
                let mut copied = page.clone();
                copied.remove(b"Type");
                let parent = copied.remove(b"Parent");
                self.is_new(reference.number)
                    && named_as(page, b"Type", b"Page")
                    && matches!(parent, Some(Object::Reference(parent)) if parent.number == node)
                    && self.templates.contains(&copied)
            })
    }

    /// Whether `kind` names a change of a page's `/Annots` from `was` to
    /// `is`: an annotation's, where no field's widget leaves it; a new
    /// signature's or validation data's, where it grows as
    /// [`Self::grows_by_signatures`] says.
    fn annotations_change(&self, kind: &Kind, was: Option<&Object>, is: Option<&Object>) -> bool {
        match kind {
            Kind::Annotation | Kind::Stamp => {
                let (Some(before), Some(after)) = (items(was), items(is)) else {
                    return false;
                };
                let kept: BTreeSet<Reference> = references_of(after).collect();
                references_of(before).all(|reference| {
                    kept.contains(&reference) || !self.fields.contains_key(&reference.number)
                })
            }
            Kind::Signature(None) | Kind::Validation => {
                self.grows_by_signatures(kind, was, is, true)
            }
            _ => false,
        }
    }

    /// Whether `kind` names a change of the catalogue's `key` from `was`
    /// to `is`.
    fn catalogue_key(
        &self,
        kind: &Kind,
        key: &[u8],
        was: Option<&Object>,
        is: Option<&Object>,
    ) -> bool {
        match key {
            b"DSS" => {
                *kind == Kind::Validation
                    && match (was, is) {
                        (None, Some(_)) => true,
                        (Some(was), Some(is)) => grows_as_validation(was, is),
                        _ => false,
                    }
            }
            b"Extensions" => *kind == Kind::Validation && grows_optional(was, is),
            b"AcroForm" => match (was, is) {
                (None | Some(Object::Dictionary(_)), Some(Object::Dictionary(after))) => {
                    let empty = Dictionary::new();
                    let before = match was {
                        Some(Object::Dictionary(before)) => before,
                        _ => &empty,
                    };
                    changed_keys(before, after)
                        .all(|(key, was, is)| self.form_key(kind, key, was, is))
                }
                _ => false,
            },
            b"Pages" | b"Outlines" | b"PageLabels" => *kind == Kind::Arrangement,
            b"Metadata" => *kind == Kind::Metadata,
            _ => false,
        }
    }

    /// Whether `kind` names a change of the interactive form's `key` from
    /// `was` to `is`.
    fn form_key(&self, kind: &Kind, key: &[u8], was: Option<&Object>, is: Option<&Object>) -> bool {
        match key {
            b"Fields" => self.grows_by_signatures(kind, was, is, false),
            b"SigFlags" => matches!(kind, Kind::Signature(_) | Kind::Validation),
            b"NeedAppearances" | b"DA" | b"DR" => {
                matches!(kind, Kind::FormValue(_) | Kind::Signature(_))
            }
            _ => false,
        }
    }

    /// Whether the array `is` is the array `was` -- none where there is
    /// none -- grown at its end by new signature fields alone that the
    /// update writes, a signature's new field for [`Kind::Signature`] and
    /// a document timestamp's for validation data: each a widget too where
    /// `widgets`, as a page's `/Annots` names it.
    fn grows_by_signatures(
        &self,
        kind: &Kind,
        was: Option<&Object>,
        is: Option<&Object>,
        widgets: bool,
    ) -> bool {
        if !matches!(kind, Kind::Signature(None) | Kind::Validation) {
            return false;
        }
        let (Some(before), Some(after)) = (items(was), items(is)) else {
            return false;
        };
        after.starts_with(before)
            && after
                .get(before.len()..)
                .unwrap_or_default()
                .iter()
                .all(|item| self.new_signature(kind, item, widgets))
    }

    /// Whether `item` refers to a new signature field the update writes,
    /// with no `/Kids` and no `/Parent`: a widget too where `widget`; for
    /// validation data, its value a new document timestamp the update
    /// writes, and it of no area and no appearance.
    fn new_signature(&self, kind: &Kind, item: &Object, widget: bool) -> bool {
        let Object::Reference(reference) = item else {
            return false;
        };
        let Some(field) = self.written_dictionary(item) else {
            return false;
        };
        let timestamp = || {
            let value = field.get(b"V");
            value.is_some_and(|value| {
                matches!(value, Object::Reference(value) if self.is_new(value.number))
                    && self
                        .written_dictionary(value)
                        .is_some_and(|value| named_as(value, b"Type", b"DocTimeStamp"))
            }) && field.get(b"AP").is_none()
                && field.get(b"Rect").is_none_or(has_no_area)
        };
        self.is_new(reference.number)
            && named_as(field, b"FT", b"Sig")
            && field.get(b"Kids").is_none()
            && field.get(b"Parent").is_none()
            && (!widget || named_as(field, b"Subtype", b"Widget"))
            && (*kind != Kind::Validation || timestamp())
    }

    /// The dictionary the update writes at the object `item` refers to,
    /// where it refers to one.
    fn written_dictionary(&self, item: &Object) -> Option<&Dictionary> {
        let Object::Reference(reference) = item else {
            return None;
        };
        self.written
            .get(&reference.number)?
            .as_deref()?
            .dictionary()
    }
}

/// Every object number `roots` reach through `fetch`, a number referred
/// to counted where no object is there; the catalogue numbered
/// `without_dss` read without its `/DSS`.
fn reach(fetch: &Fetch<'_>, roots: &[Reference], without_dss: Option<u32>) -> BTreeSet<u32> {
    let mut reached = BTreeSet::new();
    let mut pending: Vec<Reference> = roots.to_vec();
    while let Some(reference) = pending.pop() {
        if !reached.insert(reference.number) {
            continue;
        }
        let Some(object) = fetch(reference) else {
            continue;
        };
        match object.dictionary() {
            Some(dictionary) if Some(reference.number) == without_dss => {
                let mut without = dictionary.clone();
                without.remove(b"DSS");
                pending.extend(Indirect::Object(Object::Dictionary(without)).references());
            }
            _ => pending.extend(object.references()),
        }
    }
    reached
}

/// The validation data the catalogue `catalogue`'s `/DSS` holds, found by
/// its place: the DSS, its VRI dictionary and each entry of it, their
/// arrays of certificates, OCSP responses and CRLs and the streams in
/// them, and each entry's timestamp -- each where it is an indirect
/// object -- at most [`MOST_READ`] of them.
fn validation_objects(read: &Fetch<'_>, catalogue: &Dictionary) -> BTreeSet<u32> {
    let mut placed = BTreeSet::new();
    let mut take = |object: &Object| -> Option<Dictionary> {
        if let Object::Reference(reference) = object {
            if placed.len() == MOST_READ {
                return None;
            }
            placed.insert(reference.number);
        }
        resolved_dictionary(read, object)
    };
    let mut arrays: Vec<Object> = Vec::new();
    if let Some(store) = catalogue.get(b"DSS").and_then(&mut take) {
        arrays.extend(
            [&b"Certs"[..], b"OCSPs", b"CRLs"]
                .iter()
                .filter_map(|key| store.get(key).cloned()),
        );
        if let Some(verified) = store.get(b"VRI").and_then(&mut take) {
            for (_, entry) in verified.entries() {
                let Some(entry) = take(entry) else {
                    continue;
                };
                arrays.extend(
                    [&b"Cert"[..], b"OCSP", b"CRL", b"TS"]
                        .iter()
                        .filter_map(|key| entry.get(key).cloned()),
                );
            }
        }
    }
    for array in arrays {
        if let Object::Reference(reference) = &array {
            placed.insert(reference.number);
        }
        let members = match &array {
            Object::Reference(reference) => match read(*reference).as_deref() {
                Some(Indirect::Object(Object::Array(members))) => members.clone(),
                _ => Vec::new(),
            },
            Object::Array(members) => members.clone(),
            _ => Vec::new(),
        };
        for member in members {
            if placed.len() == MOST_READ {
                break;
            }
            if let Object::Reference(reference) = member {
                placed.insert(reference.number);
            }
        }
    }
    placed
}

/// The templates the catalogue `catalogue`'s `/Names` `/Templates` name
/// tree names (section 12.7.7), each without its `/Type` and `/Parent`:
/// at most [`MOST_READ`], the tree read no deeper than
/// [`DEEPEST_NAME_NODE`].
fn templates(read: &Fetch<'_>, catalogue: &Dictionary) -> Vec<Dictionary> {
    let Some(root) = catalogue
        .get(b"Names")
        .and_then(|names| resolved_dictionary(read, names))
        .and_then(|names| resolved_dictionary(read, names.get(b"Templates")?))
    else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut visited = BTreeSet::new();
    let mut pending = vec![(root, 1)];
    while let Some((node, depth)) = pending.pop() {
        if let Some(Object::Array(names)) = node.get(b"Names") {
            for pair in names.chunks(2) {
                if found.len() == MOST_READ {
                    return found;
                }
                if let Some(mut template) = pair
                    .get(1)
                    .and_then(|value| resolved_dictionary(read, value))
                {
                    template.remove(b"Type");
                    template.remove(b"Parent");
                    found.push(template);
                }
            }
        }
        if depth >= DEEPEST_NAME_NODE {
            continue;
        }
        if let Some(Object::Array(kids)) = node.get(b"Kids") {
            for kid in kids {
                if let Object::Reference(reference) = kid
                    && visited.len() < MOST_READ
                    && visited.insert(reference.number)
                    && let Some(kid) = dictionary(read, *reference)
                {
                    pending.push((kid, depth + 1));
                }
            }
        }
    }
    found
}

/// The dictionary object `reference` is, where it is one.
fn dictionary(read: &Fetch<'_>, reference: Reference) -> Option<Dictionary> {
    read(reference)?.dictionary().cloned()
}

/// The dictionary `object` is, through one reference.
fn resolved_dictionary(read: &Fetch<'_>, object: &Object) -> Option<Dictionary> {
    match object {
        Object::Reference(reference) => match read(*reference)?.as_ref() {
            Indirect::Object(Object::Dictionary(dictionary)) => Some(dictionary.clone()),
            _ => None,
        },
        Object::Dictionary(dictionary) => Some(dictionary.clone()),
        _ => None,
    }
}

/// The attributes [`KEPT`] of `page`, its own or `inherited`: no
/// resources read as empty ones, as a reader reads them.
fn kept(page: &Dictionary, inherited: &Dictionary) -> Dictionary {
    let mut kept = Dictionary::new().with("Resources", Dictionary::new());
    for key in KEPT {
        if let Some(value) = page.get(key).or_else(|| inherited.get(key)) {
            kept.set(Name::new(key), value.clone());
        }
    }
    kept
}

/// Whether the dictionary's `key` is the name `value`.
fn named_as(dictionary: &Dictionary, key: &[u8], value: &[u8]) -> bool {
    dictionary.name(key).map(Name::as_bytes) == Some(value)
}

/// Whether the rectangle `rectangle` has no area: four numbers, its width
/// or its height nought.
fn has_no_area(rectangle: &Object) -> bool {
    let number = |object: &Object| match object {
        Object::Integer(integer) => Some(f64::from(i32::try_from(*integer).ok()?)),
        Object::Real(real) => Some(real.get()),
        _ => None,
    };
    let Object::Array(corners) = rectangle else {
        return false;
    };
    let corners: Option<Vec<f64>> = corners.iter().map(number).collect();
    matches!(corners.as_deref(), Some([left, bottom, right, top])
        if (right - left).abs() < f64::EPSILON || (top - bottom).abs() < f64::EPSILON)
}

/// The items of the array `object` is; none where it is none, no items.
fn items(object: Option<&Object>) -> Option<&[Object]> {
    match object {
        None => Some(&[]),
        Some(Object::Array(items)) => Some(items),
        Some(_) => None,
    }
}

/// The references among `items`.
fn references_of(items: &[Object]) -> impl Iterator<Item = Reference> + '_ {
    items.iter().filter_map(|item| match item {
        Object::Reference(reference) => Some(*reference),
        _ => None,
    })
}

/// The items `is` holds beyond `was`, where it holds each of `was` in its
/// order; none where it does not.
fn inserted(was: &[Object], is: &[Object]) -> Option<Vec<Object>> {
    let mut kept = was.iter().peekable();
    let mut added = Vec::new();
    for item in is {
        if kept.peek() == Some(&item) {
            kept.next();
        } else {
            added.push(item.clone());
        }
    }
    kept.peek().is_none().then_some(added)
}

/// Each key whose value differs between `before` and `after`, with the
/// value in each, none where it has none.
fn changed_keys<'a>(
    before: &'a Dictionary,
    after: &'a Dictionary,
) -> impl Iterator<Item = (&'a [u8], Option<&'a Object>, Option<&'a Object>)> {
    let keys: BTreeSet<&[u8]> = before
        .entries()
        .chain(after.entries())
        .map(|(key, _)| key.as_bytes())
        .collect();
    keys.into_iter().filter_map(move |key| {
        let (was, is) = (before.get(key), after.get(key));
        (was != is).then_some((key, was, is))
    })
}

/// Whether `after` is `before` grown: a dictionary holding each of its
/// keys, each value grown; an array holding each of its items first, in
/// their order; else the same.
fn grows(before: &Object, after: &Object) -> bool {
    match (before, after) {
        (Object::Dictionary(before), Object::Dictionary(after)) => {
            before.entries().all(|(key, value)| {
                after
                    .get(key.as_bytes())
                    .is_some_and(|grown| grows(value, grown))
            })
        }
        (Object::Array(before), Object::Array(after)) => after.starts_with(before),
        _ => before == after,
    }
}

/// [`grows`] of a value that may be missing: none grows into anything.
fn grows_optional(was: Option<&Object>, is: Option<&Object>) -> bool {
    match (was, is) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(was), Some(is)) => grows(was, is),
    }
}

/// Whether `after` is `before` grown as validation data grows: a
/// dictionary holding each of its keys, each value so grown, each key it
/// gains one of [`VALIDATION_KEYS`] or a VRI dictionary's -- forty
/// upper-case hexadecimal digits (Table 262); an array holding each of
/// its items first, in their order; else the same.
fn grows_as_validation(before: &Object, after: &Object) -> bool {
    let validation_key = |key: &[u8]| {
        VALIDATION_KEYS.contains(&key)
            || (key.len() == 40
                && key
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte)))
    };
    match (before, after) {
        (Object::Dictionary(was), Object::Dictionary(is)) => {
            was.entries().all(|(key, value)| {
                is.get(key.as_bytes())
                    .is_some_and(|grown| grows_as_validation(value, grown))
            }) && is
                .entries()
                .all(|(key, _)| was.get(key.as_bytes()).is_some() || validation_key(key.as_bytes()))
        }
        (Object::Array(was), Object::Array(is)) => is.starts_with(was),
        _ => before == after,
    }
}

/// [`grows_as_validation`] of an indirect object: a stream is not grown,
/// only kept.
fn grows_as_validation_indirect(before: &Indirect, after: &Indirect) -> bool {
    match (before, after) {
        (Indirect::Object(before), Indirect::Object(after)) => grows_as_validation(before, after),
        _ => before == after,
    }
}
