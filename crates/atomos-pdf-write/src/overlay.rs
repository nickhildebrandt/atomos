// SPDX-License-Identifier: Apache-2.0

//! The revision overlay: what a session changed of a document, by object
//! number -- a new object, or a deletion -- over the file as it was
//! opened, every object held by an [`Arc`] so that a step of the drawing
//! kit's history is a clone of the overlay that copies no object
//! (decision 0254 §6).
//!
//! Each change is held with the kinds of change that made it since the
//! last save ([`Kind`]), which a save asks the table of what the document
//! permits ([`crate::permissions`]) before it writes a byte: every change
//! is made through a draft's edit, which names its kind -- the overlay is
//! changed by this crate alone -- so none is without one. The kinds are
//! no part of what the overlay changes: two overlays that change the same
//! objects the same way are equal whatever kinds made them.
//!
//! The numbers new objects take come from [`Numbers`], a counter beside
//! the overlay and outside the history: undoing a step gives back the
//! overlay before it, never a number, so no number is handed out twice in
//! a session, and none any revision of the file used (REQ-PDF-227).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::document::Document;

use crate::object::{Indirect, Reference};
use crate::permissions::Kind;

/// What the overlay holds for an object number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The object of this generation is `object`: a changed object keeps
    /// the generation the file gave it, a new one has generation 0.
    Written {
        /// Its generation.
        generation: u16,
        /// The object.
        object: Arc<Indirect>,
    },
    /// The object of this generation is deleted.
    Deleted {
        /// Its generation.
        generation: u16,
    },
}

impl Change {
    /// The identifier of the object the change is of, numbered `number`.
    #[must_use]
    pub fn reference(&self, number: u32) -> Reference {
        let generation = match self {
            Self::Written { generation, .. } | Self::Deleted { generation } => *generation,
        };
        Reference { number, generation }
    }

    /// Whether two changes are the same: the same object held, or equal
    /// objects, of the same generation.
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Written { generation, object },
                Self::Written {
                    generation: other_generation,
                    object: other_object,
                },
            ) => {
                generation == other_generation
                    && (Arc::ptr_eq(object, other_object) || object == other_object)
            }
            (
                Self::Deleted { generation },
                Self::Deleted {
                    generation: other_generation,
                },
            ) => generation == other_generation,
            _ => false,
        }
    }
}

/// What a session changed: by object number, and the trailer's `/Info`;
/// each with the kinds of change that made it.
#[derive(Debug, Clone, Default)]
pub struct Overlay {
    objects: BTreeMap<u32, Change>,
    information: Option<Reference>,
    /// The kinds of change that made each object as the overlay holds it.
    kinds: BTreeMap<u32, BTreeSet<Kind>>,
    /// The kinds of change that set the trailer's `/Info`.
    information_kinds: BTreeSet<Kind>,
}

/// Equal where the two change the same objects the same way and give the
/// same `/Info`, whatever kinds made them.
impl PartialEq for Overlay {
    fn eq(&self, other: &Self) -> bool {
        self.objects == other.objects && self.information == other.information
    }
}

impl Eq for Overlay {}

impl Overlay {
    /// The overlay that changes nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Object `reference` is `object`, in place of what the file or the
    /// overlay held, by a change of `kind`.
    pub(crate) fn write(&mut self, kind: Kind, reference: Reference, object: impl Into<Indirect>) {
        self.objects.insert(
            reference.number,
            Change::Written {
                generation: reference.generation,
                object: Arc::new(object.into()),
            },
        );
        self.kinds.entry(reference.number).or_default().insert(kind);
    }

    /// Object `reference` is deleted, by a change of `kind`.
    pub(crate) fn delete(&mut self, kind: Kind, reference: Reference) {
        self.objects.insert(
            reference.number,
            Change::Deleted {
                generation: reference.generation,
            },
        );
        self.kinds.entry(reference.number).or_default().insert(kind);
    }

    /// What the overlay holds for object number `number`.
    #[must_use]
    pub fn get(&self, number: u32) -> Option<&Change> {
        self.objects.get(&number)
    }

    /// The changes, by number.
    pub fn changes(&self) -> impl Iterator<Item = (u32, &Change)> {
        self.objects
            .iter()
            .map(|(number, change)| (*number, change))
    }

    /// The kinds of change that made object number `number` as the overlay
    /// holds it: every kind that wrote or deleted it since the last save,
    /// or since the file was opened.
    pub fn kinds(&self, number: u32) -> impl Iterator<Item = &Kind> {
        self.kinds.get(&number).into_iter().flatten()
    }

    /// The document's `/Info` is `information`, in place of the
    /// trailer's, by a change of `kind`.
    pub(crate) fn set_information(&mut self, kind: Kind, information: Reference) {
        self.information = Some(information);
        self.information_kinds.insert(kind);
    }

    /// The `/Info` the overlay gives the document, where it gives one.
    #[must_use]
    pub fn information(&self) -> Option<Reference> {
        self.information
    }

    /// The kinds of change that set the trailer's `/Info`.
    pub fn information_kinds(&self) -> impl Iterator<Item = &Kind> {
        self.information_kinds.iter()
    }

    /// The kinds of what `saved` holds as the overlay holds it let go:
    /// a save wrote those changes, and only what changes after it is a
    /// change still to be asked.
    pub(crate) fn settle(&mut self, saved: &Self) {
        self.kinds.retain(|number, _| {
            match (self.objects.get(number), saved.objects.get(number)) {
                (Some(now), Some(then)) => !now.same(then),
                (None, None) => false,
                _ => true,
            }
        });
        if self.information == saved.information {
            self.information_kinds.clear();
        }
    }
}

/// The counter new objects take their numbers from: it starts above every
/// number any revision of the file used and only grows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Numbers {
    next: u32,
}

/// The largest object number the writer gives: section 7.5.4's ten digits
/// hold more, but Annex C's limits name 8,388,607 indirect objects.
pub const MOST_OBJECTS: u32 = 8_388_607;

impl Numbers {
    /// The counter of a document: above every number any revision's
    /// table in force names -- each earlier revision read as the file
    /// ended there, so that a number a later section freed counts -- and
    /// above the `/Size` of every revision's trailer, which the reader
    /// does not hold a section to (section 7.5.5).
    #[must_use]
    pub fn of(document: &Document) -> Self {
        let cross_reference = document.cross_reference();
        let data = cross_reference.data();
        let revisions = document.revisions();
        let sizes = revisions.iter().filter_map(|revision| {
            let offset = usize::try_from(revision.trailer_offset?).ok()?;
            let trailer = atomos_pdf_syntax::object::read(data.get(offset..)?).ok()?;
            let (dictionary, _) = atomos_pdf_syntax::object::dictionary_or_stream(&trailer)?;
            u32::try_from(dictionary.get::<i64>(b"Size")?.max(1)).ok()
        });
        // The file's bytes are shared by the earlier revisions' reads, copied
        // once and only where there is an earlier revision.
        let whole: Arc<[u8]> = if revisions.len() > 1 {
            Arc::from(data)
        } else {
            Arc::default()
        };
        let context = document.context();
        // An end past what the platform can address reads nothing.
        let earlier = revisions
            .iter()
            .rev()
            .skip(1)
            .filter_map(|revision| {
                let end = usize::try_from(revision.end_offset).unwrap_or(usize::MAX);
                let prefix = Bytes::from(Arc::new(Prefix(Arc::clone(&whole), end)));
                let fresh = Context::new(context.budget().clone(), *context.limits());
                Document::read(prefix, fresh).ok()
            })
            .filter_map(|read| highest(&read));
        Self {
            next: sizes
                .chain(earlier)
                .chain(highest(document))
                .max()
                .unwrap_or(1)
                .max(1),
        }
    }

    /// The counter that hands out `next` first: for a document the writer
    /// makes from nothing.
    #[must_use]
    pub const fn from(next: u32) -> Self {
        Self { next }
    }

    /// A number no revision used and none handed out before.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] past [`MOST_OBJECTS`].
    pub fn take(&mut self) -> Result<Reference, Exhausted> {
        if self.next > MOST_OBJECTS {
            return Err(Exhausted);
        }
        let reference = Reference::new(self.next);
        self.next += 1;
        Ok(reference)
    }

    /// The number it hands out next: one more than the highest any
    /// revision used or it handed out, the `/Size` of a section written
    /// now.
    #[must_use]
    pub fn next(&self) -> u32 {
        self.next
    }
}

/// One more than the highest number `document`'s table in force names.
fn highest(document: &Document) -> Option<u32> {
    document
        .cross_reference()
        .identifiers()
        .into_iter()
        .map(|identifier| identifier.number.saturating_add(1))
        .max()
}

/// A file's bytes up to the end of an earlier revision, read as that
/// revision's file without copying them.
struct Prefix(Arc<[u8]>, usize);

impl AsRef<[u8]> for Prefix {
    fn as_ref(&self) -> &[u8] {
        self.0.get(..self.1).unwrap_or_default()
    }
}

/// Why no number was handed out: the document has as many objects as
/// Annex C's limits allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the document has 8,388,607 objects, the most a PDF reader is required to read")]
pub struct Exhausted;

/// An object as the overlay says it is over `document`: the overlay's,
/// else the file's.
pub(crate) fn current(
    overlay: &Overlay,
    document: &Document,
    reference: Reference,
) -> Option<Arc<Indirect>> {
    match overlay.get(reference.number) {
        Some(Change::Written { object, .. }) => Some(Arc::clone(object)),
        Some(Change::Deleted { .. }) => None,
        None => crate::object::read_indirect(document.cross_reference(), reference)
            .ok()
            .map(Arc::new),
    }
}
