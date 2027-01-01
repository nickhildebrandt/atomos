// SPDX-License-Identifier: Apache-2.0

//! The revision overlay: what a session changed of a document, by object
//! number -- a new object, or a deletion -- over the file as it was
//! opened, every object held by an [`Arc`] so that a step of the drawing
//! kit's history is a clone of the overlay that copies no object
//! (decision 0254 §6).
//!
//! The numbers new objects take come from [`Numbers`], a counter beside
//! the overlay and outside the history: undoing a step gives back the
//! overlay before it, never a number, so no number is handed out twice in
//! a session, and none any revision of the file used (REQ-PDF-227).

use std::collections::BTreeMap;
use std::sync::Arc;

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::document::Document;

use crate::object::{Indirect, Reference};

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

/// What a session changed: by object number, and the trailer's `/Info`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Overlay {
    objects: BTreeMap<u32, Change>,
    information: Option<Reference>,
}

impl Overlay {
    /// The overlay that changes nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Object `reference` is `object`, in place of what the file or the
    /// overlay held.
    pub fn write(&mut self, reference: Reference, object: impl Into<Indirect>) {
        self.objects.insert(
            reference.number,
            Change::Written {
                generation: reference.generation,
                object: Arc::new(object.into()),
            },
        );
    }

    /// Object `reference` is deleted.
    pub fn delete(&mut self, reference: Reference) {
        self.objects.insert(
            reference.number,
            Change::Deleted {
                generation: reference.generation,
            },
        );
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

    /// The document's `/Info` is `information`, in place of the
    /// trailer's.
    pub fn set_information(&mut self, information: Reference) {
        self.information = Some(information);
    }

    /// The `/Info` the overlay gives the document, where it gives one.
    #[must_use]
    pub fn information(&self) -> Option<Reference> {
        self.information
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

atomos_error::error! {
    /// Why no number was handed out: the document has as many objects as
    /// Annex C's limits allow.
    #[error("the document has 8,388,607 objects, the most a PDF reader is required to read")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Exhausted;
}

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
