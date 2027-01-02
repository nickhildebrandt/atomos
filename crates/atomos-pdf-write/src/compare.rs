// SPDX-License-Identifier: Apache-2.0

//! The change classification: what a later revision of a file changed of
//! an earlier one, object by object, read from the two as any reader reads
//! them -- a pure function of the two documents, which a save uses to
//! prove that a fresh read of its file holds what it wrote and nothing
//! else (REQ-PDF-229), and which the signature's validation (M22.205)
//! sorts into kinds of change, each asked of the one table of what a
//! document permits, `DocMDP` and `FieldMDP` ([`crate::permissions`]).
//!
//! An object whose entry is the same in both -- at the same byte offset,
//! or in the same object stream, itself unchanged -- is the same object:
//! the earlier bytes are a prefix of the later file. Every other object
//! number is read from both and compared by value, so an object written
//! again as it was is no change. A cross-reference stream or an object
//! stream an update adds is the file's structure and no change of the
//! document's: the objects it holds are classified each by itself.

use std::collections::{BTreeMap, BTreeSet};

use atomos_pdf_syntax::cross_reference::{CrossReference, Entry};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::ObjectIdentifier;

use crate::object::{
    Dictionary, Indirect, Object, Reference, Unread, read_dictionary, read_indirect,
};

/// What became of an object number between two revisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// The later revision has an object the earlier had not.
    Added(Reference, Indirect),
    /// The object differs.
    Modified {
        /// The earlier object.
        earlier: (Reference, Indirect),
        /// The later object.
        later: (Reference, Indirect),
    },
    /// The later revision has no object where the earlier had one.
    Deleted(Reference),
}

/// What a later revision changed of an earlier one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Changes {
    /// Each object number that changed.
    pub objects: BTreeMap<u32, Changed>,
    /// Each key of the trailer whose value changed, but the keys every
    /// update writes for itself (`/Prev`, `/Size`, `/ID`, `/XRefStm` and a
    /// cross-reference stream's own), with its later value, null where it
    /// is gone.
    pub trailer: BTreeMap<Vec<u8>, Object>,
}

/// Why two revisions could not be compared.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Uncompared {
    /// An object one of them names could not be read.
    #[error("an object of the {which} revision could not be read")]
    Unread {
        /// `earlier` or `later`.
        which: &'static str,
        /// Why.
        #[source]
        source: Unread,
    },
}

/// The trailer's keys each section writes for itself.
const OWN_KEYS: [&[u8]; 14] = [
    b"Prev",
    b"Size",
    b"ID",
    b"XRefStm",
    b"Type",
    b"W",
    b"Index",
    b"Length",
    b"Filter",
    b"DecodeParms",
    b"F",
    b"FFilter",
    b"FDecodeParms",
    b"DL",
];

/// What `later` changed of `earlier`.
///
/// # Errors
///
/// [`Uncompared`] where an object either names cannot be read.
pub fn classify(earlier: &Document, later: &Document) -> Result<Changes, Uncompared> {
    let earlier_table = earlier.cross_reference();
    let later_table = later.cross_reference();
    let earlier_numbers = numbered(earlier_table);
    let later_numbers = numbered(later_table);
    let numbers: BTreeSet<u32> = earlier_numbers
        .keys()
        .chain(later_numbers.keys())
        .copied()
        .collect();
    let mut changes = Changes::default();
    for number in numbers {
        let before = earlier_numbers.get(&number).copied();
        let after = later_numbers.get(&number).copied();
        if let Some(changed) = compare(earlier_table, later_table, before, after)? {
            changes.objects.insert(number, changed);
        }
    }
    changes.trailer = trailer_changes(earlier_table, later_table);
    Ok(changes)
}

/// The identifiers of a table by number.
fn numbered(table: &CrossReference) -> BTreeMap<u32, ObjectIdentifier> {
    table
        .identifiers()
        .into_iter()
        .map(|identifier| (identifier.number, identifier))
        .collect()
}

/// What became of one number: `before` in the earlier table, `after` in
/// the later, at least one of them there.
fn compare(
    earlier: &CrossReference,
    later: &CrossReference,
    before: Option<ObjectIdentifier>,
    after: Option<ObjectIdentifier>,
) -> Result<Option<Changed>, Uncompared> {
    let read = |table: &CrossReference, identifier: ObjectIdentifier, which| {
        let reference = reference_of(identifier);
        read_indirect(table, reference)
            .map(|object| (reference, object))
            .map_err(|source| Uncompared::Unread { which, source })
    };
    let Some(after) = after else {
        return Ok(before.map(|before| Changed::Deleted(reference_of(before))));
    };
    let Some(before) = before else {
        let (reference, object) = read(later, after, "later")?;
        return Ok((!is_structure(&object)).then_some(Changed::Added(reference, object)));
    };
    if before == after && same_place(earlier, later, before) {
        return Ok(None);
    }
    let earlier_object = read(earlier, before, "earlier")?;
    let later_object = read(later, after, "later")?;
    Ok(
        (earlier_object != later_object).then_some(Changed::Modified {
            earlier: earlier_object,
            later: later_object,
        }),
    )
}

/// Whether `object` is a cross-reference stream or an object stream: the
/// file's structure, which every update may add, and no content of the
/// document's.
fn is_structure(object: &Indirect) -> bool {
    matches!(object, Indirect::Stream(stream)
    if stream.dictionary().name(b"Type").is_some_and(|kind| {
        matches!(kind.as_bytes(), b"XRef" | b"ObjStm")
    }))
}

/// The writer's reference of a reader's identifier: a generation outside
/// 0 to 65535 is no object the writer reads, and is read as missing.
fn reference_of(identifier: ObjectIdentifier) -> Reference {
    Reference {
        number: identifier.number,
        generation: u16::try_from(identifier.generation).unwrap_or(u16::MAX),
    }
}

/// Whether both tables put `identifier` in the same place: the same byte
/// offset, or the same member of an object stream that is itself in the
/// same place.
fn same_place(
    earlier: &CrossReference,
    later: &CrossReference,
    identifier: ObjectIdentifier,
) -> bool {
    match (earlier.entry(identifier), later.entry(identifier)) {
        (Some(Entry::Uncompressed(before)), Some(Entry::Uncompressed(after))) => before == after,
        (
            Some(Entry::Compressed { stream, member }),
            Some(Entry::Compressed {
                stream: later_stream,
                member: later_member,
            }),
        ) => {
            stream == later_stream && member == later_member && {
                let stream = ObjectIdentifier::new(stream, 0);
                matches!(
                    (earlier.entry(stream), later.entry(stream)),
                    (Some(Entry::Uncompressed(before)), Some(Entry::Uncompressed(after)))
                        if before == after
                )
            }
        }
        _ => false,
    }
}

/// The trailer's keys whose values differ, but each section's own.
fn trailer_changes(earlier: &CrossReference, later: &CrossReference) -> BTreeMap<Vec<u8>, Object> {
    let taken = |table: &CrossReference| -> Dictionary {
        let mut trailer = table
            .trailer()
            .and_then(|trailer| read_dictionary(&trailer).ok())
            .unwrap_or_default();
        for key in OWN_KEYS {
            trailer.remove(key);
        }
        trailer
    };
    let (before, after) = (taken(earlier), taken(later));
    let keys: BTreeSet<Vec<u8>> = before
        .entries()
        .chain(after.entries())
        .map(|(key, _)| key.as_bytes().to_vec())
        .collect();
    keys.into_iter()
        .filter_map(|key| {
            let (old, new) = (before.get(&key), after.get(&key));
            (old != new).then(|| (key, new.cloned().unwrap_or(Object::Null)))
        })
        .collect()
}
