// SPDX-License-Identifier: Apache-2.0

//! "Save a clean copy" (decision 0254 §6): the document as it is now
//! written whole -- what its trailer's `/Root` and `/Info` reach, and
//! nothing else, every earlier revision and every object no longer
//! reached left behind, the objects numbered anew from 1, in object
//! streams with a cross-reference stream -- and proven by a fresh read
//! that holds each object as written. Never of a signed document: a clean
//! copy rewrites the bytes a signature covers, so it is refused. What
//! the session changed and did not save is checked against the Arlington
//! model as a save checks it; the file's own objects are copied as they
//! are, renumbered.

use std::collections::BTreeSet;

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::document::{Document, Version};

use crate::copy::{Becomes, Copier};
use crate::draft::Draft;
use crate::object::{Dictionary, Indirect, Object, Reference, read_indirect};
use crate::overlay::{Exhausted, Numbers};
use crate::reopen::{Reopen, Unopened};
use crate::whole::whole;

atomos_error::error! {
    /// Why no clean copy was made.
    #[derive(Debug)]
    pub enum Uncopied {
        /// The document is signed: a clean copy would break every signature.
        #[error("the document is signed; a clean copy would break its signatures")]
        Signed,
        /// What the session changed and has not saved breaks the Arlington
        /// model, or cannot be read: the copy would write it.
        #[error(transparent)]
        Unsaved(#[from] crate::draft::Refused),
        /// The document reaches more objects than a file may number.
        #[error(transparent)]
        Exhausted(#[from] Exhausted),
        /// The copy's streams could not be compressed.
        #[error("the copy could not be compressed")]
        Compressed(#[source] std::io::Error),
        /// The fresh read could not open the copy.
        #[error(transparent)]
        Unopened(#[from] Unopened),
        /// The fresh read could open the copy only by rebuilding its cross
        /// references: the copy's own do not hold.
        #[error("the copy's cross references do not hold; the fresh read rebuilt them")]
        Repaired,
        /// The fresh read holds an object otherwise than it was written.
        #[error("object {0} of the copy reads otherwise than it was written")]
        Otherwise(u32),
        /// An object of a document made from nothing breaks the Arlington
        /// model.
        #[error(transparent)]
        Broken(#[from] crate::model::Broken),
    }
}

/// A whole file made and proven.
#[derive(Debug)]
pub struct Whole {
    /// The file's bytes.
    pub bytes: Bytes,
    /// The file as a fresh read opened it.
    pub document: Document,
}

/// The clean copy of `draft` as it is now, proven by `reopen`.
///
/// # Errors
///
/// [`Uncopied`] as named.
pub fn clean_copy(draft: &Draft, reopen: &dyn Reopen) -> Result<Whole, Uncopied> {
    if is_signed(draft.original()) {
        return Err(Uncopied::Signed);
    }
    let source = |reference| draft.object(reference);
    // What the session changed since the last save is judged as a save
    // judges it; the rest is the file's own, copied as it is.
    let pending = draft.entries()?;
    crate::model::check(&pending, draft).map_err(crate::draft::Refused::from)?;
    let mut numbers = Numbers::from(1);
    let mut allocate = || numbers.take();
    let mut copier = Copier::new(&source, &mut allocate);
    let mut trailer = Dictionary::new();
    let roots = [
        ("Root", Some(draft.catalogue())),
        ("Info", draft.information()),
    ];
    for (key, reference) in roots
        .into_iter()
        .filter_map(|(key, reference)| Some((key, reference?)))
    {
        if let Becomes::Object(numbered) = copier.reference(reference)? {
            trailer.set(key, numbered);
        }
    }
    let taken = copier.finish()?;
    let objects: Vec<Indirect> = taken.into_iter().map(|(_, object)| object).collect();
    let version = header(draft.original().version());
    let bytes = Bytes::from(whole(version, &objects, trailer).map_err(Uncopied::Compressed)?);
    prove_whole(bytes, &objects, reopen)
}

/// The header's version of a file written whole from a document of
/// `version` -- a clean copy, pages taken out or merged: its own, but 1.5
/// at least, the first with object streams.
pub(crate) fn header(version: Version) -> &'static str {
    match version {
        Version::Pdf20 => "2.0",
        Version::Pdf17 => "1.7",
        Version::Pdf16 => "1.6",
        _ => "1.5",
    }
}

/// `bytes`, the whole file of `objects`, opened by `reopen` and each of
/// its objects read back as written.
pub(crate) fn prove_whole(
    bytes: Bytes,
    objects: &[Indirect],
    reopen: &dyn Reopen,
) -> Result<Whole, Uncopied> {
    let document = reopen.open(bytes.clone())?;
    if document.cross_reference().is_repaired() {
        return Err(Uncopied::Repaired);
    }
    for (number, object) in (1_u32..).zip(objects) {
        let read = read_indirect(document.cross_reference(), Reference::new(number)).ok();
        if read.as_ref() != Some(object) {
            return Err(Uncopied::Otherwise(number));
        }
    }
    Ok(Whole { bytes, document })
}

/// `bytes`, the whole file of `objects`, proven as [`prove_whole`] proves
/// a copy, and the objects the writer made judged by the Arlington model
/// as new: those `made` numbers, or every one where it names none -- a
/// document of image pages, no object of which was another document's.
pub(crate) fn prove_new(
    bytes: Bytes,
    objects: &[Indirect],
    reopen: &dyn Reopen,
    made: Option<&BTreeSet<u32>>,
) -> Result<Whole, Uncopied> {
    let whole = prove_whole(bytes, objects, reopen)?;
    crate::model::check_whole(&whole.document, made)?;
    Ok(whole)
}

/// Whether `document`, as its file holds it, is signed: its catalogue
/// reaches a field of the interactive form of type `/Sig` with a value,
/// either inherited from the field's ancestors (section 12.7.4.1, Table
/// 226), or `/Perms` (section 12.8.4). The file as opened is judged, not
/// a session's view of it: a deleted page takes its widgets' fields out
/// of `/Fields`, while the signature stays in the bytes every update
/// keeps.
pub(crate) fn is_signed(document: &Document) -> bool {
    let cross_reference = document.cross_reference();
    let source = |reference| read_indirect(cross_reference, reference).ok();
    let identifier = cross_reference.catalogue();
    let catalogue = Reference {
        number: identifier.number,
        generation: u16::try_from(identifier.generation).unwrap_or(0),
    };
    let resolve = |object: &Object| -> Option<Object> {
        match object {
            Object::Reference(reference) => match source(*reference)? {
                Indirect::Object(object) => Some(object),
                Indirect::Stream(_) => None,
            },
            other => Some(other.clone()),
        }
    };
    let catalogue = resolve(&Object::Reference(catalogue));
    let catalogue = catalogue.as_ref().and_then(Object::as_dictionary);
    if catalogue.is_some_and(|catalogue| catalogue.get(b"Perms").is_some()) {
        return true;
    }
    let mut fields = Vec::new();
    if let Some(Object::Dictionary(form)) = catalogue
        .and_then(|catalogue| catalogue.get(b"AcroForm"))
        .and_then(resolve)
        && let Some(Object::Array(roots)) = form.get(b"Fields").and_then(resolve)
    {
        fields = roots;
    }
    // The fields' tree, each field once, a cycle of /Kids ended; each
    // field with the type and whether a value is set, inherited.
    let mut seen = std::collections::BTreeSet::new();
    let mut pending: Vec<(Object, bool, bool)> = fields
        .into_iter()
        .map(|field| (field, false, false))
        .collect();
    while let Some((field, signature, valued)) = pending.pop() {
        if let Object::Reference(reference) = field
            && !seen.insert(reference)
        {
            continue;
        }
        let Some(Object::Dictionary(field)) = resolve(&field) else {
            continue;
        };
        let signature = field
            .name(b"FT")
            .map_or(signature, |kind| kind.as_bytes() == b"Sig");
        let valued = valued || field.get(b"V").is_some();
        if signature && valued {
            return true;
        }
        if let Some(Object::Array(kids)) = field.get(b"Kids").and_then(resolve) {
            pending.extend(kids.into_iter().map(|kid| (kid, signature, valued)));
        }
    }
    false
}
