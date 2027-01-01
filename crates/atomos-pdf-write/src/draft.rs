// SPDX-License-Identifier: Apache-2.0

//! A document being edited: the file as it was opened, the file as it was
//! last saved, the overlay of what the session changed, and the counter
//! of numbers; and its save -- an incremental update of only what differs
//! from the last saved state, checked against the Arlington model, proven
//! by a fresh read and only then put on the disk (decision 0254 §6).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::document::Document;

use crate::compare::{Uncompared, classify};
use crate::incremental::{Appended, Entry, Unappendable, append};
use crate::model::{self, Broken};
use crate::object::{Indirect, Object, Reference, read_dictionary, read_indirect};
use crate::overlay::{Change, Exhausted, Numbers, Overlay, current};
use crate::reopen::{Reopen, Unopened};

/// A document being edited.
#[derive(Debug)]
pub struct Draft {
    /// The file as it was opened: what the overlay is over.
    original: Document,
    /// The file as it was last saved, once it was.
    base: Option<Document>,
    /// The overlay the base holds over the original.
    saved: Overlay,
    /// The overlay now.
    overlay: Overlay,
    /// The numbers new objects take.
    numbers: Numbers,
}

/// What a save says beside the file it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// Something the session deleted stays in the file's earlier
    /// revisions, which an incremental update keeps byte for byte: a
    /// clean copy ([`crate::clean`]) is the file without it.
    EarlierRevisionsKeep,
}

/// A save made and proven, not yet on the disk.
#[derive(Debug)]
pub struct Prepared {
    /// The whole file: the earlier bytes and the update after them.
    bytes: Bytes,
    /// The file as a fresh read opened it.
    document: Document,
    /// What the save says.
    notices: Vec<Notice>,
    /// The overlay the save was made of: what it saved, whatever the
    /// session changed while the fresh read ran.
    overlay: Overlay,
}

impl Prepared {
    /// The file's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    /// What the save says.
    #[must_use]
    pub fn notices(&self) -> &[Notice] {
        &self.notices
    }
}

atomos_error::error! {
    /// Why a save was refused; the file on the disk stays as it was.
    #[derive(Debug)]
    pub enum Refused {
        /// No update can be appended to this file.
        #[error(transparent)]
        Unappendable(#[from] Unappendable),
        /// An object the save writes breaks the Arlington model.
        #[error(transparent)]
        Broken(#[from] Broken),
        /// An object the overlay reverts could not be read from the file.
        #[error("an object the save restores could not be read from the file")]
        Unread(#[source] crate::object::Unread),
        /// The fresh read could not open the file the save made.
        #[error(transparent)]
        Unopened(#[from] Unopened),
        /// The fresh read could not compare the file with the one before.
        #[error(transparent)]
        Uncompared(#[from] Uncompared),
        /// The fresh read holds what the save did not write.
        #[error("the saved file does not read back as what was written: {0}")]
        Disproved(Disproof),
        /// The file could not be written.
        #[error("the file could not be written")]
        Written(#[source] io::Error),
        /// The overlay writes or deletes object 0, the head of section
        /// 7.5.4's list of free objects, which is never an object.
        #[error("object 0 is never an object and is not written")]
        ObjectZero,
        /// Nothing changed since the last save: no update is made, so that a
        /// save of nothing adds no revision -- to a signed file least of all.
        #[error("nothing changed since the last save")]
        Unchanged,
    }
}

atomos_error::error! {
    /// Where a fresh read differs from what a save wrote.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Disproof {
        /// The fresh read changed an object the save did not write.
        #[error("object {0} changed, which the save did not write")]
        Unwritten(u32),
        /// The fresh read holds an object otherwise than the save wrote it.
        #[error("object {0} reads otherwise than it was written")]
        Otherwise(u32),
        /// The fresh read changed the trailer otherwise than the save did.
        #[error("the trailer reads otherwise than it was written")]
        Trailer,
        /// The fresh read does not read the update as one more revision.
        #[error("the update is not read as one more revision")]
        Revisions,
        /// The fresh read could open the file only by rebuilding its cross
        /// references: the update's own do not hold.
        #[error("the update's cross references do not hold; the fresh read rebuilt them")]
        Repaired,
    }
}

impl Draft {
    /// The draft of `document`, nothing changed yet.
    #[must_use]
    pub fn new(document: Document) -> Self {
        let numbers = Numbers::of(&document);
        Self {
            original: document,
            base: None,
            saved: Overlay::new(),
            overlay: Overlay::new(),
            numbers,
        }
    }

    /// The file as it was opened.
    #[must_use]
    pub fn original(&self) -> &Document {
        &self.original
    }

    /// The file as it was last saved, or as it was opened.
    #[must_use]
    pub fn base(&self) -> &Document {
        self.base.as_ref().unwrap_or(&self.original)
    }

    /// The overlay now: what a step of the history keeps.
    #[must_use]
    pub fn overlay(&self) -> &Overlay {
        &self.overlay
    }

    /// The overlay a step of the history kept, made the overlay now. The
    /// counter of numbers is not set back.
    pub fn restore(&mut self, overlay: Overlay) {
        self.overlay = overlay;
    }

    /// The catalogue, as the file's trailer names it.
    #[must_use]
    pub fn catalogue(&self) -> Reference {
        let identifier = self.original.cross_reference().catalogue();
        Reference {
            number: identifier.number,
            generation: u16::try_from(identifier.generation).unwrap_or(0),
        }
    }

    /// Object `reference` as it is now: the overlay's, else the file's;
    /// none where it is deleted or cannot be read.
    #[must_use]
    pub fn object(&self, reference: Reference) -> Option<Arc<Indirect>> {
        current(&self.overlay, &self.original, reference)
    }

    /// Object `reference` is `object` from now on.
    pub fn write(&mut self, reference: Reference, object: impl Into<Indirect>) {
        self.overlay.write(reference, object);
    }

    /// Object `reference` is deleted from now on.
    pub fn delete(&mut self, reference: Reference) {
        self.overlay.delete(reference);
    }

    /// A new object, numbered by the counter.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where no number is left.
    pub fn create(&mut self, object: impl Into<Indirect>) -> Result<Reference, Exhausted> {
        let reference = self.numbers.take()?;
        self.overlay.write(reference, object);
        Ok(reference)
    }

    /// A number for an object to be written later, as one that refers to
    /// another must be known before the other is.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where no number is left.
    pub fn reserve(&mut self) -> Result<Reference, Exhausted> {
        self.numbers.take()
    }

    /// The document's `/Info` from now on.
    pub fn set_information(&mut self, information: Reference) {
        self.overlay.set_information(information);
    }

    /// The document's `/Info` now.
    #[must_use]
    pub fn information(&self) -> Option<Reference> {
        self.overlay.information().or_else(|| {
            self.original
                .cross_reference()
                .trailer()
                .and_then(|trailer| trailer.reference(b"Info"))
                .map(|identifier| Reference {
                    number: identifier.number,
                    generation: u16::try_from(identifier.generation).unwrap_or(0),
                })
        })
    }

    /// Whether the overlay differs from what was last saved.
    #[must_use]
    pub fn is_changed(&self) -> bool {
        self.overlay != self.saved
    }

    /// The save of what differs from the last saved state, made, checked
    /// and proven by `reopen`'s fresh read, not yet on the disk.
    ///
    /// # Errors
    ///
    /// [`Refused`] as named.
    pub fn prepare(&mut self, reopen: &dyn Reopen) -> Result<Prepared, Refused> {
        if !self.is_changed() {
            return Err(Refused::Unchanged);
        }
        let entries = self.entries()?;
        let information = self.information();
        model::check(&entries, self)?;
        let base = self.base.as_ref().unwrap_or(&self.original);
        // The notice is this save's: it frees a number the file it updates
        // holds an object at, whose bytes that file keeps.
        let held: BTreeSet<u32> = base
            .cross_reference()
            .identifiers()
            .into_iter()
            .map(|identifier| identifier.number)
            .collect();
        let frees = entries
            .iter()
            .any(|entry| entry.object.is_none() && held.contains(&entry.reference.number));
        let appended = append(base, entries, information, &mut self.numbers)?;
        let mut bytes =
            Vec::with_capacity(base.cross_reference().data().len() + appended.bytes.len());
        bytes.extend_from_slice(base.cross_reference().data());
        bytes.extend_from_slice(&appended.bytes);
        let bytes = Bytes::from(bytes);
        let document = reopen.open(bytes.clone())?;
        prove(base, &document, &appended, information)?;
        let notices = if frees {
            vec![Notice::EarlierRevisionsKeep]
        } else {
            Vec::new()
        };
        Ok(Prepared {
            bytes,
            document,
            notices,
            overlay: self.overlay.clone(),
        })
    }

    /// `prepared`, a save made from this draft, taken as the file last
    /// saved: the next save writes only what differs from the overlay it
    /// was made of -- a change made since it was prepared among that.
    pub fn saved(&mut self, prepared: Prepared) {
        self.base = Some(prepared.document);
        self.saved = prepared.overlay;
    }

    /// The save of what differs from the last saved state, proven by
    /// `reopen`, put in place of the file at `path` -- synced before it
    /// takes the name, and the directory after -- and taken as the file
    /// last saved; nothing written where nothing changed.
    ///
    /// # Errors
    ///
    /// [`Refused`] as named; the file at `path` stays as it was.
    pub fn save(&mut self, path: &Path, reopen: &dyn Reopen) -> Result<Vec<Notice>, Refused> {
        if !self.is_changed() {
            return Ok(Vec::new());
        }
        let prepared = self.prepare(reopen)?;
        crate::file::replace(path, prepared.bytes()).map_err(Refused::Written)?;
        let notices = prepared.notices.clone();
        self.saved(prepared);
        Ok(notices)
    }

    /// The entries of the update: each number whose change differs from
    /// what was last saved, sorted, the file's own object written again
    /// where the overlay no longer changes it.
    pub(crate) fn entries(&self) -> Result<Vec<Entry>, Refused> {
        if self.overlay.get(0).is_some() {
            return Err(Refused::ObjectZero);
        }
        let mut entries = BTreeMap::new();
        for (number, now) in self.overlay.changes() {
            if self
                .saved
                .get(number)
                .is_some_and(|before| now.same(before))
            {
                continue;
            }
            let object = match now {
                Change::Written { object, .. } => Some(Arc::clone(object)),
                Change::Deleted { .. } => None,
            };
            let reference = now.reference(number);
            entries.insert(number, Entry { reference, object });
        }
        for (number, before) in self.saved.changes() {
            if self.overlay.get(number).is_none() {
                entries.insert(number, self.restored(before.reference(number))?);
            }
        }
        Ok(entries.into_values().collect())
    }

    /// The entry that gives back the file's own object `reference`, which
    /// an earlier save changed and the overlay no longer does: the object
    /// as the file was opened with it, or free where it had none. An
    /// object an earlier save deleted comes back at its own generation,
    /// not the one its free entry offers next: every reference the file
    /// holds names it by that generation, and the number goes back to the
    /// very object it named, never to another (REQ-PDF-227).
    fn restored(&self, reference: Reference) -> Result<Entry, Refused> {
        let had = self
            .original
            .cross_reference()
            .identifiers()
            .into_iter()
            .find(|identifier| identifier.number == reference.number);
        Ok(match had {
            Some(identifier) => {
                let reference = Reference {
                    number: identifier.number,
                    generation: u16::try_from(identifier.generation).unwrap_or(0),
                };
                Entry {
                    reference,
                    object: Some(Arc::new(
                        read_indirect(self.original.cross_reference(), reference)
                            .map_err(Refused::Unread)?,
                    )),
                }
            }
            None => Entry {
                reference,
                object: None,
            },
        })
    }
}

/// That `later`, a fresh read of `earlier` with `appended` after it, is
/// `earlier` with exactly what `appended` writes: one more revision, each
/// object it changed one the update wrote, as the update wrote it, and
/// the trailer changed in `/Info` alone, to `information` -- read with the
/// cross references the update wrote, not rebuilt by the reader's repair.
fn prove(
    earlier: &Document,
    later: &Document,
    appended: &Appended,
    information: Option<Reference>,
) -> Result<(), Refused> {
    if later.cross_reference().is_repaired() {
        return Err(Refused::Disproved(Disproof::Repaired));
    }
    if later.revisions().len() != earlier.revisions().len() + 1 {
        return Err(Refused::Disproved(Disproof::Revisions));
    }
    let changes = classify(earlier, later)?;
    // Every object the fresh read changed is one the update wrote...
    for number in changes.objects.keys() {
        if !appended
            .entries
            .iter()
            .any(|entry| entry.reference.number == *number)
        {
            return Err(Refused::Disproved(Disproof::Unwritten(*number)));
        }
    }
    // ...and every object the update wrote reads back as it was written.
    for entry in &appended.entries {
        let reads = read_indirect(later.cross_reference(), entry.reference).ok();
        if reads.as_ref() != entry.object.as_deref() {
            return Err(Refused::Disproved(Disproof::Otherwise(
                entry.reference.number,
            )));
        }
    }
    let identifier = later
        .cross_reference()
        .trailer()
        .and_then(|trailer| read_dictionary(&trailer).ok())
        .and_then(|trailer| trailer.get(b"ID").cloned());
    let [first, second] = appended.identifier.clone();
    if identifier
        != Some(Object::Array(vec![
            Object::String(first),
            Object::String(second),
        ]))
    {
        return Err(Refused::Disproved(Disproof::Trailer));
    }
    let trailer_holds = changes.trailer.iter().all(|(key, value)| {
        key.as_slice() == b"Info" && *value == information.map_or(Object::Null, Object::Reference)
    });
    if !trailer_holds {
        return Err(Refused::Disproved(Disproof::Trailer));
    }
    Ok(())
}
