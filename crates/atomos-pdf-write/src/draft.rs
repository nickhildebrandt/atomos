// SPDX-License-Identifier: Apache-2.0

//! A document being edited: the file as it was opened, the file as it was
//! last saved, the overlay of what the session changed, the counter of
//! numbers, and what the file permits to be changed; and its save -- an
//! incremental update of only what differs from the last saved state,
//! refused where the file does not permit a kind of change it makes,
//! checked against the Arlington model, proven by a fresh read and only
//! then put on the disk (decision 0254 §6).
//!
//! A draft is changed only through an [`Edit`], which names the kind of
//! change it makes ([`Kind`]) and is refused where the file does not
//! permit it ([`crate::permissions::permits`]), or given back a [`Step`]
//! of its history; each change is held with its kind, and the save asks
//! the table again for every kind its update holds, before it writes a
//! byte. Where something restricts the document, the save reads what
//! each object is as well, from what it writes and where the file holds
//! it: an object written beyond what its kinds write is asked as
//! [`Kind::Other`]; a form field, or what its value or appearance is, as
//! a change of the value of each of its names; the encryption, as a
//! change of the protection.
//!
//! A step is of the draft it was taken of alone: another draft refuses
//! it ([`ForeignStep`]).
//!
//! The kinds asked are those of the changes since the last save. A step
//! taken before a save gives back what the save wrote: its changes are
//! asked also of every kind a save wrote the object by since the file was
//! opened.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_cryptography::pdf::Authority;
use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::document::Document;

use crate::compare::{Uncompared, classify};
use crate::explain::{Places, Update};
use crate::incremental::{Appended, Entry, Unappendable, append};
use crate::model::{self, Broken};
use crate::object::{Indirect, Object, Reference, read_dictionary, read_indirect};
use crate::overlay::{Change, Exhausted, Numbers, Overlay, current};
use crate::permissions::{Forbidden, Kind, Restrictions, permits};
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
    /// What the file permits to be changed: the stricter of what it says
    /// as it was opened and as it was last saved, the access as it was
    /// opened.
    restrictions: Restrictions,
    /// The saves made.
    saves: u64,
    /// Every kind a save wrote each object by, and the `/Info` by.
    made: Made,
    /// Whether the overlay was given back from a step taken before a
    /// save.
    given_back: bool,
    /// The draft's own number among the drafts of the process.
    identity: u64,
    /// The first number the counter handed out.
    first: u32,
}

/// The identity the next draft takes.
static DRAFTS: AtomicU64 = AtomicU64::new(0);

/// The kinds of change the saves wrote, since the file was opened.
#[derive(Debug, Clone, Default)]
struct Made {
    /// By object number.
    objects: BTreeMap<u32, BTreeSet<Kind>>,
    /// Of the trailer's `/Info`.
    information: BTreeSet<Kind>,
}

/// A step of a draft's history: its overlay as it was, given back by
/// [`Draft::restore`]. It is made by a draft alone, of changes its edits
/// made, and given back to that draft alone.
#[derive(Debug, Clone)]
pub struct Step {
    /// The draft it was taken of.
    identity: u64,
    /// The overlay.
    overlay: Overlay,
    /// The saves the draft had made when the step was taken.
    saves: u64,
    /// Whether the overlay was given back from a step taken before a
    /// save.
    given_back: bool,
}

/// A step given back to a draft other than the one it was taken of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the step is of another draft")]
pub struct ForeignStep;

/// A change being made to a draft, of one kind: the one way its overlay
/// is changed, each object it writes or deletes held with the kind. It
/// reads the draft as the draft reads itself.
#[derive(Debug)]
pub struct Edit<'a> {
    draft: &'a mut Draft,
    kind: Kind,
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

/// Why a save was refused; the file on the disk stays as it was.
#[derive(Debug, thiserror::Error)]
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
    /// The file does not permit a kind of change the save makes.
    #[error(transparent)]
    Forbidden(#[from] Forbidden),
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

/// Where a fresh read differs from what a save wrote.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

impl Draft {
    /// The draft of `document`, nothing changed yet.
    #[must_use]
    pub fn new(document: Document) -> Self {
        let numbers = Numbers::of(&document);
        let restrictions = Restrictions::of(&document);
        Self {
            // Ordering: Relaxed -- it orders nothing else; each draft takes its own.
            identity: DRAFTS.fetch_add(1, Ordering::Relaxed),
            first: numbers.next(),
            original: document,
            base: None,
            saved: Overlay::new(),
            overlay: Overlay::new(),
            numbers,
            restrictions,
            saves: 0,
            made: Made::default(),
            given_back: false,
        }
    }

    /// What the file permits to be changed.
    #[must_use]
    pub fn restrictions(&self) -> &Restrictions {
        &self.restrictions
    }

    /// Whether the file permits a change of `kind`.
    ///
    /// # Errors
    ///
    /// [`Forbidden`] where it does not, with the reason.
    pub fn permits(&self, kind: &Kind) -> Result<(), Forbidden> {
        permits(&self.restrictions, kind)
    }

    /// A change of `kind` begun, where the file permits it.
    ///
    /// # Errors
    ///
    /// [`Forbidden`] where the file does not permit it, with the reason;
    /// nothing is changed.
    pub fn edit(&mut self, kind: Kind) -> Result<Edit<'_>, Forbidden> {
        self.permits(&kind)?;
        Ok(Edit { draft: self, kind })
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

    /// The overlay now as a step of the history.
    #[must_use]
    pub fn step(&self) -> Step {
        Step {
            identity: self.identity,
            overlay: self.overlay.clone(),
            saves: self.saves,
            given_back: self.given_back,
        }
    }

    /// The overlay a step of the history kept, made the overlay now. The
    /// counter of numbers is not set back.
    ///
    /// # Errors
    ///
    /// [`ForeignStep`] where the step was taken of another draft; the
    /// draft stays as it was.
    pub fn restore(&mut self, step: Step) -> Result<(), ForeignStep> {
        if step.identity != self.identity {
            return Err(ForeignStep);
        }
        self.given_back = step.given_back || step.saves < self.saves;
        self.overlay = step.overlay;
        Ok(())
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
        self.permitted(&entries)?;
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
        // The fresh read opens an encrypted file without a password: what
        // it grants is not what the file was opened with.
        let access = self.restrictions.access;
        self.restrictions =
            std::mem::take(&mut self.restrictions).joined(Restrictions::of(&prepared.document));
        self.restrictions.access = access;
        for (number, _) in prepared.overlay.changes() {
            self.made
                .objects
                .entry(number)
                .or_default()
                .extend(prepared.overlay.kinds(number).cloned());
        }
        self.made
            .information
            .extend(prepared.overlay.information_kinds().cloned());
        self.overlay.settle(&prepared.overlay);
        self.base = Some(prepared.document);
        self.saved = prepared.overlay;
        self.saves += 1;
        self.given_back = self.given_back && self.overlay != self.saved;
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

    /// Whether the file permits every kind of change the update of
    /// `entries` makes: the kinds that made each entry's object since the
    /// last save, and the kinds that set the trailer's `/Info` where it
    /// changes. Where the overlay was given back from a step taken before
    /// a save, or an entry was made by no kind since, the kinds every save
    /// wrote the object by are asked too: an object given back is a change
    /// of the kinds that changed it. Where something restricts the
    /// document, an object written beyond what its kinds write, and an
    /// `/Info` set by no change of metadata, are asked as [`Kind::Other`]
    /// too; a form field, or an object its value or appearance is, as a
    /// change of the value of each name the field is read by; and the
    /// encryption dictionary, or an object it refers to, as a change of
    /// the protection.
    ///
    /// # Errors
    ///
    /// [`Forbidden`] for the first kind the file does not permit.
    pub(crate) fn permitted(&self, entries: &[Entry]) -> Result<(), Forbidden> {
        let mut kinds: BTreeSet<Kind> = entries
            .iter()
            .flat_map(|entry| self.kinds_of(entry.reference.number))
            .cloned()
            .collect();
        let information = self.information_kinds();
        kinds.extend(information.iter().copied().cloned());
        if self.is_restricted() {
            let base = self.base();
            let update = Update {
                entries,
                handed: (self.first, self.numbers.next()),
                information: self.information(),
            };
            let places = Places::of(base, self.catalogue(), &update);
            for entry in entries {
                let number = entry.reference.number;
                let before = places
                    .held(number)
                    .and_then(|held| read_indirect(base.cross_reference(), held).ok());
                // A field, or its value or appearance, is a change of each
                // name it is read by; the encryption, of the protection.
                kinds.extend(places.names(number).cloned().map(Kind::FormValue));
                if places.protects(number) {
                    kinds.insert(Kind::Protection);
                }
                if !places.explains(
                    &self.kinds_of(number),
                    number,
                    before.as_ref(),
                    entry.object.as_deref(),
                ) {
                    kinds.insert(Kind::Other);
                }
            }
            if !information.is_empty()
                && !information
                    .iter()
                    .any(|kind| matches!(kind, Kind::Metadata | Kind::Other))
            {
                kinds.insert(Kind::Other);
            }
        }
        kinds.iter().try_for_each(|kind| self.permits(kind))
    }

    /// Whether something restricts the document: a signature, or an
    /// encryption it was opened under without its owner's password.
    fn is_restricted(&self) -> bool {
        self.restrictions.is_signed()
            || self
                .restrictions
                .access
                .is_some_and(|access| access.permissions.authority == Authority::User)
    }

    /// The kinds a change of the trailer's `/Info` in the update is asked
    /// of, as [`Self::permitted`] says; none where the update leaves it.
    fn information_kinds(&self) -> BTreeSet<&Kind> {
        let mut kinds = BTreeSet::new();
        if self.overlay.information() != self.saved.information() {
            kinds.extend(self.overlay.information_kinds());
            if self.given_back || kinds.is_empty() {
                kinds.extend(&self.made.information);
            }
        }
        kinds
    }

    /// The kinds a change of object number `number` in the update is
    /// asked of, as [`Self::permitted`] says.
    fn kinds_of(&self, number: u32) -> BTreeSet<&Kind> {
        let mut kinds: BTreeSet<&Kind> = self.overlay.kinds(number).collect();
        if self.given_back || kinds.is_empty() {
            kinds.extend(self.made.objects.get(&number).into_iter().flatten());
        }
        kinds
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

impl Deref for Edit<'_> {
    type Target = Draft;

    fn deref(&self) -> &Draft {
        self.draft
    }
}

impl Edit<'_> {
    /// Object `reference` is `object` from now on.
    pub fn write(&mut self, reference: Reference, object: impl Into<Indirect>) {
        self.draft
            .overlay
            .write(self.kind.clone(), reference, object);
    }

    /// Object `reference` is deleted from now on.
    pub fn delete(&mut self, reference: Reference) {
        self.draft.overlay.delete(self.kind.clone(), reference);
    }

    /// A new object, numbered by the counter.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where no number is left.
    pub fn create(&mut self, object: impl Into<Indirect>) -> Result<Reference, Exhausted> {
        let reference = self.draft.numbers.take()?;
        self.write(reference, object);
        Ok(reference)
    }

    /// A number for an object to be written later, as one that refers to
    /// another must be known before the other is.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where no number is left.
    pub fn reserve(&mut self) -> Result<Reference, Exhausted> {
        self.draft.numbers.take()
    }

    /// The document's `/Info` from now on.
    pub fn set_information(&mut self, information: Reference) {
        self.draft
            .overlay
            .set_information(self.kind.clone(), information);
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

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use atomos_budget::{Budget, Limits as BudgetLimits};
    use atomos_cryptography::pdf::{Authority, protect};
    use atomos_pdf_syntax::context::{Context, Limits};
    use atomos_pdf_syntax::document::Document;

    use super::Draft;
    use crate::object::{Dictionary, Object, Reference};
    use crate::permissions::Kind;
    use crate::reopen::InProcess;

    /// A file of one page (3) encrypted by the standard handler's
    /// revision 6 (4), its user's password empty and its owner's "owner",
    /// granting a user nothing: it opens, with no password, for a user.
    fn encrypted() -> Vec<u8> {
        let (_, protection) = protect(b"", b"owner", 0, true).expect("sealed");
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_owned(),
            format!(
                "<< /Filter /Standard /V 5 /R 6 /Length 256 /P {} /O <{}> /U <{}> /OE <{}> \
                 /UE <{}> /Perms <{}> /CF << /StdCF << /CFM /AESV3 /Length 32 >> >> \
                 /StmF /StdCF /StrF /StdCF >>",
                protection.permissions,
                atomos_hexadecimal::encode(protection.owner),
                atomos_hexadecimal::encode(protection.user),
                atomos_hexadecimal::encode(protection.owner_key),
                atomos_hexadecimal::encode(protection.user_key),
                atomos_hexadecimal::encode(protection.permissions_sealed),
            ),
        ];
        let mut file = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for (at, body) in objects.iter().enumerate() {
            offsets.push(file.len());
            file.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", at + 1).as_bytes());
        }
        let start = file.len();
        let mut table = String::from("xref\n0 5\n0000000000 65535 f\r\n");
        for offset in offsets {
            let _ = write!(table, "{offset:010} 00000 n\r\n");
        }
        let _ = write!(
            table,
            "trailer\n<< /Size 5 /Root 1 0 R /Encrypt 4 0 R \
             /ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>] >>\n\
             startxref\n{start}\n%%EOF\n"
        );
        file.extend_from_slice(table.as_bytes());
        file
    }

    /// Verifies: REQ-PDF-257. Technique: state-transition, a save of a
    /// document its owner opened. Oracle: section 7.6.1, the owner's
    /// password lifts the restrictions for the session; the fresh read of
    /// a save, which opens the file without a password -- as a user here
    /// -- takes nothing of that.
    #[test]
    fn the_owner_s_access_outlasts_a_save() {
        let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
        let mut draft = Draft::new(Document::read(encrypted(), context).expect("a document"));
        // As the owner's password opens it: the test holds no password.
        let opened = draft.restrictions.access.as_mut().map(|access| {
            access.permissions.authority = Authority::Owner;
        });
        let page = Dictionary::new()
            .with("Type", "Page")
            .with("Parent", Reference::new(2))
            .with(
                "MediaBox",
                vec![
                    Object::Integer(0),
                    Object::Integer(0),
                    Object::Integer(612),
                    Object::Integer(792),
                ],
            )
            .with("Rotate", 90_i64);
        draft
            .edit(Kind::Annotation)
            .expect("the owner's")
            .write(Reference::new(3), page);
        let reopen = InProcess {
            budget: BudgetLimits::UNLIMITED,
        };
        let prepared = draft.prepare(&reopen).expect("a save");
        draft.saved(prepared);
        assert_eq!(
            (
                opened,
                draft
                    .restrictions
                    .access
                    .map(|access| access.permissions.authority),
                draft.permits(&Kind::Annotation),
            ),
            (Some(()), Some(Authority::Owner), Ok(()))
        );
    }
}
