// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-226, REQ-PDF-227, REQ-PDF-229, REQ-PDF-230,
//! REQ-PDF-252, REQ-PDF-253.
//!
//! An overlay made of operations the input names, applied to a document
//! and saved by atomos-pdf-write's incremental update, then read back.
//! The first byte's lowest bit chooses the document: clear, a one-page
//! file of the target's own, the rest of the input the operations; set,
//! the rest of the input is the file, and a fixed set of operations is
//! applied to whatever it opens as. Each operation is two bytes, a kind
//! and a value: create a content stream of the value's digits, write a
//! dictionary over an object number, delete a number, create a stream of
//! the value's bytes, keep the overlay as a step of the history, go back
//! to the step kept, and save in memory, so that the next save writes only
//! what differs. A change is made by an edit of the kind of change the
//! value names, which the file may refuse (a certified or locked file of
//! the input's). Before each save the catalogue's page tree's first page
//! is written with the streams made as its contents, so that the save
//! reaches them.
//!
//! What must hold: no panic, no loop; a save is made or refused by name;
//! a save made starts with the document's bytes unchanged, gives no new
//! object a number the file used, and reads back, by a fresh read, with
//! every object the session created as it was created; an edit is begun
//! exactly where the table of what the file permits, read from the file
//! as it was opened, permits its kind; on the target's own document a
//! save is refused only where an object breaks the Arlington model (a
//! dictionary written over the catalogue or the page tree), object 0 is
//! written, the catalogue is deleted -- the trailer's `/Root` then names
//! a free object, which the fresh read finds only by rebuilding the
//! cross references, and the proof refuses -- or nothing changed since
//! the last save.
//!
//! Dictionary: `fuzz/dict/pdf.dict`, given to AFL with `-x`.
//!
//! Its input comes from: any PDF a person edits in the Document Viewer.
//!
//! Checksums: none.

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_write::draft::{Disproof, Draft, Edit, Refused};
use atomos_pdf_write::object::{Dictionary, Indirect, Object, Reference, Stream, read_indirect};
use atomos_pdf_write::overlay::{Change, Numbers};
use atomos_pdf_write::permissions::{Kind, Restrictions, permits};
use atomos_pdf_write::reopen::InProcess;

/// The budget each read of a run draws on: the inputs AFL makes stay far
/// below it.
const BYTES: u64 = 16 << 20;

/// The fresh read that proves each save.
const REOPEN: InProcess = InProcess {
    budget: BudgetLimits {
        bytes: BYTES,
        work: u64::MAX,
    },
};

/// The target's own document: a catalogue, a page tree, one page.
const ONE_PAGE: &[u8] = b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n\
xref\n0 4\n0000000000 65535 f\r\n0000000009 00000 n\r\n0000000058 00000 n\r\n0000000115 00000 n\r\n\
trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n186\n%%EOF\n";

/// The operations applied to a file the input is.
const FIXED: &[u8] = &[0, 7, 1, 3, 4, 0, 2, 1, 3, 9, 6, 0, 5, 0, 0, 2];

/// The kind of change the value `value` names: every kind an edit of the
/// overlay makes.
fn kind(value: u8) -> Kind {
    match value % 8 {
        0 => Kind::Annotation,
        1 => Kind::Stamp,
        2 => Kind::FormValue(Arc::from("field")),
        3 => Kind::Signature(None),
        4 => Kind::PageTemplate,
        5 => Kind::Arrangement,
        6 => Kind::Metadata,
        _ => Kind::Validation,
    }
}

/// An edit of `draft` of the kind `value` names, where the file permits
/// it: begun exactly where the table, read from the file as it was
/// opened, says so.
fn edit(draft: &mut Draft, value: u8) -> Option<Edit<'_>> {
    let kind = kind(value);
    let table = permits(&Restrictions::of(draft.original()), &kind);
    let edit = draft.edit(kind);
    assert_eq!(
        edit.is_ok(),
        table.is_ok(),
        "the edit and the table disagree"
    );
    edit.ok()
}

fn open(bytes: &[u8]) -> Option<Document> {
    let context = Context::new(
        Budget::new(BudgetLimits {
            bytes: BYTES,
            work: u64::MAX,
        }),
        Limits::DEFAULT,
    );
    Document::read(bytes.to_vec(), context).ok()
}

/// The first page of the target's own document, object 3, written with
/// `created` as its contents: on a file of the input's, object 3 is
/// whatever it is, and its save may be refused.
fn reach(draft: &mut Draft, created: &[(Reference, Indirect)]) {
    let contents: Vec<Object> = created
        .iter()
        .map(|(reference, _)| Object::Reference(*reference))
        .collect();
    let Some(mut edit) = edit(draft, 0) else {
        return;
    };
    edit.write(
        Reference::new(3),
        Dictionary::new()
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
            .with("Contents", contents),
    );
}

fn exercise(input: &[u8]) {
    let Some((&choice, rest)) = input.split_first() else {
        return;
    };
    let own = choice & 1 == 0;
    let (file, operations) = if own { (ONE_PAGE, rest) } else { (rest, FIXED) };
    let Some(document) = open(file) else {
        assert!(!own, "the target's own document opens");
        return;
    };
    let used = Numbers::of(&document).next();
    let mut draft = Draft::new(document);
    let mut created: Vec<(Reference, Indirect)> = Vec::new();
    let mut kept = Vec::new();
    for &[kind, value] in operations.as_chunks::<2>().0 {
        match kind % 7 {
            0 => {
                let object = Indirect::from(Stream::new(
                    Dictionary::new(),
                    value.to_string().into_bytes(),
                ));
                if let Some(reference) =
                    edit(&mut draft, value).and_then(|mut edit| edit.create(object.clone()).ok())
                {
                    created.push((reference, object));
                }
            }
            1 => {
                if let Some(mut edit) = edit(&mut draft, value) {
                    edit.write(
                        Reference::new(u32::from(value) % used.max(1)),
                        Dictionary::new().with("Value", i64::from(value)),
                    );
                }
            }
            2 => {
                let reference = Reference::new(u32::from(value) % used.max(1));
                if let Some(mut edit) = edit(&mut draft, value) {
                    created.retain(|(made, _)| *made != reference);
                    edit.delete(reference);
                }
            }
            3 => {
                let object = Indirect::from(Stream::new(
                    Dictionary::new(),
                    vec![value; usize::from(value)],
                ));
                if let Some(reference) =
                    edit(&mut draft, value).and_then(|mut edit| edit.create(object.clone()).ok())
                {
                    created.push((reference, object));
                }
            }
            4 => kept.push((draft.step(), created.clone())),
            5 => {
                if let Some((step, before)) = kept.pop() {
                    draft.restore(step).expect("the draft's own step");
                    created = before;
                }
            }
            _ => {
                reach(&mut draft, &created);
                if let Ok(prepared) = draft.prepare(&REOPEN) {
                    draft.saved(prepared);
                }
            }
        }
    }
    reach(&mut draft, &created);
    let base = draft.base().cross_reference().data().to_vec();
    let changed = draft.is_changed();
    let uncatalogued = matches!(draft.overlay().get(1), Some(Change::Deleted { .. }));
    match draft.prepare(&REOPEN) {
        Ok(prepared) => {
            assert_eq!(prepared.bytes().get(..base.len()), Some(base.as_slice()));
            let saved = open(prepared.bytes()).expect("a save reads back");
            for (reference, object) in &created {
                assert!(reference.number >= used, "a number the file used");
                assert_eq!(
                    read_indirect(saved.cross_reference(), *reference)
                        .ok()
                        .as_ref(),
                    Some(object)
                );
            }
        }
        Err(refused) => assert!(
            !own || matches!(refused, Refused::Broken(_) | Refused::ObjectZero)
                || (uncatalogued && matches!(refused, Refused::Disproved(Disproof::Repaired)))
                || (!changed && matches!(refused, Refused::Unchanged)),
            "the target's own document refused: {refused}"
        ),
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}
