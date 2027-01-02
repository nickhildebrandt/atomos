// SPDX-License-Identifier: Apache-2.0

//! The overlay's changes and the counter of numbers, at their edges.

mod common;

use std::sync::Arc;

use atomos_pdf_write::draft::Draft;
use atomos_pdf_write::object::{Dictionary, Indirect, Reference};
use atomos_pdf_write::overlay::{Change, Exhausted, MOST_OBJECTS, Numbers};
use atomos_pdf_write::permissions::Kind;

use common::files::{REOPEN, Section, edited, one_page, open, turned};

/// Verifies: REQ-PDF-230. Technique: partition of the pairs of changes.
/// Oracle: two deletions of one generation are one change; of two
/// generations, or a deletion and a write, two.
#[test]
fn changes_are_the_same_only_as_the_same_kind_of_one_generation() {
    let written = Change::Written {
        generation: 0,
        object: Arc::new(Indirect::from(Dictionary::new())),
    };
    let deleted = |generation| Change::Deleted { generation };
    assert_eq!(
        (
            deleted(0).same(&deleted(0)),
            deleted(0).same(&deleted(1)),
            deleted(0).same(&written),
            written.same(&written.clone()),
        ),
        (true, false, false, true)
    );
}

/// Verifies: REQ-PDF-227. Technique: boundary. Oracle: ISO 32000-2
/// Annex C, 8,388,607 indirect objects at most.
#[test]
fn the_counter_hands_out_the_last_number_and_then_none() {
    let mut numbers = Numbers::from(MOST_OBJECTS);
    assert_eq!(
        (
            numbers.take(),
            numbers.take(),
            Exhausted.to_string().contains("8,388,607"),
        ),
        (Ok(Reference::new(MOST_OBJECTS)), Err(Exhausted), true)
    );
}

/// Verifies: REQ-PDF-227. Technique: example, both kinds of section.
/// Oracle: the `/Size` the test wrote in the file's trailer or
/// cross-reference stream.
#[test]
fn the_counter_starts_at_the_size_of_either_kind_of_section() {
    assert_eq!(
        (
            Numbers::of(&open(&one_page(Section::Table))).next(),
            Numbers::of(&open(&one_page(Section::Stream))).next(),
        ),
        (4, 5)
    );
}

/// Verifies: REQ-PDF-232. Technique: example. Oracle: a deleted object is
/// no object of the draft's, while the file still holds it.
#[test]
fn a_deleted_object_is_none_of_the_draft_s() {
    let original = one_page(Section::Table);
    let mut draft = Draft::new(open(&original));
    let page = Reference::new(3);
    edited(&mut draft).delete(page);
    assert_eq!(
        (
            draft.object(page).is_none(),
            draft.original().cross_reference().data() == original.as_slice()
        ),
        (true, true)
    );
}

/// Verifies: REQ-PDF-252. Technique: example. Oracle: every kind that
/// wrote or deleted an object since the last save is held with it, and
/// the kinds that set the trailer's `/Info`; two overlays that change the
/// same objects alike are equal whatever kinds made them; a save lets go
/// of the kinds of what it wrote.
#[test]
fn a_change_is_held_with_every_kind_that_made_it() {
    let page = Reference::new(3);
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    draft
        .edit(Kind::Arrangement)
        .expect("permitted")
        .write(page, Dictionary::new());
    draft
        .edit(Kind::Annotation)
        .expect("permitted")
        .delete(page);
    draft
        .edit(Kind::Metadata)
        .expect("permitted")
        .set_information(Reference::new(4));
    let mut alike = Draft::new(open(&one_page(Section::Table)));
    alike.edit(Kind::Stamp).expect("permitted").delete(page);
    alike
        .edit(Kind::Stamp)
        .expect("permitted")
        .set_information(Reference::new(4));
    let overlay = draft.overlay().clone();
    let mut saved = Draft::new(open(&one_page(Section::Table)));
    saved
        .edit(Kind::Arrangement)
        .expect("permitted")
        .write(page, turned());
    let prepared = saved.prepare(&REOPEN);
    let settled = prepared.map(|prepared| {
        saved.saved(prepared);
        saved.overlay().kinds(page.number).count()
    });
    assert_eq!(
        (
            overlay.kinds(page.number).cloned().collect::<Vec<_>>(),
            overlay.kinds(1).count(),
            overlay.information_kinds().cloned().collect::<Vec<_>>(),
            &overlay == alike.overlay(),
            settled.ok(),
        ),
        (
            vec![Kind::Annotation, Kind::Arrangement],
            0,
            vec![Kind::Metadata],
            true,
            Some(0),
        )
    );
}
