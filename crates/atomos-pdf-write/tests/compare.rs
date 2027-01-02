// SPDX-License-Identifier: Apache-2.0

//! The change classification of two revisions: by place where it can, by
//! value where it must.

mod common;

use atomos_pdf_write::clean::clean_copy;
use atomos_pdf_write::compare::{Changed, Uncompared, classify};
use atomos_pdf_write::draft::Draft;
use atomos_pdf_write::object::{Dictionary, Indirect, Object, Reference};

use common::files::{REOPEN, Section, edited, file, last_section, one_page, open};

/// Verifies: REQ-PDF-229. Technique: example over object streams. Oracle:
/// the one object the test changed, of the objects a clean copy put in
/// object streams.
#[test]
fn a_member_of_an_object_stream_changed_by_an_update_is_the_one_change() {
    let draft = Draft::new(open(&one_page(Section::Table)));
    let copy = clean_copy(&draft, &REOPEN).expect("a copy");
    assert_eq!(
        classify(&copy.document, &copy.document)
            .expect("compared")
            .objects
            .len(),
        0
    );
    let mut draft = Draft::new(open(copy.bytes.as_ref()));
    let page = Reference::new(3);
    let turned = draft
        .object(page)
        .and_then(|page| page.dictionary().cloned())
        .expect("the page")
        .with("Rotate", 180_i64);
    edited(&mut draft).write(page, turned.clone());
    let prepared = draft.prepare(&REOPEN).expect("a save");
    let changes = classify(&copy.document, &open(prepared.bytes())).expect("compared");
    assert_eq!(changes.objects.keys().copied().collect::<Vec<_>>(), vec![3]);
    assert!(matches!(
        changes.objects.get(&3),
        Some(Changed::Modified { later: (_, object), .. }) if *object == Indirect::from(turned.clone())
    ));
}

/// Verifies: REQ-PDF-229. Technique: decision table of an object's two
/// places. Oracle: section 7.5.6's reading of an update: an object
/// written again as it was is no change; one freed is deleted; one new is
/// added; a trailer's key changed is said with its value.
#[test]
fn an_update_is_classified_object_by_object_and_key_by_key() {
    let earlier = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /Producer (old) >>",
        ],
        Section::Table,
    );
    let previous = last_section(&earlier);
    let mut later = earlier.clone();
    let same = later.len();
    later.extend_from_slice(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    );
    let added = later.len();
    later.extend_from_slice(b"5 0 obj\n<< /Title (new) >>\nendobj\n");
    let section = later.len();
    later.extend_from_slice(
        format!(
            "xref\n3 3\n{same:010} 00000 n\r\n0000000000 00001 f\r\n{added:010} 00000 n\r\ntrailer\n<< /Size 6 /Root 1 0 R /Info 5 0 R /Prev {previous} >>\nstartxref\n{section}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let changes = classify(&open(&earlier), &open(&later)).expect("compared");
    assert_eq!(
        (
            changes.objects.keys().copied().collect::<Vec<_>>(),
            changes.objects.get(&4),
            changes.trailer.get(b"Info".as_slice()),
        ),
        (
            vec![4, 5],
            Some(&Changed::Deleted(Reference::new(4))),
            Some(&Object::Reference(Reference::new(5)))
        )
    );
    assert!(matches!(
        changes.objects.get(&5),
        Some(Changed::Added(reference, object))
            if *reference == Reference::new(5)
                && *object == Indirect::from(Dictionary::new().with("Title", atomos_pdf_write::object::String::new(b"new")))
    ));
}

/// Verifies: REQ-PDF-229. Technique: fault injection. Oracle: an object
/// the table names whose bytes are no object cannot be compared.
#[test]
fn an_object_that_cannot_be_read_leaves_the_revisions_uncompared() {
    let earlier = one_page(Section::Table);
    let mut later = earlier.clone();
    let previous = last_section(&earlier);
    let section = later.len();
    // Object 4 is said to be at an offset inside the first object's bytes.
    later.extend_from_slice(
        format!(
            "xref\n4 1\n0000000011 00000 n\r\ntrailer\n<< /Size 5 /Root 1 0 R /Prev {previous} >>\nstartxref\n{section}\n%%EOF\n"
        )
        .as_bytes(),
    );
    assert!(matches!(
        classify(&open(&earlier), &open(&later)),
        Err(Uncompared::Unread { which: "later", .. })
    ));
}
