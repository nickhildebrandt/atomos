// SPDX-License-Identifier: Apache-2.0

//! The incremental save: the original's bytes kept, numbers never used
//! again, only what differs from the last save written, every save proven
//! by a fresh read.

mod common;

use std::sync::Arc;

use atomos_pdf_write::Unappendable;
use atomos_pdf_write::compare::{Changed, classify};
use atomos_pdf_write::draft::{Draft, Notice, Refused};
use atomos_pdf_write::object::{Dictionary, Indirect, Object, Reference, Stream, read_indirect};
use atomos_pdf_write::overlay::Numbers;
use proptest::prelude::{prop, prop_assert, prop_assert_eq, proptest};

use common::files::{
    REOPEN, Section, edited, file, file_trailed, last_section, linearised, misplaced, one_page,
    open, turned,
};

/// The page of [`one_page`].
const PAGE: Reference = Reference::new(3);

/// Verifies: REQ-PDF-226, REQ-PDF-229. Technique: example, both kinds of
/// cross-reference section. Oracle: the original's bytes as the test wrote
/// them, and the page as the test changed it, read back by the one reader.
#[test]
fn a_save_appends_a_section_of_the_file_s_own_kind_after_its_bytes_unchanged() {
    for section in [Section::Table, Section::Stream] {
        let original = one_page(section);
        let mut draft = Draft::new(open(&original));
        edited(&mut draft).write(PAGE, turned());
        let prepared = draft.prepare(&REOPEN).expect("a save");
        let bytes = prepared.bytes();
        let appended = bytes.get(original.len()..).expect("an update");
        assert_eq!(bytes.get(..original.len()), Some(original.as_slice()));
        let saved = open(bytes);
        assert_eq!(
            (
                saved.revisions().len(),
                appended.windows(4).any(|window| window == b"xref"),
                read_indirect(saved.cross_reference(), PAGE).expect("the page"),
            ),
            (2, true, Indirect::from(turned())),
            "{section:?}"
        );
        let kind = if section == Section::Table {
            appended.windows(5).any(|window| window == b"\nxref")
        } else {
            appended.windows(11).any(|window| window == b"/Type /XRef")
        };
        assert!(kind, "{section:?}: {}", String::from_utf8_lossy(appended));
    }
}

/// Verifies: REQ-PDF-227. Technique: partition, a first trailer's `/Size`
/// true or one short. Oracle: the number object 4 had in the first
/// revision, which the second freed: whatever either `/Size` says, 4 is
/// never handed out again.
#[test]
fn a_new_object_takes_a_number_above_every_revision_s_even_a_freed_one() {
    for oldest in ["/Size 5 ", "/Size 4 "] {
        // Object 4 is in the first revision and freed by the second, whose
        // table names only objects up to 3 and whose /Size is 4.
        let written = file(
            &[
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                "<< /Producer (old) >>",
            ],
            Section::Table,
        );
        let mut bytes = written.clone();
        let size = bytes
            .windows(oldest.len())
            .position(|window| window == b"/Size 5 ")
            .expect("the first trailer's /Size");
        bytes[size..size + oldest.len()].copy_from_slice(oldest.as_bytes());
        let previous = last_section(&bytes);
        let start = bytes.len();
        bytes.extend_from_slice(
            format!(
                "xref\n4 1\n0000000000 00001 f\r\ntrailer\n<< /Size 4 /Root 1 0 R /Prev {previous} >>\nstartxref\n{start}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let document = open(&bytes);
        assert_eq!(Numbers::of(&document).next(), 5, "{oldest}");
        let mut draft = Draft::new(document);
        let created = edited(&mut draft)
            .create(Dictionary::new().with("Producer", Object::Null))
            .expect("a number");
        assert_eq!(created, Reference::new(5), "{oldest}");
    }
}

/// Verifies: REQ-PDF-227. Technique: example over the history. Oracle:
/// the numbers handed out before the undo.
#[test]
fn an_undone_step_gives_back_its_overlay_but_never_its_numbers() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    let before = draft.step();
    let first = edited(&mut draft)
        .create(Dictionary::new())
        .expect("a number");
    draft.restore(before).expect("its own step");
    let second = edited(&mut draft)
        .create(Dictionary::new())
        .expect("a number");
    assert_eq!((first, second), (Reference::new(4), Reference::new(5)));
}

/// Verifies: REQ-PDF-226, REQ-PDF-230. Technique: example of two saves.
/// Oracle: the objects each save changed, as the test changed them.
#[test]
fn a_second_save_writes_only_what_changed_since_the_first() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    edited(&mut draft).write(PAGE, turned());
    let first = draft.prepare(&REOPEN).expect("a save");
    let first_length = first.bytes().len();
    draft.saved(first);
    let note = edited(&mut draft)
        .create(
            Dictionary::new().with("Producer", atomos_pdf_write::object::String::text("second")),
        )
        .expect("a number");
    edited(&mut draft).set_information(note);
    let second = draft.prepare(&REOPEN).expect("a save");
    let earlier = open(second.bytes().get(..first_length).expect("the first save"));
    let later = open(second.bytes());
    let changes = classify(&earlier, &later).expect("compared");
    assert_eq!(later.revisions().len(), 3);
    assert_eq!(
        changes.objects.keys().copied().collect::<Vec<_>>(),
        vec![note.number]
    );
    assert!(matches!(
        changes.objects.get(&note.number),
        Some(Changed::Added(reference, _)) if *reference == note
    ));
}

/// Verifies: REQ-PDF-230. Technique: example. Oracle: the file's own page
/// before the session changed it.
#[test]
fn a_change_undone_after_a_save_writes_the_file_s_own_object_again() {
    let original = one_page(Section::Stream);
    let mut draft = Draft::new(open(&original));
    let untouched = draft.step();
    edited(&mut draft).write(PAGE, turned());
    let first = draft.prepare(&REOPEN).expect("a save");
    draft.saved(first);
    draft.restore(untouched).expect("its own step");
    let second = draft.prepare(&REOPEN).expect("a save");
    let page = read_indirect(open(second.bytes()).cross_reference(), PAGE).expect("the page");
    assert_eq!(
        page,
        read_indirect(open(&original).cross_reference(), PAGE).expect("the page")
    );
}

/// Verifies: REQ-PDF-232. Technique: example, each kind of section (a
/// table's free entry, and a cross-reference stream's of type 0). Oracle:
/// a deleted object is free in the update, and its bytes stay in the
/// original, as section 7.5.6 has it; the number is never handed out
/// again -- above the table's 3, and above the streams' own 4 and 5.
#[test]
fn a_deletion_frees_the_number_and_says_that_earlier_revisions_keep_it() {
    for (section, next) in [(Section::Table, 4), (Section::Stream, 6)] {
        let original = one_page(section);
        let mut draft = Draft::new(open(&original));
        edited(&mut draft).delete(PAGE);
        let prepared = draft.prepare(&REOPEN).expect("a save");
        let saved = open(prepared.bytes());
        assert_eq!(
            (
                prepared.notices(),
                read_indirect(saved.cross_reference(), PAGE).is_err(),
                Numbers::of(&saved).next(),
                prepared.bytes().get(..original.len()) == Some(original.as_slice()),
            ),
            (&[Notice::EarlierRevisionsKeep][..], true, next, true),
            "{section:?}"
        );
    }
}

/// Verifies: REQ-PDF-226. Technique: example. Oracle: the reader's own
/// repair of a file whose `startxref` names nothing.
#[test]
fn a_file_whose_cross_reference_data_was_rebuilt_is_not_updated() {
    let bytes = misplaced(&one_page(Section::Table));
    let mut draft = Draft::new(open(&bytes));
    edited(&mut draft).write(PAGE, turned());
    assert!(matches!(
        draft.prepare(&REOPEN),
        Err(Refused::Unappendable(Unappendable::Damaged))
    ));
}

/// Verifies: REQ-PDF-229. Technique: example. Oracle: the stream's data
/// and its dictionary as written, its `/Length` the data's.
#[test]
fn a_stream_reads_back_with_its_data_and_the_length_of_it() {
    let mut draft = Draft::new(open(&one_page(Section::Stream)));
    let content = Stream::new(
        Dictionary::new().with("Length", 1_i64),
        b"q 1 0 0 1 0 0 cm Q".to_vec(),
    );
    let reference = edited(&mut draft)
        .create(content.clone())
        .expect("a number");
    edited(&mut draft).write(PAGE, turned().with("Contents", reference));
    let prepared = draft.prepare(&REOPEN).expect("a save");
    assert_eq!(
        read_indirect(open(prepared.bytes()).cross_reference(), reference).expect("the stream"),
        Indirect::Stream(content)
    );
}

/// Verifies: REQ-PDF-230. Technique: example. Oracle: the step of the
/// history holds the very object the draft holds, and a save taken as
/// saved leaves nothing changed.
#[test]
fn the_overlay_is_shared_by_its_steps_and_the_changed_state_follows_the_save() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    assert!(!draft.is_changed());
    edited(&mut draft).write(PAGE, turned());
    let step = draft.overlay().clone();
    let held = draft.object(PAGE).expect("the page");
    assert!(Arc::ptr_eq(&held, &step_object(&step, PAGE.number)));
    assert!(draft.is_changed());
    let prepared = draft.prepare(&REOPEN).expect("a save");
    draft.saved(prepared);
    assert!(!draft.is_changed());
}

/// The object a step of the history holds for `number`.
fn step_object(overlay: &atomos_pdf_write::overlay::Overlay, number: u32) -> Arc<Indirect> {
    match overlay.get(number) {
        Some(atomos_pdf_write::overlay::Change::Written { object, .. }) => Arc::clone(object),
        _ => panic!("a written object"),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-226, REQ-PDF-227, REQ-PDF-229. Technique:
    /// property over overlays of any shape. Oracle: the original's bytes
    /// as written by the test, the overlay's objects, and every number
    /// the original used.
    #[test]
    fn every_save_keeps_the_original_and_reads_back_as_its_overlay(
        changes in prop::collection::vec((0_u8..3, 0_i64..1000), 0..12),
        table in proptest::bool::ANY,
    ) {
        let section = if table { Section::Table } else { Section::Stream };
        let original = one_page(section);
        let mut draft = Draft::new(open(&original));
        // Each object made is a content stream of the page, so that the
        // save reaches it; the page is written last, with its contents.
        let mut made: Vec<(Reference, i64)> = Vec::new();
        let mut unit = 1_i64;
        for (kind, value) in changes {
            match kind {
                0 => {
                    let reference = edited(&mut draft)
                        .create(Stream::new(Dictionary::new(), value.to_string().into_bytes()))
                        .expect("a number");
                    made.push((reference, value));
                }
                1 => unit = value + 1,
                _ => {
                    if let Some((reference, _)) = made.pop() {
                        edited(&mut draft).delete(reference);
                    }
                }
            }
        }
        let contents: Vec<Object> = made.iter().map(|(reference, _)| Object::Reference(*reference)).collect();
        edited(&mut draft).write(PAGE, turned().with("UserUnit", unit).with("Contents", contents));
        let prepared = draft.prepare(&REOPEN).expect("a save");
        let saved = open(prepared.bytes());
        prop_assert_eq!(prepared.bytes().get(..original.len()), Some(original.as_slice()));
        for (reference, value) in made {
            prop_assert!(reference.number > 3);
            prop_assert_eq!(
                read_indirect(saved.cross_reference(), reference).ok(),
                Some(Indirect::from(Stream::new(Dictionary::new(), value.to_string().into_bytes())))
            );
        }
        prop_assert_eq!(
            read_indirect(saved.cross_reference(), PAGE).ok().map(Arc::new),
            draft.object(PAGE)
        );
    }
}

/// The object the trailer of `bytes` names as its `/Info`.
fn trailer_information(bytes: &[u8]) -> Option<u32> {
    open(bytes)
        .cross_reference()
        .trailer()
        .and_then(|trailer| trailer.reference(b"Info"))
        .map(|identifier| identifier.number)
}

/// Verifies: REQ-PDF-229, REQ-PDF-230. Technique: example. Oracle: ISO
/// 32000-2 §7.5.4, a table of one subsection at least; the trailer's
/// `/Info` as the session left it -- named, then undone after the save.
#[test]
fn an_information_named_then_undone_is_written_and_taken_back() {
    let original = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /Producer (old) >>",
        ],
        Section::Table,
    );
    let mut draft = Draft::new(open(&original));
    let untouched = draft.step();
    edited(&mut draft).set_information(Reference::new(4));
    let first = draft.prepare(&REOPEN).expect("a save");
    let update = first
        .bytes()
        .get(original.len()..)
        .expect("an update")
        .to_vec();
    assert!(
        update.starts_with(b"xref\n0 1\n0000000000 65535 f\r\ntrailer\n"),
        "{}",
        String::from_utf8_lossy(&update)
    );
    assert_eq!(trailer_information(first.bytes()), Some(4));
    draft.saved(first);
    draft.restore(untouched).expect("its own step");
    let second = draft.prepare(&REOPEN).expect("a save");
    assert_eq!(
        (trailer_information(second.bytes()), draft.information()),
        (None, None)
    );
}

/// Verifies: REQ-PDF-226. Technique: example. Oracle: ISO 32000-2
/// §7.5.5, `startxref` naming the white space and a comment before the
/// table, which the reader skips: the update is a table too.
#[test]
fn a_table_named_by_the_white_space_before_it_is_updated_by_a_table() {
    let plain = one_page(Section::Table);
    let at = last_section(&plain);
    let mut original = plain[..at].to_vec();
    original.extend_from_slice(b"\n% before the table\n");
    original.extend_from_slice(&plain[at..]);
    let mut draft = Draft::new(open(&original));
    edited(&mut draft).write(PAGE, turned());
    let prepared = draft.prepare(&REOPEN).expect("a save");
    let update = prepared.bytes().get(original.len()..).expect("an update");
    assert!(
        update.windows(5).any(|window| window == b"xref\n")
            && !update.windows(5).any(|window| window == b"/XRef"),
        "{}",
        String::from_utf8_lossy(update)
    );
}

/// Verifies: REQ-PDF-227, REQ-PDF-230. Technique: example. Oracle: an
/// object a save created and an undo took back is free in the next
/// update, its number not handed out again.
#[test]
fn an_object_created_saved_and_undone_is_freed() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    let untouched = draft.step();
    let information = edited(&mut draft)
        .create(Dictionary::new().with("Producer", atomos_pdf_write::object::String::text("a")))
        .expect("a number");
    edited(&mut draft).set_information(information);
    let first = draft.prepare(&REOPEN).expect("a save");
    draft.saved(first);
    draft.restore(untouched).expect("its own step");
    let second = draft.prepare(&REOPEN).expect("a save");
    let saved = open(second.bytes());
    assert_eq!(
        (
            information,
            read_indirect(saved.cross_reference(), information).is_err(),
            Numbers::of(&saved).next(),
            edited(&mut draft)
                .create(Dictionary::new())
                .expect("a number"),
        ),
        (Reference::new(4), true, 5, Reference::new(5))
    );
}

/// Verifies: REQ-PDF-227. Technique: example. Oracle: section 7.5.4,
/// object 0 the head of the free list, never an object.
#[test]
fn object_zero_is_never_written() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    edited(&mut draft).write(Reference::new(0), Dictionary::new());
    assert!(matches!(draft.prepare(&REOPEN), Err(Refused::ObjectZero)));
}

/// Verifies: REQ-PDF-226, REQ-PDF-229. Technique: example. Oracle:
/// section 14.4, `/ID` both strings made where the file had none; the
/// update on a line of its own after a file not ended by one.
#[test]
fn a_file_without_an_identifier_or_a_last_line_end_is_updated() {
    let mut original = file_trailed(
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [] /Count 0 >>",
        ],
        "",
    );
    assert_eq!(original.pop(), Some(b'\n'));
    let mut draft = Draft::new(open(&original));
    edited(&mut draft).write(
        Reference::new(2),
        Dictionary::new()
            .with("Type", "Pages")
            .with("Kids", Vec::<Object>::new())
            .with("Count", 0_i64)
            .with("Rotate", 90_i64),
    );
    let prepared = draft.prepare(&REOPEN).expect("a save");
    let update = prepared.bytes().get(original.len()..).expect("an update");
    let identifier = String::from_utf8_lossy(update)
        .split("/ID [")
        .nth(1)
        .and_then(|tail| tail.split(']').next())
        .map(|strings| {
            strings
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .expect("an /ID");
    assert!(
        update.starts_with(b"\n"),
        "{}",
        String::from_utf8_lossy(update)
    );
    assert_eq!(
        (
            identifier.len(),
            identifier.first(),
            identifier.first().map(String::len)
        ),
        (2, identifier.get(1), Some(34))
    );
}

/// Verifies: REQ-PDF-226, REQ-PDF-231. Technique: example. Oracle: the
/// file on the disk holds the bytes the save proved, and a second save
/// writes only what changed since.
#[test]
fn a_save_puts_the_proven_bytes_on_the_disk() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("document.pdf");
    let original = one_page(Section::Table);
    std::fs::write(&path, &original).expect("written");
    let mut draft = Draft::new(open(&original));
    edited(&mut draft).write(PAGE, turned());
    let notices = draft.save(&path, &REOPEN).expect("saved");
    let first = std::fs::read(&path).expect("read");
    edited(&mut draft).write(PAGE, turned().with("Rotate", 180_i64));
    let second = draft.save(&path, &REOPEN).expect("saved again");
    let last = std::fs::read(&path).expect("read");
    assert_eq!(
        (
            notices,
            first.starts_with(&original),
            second,
            last.starts_with(&first),
            open(&last).revisions().len(),
        ),
        (Vec::new(), true, Vec::new(), true, 3)
    );
}

/// Verifies: REQ-PDF-226, REQ-PDF-229. Technique: scenario. Oracle: ISO
/// 32000-2 Annex F and section 7.5.6, an update of a linearised file whose
/// `/Prev` names the first-page section the last `startxref` names, so
/// that the chain keeps the catalogue the main section holds and the page
/// the first-page section holds.
#[test]
fn a_linearised_file_is_updated_after_its_first_page_section() {
    let (original, first) = linearised();
    let mut draft = Draft::new(open(&original));
    edited(&mut draft).write(PAGE, turned());
    let prepared = draft.prepare(&REOPEN).expect("a save");
    let update = String::from_utf8_lossy(&prepared.bytes()[original.len()..]).into_owned();
    let saved = open(prepared.bytes());
    assert_eq!(
        (
            update.contains(&format!("/Prev {first}")),
            read_indirect(saved.cross_reference(), PAGE).expect("the page"),
            saved.page_count(),
        ),
        (true, Indirect::from(turned()), 1),
        "{update}"
    );
}

/// Verifies: REQ-PDF-230. Technique: state-transition, a change made while
/// the fresh read of a save ran. Oracle: the change is not counted as
/// saved, and the next save writes it.
#[test]
fn a_change_made_while_a_save_was_proven_is_saved_next() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    edited(&mut draft).write(PAGE, turned());
    let prepared = draft.prepare(&REOPEN).expect("a save");
    let later = turned().with("Rotate", 180_i64);
    edited(&mut draft).write(PAGE, later.clone());
    draft.saved(prepared);
    assert!(draft.is_changed());
    let next = draft.prepare(&REOPEN).expect("the next save");
    assert_eq!(
        read_indirect(open(next.bytes()).cross_reference(), PAGE).expect("the page"),
        Indirect::from(later)
    );
}

/// Verifies: REQ-PDF-232. Technique: state-transition over three saves.
/// Oracle: the notice belongs to the save that frees an object the file
/// held: not to the save after it, and not to an object the session
/// created and deleted before any save held it.
#[test]
fn only_the_save_that_frees_a_held_object_gives_the_notice() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    edited(&mut draft).delete(PAGE);
    let first = draft.prepare(&REOPEN).expect("a save");
    let said = first.notices().to_vec();
    draft.saved(first);
    let note = edited(&mut draft)
        .create(Dictionary::new().with("Producer", atomos_pdf_write::object::String::text("a")))
        .expect("a number");
    edited(&mut draft).set_information(note);
    let passing = edited(&mut draft)
        .create(Dictionary::new())
        .expect("a number");
    edited(&mut draft).delete(passing);
    let second = draft.prepare(&REOPEN).expect("a save");
    assert_eq!(
        (said, second.notices().to_vec()),
        (vec![Notice::EarlierRevisionsKeep], Vec::new())
    );
}

/// Verifies: REQ-PDF-230. Technique: boundary, nothing changed. Oracle:
/// no revision is added: the save is refused by name, and a save to the
/// disk writes nothing.
#[test]
fn a_save_of_nothing_changed_adds_no_revision() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("document.pdf");
    let original = one_page(Section::Table);
    std::fs::write(&path, &original).expect("written");
    let mut draft = Draft::new(open(&original));
    assert!(matches!(draft.prepare(&REOPEN), Err(Refused::Unchanged)));
    let notices = draft.save(&path, &REOPEN).expect("nothing to save");
    assert_eq!(
        (notices, std::fs::read(&path).expect("read")),
        (Vec::new(), original)
    );
}
