// SPDX-License-Identifier: Apache-2.0

//! The revisions of a file and the byte offset each ends at (ISO 32000-2
//! sections 7.5.5 and 7.5.6). A signature covers the bytes of the
//! revision it was made in, so each end is checked against the file the
//! test wrote: the offset just after `%%EOF` and its end of line.

mod common;

use std::fmt::Write as _;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;

use common::{Place, Writer, codes, one_page, open};

fn first_revision(writer: &mut Writer) -> usize {
    one_page(writer);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        "/Size 4 /Root 1 0 R",
        20,
    )
}

/// Verifies: REQ-PDF-3. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.5.5: a file ends with
/// `startxref`, the offset and `%%EOF`; section 7.5.6: an update appends
/// its own).
#[test]
fn each_revision_ends_after_its_own_end_marker() {
    let mut writer = Writer::new("1.7");
    let first = first_revision(&mut writer);
    let first_end = writer.bytes.len();
    writer.object(4, "(added)");
    let second = writer.table(
        &[(4, Place::Written)],
        &format!("/Size 5 /Root 1 0 R /Prev {first}"),
        20,
    );
    let second_end = writer.bytes.len();
    let document = open(&writer.finish()).expect("a file with an update");
    let revisions = document.revisions();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].number, 1);
    assert_eq!(revisions[0].end_offset, first_end as u64);
    assert_eq!(revisions[0].cross_reference_offset, Some(first as u64));
    assert_eq!(revisions[1].number, 2);
    assert_eq!(revisions[1].end_offset, second_end as u64);
    assert_eq!(revisions[1].cross_reference_offset, Some(second as u64));
}

/// Verifies: REQ-PDF-3. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.2.3: an end of line is CR, LF or
/// CR LF; the revision includes it).
#[test]
fn a_revision_ends_after_the_end_of_line_of_any_form() {
    for (eol, length) in [("\n", 1), ("\r\n", 2), ("\r", 1), ("", 0)] {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        let at = writer.bytes.len();
        let mut text = String::from("xref\n0 4\n0000000000 65535 f \n");
        for number in 1..=3 {
            writeln!(text, "{:010} 00000 n ", writer.offsets[&number]).expect("write to a string");
        }
        write!(
            text,
            "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF{eol}"
        )
        .expect("write to a string");
        writer.raw(text.as_bytes());
        let marker_end = writer.bytes.len() - length;
        writer.raw(b"   ");
        let document = open(&writer.finish()).expect("a file");
        assert_eq!(
            document.revisions()[0].end_offset,
            (marker_end + length) as u64,
            "end of line {eol:?}"
        );
    }
}

/// Verifies: REQ-PDF-3. Technique: metamorphic relation. Oracle: an empty
/// incremental update leaves every object's value as it was and adds
/// exactly one revision, ending at the file's new end.
#[test]
fn an_empty_update_adds_one_revision_and_changes_no_object() {
    let mut writer = Writer::new("1.7");
    let first = first_revision(&mut writer);
    let before = open(&writer.finish()).expect("the original");
    writer.table(&[], &format!("/Size 4 /Root 1 0 R /Prev {first}"), 20);
    let after = open(&writer.finish()).expect("the updated file");
    assert_eq!(after.revisions().len(), before.revisions().len() + 1);
    assert_eq!(after.revisions()[0], before.revisions()[0]);
    assert_eq!(
        after.revisions().last().map(|revision| revision.end_offset),
        Some(writer.bytes.len() as u64)
    );
    assert_eq!(
        before.cross_reference().identifiers(),
        after.cross_reference().identifiers()
    );
    for identifier in before.cross_reference().identifiers() {
        let old = before
            .cross_reference()
            .get::<atomos_pdf_syntax::object::Object<'_>>(identifier);
        let new = after
            .cross_reference()
            .get::<atomos_pdf_syntax::object::Object<'_>>(identifier);
        assert_eq!(old, new, "object {}", identifier.number);
    }
}

/// Verifies: REQ-PDF-3. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.5.5); the file's length where the
/// marker is missing, said.
#[test]
fn a_file_without_its_end_marker_ends_its_revision_at_its_end() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let at = writer.bytes.len();
    let mut text = String::from("xref\n0 4\n0000000000 65535 f \n");
    for number in 1..=3 {
        writeln!(text, "{:010} 00000 n ", writer.offsets[&number]).expect("write to a string");
    }
    write!(
        text,
        "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{at}\n"
    )
    .expect("write to a string");
    writer.raw(text.as_bytes());
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(
        document.revisions()[0].end_offset,
        writer.bytes.len() as u64
    );
    assert!(codes(&document).contains(&Code::EndMarkerMissing));
}

/// Verifies: REQ-PDF-3. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.5.8: a cross-reference stream's
/// revision ends after its own `%%EOF`).
#[test]
fn a_revision_of_a_cross_reference_stream_ends_after_its_marker() {
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    let at = writer.cross_reference_stream(
        4,
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        "/Size 5 /Root 1 0 R",
    );
    writer.end(at);
    let end = writer.bytes.len();
    writer.raw(b"\n\n");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.revisions().len(), 1);
    assert_eq!(document.revisions()[0].end_offset, end as u64);
    assert_eq!(
        document.revisions()[0].cross_reference_offset,
        Some(at as u64)
    );
}

/// Verifies: REQ-PDF-3. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.5.5); a file whose chain cannot
/// be read has a revision per `%%EOF`, in the file's order.
#[test]
fn a_repaired_file_has_a_revision_per_end_marker() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.raw(b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n999999\n%%EOF\n");
    let first_end = writer.bytes.len();
    writer.object(4, "(late)");
    writer.raw(b"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n888888\n%%EOF\n");
    let second_end = writer.bytes.len();
    let document = open(&writer.finish()).expect("a file repaired");
    assert!(document.cross_reference().is_repaired());
    let ends: Vec<u64> = document
        .revisions()
        .iter()
        .map(|revision| revision.end_offset)
        .collect();
    assert_eq!(ends, [first_end as u64, second_end as u64]);
    assert!(
        document
            .revisions()
            .iter()
            .all(|revision| revision.cross_reference_offset.is_none())
    );
}

/// Verifies: REQ-PDF-3, REQ-PDF-5. Technique: boundary value analysis
/// (one end marker more than the limit of revisions). Oracle: the
/// limit's definition (as many revisions as a chain may have sections;
/// the rest is said, at the end marker past the limit).
#[test]
fn a_repaired_file_has_no_more_revisions_than_its_limit() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.raw(b"trailer\n<< /Size 4 /Root 1 0 R >>\n%%EOF\n");
    let first_end = writer.bytes.len();
    writer.raw(b"%%EOF\n");
    let second_end = writer.bytes.len();
    writer.raw(b"%%EOF\n");
    let third_end = writer.bytes.len();
    let limits = Limits::DEFAULT.with_sections(2);
    let document = Document::read(
        writer.finish(),
        Context::new(Budget::new(BudgetLimits::UNLIMITED), limits),
    )
    .expect("a file repaired");
    let ends: Vec<u64> = document
        .revisions()
        .iter()
        .map(|revision| revision.end_offset)
        .collect();
    assert_eq!(ends, [first_end as u64, second_end as u64]);
    let kept = document.context().diagnostics().kept();
    assert!(kept.iter().any(|diagnostic| {
        diagnostic.code == Code::SectionChainTooLong && diagnostic.offset == Some(third_end as u64)
    }));
}

/// Verifies: REQ-PDF-3. Technique: equivalence partitioning (a
/// `startxref` naming another section before the revision's own). Oracle:
/// specification (ISO 32000-2 section 7.5.5: the revision's end is the
/// `%%EOF` after the `startxref` that names its section).
#[test]
fn a_foreign_startxref_does_not_end_a_revision() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let at = writer.bytes.len();
    let mut text = String::from("xref\n0 4\n0000000000 65535 f \n");
    for number in 1..=3 {
        writeln!(text, "{:010} 00000 n ", writer.offsets[&number]).expect("write to a string");
    }
    write!(
        text,
        "trailer\n<< /Size 4 /Root 1 0 R >>\n%startxref\n7\nstartxref\n{at}\n%%EOF\n"
    )
    .expect("write to a string");
    writer.raw(text.as_bytes());
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(
        document.revisions()[0].end_offset,
        writer.bytes.len() as u64
    );
}

/// Verifies: REQ-PDF-3. Technique: fault injection (an update whose
/// `/Prev` names no section). Oracle: specification (ISO 32000-2 section
/// 7.5.6: the update follows the original; the original's end is its
/// `%%EOF`, so a cut chain never makes the update the original).
#[test]
fn a_cut_chain_keeps_the_revisions_before_it_from_their_end_markers() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let entries = [
        (0, Place::Free),
        (1, Place::Written),
        (2, Place::Written),
        (3, Place::Written),
    ];
    writer.table(&entries, "/Size 4 /Root 1 0 R", 20);
    let first_end = writer.bytes.len();
    writer.object(4, "(late)");
    writer.table(&[(4, Place::Written)], "/Size 5 /Root 1 0 R /Prev 7", 20);
    let second_end = writer.bytes.len();
    let document = open(&writer.finish()).expect("a file whose chain is cut");
    let revisions: Vec<(u64, bool)> = document
        .revisions()
        .iter()
        .map(|revision| {
            (
                revision.end_offset,
                revision.cross_reference_offset.is_some(),
            )
        })
        .collect();
    assert_eq!(
        revisions,
        [(first_end as u64, false), (second_end as u64, true)]
    );
    assert!(codes(&document).contains(&Code::SectionMissing));
}

/// A linearised file's shape (ISO 32000-2 Annex F): a first-page section
/// at the start, naming the main section at the end by `/Prev`, and the
/// last `startxref` naming the first-page section.
fn linearised(writer: &mut Writer) -> usize {
    let first_page = writer.bytes.len();
    writer.raw(
        b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 4 /Root 1 0 R /Prev 0000000000 >>\n\
          startxref\n0\n%%EOF\n",
    );
    one_page(writer);
    let main = writer.bytes.len();
    let mut table = String::from("xref\n0 4\n0000000000 65535 f \n");
    for number in 1..=3 {
        writeln!(table, "{:010} 00000 n ", writer.offsets[&number]).expect("write to a string");
    }
    write!(
        table,
        "trailer\n<< /Size 4 >>\nstartxref\n{first_page}\n%%EOF\n"
    )
    .expect("write to a string");
    writer.raw(table.as_bytes());
    let placeholder = b"/Prev 0000000000";
    let at = writer
        .bytes
        .windows(placeholder.len())
        .position(|window| window == placeholder)
        .expect("the placeholder");
    let previous = format!("/Prev {main:010}");
    writer.bytes[at..at + placeholder.len()].copy_from_slice(previous.as_bytes());
    first_page
}

/// Verifies: REQ-PDF-3. Technique: equivalence partitioning (a linearised
/// file alone, and with an update). Oracle: specification (ISO 32000-2
/// Annex F: the first-page section is written with the main one, in one
/// revision; an update adds one).
#[test]
fn a_linearised_file_is_one_revision_and_an_update_adds_one() {
    let mut writer = Writer::new("1.7");
    let first_page = linearised(&mut writer);
    let end = writer.bytes.len();
    let document = open(&writer.finish()).expect("a linearised file");
    let ends: Vec<u64> = document
        .revisions()
        .iter()
        .map(|revision| revision.end_offset)
        .collect();
    assert_eq!(ends, [end as u64]);
    assert_eq!(document.page_count(), 1);
    assert_eq!(codes(&document), []);

    writer.object(4, "(late)");
    writer.table(
        &[(4, Place::Written)],
        &format!("/Size 5 /Root 1 0 R /Prev {first_page}"),
        20,
    );
    let updated = writer.bytes.len();
    let document = open(&writer.finish()).expect("an updated linearised file");
    let ends: Vec<u64> = document
        .revisions()
        .iter()
        .map(|revision| revision.end_offset)
        .collect();
    assert_eq!(ends, [end as u64, updated as u64]);
    assert_eq!(codes(&document), []);
}

/// Verifies: REQ-PDF-3. Technique: equivalence partitioning (a linearised
/// file, whose chain starts at a section no revision is counted for; a
/// file of one table; a file without `startxref`). Oracle: specification
/// (ISO 32000-2 section 7.5.5: the last `startxref` names the section a
/// reader starts at; Annex F: in a linearised file the first-page one).
#[test]
fn the_last_startxref_names_the_head_of_the_chain() {
    let mut writer = Writer::new("1.7");
    let first_page = linearised(&mut writer);
    let streamed = open(&writer.finish()).expect("a linearised file");
    let mut writer = Writer::new("1.7");
    let table = first_revision(&mut writer);
    let plain = open(&writer.finish()).expect("a file");
    let mut cut = writer.finish();
    let at = cut
        .windows(9)
        .rposition(|window| window == b"startxref")
        .expect("startxref");
    cut.truncate(at);
    let repaired = open(&cut).expect("a repaired file");
    assert_eq!(
        (
            streamed.cross_reference().startxref(),
            streamed
                .revisions()
                .iter()
                .map(|revision| revision.cross_reference_offset)
                .collect::<Vec<_>>()
                .contains(&Some(first_page as u64)),
            plain.cross_reference().startxref(),
            repaired.cross_reference().startxref(),
        ),
        (Some(first_page), false, Some(table), None)
    );
}
