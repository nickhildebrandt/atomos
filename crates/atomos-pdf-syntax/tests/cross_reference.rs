// SPDX-License-Identifier: Apache-2.0

//! Cross-reference data read from every form of ISO 32000-2 section 7.5:
//! tables with entries of 19, 20 and 21 bytes, streams with their field
//! widths and `/Index`, hybrid files, object streams and incremental
//! updates along `/Prev`, and chains that loop or run too long.

mod common;

use std::fmt::Write as _;

use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::Dict;

use common::{Place, Writer, codes, id, one_page, open};

fn number_of(document: &atomos_pdf_syntax::document::Document, number: u32) -> Option<i64> {
    document.xref().get::<i64>(id(number))
}

/// Verifies: REQ-PDF-1. Technique: boundary value analysis. Oracle:
/// specification (ISO 32000-2 section 7.5.4: each entry is exactly 20
/// bytes; 19 and 21 are what writers make of the end of line).
#[test]
fn a_table_is_read_with_entries_of_nineteen_twenty_and_twenty_one_bytes() {
    for length in [19, 20, 21] {
        let mut writer = Writer::new("1.4");
        one_page(&mut writer);
        writer.object(4, "42");
        writer.table(
            &[
                (0, Place::Free),
                (1, Place::Written),
                (2, Place::Written),
                (3, Place::Written),
                (4, Place::Written),
            ],
            "/Size 5 /Root 1 0 R",
            length,
        );
        let document = open(&writer.finish()).expect("a file with a table");
        assert_eq!(
            number_of(&document, 4),
            Some(42),
            "entries of {length} bytes"
        );
        assert!(!document.xref().is_repaired(), "entries of {length} bytes");
        assert_eq!(
            codes(&document).contains(&Code::EntryLengthNonstandard),
            length != 20,
            "entries of {length} bytes"
        );
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.5.8: a cross-reference stream's
/// type 1 and type 2 entries, `/Index` subsections).
#[test]
fn a_cross_reference_stream_names_direct_and_compressed_objects() {
    let mut writer = Writer::new("1.5");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object_stream(
        10,
        &[(3, "<< /Type /Page /Parent 2 0 R >>"), (4, "(member)")],
    );
    let at = writer.xref_stream(
        11,
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (
                3,
                Place::Member {
                    stream: 10,
                    member: 0,
                },
            ),
            (
                4,
                Place::Member {
                    stream: 10,
                    member: 1,
                },
            ),
            (10, Place::Written),
        ],
        "/Size 12 /Root 1 0 R",
    );
    writer.end(at);
    let document = open(&writer.finish()).expect("a file with a cross-reference stream");
    let member = document
        .xref()
        .get::<atomos_pdf_syntax::object::String<'_>>(id(4))
        .expect("the second member");
    assert_eq!(member.as_bytes(), b"member");
    assert_eq!(document.page_count(), 1);
    assert!(!document.xref().is_repaired());
}

/// Verifies: REQ-PDF-1. Technique: state transition (two revisions).
/// Oracle: specification (ISO 32000-2 section 7.5.6: an update's entries
/// replace the older ones; `/Prev` reaches the older section).
#[test]
fn an_incremental_update_replaces_an_object_and_keeps_the_rest() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(4, "1");
    writer.object(5, "5");
    let first = writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
            (5, Place::Written),
        ],
        "/Size 6 /Root 1 0 R",
        20,
    );
    writer.object(4, "2");
    writer.table(
        &[(4, Place::Written)],
        &format!("/Size 6 /Root 1 0 R /Prev {first}"),
        20,
    );
    let document = open(&writer.finish()).expect("an updated file");
    assert_eq!(number_of(&document, 4), Some(2), "the update's object");
    assert_eq!(number_of(&document, 5), Some(5), "the original's object");
    assert_eq!(document.revisions().len(), 2);
}

/// Verifies: REQ-PDF-1. Technique: state transition (an update that
/// frees one number and reuses another at its next generation). Oracle:
/// specification (ISO 32000-2 sections 7.5.4 and 7.3.10: a free entry
/// leaves the number without an object, so a reference to it reads as
/// null; a number names one object at a time, of the generation its
/// latest entry gives).
#[test]
fn an_update_that_frees_or_reuses_a_number_ends_its_older_object() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(4, "1");
    writer.object(5, "5");
    let first = writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
            (5, Place::Written),
        ],
        "/Size 6 /Root 1 0 R",
        20,
    );
    let reused = writer.bytes.len();
    writer.raw(b"5 1 obj\n6\nendobj\n");
    let update = writer.bytes.len();
    writer.raw(
        format!(
            "xref\n0 1\n0000000000 65535 f \n4 2\n0000000000 00001 f \n{reused:010} 00001 n \ntrailer\n<< /Size 6 /Root 1 0 R /Prev {first} >>\nstartxref\n{update}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let document = open(&writer.finish()).expect("an updated file");
    assert_eq!(number_of(&document, 4), None, "the freed object");
    assert_eq!(number_of(&document, 5), None, "the older generation");
    assert_eq!(
        document
            .xref()
            .get::<i64>(atomos_pdf_syntax::object::ObjectIdentifier::new(5, 1)),
        Some(6)
    );
    let identifiers = document.xref().identifiers();
    assert!(!identifiers.contains(&id(4)) && !identifiers.contains(&id(5)));
    assert!(codes(&document).contains(&Code::ReferenceUnresolved));
    assert!(!document.xref().is_repaired());
    assert_eq!(document.page_count(), 1);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.5.8.4: in a hybrid file the
/// `/XRefStm` section's entries come after `/Prev`'s and before the
/// table's own entries in use; the table's free entries free nothing its
/// supplement places).
#[test]
fn a_hybrid_file_reads_its_supplementary_stream() {
    let mut writer = Writer::new("1.5");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object_stream(10, &[(3, "<< /Type /Page /Parent 2 0 R >>"), (4, "7")]);
    // The supplementary stream ends no revision of its own.
    let stream_offset = writer.xref_stream(
        11,
        &[
            (
                3,
                Place::Member {
                    stream: 10,
                    member: 0,
                },
            ),
            (
                4,
                Place::Member {
                    stream: 10,
                    member: 1,
                },
            ),
        ],
        "/Size 12",
    );
    // The table frees the members for readers of tables alone, as hybrid
    // writers do: its supplement places them all the same.
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Free),
            (4, Place::Free),
            (10, Place::Written),
        ],
        &format!("/Size 12 /Root 1 0 R /XRefStm {stream_offset}"),
        20,
    );
    let document = open(&writer.finish()).expect("a hybrid file");
    assert_eq!(number_of(&document, 4), Some(7));
    assert_eq!(document.page_count(), 1);
    assert!(!document.xref().is_repaired());
}

/// Verifies: REQ-PDF-4. Technique: state transition (a chain that returns
/// to itself). Oracle: invariant (each section is read once; the walk
/// stops and says so).
#[test]
fn a_prev_chain_that_returns_to_itself_is_stopped_and_said() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let at = writer.bytes.len();
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        &format!("/Size 4 /Root 1 0 R /Prev {at}"),
        20,
    );
    let document = open(&writer.finish()).expect("a file whose chain loops");
    assert!(codes(&document).contains(&Code::SectionCycle));
    assert_eq!(document.page_count(), 1);
    assert_eq!(document.revisions().len(), 1);
}

/// Verifies: REQ-PDF-4, REQ-PDF-3. Technique: boundary value analysis.
/// Oracle: invariant (`Limits::sections` sections are read, the next is
/// not; the revisions before the oldest section read are the end markers
/// before it, so the file keeps all six).
#[test]
fn a_chain_longer_than_its_limit_is_cut_at_the_limit() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let mut prev = writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        "/Size 4 /Root 1 0 R",
        20,
    );
    for value in 0..5 {
        writer.object(4, &value.to_string());
        prev = writer.table(
            &[(4, Place::Written)],
            &format!("/Size 5 /Root 1 0 R /Prev {prev}"),
            20,
        );
    }
    let data = writer.finish();
    let limits = atomos_pdf_syntax::context::Limits {
        sections: 3,
        ..atomos_pdf_syntax::context::Limits::DEFAULT
    };
    let context = atomos_pdf_syntax::context::Context::new(
        atomos_budget::Budget::new(atomos_budget::Limits::UNLIMITED),
        limits,
    );
    let document =
        atomos_pdf_syntax::document::Document::read(data, context).expect("a long chain");
    let read: Vec<bool> = document
        .revisions()
        .iter()
        .map(|revision| revision.cross_reference_offset.is_some())
        .collect();
    assert_eq!(read, [false, false, false, true, true, true]);
    assert!(codes(&document).contains(&Code::SectionChainTooLong));
    assert_eq!(number_of(&document, 4), Some(4), "the newest update stands");
}

/// Verifies: REQ-PDF-1. Technique: metamorphic relation. Oracle: the
/// same objects whatever the order of a table's subsections (ISO 32000-2
/// section 7.5.4 does not order them).
#[test]
fn the_order_of_a_tables_subsections_changes_nothing_read() {
    let build = |reversed: bool| {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        writer.object(7, "77");
        let mut text = String::from("xref\n");
        let first = format!(
            "0 4\n{:010} 65535 f \n{:010} 00000 n \n{:010} 00000 n \n{:010} 00000 n \n",
            0, writer.offsets[&1], writer.offsets[&2], writer.offsets[&3]
        );
        let second = format!("7 1\n{:010} 00000 n \n", writer.offsets[&7]);
        if reversed {
            text.push_str(&second);
            text.push_str(&first);
        } else {
            text.push_str(&first);
            text.push_str(&second);
        }
        let at = writer.bytes.len();
        write!(
            text,
            "trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n"
        )
        .expect("write to a string");
        writer.raw(text.as_bytes());
        writer.finish()
    };
    let forward = open(&build(false)).expect("forward");
    let backward = open(&build(true)).expect("backward");
    assert_eq!(forward.xref().identifiers(), backward.xref().identifiers());
    assert_eq!(number_of(&backward, 7), Some(77));
    assert!(!backward.xref().is_repaired());
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.3.10: a reference to an object
/// the file does not have is a reference to null).
#[test]
fn a_reference_to_a_missing_object_reads_as_nothing_and_is_said() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R /Missing 9 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, "<< /Type /Page /Parent 2 0 R >>");
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        "/Size 4 /Root 1 0 R",
        20,
    );
    let document = open(&writer.finish()).expect("a file");
    let root = document
        .xref()
        .get::<Dict<'_>>(id(1))
        .expect("the catalogue");
    assert!(root.get::<i64>("Missing").is_none());
    assert!(codes(&document).contains(&Code::ReferenceUnresolved));
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning. Oracle:
/// invariant (a `/Prev` that names no section ends the chain; the newer
/// sections stand and the break is said).
#[test]
fn a_prev_naming_no_section_ends_the_chain_and_is_said() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        "/Size 4 /Root 1 0 R /Prev 3",
        20,
    );
    let document = open(&writer.finish()).expect("a file");
    assert!(!document.xref().is_repaired());
    assert!(codes(&document).contains(&Code::StartMissing));
    assert_eq!(document.revisions().len(), 1);
}

/// Verifies: REQ-PDF-2, REQ-PDF-9. Technique: syntax testing (entries
/// that break section 7.5.4's form: a wrong separator, a wrong flag, a
/// type field wider than eight bytes). Oracle: specification (ISO
/// 32000-2 sections 7.5.4 and 7.5.8.2): the section is no section and the
/// file is repaired.
#[test]
fn a_section_whose_entries_break_their_form_is_repaired() {
    for entry in ["0000000009-00000 n \n", "0000000009 00000 x \n"] {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        let at = writer.bytes.len();
        writer.raw(
            format!(
                "xref\n0 1\n{entry}trailer\n<< /Size 1 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let document = open(&writer.finish()).expect("a file repaired");
        assert!(document.xref().is_repaired(), "{entry:?}");
        assert_eq!(document.page_count(), 1, "{entry:?}");
    }
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    let at = writer.bytes.len();
    writer.stream(4, "/Type /XRef /W [9 2 1] /Size 5 /Root 1 0 R", &[0; 12]);
    writer.end(at);
    let document = open(&writer.finish()).expect("a file repaired");
    assert!(document.xref().is_repaired());
}
