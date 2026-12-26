// SPDX-License-Identifier: Apache-2.0

//! Cross-reference data read from every form of ISO 32000-2 section 7.5:
//! tables with entries of 19, 20 and 21 bytes, streams with their field
//! widths and `/Index`, hybrid files, object streams and incremental
//! updates along `/Prev`, and chains that loop or run too long.

mod common;

use std::fmt::Write as _;

use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::Dictionary;

use common::{Place, Writer, codes, identifier, one_page, open};

fn number_of(document: &atomos_pdf_syntax::document::Document, number: u32) -> Option<i64> {
    document.cross_reference().get::<i64>(identifier(number))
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
        assert!(
            !document.cross_reference().is_repaired(),
            "entries of {length} bytes"
        );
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
    let at = writer.cross_reference_stream(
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
        .cross_reference()
        .get::<atomos_pdf_syntax::object::String<'_>>(identifier(4))
        .expect("the second member");
    assert_eq!(member.as_bytes(), b"member");
    assert_eq!(document.page_count(), 1);
    assert!(!document.cross_reference().is_repaired());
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
            .cross_reference()
            .get::<i64>(atomos_pdf_syntax::object::ObjectIdentifier::new(5, 1)),
        Some(6)
    );
    let identifiers = document.cross_reference().identifiers();
    assert!(!identifiers.contains(&identifier(4)) && !identifiers.contains(&identifier(5)));
    assert!(codes(&document).contains(&Code::ReferenceUnresolved));
    assert!(!document.cross_reference().is_repaired());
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
    let stream_offset = writer.cross_reference_stream(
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
    assert!(!document.cross_reference().is_repaired());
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
    let mut previous = writer.table(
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
        previous = writer.table(
            &[(4, Place::Written)],
            &format!("/Size 5 /Root 1 0 R /Prev {previous}"),
            20,
        );
    }
    let data = writer.finish();
    let limits = atomos_pdf_syntax::context::Limits::DEFAULT.with_sections(3);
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
    assert_eq!(
        forward.cross_reference().identifiers(),
        backward.cross_reference().identifiers()
    );
    assert_eq!(number_of(&backward, 7), Some(77));
    assert!(!backward.cross_reference().is_repaired());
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
        .cross_reference()
        .get::<Dictionary<'_>>(identifier(1))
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
    assert!(!document.cross_reference().is_repaired());
    assert!(codes(&document).contains(&Code::SectionMissing));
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
        assert!(document.cross_reference().is_repaired(), "{entry:?}");
        assert_eq!(document.page_count(), 1, "{entry:?}");
    }
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    let at = writer.bytes.len();
    writer.stream(4, "/Type /XRef /W [9 2 1] /Size 5 /Root 1 0 R", &[0; 12]);
    writer.end(at);
    let document = open(&writer.finish()).expect("a file repaired");
    assert!(document.cross_reference().is_repaired());
}

/// Verifies: REQ-PDF-1. Technique: partition (a file with two end
/// markers, the earlier naming no section). Oracle: specification (ISO
/// 32000-2 section 7.5.5: a reader starts at the end of the file, at the
/// last `startxref`; an update appends a new one, so the earlier names an
/// older section, or nothing): the chain starts at the last, and the file
/// reads as indexed.
#[test]
fn the_last_startxref_of_a_file_starts_the_chain() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    // An end marker an earlier writer left, naming an offset past the file.
    writer.raw(b"startxref\n999999\n%%EOF\n");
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
        20,
    );
    let document = open(&writer.finish()).expect("a file of two end markers");
    assert_eq!(number_of(&document, 4), Some(42));
    assert!(!document.cross_reference().is_repaired());
    let kept = codes(&document);
    assert!(!kept.contains(&Code::SectionMissing));
    assert!(!kept.contains(&Code::CrossReferenceRebuilt));
}

/// Verifies: REQ-PDF-1. Technique: partition (an update whose table names
/// a supplementary stream that itself names a `/Prev`, over an older
/// table that places the same numbers). Oracle: specification (ISO
/// 32000-2 section 7.5.8.4: an object is looked for in the table, then in
/// its `/XRefStm` stream, then along the table's `/Prev`; the stream's
/// own `/Prev` continues no chain): each number reads from the first of
/// the three that places it.
#[test]
fn the_prev_of_a_hybrid_supplement_is_not_followed() {
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    let older_four = writer.object(4, "41");
    let older_five = writer.object(5, "51");
    let older_six = writer.object(6, "61");
    let older = writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::At(older_four)),
            (5, Place::At(older_five)),
            (6, Place::At(older_six)),
        ],
        "/Size 7 /Root 1 0 R",
        20,
    );
    let supplement_five = writer.object(5, "52");
    let supplement_six = writer.object(6, "62");
    // Were its `/Prev` followed after it, the older table would place 5
    // again.
    let supplement = writer.cross_reference_stream(
        10,
        &[
            (5, Place::At(supplement_five)),
            (6, Place::At(supplement_six)),
        ],
        &format!("/Size 11 /Prev {older}"),
    );
    let newest_six = writer.object(6, "63");
    writer.table(
        &[(6, Place::At(newest_six))],
        &format!("/Size 11 /Root 1 0 R /Prev {older} /XRefStm {supplement}"),
        20,
    );
    let document = open(&writer.finish()).expect("a hybrid update");
    assert_eq!(
        number_of(&document, 4),
        Some(41),
        "placed by the older table alone"
    );
    assert_eq!(
        number_of(&document, 5),
        Some(52),
        "the supplement before the older table"
    );
    assert_eq!(
        number_of(&document, 6),
        Some(63),
        "the table before its supplement"
    );
    assert!(!document.cross_reference().is_repaired());
    assert!(!codes(&document).contains(&Code::SectionCycle));
    assert_eq!(document.revisions().len(), 2);
}

/// Verifies: REQ-PDF-1. Technique: partition (one supplementary stream
/// that the `/XRefStm` of an update and that of the section before it
/// both name). Oracle: specification (ISO 32000-2 section 7.5.8.4: each
/// hybrid section is searched as its table, its `/XRefStm` stream, then
/// its `/Prev`, so the newest section's supplement answers before the
/// older table; a stream two sections name is no revisit of the chain):
/// the supplement is read for each section, and no cycle is said.
#[test]
fn a_hybrid_supplement_two_sections_share_is_read_for_each() {
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    let shared_five = writer.object(5, "50");
    let supplement = writer.cross_reference_stream(10, &[(5, Place::At(shared_five))], "/Size 11");
    let older_five = writer.object(5, "49");
    let six = writer.object(6, "60");
    let older = writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (5, Place::At(older_five)),
            (6, Place::At(six)),
        ],
        &format!("/Size 11 /Root 1 0 R /XRefStm {supplement}"),
        20,
    );
    let seven = writer.object(7, "70");
    writer.table(
        &[(7, Place::At(seven))],
        &format!("/Size 11 /Root 1 0 R /Prev {older} /XRefStm {supplement}"),
        20,
    );
    let document = open(&writer.finish()).expect("two hybrid sections");
    assert_eq!(
        number_of(&document, 5),
        Some(50),
        "the newest section's supplement before the older table"
    );
    assert_eq!(number_of(&document, 6), Some(60), "the older table's own");
    assert_eq!(number_of(&document, 7), Some(70), "the newest table's own");
    assert!(!document.cross_reference().is_repaired());
    assert!(!codes(&document).contains(&Code::SectionCycle));
    assert_eq!(document.revisions().len(), 2);
}

/// Verifies: REQ-PDF-2, REQ-PDF-9. Technique: boundary (a table's
/// subsection that ends at object number 4294967295, one that would
/// pass it, a count of 4294967295 with no entry written, and a count past
/// every integer type). Oracle: specification (ISO 32000-2 section 7.5.4:
/// a subsection names `count` consecutive numbers from its first, an
/// entry for each) and the invariant of REQ-PDF-9 (a subsection whose
/// numbers cannot be held, or whose entries are not there, is no section,
/// said by its kind; the file is repaired, and nothing is reserved for a
/// count no entry backs).
#[test]
fn a_table_subsection_past_the_last_object_number_is_no_section() {
    for (subsection, entries, said) in [
        ("4294967295 1", 1, None),
        ("4294967295 2", 2, Some(Code::SectionBroken)),
        ("0 4294967295", 0, Some(Code::SectionShort)),
        ("0 999999999999999999999", 0, Some(Code::SectionBroken)),
    ] {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        let at = writer.bytes.len();
        let mut text = String::from("xref\n0 4\n0000000000 65535 f \n");
        for number in [1, 2, 3] {
            writeln!(text, "{:010} 00000 n ", writer.offsets[&number]).expect("write to a string");
        }
        writeln!(text, "{subsection}").expect("write to a string");
        for _ in 0..entries {
            text.push_str("0000000000 65535 f \n");
        }
        write!(
            text,
            "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n"
        )
        .expect("write to a string");
        writer.raw(text.as_bytes());
        let document = open(&writer.finish()).expect("a file");
        assert_eq!(
            document.cross_reference().is_repaired(),
            said.is_some(),
            "{subsection}"
        );
        if let Some(code) = said {
            assert!(codes(&document).contains(&code), "{subsection}");
        }
        assert_eq!(document.page_count(), 1, "{subsection}");
    }
}

/// Verifies: REQ-PDF-2, REQ-PDF-9. Technique: boundary (a cross-reference
/// stream's `/Index` subsection that ends at object number 4294967295,
/// and one that would pass it). Oracle: specification (ISO 32000-2
/// section 7.5.8.2: `/Index` pairs a first number with a count of
/// consecutive numbers) and the invariant of REQ-PDF-9 (a subsection
/// whose numbers cannot be held is no section, said; the file is
/// repaired, and nothing panics).
#[test]
fn a_stream_subsection_past_the_last_object_number_is_no_section() {
    for (count, readable) in [(1, true), (2, false)] {
        let mut writer = Writer::new("1.5");
        one_page(&mut writer);
        let at = writer.bytes.len();
        // Widths [1 4 2]: object 0 free, 1 to 3 in use, then `count` free.
        let mut data = vec![0, 0, 0, 0, 0, 0xff, 0xff];
        for number in [1, 2, 3] {
            data.push(1);
            data.extend_from_slice(
                &u32::try_from(writer.offsets[&number])
                    .expect("a small file")
                    .to_be_bytes(),
            );
            data.extend_from_slice(&[0, 0]);
        }
        for _ in 0..count {
            data.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff]);
        }
        writer.stream(
            4,
            &format!("/Type /XRef /W [1 4 2] /Index [0 4 4294967295 {count}] /Size 5 /Root 1 0 R"),
            &data,
        );
        writer.end(at);
        let document = open(&writer.finish()).expect("a file");
        assert_eq!(
            document.cross_reference().is_repaired(),
            !readable,
            "a last subsection of {count}"
        );
        assert_eq!(
            codes(&document).contains(&Code::SectionBroken),
            !readable,
            "a last subsection of {count}"
        );
        assert_eq!(document.page_count(), 1, "a last subsection of {count}");
    }
}

/// Verifies: REQ-PDF-1, REQ-PDF-2. Technique: boundary (an entry one byte
/// before its object's header, on the end of line that ends the object
/// before it, with the same number written again later in the file).
/// Oracle: specification (ISO 32000-2 section 7.5.4: the entry gives the
/// object's offset, which some writers give at the white space before it;
/// white space before a token is no token): the entry holds its object,
/// so it is read from there, not from the later occurrence a repair would
/// choose, and nothing is said.
#[test]
fn an_entry_at_the_white_space_before_its_object_reads_that_object() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let first = writer.object(4, "1");
    writer.object(4, "2");
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::At(first - 1)),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(number_of(&document, 4), Some(1));
    assert!(!document.cross_reference().is_repaired());
    assert!(!codes(&document).contains(&Code::EntryOffsetWrong));
}

/// Verifies: REQ-PDF-2. Technique: partition (a table section whose
/// subsection holds fewer entries than its header counts, the trailer
/// met first; a section whose subsection starts past the last object
/// number). Oracle: specification (section 7.5.4: a subsection holds as
/// many entries as its header says; the section that does not is said at
/// its offset, as short or as broken, and the file is repaired, never as
/// a section missing).
#[test]
fn a_section_short_of_its_size_is_said_as_short() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let at = writer.bytes.len();
    let mut text = String::from("xref\n0 6\n0000000000 65535 f \n");
    for number in 1..=3 {
        writeln!(text, "{:010} 00000 n ", writer.offsets[&number]).expect("write to a string");
    }
    write!(
        text,
        "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n"
    )
    .expect("write to a string");
    writer.raw(text.as_bytes());
    let document = open(&writer.finish()).expect("a file repaired");
    let short: Vec<_> = document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| {
            matches!(
                diagnostic.code,
                Code::SectionShort | Code::SectionBroken | Code::SectionMissing
            )
        })
        .map(|diagnostic| (diagnostic.code, diagnostic.offset))
        .collect();
    assert_eq!(short, [(Code::SectionShort, u64::try_from(at).ok())]);
    assert!(codes(&document).contains(&Code::CrossReferenceRebuilt));
    assert_eq!(document.page_count(), 1);
}

/// Verifies: REQ-PDF-2. Technique: partition (a hybrid table whose
/// `/XRefStm` names a place where no cross-reference stream starts).
/// Oracle: specification (section 7.5.8.4: the supplement is read beside
/// the table; one that is not there is said at the offset named, and the
/// table, which readers of tables alone read, stands).
#[test]
fn a_supplement_naming_no_section_is_said_and_the_table_stands() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        "/Size 4 /Root 1 0 R /XRefStm 5",
        20,
    );
    let document = open(&writer.finish()).expect("a file");
    assert!(!document.cross_reference().is_repaired());
    assert_eq!(document.page_count(), 1);
    let missing: Vec<_> = document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::SectionMissing)
        .map(|diagnostic| diagnostic.offset)
        .collect();
    assert_eq!(missing, [Some(5)]);
}
