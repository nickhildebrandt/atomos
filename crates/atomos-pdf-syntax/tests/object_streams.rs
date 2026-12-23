// SPDX-License-Identifier: Apache-2.0

//! Object streams (ISO 32000-2 section 7.5.7) and the cross-reference
//! streams that name their members (section 7.5.8): members found and
//! read, members a header misplaces, streams that name themselves, and
//! entries of every type and field width.

mod common;

use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::{Object, ObjectIdentifier};
use atomos_pdf_syntax::xref::Entry;

use common::{Place, Writer, codes, id, open};

/// Catalogue, page tree and page as direct objects 1 to 3.
fn direct_tree(writer: &mut Writer) {
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, "<< /Type /Page /Parent 2 0 R >>");
}

fn direct(numbers: &[u32]) -> Vec<(u32, Place)> {
    let mut entries = vec![(0, Place::Free)];
    entries.extend(numbers.iter().map(|number| (*number, Place::Written)));
    entries
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.5.7: a member is found by the
/// pairs before `/First`; an entry naming another member's index is
/// wrong and the repair is asked).
#[test]
fn a_member_named_at_the_wrong_index_is_found_by_the_repair() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    writer.object_stream(10, &[(4, "40"), (5, "50")]);
    let mut entries = direct(&[1, 2, 3, 10]);
    entries.push((
        4,
        Place::Member {
            stream: 10,
            member: 1,
        },
    ));
    let at = writer.xref_stream(11, &entries, "/Size 12 /Root 1 0 R");
    writer.end(at);
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.xref().get::<i64>(id(4)), Some(40));
    let kept = codes(&document);
    assert!(kept.contains(&Code::EntryOffsetWrong));
    assert!(document.xref().is_repaired());
}

/// Verifies: REQ-PDF-4. Technique: state transition (an object stream
/// whose own entry names it as a member of itself). Oracle: invariant
/// (the walk stops at the bound of object streams and says so).
#[test]
fn an_object_stream_inside_itself_is_left_out_and_said() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    writer.object_stream(10, &[(4, "40")]);
    let mut entries = direct(&[1, 2, 3]);
    entries.push((
        10,
        Place::Member {
            stream: 10,
            member: 0,
        },
    ));
    entries.push((
        4,
        Place::Member {
            stream: 10,
            member: 0,
        },
    ));
    let at = writer.xref_stream(11, &entries, "/Size 12 /Root 1 0 R");
    writer.end(at);
    let document = open(&writer.finish()).expect("a file");
    let _ = document.xref().get::<Object<'_>>(id(4));
    assert!(codes(&document).contains(&Code::ObjectStreamBroken));
}

/// Verifies: REQ-PDF-1, REQ-PDF-9. Technique: syntax testing (headers
/// that claim more members than they hold, offsets that do not
/// increase, a member of nothing but a comment). Oracle: specification (ISO 32000-2 section 7.5.7: offsets
/// increase; what the header does not hold is no member).
#[test]
fn a_header_that_misplaces_its_members_yields_only_the_readable_ones() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    // Two pairs, the second's offset not after the first's.
    let data = b"4 0 5 0 41";
    writer.stream(10, "/Type /ObjStm /N 2 /First 8", data);
    // A header whose `/First` lies past the data.
    writer.stream(12, "/Type /ObjStm /N 1 /First 99", b"6 0 60");
    // A second member of nothing but a comment.
    writer.stream(13, "/Type /ObjStm /N 2 /First 8", b"7 0 8 3 70 %x\n");
    let mut entries = direct(&[1, 2, 3, 10, 12, 13]);
    entries.push((
        4,
        Place::Member {
            stream: 10,
            member: 0,
        },
    ));
    entries.push((
        5,
        Place::Member {
            stream: 10,
            member: 1,
        },
    ));
    entries.push((
        6,
        Place::Member {
            stream: 12,
            member: 0,
        },
    ));
    entries.push((
        7,
        Place::Member {
            stream: 13,
            member: 0,
        },
    ));
    entries.push((
        8,
        Place::Member {
            stream: 13,
            member: 1,
        },
    ));
    let at = writer.xref_stream(11, &entries, "/Size 14 /Root 1 0 R");
    writer.end(at);
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.xref().get::<i64>(id(4)), Some(41));
    assert_eq!(document.xref().get::<i64>(id(5)), None);
    assert_eq!(document.xref().get::<i64>(id(6)), None);
    assert_eq!(document.xref().get::<i64>(id(7)), Some(70));
    assert_eq!(document.xref().get::<i64>(id(8)), None);
    assert!(codes(&document).contains(&Code::ObjectStreamBroken));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning (each entry
/// type and width of section 7.5.8.3). Oracle: specification (type 0 is
/// free, a type field of width 0 means type 1, a generation field of
/// width 0 means generation 0, types past 2 are references to null).
#[test]
fn every_entry_type_and_width_of_a_stream_is_read() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    writer.object(4, "44");
    let offsets: Vec<usize> = [1, 2, 3, 4]
        .iter()
        .map(|number| writer.offsets[number])
        .collect();
    // Widths [0 2 0]: every entry is type 1, generation 0.
    let mut data = Vec::new();
    data.extend_from_slice(&[0, 0]);
    for offset in &offsets {
        data.extend_from_slice(&u16::try_from(*offset).expect("a small file").to_be_bytes());
    }
    let at = writer.bytes.len();
    data.extend_from_slice(&u16::try_from(at).expect("a small file").to_be_bytes());
    writer.stream(5, "/Type /XRef /W [0 2 0] /Size 6 /Root 1 0 R", &data);
    writer.end(at);
    let document = open(&writer.finish()).expect("widths 0 2 0");
    assert_eq!(document.xref().get::<i64>(id(4)), Some(44));
    assert!(!document.xref().is_repaired());

    // Widths [1 2 1] with a free entry, an entry of type 3 and `/Index`.
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    writer.object(4, "44");
    let mut data = Vec::new();
    for number in [1, 2, 3, 4] {
        data.push(1);
        data.extend_from_slice(
            &u16::try_from(writer.offsets[&number])
                .expect("small")
                .to_be_bytes(),
        );
        data.push(0);
    }
    data.extend_from_slice(&[0, 0, 0, 0xff, 3, 0, 9, 0]);
    let at = writer.bytes.len();
    data.extend_from_slice(&[1]);
    data.extend_from_slice(&u16::try_from(at).expect("small").to_be_bytes());
    data.push(0);
    writer.stream(
        9,
        "/Type /XRef /W [1 2 1] /Index [1 4 7 3] /Size 10 /Root 1 0 R",
        &data,
    );
    writer.end(at);
    let document = open(&writer.finish()).expect("widths 1 2 1");
    assert_eq!(document.xref().get::<i64>(id(4)), Some(44));
    assert!(document.xref().get::<Object<'_>>(id(8)).is_none());
    assert!(!document.xref().is_repaired());
}

/// Verifies: REQ-PDF-2, REQ-PDF-9. Technique: boundary value analysis
/// (field widths 0 and 9 bytes for the offset). Oracle: specification
/// (ISO 32000-2 section 7.5.8.2: the offset's field cannot be empty; a
/// width past eight bytes cannot be an offset): the stream is no section,
/// and the file is repaired.
#[test]
fn a_stream_whose_offset_field_cannot_hold_an_offset_is_no_section() {
    for widths in ["[1 0 1]", "[1 9 1]"] {
        let mut writer = Writer::new("1.5");
        direct_tree(&mut writer);
        let at = writer.bytes.len();
        writer.stream(
            5,
            &format!("/Type /XRef /W {widths} /Size 6 /Root 1 0 R"),
            &[1, 0, 0],
        );
        writer.end(at);
        let document = open(&writer.finish()).expect("a file repaired");
        assert!(document.xref().is_repaired(), "{widths}");
        assert_eq!(document.page_count(), 1, "{widths}");
    }
}

/// Verifies: REQ-PDF-4. Technique: boundary value analysis (object
/// streams whose `/Length` lies in the next one, 40 deep). Oracle:
/// invariant (the walk through object streams stops at its bound of 32
/// and says so; nothing recurses past it).
#[test]
fn a_chain_of_object_streams_deeper_than_its_bound_is_cut() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    let depth = 40_u32;
    let mut entries = direct(&[1, 2, 3]);
    for level in 0..=depth {
        let number = 100 + level;
        let member = format!("{} 0 {}", 200 + level, 0);
        let body = "7";
        let data = format!("{member} {body}");
        let first = member.len() + 1;
        let length = if level == depth {
            data.len().to_string()
        } else {
            format!("{} 0 R", 200 + level + 1)
        };
        let offset = writer.bytes.len();
        writer.offsets.insert(number, offset);
        writer.raw(
            format!(
                "{number} 0 obj\n<< /Type /ObjStm /N 1 /First {first} /Length {length} >>\nstream\n{data}\nendstream\nendobj\n"
            )
            .as_bytes(),
        );
        entries.push((number, Place::Written));
        entries.push((
            200 + level,
            Place::Member {
                stream: number,
                member: 0,
            },
        ));
    }
    let at = writer.xref_stream(99, &entries, "/Size 300 /Root 1 0 R");
    writer.end(at);
    let document = open(&writer.finish()).expect("a file");
    let _ = document.xref().get::<Object<'_>>(id(200));
    assert!(codes(&document).contains(&Code::ObjectStreamCycle));
    assert_eq!(document.xref().get::<i64>(id(200 + depth)), Some(7));
}

/// Verifies: REQ-PDF-2. Technique: decision table (an object stream
/// written twice, and one whose number is redefined as no stream).
/// Oracle: the repair's rule (each object stream is read once, by its
/// latest occurrence; an occurrence that is no stream adds no member).
#[test]
fn a_repeated_or_redefined_object_stream_is_merged_once() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    writer.object_stream(10, &[(4, "1")]);
    writer.object_stream(10, &[(4, "2")]);
    writer.object_stream(12, &[(5, "5")]);
    writer.object(12, "(no stream)");
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    let document = open(&writer.finish()).expect("a file repaired");
    assert_eq!(document.xref().get::<i64>(id(4)), Some(2));
    assert_eq!(document.xref().get::<i64>(id(5)), None);
}

/// Verifies: REQ-PDF-2. Technique: state transition (an object stream
/// whose number a later object stream lists as one of its members).
/// Oracle: the repair's rule (an object stream that supplies members is
/// never replaced by a member, so its own members stay readable; the
/// choice is said).
#[test]
fn an_object_stream_is_never_replaced_by_a_member() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    writer.object_stream(10, &[(4, "40")]);
    writer.object_stream(11, &[(10, "<< >>")]);
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    let document = open(&writer.finish()).expect("a file repaired");
    assert_eq!(document.xref().get::<i64>(id(4)), Some(40));
    assert!(matches!(
        document.xref().entry(id(10)),
        Some(Entry::Uncompressed(_))
    ));
    assert!(codes(&document).contains(&Code::DuplicateObjectChosen));
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning (an object
/// stream of generation 1 written after one of generation 0). Oracle:
/// specification (ISO 32000-2 sections 7.5.7 and 7.3.10: an object
/// stream's generation is 0, so one of another generation supplies no
/// member; and the later generation is the number's object, so the
/// stream of generation 0 is gone with its members).
#[test]
fn an_object_stream_of_a_later_generation_ends_the_older_and_supplies_nothing() {
    let mut writer = Writer::new("1.5");
    direct_tree(&mut writer);
    writer.object_stream(7, &[(5, "(A)")]);
    let stream_at = writer.bytes.len();
    let data = b"5 0 (B)";
    writer.raw(
        format!(
            "7 1 obj\n<< /Type /ObjStm /N 1 /First 4 /Length {} >>\nstream\n",
            data.len()
        )
        .as_bytes(),
    );
    writer.raw(data);
    writer.raw(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    let document = open(&writer.finish()).expect("a file repaired");
    assert_eq!(document.xref().get::<Object<'_>>(id(5)), None);
    assert_eq!(
        document.xref().entry(ObjectIdentifier::new(7, 1)),
        Some(Entry::Uncompressed(stream_at))
    );
}
