// SPDX-License-Identifier: Apache-2.0

//! The one repair (`cross_reference::repair`): cross-reference data rebuilt by a
//! scan, each choice made by the same rule and said. The rule's decision
//! table is tested case by case; its idempotence by property; four damaged
//! files of the pdf.js test suite (Apache-2.0: `poppler-742-0-fuzzed.pdf`,
//! `poppler-937-0-fuzzed.pdf`, `issue15590.pdf`,
//! `encrypted-attachment.pdf`, in `tests/fixtures/repair/`) as fixtures;
//! and, against the reading order, a file with an object written twice
//! and an entry pointing where no object starts, hayro's `issue83.pdf`
//! (hayro-syntax issue 1746), a file without a table whose catalogue's
//! number is written again later as a string, and two AFL mutants of the
//! `read_pdf_cross_reference` target that lost their catalogue
//! (`mutant-000262.pdf`, `mutant-003606.pdf`).

mod common;

use atomos_pdf_syntax::Error;
use atomos_pdf_syntax::SecurityHandler;
use atomos_pdf_syntax::cross_reference::Entry;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{Object, ObjectIdentifier};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{Just, Strategy, prop, prop_oneof, proptest};

use common::{Writer, codes, one_page, open, syntax_of};

fn identifier(number: u32, generation: i32) -> ObjectIdentifier {
    ObjectIdentifier::new(number, generation)
}

/// A file without cross-reference data: `body` after the header, then a
/// trailer naming object 1 as the root.
fn unindexed(body: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut writer = Writer::new("1.7");
    body(&mut writer);
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    writer.finish()
}

/// Where and of which object the document said `code`, each time.
fn said(document: &Document, code: Code) -> Vec<(Option<ObjectIdentifier>, Option<u64>)> {
    document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| diagnostic.code == code)
        .map(|diagnostic| (diagnostic.object, diagnostic.offset))
        .collect()
}

/// `offset` as a diagnostic says it.
fn at(offset: usize) -> Option<u64> {
    u64::try_from(offset).ok()
}

fn integer_at(document: &Document, number: u32, generation: i32) -> Option<i64> {
    document
        .cross_reference()
        .get::<i64>(identifier(number, generation))
}

/// Verifies: REQ-PDF-2. Technique: decision table (rule 1: an object
/// written twice, both parse). Oracle: specification (ISO 32000-2
/// section 7.5.6: what an update appends replaces what came before).
#[test]
fn the_later_of_two_parsing_occurrences_is_chosen_and_said() {
    let mut second = 0;
    let data = unindexed(|writer| {
        one_page(writer);
        writer.object(4, "1");
        second = writer.object(4, "2");
    });
    let document = open(&data).expect("a file repaired");
    assert_eq!(integer_at(&document, 4, 0), Some(2));
    assert_eq!(
        document.cross_reference().entry(identifier(4, 0)),
        Some(Entry::Uncompressed(second))
    );
    let said = document.context().diagnostics().kept();
    assert!(
        said.iter()
            .any(|diagnostic| diagnostic.code == Code::DuplicateObjectChosen
                && diagnostic.object == Some(identifier(4, 0))
                && diagnostic.offset == Some(second as u64))
    );
}

/// Verifies: REQ-PDF-2. Technique: decision table (rule 2: the later
/// occurrence does not parse). Oracle: invariant (only a candidate that
/// parses is chosen).
#[test]
fn an_occurrence_that_does_not_parse_is_never_chosen() {
    let data = unindexed(|writer| {
        one_page(writer);
        writer.object(4, "1");
        writer.raw(b"4 0 obj\n<< /Broken (\nendobj\n");
    });
    let document = open(&data).expect("a file repaired");
    assert_eq!(integer_at(&document, 4, 0), Some(1));
}

/// Verifies: REQ-PDF-2. Technique: decision table (rule 3: two
/// generations of one number). Oracle: specification (ISO 32000-2
/// section 7.3.10: a number names one object at a time, and an update
/// that reuses it writes the next generation; the older one reads as
/// null).
#[test]
fn the_later_generation_of_one_number_is_its_object() {
    let mut later = 0;
    let data = unindexed(|writer| {
        one_page(writer);
        writer.object(4, "1");
        later = writer.bytes.len();
        writer.raw(b"4 1 obj\n2\nendobj\n");
    });
    let document = open(&data).expect("a file repaired");
    assert_eq!(integer_at(&document, 4, 0), None);
    assert_eq!(integer_at(&document, 4, 1), Some(2));
    let said = document.context().diagnostics().kept();
    assert!(said.iter().any(|diagnostic| {
        diagnostic.code == Code::DuplicateObjectChosen
            && diagnostic.object == Some(identifier(4, 0))
            && diagnostic.offset == u64::try_from(later).ok()
    }));
}

/// Verifies: REQ-PDF-2. Technique: decision table (rules 4 and 5: an
/// object stream's member against a direct object before it and after
/// it). Oracle: the repair's rule (the candidate latest in the file; a
/// member counts at its stream's place).
#[test]
fn a_member_and_a_direct_object_are_chosen_by_their_place() {
    let mut stream = 0;
    let member_later = unindexed(|writer| {
        one_page(writer);
        writer.object(4, "1");
        stream = writer.object_stream(10, &[(4, "2")]);
    });
    let document = open(&member_later).expect("a file repaired");
    assert_eq!(
        integer_at(&document, 4, 0),
        Some(2),
        "the member after the object"
    );
    assert_eq!(
        document.cross_reference().entry(identifier(4, 0)),
        Some(Entry::Compressed {
            stream: 10,
            member: 0
        })
    );
    assert_eq!(
        said(&document, Code::DuplicateObjectChosen),
        [(Some(identifier(4, 0)), at(stream))]
    );
    let mut direct = 0;
    let direct_later = unindexed(|writer| {
        one_page(writer);
        writer.object_stream(10, &[(4, "2")]);
        direct = writer.object(4, "1");
    });
    let document = open(&direct_later).expect("a file repaired");
    assert_eq!(
        integer_at(&document, 4, 0),
        Some(1),
        "the object after the member"
    );
    assert_eq!(
        said(&document, Code::DuplicateObjectChosen),
        [(Some(identifier(4, 0)), at(direct))]
    );
}

/// Verifies: REQ-PDF-2. Technique: decision table (rules 6 to 8: trailer
/// candidates with a catalogue that has a page tree, one that has none,
/// and none at all). Oracle: the repair's rule.
#[test]
fn the_trailer_is_the_latest_whose_root_has_a_page_tree() {
    // Rule 6: the newer trailer's root has no page tree; the older one's
    // has: the older is chosen.
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let older = writer.bytes.len() + b"trailer\n".len();
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n");
    writer.object(5, "<< /Type /Catalog /Pages 6 0 R >>");
    writer.object(6, "(no tree)");
    writer.raw(b"trailer\n<< /Root 5 0 R >>\n%%EOF\n");
    let document = open(&writer.finish()).expect("a file repaired");
    assert_eq!(document.cross_reference().catalogue(), identifier(1, 0));
    assert_eq!(document.page_count(), 1);
    assert_eq!(
        said(&document, Code::TrailerChosen),
        [(Some(identifier(1, 0)), at(older))]
    );

    // Rule 7: no root has a page tree: the latest whose root is a
    // dictionary.
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 9 0 R >>");
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n");
    writer.object(5, "<< /Type /Catalog /Pages 9 0 R >>");
    writer.raw(b"trailer\n<< /Root 5 0 R >>\n");
    writer.raw(b"trailer\n<< /Root 8 0 R >>\n%%EOF\n");
    let document = open(&writer.finish()).expect("a file repaired");
    assert_eq!(document.cross_reference().catalogue(), identifier(5, 0));

    // Rule 8: no trailer at all: the latest catalogue.
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, "<< /Type /Page >>");
    let catalogue = writer.object(7, "<< /Type /Catalog /Pages 2 0 R >>");
    let document = open(&writer.finish()).expect("a file repaired");
    assert_eq!(document.cross_reference().catalogue(), identifier(7, 0));
    assert_eq!(document.page_count(), 1);
    assert_eq!(said(&document, Code::TrailerChosen), []);
    assert_eq!(
        said(&document, Code::CatalogueChosen),
        [(Some(identifier(7, 0)), at(catalogue))]
    );
}

/// Verifies: REQ-PDF-8. Technique: error guessing (an encrypted file
/// whose trailer is followed by a planted one without `/Encrypt`, and
/// whose trailer is damaged past reading its `/Root`). Oracle:
/// specification of REQ-PDF-8 (a document any trailer of which names
/// `/Encrypt` is refused by its handler, whichever trailer the repair
/// would choose).
#[test]
fn a_trailer_naming_encrypt_refuses_the_repaired_document() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(4, "<< /Filter /Standard /V 5 /R 6 >>");
    writer.raw(b"trailer\n<< /Root 1 0 R /Encrypt 4 0 R >>\n");
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    assert_eq!(
        open(&writer.finish()).err(),
        Some(Error::Encrypted(SecurityHandler::Standard))
    );
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [] /Count 0 >>");
    writer.raw(b"trailer\n<< /Root 9 0 R /Encrypt << /Filter /Adobe.PubSec >> >>\n%%EOF\n");
    assert_eq!(
        open(&writer.finish()).err(),
        Some(Error::Encrypted(SecurityHandler::PublicKey))
    );
}

/// Verifies: REQ-PDF-2. Technique: decision table, MC/DC of "a page tree
/// is `/Type /Pages` or has `/Kids`": each condition alone decides.
/// Oracle: specification (ISO 32000-2 section 7.7.3.2).
#[test]
fn a_page_tree_is_known_by_its_type_or_by_its_kids() {
    for (pages, chosen) in [
        ("<< /Type /Pages /Count 0 >>", true),
        ("<< /Kids [] >>", true),
        ("<< /Count 0 >>", false),
    ] {
        let mut writer = Writer::new("1.7");
        writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        writer.object(2, pages);
        writer.raw(b"trailer\n<< /Root 1 0 R >>\n");
        writer.object(5, "<< /Type /Catalog /Pages 6 0 R >>");
        writer.object(6, "<< /Count 1 >>");
        writer.raw(b"trailer\n<< /Root 5 0 R >>\n%%EOF\n");
        let document = open(&writer.finish()).expect("a file repaired");
        let expected = if chosen {
            identifier(1, 0)
        } else {
            identifier(5, 0)
        };
        assert_eq!(document.cross_reference().catalogue(), expected, "{pages}");
    }
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning. Oracle:
/// specification (an entry whose offset holds another object is wrong;
/// the scan's occurrence is read instead, and the wrong entry said).
#[test]
fn an_entry_pointing_at_the_wrong_object_is_mended_by_the_scan() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(4, "44");
    let wrong = writer.offsets[&1];
    writer.table(
        &[
            (0, common::Place::Free),
            (1, common::Place::Written),
            (2, common::Place::Written),
            (3, common::Place::Written),
            (4, common::Place::At(wrong)),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(integer_at(&document, 4, 0), Some(44));
    assert!(
        !document.cross_reference().is_repaired(),
        "the file's table stays in force for the entries it proves"
    );
    let kept = codes(&document);
    assert!(kept.contains(&Code::EntryOffsetWrong));
    assert!(kept.contains(&Code::CrossReferenceRebuilt));
}

/// Verifies: REQ-PDF-2, REQ-PDF-9. Technique: fault injection (the pdf.js
/// test suite's damaged files). Oracle: the reading each file allows, worked out by
/// hand from its bytes: `issue15590.pdf` has no cross-reference data and
/// a catalogue whose `/Pages` is an action (no page); `poppler-937-0`
/// loses the bracket of `/Kids` (read as its one kid) and its page's
/// `/MediaBox` array never closes, so the page is no object and the tree
/// yields none (Poppler alone draws it; the consensus gate, M22.194,
/// judges whether a lexer that closes arrays at `>>` is worth its risk);
/// `poppler-742-0` has no catalogue at all, which is
/// refused (its pages are drawn by Poppler alone; the consensus gate,
/// M22.194, judges it); `encrypted-attachment.pdf` is refused by its
/// handler (M22.189).
#[test]
fn pdf_js_damaged_files_open_as_far_as_they_allow() {
    let fixture = |name: &str| {
        std::fs::read(format!(
            "{}/tests/fixtures/repair/{name}.pdf",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a fixture")
    };
    let document = open(&fixture("issue15590")).expect("issue15590");
    assert_eq!(document.page_count(), 0);
    assert!(codes(&document).contains(&Code::CrossReferenceRebuilt));
    assert!(codes(&document).contains(&Code::PageTreeRebuilt));

    let document = open(&fixture("poppler-937-0-fuzzed")).expect("poppler-937-0");
    assert_eq!(document.page_count(), 0);
    let kept = codes(&document);
    assert!(kept.contains(&Code::CrossReferenceRebuilt));
    assert!(kept.contains(&Code::ReferenceUnresolved));
    assert!(kept.contains(&Code::PageTreeRebuilt));

    assert_eq!(
        open(&fixture("poppler-742-0-fuzzed")).err(),
        Some(Error::NoCatalogue)
    );
    assert_eq!(
        open(&fixture("encrypted-attachment")).err(),
        Some(Error::Encrypted(SecurityHandler::Standard))
    );
}

/// Verifies: REQ-PDF-2. Technique: boundary value analysis (a stream
/// whose `/Length` runs past the file, with no `endstream` or `endobj`
/// after it). Oracle: the repair's rule (a stream the scan cannot bound
/// is read on as bytes; the catalogue after it is still found).
#[test]
fn a_stream_without_any_end_leaves_the_objects_after_it_found() {
    let data = unindexed(|writer| {
        writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        writer.object(3, "<< /Type /Page /Parent 2 0 R >>");
        writer.raw(b"4 0 obj\n<< /Length 999 >>\nstream\ncut off\n");
        writer.raw(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\n");
    });
    let document = open(&data).expect("a file repaired");
    assert_eq!(document.page_count(), 1);
    assert!(codes(&document).contains(&Code::CrossReferenceRebuilt));
}

/// The bodies an object of the property may have: values, and text that
/// is no object.
fn bodies() -> impl Strategy<Value = String> {
    prop_oneof![
        (-1000_i64..1000).prop_map(|value| value.to_string()),
        "[a-z]{0,8}".prop_map(|text| format!("({text})")),
        "[A-Z][a-z]{0,6}".prop_map(|name| format!("<< /{name} 1 >>")),
        Just(String::from("<< /Broken (")),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-10. Technique: property-based (idempotence).
    /// Oracle: metamorphic relation: the repair's choices written as a
    /// cross-reference table read as the same objects without repair, and
    /// a file whose objects are each written once repairs to the same.
    #[test]
    fn writing_down_a_repair_and_repairing_again_changes_nothing(
        objects in prop::collection::vec((4_u32..12, bodies()), 0..24)
    ) {
        let repaired_data = unindexed(|writer| {
            one_page(writer);
            for (number, body) in &objects {
                writer.object(*number, body);
            }
        });
        let repaired = open(&repaired_data).expect("a file repaired");
        let identifiers = repaired.cross_reference().identifiers();
        let mut written = Writer::new("1.7");
        written.bytes.clone_from(&repaired_data);
        let entries: Vec<(u32, common::Place)> = identifiers
            .iter()
            .filter_map(|identifier| match repaired.cross_reference().entry(*identifier) {
                Some(Entry::Uncompressed(offset)) => {
                    Some((identifier.number, common::Place::At(offset)))
                }
                _ => None,
            })
            .collect();
        written.table(&entries, "/Root 1 0 R", 20);
        let indexed = open(&written.finish()).expect("the repair written down");
        assert!(!indexed.cross_reference().is_repaired());
        assert_eq!(indexed.cross_reference().identifiers(), identifiers.clone());
        for identifier in &identifiers {
            let before = repaired.cross_reference().get::<Object<'_>>(*identifier);
            let after = indexed.cross_reference().get::<Object<'_>>(*identifier);
            assert_eq!(before, after);
        }
        let again = open(&repaired_data).expect("the same file repaired again");
        assert_eq!(again.cross_reference().identifiers(), identifiers);
    }
}

/// Verifies: REQ-PDF-9. Technique: stress testing (a megabyte of object
/// headers whose bodies never close, strings and dictionaries, each body
/// running to the end of the file; and one header before a megabyte of
/// dictionaries that never close). Oracle: the scan's linear bound (each
/// body is read no further than the next header's `obj`, so the scan of
/// a megabyte takes well under the half minute of `Timeout::Answer`, in
/// the reading thread's own time, that an unbounded, quadratic scan would
/// take hours over).
#[test]
fn objects_that_never_close_are_scanned_in_linear_time() {
    let cases: [(&[u8], &[u8]); 3] = [
        (b"", b"1 0 obj ( "),
        (b"", b"1 0 obj << /A [ "),
        (b"1 0 obj ", b"<< /A "),
    ];
    for (head, body) in cases {
        let mut data = b"%PDF-1.7\n".to_vec();
        data.extend_from_slice(head);
        while data.len() < 1 << 20 {
            data.extend_from_slice(body);
        }
        // Counted in the reading thread's own time, which the scan fills
        // and a loaded machine's run queue does not (§5d rule 45).
        let (opened, took) = atomos_testkit::own_time::own_time(|| open(&data).err());
        assert_eq!(opened, Some(Error::NoCatalogue));
        assert!(took < Timeout::Answer.duration(), "{took:?}");
    }
}

/// The probe of archreview r40: objects 1 to 3 a page, object 5 written
/// twice, its entry naming the first occurrence, a later one that no
/// entry names, and object 7's entry pointing at byte 1, where no object
/// starts; and the offset of 5's first occurrence.
fn five_twice_and_seven_misplaced() -> (Vec<u8>, usize) {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let first = writer.object(5, "(first)");
    writer.object(7, "(seven)");
    writer.object(5, "(second)");
    writer.table(
        &[
            (0, common::Place::Free),
            (1, common::Place::Written),
            (2, common::Place::Written),
            (3, common::Place::Written),
            (4, common::Place::Free),
            (5, common::Place::At(first)),
            (6, common::Place::Free),
            (7, common::Place::At(1)),
        ],
        "/Size 8 /Root 1 0 R",
        20,
    );
    (writer.finish(), first)
}

/// Verifies: REQ-PDF-2. Technique: decision table (the r40 probe, the
/// objects 5, 7, 5 and 7, 5: an entry whose header matches read before
/// and after the repair that another entry's fault starts). Oracle:
/// specification (REQ-PDF-2: an entry of the file's table whose header
/// matches stays in force after a repair; the repaired table answers
/// only for the entry proven wrong; each choice said once).
#[test]
fn an_entry_its_header_proves_answers_before_and_after_a_repair() {
    let (data, _) = five_twice_and_seven_misplaced();
    let first = open(&data).expect("a file with a table");
    let before = syntax_of(&first, identifier(5, 0));
    let seven = syntax_of(&first, identifier(7, 0));
    let after = syntax_of(&first, identifier(5, 0));
    assert_eq!(before.as_deref(), Some("\"first\""));
    assert_eq!(seven.as_deref(), Some("\"seven\""));
    assert_eq!(
        after, before,
        "the repair leaves object 5 as the table said"
    );
    let second = open(&data).expect("a file with a table");
    assert_eq!(syntax_of(&second, identifier(7, 0)), seven);
    assert_eq!(syntax_of(&second, identifier(5, 0)), before);
    let kept = first.context().diagnostics().kept();
    assert_eq!(kept, second.context().diagnostics().kept());
    assert_eq!(
        codes(&first),
        [Code::CrossReferenceRebuilt, Code::EntryOffsetWrong]
    );
    assert!(
        said(&first, Code::DuplicateObjectChosen).is_empty(),
        "the table's entry answers for 5, so the repair chose nothing for it"
    );
}

/// The content streams of page `number` of `document`, each as its
/// dictionary and the length of its bytes.
fn contents_of(document: &Document, number: usize) -> Vec<String> {
    document
        .page(number)
        .expect("the page")
        .contents()
        .map(|stream| {
            format!(
                "{} stream of {} bytes",
                stream.dictionary(),
                stream.raw_data().len()
            )
        })
        .collect()
}

/// The fonts the resources of page `number` of `document` name, each
/// resolved, none as an empty text.
fn fonts_of(document: &Document, number: usize) -> Vec<String> {
    let page = document.page(number).expect("the page");
    page.resources()
        .get::<atomos_pdf_syntax::object::Dictionary<'_>>("Font")
        .map_or_default(|fonts| {
            fonts
                .keys()
                .map(|key| {
                    fonts
                        .get::<atomos_pdf_syntax::object::Dictionary<'_>>(key.as_ref())
                        .map_or_else(String::new, |font| font.to_string())
                })
                .collect()
        })
}

/// Verifies: REQ-PDF-2. Technique: regression
/// (hayro-syntax issue 1746 on hayro's own file,
/// `tests/fixtures/repair/issue83.pdf`: the table's entry of object 10,
/// a font every page's resources name and no header in the file
/// numbers, points at a later occurrence of object 20, the second
/// page's content stream, there written again as a font; reading pages
/// 1 and 3 meets the wrong entry and repairs, whose "latest in the
/// file" makes object 20 that font, and upstream then read page 2
/// blank). Oracle:
/// specification (REQ-PDF-2: the table's entry of object 20, whose
/// header matches, stays in force after the repair; page 2 read after
/// pages 1 and 3 is page 2 read first, the deflated content stream of
/// the length its `/Length` object states). Without that rule the test
/// fails: with the file's table in force only until its first wrong
/// entry, page 2 read last has no content stream (run 2026-12-26).
#[test]
fn upstreams_issue_83_reads_its_second_page_after_the_first_and_third() {
    let data = std::fs::read("tests/fixtures/repair/issue83.pdf").expect("the fixture");
    let first = open(&data).expect("the file opens through its own table");
    assert!(
        !first.cross_reference().is_repaired(),
        "the file's own table is in force"
    );
    let oracle = contents_of(&first, 1);
    assert_eq!(
        oracle,
        ["<< /Filter /FlateDecode /Length 21 0 R >> stream of 2482 bytes"],
        "page 2's content: object 20, its length object 21's 2482"
    );
    assert!(
        said(&first, Code::EntryOffsetWrong).is_empty(),
        "page 2's content read first meets no wrong entry"
    );
    let document = open(&data).expect("the file opens through its own table");
    for page in [0, 2] {
        let fonts = fonts_of(&document, page);
        assert_eq!(
            fonts.iter().filter(|font| font.is_empty()).count(),
            1,
            "page {page}'s fonts: object 10, which no header in the file numbers, is none: {fonts:?}"
        );
        assert_eq!(contents_of(&document, page).len(), 1, "page {page}");
    }
    assert_eq!(
        said(&document, Code::EntryOffsetWrong),
        [(Some(identifier(10, 0)), None)]
    );
    assert_eq!(contents_of(&document, 1), oracle);
}

/// The files the orders of reading are drawn for: the r40 probe, a file
/// the repair rebuilds when it is opened (object 4 written twice, a
/// catalogue and a string), and r68's case N10 (the catalogue's number
/// written again later as no dictionary).
fn order_files() -> [Vec<u8>; 3] {
    let (probe, _) = five_twice_and_seven_misplaced();
    let rebuilt = unindexed(|writer| {
        one_page(writer);
        writer.object(4, "1");
        writer.object(4, "<< /Two 2 >>");
        writer.object(6, "[4 0 R 5 0 R]");
    });
    [probe, rebuilt, n10()]
}

/// r68's case N10: no table; object 1 written twice, first the
/// catalogue, later a string; and the trailer naming object 1.
fn n10() -> Vec<u8> {
    b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n1 0 obj\n(not a catalogue)\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n".to_vec()
}

/// The numbers an order of reading draws from: each object of the files,
/// and two no file has.
const NUMBERS: [u32; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 900];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-2. Technique: property (orders of reading drawn,
    /// numbers repeated, every number read once more at the end). Oracle:
    /// relation (the first open: the same file opened once and read in
    /// number order; every read gives the first open's object, and the
    /// diagnostics kept at the end are the first open's).
    #[test]
    fn any_order_of_reading_gives_the_first_opens_objects_and_diagnostics(
        file in 0_usize..3,
        order in prop::collection::vec(prop::sample::select(&NUMBERS[..]), 0..24),
    ) {
        let data = &order_files()[file];
        let oracle = open(data).expect("the first open");
        let objects: Vec<Option<String>> =
            NUMBERS.iter().map(|number| syntax_of(&oracle, identifier(*number, 0))).collect();
        let pages = oracle.page_count();
        let document = open(data).expect("the same file opened again");
        for number in order.iter().chain(&NUMBERS) {
            let index = NUMBERS.iter().position(|each| each == number).expect("a number drawn");
            assert_eq!(syntax_of(&document, identifier(*number, 0)), objects[index], "object {number}");
        }
        assert_eq!(document.page_count(), pages);
        assert_eq!(
            document.context().diagnostics().kept(),
            oracle.context().diagnostics().kept()
        );
    }
}

/// Verifies: REQ-PDF-2. Technique: decision table (r68's case N10: the
/// catalogue's number taken by a later occurrence that is no
/// dictionary). Oracle: specification (the repair keeps catalogue
/// candidates by their offset: the catalogue is found where it stands,
/// its number answers with it, and both choices are said there).
#[test]
fn a_catalogue_whose_number_a_later_object_took_is_found_at_its_offset() {
    let document = open(&n10()).expect("the catalogue is found");
    assert_eq!(document.cross_reference().catalogue(), identifier(1, 0));
    assert_eq!(document.page_count(), 1);
    assert_eq!(
        syntax_of(&document, identifier(1, 0)).as_deref(),
        Some("<< /Pages 2 0 R /Type /Catalog >>")
    );
    assert_eq!(
        said(&document, Code::CatalogueChosen),
        [(Some(identifier(1, 0)), at(9))]
    );
    assert_eq!(
        said(&document, Code::DuplicateObjectChosen),
        [(Some(identifier(1, 0)), at(9))]
    );
}

/// Verifies: REQ-PDF-2, REQ-PDF-9. Technique: syntax (the AFL mutants
/// of `read_pdf_cross_reference` that atomos refused as without a
/// catalogue while upstream opened them,
/// `tests/fixtures/repair/mutant-000262.pdf` and `mutant-003606.pdf`).
/// Oracle: specification (the catalogue the file writes first is kept by
/// its offset where a later header takes its number).
#[test]
fn the_mutants_that_lost_their_catalogue_open_with_it() {
    for name in ["mutant-000262.pdf", "mutant-003606.pdf"] {
        let data = std::fs::read(format!("tests/fixtures/repair/{name}")).expect("the fixture");
        let document = open(&data).expect(name);
        let catalogue = document.cross_reference().catalogue();
        assert_eq!(catalogue, identifier(1, 0), "{name}");
        assert_eq!(
            said(&document, Code::CatalogueChosen),
            [(Some(catalogue), at(9))],
            "{name}"
        );
    }
}

/// Verifies: REQ-PDF-2. Technique: partition (stream data that begins as
/// a dictionary does, `<<)`, and data that ends as one does, `>>`, before
/// the objects that follow, under each way the scan finds a stream's end:
/// an exact `/Length`, a `/Length` by reference, one past the file,
/// `endobj` without `endstream`, and `endstream` without `endobj`).
/// Oracle: specification (ISO 32000-2 section 7.3.8: a stream's data is
/// bytes, not objects; the objects after the stream are the file's):
/// every object after the streams is found where it is written, and the
/// catalogue after them too.
#[test]
fn stream_data_that_looks_like_a_dictionary_hides_no_object_after_it() {
    for (length, end) in [
        ("3", "endstream\nendobj"),
        ("99 0 R", "endstream\nendobj"),
        ("9999", "endstream\nendobj"),
        ("3", "endobj"),
        ("3", "endstream"),
    ] {
        let (mut eight, mut nine) = (0, 0);
        let data = unindexed(|writer| {
            writer.raw(format!("7 0 obj\n<< /Length {length} >>\nstream\n<<)\n{end}\n").as_bytes());
            eight = writer.stream(8, "", b">>\x7f");
            nine = writer.object(9, "null");
            one_page(writer);
        });
        let document = open(&data).expect("a file repaired");
        assert_eq!(
            document.cross_reference().entry(identifier(8, 0)),
            Some(Entry::Uncompressed(eight)),
            "/Length {length}, {end:?}"
        );
        assert_eq!(
            document.cross_reference().entry(identifier(9, 0)),
            Some(Entry::Uncompressed(nine)),
            "/Length {length}, {end:?}"
        );
        assert_eq!(document.page_count(), 1, "/Length {length}, {end:?}");
    }
}

/// Verifies: REQ-PDF-2. Technique: partition (an object's header and body
/// written inside a stream's data, after the object itself). Oracle:
/// specification (ISO 32000-2 section 7.3.8: a stream's data is bytes,
/// not objects): the scan takes it for no later occurrence, so the object
/// stands where it is written and no choice is said.
#[test]
fn an_object_written_inside_stream_data_is_no_occurrence() {
    let mut written = 0;
    let data = unindexed(|writer| {
        one_page(writer);
        written = writer.object(4, "42");
        writer.stream(5, "", b"4 0 obj\n43\nendobj");
    });
    let document = open(&data).expect("a file repaired");
    assert_eq!(integer_at(&document, 4, 0), Some(42));
    assert_eq!(
        document.cross_reference().entry(identifier(4, 0)),
        Some(Entry::Uncompressed(written))
    );
    assert_eq!(said(&document, Code::DuplicateObjectChosen), []);
}
