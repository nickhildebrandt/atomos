// SPDX-License-Identifier: Apache-2.0

//! A document opened: its version, its pages and what they inherit, the
//! refusal of encryption, and the budget and the request that bound the
//! work (ISO 32000-2 sections 7.2.2, 7.6, 7.7.2 and 7.7.3).

mod common;

use atomos_budget::{Budget, Cancellation, Limits as BudgetLimits, Resource, Stop};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::{Document, Version};
use atomos_pdf_syntax::object::{Dictionary, ObjectIdentifier, Rectangle};
use atomos_pdf_syntax::page::Rotation;
use atomos_pdf_syntax::{Error, Locked, SecurityHandler};
use atomos_testkit::timeout::Timeout;

use common::{Place, Writer, codes, indexed, one_page, one_page_file, open};

/// A box's corners, to compare.
fn corners(rectangle: Option<Rectangle>) -> Option<[f64; 4]> {
    rectangle.map(|rectangle| [rectangle.x0, rectangle.y0, rectangle.x1, rectangle.y1])
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.2.2: the catalogue's `/Version`
/// wins where it is later than the header's).
#[test]
fn the_version_is_the_later_of_header_and_catalogue() {
    let document = open(&one_page_file()).expect("a file");
    assert_eq!(document.version(), Version::Pdf17);
    let mut writer = Writer::new("1.4");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R /Version /2.0 >>");
    writer.object(2, "<< /Type /Pages /Kids [] /Count 0 >>");
    indexed(&mut writer, &[1, 2], "/Size 3 /Root 1 0 R");
    assert_eq!(
        open(&writer.finish()).expect("a file").version(),
        Version::Pdf20
    );
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R /Version /1.3 >>");
    writer.object(2, "<< /Type /Pages /Kids [] /Count 0 >>");
    indexed(&mut writer, &[1, 2], "/Size 3 /Root 1 0 R");
    assert_eq!(
        open(&writer.finish()).expect("a file").version(),
        Version::Pdf17
    );
}

/// Where and of which object `document` said `pdf-version-unknown`.
fn version_unknown(document: &Document) -> Vec<(Option<u64>, Option<ObjectIdentifier>)> {
    document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::VersionUnknown)
        .map(|diagnostic| (diagnostic.offset, diagnostic.object))
        .collect()
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning (a header
/// naming a version PDF does not define, 1.8 and 2.1, behind no bytes and
/// behind ten; a catalogue `/Version` naming none, as a name, a name a
/// version only begins, and a number; each against a known one; and, at
/// the boundary, a header whose tag ends the first kilobyte and whose
/// version lies after it). Oracle: specification (ISO 32000-2
/// section 7.2.2 defines 1.0 to 1.7 and 2.0: an unknown header reads as
/// 1.0 and an unknown `/Version` as absent, each said once, at the
/// header's version or of the catalogue; a present header is never said
/// missing).
#[test]
fn a_version_pdf_does_not_define_is_read_as_the_fallback_and_said() {
    for (before, header) in [(0, "1.8"), (10, "2.1")] {
        let mut data = vec![b' '; before];
        data.extend_from_slice(&one_page_file());
        let at = before + "%PDF-".len();
        data.splice(at..at + header.len(), header.bytes());
        let document = open(&data).expect("a file whose header names no version");
        assert_eq!(document.version(), Version::Pdf10, "{header}");
        assert_eq!(
            version_unknown(&document),
            [(u64::try_from(at).ok(), None)],
            "{header}"
        );
        assert!(!codes(&document).contains(&Code::HeaderMissing), "{header}");
    }
    for version in ["/9.9", "2.0", "/1.7x"] {
        let mut writer = Writer::new("1.4");
        writer.object(
            1,
            &format!("<< /Type /Catalog /Pages 2 0 R /Version {version} >>"),
        );
        writer.object(2, "<< /Type /Pages /Kids [] /Count 0 >>");
        indexed(&mut writer, &[1, 2], "/Size 3 /Root 1 0 R");
        let document = open(&writer.finish()).expect("a file");
        assert_eq!(document.version(), Version::Pdf14, "{version}");
        assert_eq!(
            version_unknown(&document),
            [(None, Some(ObjectIdentifier::new(1, 0)))],
            "{version}"
        );
    }
    let document = open(&one_page_file()).expect("a file");
    assert!(
        version_unknown(&document).is_empty(),
        "a header and no /Version, both known: nothing said"
    );
    // The header's tag ends at the first kilobyte's last byte, its version
    // after it: a header in the kilobyte, read whole.
    let mut data = vec![b' '; 1024 - "%PDF-".len()];
    data.extend_from_slice(&one_page_file());
    let document = open(&data).expect("a file whose header ends the kilobyte");
    assert_eq!(document.version(), Version::Pdf17);
    assert!(
        version_unknown(&document).is_empty(),
        "a header read whole past the kilobyte: nothing said"
    );
    assert!(!codes(&document).contains(&Code::HeaderMissing));
}

/// Verifies: REQ-PDF-2. Technique: boundary value analysis. Oracle:
/// specification (Annex I tolerates bytes before the header; none in the
/// first kilobyte is said).
#[test]
fn a_file_without_a_header_is_read_and_said() {
    let mut data = vec![b' '; 1024];
    data.extend_from_slice(&one_page_file());
    let document = open(&data).expect("a file after a kilobyte");
    assert_eq!(document.version(), Version::Pdf10);
    assert!(codes(&document).contains(&Code::HeaderMissing));
    assert_eq!(document.page_count(), 1);
}

/// Verifies: REQ-PDF-220. Technique: equivalence partitioning (each kind of
/// handler, each dictionary without the entries its revision needs).
/// Oracle: specification (ISO 32000-2 section 7.6: `/Filter` of the
/// encryption dictionary names the handler; a standard one without `/O`
/// and `/U` derives no key; a public-key one is opened by a recipient's
/// key; a sub-filter alone names no handler).
#[test]
fn an_encrypted_document_is_refused_by_its_handler() {
    for (filter, refusal) in [
        ("/Standard", Error::Encrypted(SecurityHandler::Standard)),
        ("/Adobe.PubSec", Error::Locked(Locked::RecipientNeeded)),
        ("/adbe.pkcs7.s5", Error::Encrypted(SecurityHandler::Other)),
        ("/Vendor", Error::Encrypted(SecurityHandler::Other)),
        ("42", Error::Encrypted(SecurityHandler::Other)),
    ] {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        writer.object(4, &format!("<< /Filter {filter} /V 5 /R 6 >>"));
        indexed(
            &mut writer,
            &[1, 2, 3, 4],
            "/Size 5 /Root 1 0 R /Encrypt 4 0 R",
        );
        assert_eq!(open(&writer.finish()).err(), Some(refusal), "{filter}");
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.7.3.4: `/Resources`,
/// `/MediaBox`, `/CropBox` and `/Rotate` are inherited; a page's own
/// entry wins).
#[test]
fn a_page_inherits_what_it_does_not_say_itself() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        "<< /Type /Pages /Kids [3 0 R] /Count 2 /MediaBox [0 0 100 200] /Rotate 90 /Resources << /Font << >> >> >>",
    );
    writer.object(
        3,
        "<< /Type /Pages /Parent 2 0 R /Kids [4 0 R 5 0 R] /Count 2 /CropBox [1 1 99 199] >>",
    );
    writer.object(4, "<< /Type /Page /Parent 3 0 R >>");
    writer.object(
        5,
        "<< /Type /Page /Parent 3 0 R /MediaBox [0 0 10 20] /Rotate -90 /Contents [6 0 R 6 0 R] >>",
    );
    writer.stream(6, "", b"q Q");
    indexed(&mut writer, &[1, 2, 3, 4, 5, 6], "/Size 7 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 2);
    let first = document.page(0).expect("the first page");
    assert_eq!(corners(first.media_box()), Some([0.0, 0.0, 100.0, 200.0]));
    assert_eq!(corners(first.crop_box()), Some([1.0, 1.0, 99.0, 199.0]));
    assert_eq!(first.rotation(), Rotation::Quarter);
    assert!(first.resources().contains_key("Font"));
    assert_eq!(first.contents().count(), 0);
    let second = document.page(1).expect("the second page");
    assert_eq!(corners(second.media_box()), Some([0.0, 0.0, 10.0, 20.0]));
    assert_eq!(second.rotation(), Rotation::ThreeQuarters);
    assert_eq!(second.contents().count(), 2);
    assert!(document.page(2).is_none());
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning (inherited
/// `/Resources` written inline in a root inline in the catalogue, inline
/// in a node inside an object stream, as a reference; a page's own).
/// Oracle: specification (ISO 32000-2 section 7.7.3.4: the nearest
/// ancestor's `/Resources` are inherited, a page's own entry wins).
#[test]
fn inherited_resources_are_found_wherever_they_are_written() {
    let mut writer = Writer::new("1.7");
    writer.object(
        1,
        "% a comment before the body\n<< /Type /Catalog /Pages << /Type /Pages /Kids [2 0 R 3 0 R] /Count 2 /Resources << /Font << /F1 2 0 R >> >> >> >>",
    );
    writer.object(2, "<< /Type /Page >>");
    writer.object(3, "<< /Type /Page /Resources << /XObject << >> >> >>");
    indexed(&mut writer, &[1, 2, 3], "/Size 4 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    let first = document.page(0).expect("the first page");
    let inherited = first.resources();
    assert_eq!(inherited.reference("Font"), None);
    assert!(
        inherited
            .get::<Dictionary<'_>>("Font")
            .is_some_and(|font| font.contains_key("F1"))
    );
    let second = document.page(1).expect("the second page");
    let own = second.resources();
    assert!(own.contains_key("XObject") && !own.contains_key("Font"));

    let mut writer = Writer::new("1.5");
    writer.object_stream(
        6,
        &[
            (1, "<< /Type /Catalog /Pages 2 0 R >>"),
            (
                2,
                "<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 /Resources 9 0 R >>",
            ),
            (
                3,
                "<< /Type /Pages /Parent 2 0 R /Kids [4 0 R] /Count 1 /Resources << /Font << >> >> >>",
            ),
        ],
    );
    writer.object(4, "<< /Type /Page /Parent 3 0 R >>");
    writer.object(5, "<< /Type /Page /Parent 2 0 R >>");
    writer.object(9, "<< /ExtGState << >> >>");
    let mut entries = vec![
        (0, Place::Free),
        (4, Place::Written),
        (5, Place::Written),
        (6, Place::Written),
        (9, Place::Written),
    ];
    entries.extend((1..4).map(|number| {
        (
            number,
            Place::Member {
                stream: 6,
                member: number - 1,
            },
        )
    }));
    let at = writer.cross_reference_stream(7, &entries, "/Size 10 /Root 1 0 R");
    writer.end(at);
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 2);
    let in_stream = document.page(0).expect("the page under the node");
    assert!(in_stream.resources().contains_key("Font"));
    let by_reference = document.page(1).expect("the page under the root");
    assert!(by_reference.resources().contains_key("ExtGState"));
    assert!(!codes(&document).contains(&Code::ReferenceUnresolved));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// specification (ISO 32000-2 section 7.7.3.3: `/Rotate` is a multiple of
/// 90; another value is read as none).
#[test]
fn every_rotation_is_read_in_quarter_turns() {
    for (rotate, rotation) in [
        ("0", Rotation::None),
        ("90", Rotation::Quarter),
        ("180", Rotation::Half),
        ("270", Rotation::ThreeQuarters),
        ("450", Rotation::Quarter),
        ("45", Rotation::None),
    ] {
        let mut writer = Writer::new("1.7");
        writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        writer.object(
            3,
            &format!("<< /Type /Page /Rotate {rotate} /Contents 4 0 R >>"),
        );
        writer.stream(4, "", b"");
        indexed(&mut writer, &[1, 2, 3, 4], "/Size 5 /Root 1 0 R");
        let document = open(&writer.finish()).expect("a file");
        let page = document.page(0).expect("a page");
        assert_eq!(page.rotation(), rotation, "/Rotate {rotate}");
        assert_eq!(page.contents().count(), 1);
        assert_eq!(corners(page.media_box()), None);
        assert!(page.dictionary().contains_key("Rotate"));
    }
}

/// Verifies: REQ-PDF-4. Technique: state transition (a tree that returns
/// to a node by reference and through a shared `/Kids` array). Oracle:
/// invariant (every node is walked once; the revisit is said).
#[test]
fn a_page_tree_that_revisits_a_node_is_walked_once() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        "<< /Type /Pages /Kids [3 0 R 2 0 R 5 0 R 6 0 R] /Count 3 >>",
    );
    writer.object(3, "<< /Type /Page >>");
    writer.object(4, "[7 0 R]");
    writer.object(5, "<< /Type /Pages /Kids 4 0 R >>");
    writer.object(6, "<< /Type /Pages /Kids 4 0 R >>");
    writer.object(7, "<< /Type /Page >>");
    indexed(&mut writer, &[1, 2, 3, 4, 5, 6, 7], "/Size 8 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 2);
    assert!(codes(&document).contains(&Code::PageTreeCycle));
    assert!(document.page(1).is_some());
}

/// Verifies: REQ-PDF-4, REQ-PDF-9. Technique: boundary value analysis.
/// Oracle: invariant (`Limits::nesting` levels of nodes are walked, the
/// next is not, and that is said).
#[test]
fn a_page_tree_deeper_than_its_limit_is_cut_and_said() {
    let build = |depth: u32| {
        let mut writer = Writer::new("1.7");
        writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        for level in 0..depth {
            let number = 2 + level;
            writer.object(
                number,
                &format!("<< /Type /Pages /Kids [{} 0 R] >>", number + 1),
            );
        }
        writer.object(2 + depth, "<< /Type /Page >>");
        let numbers: Vec<u32> = (1..=2 + depth).collect();
        indexed(
            &mut writer,
            &numbers,
            &format!("/Size {} /Root 1 0 R", 3 + depth),
        );
        writer.finish()
    };
    // The root is not on the stack's count: a root and 63 nodes below it
    // hold the page at the limit of 64.
    let at_limit = open(&build(64)).expect("a deep tree");
    assert_eq!(at_limit.page_count(), 1);
    assert!(!codes(&at_limit).contains(&Code::NestingTooDeep));
    assert!(at_limit.page(0).is_some());
    let past_limit = open(&build(65)).expect("a deeper tree");
    assert!(codes(&past_limit).contains(&Code::NestingTooDeep));
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning. Oracle: the
/// repair's rule (a tree that yields no page is replaced by the objects
/// that are pages, in object order).
#[test]
fn a_tree_without_pages_is_replaced_by_the_page_objects() {
    let mut writer = Writer::new("1.7");
    let catalogue = writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [] >>");
    writer.object(4, "<< /Type /Page /MediaBox [0 0 1 1] >>");
    writer.object(3, "<< /Contents 5 0 R >>");
    writer.stream(5, "", b"");
    indexed(&mut writer, &[1, 2, 3, 4, 5], "/Size 6 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 2);
    let rebuilt: Vec<_> = document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::PageTreeRebuilt)
        .map(|diagnostic| (diagnostic.object, diagnostic.offset))
        .collect();
    assert_eq!(
        rebuilt,
        [(
            Some(atomos_pdf_syntax::object::ObjectIdentifier::new(1, 0)),
            u64::try_from(catalogue).ok()
        )]
    );
    assert_eq!(
        corners(document.page(1).and_then(|page| page.media_box())),
        Some([0.0, 0.0, 1.0, 1.0])
    );
}

/// Verifies: REQ-PDF-5, REQ-PDF-9. Technique: boundary value analysis.
/// Oracle: invariant (a document's work units are counted per object;
/// past them the walk stops, says so, and never aborts; a structure they
/// leave unread is refused by the budget).
#[test]
fn a_document_out_of_work_stops_and_says_so() {
    let budget = Budget::new(BudgetLimits {
        bytes: u64::MAX,
        work: 3,
    });
    let result = Document::read(one_page_file(), Context::new(budget, Limits::DEFAULT));
    match result {
        Ok(document) => {
            assert!(codes(&document).contains(&Code::BudgetExhausted));
            assert_eq!(document.page_count(), 0);
        }
        Err(error) => assert!(matches!(error, Error::Stopped(Stop::Exhausted(_)))),
    }
    let budget = Budget::new(BudgetLimits {
        bytes: u64::MAX,
        work: 1000,
    });
    let document = Document::read(one_page_file(), Context::new(budget, Limits::DEFAULT))
        .expect("enough work");
    assert_eq!(document.page_count(), 1);
}

/// Verifies: REQ-PDF-6. Technique: state transition (a request made
/// stale). Oracle: invariant (no object is read for a stale request, and
/// a stale request is not the document's deviation: nothing is said).
#[test]
fn a_stale_request_reads_no_further_object() {
    let cancellation = Cancellation::new();
    let budget = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    let document =
        Document::read(one_page_file(), Context::new(budget, Limits::DEFAULT)).expect("a file");
    let page = document
        .cross_reference()
        .get::<atomos_pdf_syntax::object::Dictionary<'_>>(
            atomos_pdf_syntax::object::ObjectIdentifier::new(3, 0),
        );
    assert!(page.is_some());
    let _ = cancellation.advance();
    let stale = document
        .cross_reference()
        .get::<atomos_pdf_syntax::object::Dictionary<'_>>(
            atomos_pdf_syntax::object::ObjectIdentifier::new(3, 0),
        );
    assert!(stale.is_none());
    assert!(!codes(&document).contains(&Code::BudgetExhausted));
    let budget = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    let _ = cancellation.advance();
    assert!(matches!(
        Document::read(one_page_file(), Context::new(budget, Limits::DEFAULT)),
        Err(Error::Stopped(_))
    ));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// invariant (a file with nothing in it is no document).
#[test]
fn bytes_that_hold_no_document_are_refused() {
    assert_eq!(open(b"").err(), Some(Error::NoCatalogue));
    assert_eq!(open(b"%PDF-1.7\n%%EOF\n").err(), Some(Error::NoCatalogue));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning (every
/// version a header may name, and one it may not). Oracle: specification
/// (ISO 32000-2 section 7.5.2).
#[test]
fn every_version_of_the_header_is_read() {
    for (text, version) in [
        ("1.0", Version::Pdf10),
        ("1.1", Version::Pdf11),
        ("1.2", Version::Pdf12),
        ("1.3", Version::Pdf13),
        ("1.4", Version::Pdf14),
        ("1.5", Version::Pdf15),
        ("1.6", Version::Pdf16),
        ("1.7", Version::Pdf17),
        ("2.0", Version::Pdf20),
    ] {
        assert_eq!(Version::read(text.as_bytes()), Ok(version));
    }
    assert!(Version::read(b"3.0").is_err());
    assert!(Version::read(b"1.").is_err());
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning (a kid
/// written in place rather than referenced, a node without `/Type`, a
/// node without `/Kids`). Oracle: specification (ISO 32000-2 section
/// 7.7.3.2) and the leniency the module names (a node is known by its
/// `/Kids` where its `/Type` is missing).
#[test]
fn a_tree_of_inline_and_untyped_nodes_yields_its_pages() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        "<< /Type /Pages /Kids [<< /Type /Page /Rotate 180 >> 3 0 R 4 0 R] /Count 2 >>",
    );
    writer.object(3, "<< /Kids [5 0 R] >>");
    writer.object(4, "<< /Type /Pages >>");
    writer.object(5, "<< /Type /Page >>");
    indexed(&mut writer, &[1, 2, 3, 4, 5], "/Size 6 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 2);
    assert_eq!(
        document.page(0).map(|page| page.rotation()),
        Some(Rotation::Half)
    );
    assert!(document.page(1).is_some());
    assert_eq!(
        document.cross_reference().len(),
        document.cross_reference().identifiers().len()
    );
    assert!(!document.cross_reference().is_empty());
    assert_eq!(document.cross_reference().data(), writer.bytes.as_slice());
    assert!(format!("{:?}", document.cross_reference()).starts_with("CrossReference"));
}

/// Verifies: REQ-PDF-2. Technique: state-transition (a repair started
/// while the pages are walked, and after they were, by one wrong entry;
/// a page-tree node written twice, its entry naming the first). Oracle:
/// specification (REQ-PDF-2: an entry whose header matches stays in
/// force after a repair, so that a page inherits from the node the table
/// names, whenever the repair came).
#[test]
fn a_repair_leaves_the_page_tree_the_table_proves() {
    for later in [false, true] {
        let mut writer = Writer::new("1.7");
        writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        writer.object(2, "<< /Type /Pages /Kids [5 0 R] /Count 1 >>");
        let first = writer.object(
            5,
            "<< /Type /Pages /Kids [6 0 R] /Count 1 /Resources << /Font << /F1 7 0 R >> >> >>",
        );
        let page = writer.object(6, "<< /Type /Page /Parent 5 0 R /Contents 8 0 R >>");
        writer.object(7, "<< /Type /Font >>");
        let contents = writer.stream(8, "", b"q Q");
        // A later occurrence the table does not name: the repair's choice.
        writer.object(
            5,
            "<< /Type /Pages /Kids [6 0 R] /Count 1 /Rotate 90 /Resources << /Font << /F2 7 0 R >> >> >>",
        );
        // One wrong entry: the page's, read by the walk, or the
        // contents', read after it.
        let (page, contents) = if later {
            (page, contents + 1)
        } else {
            (page + 1, contents)
        };
        let entries = [
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (5, Place::At(first)),
            (6, Place::At(page)),
            (7, Place::Written),
            (8, Place::At(contents)),
        ];
        writer.table(&entries, "/Size 9 /Root 1 0 R", 20);
        let document = open(&writer.finish()).expect("a file");
        let fonts = |document: &Document| {
            let page = document.page(0).expect("the page");
            let font = page.resources().get::<Dictionary<'_>>("Font");
            (
                page.rotation(),
                font.as_ref().is_some_and(|font| font.contains_key("F1")),
                font.is_some_and(|font| font.contains_key("F2")),
            )
        };
        assert_eq!(fonts(&document), (Rotation::None, true, false), "{later}");
        let page = document.page(0).expect("the page");
        assert_eq!(page.contents().count(), 1);
        assert!(!document.cross_reference().is_repaired());
        assert!(codes(&document).contains(&Code::CrossReferenceRebuilt));
        assert_eq!(fonts(&document), (Rotation::None, true, false), "{later}");
        assert_eq!(document.page_count(), 1);
    }
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning (a
/// `/Resources` of null, of a reference to nothing and of a number, on a
/// node and on a page). Oracle: specification (ISO 32000-2 section 7.3.9:
/// an entry whose value is null, or a reference to nothing, is absent; a
/// value of the wrong type is read as absent too, so the nearest
/// ancestor's are inherited).
#[test]
fn resources_that_are_no_dictionary_are_inherited_past() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 /Resources << /Font << >> >> >>",
    );
    writer.object(3, "<< /Type /Pages /Kids [6 0 R] /Resources null >>");
    writer.object(4, "<< /Type /Pages /Kids [7 0 R] /Resources 99 0 R >>");
    writer.object(5, "<< /Type /Page /Resources 42 >>");
    writer.object(6, "<< /Type /Page >>");
    writer.object(7, "<< /Type /Page >>");
    indexed(&mut writer, &[1, 2, 3, 4, 5, 6, 7], "/Size 8 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 3);
    for number in 0..3 {
        let page = document.page(number).expect("each page");
        assert!(page.resources().contains_key("Font"), "{number}");
    }
}

/// Verifies: REQ-PDF-2. Technique: error guessing (`/Kids` that lost
/// their brackets: a reference to the single kid, at the root and below).
/// Oracle: the repair's rule (the single kid is the node's kid, no cycle;
/// it inherits as any kid does).
#[test]
fn kids_without_brackets_are_the_single_kid() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        "<< /Type /Pages /Kids 3 0 R /Count 1 /MediaBox [0 0 10 10] >>",
    );
    writer.object(3, "<< /Type /Pages /Kids 4 0 R /Count 1 /Rotate 180 >>");
    writer.object(4, "<< /Type /Page >>");
    indexed(&mut writer, &[1, 2, 3, 4], "/Size 5 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 1);
    let page = document.page(0).expect("the page");
    assert_eq!(corners(page.media_box()), Some([0.0, 0.0, 10.0, 10.0]));
    assert_eq!(page.rotation(), Rotation::Half);
    let said = codes(&document);
    assert!(!said.contains(&Code::PageTreeCycle) && !said.contains(&Code::PageTreeRebuilt));
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning (an
/// intermediate node written inline, holding a node of its own and a
/// page). Oracle: specification (ISO 32000-2 section 7.7.3.4: a page
/// inherits through every ancestor, an inline one too).
#[test]
fn a_page_under_an_inline_node_inherits_through_it() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        "<< /Type /Pages /Kids [3 0 R << /Type /Pages /Kids [4 0 R 5 0 R] /Rotate 90 >>] /Count 3 /MediaBox [0 0 100 200] >>",
    );
    writer.object(3, "<< /Type /Page >>");
    writer.object(4, "<< /Type /Pages /Kids [6 0 R] /CropBox [1 1 9 9] >>");
    writer.object(5, "<< /Type /Page >>");
    writer.object(6, "<< /Type /Page >>");
    indexed(&mut writer, &[1, 2, 3, 4, 5, 6], "/Size 7 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 3);
    let rotations: Vec<Rotation> = (0..3)
        .filter_map(|number| document.page(number))
        .map(|page| page.rotation())
        .collect();
    assert_eq!(
        rotations,
        [Rotation::None, Rotation::Quarter, Rotation::Quarter]
    );
    let deepest = document
        .page(1)
        .expect("the page under the inline node's node");
    assert_eq!(corners(deepest.crop_box()), Some([1.0, 1.0, 9.0, 9.0]));
    assert_eq!(corners(deepest.media_box()), Some([0.0, 0.0, 100.0, 200.0]));
}

/// Verifies: REQ-PDF-2, REQ-PDF-5. Technique: boundary value analysis
/// (a page scan whose list of pages the budget cuts, at every byte budget
/// 64 apart around what it holds, each read with a hash of its own).
/// Oracle: invariant (the objects are looked at in object order, so the
/// pages found before the budget cuts the list are the first ones,
/// whatever order the table's keyed hash gives).
#[test]
fn a_page_scan_cut_by_the_budget_finds_the_first_pages() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [] >>");
    for number in 3..203 {
        writer.object(number, "<< /Type /Page >>");
    }
    let numbers: Vec<u32> = (1..203).collect();
    indexed(&mut writer, &numbers, "/Size 203 /Root 1 0 R");
    let data = writer.finish();
    let whole = Budget::new(BudgetLimits::UNLIMITED);
    let read =
        Document::read(data.clone(), Context::new(whole.clone(), Limits::DEFAULT)).expect("a file");
    assert_eq!(read.page_count(), 200);
    let held = whole.drawn(Resource::Bytes);
    drop(read);
    let mut judged = 0;
    for bytes in (held.saturating_sub(16_384)..held + 16_384).step_by(64) {
        let budget = Budget::new(BudgetLimits {
            bytes,
            work: u64::MAX,
        });
        let Ok(document) = Document::read(data.clone(), Context::new(budget, Limits::DEFAULT))
        else {
            continue;
        };
        let count = document.page_count();
        let found: Option<Vec<u32>> = (0..count)
            .map(|number| {
                Some(
                    document
                        .page(number)?
                        .dictionary()
                        .object_identifier()?
                        .number,
                )
            })
            .collect();
        if let Some(found) = found.filter(|_| count > 0 && count < 200) {
            let expected: Vec<u32> = (3..).take(count).collect();
            assert_eq!(found, expected, "{bytes}");
            judged += 1;
        }
    }
    assert!(judged > 0);
}

/// A page in direct objects, and two object streams of a member each,
/// objects 30 and 31: strings of 4,000 and 4,001 bytes.
fn two_object_streams() -> Vec<u8> {
    let long = "a".repeat(4000);
    let first = format!("({long})");
    let second = format!("({long}b)");
    let mut writer = Writer::new("1.5");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, "<< /Type /Page /Parent 2 0 R >>");
    writer.object_stream(20, &[(30, first.as_str())]);
    writer.object_stream(21, &[(31, second.as_str())]);
    let mut entries = vec![
        (0, Place::Free),
        (1, Place::Written),
        (2, Place::Written),
        (3, Place::Written),
        (20, Place::Written),
        (21, Place::Written),
    ];
    entries.push((
        30,
        Place::Member {
            stream: 20,
            member: 0,
        },
    ));
    entries.push((
        31,
        Place::Member {
            stream: 21,
            member: 0,
        },
    ));
    let at = writer.cross_reference_stream(40, &entries, "/Size 41 /Root 1 0 R");
    writer.end(at);
    writer.finish()
}

/// Verifies: REQ-PDF-5, REQ-PDF-9. Technique: boundary value analysis
/// (the work left for a member's load, none for its object stream's).
/// Oracle: invariant (an object stream is an object loaded as any other,
/// a work unit; out of work, the member is not read and the refusal is
/// said of the stream).
#[test]
fn an_object_stream_s_load_spends_a_work_unit() {
    let (document, _) = opened_with_spare_work(&two_object_streams(), 1);
    let member = document
        .cross_reference()
        .get::<atomos_pdf_syntax::object::String<'_>>(
            atomos_pdf_syntax::object::ObjectIdentifier::new(30, 0),
        );
    assert!(member.is_none());
    assert!(
        document
            .context()
            .diagnostics()
            .kept()
            .iter()
            .any(|diagnostic| {
                diagnostic.code == Code::BudgetExhausted
                    && diagnostic.object
                        == Some(atomos_pdf_syntax::object::ObjectIdentifier::new(20, 0))
            })
    );
}

/// Verifies: REQ-PDF-5, REQ-PDF-16. Technique: state transition (two
/// object streams that do not fit the budget together, read in one
/// request, then in requests of their own). Oracle: specification of
/// decision 0254 (an object stream is an entry of the one store; while a
/// request's objects borrow it, its bytes stay held and the store does not
/// evict it, so the next stream that does not fit is refused and said;
/// after a release the least recently used is evicted rather than the next
/// decode refused; a stream the store still holds is not decoded again;
/// what the objects borrow is never more than the budget holds).
#[test]
fn object_streams_are_entries_of_the_store() {
    let data = two_object_streams();
    let whole = Budget::new(BudgetLimits::UNLIMITED);
    let read =
        Document::read(data.clone(), Context::new(whole.clone(), Limits::DEFAULT)).expect("a file");
    let held = whole.drawn(Resource::Bytes);
    drop(read);
    let budget = Budget::new(BudgetLimits {
        bytes: held + 6000,
        work: u64::MAX,
    });
    let mut document = Document::read(data, Context::new(budget.clone(), Limits::DEFAULT))
        .expect("a file within its bytes");
    let length = |document: &Document, number: u32| {
        document
            .cross_reference()
            .get::<atomos_pdf_syntax::object::String<'_>>(
                atomos_pdf_syntax::object::ObjectIdentifier::new(number, 0),
            )
            .map(|string| string.as_bytes().len())
    };
    let within = |document: &Document| {
        let drawn = budget.drawn(Resource::Bytes);
        assert!(drawn <= budget.limits().bytes);
        assert!(held + document.cross_reference().borrowed() <= drawn);
    };
    assert_eq!(length(&document, 30), Some(4000));
    assert_eq!(document.context().store().len(), 1);
    within(&document);
    assert_eq!(length(&document, 31), None, "the first still borrowed");
    assert!(codes(&document).contains(&Code::BudgetExhausted));
    assert_eq!(document.context().store().len(), 1);
    within(&document);
    document.release();
    assert_eq!(document.cross_reference().borrowed(), 0);
    assert_eq!(
        length(&document, 31),
        Some(4001),
        "the first evicted once let go"
    );
    assert_eq!(document.context().store().len(), 1);
    within(&document);
    document.release();
    let work = budget.drawn(Resource::Work);
    assert_eq!(length(&document, 31), Some(4001));
    assert_eq!(
        budget.drawn(Resource::Work),
        work + 1,
        "the member's load alone: the stream the store holds is not loaded again"
    );
    document.release();
    assert_eq!(length(&document, 30), Some(4000), "decoded again");
    assert_eq!(
        budget.drawn(Resource::Work),
        work + 4,
        "the member's load, the stream's and the walk of its dictionary"
    );
    within(&document);
    drop(document);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-5. Technique: state-transition (an object stream read
/// through the cross-reference data, then again through the repair a wrong
/// entry made, for a member the file's entry misplaces). Oracle: invariant (both tables borrow the one stream the
/// store handed out, its bytes held once: what the objects borrow counts it
/// once, and a release lets go of it in both).
#[test]
fn a_stream_both_tables_borrow_is_counted_once() {
    let mut writer = Writer::new("1.5");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, "<< /Type /Page /Parent 2 0 R >>");
    writer.object_stream(20, &[(30, "(member)"), (32, "(other)")]);
    let entries = [
        (0, Place::Free),
        (1, Place::Written),
        (2, Place::Written),
        (3, Place::Written),
        (20, Place::Written),
        (
            30,
            Place::Member {
                stream: 20,
                member: 0,
            },
        ),
        // No such member: reading it repairs the cross-reference data.
        (
            31,
            Place::Member {
                stream: 20,
                member: 2,
            },
        ),
        // The wrong index: the repaired table finds it in the same stream.
        (
            32,
            Place::Member {
                stream: 20,
                member: 0,
            },
        ),
    ];
    let at = writer.cross_reference_stream(40, &entries, "/Size 41 /Root 1 0 R");
    writer.end(at);
    let mut document = open(&writer.finish()).expect("a file");
    let member = |document: &Document, number: u32| {
        document
            .cross_reference()
            .get::<atomos_pdf_syntax::object::String<'_>>(
                atomos_pdf_syntax::object::ObjectIdentifier::new(number, 0),
            )
            .map(|string| string.as_bytes().to_vec())
    };
    assert_eq!(member(&document, 30).as_deref(), Some(&b"member"[..]));
    let borrowed = document.cross_reference().borrowed();
    assert!(borrowed > 0);
    assert!(!document.cross_reference().is_repaired());
    assert_eq!(member(&document, 31), None);
    assert!(codes(&document).contains(&Code::CrossReferenceRebuilt));
    assert_eq!(member(&document, 32).as_deref(), Some(&b"other"[..]));
    assert_eq!(member(&document, 30).as_deref(), Some(&b"member"[..]));
    assert_eq!(
        document.cross_reference().borrowed(),
        borrowed,
        "the one stream, once"
    );
    assert_eq!(document.context().store().len(), 1);
    document.release();
    assert_eq!(document.cross_reference().borrowed(), 0);
}

/// `data` opened with `spare` work units beyond what opening it spends.
fn opened_with_spare_work(data: &[u8], spare: u64) -> (Document, Budget) {
    let whole = Budget::new(BudgetLimits::UNLIMITED);
    drop(
        Document::read(data.to_vec(), Context::new(whole.clone(), Limits::DEFAULT))
            .expect("a file"),
    );
    let budget = Budget::new(BudgetLimits {
        bytes: u64::MAX,
        work: whole.drawn(Resource::Work) + spare,
    });
    let document = Document::read(data.to_vec(), Context::new(budget.clone(), Limits::DEFAULT))
        .expect("a file within its work");
    (document, budget)
}

/// Verifies: REQ-PDF-5, REQ-PDF-9. Technique: boundary value analysis (a
/// page reached by its place in a node written inline, past the work
/// left). Oracle: invariant (a work unit is spent for each kid stepped
/// over; out of work, the page is not read, the refusal is said, and a
/// page that needs less is still read).
#[test]
fn a_page_reached_by_its_place_spends_work_for_each_kid_before_it() {
    let kids: Vec<String> = (0..50).map(|index| format!("{} 0 R", index + 3)).collect();
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        &format!(
            "<< /Type /Pages /Kids [<< /Type /Pages /Kids [{}] >>] /Count 50 >>",
            kids.join(" ")
        ),
    );
    for index in 0..50 {
        writer.object(index + 3, "<< /Type /Page >>");
    }
    let numbers: Vec<u32> = (1..53).collect();
    indexed(&mut writer, &numbers, "/Size 53 /Root 1 0 R");
    let (document, budget) = opened_with_spare_work(&writer.finish(), 30);
    assert_eq!(document.page_count(), 50);
    assert!(document.page(49).is_none());
    assert!(codes(&document).contains(&Code::BudgetExhausted));
    assert!(document.page(0).is_some());
    assert!(budget.drawn(Resource::Work) <= budget.limits().work);
}

/// Verifies: REQ-PDF-5, REQ-PDF-9. Technique: boundary value analysis (a
/// large inherited dictionary read again for page after page, past the
/// work left). Oracle: invariant (a work unit is spent for each kilobyte
/// of a dictionary indexed, so the pages stop being read before the work
/// runs over; the refusal is said).
#[test]
fn a_large_dictionary_read_again_spends_work_for_its_size() {
    let fonts: Vec<String> = (0..1000).map(|index| format!("/F{index} 1 0 R")).collect();
    let kids: Vec<String> = (0..20).map(|index| format!("{} 0 R", index + 3)).collect();
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        &format!(
            "<< /Type /Pages /Kids [{}] /Count 20 /Resources << /Font << {} >> >> >>",
            kids.join(" "),
            fonts.join(" ")
        ),
    );
    for index in 0..20 {
        writer.object(index + 3, "<< /Type /Page >>");
    }
    let numbers: Vec<u32> = (1..23).collect();
    indexed(&mut writer, &numbers, "/Size 23 /Root 1 0 R");
    let (document, budget) = opened_with_spare_work(&writer.finish(), 100);
    let read = (0..20)
        .take_while(|number| {
            document
                .page(*number)
                .is_some_and(|page| page.resources().contains_key("Font"))
        })
        .count();
    assert!(read < 20, "{read}");
    assert!(codes(&document).contains(&Code::BudgetExhausted));
    assert!(budget.drawn(Resource::Work) <= budget.limits().work);
}

/// Verifies: REQ-PDF-5. Technique: error guessing (a dictionary read once
/// the rest of the budget is taken). Oracle: specification of REQ-PDF-5
/// (the index of a dictionary's entries is held from the budget; refused,
/// the dictionary is not read and the refusal said; given room again, it
/// is).
#[test]
fn a_dictionary_read_without_room_for_its_index_is_refused() {
    let entries: Vec<String> = (0..40).map(|index| format!("/K{index} {index}")).collect();
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, &format!("<< /Type /Page {} >>", entries.join(" ")));
    indexed(&mut writer, &[1, 2, 3], "/Size 4 /Root 1 0 R");
    let budget = Budget::new(BudgetLimits {
        bytes: 1 << 20,
        work: u64::MAX,
    });
    let document = Document::read(
        writer.finish(),
        Context::new(budget.clone(), Limits::DEFAULT),
    )
    .expect("a file");
    assert!(!codes(&document).contains(&Code::BudgetExhausted));
    let rest = budget
        .reserve(budget.available(Resource::Bytes))
        .expect("the rest of the budget");
    assert!(document.page(0).is_none());
    assert!(codes(&document).contains(&Code::BudgetExhausted));
    drop(rest);
    assert!(
        document
            .page(0)
            .is_some_and(|page| page.dictionary().contains_key("K39"))
    );
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (the work
/// that reads the structure but not the whole tree). Oracle: invariant
/// (the walk stops where the work ends, says so, and keeps the pages it
/// reached).
#[test]
fn a_page_tree_walk_out_of_work_keeps_the_pages_it_reached() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    let kids: Vec<String> = (3..23).map(|number| format!("{number} 0 R")).collect();
    writer.object(2, &format!("<< /Type /Pages /Kids [{}] >>", kids.join(" ")));
    for number in 3..23 {
        writer.object(number, "<< /Type /Page >>");
    }
    let numbers: Vec<u32> = (1..23).collect();
    indexed(&mut writer, &numbers, "/Size 23 /Root 1 0 R");
    let data = writer.finish();
    let cut = (1..200)
        .find_map(|work| {
            let budget = Budget::new(BudgetLimits {
                bytes: u64::MAX,
                work,
            });
            let document =
                Document::read(data.clone(), Context::new(budget, Limits::DEFAULT)).ok()?;
            (document.page_count() > 0 && document.page_count() < 20).then_some(document)
        })
        .expect("a work limit that ends inside the tree");
    assert!(codes(&cut).contains(&Code::BudgetExhausted));
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning. Oracle: the
/// repair's rule (a chain whose trailer names no root is no chain: the
/// file is repaired).
#[test]
fn a_chain_whose_trailer_names_no_root_is_repaired() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n");
    indexed(&mut writer, &[1, 2, 3], "/Size 4");
    let document = open(&writer.finish()).expect("a file repaired");
    assert!(document.cross_reference().is_repaired());
    assert_eq!(document.page_count(), 1);
}

/// Verifies: REQ-PDF-6. Technique: state transition (stale before the
/// repair's scan). Oracle: invariant (a stale request stops the scan and
/// the reading is refused as stopped).
#[test]
fn a_stale_request_stops_the_repairs_scan() {
    let cancellation = Cancellation::new();
    let budget = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    let _ = cancellation.advance();
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    assert!(matches!(
        Document::read(writer.finish(), Context::new(budget, Limits::DEFAULT)),
        Err(Error::Stopped(_))
    ));
}

/// Forty pages, the catalogue and the page tree as members of object
/// streams 5 and 6; `indexed` adds a cross-reference stream naming them,
/// and leaves the file to the repair otherwise; without `tree` the tree's
/// `/Kids` are empty, and the pages are found by their objects.
fn forty_pages_in_streams(indexed: bool, tree: bool) -> Vec<u8> {
    let mut writer = Writer::new("1.5");
    let kids: Vec<String> = (10..50)
        .filter(|_| tree)
        .map(|number| format!("{number} 0 R"))
        .collect();
    let pages = format!("<< /Type /Pages /Kids [{}] /Count 40 >>", kids.join(" "));
    writer.object_stream(
        6,
        &[
            (1, "<< /Type /Catalog /Pages 2 0 R >>"),
            (2, pages.as_str()),
        ],
    );
    let page = "<< /Type /Page /Parent 2 0 R >>";
    let members: Vec<(u32, &str)> = (10..50).map(|number| (number, page)).collect();
    writer.object_stream(5, &members);
    if indexed {
        let mut entries = vec![(0, Place::Free), (5, Place::Written), (6, Place::Written)];
        entries.push((
            1,
            Place::Member {
                stream: 6,
                member: 0,
            },
        ));
        entries.push((
            2,
            Place::Member {
                stream: 6,
                member: 1,
            },
        ));
        entries.extend((10..50).map(|number| {
            (
                number,
                Place::Member {
                    stream: 5,
                    member: number - 10,
                },
            )
        }));
        let at = writer.cross_reference_stream(7, &entries, "/Size 50 /Root 1 0 R");
        writer.end(at);
    } else {
        writer.raw(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    }
    writer.finish()
}

/// Opens `data` under byte budgets from nothing to past what it draws
/// at its peak (what it holds once open, and the room of its page walk
/// besides), eight bytes apart, and holds each to REQ-PDF-5.
fn opened_under_every_budget(data: &[u8]) {
    let whole = Budget::new(BudgetLimits::UNLIMITED);
    let document = Document::read(data.to_vec(), Context::new(whole.clone(), Limits::DEFAULT))
        .expect("the file opens");
    assert!(!codes(&document).contains(&Code::BudgetExhausted));
    let pages = document.page_count();
    let drawn = whole.drawn(Resource::Bytes);
    assert_eq!(pages, 40);
    for bytes in (0..drawn + 4096).step_by(8) {
        let budget = Budget::new(BudgetLimits {
            bytes,
            work: u64::MAX,
        });
        match Document::read(data.to_vec(), Context::new(budget.clone(), Limits::DEFAULT)) {
            Ok(document) => {
                assert!(budget.drawn(Resource::Bytes) <= bytes, "{bytes}");
                if codes(&document).contains(&Code::BudgetExhausted) {
                    assert!(document.page_count() <= pages, "{bytes}");
                } else {
                    assert_eq!(document.page_count(), pages, "{bytes}");
                }
            }
            Err(error) => assert!(
                matches!(error, Error::Stopped(Stop::Exhausted(_))),
                "{bytes}"
            ),
        }
        assert_eq!(budget.drawn(Resource::Bytes), 0, "{bytes}");
    }
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (every byte
/// budget, eight apart, up to past what a document of a cross-reference
/// stream, object streams and forty pages draws: its sections, its
/// table, its object streams' data and its page index). Oracle:
/// specification of REQ-PDF-5 (nothing is drawn past the budget; a
/// refusal is said and what was read stands, or the document is refused
/// by the budget; every byte is given back).
#[test]
fn a_document_read_under_any_smaller_budget_holds_to_it() {
    opened_under_every_budget(&forty_pages_in_streams(true, true));
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (every byte
/// budget, eight apart, up to past what the repair of the same document
/// draws: its scan, its table and the members it merges). Oracle:
/// specification of REQ-PDF-5, as above.
#[test]
fn a_repair_under_any_smaller_budget_holds_to_it() {
    opened_under_every_budget(&forty_pages_in_streams(false, true));
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (every byte
/// budget, eight apart, up to past what the same document draws when its
/// tree is empty and its pages are found by their objects). Oracle:
/// specification of REQ-PDF-5, as above.
#[test]
fn a_page_scan_under_any_smaller_budget_holds_to_it() {
    opened_under_every_budget(&forty_pages_in_streams(true, false));
}

/// Verifies: REQ-PDF-9. Technique: stress testing (a flat page tree of
/// 20,000 pages, each resolved in turn). Oracle: the index's linear bound
/// (a page is resolved by its own identifier and what its parent passes
/// on, never by walking `/Kids` or reading an ancestor: every page is
/// reached, each inheriting the root's box and inline resources, well
/// under the half minute of `Timeout::Answer`, in the reading thread's own
/// time, that a walk of `/Kids` per page would take many times over).
#[test]
fn every_page_of_a_wide_tree_is_resolved_in_linear_time() {
    let count: u32 = 20_000;
    let mut writer = Writer::new("1.7");
    let kids: Vec<String> = (0..count)
        .map(|index| format!("{} 0 R", index + 3))
        .collect();
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(
        2,
        &format!(
            "<< /Type /Pages /Kids [{}] /Count {count} /MediaBox [0 0 100 200] /Resources << /Font << >> >> >>",
            kids.join(" ")
        ),
    );
    for index in 0..count {
        writer.object(index + 3, "<< /Type /Page /Parent 2 0 R >>");
    }
    let numbers: Vec<u32> = (1..count + 3).collect();
    indexed(
        &mut writer,
        &numbers,
        &format!("/Size {} /Root 1 0 R", count + 3),
    );
    let document = open(&writer.finish()).expect("a wide tree");
    assert_eq!(document.page_count(), 20_000);
    // Counted in the reading thread's own time, which the reading fills
    // and a loaded machine's run queue does not (§5d rule 45).
    let ((), took) = atomos_testkit::own_time::own_time(|| {
        for number in 0..document.page_count() {
            let page = document.page(number).expect("each page");
            assert_eq!(corners(page.media_box()), Some([0.0, 0.0, 100.0, 200.0]));
            assert!(page.resources().contains_key("Font"));
        }
    });
    assert!(took < Timeout::Answer.duration(), "{took:?}");
}

/// Verifies: REQ-PDF-4. Technique: state transition (a tree of nodes
/// written in place, which have no identifier, whose `/Kids` arrays
/// refer to each other and to themselves; a page in each array). Oracle:
/// specification of REQ-PDF-4 (a `/Kids` chain that revisits an array is
/// stopped and said; ISO 32000-2 section 7.7.3.2 makes the tree a tree):
/// each array is walked once, its two pages are found, and the revisits
/// are said.
#[test]
fn inline_nodes_whose_kids_return_to_each_other_are_walked_once() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids 4 0 R >>");
    writer.object(4, "[<< /Type /Page >> << /Type /Pages /Kids 5 0 R >>]");
    writer.object(
        5,
        "[<< /Type /Pages /Kids 4 0 R >> << /Type /Pages /Kids 5 0 R >> << /Type /Page >>]",
    );
    indexed(&mut writer, &[1, 2, 4, 5], "/Size 6 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 2);
    assert!(document.page(0).is_some());
    assert!(document.page(1).is_some());
    let kept = codes(&document);
    assert!(kept.contains(&Code::PageTreeCycle));
    assert!(!kept.contains(&Code::PageTreeRebuilt));
}

/// Verifies: REQ-PDF-4, REQ-PDF-9. Technique: boundary (40 levels of two
/// nodes written in place that share one `/Kids` array, 2 to the 40th
/// paths to the one page were each walked). Oracle: specification of
/// REQ-PDF-4 (a `/Kids` array is walked once; every later sharer is a
/// revisit, stopped and said): the one page is found once, and each of
/// the 40 shared arrays is said once.
#[test]
fn inline_nodes_that_share_their_kids_are_walked_once() {
    let mut writer = Writer::new("1.7");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids 4 0 R >>");
    for number in 4..44 {
        let node = format!("<< /Type /Pages /Kids {} 0 R >>", number + 1);
        writer.object(number, &format!("[{node} {node}]"));
    }
    writer.object(44, "[<< /Type /Page >>]");
    let numbers: Vec<u32> = [1, 2].into_iter().chain(4..=44).collect();
    indexed(&mut writer, &numbers, "/Size 45 /Root 1 0 R");
    let document = open(&writer.finish()).expect("a file");
    assert_eq!(document.page_count(), 1);
    assert!(document.page(0).is_some());
    let revisits = document
        .context()
        .diagnostics()
        .kept()
        .iter()
        .filter(|diagnostic| diagnostic.code == Code::PageTreeCycle)
        .count();
    assert_eq!(revisits, 40);
}
