// SPDX-License-Identifier: Apache-2.0

//! Page operations: pages rotated, reordered, deleted and inserted in a
//! draft, extracted and merged into new documents -- links, bookmarks,
//! forms and page labels kept right, and the loss of a signature said
//! before anything is saved.

mod common;

use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::page::Rotation;
use atomos_pdf_write::clean::Uncopied;
use atomos_pdf_write::draft::{Draft, Notice};
use atomos_pdf_write::model::Rule;
use atomos_pdf_write::object::{
    self, Dictionary, Indirect, Name, Object, Reference, read_indirect,
};
use atomos_pdf_write::pages::{self, Loses, Part, Source, Unperformed};
use proptest::prelude::{Just, Strategy, prop_assert_eq, proptest};

use common::files::{REOPEN, Section, edited, file, file_trailed, open};

/// The body of a stream object of `data`, its dictionary holding
/// `entries` besides its length.
fn stream_body(entries: &str, data: &str) -> String {
    format!(
        "<< /Length {} {entries} >>\nstream\n{data}\nendstream",
        data.len()
    )
}

/// A file of `objects`, numbered from 1, with a table.
fn written(objects: &[String]) -> Vec<u8> {
    let bodies: Vec<&str> = objects.iter().map(String::as_str).collect();
    file(&bodies, Section::Table)
}

/// A book of four pages, each marked by the width of its media box (101,
/// 102, 103, 104), in a tree of two levels whose root gives `/Rotate 90`
/// and the font resources, its node the first page's media box: links,
/// a link through a named destination and one through an action of its
/// own object, an outline of three bookmarks, labels i, ii, A-1, A-2, a
/// form of a text field (widgets on pages 0 and 1) and a signature field
/// (on page 2), signed where `signed`, a structure tree, an article thread
/// of a bead on each of pages 1, 2 and 3, and an open action to page 1.
fn book(signed: bool) -> Vec<u8> {
    let signature = if signed { " /V 21 0 R" } else { "" };
    written(&[
        "<< /Type /Catalog /Pages 2 0 R /Outlines 12 0 R /PageLabels << /Nums [0 << /S /r >> 2 << /S /D /P (A-) >>] >> /AcroForm << /Fields [16 0 R 17 0 R] /CO [16 0 R] /DR << /Font << /Helv 20 0 R >> /ProcSet [/PDF] >> /DA (/Helv 0 Tf 0 g) /NeedAppearances false >> /Names << /Dests << /Names [(chapter) [6 0 R /Fit] (end) [8 0 R /Fit]] >> >> /OpenAction [6 0 R /Fit] /StructTreeRoot 22 0 R /Threads [26 0 R] >>".into(),
        "<< /Type /Pages /Kids [3 0 R 8 0 R] /Count 4 /Resources << /Font << /F1 20 0 R >> >> /Rotate 90 >>".into(),
        "<< /Type /Pages /Parent 2 0 R /Kids [4 0 R 6 0 R 7 0 R] /Count 3 /MediaBox [0 0 101 800] >>".into(),
        "<< /Type /Page /Parent 3 0 R /Contents 5 0 R /Annots [9 0 R 10 0 R 24 0 R 29 0 R] >>".into(),
        stream_body("/Ref 6 0 R", "0 g"),
        "<< /Type /Page /Parent 3 0 R /MediaBox [0 0 102 800] /Contents 11 0 R /Annots [18 0 R] /StructParents 0 /B [27 0 R] >>".into(),
        "<< /Type /Page /Parent 3 0 R /MediaBox [0 0 103 800] /Rotate 0 /Annots [17 0 R] /B [28 0 R] >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 104 800] /Annots [19 0 R] /B [30 0 R] >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /Dest [6 0 R /Fit] >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /GoTo /D (end) >> >>".into(),
        stream_body("", "1 g"),
        "<< /Type /Outlines /First 13 0 R /Last 14 0 R /Count 3 >>".into(),
        "<< /Title (One) /Parent 12 0 R /Next 14 0 R /Dest [6 0 R /XYZ 0 800 0] /First 15 0 R /Last 15 0 R /Count 1 >>".into(),
        "<< /Title (Two) /Parent 12 0 R /Prev 13 0 R /Dest (end) >>".into(),
        "<< /Title (One.a) /Parent 13 0 R /A << /S /GoTo /D [7 0 R /Fit] >> >>".into(),
        "<< /FT /Tx /T (name) /Kids [18 0 R 29 0 R] >>".into(),
        format!("<< /FT /Sig /T (sign) /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /P 7 0 R{signature} >>"),
        "<< /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /Parent 16 0 R /P 6 0 R >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /Dest [4 0 R /Fit] /AA << /E << /S /Named /N /FirstPage /Next [<< /S /GoTo /D [6 0 R /Fit] >>] >> >> >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
        "<< /Type /Sig /Filter /Adobe.PPKLite /Contents <00> /ByteRange [0 0 0 0] >>".into(),
        "<< /Type /StructTreeRoot /K [23 0 R 32 0 R] >>".into(),
        "<< /Type /StructElem /S /P /P 22 0 R /Pg 6 0 R /K [<< /Type /MCR /Pg 6 0 R /MCID 0 >> 1 << /Type /OBJR /Pg 4 0 R /Obj 9 0 R >> 31 0 R] >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A 25 0 R >>".into(),
        "<< /S /GoTo /D [6 0 R /Fit] >>".into(),
        "<< /Type /Thread /F 27 0 R >>".into(),
        "<< /Type /Bead /T 26 0 R /N 28 0 R /V 30 0 R /P 6 0 R /R [0 0 1 1] >>".into(),
        "<< /Type /Bead /N 30 0 R /V 27 0 R /P 7 0 R /R [0 0 1 1] >>".into(),
        "<< /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /Parent 16 0 R /P 4 0 R >>".into(),
        "<< /Type /Bead /N 27 0 R /V 28 0 R /P 8 0 R /R [0 0 1 1] >>".into(),
        "<< /Type /OBJR /Pg 4 0 R /Obj 10 0 R >>".into(),
        "<< /Type /StructElem /S /Span /P 22 0 R /Pg 6 0 R /K 2 >>".into(),
    ])
}

/// A document of one page (width 201) with a form of a text field named
/// as the book's and a button without a name, each its own widget, its
/// own font for `/Helv` and one for `/ZaDb`, a `/ProcSet`, and
/// `/NeedAppearances`.
fn form_document() -> Vec<u8> {
    written(&[
        "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R 7 0 R] /DR << /Font << /Helv 5 0 R /ZaDb 6 0 R >> /ProcSet [/PDF] >> /DA (/Helv 12 Tf 0 g) /NeedAppearances true >> >>".into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 201 800] /Annots [4 0 R 7 0 R] >>".into(),
        "<< /FT /Tx /T (name) /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /P 3 0 R >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /ZapfDingbats >>".into(),
        "<< /FT /Btn /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /P 3 0 R >>".into(),
    ])
}

/// A document of two pages (widths 301, inherited, and 302) without
/// labels, with a form of a text field named as the book's and one whose
/// name is no string, its resources an object of their own.
fn two_pages() -> Vec<u8> {
    written(&[
        "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R 8 0 R] /DR 6 0 R >> >>".into(),
        "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 301 800] >>".into(),
        "<< /Type /Page /Parent 2 0 R >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 302 800] /Annots [5 0 R] >>".into(),
        "<< /FT /Tx /T (name) /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /P 4 0 R >>".into(),
        "<< /Font << /Helv 7 0 R >> >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".into(),
        "<< /FT /Tx /T 5 >>".into(),
    ])
}

/// A document of one page (width 100) below a chain of nodes, objects 2
/// to `last`, the root 2 at level 0 and each node's one kid the next.
fn nested(last: u32) -> Vec<u8> {
    let mut objects = vec!["<< /Type /Catalog /Pages 2 0 R >>".to_owned()];
    for node in 2..=last {
        objects.push(format!(
            "<< /Type /Pages /Kids [{} 0 R] /Count 1 >>",
            node + 1
        ));
    }
    objects.push("<< /Type /Page /MediaBox [0 0 100 800] >>".to_owned());
    written(&objects)
}

/// A document of `widths.len()` pages in one node, each as wide as its
/// width says.
fn of_widths(widths: &[usize]) -> Vec<u8> {
    let kids: Vec<String> = (0..widths.len())
        .map(|index| format!("{} 0 R", index + 3))
        .collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            widths.len()
        ),
    ];
    objects.extend(
        widths
            .iter()
            .map(|width| format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} 800] >>")),
    );
    written(&objects)
}

/// The width of each page of `document`, in order: the mark of each.
fn widths(document: &Document) -> Vec<f64> {
    (0..document.page_count())
        .map(|index| {
            document
                .page(index)
                .and_then(|page| page.media_box())
                .map_or(0.0, |media| media.x1)
        })
        .collect()
}

/// The rotation of each page of `document`, in order.
fn rotations(document: &Document) -> Vec<Rotation> {
    (0..document.page_count())
        .filter_map(|index| document.page(index).map(|page| page.rotation()))
        .collect()
}

/// The page at `index` of `document`, by its object.
fn nth_page(document: &Document, index: usize) -> Reference {
    let identifier = document
        .page(index)
        .and_then(|page| page.dictionary().object_identifier())
        .expect("a page of its own object");
    Reference {
        number: identifier.number,
        generation: u16::try_from(identifier.generation).expect("a generation"),
    }
}

/// The catalogue of `document`.
fn root_of(document: &Document) -> Reference {
    let identifier = document.cross_reference().catalogue();
    Reference::new(identifier.number)
}

/// The dictionary object `reference` of `document` is, or its stream's.
fn entries(document: &Document, reference: Reference) -> Dictionary {
    match read_indirect(document.cross_reference(), reference).expect("an object") {
        Indirect::Object(Object::Dictionary(entries)) => entries,
        Indirect::Stream(stream) => stream.dictionary().clone(),
        Indirect::Object(other) => panic!("a dictionary, not {other:?}"),
    }
}

/// Whether `document` holds object `number`.
fn holds(document: &Document, number: u32) -> bool {
    read_indirect(document.cross_reference(), Reference::new(number)).is_ok()
}

/// The value at `key`, a reference to a direct object followed once;
/// null where there is none.
fn at(document: &Document, entries: &Dictionary, key: &str) -> Object {
    match entries.get(key.as_bytes()) {
        Some(Object::Reference(reference)) => {
            match read_indirect(document.cross_reference(), *reference) {
                Ok(Indirect::Object(object)) => object,
                _ => Object::Null,
            }
        }
        Some(value) => value.clone(),
        None => Object::Null,
    }
}

/// The dictionary at `key`.
fn inline(document: &Document, entries: &Dictionary, key: &str) -> Dictionary {
    match at(document, entries, key) {
        Object::Dictionary(inline) => inline,
        other => panic!("a dictionary at {key}, not {other:?}"),
    }
}

/// The reference at `key`.
fn referred(entries: &Dictionary, key: &str) -> Reference {
    entries
        .reference(key.as_bytes())
        .unwrap_or_else(|| panic!("a reference at {key} of {entries:?}"))
}

/// The references of the array at `key`.
fn listed(document: &Document, entries: &Dictionary, key: &str) -> Vec<Reference> {
    match at(document, entries, key) {
        Object::Array(items) => items
            .into_iter()
            .map(|item| match item {
                Object::Reference(reference) => reference,
                other => panic!("a reference, not {other:?}"),
            })
            .collect(),
        other => panic!("an array at {key}, not {other:?}"),
    }
}

/// The text string `text`.
fn text(text: &str) -> Object {
    Object::String(object::String::new(text.as_bytes()))
}

/// The explicit destination of `page` fitted to the window.
fn fit(page: Reference) -> Object {
    Object::Array(vec![Object::Reference(page), Object::from("Fit")])
}

/// A run of page labels: its first page's index, its style, its prefix
/// and its first number where it is not 1.
type Run<'a> = (i64, Option<&'a str>, Option<&'a str>, Option<i64>);

/// A `/PageLabels` number tree of `runs`.
fn label_tree(runs: &[Run<'_>]) -> Object {
    let mut nums = Vec::new();
    for (start, style, prefix, first) in runs {
        let mut range = Dictionary::new();
        if let Some(style) = style {
            range.set("S", Object::Name(Name::from(*style)));
        }
        if let Some(prefix) = prefix {
            range.set("P", text(prefix));
        }
        if let Some(first) = first {
            range.set("St", *first);
        }
        nums.push(Object::Integer(*start));
        nums.push(Object::Dictionary(range));
    }
    Object::Dictionary(Dictionary::new().with("Nums", nums))
}

/// The draft `draft` saved, and read back.
fn saved(draft: &mut Draft) -> (Document, Vec<Notice>) {
    let prepared = draft.prepare(&REOPEN).expect("a save");
    (open(prepared.bytes()), prepared.notices().to_vec())
}

/// Verifies: REQ-PDF-236. Technique: example over a tree of two levels.
/// Oracle: section 7.7.3.3's `/Rotate`, inherited from the root (90) or
/// the page's own (0, and 45, which is no multiple of 90 and read as 0),
/// turned by hand.
#[test]
fn a_rotation_turns_the_page_s_own_or_inherited_rotate_by_quarter_turns() {
    let mut draft = Draft::new(open(&book(false)));
    pages::rotate(&mut draft, &[0, 2], 1).expect("turned");
    pages::rotate(&mut draft, &[3], -1).expect("turned");
    let (saved, _) = saved(&mut draft);
    assert_eq!(
        rotations(&saved),
        vec![
            Rotation::Half,
            Rotation::Quarter,
            Rotation::Quarter,
            Rotation::None
        ]
    );
    let mut hostile = Draft::new(open(&of_widths(&[100])));
    let page = Reference::new(3);
    let tilted = entries(hostile.original(), page).with("Rotate", 45_i64);
    edited(&mut hostile).write(page, tilted);
    pages::rotate(&mut hostile, &[0], 5).expect("turned");
    assert_eq!(
        rotations(&saved_document(&mut hostile)),
        vec![Rotation::Quarter]
    );
}

/// The draft saved and read back, its notices left.
fn saved_document(draft: &mut Draft) -> Document {
    saved(draft).0
}

/// Verifies: REQ-PDF-236. Technique: example over a tree of two levels
/// with inherited attributes. Oracle: the pages' marks in the order given;
/// the attributes each page inherited (section 7.7.3.4) as the fixture
/// gives them; the labels of section 12.4.2 worked by hand: the pages
/// labelled A-2, i, A-1, ii are ranges at 0 (D, A-, from 2), 1 (r), 2
/// (D, A-), 3 (r, from 2).
#[test]
fn a_reorder_puts_the_pages_in_order_on_a_flat_tree_each_keeping_its_label() {
    let mut draft = Draft::new(open(&book(false)));
    pages::reorder(&mut draft, &[3, 0, 2, 1]).expect("reordered");
    let (saved, _) = saved(&mut draft);
    assert_eq!(widths(&saved), vec![104.0, 101.0, 103.0, 102.0]);
    assert_eq!(
        rotations(&saved),
        vec![
            Rotation::Quarter,
            Rotation::Quarter,
            Rotation::None,
            Rotation::Quarter
        ]
    );
    let root = entries(&saved, Reference::new(2));
    assert_eq!(
        listed(&saved, &root, "Kids"),
        [8, 4, 7, 6].map(Reference::new).to_vec()
    );
    assert_eq!(
        (at(&saved, &root, "Count"), root.get(b"Rotate")),
        (Object::Integer(4), None)
    );
    for index in 0..4 {
        let page = entries(&saved, nth_page(&saved, index));
        assert_eq!(referred(&page, "Parent"), Reference::new(2));
        assert!(page.get(b"MediaBox").is_some() && page.get(b"Rotate").is_some());
        let resources = inline(&saved, &page, "Resources");
        assert_eq!(
            inline(&saved, &resources, "Font").reference(b"F1"),
            Some(Reference::new(20))
        );
    }
    assert!(!holds(&saved, 3), "the node below the root is deleted");
    let catalogue = entries(&saved, root_of(&saved));
    assert_eq!(
        at(&saved, &catalogue, "PageLabels"),
        label_tree(&[
            (0, Some("D"), Some("A-"), Some(2)),
            (1, Some("r"), None, None),
            (2, Some("D"), Some("A-"), None),
            (3, Some("r"), None, Some(2)),
        ])
    );
    let link = entries(&saved, Reference::new(9));
    assert_eq!(at(&saved, &link, "Dest"), fit(nth_page(&saved, 3)));
    let bookmark = entries(&saved, Reference::new(13));
    assert_eq!(
        at(&saved, &bookmark, "Dest"),
        Object::Array(vec![
            Object::Reference(nth_page(&saved, 3)),
            Object::from("XYZ"),
            Object::Integer(0),
            Object::Integer(800),
            Object::Integer(0),
        ])
    );
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: an order that
/// names a page twice, one that does not exist, or fewer pages than the
/// document has, as the error says, the draft unchanged.
#[test]
fn an_order_that_is_no_permutation_is_refused() {
    let mut draft = Draft::new(open(&book(false)));
    assert!(matches!(
        pages::reorder(&mut draft, &[0, 0, 1, 2]),
        Err(Unperformed::Repeated(0))
    ));
    assert!(matches!(
        pages::reorder(&mut draft, &[0, 1, 2, 4]),
        Err(Unperformed::NoPage(4))
    ));
    assert!(matches!(
        pages::reorder(&mut draft, &[0, 1]),
        Err(Unperformed::Unpermuted)
    ));
    assert!(matches!(
        pages::delete(&mut draft, &[0, 1, 2, 3]),
        Err(Unperformed::Pageless)
    ));
    assert!(matches!(
        pages::insert(&mut draft, 5, Source::Document(&open(&two_pages())), &[0]),
        Err(Unperformed::NoPage(5))
    ));
    assert!(!draft.is_changed());
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: the fixture's
/// objects that only the deleted page reached, and the references to it
/// the fixture placed in each kind of live object, an array's item taken
/// out; section 14.7.5's marked content of a structure element on the
/// deleted page, by its identifier or a reference, gone with it; the
/// labels i, A-1, A-2 worked by hand as ranges at 0 (r) and 1 (D, A-).
#[test]
fn a_deleted_page_takes_what_only_it_reached_and_every_reference_to_it() {
    let mut draft = Draft::new(open(&book(false)));
    let loses = pages::delete(&mut draft, &[1]).expect("deleted");
    let (saved, notices) = saved(&mut draft);
    assert_eq!(
        (loses, notices),
        (Vec::new(), vec![Notice::EarlierRevisionsKeep])
    );
    assert_eq!(widths(&saved), vec![101.0, 103.0, 104.0]);
    for gone in [6, 11, 18, 25, 3, 27] {
        assert!(!holds(&saved, gone), "object {gone} is deleted");
    }
    for kept in [5, 20, 23, 9, 10, 24, 16] {
        assert!(holds(&saved, kept), "object {kept} stays");
    }
    let catalogue = entries(&saved, root_of(&saved));
    assert_eq!(catalogue.get(b"OpenAction"), None);
    let form = inline(&saved, &catalogue, "AcroForm");
    assert_eq!(
        listed(&saved, &form, "Fields"),
        [16, 17].map(Reference::new).to_vec()
    );
    assert_eq!(listed(&saved, &form, "CO"), vec![Reference::new(16)]);
    assert_eq!(
        listed(&saved, &entries(&saved, Reference::new(16)), "Kids"),
        vec![Reference::new(29)]
    );
    let names = inline(&saved, &inline(&saved, &catalogue, "Names"), "Dests");
    assert_eq!(
        at(&saved, &names, "Names"),
        Object::Array(vec![text("end"), fit(Reference::new(8))])
    );
    assert_eq!(
        at(&saved, &catalogue, "PageLabels"),
        label_tree(&[(0, Some("r"), None, None), (1, Some("D"), Some("A-"), None)])
    );
    assert_eq!(entries(&saved, Reference::new(9)).get(b"Dest"), None);
    assert_eq!(entries(&saved, Reference::new(24)).get(b"A"), None);
    assert!(entries(&saved, Reference::new(10)).get(b"A").is_some());
    assert_eq!(entries(&saved, Reference::new(13)).get(b"Dest"), None);
    assert!(entries(&saved, Reference::new(15)).get(b"A").is_some());
    assert_eq!(entries(&saved, Reference::new(5)).get(b"Ref"), None);
    let ring = |bead: u32| {
        let bead = entries(&saved, Reference::new(bead));
        ["N", "V", "T"].map(|key| {
            bead.reference(key.as_bytes())
                .map(|reference| reference.number)
        })
    };
    assert_eq!(
        (ring(28), ring(30)),
        ([Some(30), Some(30), Some(26)], [Some(28), Some(28), None])
    );
    assert_eq!(
        entries(&saved, Reference::new(26)).reference(b"F"),
        Some(Reference::new(28))
    );
    let element = entries(&saved, Reference::new(23));
    assert_eq!(
        (element.get(b"Pg"), element.get(b"K")),
        (
            None,
            Some(&Object::Array(vec![
                Object::Dictionary(
                    Dictionary::new()
                        .with("Type", "OBJR")
                        .with("Pg", Reference::new(4))
                        .with("Obj", Reference::new(9))
                ),
                Object::Reference(Reference::new(31)),
            ]))
        )
    );
    let span = entries(&saved, Reference::new(32));
    assert_eq!((span.get(b"Pg"), span.get(b"K")), (None, None));
    let follow = inline(
        &saved,
        &inline(&saved, &entries(&saved, Reference::new(19)), "AA"),
        "E",
    );
    assert_eq!(at(&saved, &follow, "Next"), Object::Array(Vec::new()));
}

/// Verifies: REQ-PDF-236. Technique: example, the save judged by the
/// model. Oracle: section 14.7.5, whose object reference requires the
/// object it refers to: the references to the deleted page's two links,
/// one inline and one an object of its own, leave the element's `/K`
/// whole, the marked content on a page that stays kept.
#[test]
fn an_object_reference_to_a_deleted_annotation_leaves_the_structure_tree_whole() {
    let mut draft = Draft::new(open(&book(false)));
    pages::delete(&mut draft, &[0]).expect("deleted");
    let saved = saved_document(&mut draft);
    for gone in [4, 9, 10, 31] {
        assert!(!holds(&saved, gone), "object {gone} is deleted");
    }
    let element = entries(&saved, Reference::new(23));
    assert_eq!(
        (element.reference(b"Pg"), element.get(b"K")),
        (
            Some(Reference::new(6)),
            Some(&Object::Array(vec![
                Object::Dictionary(
                    Dictionary::new()
                        .with("Type", "MCR")
                        .with("Pg", Reference::new(6))
                        .with("MCID", 0_i64)
                ),
                Object::Integer(1),
            ]))
        )
    );
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: the named
/// destination `end` the fixture points at the last page, through a link's
/// go-to action and a bookmark.
#[test]
fn a_named_destination_to_a_deleted_page_goes_with_whatever_leads_through_it() {
    let mut draft = Draft::new(open(&book(false)));
    pages::delete(&mut draft, &[3]).expect("deleted");
    let saved = saved_document(&mut draft);
    let catalogue = entries(&saved, root_of(&saved));
    let names = inline(&saved, &inline(&saved, &catalogue, "Names"), "Dests");
    assert_eq!(
        at(&saved, &names, "Names"),
        Object::Array(vec![text("chapter"), fit(Reference::new(6))])
    );
    assert_eq!(entries(&saved, Reference::new(10)).get(b"A"), None);
    assert_eq!(entries(&saved, Reference::new(14)).get(b"Dest"), None);
    assert!(!holds(&saved, 19));
    assert_eq!(
        listed(&saved, &catalogue, "Threads"),
        vec![Reference::new(26)]
    );
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: section 12.4.3's
/// ring of beads, of which the fixture's thread has one on each deleted
/// page and no other; the signature field, whose one widget was on a
/// deleted page, leaves the form.
#[test]
fn a_thread_and_a_field_whose_every_part_was_on_a_deleted_page_go() {
    let mut draft = Draft::new(open(&book(false)));
    pages::delete(&mut draft, &[1, 2, 3]).expect("deleted");
    let saved = saved_document(&mut draft);
    let catalogue = entries(&saved, root_of(&saved));
    assert_eq!(catalogue.get(b"Threads"), None);
    for gone in [26, 27, 28, 30, 17] {
        assert!(!holds(&saved, gone), "object {gone} is deleted");
    }
    let form = inline(&saved, &catalogue, "AcroForm");
    assert_eq!(listed(&saved, &form, "Fields"), vec![Reference::new(16)]);
}

/// Verifies: REQ-PDF-236. Technique: example, a document as the source.
/// Oracle: the pages' marks in the order given; links among the pages
/// taken lead to their copies, others lost; bookmarks that lead into the
/// copy or head one that does, linked as section 12.3.3 has it; the
/// labels A-1, i, ii worked by hand as ranges at 0 (D, A-) and 1 (r); a
/// page without a widget takes no form.
#[test]
fn an_extract_takes_the_chosen_pages_with_what_leads_among_them() {
    let source = open(&book(false));
    let lone = pages::extract(Source::Document(&source), &[3], &REOPEN).expect("extracted");
    let lone = open(lone.whole.bytes.as_ref());
    assert_eq!(entries(&lone, root_of(&lone)).get(b"AcroForm"), None);
    let made = pages::extract(Source::Document(&source), &[2, 0, 1], &REOPEN).expect("extracted");
    let copy = open(made.whole.bytes.as_ref());
    assert_eq!(made.loses, vec![Loses::Structure]);
    assert_eq!(widths(&copy), vec![103.0, 101.0, 102.0]);
    assert_eq!(
        rotations(&copy),
        vec![Rotation::None, Rotation::Quarter, Rotation::Quarter]
    );
    let catalogue = entries(&copy, root_of(&copy));
    for absent in ["StructTreeRoot", "OpenAction", "Threads", "Names"] {
        assert_eq!(catalogue.get(absent.as_bytes()), None, "{absent}");
    }
    assert_eq!(
        at(&copy, &catalogue, "PageLabels"),
        label_tree(&[(0, Some("D"), Some("A-"), None), (1, Some("r"), None, None)])
    );
    let first = entries(&copy, nth_page(&copy, 1));
    let links = listed(&copy, &first, "Annots");
    assert_eq!(
        at(&copy, &entries(&copy, links[0]), "Dest"),
        fit(nth_page(&copy, 2))
    );
    assert_eq!(entries(&copy, links[1]).get(b"A"), None);
    let action = inline(&copy, &entries(&copy, links[2]), "A");
    assert_eq!(at(&copy, &action, "D"), fit(nth_page(&copy, 2)));
    let third = entries(&copy, nth_page(&copy, 2));
    assert_eq!((third.get(b"StructParents"), third.get(b"B")), (None, None));
    let form = inline(&copy, &catalogue, "AcroForm");
    let fields = listed(&copy, &form, "Fields");
    let names: Vec<Object> = fields
        .iter()
        .map(|field| at(&copy, &entries(&copy, *field), "T"))
        .collect();
    assert_eq!(names, vec![text("name"), text("sign")]);
    let outline = entries(&copy, referred(&catalogue, "Outlines"));
    assert_eq!(at(&copy, &outline, "Count"), Object::Integer(2));
    let one = entries(&copy, referred(&outline, "First"));
    assert_eq!(referred(&outline, "Last"), referred(&outline, "First"));
    assert_eq!(at(&copy, &one, "Title"), text("One"));
    assert_eq!(
        (at(&copy, &one, "Count"), referred(&one, "Parent")),
        (Object::Integer(1), referred(&catalogue, "Outlines"))
    );
    let child = entries(&copy, referred(&one, "First"));
    assert_eq!(at(&copy, &child, "Title"), text("One.a"));
    assert_eq!(
        at(&copy, &inline(&copy, &child, "A"), "D"),
        fit(nth_page(&copy, 0))
    );
    assert_eq!(referred(&child, "Parent"), referred(&outline, "First"));
}

/// A document of one page (width 100) with a link that lacks its
/// required `/Rect`, and a bookmark leading to the page, titled where
/// `titled` says.
fn sloppy(titled: bool) -> Vec<u8> {
    let title = if titled { "/Title (Start) " } else { "" };
    written(&[
        "<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 800] /Annots [6 0 R] >>".into(),
        "<< /Type /Outlines /First 5 0 R /Last 5 0 R /Count 1 >>".into(),
        format!("<< {title}/Parent 4 0 R /Dest [3 0 R /Fit] >>"),
        "<< /Type /Annot /Subtype /Link >>".into(),
    ])
}

/// Verifies: REQ-PDF-236. Technique: example, a pair of sources that
/// differ in one entry. Oracle: the model's `OutlineItem` requires a
/// `/Title`, and a bookmark is what the writer links anew, judged as new;
/// the link without its required `/Rect` is the source's, copied as it
/// is and carried unjudged, as a save carries what it does not write.
#[test]
fn a_new_document_is_judged_by_the_model_in_what_the_writer_builds() {
    let made =
        pages::extract(Source::Document(&open(&sloppy(true))), &[0], &REOPEN).expect("extracted");
    assert_eq!(widths(&open(made.whole.bytes.as_ref())), vec![100.0]);
    let refused = pages::extract(Source::Document(&open(&sloppy(false))), &[0], &REOPEN);
    assert!(matches!(
        refused,
        Err(Unperformed::Unproven(Uncopied::Broken(broken)))
            if broken.definition == Some("OutlineItem") && matches!(broken.rule, Rule::Missing)
    ));
}

/// Verifies: REQ-PDF-236. Technique: example, a draft and a document as
/// the sources. Oracle: the pages' marks in the parts' order; each part's
/// bookmark leading to its first page and heading the source's bookmarks
/// that lead into the copy, counted as section 12.3.3 has it (Book shows
/// 2, the outline 4); the second source's field `name` renamed `name_2`;
/// the labels A-2, ii, 1 worked by hand as ranges at 0 (D, A-, from 2), 1
/// (r, from 2) and 2 (D).
#[test]
fn a_merge_takes_each_part_in_order_under_a_bookmark_of_its_own() {
    let book = Draft::new(open(&book(false)));
    let form = open(&form_document());
    let parts = [
        Part {
            source: Source::from(&book),
            pages: vec![3, 1],
            title: "Book",
        },
        Part {
            source: Source::from(&form),
            pages: vec![0],
            title: "Form",
        },
    ];
    let made = pages::merge(&parts, &REOPEN).expect("merged");
    let merged = open(made.whole.bytes.as_ref());
    assert_eq!(made.loses, vec![Loses::Structure]);
    assert_eq!(widths(&merged), vec![104.0, 102.0, 201.0]);
    let catalogue = entries(&merged, root_of(&merged));
    assert_eq!(
        at(&merged, &catalogue, "PageLabels"),
        label_tree(&[
            (0, Some("D"), Some("A-"), Some(2)),
            (1, Some("r"), None, Some(2)),
            (2, Some("D"), None, None),
        ])
    );
    let outline = entries(&merged, referred(&catalogue, "Outlines"));
    assert_eq!(at(&merged, &outline, "Count"), Object::Integer(4));
    let first = entries(&merged, referred(&outline, "First"));
    let last = entries(&merged, referred(&outline, "Last"));
    assert_eq!(
        (at(&merged, &first, "Title"), at(&merged, &last, "Title")),
        (text("Book"), text("Form"))
    );
    assert_eq!(
        (at(&merged, &first, "Dest"), at(&merged, &last, "Dest")),
        (fit(nth_page(&merged, 0)), fit(nth_page(&merged, 2)))
    );
    assert_eq!(
        (at(&merged, &first, "Count"), last.get(b"First")),
        (Object::Integer(2), None)
    );
    let one = entries(&merged, referred(&first, "First"));
    let two = entries(&merged, referred(&first, "Last"));
    assert_eq!(
        (
            at(&merged, &one, "Title"),
            one.get(b"First"),
            one.get(b"Count")
        ),
        (text("One"), None, None)
    );
    assert_eq!(
        at(&merged, &one, "Dest").clone(),
        Object::Array(vec![
            Object::Reference(nth_page(&merged, 1)),
            Object::from("XYZ"),
            Object::Integer(0),
            Object::Integer(800),
            Object::Integer(0),
        ])
    );
    assert_eq!(
        (at(&merged, &two, "Title"), at(&merged, &two, "Dest")),
        (text("Two"), fit(nth_page(&merged, 0)))
    );
    let link = listed(&merged, &entries(&merged, nth_page(&merged, 0)), "Annots");
    assert_eq!(entries(&merged, link[0]).get(b"Dest"), None);
    merged_form(&merged, &catalogue);
}

/// That the form of the merge of the book's pages 3 and 1 and the form
/// document holds the book's field, the other's renamed and the unnamed
/// button, the book's `/Helv` and the other's `/ZaDb` alone, and the
/// other's `/NeedAppearances`.
fn merged_form(merged: &Document, catalogue: &Dictionary) {
    let acro = inline(merged, catalogue, "AcroForm");
    let names: Vec<Object> = listed(merged, &acro, "Fields")
        .iter()
        .map(|field| at(merged, &entries(merged, *field), "T"))
        .collect();
    assert_eq!(names, vec![text("name"), text("name_2"), Object::Null]);
    let fonts = inline(merged, &inline(merged, &acro, "DR"), "Font");
    let helvetica = entries(merged, referred(&fonts, "Helv"));
    let dingbats = entries(merged, referred(&fonts, "ZaDb"));
    assert_eq!(
        (
            at(merged, &helvetica, "BaseFont"),
            at(merged, &dingbats, "BaseFont")
        ),
        (Object::from("Helvetica"), Object::from("ZapfDingbats"))
    );
    assert_eq!(
        (
            at(merged, &acro, "NeedAppearances"),
            at(merged, &acro, "DA")
        ),
        (Object::Boolean(true), text("/Helv 0 Tf 0 g"))
    );
    let fonts: Vec<Object> = (1..200)
        .filter_map(|number| read_indirect(merged.cross_reference(), Reference::new(number)).ok())
        .filter_map(|object| {
            object
                .dictionary()
                .and_then(|entries| entries.get(b"BaseFont").cloned())
        })
        .collect();
    assert_eq!(
        fonts.len(),
        2,
        "the second source's /Helv is not copied: {fonts:?}"
    );
}

/// Verifies: REQ-PDF-236. Technique: example, a document as the source.
/// Oracle: the pages' marks with the inserted ones at their place; the
/// labels 1, ii, A-2, 2 worked by hand as ranges at 0 (D), 1 (r, from 2),
/// 2 (D, A-, from 2) and 3 (D, from 2); the inserted field renamed beside
/// the draft's own of its name.
#[test]
fn an_insert_puts_another_document_s_pages_at_a_place_with_their_fields() {
    let mut draft = Draft::new(open(&two_pages()));
    let book = open(&book(false));
    let loses = pages::insert(&mut draft, 1, Source::Document(&book), &[1, 3]).expect("inserted");
    let (saved, _) = saved(&mut draft);
    assert_eq!(loses, vec![Loses::Structure]);
    assert_eq!(widths(&saved), vec![301.0, 102.0, 104.0, 302.0]);
    let root = entries(&saved, Reference::new(2));
    assert_eq!(
        (at(&saved, &root, "Count"), root.get(b"MediaBox")),
        (Object::Integer(4), None)
    );
    for index in 0..4 {
        assert_eq!(
            referred(&entries(&saved, nth_page(&saved, index)), "Parent"),
            Reference::new(2)
        );
    }
    let catalogue = entries(&saved, root_of(&saved));
    assert_eq!(
        at(&saved, &catalogue, "PageLabels"),
        label_tree(&[
            (0, Some("D"), None, None),
            (1, Some("r"), None, Some(2)),
            (2, Some("D"), Some("A-"), Some(2)),
            (3, Some("D"), None, Some(2)),
        ])
    );
    let form = inline(&saved, &catalogue, "AcroForm");
    let fields = listed(&saved, &form, "Fields");
    let names: Vec<Object> = fields
        .iter()
        .map(|field| at(&saved, &entries(&saved, *field), "T"))
        .collect();
    assert_eq!(
        names,
        vec![text("name"), Object::Integer(5), text("name_2")]
    );
    assert_eq!(
        at(&saved, &entries(&saved, fields[2]), "DA"),
        text("/Helv 0 Tf 0 g")
    );
    let fonts = inline(&saved, &inline(&saved, &form, "DR"), "Font");
    assert_eq!(
        (fonts.reference(b"Helv"), at(&saved, &form, "DA")),
        (Some(Reference::new(7)), text("/Helv 0 Tf 0 g"))
    );
    let link = listed(&saved, &entries(&saved, nth_page(&saved, 2)), "Annots");
    assert_eq!(entries(&saved, link[0]).get(b"Dest"), None);
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: section 12.4.2's
/// default labels, the page numbers: a page inserted into the labelled
/// book from a document without labels keeps its own (1), the book's keep
/// theirs (i, ii, A-1, A-2), ranges at 0 (D), 1 (r) and 3 (D, A-); a
/// document whose sources label no page gets no labels, after an insert
/// or a deletion.
#[test]
fn an_insert_labels_its_pages_only_where_a_source_has_labels() {
    let mut draft = Draft::new(open(&book(false)));
    let other = open(&of_widths(&[401]));
    pages::insert(&mut draft, 0, Source::from(&other), &[0]).expect("inserted");
    let saved = saved_document(&mut draft);
    assert_eq!(widths(&saved), vec![401.0, 101.0, 102.0, 103.0, 104.0]);
    assert_eq!(
        at(&saved, &entries(&saved, root_of(&saved)), "PageLabels"),
        label_tree(&[
            (0, Some("D"), None, None),
            (1, Some("r"), None, None),
            (3, Some("D"), Some("A-"), None),
        ])
    );
    let mut draft = Draft::new(open(&of_widths(&[100, 101])));
    pages::insert(&mut draft, 2, Source::from(&other), &[0]).expect("inserted");
    pages::delete(&mut draft, &[0]).expect("deleted");
    let saved = saved_document(&mut draft);
    assert_eq!(widths(&saved), vec![101.0, 401.0]);
    assert_eq!(entries(&saved, root_of(&saved)).get(b"PageLabels"), None);
}

/// Verifies: REQ-PDF-237. Technique: example of each operation on a signed
/// document. Oracle: the fixture's signature field with a value, which
/// section 12.8 makes a signature; the copy of it holds no value.
#[test]
fn every_operation_on_a_signed_document_says_its_signatures_are_lost() {
    let signed = book(true);
    let says = |loses: Vec<Loses>| loses.contains(&Loses::Signatures);
    let mut draft = Draft::new(open(&signed));
    assert!(says(pages::rotate(&mut draft, &[0], 1).expect("turned")));
    let mut draft = Draft::new(open(&signed));
    assert!(says(
        pages::reorder(&mut draft, &[1, 0, 2, 3]).expect("reordered")
    ));
    let mut draft = Draft::new(open(&signed));
    assert!(says(pages::delete(&mut draft, &[0]).expect("deleted")));
    let mut draft = Draft::new(open(&signed));
    assert!(says(
        pages::set_information(&mut draft, Dictionary::new()).expect("set")
    ));
    let source = open(&signed);
    let mut draft = Draft::new(open(&signed));
    let loses = pages::insert(&mut draft, 0, Source::from(&source), &[2]).expect("inserted");
    assert_eq!(loses, vec![Loses::Signatures, Loses::Structure]);
    let made = pages::extract(Source::from(&source), &[2, 0], &REOPEN).expect("extracted");
    assert!(says(made.loses));
    let copy = open(made.whole.bytes.as_ref());
    let form = inline(&copy, &entries(&copy, root_of(&copy)), "AcroForm");
    let field = entries(&copy, listed(&copy, &form, "Fields")[1]);
    assert_eq!(
        (at(&copy, &field, "FT"), field.get(b"V")),
        (Object::from("Sig"), None)
    );
    let mut unsigned = Draft::new(open(&two_pages()));
    assert_eq!(
        pages::rotate(&mut unsigned, &[0], 1).expect("turned"),
        Vec::new()
    );
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: the trailer's
/// `/Info` of section 14.3.3: the draft's own object rewritten where it
/// has one, a new one named by the trailer where it has none; an
/// extract's the source's, none where the source's does not exist.
#[test]
fn the_document_information_is_written_in_place_or_made_anew() {
    let information = Dictionary::new().with("Title", text("Pages"));
    let with = file_trailed(
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /Title (Old) >>",
        ],
        "/Info 4 0 R",
    );
    let mut draft = Draft::new(open(&with));
    pages::set_information(&mut draft, information.clone()).expect("set");
    let saved = saved_document(&mut draft);
    assert_eq!(entries(&saved, Reference::new(4)), information);
    let mut draft = Draft::new(open(&of_widths(&[100])));
    pages::set_information(&mut draft, information.clone()).expect("set");
    let saved = saved_document(&mut draft);
    let named = saved
        .cross_reference()
        .trailer()
        .and_then(|trailer| trailer.reference(b"Info"))
        .expect("an /Info");
    assert_eq!(entries(&saved, Reference::new(named.number)), information);
    let made = pages::extract(Source::from(&open(&with)), &[0], &REOPEN).expect("extracted");
    let copy = open(made.whole.bytes.as_ref());
    let copied = copy
        .cross_reference()
        .trailer()
        .and_then(|trailer| trailer.reference(b"Info"))
        .expect("an /Info");
    assert_eq!(
        at(
            &copy,
            &entries(&copy, Reference::new(copied.number)),
            "Title"
        ),
        text("Old")
    );
    let dangling = file_trailed(
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ],
        "/Info 9 0 R",
    );
    let made = pages::extract(Source::from(&open(&dangling)), &[0], &REOPEN).expect("extracted");
    let copy = open(made.whole.bytes.as_ref());
    let trailer = copy.cross_reference().trailer().expect("a trailer");
    assert_eq!(trailer.reference(b"Info"), None);
}

/// Verifies: REQ-PDF-236. Technique: example of hostile trees. Oracle: a
/// tree whose `/Kids` name the root and a node again, and an object that
/// does not exist or is no dictionary, has the one page the walk reaches
/// once; a page 64 levels below the root, the reader's nesting limit, is
/// reached, and a tree that nests one level deeper is refused, the draft
/// unchanged, rather than written without its deepest page; a catalogue
/// without a page tree has none.
#[test]
fn a_hostile_page_tree_is_walked_each_node_once_and_bounded() {
    let cyclic = written(&[
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R 2 0 R 9 0 R 5 0 R] /Count 2 >>".into(),
        "<< /Type /Pages /Parent 2 0 R /Kids [4 0 R 3 0 R 2 0 R 4 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 3 0 R /MediaBox [0 0 100 800] >>".into(),
        "7".into(),
    ]);
    let mut draft = Draft::new(open(&cyclic));
    pages::reorder(&mut draft, &[0]).expect("reordered");
    assert_eq!(widths(&saved_document(&mut draft)), vec![100.0]);
    let made = pages::extract(Source::from(&open(&cyclic)), &[0], &REOPEN).expect("extracted");
    assert_eq!(widths(&open(made.whole.bytes.as_ref())), vec![100.0]);
    let mut draft = Draft::new(open(&nested(65)));
    let made = pages::extract(Source::from(draft.original()), &[0], &REOPEN).expect("extracted");
    assert_eq!(widths(&open(made.whole.bytes.as_ref())), vec![100.0]);
    pages::reorder(&mut draft, &[0]).expect("reordered");
    assert_eq!(widths(&saved_document(&mut draft)), vec![100.0]);
    let mut draft = Draft::new(open(&nested(66)));
    assert!(matches!(
        pages::extract(Source::from(draft.original()), &[0], &REOPEN),
        Err(Unperformed::Overdeep)
    ));
    assert!(matches!(
        pages::delete(&mut draft, &[0]),
        Err(Unperformed::Overdeep)
    ));
    assert!(!draft.is_changed());
    for catalogue in ["<< /Type /Catalog >>", "<< /Type /Catalog /Pages 3 0 R >>"] {
        let treeless = open(&written(&[
            catalogue.into(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 800] >>".into(),
        ]));
        assert!(matches!(
            pages::extract(Source::from(&treeless), &[0], &REOPEN),
            Err(Unperformed::NoPageTree)
        ));
    }
    assert!(matches!(
        pages::merge(&[], &REOPEN),
        Err(Unperformed::Pageless)
    ));
}

/// A document of three pages (widths 100, 101, 102) whose every
/// structure is hostile or of a rarer form: a kid that is an integer, one
/// that is no reference; labels in a tree of kids, one twice, starting at
/// page 1, one of a prefix alone, a pair that is no label; a destination
/// named in the PDF 1.1 `/Dests` dictionary, reached by a name and a
/// string, a name tree of kids, one twice, holding a name that names
/// itself and a pair that is no name; annotations that are a stream, one
/// that does not exist; links whose destination is a number, names a page
/// by its number, or is named in the tree by a name, beside an action that
/// does not exist; a bookmark of a named action heading an open one, one
/// whose `/Next` does not exist; a form without resources, its field
/// among its own kids, one that does not exist.
fn hostile() -> Vec<u8> {
    written(&[
        "<< /Type /Catalog /Pages 2 0 R /PageLabels << /Kids [10 0 R] >> /Names 11 0 R /Dests 13 0 R /Outlines 14 0 R /AcroForm 17 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R 19 0 R 8] /Count 3 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 800] /Annots [6 0 R 7 0 R 8 0 R 20 0 R 25 0 R 26 0 R] >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 101 800] /Annots 9 0 R >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 102 800] /Annots [28 0 R 29 0 R 96 0 R] >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Dest /old >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Dest (old) >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Dest (loop) >>".into(),
        stream_body("", "x"),
        "<< /Kids [21 0 R 21 0 R] >>".into(),
        "<< /Dests 12 0 R >>".into(),
        "<< /Kids [22 0 R 22 0 R] >>".into(),
        "<< /old << /D [4 0 R /Fit] >> /new 24 0 R >>".into(),
        "<< /Type /Outlines /First 15 0 R /Last 16 0 R /Count 3 >>".into(),
        "<< /Title (A) /Parent 14 0 R /Next 16 0 R /First 27 0 R /Last 27 0 R /Count 1 /A << /S /Named /N /NextPage >> >>".into(),
        "<< /Title (B) /Parent 14 0 R /Prev 15 0 R /Next 99 0 R /Dest /new >>".into(),
        "<< /Fields [18 0 R 98 0 R] >>".into(),
        "<< /FT /Tx /T (f) /Kids [18 0 R 20 0 R 29 0 R] >>".into(),
        "7".into(),
        "<< /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /Parent 18 0 R >>".into(),
        "<< /Nums [1 << /S /A >> 2 << /P (x) >> 5 7] >>".into(),
        "<< /Names [(loop) (loop) (two) 23 0 R /bad 1] >>".into(),
        "[5 0 R /Fit]".into(),
        "<< /D [3 0 R /Fit] >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Dest 5 >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Dest [0 /Fit] >>".into(),
        "<< /Title (C) /Parent 15 0 R /First 30 0 R /Last 30 0 R /Count 1 >>".into(),
        "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Dest /two /A 97 0 R >>".into(),
        "<< /Type /Annot /Subtype /Widget /Rect [0 0 1 1] /Parent 18 0 R /P 5 0 R >>".into(),
        "<< /Title (D) /Parent 27 0 R >>".into(),
    ])
}

/// Verifies: REQ-PDF-236. Technique: example of hostile and rarer forms.
/// Oracle: section 12.4.2's default numbering for a page before the first
/// range (1), the range's letter (A) and a prefix alone (x), worked by
/// hand; the destinations named through the `/Dests` dictionary and the
/// tree lead to the page the fixture gives them; a name that names itself
/// leads nowhere; section 12.3.3's count of the bookmarks an open one
/// shows (A shows C and D).
#[test]
fn rarer_and_hostile_forms_are_read_bounded_and_kept_right() {
    let source = Draft::new(open(&hostile()));
    let made = pages::extract(Source::from(&source), &[1, 2], &REOPEN).expect("extracted");
    let copy = open(made.whole.bytes.as_ref());
    let catalogue = entries(&copy, root_of(&copy));
    assert_eq!(widths(&copy), vec![101.0, 102.0]);
    assert_eq!(
        at(&copy, &catalogue, "PageLabels"),
        label_tree(&[(0, Some("A"), None, None), (1, None, Some("x"), None)])
    );
    let form = inline(&copy, &catalogue, "AcroForm");
    let fields = listed(&copy, &form, "Fields");
    assert_eq!(at(&copy, &entries(&copy, fields[0]), "T"), text("f"));
    let link = entries(
        &copy,
        listed(&copy, &entries(&copy, nth_page(&copy, 1)), "Annots")[0],
    );
    assert_eq!(
        (at(&copy, &link, "Dest"), link.get(b"A")),
        (fit(nth_page(&copy, 1)), None)
    );
    let outline = entries(&copy, referred(&catalogue, "Outlines"));
    let heading = entries(&copy, referred(&outline, "First"));
    let child = entries(&copy, referred(&heading, "First"));
    assert_eq!(
        (
            at(&copy, &heading, "Title"),
            at(&copy, &child, "Title"),
            at(&copy, &outline, "Count")
        ),
        (text("A"), text("C"), Object::Integer(3))
    );
    assert_eq!(at(&copy, &heading, "Count"), Object::Integer(2));
    let mut draft = Draft::new(open(&hostile()));
    pages::rotate(&mut draft, &[0], 1).expect("turned");
    pages::delete(&mut draft, &[1]).expect("deleted");
    let saved = saved_document(&mut draft);
    assert_eq!(rotations(&saved), vec![Rotation::Quarter, Rotation::None]);
    for link in [6, 7] {
        assert_eq!(
            entries(&saved, Reference::new(link)).get(b"Dest"),
            None,
            "link {link}"
        );
    }
    for link in [8, 25, 26] {
        assert!(
            entries(&saved, Reference::new(link)).get(b"Dest").is_some(),
            "link {link}"
        );
    }
    let dests = entries(&saved, Reference::new(13));
    assert_eq!(
        (dests.get(b"old"), dests.reference(b"new")),
        (None, Some(Reference::new(24)))
    );
    assert_eq!(
        at(&saved, &entries(&saved, root_of(&saved)), "PageLabels"),
        label_tree(&[(0, Some("D"), None, None), (1, None, Some("x"), None)])
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-236. Technique: property over permutations of up
    /// to eight pages, saved between. Oracle: the document's own order, to
    /// which a permutation and then its inverse lead back.
    #[test]
    fn a_permutation_then_its_inverse_gives_back_the_original_order(
        order in (1_usize..8).prop_flat_map(|count| Just((0..count).collect::<Vec<_>>()).prop_shuffle())
    ) {
        let marks: Vec<usize> = (0..order.len()).map(|index| 100 + index).collect();
        let mut draft = Draft::new(open(&of_widths(&marks)));
        pages::reorder(&mut draft, &order).expect("reordered");
        // An order that changes nothing -- the flat tree's own -- leaves
        // nothing to save.
        if draft.is_changed() {
            let prepared = draft.prepare(&REOPEN).expect("a save");
            draft.saved(prepared);
        }
        let mut inverse = vec![0; order.len()];
        for (position, index) in order.iter().enumerate() {
            inverse[*index] = position;
        }
        pages::reorder(&mut draft, &inverse).expect("reordered");
        let original: Vec<f64> = marks.iter().map(|mark| f64::from(u32::try_from(*mark).expect("small"))).collect();
        let read = if draft.is_changed() {
            saved_document(&mut draft)
        } else {
            open(draft.base().cross_reference().data())
        };
        prop_assert_eq!(widths(&read), original);
    }

    /// Verifies: REQ-PDF-236. Technique: property over orders of up to six
    /// one-page documents. Oracle: the order the parts are given in.
    #[test]
    fn a_merge_of_single_pages_gives_them_in_the_order_given(
        order in (1_usize..6).prop_flat_map(|count| Just((0..count).collect::<Vec<_>>()).prop_shuffle())
    ) {
        let documents: Vec<Document> = (0..order.len()).map(|index| open(&of_widths(&[200 + index]))).collect();
        let parts: Vec<Part<'_>> = order
            .iter()
            .map(|index| Part { source: Source::from(&documents[*index]), pages: vec![0], title: "part" })
            .collect();
        let made = pages::merge(&parts, &REOPEN).expect("merged");
        let expected: Vec<f64> = order.iter().map(|index| f64::from(u32::try_from(200 + index).expect("small"))).collect();
        prop_assert_eq!(widths(&open(made.whole.bytes.as_ref())), expected);
    }
}
