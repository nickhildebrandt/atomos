// SPDX-License-Identifier: Apache-2.0

//! The model's checks over objects written by hand, each rule of the
//! Arlington PDF Model the walk judges, and the evaluation of its
//! predicates: a module of its own, as the checks' private parts are
//! tested from inside the crate.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::{Document, Version};
use proptest::prelude::{Just, Strategy, prop, prop_assert_eq, prop_oneof, proptest};

use super::choice::{Verdict, points};
use super::evaluate::{all, any, compare, contains, date, object_of};
use super::table::{self, Basic, Comparison, Expression, Indirection, Key, Kind, Value};
use super::{Broken, Frame, Holder, Rule, Source, View, Walk, check, check_whole, written};
use crate::draft::{Draft, Edit};
use crate::incremental::Entry;
use crate::object::{Dictionary, Indirect, Name, Object, Real, Reference, Stream, String};

/// The catalogue of every file the tests edit.
const CATALOGUE: &str = "<< /Type /Catalog /Pages 2 0 R >>";

/// The root of a page tree of the page 3 alone, which gives it nothing.
const PAGES: &str = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>";

/// The page 3, whole.
const PAGE: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> >>";

/// The page.
const PAGE_REFERENCE: Reference = Reference::new(3);

/// A file of PDF `version` of `objects`, numbered from 1, the first the
/// catalogue.
fn file(version: &str, objects: &[&str]) -> Vec<u8> {
    let mut out = format!("%PDF-{version}\n%\u{7f}\n").into_bytes();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", index + 1).as_bytes());
    }
    let start = out.len();
    let size = objects.len() + 1;
    let mut table = format!("xref\n0 {size}\n0000000000 65535 f\r\n");
    for offset in &offsets {
        let _ = write!(table, "{offset:010} 00000 n\r\n");
    }
    let _ = write!(
        table,
        "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n"
    );
    out.extend_from_slice(table.as_bytes());
    out
}

/// The draft of the file of PDF `version` of `objects`.
fn draft(version: &str, objects: &[&str]) -> Draft {
    let data = file(version, objects);
    let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
    Draft::new(Document::read(data, context).expect("a document"))
}

/// A change to `draft`, a document no signature restricts, which permits
/// a change of every kind: the tests that make one name an annotation.
fn changing(draft: &mut Draft) -> Edit<'_> {
    draft
        .edit(crate::permissions::Kind::Annotation)
        .expect("a document without a signature permits every change")
}

/// The draft of the one-page file of PDF `version`.
fn one_page(version: &str) -> Draft {
    draft(version, &[CATALOGUE, PAGES, PAGE])
}

/// What the check says of a save that writes objects `numbers` as the
/// draft holds them now.
fn checked(draft: &Draft, numbers: &[u32]) -> Result<(), Broken> {
    let entries: Vec<Entry> = numbers
        .iter()
        .map(|number| Entry {
            reference: Reference::new(*number),
            object: draft.object(Reference::new(*number)),
        })
        .collect();
    check(&entries, draft)
}

/// An array of the integers `values`.
fn integers(values: &[i64]) -> Object {
    Object::Array(values.iter().copied().map(Object::Integer).collect())
}

/// The page 3 as [`PAGE`] writes it.
fn page() -> Dictionary {
    Dictionary::new()
        .with("Type", "Page")
        .with("Parent", Reference::new(2))
        .with("MediaBox", integers(&[0, 0, 612, 792]))
        .with("Resources", Dictionary::new())
}

/// A text string.
fn text(value: &str) -> Object {
    Object::String(String::text(value))
}

/// The refusal of `object` at `key` as `definition` by `rule`.
fn refusal(object: Reference, key: &str, definition: &'static str, rule: Rule) -> Broken {
    Broken {
        object: object.number,
        key: Some(key.to_owned()),
        definition: Some(definition),
        rule,
    }
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 31: a page's `/MediaBox` is a rectangle).
#[test]
fn a_page_whose_media_box_is_no_rectangle_is_refused() {
    let mut draft = one_page("1.7");
    changing(&mut draft).write(PAGE_REFERENCE, page().with("MediaBox", "Letter"));
    let refused = checked(&draft, &[3]).expect_err("refused");
    assert_eq!(
        refused,
        refusal(PAGE_REFERENCE, "/MediaBox", "PageObject", Rule::Mistyped)
    );
    assert!(
        refused
            .to_string()
            .contains("object 3 breaks the Arlington PDF Model at /MediaBox as PageObject")
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 166: an annotation's `/Rect` is required).
#[test]
fn an_annotation_without_its_rectangle_is_refused() {
    let mut draft = one_page("1.7");
    let annotation = changing(&mut draft)
        .create(
            Dictionary::new()
                .with("Type", "Annot")
                .with("Subtype", "Square"),
        )
        .expect("a number");
    changing(&mut draft).write(
        PAGE_REFERENCE,
        page().with("Annots", vec![Object::Reference(annotation)]),
    );
    assert_eq!(
        checked(&draft, &[3, annotation.number]),
        Err(refusal(annotation, "/Rect", "AnnotSquare", Rule::Missing))
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 31: `/UserUnit` is "PDF 1.6"; section 7.2.2: a
/// catalogue's `/Version` names a later version than the header).
#[test]
fn a_key_later_than_the_file_s_version_is_refused_until_the_save_raises_it() {
    let mut draft = one_page("1.4");
    changing(&mut draft).write(PAGE_REFERENCE, page().with("UserUnit", 2_i64));
    let refused = checked(&draft, &[3]).expect_err("refused");
    assert_eq!(
        refused,
        refusal(
            PAGE_REFERENCE,
            "/UserUnit",
            "PageObject",
            Rule::Introduced(Version::Pdf16)
        )
    );
    assert!(refused.to_string().contains("from PDF 1.6 on"));
    changing(&mut draft).write(
        Reference::new(1),
        Dictionary::new()
            .with("Type", "Catalog")
            .with("Pages", Reference::new(2))
            .with("Version", "1.7"),
    );
    assert_eq!(checked(&draft, &[1, 3]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 349: `/Title` of the document information is
/// deprecated in PDF 2.0, `/CreationDate` is not).
#[test]
fn a_key_the_file_s_version_deprecates_is_refused() {
    let mut draft = one_page("2.0");
    let information = changing(&mut draft)
        .create(Dictionary::new().with("Title", text("Report")))
        .expect("a number");
    changing(&mut draft).set_information(information);
    let refused = checked(&draft, &[information.number]).expect_err("refused");
    assert_eq!(
        refused,
        refusal(
            information,
            "/Title",
            "DocInfo",
            Rule::Deprecated(Version::Pdf20)
        )
    );
    assert!(
        refused
            .to_string()
            .contains("deprecates it from PDF 2.0 on")
    );
    changing(&mut draft).write(
        information,
        Dictionary::new().with("CreationDate", text("D:20261227120000Z")),
    );
    assert_eq!(checked(&draft, &[information.number]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (decision 0254 §6: a save is refused for no lapse of the original; ISO
/// 32000-2 Table 31's `/Resources` and `/MediaBox`, `/Rotate` an integer).
#[test]
fn an_entry_carried_from_the_file_is_not_judged() {
    let sloppy = "<< /Type /Page /Parent 2 0 R /MediaBox /Letter /Rotate /Ninety /Thumb 9 0 R >>";
    let mut draft = draft("1.7", &[CATALOGUE, PAGES, sloppy]);
    let carried = draft
        .object(PAGE_REFERENCE)
        .and_then(|object| object.dictionary().cloned())
        .expect("the page");
    changing(&mut draft).write(
        PAGE_REFERENCE,
        carried.with("CropBox", integers(&[0, 0, 100, 100])),
    );
    assert_eq!(checked(&draft, &[3]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 31: `/MediaBox` is required, inheritable; section
/// 7.7.3.4: an inherited key is looked for in the page's ancestors).
#[test]
fn a_required_key_the_save_takes_away_is_refused() {
    let pages = "<< /Type /Pages /Kids [3 0 R] /Count 1 /Parent 9 0 R >>";
    let mut draft = draft("1.7", &[CATALOGUE, pages, PAGE]);
    let mut taken = page();
    taken.remove(b"MediaBox");
    changing(&mut draft).write(PAGE_REFERENCE, taken);
    let refused = checked(&draft, &[3]).expect_err("refused");
    assert_eq!(
        refused,
        refusal(PAGE_REFERENCE, "/MediaBox", "PageObject", Rule::Missing)
    );
    assert!(
        refused
            .to_string()
            .contains("requires it, and it is absent")
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 section 7.7.3.4: a page inherits `/MediaBox` from any
/// ancestor in the page tree).
#[test]
fn a_page_takes_a_required_key_from_an_ancestor() {
    let root = "<< /Type /Pages /Kids [4 0 R] /Count 1 /MediaBox [0 0 612 792] >>";
    let page = "<< /Type /Page /Parent 4 0 R /Resources << >> >>";
    let node = "<< /Type /Pages /Parent 2 0 R /Kids [3 0 R] /Count 1 >>";
    let mut draft = draft("1.7", &[CATALOGUE, root, page, node]);
    changing(&mut draft).write(
        PAGE_REFERENCE,
        Dictionary::new()
            .with("Type", "Page")
            .with("Parent", Reference::new(4))
            .with("Resources", Dictionary::new())
            .with("Rotate", 90_i64),
    );
    assert_eq!(checked(&draft, &[3]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Tables 31, 87, 93, 166, 187, 349 and 351: a page, its
/// content stream, a square annotation, a rectangle's kids, an image, a form
/// with its resources and the document information, each as the standard
/// defines it).
#[test]
fn a_new_page_annotation_image_and_information_are_accepted() {
    let mut draft = one_page("1.7");
    let annotation = changing(&mut draft)
        .create(
            Dictionary::new()
                .with("Type", "Annot")
                .with("Subtype", "Square")
                .with("Rect", integers(&[10, 10, 50, 50]))
                .with("P", PAGE_REFERENCE),
        )
        .expect("a number");
    let image = changing(&mut draft)
        .create(Stream::new(
            Dictionary::new()
                .with("Type", "XObject")
                .with("Subtype", "Image")
                .with("Width", 1_i64)
                .with("Height", 1_i64)
                .with("ColorSpace", "DeviceGray")
                .with("BitsPerComponent", 8_i64),
            vec![0_u8],
        ))
        .expect("a number");
    let contents = changing(&mut draft)
        .create(Stream::new(Dictionary::new(), b"q Q".to_vec()))
        .expect("a number");
    let form = changing(&mut draft)
        .create(Stream::new(
            Dictionary::new()
                .with("Subtype", "Form")
                .with("BBox", integers(&[0, 0, 10, 10]))
                .with("Matrix", integers(&[1, 0, 0, 1, 0, 0]))
                .with("Resources", Dictionary::new()),
            b"q Q".to_vec(),
        ))
        .expect("a number");
    let objects = Dictionary::new().with("Im1", image).with("Fm1", form);
    let resources = Dictionary::new().with("XObject", objects);
    let added = changing(&mut draft)
        .create(
            page()
                .with("Resources", resources)
                .with("Contents", contents)
                .with("Annots", vec![Object::Reference(annotation)]),
        )
        .expect("a number");
    changing(&mut draft).write(
        Reference::new(2),
        Dictionary::new()
            .with("Type", "Pages")
            .with(
                "Kids",
                vec![Object::Reference(PAGE_REFERENCE), Object::Reference(added)],
            )
            .with("Count", 2_i64),
    );
    let information = changing(&mut draft)
        .create(
            Dictionary::new()
                .with("Title", text("Report"))
                .with("Producer", text("atomos"))
                .with("CreationDate", text("D:20261227120000+01'00")),
        )
        .expect("a number");
    changing(&mut draft).set_information(information);
    let numbers = [
        2,
        annotation.number,
        image.number,
        form.number,
        contents.number,
        added.number,
        information.number,
    ];
    assert_eq!(checked(&draft, &numbers), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (decision 0254 §6: the writer writes no object nothing refers to).
#[test]
fn a_written_object_nothing_refers_to_is_refused() {
    let mut draft = one_page("1.7");
    let lone = changing(&mut draft)
        .create(Dictionary::new().with("Type", "Annot"))
        .expect("a number");
    let refused = checked(&draft, &[lone.number]).expect_err("refused");
    assert_eq!(
        refused,
        Broken {
            object: lone.number,
            key: None,
            definition: None,
            rule: Rule::Unreached,
        }
    );
    assert!(refused.to_string().ends_with(
        "breaks the Arlington PDF Model: no reference from the trailer reaches the object"
    ));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 31: `/Tabs` is `R`, `C`, `S`, or since 2.0 `A` and
/// `W`).
#[test]
fn a_value_none_of_the_possible_ones_is_refused() {
    let mut draft = one_page("1.6");
    changing(&mut draft).write(PAGE_REFERENCE, page().with("Tabs", "Q"));
    let refused = checked(&draft, &[3]).expect_err("refused");
    assert_eq!(
        refused,
        refusal(PAGE_REFERENCE, "/Tabs", "PageObject", Rule::Impossible)
    );
    assert!(
        refused
            .to_string()
            .contains("none of those the model lists")
    );
    changing(&mut draft).write(PAGE_REFERENCE, page().with("Tabs", "W"));
    assert_eq!(
        checked(&draft, &[3]).map_err(|broken| broken.rule),
        Err(Rule::Impossible),
        "W is possible in 1.7 by an extension, and from 2.0 on"
    );
    changing(&mut draft).write(PAGE_REFERENCE, page().with("Tabs", "S"));
    assert_eq!(checked(&draft, &[3]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 30: a kid of the page tree is an indirect
/// reference).
#[test]
fn a_kid_of_the_page_tree_held_direct_is_refused() {
    let mut draft = one_page("1.7");
    changing(&mut draft).write(
        Reference::new(2),
        Dictionary::new()
            .with("Type", "Pages")
            .with("Kids", vec![Object::Dictionary(page())])
            .with("Count", 1_i64),
    );
    let refused = checked(&draft, &[2]).expect_err("refused");
    let kids = Reference::new(2);
    assert_eq!(
        refused,
        refusal(
            kids,
            "/Kids[0]",
            "ArrayOfPageTreeNodeKids",
            Rule::NotIndirect
        )
    );
    assert!(refused.to_string().contains("asks an indirect reference"));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 29: the catalogue's `/Extensions` "shall be a direct
/// object").
#[test]
fn a_value_the_model_holds_direct_given_as_a_reference_is_refused() {
    let mut draft = one_page("1.7");
    let extensions = changing(&mut draft)
        .create(Dictionary::new().with("Type", "Extensions"))
        .expect("a number");
    changing(&mut draft).write(
        Reference::new(1),
        Dictionary::new()
            .with("Type", "Catalog")
            .with("Pages", Reference::new(2))
            .with("Extensions", extensions),
    );
    let refused = checked(&draft, &[1, extensions.number]).expect_err("refused");
    assert_eq!(
        refused,
        refusal(Reference::new(1), "/Extensions", "Catalog", Rule::NotDirect)
    );
    assert!(refused.to_string().contains("asks a direct object"));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 349: `/CreationDate` is a date, section 7.9.4).
#[test]
fn a_date_out_of_its_form_is_refused() {
    let mut draft = one_page("1.7");
    let information = changing(&mut draft)
        .create(Dictionary::new().with("CreationDate", text("yesterday")))
        .expect("a number");
    changing(&mut draft).set_information(information);
    assert_eq!(
        checked(&draft, &[information.number]),
        Err(refusal(
            information,
            "/CreationDate",
            "DocInfo",
            Rule::Mistyped
        ))
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 166: `/Border` is three numbers and an optional dash
/// array).
#[test]
fn an_array_element_its_type_does_not_define_is_refused() {
    let mut draft = one_page("1.7");
    let border = vec![
        Object::Integer(0),
        Object::Integer(0),
        Object::Integer(1),
        integers(&[3, 2]),
        Object::Integer(7),
    ];
    let annotation = changing(&mut draft)
        .create(
            Dictionary::new()
                .with("Subtype", "Square")
                .with("Rect", integers(&[0, 0, 1, 1]))
                .with("Border", border),
        )
        .expect("a number");
    changing(&mut draft).write(
        PAGE_REFERENCE,
        page().with("Annots", vec![Object::Reference(annotation)]),
    );
    let refused = checked(&draft, &[3, annotation.number]).expect_err("refused");
    let definition = "ArrayOf_4AnnotBorderCharacteristics";
    assert_eq!(
        refused,
        refusal(annotation, "/Border[4]", definition, Rule::Beyond)
    );
    assert!(refused.to_string().contains("defines no such element"));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 184: `/QuadPoints` is 8 x n numbers).
#[test]
fn a_repeating_group_cut_short_is_refused() {
    let mut draft = one_page("1.7");
    let highlight = |points: &[i64]| {
        Dictionary::new()
            .with("Subtype", "Highlight")
            .with("Rect", integers(&[0, 0, 1, 1]))
            .with("QuadPoints", integers(points))
    };
    let annotation = changing(&mut draft)
        .create(highlight(&[0, 0, 1, 0, 0, 1, 1, 1]))
        .expect("a number");
    changing(&mut draft).write(
        PAGE_REFERENCE,
        page().with("Annots", vec![Object::Reference(annotation)]),
    );
    assert_eq!(checked(&draft, &[3, annotation.number]), Ok(()));
    changing(&mut draft).write(annotation, highlight(&[0, 0, 1, 0, 0, 1, 1, 1, 5]));
    assert_eq!(
        checked(&draft, &[3, annotation.number]),
        Err(refusal(
            annotation,
            "/QuadPoints[9]",
            "ArrayOfQuadPoints",
            Rule::Missing
        ))
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 87: `/ColorSpace` and `/BitsPerComponent` are
/// required but of a JPX image or an image mask; `/BitsPerComponent` is
/// 1, 2, 4, 8 or 16).
#[test]
fn an_image_needs_its_colour_space_unless_it_is_a_mask_or_jpx() {
    let mut draft = one_page("1.7");
    let image = |extra: &[(&str, Object)]| {
        let mut dictionary = Dictionary::new()
            .with("Subtype", "Image")
            .with("Width", 1_i64)
            .with("Height", 1_i64);
        for (key, value) in extra {
            dictionary.set(*key, value.clone());
        }
        Stream::new(dictionary, vec![0_u8])
    };
    let picture = changing(&mut draft).create(image(&[])).expect("a number");
    let resources = Dictionary::new().with("XObject", Dictionary::new().with("Im1", picture));
    changing(&mut draft).write(PAGE_REFERENCE, page().with("Resources", resources));
    assert_eq!(
        checked(&draft, &[3, picture.number]),
        Err(refusal(
            picture,
            "/ColorSpace",
            "XObjectImage",
            Rule::Missing
        ))
    );
    changing(&mut draft).write(picture, image(&[("ImageMask", Object::Boolean(true))]));
    assert_eq!(checked(&draft, &[3, picture.number]), Ok(()));
    changing(&mut draft).write(
        picture,
        image(&[("Filter", Object::Array(vec![Object::from("JPXDecode")]))]),
    );
    assert_eq!(checked(&draft, &[3, picture.number]), Ok(()));
    let grey = ("ColorSpace", Object::from("DeviceGray"));
    changing(&mut draft).write(
        picture,
        image(&[grey.clone(), ("BitsPerComponent", Object::Integer(3))]),
    );
    assert_eq!(
        checked(&draft, &[3, picture.number]),
        Err(refusal(
            picture,
            "/BitsPerComponent",
            "XObjectImage",
            Rule::Impossible
        ))
    );
    changing(&mut draft).write(
        picture,
        image(&[grey, ("BitsPerComponent", Object::Integer(16))]),
    );
    assert_eq!(checked(&draft, &[3, picture.number]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 175: a text annotation's `/Name` is one of seven
/// icons; `TestGrammar` chooses a type by `/Subtype`).
#[test]
fn the_type_a_link_offers_is_chosen_by_the_object_s_subtype() {
    let mut draft = one_page("1.7");
    let note = |icon: &str| {
        Dictionary::new()
            .with("Type", "Annot")
            .with("Subtype", "Text")
            .with("Rect", integers(&[0, 0, 1, 1]))
            .with("Open", true)
            .with("Name", icon)
    };
    let annotation = changing(&mut draft)
        .create(note("Bogus"))
        .expect("a number");
    changing(&mut draft).write(
        PAGE_REFERENCE,
        page().with("Annots", vec![Object::Reference(annotation)]),
    );
    assert_eq!(
        checked(&draft, &[3, annotation.number]),
        Err(refusal(annotation, "/Name", "AnnotText", Rule::Impossible))
    );
    changing(&mut draft).write(annotation, note("Comment"));
    assert_eq!(checked(&draft, &[3, annotation.number]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Annex E: second-class names may hold private data, which
/// no table of the standard defines).
#[test]
fn objects_under_a_private_key_are_reached_without_a_type_and_cycles_end() {
    let mut draft = one_page("1.7");
    let back = changing(&mut draft).reserve().expect("a number");
    let stream = changing(&mut draft)
        .create(Stream::new(
            Dictionary::new().with("Next", back),
            b"private".to_vec(),
        ))
        .expect("a number");
    changing(&mut draft).write(
        back,
        Dictionary::new()
            .with("Back", stream)
            .with("Self", back)
            .with("Gone", Reference::new(99)),
    );
    let private = vec![Object::Reference(stream), Object::Reference(back)];
    changing(&mut draft).write(PAGE_REFERENCE, page().with("AtomosPrivate", private));
    assert_eq!(checked(&draft, &[3, stream.number, back.number]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 31: `/Contents` is a stream or an array of them).
#[test]
fn a_written_object_that_changes_its_kind_is_refused_unless_it_was_so() {
    let page_with_contents =
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> /Contents 4 0 R >>";
    let contents = Reference::new(4);
    let mut streamed = draft(
        "1.7",
        &[
            CATALOGUE,
            PAGES,
            page_with_contents,
            "<< /Length 0 >>\nstream\n\nendstream",
        ],
    );
    changing(&mut streamed).write(contents, Dictionary::new().with("Filter", "FlateDecode"));
    let refused = checked(&streamed, &[4]).expect_err("refused");
    assert_eq!(
        refused,
        Broken {
            object: 4,
            key: None,
            definition: None,
            rule: Rule::Mistyped,
        }
    );
    let mut sloppy = draft(
        "1.7",
        &[
            CATALOGUE,
            PAGES,
            page_with_contents,
            "<< /Filter /FlateDecode >>",
        ],
    );
    changing(&mut sloppy).write(contents, Dictionary::new().with("Filter", "LZWDecode"));
    assert_eq!(checked(&sloppy, &[4]), Ok(()));
    let filtered = Dictionary::new().with("Filter", "FlateDecode");
    changing(&mut streamed).write(contents, Stream::new(filtered, b"x".to_vec()));
    assert_eq!(checked(&streamed, &[4]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (section 7.5.4: a deleted object's entry is free, and holds nothing).
#[test]
fn a_deleted_object_is_not_judged() {
    let draft = one_page("1.7");
    let entries = [Entry {
        reference: PAGE_REFERENCE,
        object: None,
    }];
    assert_eq!(check(&entries, &draft), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: boundary. Oracle: specification
/// (`Limits::DEFAULT`: no reader of the workspace reads arrays nested
/// deeper than 64).
#[test]
fn a_value_nested_deeper_than_a_reader_reads_is_refused() {
    let mut draft = one_page("1.7");
    let mut deep = Object::Array(Vec::new());
    for _ in 0..70 {
        deep = Object::Array(vec![deep]);
    }
    let piece = Dictionary::new()
        .with("LastModified", text("D:20261227"))
        .with("Private", deep);
    changing(&mut draft).write(
        PAGE_REFERENCE,
        page()
            .with("LastModified", text("D:20261227"))
            .with("PieceInfo", Dictionary::new().with("Atomos", piece)),
    );
    let refused = checked(&draft, &[3]).expect_err("refused");
    assert_eq!(
        (refused.object, refused.definition, refused.rule),
        (3, Some("_UniversalArray"), Rule::Nested)
    );
    assert!(
        refused
            .to_string()
            .contains("nests deeper than a reader reads")
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 sections 7.9.6 and 7.11.4: an embedded file's
/// specification is a value of the name tree `/EmbeddedFiles`, its `/F` a
/// string).
#[test]
fn a_name_tree_s_values_are_typed_by_its_link() {
    let catalogue = "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 4 0 R /JavaScript << /Names [] >> >> >>";
    let root = "<< /Kids [<< /Names [(c) 6 0 R] >> 5 5 0 R 8 0 R] /Names [(b) << /Type /Filespec /F (b) >>] >>";
    let leaf = "<< /Names [(a) 7 0 R] >>";
    let specification = "<< /Type /Filespec /F (a) >>";
    let mut draft = draft(
        "1.7",
        &[
            catalogue,
            PAGES,
            PAGE,
            root,
            leaf,
            specification,
            specification,
            "[1 2]",
        ],
    );
    let written = Reference::new(7);
    changing(&mut draft).write(
        written,
        Dictionary::new().with("Type", "Filespec").with("F", 5_i64),
    );
    assert_eq!(
        checked(&draft, &[7]),
        Err(refusal(written, "/F", "FileSpecification", Rule::Mistyped))
    );
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: reference (the
/// Arlington PDF Model's files, read apart from the generator: each row's
/// key, its types, its versions, its links, whether it is inheritable).
///
/// Every row of every file of the model has its entry in the table the
/// crate compiles in.
#[test]
fn every_row_of_the_model_has_its_entry_in_the_table() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/data/arlington/tsv");
    let version = |text: &str| Version::read(text.as_bytes()).expect("a version");
    let mut rows = 0;
    for entry in std::fs::read_dir(directory).expect("the model") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("a name")
            .to_owned();
        let definition = table::find(&name).unwrap_or_else(|| panic!("no type {name}"));
        let source = std::fs::read_to_string(&path).expect("a file");
        let lines: Vec<&str> = source.lines().skip(1).collect();
        assert_eq!(definition.rows.len(), lines.len(), "{name}");
        for (line, row) in lines.iter().zip(definition.rows) {
            let columns: Vec<&str> = line.split('\t').collect();
            let key = match row.key {
                Key::Name(key) => key.to_owned(),
                Key::Index(index) => index.to_string(),
                Key::Repeat(index) => format!("{index}*"),
                Key::Any => "*".to_owned(),
            };
            assert_eq!(key, columns[0], "{name}");
            let basics: Vec<&str> = columns[1]
                .split(';')
                .map(|kind| {
                    kind.rsplit(',')
                        .next()
                        .unwrap_or(kind)
                        .trim_end_matches(')')
                })
                .collect();
            let words: Vec<&str> = row
                .kinds
                .iter()
                .map(|kind| basic_word(kind.basic))
                .collect();
            assert_eq!(words, basics, "{name} {key}");
            if !columns[2].starts_with("fn:") {
                assert_eq!(row.since, version(columns[2]), "{name} {key}");
            }
            assert_eq!(
                row.deprecated,
                Some(columns[3])
                    .filter(|text| !text.is_empty())
                    .map(version),
                "{name} {key}"
            );
            match columns[4] {
                "TRUE" => assert_eq!(row.required, Expression::True, "{name} {key}"),
                "FALSE" => assert_eq!(row.required, Expression::False, "{name} {key}"),
                _ => {}
            }
            assert_eq!(row.inheritable, columns[6] == "TRUE", "{name} {key}");
            for link in row.kinds.iter().flat_map(|kind| kind.links) {
                assert!(
                    columns[10].contains(link) && table::find(link).is_some(),
                    "{name} {key} {link}"
                );
            }
            rows += 1;
        }
    }
    assert_eq!((rows, table::TYPES.len()), (3964, 613));
}

/// The model's word for `basic`.
fn basic_word(basic: Basic) -> &'static str {
    match basic {
        Basic::Array => "array",
        Basic::Bitmask => "bitmask",
        Basic::Boolean => "boolean",
        Basic::Date => "date",
        Basic::Dictionary => "dictionary",
        Basic::Integer => "integer",
        Basic::Matrix => "matrix",
        Basic::Name => "name",
        Basic::NameTree => "name-tree",
        Basic::Null => "null",
        Basic::Number => "number",
        Basic::NumberTree => "number-tree",
        Basic::Rectangle => "rectangle",
        Basic::Stream => "stream",
        Basic::String => "string",
        Basic::StringAscii => "string-ascii",
        Basic::StringByte => "string-byte",
        Basic::StringText => "string-text",
    }
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: reference (Kleene's
/// strong three-valued logic, the truth tables of conjunction and
/// disjunction).
#[test]
fn conditions_combine_by_kleene_s_logic() {
    let values = [Some(true), Some(false), None];
    let mut conjunctions = Vec::new();
    let mut disjunctions = Vec::new();
    for one in values {
        for two in values {
            conjunctions.push(all([one, two].into_iter()));
            disjunctions.push(any([one, two].into_iter()));
        }
    }
    let (t, f, u) = (Some(true), Some(false), None);
    assert_eq!(conjunctions, [t, f, u, f, f, f, u, f, u]);
    assert_eq!(disjunctions, [t, t, t, t, f, u, t, u, u]);
}

/// Verifies: REQ-PDF-228. Technique: equivalence classes. Oracle:
/// specification (the model's `INTERNAL_GRAMMAR.md`: the six comparisons,
/// integers in place of numbers, names and strings compared for
/// equality).
#[test]
fn comparisons_order_numbers_and_match_the_rest() {
    let two = Object::Integer(2);
    let half = Object::Real(Real::new(2.5).expect("finite"));
    let name = Object::from("Wipe");
    let comparisons = [
        Comparison::Equal,
        Comparison::Unequal,
        Comparison::LessOrEqual,
        Comparison::GreaterOrEqual,
    ];
    let of_two: Vec<Option<bool>> = comparisons
        .iter()
        .map(|each| compare(&two, *each, Value::Real(2.5)))
        .collect();
    assert_eq!(of_two, [Some(false), Some(true), Some(true), Some(false)]);
    assert_eq!(
        compare(&half, Comparison::GreaterOrEqual, Value::Integer(2)),
        Some(true)
    );
    assert_eq!(
        compare(&name, Comparison::Unequal, Value::Name("Wipe")),
        Some(false)
    );
    assert_eq!(
        compare(&name, Comparison::LessOrEqual, Value::Name("Wipe")),
        None
    );
    assert_eq!(compare(&name, Comparison::Equal, Value::Integer(1)), None);
    assert_eq!(
        compare(&name, Comparison::Equal, Value::Boolean(true)),
        None
    );
    assert_eq!(
        compare(&Object::from(true), Comparison::Equal, Value::Boolean(true)),
        Some(true)
    );
    assert_eq!(
        compare(&text("M"), Comparison::Equal, Value::String("M")),
        Some(true)
    );
    assert_eq!(compare(&two, Comparison::Equal, Value::Any), Some(true));
    let filters = Object::Array(vec![Object::from("FlateDecode"), Object::from("DCTDecode")]);
    assert!(contains(&filters, Value::Name("DCTDecode")) && contains(&name, Value::Name("Wipe")));
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: specification
/// (the model's `INTERNAL_GRAMMAR.md`: PDF names without a slash, strings
/// in quotes, `true`, `false`, `null`; `*` no value but a wildcard).
#[test]
fn every_value_of_the_model_is_the_object_it_writes() {
    let values = [
        Value::Name("Page"),
        Value::String("Marked"),
        Value::Integer(-3),
        Value::Real(0.5),
        Value::Boolean(false),
        Value::Any,
    ];
    let objects: Vec<Option<Object>> = values.into_iter().map(object_of).collect();
    assert_eq!(
        objects,
        [
            Some(Object::Name(Name::new(b"Page"))),
            Some(Object::String(String::new(b"Marked"))),
            Some(Object::Integer(-3)),
            Some(Object::Real(Real::new(0.5).expect("finite"))),
            Some(Object::Boolean(false)),
            None,
        ]
    );
}

/// Verifies: REQ-PDF-228. Technique: equivalence classes and boundary.
/// Oracle: specification (ISO 32000-2 section 7.9.4 and its example
/// `D:199812231952-08'00`).
#[test]
fn a_date_is_read_as_section_7_9_4_writes_it() {
    let good = [
        "D:199812231952-08'00",
        "D:2026",
        "D:202612",
        "D:20261227120000Z",
        "D:20261227120000Z00'00'",
        "D:20261227120000+01",
        "D:20261227120000+01'",
        "D:20261227120000-23'59",
        "D:19991231235959",
    ];
    let bad = [
        "20261227",
        "D:202",
        "D:20261",
        "D:20261327",
        "D:20261200",
        "D:2026122724",
        "D:202612271260",
        "D:20261227120060",
        "D:2026122712Z",
        "D:20261227120000+24",
        "D:20261227120000+01'60",
        "D:20261227120000+01'0",
        "D:20261227120000+01:00",
        "D:20261227120000x",
        "D:2026122712000000000",
    ];
    assert!(
        good.iter().all(|each| date(each.as_bytes())),
        "every good date"
    );
    let accepted: Vec<&&str> = bad.iter().filter(|each| date(each.as_bytes())).collect();
    assert_eq!(accepted, Vec::<&&str>::new());
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: reference
/// (`TestGrammar`'s `recommended_link_for_object`, `ParseObjects.cpp` lines
/// 219 to 267 at the pinned commit).
#[test]
fn a_key_scores_as_testgrammar_scores_it() {
    let cases = [
        (Key::Name("Subtype"), false, Verdict::Admitted, false, -80),
        (Key::Name("Parent"), false, Verdict::Admitted, true, -80),
        (Key::Index(0), true, Verdict::Admitted, true, -60),
        (Key::Index(0), true, Verdict::Admitted, false, -20),
        (Key::Name("Rect"), false, Verdict::Admitted, true, -10),
        (Key::Name("Rect"), false, Verdict::Admitted, false, -4),
        (Key::Name("Type"), false, Verdict::Refused, false, 10),
        (Key::Index(0), true, Verdict::Refused, false, 7),
        (Key::Name("Parent"), false, Verdict::Refused, true, 5),
        (Key::Name("S"), false, Verdict::Mistyped, false, 20),
        (Key::Index(0), true, Verdict::Mistyped, false, 3),
        (Key::Index(0), false, Verdict::Mistyped, false, 1),
    ];
    for (key, array, verdict, required, score) in cases {
        assert_eq!(
            points(key, array, verdict, required),
            score,
            "{key:?} {verdict:?}"
        );
    }
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 63: `[/ICCBased stream]` is an ICC-based colour
/// space, `/N` its required number of components).
#[test]
fn an_array_s_type_is_chosen_by_its_first_element() {
    let mut draft = one_page("1.7");
    let profile = changing(&mut draft)
        .create(Stream::new(Dictionary::new().with("N", 1_i64), vec![0_u8]))
        .expect("a number");
    let picture = changing(&mut draft)
        .create(Stream::new(
            Dictionary::new()
                .with("Subtype", "Image")
                .with("Width", 1_i64)
                .with("Height", 1_i64)
                .with("BitsPerComponent", 8_i64)
                .with(
                    "ColorSpace",
                    vec![Object::from("ICCBased"), Object::Reference(profile)],
                ),
            vec![0_u8],
        ))
        .expect("a number");
    let resources = Dictionary::new().with("XObject", Dictionary::new().with("Im1", picture));
    changing(&mut draft).write(PAGE_REFERENCE, page().with("Resources", resources));
    assert_eq!(
        checked(&draft, &[3, picture.number, profile.number]),
        Ok(())
    );
    changing(&mut draft).write(profile, Stream::new(Dictionary::new(), vec![0_u8]));
    assert_eq!(
        checked(&draft, &[3, picture.number, profile.number]),
        Err(refusal(profile, "/N", "ICCProfileStream", Rule::Missing))
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (section 7.5.2: the versions a header names, 1.0 to 1.7 and 2.0).
#[test]
fn every_version_is_written_as_its_header_writes_it() {
    let versions = [
        Version::Pdf10,
        Version::Pdf11,
        Version::Pdf12,
        Version::Pdf13,
        Version::Pdf14,
        Version::Pdf15,
        Version::Pdf16,
        Version::Pdf17,
        Version::Pdf20,
    ];
    let read: Vec<Version> = versions
        .iter()
        .map(|version| Version::read(written(*version).as_bytes()).expect("a version"))
        .collect();
    assert_eq!(read, versions);
}

/// Verifies: REQ-PDF-228. Technique: equivalence classes. Oracle:
/// specification (the model's `INTERNAL_GRAMMAR.md`: `fn:IsPresent`, `@`
/// of an array's element by its index, a key absent taken as its default,
/// the version predicates).
#[test]
fn a_condition_reads_keys_elements_defaults_and_versions() {
    let draft = draft(
        "1.5",
        &[
            CATALOGUE,
            PAGES,
            PAGE,
            "<< >>\nstream\n\nendstream",
            "/Image",
        ],
    );
    let walk = Walk::new(Source::Draft(&draft), BTreeMap::new());
    let image = table::find("XObjectImage").expect("a type");
    let items = [Object::Integer(4), Object::Null];
    let array = Holder::Array(&items);
    assert_eq!(
        walk.evaluate(&Expression::Present("0"), array, image),
        Some(true)
    );
    assert_eq!(
        walk.evaluate(&Expression::Present("1"), array, image),
        Some(false)
    );
    let mask = Expression::Compare("ImageMask", Comparison::Equal, Value::Boolean(false));
    let empty = Dictionary::new();
    let none = Holder::Dictionary(&empty);
    assert_eq!(
        walk.evaluate(&mask, none, image),
        Some(true),
        "ImageMask's default"
    );
    let referred = Dictionary::new()
        .with("Subtype", Reference::new(5))
        .with("Filter", Reference::new(4));
    let referring = Holder::Dictionary(&referred);
    let subtype = Expression::Compare("Subtype", Comparison::Equal, Value::Name("Image"));
    let filter = Expression::Compare("Filter", Comparison::Equal, Value::Name("JPXDecode"));
    assert_eq!(walk.evaluate(&subtype, referring, image), Some(true));
    assert_eq!(
        walk.evaluate(&filter, referring, image),
        None,
        "a stream is no name"
    );
    assert_eq!(walk.evaluate(&Expression::Unknown, none, image), None);
    let versions = [
        Expression::Since(Version::Pdf15, &Expression::True),
        Expression::Since(Version::Pdf16, &Expression::True),
        Expression::Before(Version::Pdf16, &Expression::True),
        Expression::Before(Version::Pdf15, &Expression::True),
        Expression::Only(Version::Pdf15, &Expression::Not(&Expression::False)),
        Expression::Only(Version::Pdf14, &Expression::True),
        Expression::All(&[Expression::True, Expression::Unknown]),
        Expression::Any(&[Expression::True, Expression::Unknown]),
        Expression::Contains("Filter", Value::Name("JPXDecode")),
    ];
    let read: Vec<Option<bool>> = versions
        .iter()
        .map(|each| walk.evaluate(each, none, image))
        .collect();
    let (t, f, u) = (Some(true), Some(false), None);
    assert_eq!(read, [t, f, t, f, t, f, u, t, f]);
}

/// Verifies: REQ-PDF-228. Technique: equivalence classes. Oracle:
/// reference (`TestGrammar`'s lookup of a row's key: a dictionary's by
/// name, an array's by the index a key starts with, none of a wildcard).
#[test]
fn a_row_reads_its_key_as_testgrammar_looks_it_up() {
    let dictionary = Dictionary::new().with("Rect", 1_i64);
    let items = [Object::Integer(7), Object::Integer(8)];
    let found = [
        Holder::Dictionary(&dictionary).at(Key::Name("Rect")),
        Holder::Dictionary(&dictionary).at(Key::Index(0)),
        Holder::Array(&items).at(Key::Repeat(1)),
        Holder::Array(&items).at(Key::Any),
    ];
    assert_eq!(
        found,
        [
            Some(&Object::Integer(1)),
            None,
            Some(&Object::Integer(8)),
            None
        ]
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (decision 0254 §6: a save is refused for no lapse of the original; ISO
/// 32000-2 Table 30: a kid of the page tree is a dictionary).
#[test]
fn a_carried_kid_of_the_page_tree_that_is_no_dictionary_is_passed_over() {
    let pages = "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 1 >>";
    let mut draft = draft("1.7", &[CATALOGUE, pages, PAGE, "7"]);
    let annotation = changing(&mut draft)
        .create(
            Dictionary::new()
                .with("Subtype", "Square")
                .with("Rect", integers(&[0, 0, 1, 1])),
        )
        .expect("a number");
    changing(&mut draft).write(
        PAGE_REFERENCE,
        page().with("Annots", vec![Object::Reference(annotation)]),
    );
    assert_eq!(checked(&draft, &[3, annotation.number]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Table 210: a URI action's `/URI` is an ASCII string).
#[test]
fn a_link_s_uri_is_ascii() {
    let mut draft = one_page("1.7");
    let link = |uri: &[u8]| {
        let action = Dictionary::new()
            .with("S", "URI")
            .with("URI", Object::String(String::new(uri)));
        Dictionary::new()
            .with("Subtype", "Link")
            .with("Rect", integers(&[0, 0, 1, 1]))
            .with("A", action)
    };
    let annotation = changing(&mut draft)
        .create(link(b"https://\xc3\xa9.example"))
        .expect("a number");
    changing(&mut draft).write(
        PAGE_REFERENCE,
        page().with("Annots", vec![Object::Reference(annotation)]),
    );
    assert_eq!(
        checked(&draft, &[3, annotation.number]),
        Err(refusal(annotation, "/A/URI", "ActionURI", Rule::Mistyped))
    );
    changing(&mut draft).write(annotation, link(b"https://example.org"));
    assert_eq!(checked(&draft, &[3, annotation.number]), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 section 7.9.5 and 7.3.10: a rectangle's four numbers, each
/// may be an indirect object).
#[test]
fn a_rectangle_s_number_may_be_indirect() {
    let mut draft = one_page("1.7");
    let height = changing(&mut draft)
        .create(Object::Integer(792))
        .expect("a number");
    let name = changing(&mut draft)
        .create(Object::from("Tall"))
        .expect("a number");
    let with = |last: Reference| {
        let numbers = vec![
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(612),
            Object::Reference(last),
        ];
        page().with("MediaBox", numbers)
    };
    changing(&mut draft).write(PAGE_REFERENCE, with(height));
    assert_eq!(checked(&draft, &[3, height.number]), Ok(()));
    changing(&mut draft).write(PAGE_REFERENCE, with(name));
    assert_eq!(
        checked(&draft, &[3, name.number]),
        Err(refusal(
            PAGE_REFERENCE,
            "/MediaBox",
            "PageObject",
            Rule::Mistyped
        ))
    );
}

/// Verifies: REQ-PDF-228. Technique: equivalence classes. Oracle:
/// specification (section 7.3.10: a reference to no object is the null
/// object; a stream is read as its dictionary).
#[test]
fn a_value_is_read_as_what_it_refers_to() {
    let missing = Object::Reference(Reference::new(99));
    let dictionary = Dictionary::new();
    let integer = Object::Integer(1);
    assert_eq!(View::of(&missing, None, true).object(), Some(&Object::Null));
    assert_eq!(View::of(&missing, None, false).object(), None);
    assert_eq!(View::Stream(&dictionary).object(), None);
    assert!(View::Direct(&integer).holder().is_none());
    assert!(matches!(
        View::Stream(&dictionary).holder(),
        Some(Holder::Dictionary(_))
    ));
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: specification
/// (the model's `INTERNAL_GRAMMAR.md`: `TRUE` an indirect reference,
/// `fn:MustBeDirect()` a direct object, each with a condition only where
/// it holds; a tree's row of its values, not its root).
#[test]
fn a_value_is_held_direct_or_indirect_as_its_row_asks() {
    let draft = one_page("1.7");
    let walk = Walk::new(Source::Draft(&draft), BTreeMap::new());
    let definition = table::find("PageObject").expect("a type");
    let frame = Frame {
        definition,
        judged: Some(3),
        depth: 0,
    };
    let empty = Dictionary::new();
    let holder = Holder::Dictionary(&empty);
    let reference = Object::Reference(Reference::new(2));
    let direct = Object::Dictionary(Dictionary::new());
    let asked = [
        (Indirection::Either, Basic::Dictionary),
        (Indirection::Indirect, Basic::Dictionary),
        (Indirection::Direct, Basic::Dictionary),
        (
            Indirection::IndirectWhere(&Expression::True),
            Basic::Dictionary,
        ),
        (
            Indirection::DirectWhere(&Expression::True),
            Basic::Dictionary,
        ),
        (
            Indirection::DirectWhere(&Expression::False),
            Basic::Dictionary,
        ),
        (Indirection::Direct, Basic::NameTree),
    ];
    let judged: Vec<(Result<(), Rule>, Result<(), Rule>)> = asked
        .iter()
        .map(|(indirection, basic)| {
            let kind = Kind {
                basic: *basic,
                indirection: *indirection,
                ..Kind::BASE
            };
            let one = walk.judge(holder, &kind, &reference, View::Direct(&direct), frame);
            let two = walk.judge(holder, &kind, &direct, View::Direct(&direct), frame);
            (one, two)
        })
        .collect();
    assert_eq!(
        judged,
        [
            (Ok(()), Ok(())),
            (Ok(()), Err(Rule::NotIndirect)),
            (Err(Rule::NotDirect), Ok(())),
            (Ok(()), Err(Rule::NotIndirect)),
            (Err(Rule::NotDirect), Ok(())),
            (Ok(()), Ok(())),
            (Ok(()), Ok(())),
        ]
    );
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: reference
/// (`TestGrammar`'s `recommended_link_for_object`, `ParseObjects.cpp` lines
/// 151 to 156: an array as long as a type's rows, its last a wildcard,
/// scores 20 for it).
#[test]
fn an_array_as_long_as_a_wildcard_type_scores_for_it() {
    let draft = one_page("1.7");
    let walk = Walk::new(Source::Draft(&draft), BTreeMap::new());
    let universal = table::find("_UniversalArray").expect("a type");
    let one = [Object::Integer(1)];
    let two = [Object::Integer(1), Object::Integer(2)];
    assert_eq!(
        (
            walk.score(universal, Holder::Array(&one)),
            walk.score(universal, Holder::Array(&two))
        ),
        (-20, 0)
    );
}

/// What the check says of the file `crate::whole` writes of `objects`,
/// numbered from 1, the first the catalogue, the last the document
/// information, read afresh.
fn checked_whole(objects: &[Indirect]) -> Result<(), Broken> {
    let information = Reference::new(u32::try_from(objects.len()).expect("few objects"));
    let trailer = Dictionary::new()
        .with("Root", Reference::new(1))
        .with("Info", information);
    let bytes = crate::whole::whole("1.7", objects, trailer).expect("a file");
    let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
    check_whole(&Document::read(bytes, context).expect("a document"), None)
}

/// The objects of a whole file of one page, its content stream, and
/// `information`.
fn whole_page(page: Dictionary, information: Dictionary) -> Vec<Indirect> {
    vec![
        Dictionary::new()
            .with("Type", "Catalog")
            .with("Pages", Reference::new(2))
            .into(),
        Dictionary::new()
            .with("Type", "Pages")
            .with("Kids", vec![Object::Reference(PAGE_REFERENCE)])
            .with("Count", 1_i64)
            .into(),
        page.with("Contents", Reference::new(4)).into(),
        Stream::new(Dictionary::new(), b"q Q".to_vec()).into(),
        information.into(),
    ]
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (ISO 32000-2 Tables 29, 30, 31 and 349; section 7.5.7 and 7.5.8: the
/// object streams and the stream of cross references are the file's
/// structure).
#[test]
fn a_whole_file_of_a_page_as_the_standard_defines_it_is_accepted() {
    let information = Dictionary::new().with("Producer", text("atomos"));
    assert_eq!(checked_whole(&whole_page(page(), information)), Ok(()));
}

/// Verifies: REQ-PDF-228. Technique: example. Oracle: specification
/// (decision 0254 §6: a file written whole has nothing of an earlier
/// file; ISO 32000-2 Table 31: `/Resources` is required).
#[test]
fn every_object_of_a_whole_file_is_judged_as_new() {
    let mut bare = page();
    bare.remove(b"Resources");
    assert_eq!(
        checked_whole(&whole_page(bare, Dictionary::new())),
        Err(refusal(
            PAGE_REFERENCE,
            "/Resources",
            "PageObject",
            Rule::Missing
        ))
    );
    let mut objects = whole_page(page(), Dictionary::new());
    objects.insert(4, Dictionary::new().with("Type", "Annot").into());
    assert_eq!(
        checked_whole(&objects),
        Err(Broken {
            object: 5,
            key: None,
            definition: None,
            rule: Rule::Unreached,
        })
    );
}

/// A value of a page's `/MediaBox`, of any of the kinds a writer could
/// give it.
fn media_boxes() -> impl Strategy<Value = Object> {
    let element = prop_oneof![
        (-1000_i64..1000).prop_map(Object::Integer),
        (-1000_i64..1000).prop_map(|tenths| Object::Real(
            Real::new(f64::from(i32::try_from(tenths).unwrap_or(0)) / 10.0).expect("finite")
        )),
        Just(Object::from("Letter")),
        Just(Object::Null),
    ];
    // A null alone is no value: it removes the entry (section 7.3.7).
    prop_oneof![
        prop::collection::vec(element, 0..7).prop_map(Object::Array),
        (-1000_i64..1000).prop_map(Object::Integer),
        Just(Object::from("Letter")),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-228. Technique: property. Oracle: specification
    /// (ISO 32000-2 section 7.9.5: a rectangle is an array of four
    /// numbers).
    #[test]
    fn a_page_s_media_box_is_accepted_exactly_when_it_is_four_numbers(media_box in media_boxes()) {
        let mut draft = one_page("1.7");
        changing(&mut draft).write(PAGE_REFERENCE, page().with("MediaBox", media_box.clone()));
        let rectangle = matches!(&media_box, Object::Array(items)
            if items.len() == 4 && items.iter().all(|item| matches!(item, Object::Integer(_) | Object::Real(_))));
        let expected = if rectangle {
            Ok(())
        } else {
            Err(refusal(PAGE_REFERENCE, "/MediaBox", "PageObject", Rule::Mistyped))
        };
        prop_assert_eq!(checked(&draft, &[3]), expected);
    }
}
