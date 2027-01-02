// SPDX-License-Identifier: Apache-2.0

//! "Save a clean copy": what the trailer reaches, numbered anew, in object
//! streams, proven by a fresh read; never of a signed document.

mod common;

use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_write::clean::{Uncopied, clean_copy};
use atomos_pdf_write::draft::Draft;
use atomos_pdf_write::object::{self, Dictionary, Indirect, Object, Reference, read_indirect};
use atomos_pdf_write::permissions::Forbidden;
use atomos_pdf_write::reopen::{Reopen, Unopened};

use common::files::{REOPEN, Section, edited, file, misplaced, one_page, open};

/// Verifies: REQ-PDF-233. Technique: example. Oracle: the objects the
/// catalogue reaches, counted by hand: catalogue, page tree, page, and the
/// three object streams and cross-reference stream a whole file adds
/// beyond them are not objects of the document's.
#[test]
fn a_clean_copy_holds_what_the_trailer_reaches_and_one_revision() {
    // Object 4 is reached from nothing.
    let original = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /Garbage true >>",
        ],
        Section::Table,
    );
    let mut draft = Draft::new(open(&original));
    let note = edited(&mut draft)
        .create(Dictionary::new().with("Title", object::String::text("Note")))
        .expect("a number");
    edited(&mut draft).set_information(note);
    let copy = clean_copy(&draft, &REOPEN).expect("a copy");
    let document = &copy.document;
    let catalogue = document.cross_reference().catalogue();
    let reached: Vec<Indirect> = (1..=4)
        .filter_map(|number| read_indirect(document.cross_reference(), Reference::new(number)).ok())
        .collect();
    assert_eq!(
        (
            document.revisions().len(),
            document.page_count(),
            catalogue.number,
            reached.len(),
            reached.contains(&Indirect::from(Dictionary::new().with("Garbage", true))),
            reached.contains(&Indirect::from(
                Dictionary::new().with("Title", object::String::text("Note"))
            )),
            copy.bytes
                .as_ref()
                .starts_with(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"),
        ),
        (1, 1, 1, 4, false, true, true)
    );
}

/// Verifies: REQ-PDF-233. Technique: example. Oracle: section 12.8's
/// signature field, a `/Sig` field with a value.
#[test]
fn a_signed_document_is_given_no_clean_copy() {
    let signed = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /T (parent) /Kids [5 0 R] >>",
            "<< /FT /Sig /T (signature) /Parent 4 0 R /V 6 0 R >>",
            "<< /Type /Sig /Filter /Adobe.PPKLite >>",
        ],
        Section::Table,
    );
    let unsigned = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /FT /Sig /T (empty) /Kids [4 0 R] >>",
        ],
        Section::Table,
    );
    let permitted = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R /Perms << /DocMDP 3 0 R >> >>",
            "<< /Type /Pages /Kids [] /Count 0 >>",
            "<< /Type /Sig >>",
        ],
        Section::Stream,
    );
    assert!(matches!(
        clean_copy(&Draft::new(open(&signed)), &REOPEN),
        Err(Uncopied::Forbidden(Forbidden::Signed { .. }))
    ));
    assert!(matches!(
        clean_copy(&Draft::new(open(&permitted)), &REOPEN),
        Err(Uncopied::Forbidden(Forbidden::Signed { .. }))
    ));
    assert!(clean_copy(&Draft::new(open(&unsigned)), &REOPEN).is_ok());
}

/// Verifies: REQ-PDF-233. Technique: partition of the forms that hold no
/// field. Oracle: section 12.7.3, a form's fields an array of its
/// dictionary: a form without one, or a form that is a stream, signs
/// nothing.
#[test]
fn a_form_without_fields_is_no_signature() {
    for form in [
        "<< /DA (/Helv 0 Tf 0 g) >>",
        "<< /Length 0 >>\nstream\n\nendstream",
    ] {
        let original = file(
            &[
                "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                form,
            ],
            Section::Table,
        );
        assert!(
            clean_copy(&Draft::new(open(&original)), &REOPEN).is_ok(),
            "{form}"
        );
    }
}

/// Verifies: REQ-PDF-233. Technique: example of a draft that holds no
/// document. Oracle: section 7.7.2, a catalogue is a dictionary: a draft
/// whose catalogue is deleted, or written as a number, gets no copy.
#[test]
fn a_draft_without_a_catalogue_gets_no_copy() {
    let catalogue = Reference::new(1);
    let mut deleted = Draft::new(open(&one_page(Section::Table)));
    edited(&mut deleted).delete(catalogue);
    let mut numbered = Draft::new(open(&one_page(Section::Table)));
    edited(&mut numbered).write(catalogue, Object::Integer(1));
    assert!(matches!(
        (
            clean_copy(&deleted, &REOPEN),
            clean_copy(&numbered, &REOPEN)
        ),
        (Err(_), Err(Uncopied::Unsaved(_)))
    ));
}

/// Verifies: REQ-PDF-233. Technique: example over more objects than one
/// object stream holds. Oracle: each object read back as the draft holds
/// it, its references renumbered by the order the copy reached them.
#[test]
fn a_copy_of_many_objects_spreads_them_over_several_object_streams() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    let mut items = Vec::new();
    for value in 0..250_i64 {
        let reference = edited(&mut draft)
            .create(Dictionary::new().with("Value", value))
            .expect("a number");
        items.push(Object::Reference(reference));
    }
    let list = edited(&mut draft)
        .create(Object::Array(items))
        .expect("a number");
    let catalogue = draft.catalogue();
    let with_list = draft
        .object(catalogue)
        .and_then(|catalogue| catalogue.dictionary().cloned())
        .expect("the catalogue")
        .with("List", list);
    edited(&mut draft).write(catalogue, with_list);
    let copy = clean_copy(&draft, &REOPEN).expect("a copy");
    let cross_reference = copy.document.cross_reference();
    let values: Vec<i64> = (1..=260)
        .filter_map(|number| read_indirect(cross_reference, Reference::new(number)).ok())
        .filter_map(|object| object.dictionary()?.get(b"Value")?.as_integer())
        .collect();
    assert_eq!(values, (0..250).collect::<Vec<_>>());
}

/// Verifies: REQ-PDF-233. Technique: example. Oracle: section 7.5.2's
/// header of a version with object streams.
#[test]
fn a_copy_s_header_is_its_document_s_version_but_object_streams_need_1_5() {
    for (version, header) in [
        ("1.2", "1.5"),
        ("1.6", "1.6"),
        ("1.7", "1.7"),
        ("2.0", "2.0"),
    ] {
        let original = String::from_utf8_lossy(&one_page(Section::Table)).replacen(
            "%PDF-1.7",
            &format!("%PDF-{version}"),
            1,
        );
        let copy = clean_copy(&Draft::new(open(original.as_bytes())), &REOPEN).expect("a copy");
        assert!(
            copy.bytes
                .as_ref()
                .starts_with(format!("%PDF-{header}\n").as_bytes()),
            "{version}"
        );
    }
}

/// Verifies: REQ-PDF-228, REQ-PDF-233. Technique: example. Oracle: ISO
/// 32000-2 Table 31, a page's `/MediaBox` a rectangle, never a name.
#[test]
fn an_unsaved_change_that_breaks_the_model_is_not_copied() {
    let mut draft = Draft::new(open(&one_page(Section::Table)));
    let page = Reference::new(3);
    let broken = draft
        .object(page)
        .and_then(|page| page.dictionary().cloned())
        .expect("the page")
        .with("MediaBox", "Letter");
    edited(&mut draft).write(page, broken);
    assert!(matches!(
        clean_copy(&draft, &REOPEN),
        Err(Uncopied::Unsaved(atomos_pdf_write::draft::Refused::Broken(
            _
        )))
    ));
}

/// A fresh read of a copy whose `startxref` names no section.
struct Misplaced;

impl Reopen for Misplaced {
    fn open(&self, bytes: Bytes) -> Result<Document, Unopened> {
        REOPEN.open(Bytes::from(misplaced(bytes.as_ref())))
    }
}

/// Verifies: REQ-PDF-233. Technique: fault injection. Oracle: a copy the
/// reader opens only by rebuilding its cross references.
#[test]
fn a_copy_the_fresh_read_had_to_repair_is_refused() {
    let draft = Draft::new(open(&one_page(Section::Table)));
    assert!(matches!(
        clean_copy(&draft, &Misplaced),
        Err(Uncopied::Repaired)
    ));
}

/// Verifies: REQ-PDF-233, REQ-PDF-237. Technique: partition of where a
/// signature's type and value stand. Oracle: ISO 32000-2 Table 226, `/FT`
/// and `/V` inherited from a field's ancestors: a parent of type `/Sig`
/// above a kid with the value is a signed signature field.
#[test]
fn a_signature_typed_by_its_parent_and_valued_by_its_kid_is_signed() {
    let signed = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /FT /Sig /T (parent) /Kids [5 0 R] >>",
            "<< /T (kid) /Parent 4 0 R /V 6 0 R >>",
            "<< /Type /Sig /Filter /Adobe.PPKLite >>",
        ],
        Section::Table,
    );
    assert!(matches!(
        clean_copy(&Draft::new(open(&signed)), &REOPEN),
        Err(Uncopied::Forbidden(Forbidden::Signed { .. }))
    ));
}

/// Verifies: REQ-PDF-233, REQ-PDF-237. Technique: state-transition, the
/// signed widget's page deleted first. Oracle: the signature stays in the
/// bytes every update keeps, so the deletion says it is lost and the
/// clean copy is still refused.
#[test]
fn a_deleted_signed_page_still_refuses_the_clean_copy() {
    let signed = file(
        &[
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] >> >>",
            "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (signature) /V 6 0 R /P 4 0 R /Rect [0 0 0 0] >>",
            "<< /Type /Sig /Filter /Adobe.PPKLite >>",
        ],
        Section::Table,
    );
    let mut draft = Draft::new(open(&signed));
    let loses = atomos_pdf_write::pages::delete(&mut draft, &[1]).expect("deleted");
    assert_eq!(
        (
            loses,
            matches!(
                clean_copy(&draft, &REOPEN),
                Err(Uncopied::Forbidden(Forbidden::Signed { .. }))
            )
        ),
        (vec![atomos_pdf_write::pages::Loses::Signatures], true)
    );
}
