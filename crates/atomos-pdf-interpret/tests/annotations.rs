// SPDX-License-Identifier: Apache-2.0

//! A page's boxes and its annotations: the crop box within the media box
//! the list is clipped to, content streams whose filters broke off, and
//! each annotation's appearance -- its state, its matrix, its box mapped
//! onto its rectangle -- drawn where its optional content shows it.

mod common;

use std::sync::Arc;

use atomos_budget::Stored;
use atomos_paint::kurbo::{Rect, Shape as _};
use atomos_paint::list::Kind;
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Interpretation, Purpose, interpret};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;

use common::{Pdf, interpreted, shape, walk};

/// `bytes` with the first `from` written as `to`, of the same length, so
/// that the file's cross-reference table still points at its objects.
fn swapped(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len(), "a swap keeps the file's offsets");
    let at = bytes
        .windows(from.len())
        .position(|window| window == from)
        .expect("the bytes to swap");
    let mut swapped = bytes.to_vec();
    swapped[at..at + to.len()].copy_from_slice(to);
    swapped
}

/// The page of the file `bytes` interpreted for the screen.
fn interpreted_bytes(bytes: Vec<u8>) -> Arc<Stored<Interpretation>> {
    let context = common::context();
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = Arc::new(Document::read(bytes, context).expect("the test's file reads"));
    interpret(&document, &fonts, 0, Purpose::Display).expect("the file has its page")
}

/// The boxes of the page's fills in the list's space, in the order drawn.
fn fills(interpretation: &Interpretation) -> Vec<Rect> {
    walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item)| match &item.kind {
            Kind::Fill {
                path, transform, ..
            } => Some(transform.transform_rect_bbox(path.bounding_box())),
            _ => None,
        })
        .collect()
}

/// Whether two rectangles lie within a millionth of a point.
fn same_rect(got: Rect, wanted: Rect) -> bool {
    (got.x0 - wanted.x0).abs() < 1e-6
        && (got.y0 - wanted.y0).abs() < 1e-6
        && (got.x1 - wanted.x1).abs() < 1e-6
        && (got.y1 - wanted.y1).abs() < 1e-6
}

/// Verifies: REQ-PDF-244. Technique: decision table (a crop box and a
/// media box; a crop box alone; neither). Oracle: specification (ISO
/// 32000-2 section 14.11.2: the crop box is clipped to the media box,
/// and is the media box where the file gives none; a page without either
/// is not clipped).
#[test]
fn a_page_is_clipped_to_its_crop_box_within_its_media_box() {
    let both = interpreted(&Pdf::page(b"0 0 1 1 re f", "/CropBox [50 50 300 300]"));
    let (_, clip) = walk(&both.list.items)[0];
    let Kind::Clip { path, .. } = &clip.kind else {
        panic!("the page's clip");
    };
    assert_eq!(path.bounding_box(), Rect::new(50.0, 50.0, 200.0, 200.0));

    let file = Pdf::page(b"0 0 1 1 re f", "/CropBox [0 0 50 40]").bytes();
    let crop = interpreted_bytes(swapped(&file, b"/MediaBox", b"/MediaBoz"));
    let (_, clip) = walk(&crop.list.items)[0];
    let Kind::Clip { path, .. } = &clip.kind else {
        panic!("the page's clip");
    };
    assert_eq!(path.bounding_box(), Rect::new(0.0, 0.0, 50.0, 40.0));

    let file = Pdf::page(b"0 0 1 1 re f", "").bytes();
    let neither = interpreted_bytes(swapped(&file, b"/MediaBox", b"/MediaBoz"));
    let drawn = walk(&neither.list.items);
    assert_eq!(drawn.len(), 1);
    assert_eq!(common::kind(drawn[0].1), "fill");
    assert_eq!(drawn[0].0, 0);
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning (a content
/// stream whose filter breaks off). Oracle: specification (the crate's
/// rule: a stream drawn as far as it was decoded, said with the bytes it
/// was decoded to and its object).
#[test]
fn a_content_stream_whose_filter_broke_off_is_drawn_so_far_and_said() {
    let mut pdf = Pdf::page(b"", "");
    // `0 0 1 1 re f` in hexadecimal, then a byte no digit is.
    let stream = pdf.stream("/Filter /ASCIIHexDecode", b"302030203120312072652066 zz");
    assert_eq!(stream, 5);
    let interpretation = interpreted_bytes(swapped(&pdf.bytes(), b"/Contents 4", b"/Contents 5"));
    assert_eq!(shape(&interpretation), [(0, "fill", 0..12)]);
    let findings = interpretation.findings.kept();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, Code::ContentBroken);
    assert_eq!(findings[0].provenance.bytes, 0..12);
    assert_eq!(findings[0].object.map(|object| object.number), Some(5));
}

/// A page with one annotation whose dictionary says `annotation` beside
/// its type and subtype, after `objects` were added: objects 5 on.
fn annotated(annotation: &str, objects: &[(&str, &[u8])]) -> Pdf {
    let mut pdf = Pdf::page(
        b"",
        &format!("/Annots [<< /Type /Annot /Subtype /Square {annotation} >>]"),
    );
    for (dictionary, data) in objects {
        pdf.stream(dictionary, data);
    }
    pdf
}

/// A form of a 10 by 10 box filling `square`.
const SQUARE: &str = "/Type /XObject /Subtype /Form /BBox [0 0 10 10]";

/// Verifies: REQ-PDF-244. Technique: equivalence partitioning (an
/// appearance chosen by its state; no state; a state the appearances lack;
/// an appearance of neither kind; none; no rectangle). Oracle:
/// specification (ISO 32000-2 section 12.5.5: `/N` a stream or a
/// dictionary of states `/AS` chooses from; an annotation drawn needs its
/// `/Rect`).
#[test]
fn an_annotation_is_drawn_by_its_appearance_state() {
    let objects: [(&str, &[u8]); 2] = [(SQUARE, b"0 0 10 10 re f"), (SQUARE, b"0 0 5 5 re f")];
    let states = "/Rect [10 10 30 30] /AP << /N << /On 5 0 R /Off 6 0 R >> >>";
    let on = interpreted(&annotated(&format!("{states} /AS /On"), &objects));
    let drawn = fills(&on);
    assert_eq!(drawn.len(), 1);
    assert!(
        same_rect(drawn[0], Rect::new(10.0, 10.0, 30.0, 30.0)),
        "{drawn:?}"
    );
    let off = interpreted(&annotated(&format!("{states} /AS /Off"), &objects));
    let drawn = fills(&off);
    assert_eq!(drawn.len(), 1);
    assert!(
        same_rect(drawn[0], Rect::new(10.0, 10.0, 20.0, 20.0)),
        "{drawn:?}"
    );

    for annotation in [
        states.to_owned(),
        format!("{states} /AS /Gone"),
        "/Rect [10 10 30 30] /AP << /N 5 >>".to_owned(),
        "/Rect [10 10 30 30]".to_owned(),
        "/AP << /N 5 0 R >>".to_owned(),
    ] {
        let interpretation = interpreted(&annotated(&annotation, &objects));
        assert_eq!(fills(&interpretation), [], "{annotation}");
        assert_eq!(interpretation.findings.kept(), [], "{annotation}");
    }
}

/// Verifies: REQ-PDF-244. Technique: equivalence partitioning (an
/// appearance turned by its matrix; one whose box has no area; one with no
/// box). Oracle: specification (ISO 32000-2 section 12.5.5, Algorithm 8.1:
/// the box taken by `/Matrix`, its bounds mapped onto `/Rect`; a box of no
/// area maps onto nothing).
#[test]
fn an_appearances_box_after_its_matrix_is_mapped_onto_its_rectangle() {
    let turned = interpreted(&annotated(
        "/Rect [10 10 30 50] /AP << /N 5 0 R >>",
        &[(
            "/Type /XObject /Subtype /Form /BBox [0 0 10 20] /Matrix [0 1 -1 0 0 0]",
            b"0 0 10 20 re f",
        )],
    ));
    let drawn = fills(&turned);
    assert_eq!(drawn.len(), 1);
    assert!(
        same_rect(drawn[0], Rect::new(10.0, 10.0, 30.0, 50.0)),
        "{drawn:?}"
    );

    for dictionary in [
        "/Type /XObject /Subtype /Form /BBox [0 0 0 10]",
        "/Type /XObject /Subtype /Form",
    ] {
        let flat = interpreted(&annotated(
            "/Rect [10 10 30 50] /AP << /N 5 0 R >>",
            &[(dictionary, b"0 0 10 20 re f")],
        ));
        assert_eq!(fills(&flat), [], "{dictionary}");
    }
}

/// A page with one annotation of the optional content group 5, `off` in
/// the default configuration where it is.
fn optional_annotation(off: bool) -> Pdf {
    let mut pdf = annotated("/Rect [10 10 30 30] /OC 5 0 R /AP << /N 6 0 R >>", &[]);
    pdf.object(b"<< /Type /OCG /Name (layer) >>");
    pdf.stream(SQUARE, b"0 0 10 10 re f");
    let off = if off { "/OFF [5 0 R]" } else { "" };
    pdf.catalogue = format!("/OCProperties << /OCGs [5 0 R] /D << {off} >> >>");
    pdf
}

/// Verifies: REQ-PDF-244. Technique: decision table (the annotation's
/// group on or off). Oracle: specification (ISO 32000-2 section 12.5.2,
/// Table 166: an annotation's `/OC` hides it where its group is off).
#[test]
fn an_annotation_of_optional_content_is_drawn_where_its_group_shows() {
    let shown = interpreted(&optional_annotation(false));
    let drawn = fills(&shown);
    assert_eq!(drawn.len(), 1);
    assert!(
        same_rect(drawn[0], Rect::new(10.0, 10.0, 30.0, 30.0)),
        "{drawn:?}"
    );
    let hidden = interpreted(&optional_annotation(true));
    assert_eq!(fills(&hidden), []);
    assert_eq!(hidden.findings.kept(), []);
}
