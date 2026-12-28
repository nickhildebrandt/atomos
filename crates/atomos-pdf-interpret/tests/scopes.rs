// SPDX-License-Identifier: Apache-2.0

//! What one stream sets ends with it, and what is drawn once is drawn the
//! same wherever it is used: a form's `EMC`, a clip the page's content left
//! open, a `d1` outside a glyph, a glyph first shown inside hidden content,
//! an external object's own optional content, a form broken off, an image
//! under other resources, and the budget's stop past the findings kept.

mod common;

use std::collections::BTreeSet;

use atomos_budget::Resource;
use atomos_paint::kurbo::Rect;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{Item, Kind};
use atomos_pdf_interpret::finding::MOST_FINDINGS;
use atomos_pdf_syntax::diagnostic::Code;

use common::{Pdf, interpreted, interpreted_within, walk};

/// The fills of `items`, depth first.
fn filled_items(items: &[Item]) -> Vec<&Item> {
    walk(items)
        .into_iter()
        .map(|(_, item)| item)
        .filter(|item| matches!(item.kind, Kind::Fill { .. }))
        .collect()
}

/// The catalogue's optional content: the group of object `off` off.
fn off_groups(on: &str, off: u32) -> String {
    format!("/OCProperties << /OCGs [{on} {off} 0 R] /D << /OFF [{off} 0 R] >> >>")
}

/// Verifies: REQ-PDF-90, REQ-PDF-244. Technique: equivalence partitioning
/// (an `EMC` in a form within a hidden sequence). Oracle: specification
/// (section 14.6: a marked-content sequence lies within one stream; section
/// 8.11.3.2: content of a group that is off is not drawn).
#[test]
fn a_forms_end_of_marked_content_ends_no_sequence_around_it() {
    let mut pdf = Pdf::page(
        b"/OC /m BDC /Fm Do 0 0 9 9 re f EMC 0 0 2 2 re f",
        "/Resources << /Properties << /m 5 0 R >> /XObject << /Fm 6 0 R >> >>",
    );
    pdf.object(b"<< /Type /OCG /Name (off) >>");
    pdf.stream("/Type /XObject /Subtype /Form /BBox [0 0 10 10]", b"EMC");
    pdf.catalogue = off_groups("", 5);
    let interpretation = interpreted(&pdf);
    let drawn = filled_items(&interpretation.list.items);
    assert_eq!(drawn.len(), 1, "{drawn:?}");
    assert_eq!(drawn[0].bounds(), Some(Rect::new(0.0, 0.0, 2.0, 2.0)));
}

/// Verifies: REQ-PDF-246, REQ-PDF-243. Technique: boundary value analysis
/// (every unit of work, past more findings than are kept). Oracle:
/// specification (REQ-PDF-246: a page the budget stopped says so).
#[test]
fn the_budgets_stop_is_said_past_the_findings_kept() {
    let mut content = b"zz\n".repeat(MOST_FINDINGS + 50);
    content.extend_from_slice(&b"0 0 1 1 re f\n".repeat(20));
    let pdf = Pdf::page(&content, "");
    let mut past = 0;
    for left in 0_u64.. {
        assert!(left < 1 << 20, "the page never completes");
        let Some(interpretation) = interpreted_within(&pdf, Resource::Work, left) else {
            continue;
        };
        if interpretation.complete {
            break;
        }
        assert!(
            interpretation
                .findings
                .contains(Code::InterpretationExhausted),
            "{left}"
        );
        past += usize::from(interpretation.findings.not_kept() > 0);
    }
    assert!(past > 0);
}

/// Verifies: REQ-PDF-90, REQ-PDF-244. Technique: equivalence partitioning
/// (a Type 3 glyph shown first in hidden content, then visibly). Oracle:
/// specification (section 8.11.3.2: hidden content is not drawn; section
/// 9.6.4: a glyph's procedure is the glyph wherever it is shown).
#[test]
fn a_glyph_first_shown_hidden_is_drawn_where_it_is_shown_visibly() {
    let mut pdf = Pdf::page(
        b"/OC /m BDC BT /T 10 Tf (a) Tj ET EMC BT /T 10 Tf 50 50 Td (a) Tj ET",
        "",
    );
    pdf.object(b"<< /Type /OCG /Name (off) >>");
    let glyph = pdf.stream("", b"1000 0 d0 0 0 1000 1000 re f");
    let font = pdf.object(
        format!(
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
             /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a {glyph} 0 R >> \
             /Encoding << /Type /Encoding /Differences [97 /a] >> \
             /FirstChar 97 /LastChar 97 /Widths [1000] >>"
        )
        .as_bytes(),
    );
    pdf.page = format!("/Resources << /Properties << /m 5 0 R >> /Font << /T {font} 0 R >> >>");
    pdf.catalogue = off_groups("", 5);
    let interpretation = interpreted(&pdf);
    let drawn = filled_items(&interpretation.list.items);
    assert_eq!(drawn.len(), 1, "{drawn:?}");
    assert_eq!(drawn[0].bounds(), Some(Rect::new(50.0, 50.0, 60.0, 60.0)));
}

/// Verifies: REQ-PDF-90, REQ-PDF-244. Technique: equivalence partitioning
/// (a clip the page's content set outside any `q`, an annotation beside
/// it). Oracle: specification (section 12.5.5: an appearance is drawn from
/// the initial graphics state, within the page alone).
#[test]
fn an_annotation_is_drawn_outside_a_clip_the_content_left_open() {
    let mut pdf = Pdf::page(
        b"0 0 5 5 re W n",
        "/Annots [<< /Type /Annot /Subtype /Square /Rect [50 50 70 70] /AP << /N 5 0 R >> >>]",
    );
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10]",
        b"0 0 10 10 re f",
    );
    let interpretation = interpreted(&pdf);
    assert_eq!(
        interpretation.list.bounds(),
        Some(Rect::new(50.0, 50.0, 70.0, 70.0))
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (`d1` in a
/// page's content). Oracle: specification (section 9.6.4: `d1` is a glyph
/// procedure's; it makes no other stream's colours ignored).
#[test]
fn d1_outside_a_glyph_leaves_the_colours_set() {
    let pdf = Pdf::page(b"0 0 0 0 0 0 d1 1 0 0 rg 0 0 9 9 re f", "");
    let interpretation = interpreted(&pdf);
    let drawn = filled_items(&interpretation.list.items);
    let [fill] = drawn.as_slice() else {
        panic!("one fill, not {drawn:?}");
    };
    let Kind::Fill {
        paint: Paint::Solid(colour),
        ..
    } = &fill.kind
    else {
        panic!("a colour, not {:?}", fill.kind);
    };
    assert_eq!(colour.components.to_vec(), [1.0, 0.0, 0.0]);
}

/// Verifies: REQ-PDF-90, REQ-PDF-244. Technique: equivalence partitioning
/// (a form of a group that is off, one of a group that is on). Oracle:
/// specification (section 8.11.3.3: an external object with `/OC` is drawn
/// where its group is visible).
#[test]
fn an_external_object_of_a_group_that_is_off_is_not_drawn() {
    let mut pdf = Pdf::page(
        b"/Off Do /On Do",
        "/Resources << /XObject << /Off 7 0 R /On 8 0 R >> >>",
    );
    pdf.object(b"<< /Type /OCG /Name (off) >>");
    pdf.object(b"<< /Type /OCG /Name (on) >>");
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] /OC 5 0 R",
        b"0 0 1 1 re f",
    );
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] /OC 6 0 R",
        b"0 0 2 2 re f",
    );
    pdf.catalogue = off_groups("6 0 R", 5);
    let interpretation = interpreted(&pdf);
    let drawn = filled_items(&interpretation.list.items);
    assert_eq!(drawn.len(), 1, "{drawn:?}");
    assert_eq!(drawn[0].bounds(), Some(Rect::new(0.0, 0.0, 2.0, 2.0)));
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning (a form whose
/// filter breaks off). Oracle: specification (REQ-PDF-243: a stream broken
/// off is drawn as far as it was decoded and said, with its object).
#[test]
fn a_form_broken_off_is_drawn_as_far_as_it_reads_and_said() {
    let mut pdf = Pdf::page(b"/Fm Do", "/Resources << /XObject << /Fm 5 0 R >> >>");
    // `0 0 3 3 re f` and a line feed, then a byte no hexadecimal digit.
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] /Filter /ASCIIHexDecode",
        b"3020302033203320726520660a zz>",
    );
    let interpretation = interpreted(&pdf);
    let broken: Vec<_> = interpretation
        .findings
        .kept()
        .iter()
        .filter(|finding| finding.code == Code::ContentBroken)
        .map(|finding| finding.object.map(|object| object.number))
        .collect();
    assert_eq!(broken, [Some(5)]);
    assert_eq!(filled_items(&interpretation.list.items).len(), 1);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (one image
/// drawn twice under the same resources, and under a form's resources of a
/// `DefaultRGB` of their own). Oracle: specification (section 8.6.5.6: an
/// image's device space stands for the resources' `Default` space, so that
/// the same object under other resources is another picture).
#[test]
fn an_image_under_other_resources_is_another_picture() {
    let mut pdf = Pdf::page(
        b"q 10 0 0 10 0 0 cm /Im Do Q q 10 0 0 10 20 0 cm /Im Do Q q 10 0 0 10 40 0 cm /Fm Do Q",
        "/Resources << /XObject << /Im 5 0 R /Fm 6 0 R >> >>",
    );
    pdf.stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB \
         /BitsPerComponent 8",
        &[255, 0, 0],
    );
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 1 1] /Resources << /XObject << /Im 5 0 R >> \
         /ColorSpace << /DefaultRGB [/CalRGB << /WhitePoint [0.9505 1 1.089] >>] >> >>",
        b"/Im Do",
    );
    let interpretation = interpreted(&pdf);
    let identities: Vec<u64> = walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item)| match &item.kind {
            Kind::Image(image) => Some(image.source.identity()),
            _ => None,
        })
        .collect();
    assert_eq!(identities.len(), 3);
    assert_eq!(identities[0], identities[1]);
    assert_eq!(
        identities.iter().collect::<BTreeSet<_>>().len(),
        2,
        "{identities:?}"
    );
}
