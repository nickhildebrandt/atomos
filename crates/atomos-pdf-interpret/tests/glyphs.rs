// SPDX-License-Identifier: Apache-2.0

//! Type 3 glyphs placed where they are shown: each kind of item a glyph's
//! procedure draws -- fills, strokes, images, glyph runs, clips, groups
//! with their soft masks -- and each kind of paint -- the shower's
//! colours, gradients, patterns and shadings -- taken from the glyph space
//! into the page's, and the text each glyph stands for.

mod common;

use atomos_paint::kurbo::{Affine, Point, Rect, Shape as _};
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{Item, Kind};
use atomos_pdf_interpret::Interpretation;

use common::{Pdf, interpreted, walk};

/// Where the glyph `a` shown by [`SHOWN`] lies: 10 points at (20, 30),
/// through the font matrix of a thousandth.
const PLACEMENT: Affine = Affine::new([0.01, 0.0, 0.0, 0.01, 20.0, 30.0]);

/// The text showing the glyph `a` in blue, its outlines in red.
const SHOWN: &[u8] = b"BT /F 10 Tf 20 30 Td 0 0 1 rg 1 0 0 RG (a) Tj ET";

/// The dictionary of a Type 3 font whose glyph `a` is the object
/// `glyph` and whose `b` has no procedure, run within `resources`.
fn font(glyph: u32, resources: &str) -> String {
    format!(
        "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
         /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a {glyph} 0 R >> \
         /Encoding << /Type /Encoding /Differences [97 /a /b] >> \
         /FirstChar 97 /LastChar 98 /Widths [1000 1000] /Resources << {resources} >> >>"
    )
}

/// `pdf`, its page showing `/F`, a Type 3 font whose glyph `a` is
/// `procedure` run within `resources`.
fn type3_page(mut pdf: Pdf, procedure: &[u8], resources: &str) -> Pdf {
    let glyph = pdf.stream("", procedure);
    let font = pdf.object(font(glyph, resources).as_bytes());
    pdf.page = format!("/Resources << /Font << /F {font} 0 R >> >>");
    pdf
}

/// The page's items that are not clips, in the order drawn.
fn placed_items(interpretation: &Interpretation) -> Vec<&Item> {
    walk(&interpretation.list.items)
        .into_iter()
        .skip(1)
        .map(|(_, item)| item)
        .collect()
}

/// The components of a solid paint.
fn components(paint: &Paint) -> Vec<f32> {
    match paint {
        Paint::Solid(colour) => colour.components.to_vec(),
        other => panic!("a colour, not {other:?}"),
    }
}

/// Whether two matrices lie within a millionth, coefficient by
/// coefficient.
fn same_matrix(got: Affine, wanted: Affine) -> bool {
    got.as_coeffs()
        .iter()
        .zip(wanted.as_coeffs())
        .all(|(got, wanted)| (got - wanted).abs() < 1e-6)
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a glyph's
/// stroke in the colour it inherits). Oracle: specification (ISO 32000-2
/// section 9.6.4: a `d1` glyph is painted in the shower's colours, its
/// procedure in glyph space, the font matrix onto text space).
#[test]
fn a_glyphs_stroke_is_placed_in_the_showers_stroke_colour() {
    let interpretation = interpreted(&type3_page(
        Pdf::page(SHOWN, ""),
        b"1000 0 0 0 1000 1000 d1 10 w 0 0 m 1000 1000 l S",
        "",
    ));
    assert_eq!(interpretation.findings.kept(), []);
    let items = placed_items(&interpretation);
    let words: Vec<&str> = items.iter().map(|item| common::kind(item)).collect();
    assert_eq!(words, ["stroke", "glyphs"]);
    let Kind::Stroke {
        stroke,
        paint,
        transform,
        ..
    } = &items[0].kind
    else {
        panic!("a stroke");
    };
    assert_eq!(components(paint), [1.0, 0.0, 0.0]);
    assert!(same_matrix(*transform, PLACEMENT), "{transform:?}");
    assert_eq!(stroke.width, 10.0);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a stencil
/// painted in the inherited fill; an image of its own colours). Oracle:
/// specification (ISO 32000-2 section 9.6.4 and 8.9.6.2: a stencil mask
/// in a glyph paints the shower's fill; an image keeps its colours).
#[test]
fn a_glyphs_images_are_placed_a_stencil_in_the_showers_fill() {
    let interpretation = interpreted(&type3_page(
        Pdf::page(SHOWN, ""),
        b"1000 0 0 0 1000 1000 d1 q 1000 0 0 1000 0 0 cm BI /W 1 /H 1 /IM true ID \x00 EI Q \
          q 500 0 0 500 0 0 cm BI /W 1 /H 1 /CS /G /BPC 8 ID \x80 EI Q",
        "",
    ));
    let images: Vec<_> = placed_items(&interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Image(image) => Some(image),
            _ => None,
        })
        .collect();
    let [stencil, own] = images.as_slice() else {
        panic!("two images, not {}", images.len());
    };
    let flip = Affine::new([1.0, 0.0, 0.0, -1.0, 0.0, 1.0]);
    assert!(
        same_matrix(stencil.transform, PLACEMENT * Affine::scale(1000.0) * flip),
        "{:?}",
        stencil.transform
    );
    assert_eq!(
        components(stencil.stencil.as_ref().expect("a stencil")),
        [0.0, 0.0, 1.0]
    );
    assert!(same_matrix(
        own.transform,
        PLACEMENT * Affine::scale(500.0) * flip
    ));
    assert!(own.stencil.is_none());
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (text of an
/// outline font shown within a glyph, filled and stroked in the inherited
/// colours). Oracle: specification (ISO 32000-2 section 9.6.4: a glyph's
/// procedure may show text; section 9.3.6: mode 2 fills and strokes; the
/// pen's width scaled by the placement as an area's side is).
#[test]
fn a_glyphs_text_is_placed_in_the_showers_colours() {
    let interpretation = interpreted(&type3_page(
        Pdf::page(SHOWN, ""),
        b"1000 0 0 0 1000 1000 d1 BT /H 1000 Tf 2 Tr 5 w (H) Tj ET",
        "/Font << /H << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>",
    ));
    let runs: Vec<_> = placed_items(&interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Glyphs(run) => Some(run),
            _ => None,
        })
        .collect();
    let [inner, text] = runs.as_slice() else {
        panic!("the glyph's run and the text's, not {}", runs.len());
    };
    assert_eq!(
        components(inner.rendering.fill.as_ref().expect("filled")),
        [0.0, 0.0, 1.0]
    );
    let (pen, paint) = inner.rendering.stroke.as_ref().expect("stroked");
    assert_eq!(components(paint), [1.0, 0.0, 0.0]);
    assert!((pen.width - 0.05).abs() < 1e-9, "{}", pen.width);
    let glyph = &inner.glyphs[0];
    assert!(
        same_matrix(glyph.transform, PLACEMENT * Affine::scale(1000.0)),
        "{:?}",
        glyph.transform
    );
    assert_eq!(glyph.text.as_ref(), "H");
    let bounds = glyph.bounds;
    assert!(bounds.x0 >= 19.9 && bounds.x1 <= 27.3, "{bounds:?}");
    // The text the Type 3 glyph stands for, in a run that marks nothing.
    assert!(text.rendering.fill.is_none() && text.rendering.stroke.is_none());
    assert_eq!(text.glyphs[0].text.as_ref(), "a");
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a clip in a
/// glyph; a group with a soft mask in a glyph). Oracle: specification (ISO
/// 32000-2 section 9.6.4: a glyph's clips and transparency placed with it;
/// section 11.6.5.2: a soft mask in the space of its `gs`).
#[test]
fn a_glyphs_clips_and_masked_groups_are_placed_with_what_they_hold() {
    let clipped = interpreted(&type3_page(
        Pdf::page(SHOWN, ""),
        b"1000 0 0 0 1000 1000 d1 0 0 500 500 re W n 0 0 1000 1000 re f",
        "",
    ));
    let walked = walk(&clipped.list.items);
    let Kind::Clip {
        transform, items, ..
    } = &walked[1].1.kind
    else {
        panic!("the glyph's clip, not {:?}", walked[1].1.kind);
    };
    assert!(same_matrix(*transform, PLACEMENT));
    let Kind::Fill {
        paint, transform, ..
    } = &items[0].kind
    else {
        panic!("the fill within the clip");
    };
    assert_eq!(components(paint), [0.0, 0.0, 1.0]);
    assert!(same_matrix(*transform, PLACEMENT));

    let mut pdf = Pdf::page(SHOWN, "");
    let group = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 1000 1000] /Group << /S /Transparency >>",
        b"1 g 0 0 1000 1000 re f",
    );
    let masked = interpreted(&type3_page(
        pdf,
        b"1000 0 d0 /M gs 0 0 1000 1000 re f",
        &format!("/ExtGState << /M << /SMask << /S /Luminosity /G {group} 0 R >> >> >>"),
    ));
    let items = placed_items(&masked);
    let Kind::Group(group) = &items[0].kind else {
        panic!("the masked group, not {:?}", items[0].kind);
    };
    let Kind::Fill { transform, .. } = &group.items[0].kind else {
        panic!("the group's fill");
    };
    assert!(same_matrix(*transform, PLACEMENT));
    let mask = group.mask.as_ref().expect("the soft mask");
    let fill = walk(&mask.group.items)
        .into_iter()
        .find_map(|(_, item)| match &item.kind {
            Kind::Fill { transform, .. } => Some(*transform),
            _ => None,
        })
        .expect("the mask's fill");
    assert!(same_matrix(fill, PLACEMENT), "{fill:?}");
}

/// The Type 3 page whose glyph `a` paints with `/Sh` by `procedure`, its
/// shading `shading`.
fn shaded(procedure: &[u8], shading: &str) -> Pdf {
    type3_page(
        Pdf::page(SHOWN, ""),
        procedure,
        &format!(
            "/Shading << /Sh {shading} >> /Pattern << /P << /PatternType 2 /Shading {shading} >> >>"
        ),
    )
}

/// An axial shading from red to blue across the glyph.
const AXIAL: &str = "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 1000 0] \
     /Extend [true true] /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] \
     /N 1 >> >>";

/// A radial shading from red at the glyph's centre to blue at its sides,
/// not extended.
const RADIAL: &str = "<< /ShadingType 3 /ColorSpace /DeviceRGB /Coords [500 500 0 500 500 500] \
     /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >>";

/// The paints of the page's fills.
fn fill_paints(interpretation: &Interpretation) -> Vec<&Paint> {
    placed_items(interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Fill { paint, .. } => Some(paint),
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a gradient,
/// a shading pattern and a tiling pattern in a glyph). Oracle:
/// specification (ISO 32000-2 section 8.7.3.1: a pattern's space is the
/// default space of the stream it is used in -- the glyph space -- placed
/// with the glyph).
#[test]
fn a_glyphs_gradients_and_patterns_are_placed_with_it() {
    let gradient = interpreted(&shaded(b"1000 0 d0 /Sh sh", AXIAL));
    let found = fill_paints(&gradient);
    let [Paint::Gradient(painted)] = found.as_slice() else {
        panic!("one gradient, not {found:?}");
    };
    assert!(same_matrix(painted.transform, PLACEMENT));
    let pattern = interpreted(&shaded(
        b"1000 0 d0 /Pattern cs /P scn 0 0 1000 1000 re f",
        AXIAL,
    ));
    let found = fill_paints(&pattern);
    let [Paint::Gradient(painted)] = found.as_slice() else {
        panic!("one gradient, not {found:?}");
    };
    assert!(same_matrix(painted.transform, PLACEMENT));

    let mut pdf = Pdf::page(SHOWN, "");
    let cell = pdf.stream(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 100 100] /XStep 100 /YStep 100",
        b"0 0 50 50 re f",
    );
    let tiled = interpreted(&type3_page(
        pdf,
        b"1000 0 d0 /Pattern cs /T scn 0 0 1000 1000 re f",
        &format!("/Pattern << /T {cell} 0 R >>"),
    ));
    let found = fill_paints(&tiled);
    let [Paint::Pattern(painted)] = found.as_slice() else {
        panic!("one pattern, not {found:?}");
    };
    assert!(same_matrix(painted.transform, PLACEMENT));
    assert_eq!(painted.step, (100.0, 100.0));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a shading
/// the producer evaluates, in a glyph: inside and outside its circles).
/// Oracle: specification (ISO 32000-2 section 8.7.4.5.4: a radial shading
/// not extended paints within its circles only, its first colour at its
/// first circle; placed, a point of the page is one of the glyph space
/// taken back).
#[test]
fn a_glyphs_shading_is_evaluated_where_it_is_placed() {
    let interpretation = interpreted(&shaded(b"1000 0 d0 /Sh sh", RADIAL));
    let found = fill_paints(&interpretation);
    let [Paint::Shading(shading)] = found.as_slice() else {
        panic!("one shading, not {found:?}");
    };
    let bounds = shading.bounds().expect("a radial shading's circles");
    let wanted = Rect::new(20.0, 30.0, 30.0, 40.0);
    assert!(
        (bounds.x0 - wanted.x0).abs() < 1e-6
            && (bounds.y0 - wanted.y0).abs() < 1e-6
            && (bounds.x1 - wanted.x1).abs() < 1e-6
            && (bounds.y1 - wanted.y1).abs() < 1e-6,
        "{bounds:?}"
    );
    let centre = shading
        .colour(Point::new(25.0, 35.0))
        .expect("the centre is within the circles");
    assert!((centre.components[0] - 1.0).abs() < 0.05, "{centre:?}");
    assert!(centre.components[2] < 0.05, "{centre:?}");
    assert!(shading.colour(Point::new(100.0, 100.0)).is_none());
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a glyph
/// whose procedure draws nothing; a code of a glyph without a procedure;
/// a font written within the page's resources, shown twice). Oracle: specification
/// (ISO 32000-2 section 9.6.4: a glyph draws what its procedure does, a
/// name `/CharProcs` lacks draws nothing; the text it stands for kept
/// either way).
#[test]
fn a_glyph_draws_what_its_procedure_does_and_keeps_its_text() {
    let empty = interpreted(&type3_page(Pdf::page(SHOWN, ""), b"1000 0 d0", ""));
    let words: Vec<&str> = placed_items(&empty).into_iter().map(common::kind).collect();
    assert_eq!(words, ["glyphs"]);

    let missing = interpreted(&type3_page(
        Pdf::page(b"BT /F 10 Tf (b) Tj ET", ""),
        b"1000 0 d0 0 0 1000 1000 re f",
        "",
    ));
    let items = placed_items(&missing);
    let words: Vec<&str> = items.iter().map(|item| common::kind(item)).collect();
    assert_eq!(words, ["glyphs"]);
    let Kind::Glyphs(run) = &items[0].kind else {
        panic!("a run");
    };
    assert_eq!(run.glyphs[0].text.as_ref(), "b");

    let mut pdf = Pdf::page(b"BT /F 10 Tf (a) Tj 0 0 Td (a) Tj ET", "");
    let glyph = pdf.stream("", b"1000 0 d0 0 0 1000 1000 re f");
    pdf.page = format!("/Resources << /Font << /F {} >> >>", font(glyph, ""));
    let direct = interpreted(&pdf);
    let fills = placed_items(&direct)
        .into_iter()
        .filter(|item| matches!(item.kind, Kind::Fill { .. }))
        .count();
    assert_eq!(fills, 2);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (a glyph name
/// no Unicode value is known for; a `ToUnicode` entry of two characters).
/// Oracle: specification (ISO 32000-2 section 9.10.2: `ToUnicode` first,
/// then the glyph name; none known is no text).
#[test]
fn a_glyph_stands_for_its_unicode_text_or_none() {
    let mut pdf = Pdf::page(b"BT /F 10 Tf (ab) Tj ET", "");
    let glyph = pdf.stream("", b"1000 0 d0");
    let map = pdf.stream(
        "",
        b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap \
          /CMapName /Test def 1 begincodespacerange <00> <FF> endcodespacerange \
          1 beginbfchar <62> <00660069> endbfchar endcmap \
          CMapName currentdict /CMap defineresource pop end end",
    );
    let font = pdf.object(
        format!(
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
             /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /zzz {glyph} 0 R /b {glyph} 0 R >> \
             /Encoding << /Type /Encoding /Differences [97 /zzz /b] >> \
             /FirstChar 97 /LastChar 98 /Widths [1000 1000] /ToUnicode {map} 0 R >>"
        )
        .as_bytes(),
    );
    pdf.page = format!("/Resources << /Font << /F {font} 0 R >> >>");
    let interpretation = interpreted(&pdf);
    let items = placed_items(&interpretation);
    let Kind::Glyphs(run) = &items[0].kind else {
        panic!("a run, not {:?}", items[0].kind);
    };
    let texts: Vec<&str> = run.glyphs.iter().map(|glyph| glyph.text.as_ref()).collect();
    assert_eq!(texts, ["", "fi"]);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (two Type 3
/// fonts written within one page's resources, each glyph `a` of its own).
/// Oracle: specification (ISO 32000-2 section 9.6.4: a glyph is its own
/// font's procedure; two fonts of no object of their own share nothing).
#[test]
fn two_type3_fonts_written_within_the_resources_draw_their_own_glyphs() {
    let mut pdf = Pdf::page(b"BT /F 10 Tf (a) Tj /G 10 Tf (a) Tj ET", "");
    let big = pdf.stream("", b"1000 0 d0 0 0 1000 1000 re f");
    let small = pdf.stream("", b"1000 0 d0 0 0 500 500 re f");
    pdf.page = format!(
        "/Resources << /Font << /F {} /G {} >> >>",
        font(big, ""),
        font(small, "")
    );
    let interpretation = interpreted(&pdf);
    let boxes: Vec<Rect> = placed_items(&interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Fill { path, .. } => Some(path.bounding_box()),
            _ => None,
        })
        .collect();
    assert_eq!(
        boxes,
        [
            Rect::new(0.0, 0.0, 1000.0, 1000.0),
            Rect::new(0.0, 0.0, 500.0, 500.0)
        ]
    );
}

/// The boxes, in glyph space, of the fills the glyph `a` of `pdf`'s page
/// paints.
fn glyph_boxes(pdf: &Pdf) -> Vec<Rect> {
    let interpretation = interpreted(pdf);
    placed_items(&interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Fill { path, .. } => Some(path.bounding_box()),
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-PDF-90, REQ-PDF-246. Technique: equivalence partitioning
/// (`sh` in a glyph of the usual font matrix) and boundary value analysis
/// (a font matrix of no inverse). Oracle: specification (ISO 32000-2
/// section 8.7.4.2: `sh` paints the clip, which a glyph's procedure does
/// not know: the crate paints three ems square about the glyph's origin,
/// `(-1, -1)` to `(2, 2)` in text space through the inverse font matrix,
/// and nothing where the matrix has no inverse).
#[test]
fn a_glyphs_shading_covers_three_ems_about_its_origin() {
    assert_eq!(
        glyph_boxes(&shaded(b"1000 0 d0 /Sh sh", AXIAL)),
        [Rect::new(-1000.0, -1000.0, 2000.0, 2000.0)]
    );

    let mut pdf = Pdf::page(SHOWN, "");
    let glyph = pdf.stream("", b"1000 0 d0 /Sh sh");
    let font = pdf.object(
        format!(
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
             /FontMatrix [0 0 0 0 0 0] /CharProcs << /a {glyph} 0 R >> \
             /Encoding << /Type /Encoding /Differences [97 /a] >> \
             /FirstChar 97 /LastChar 97 /Widths [1000] \
             /Resources << /Shading << /Sh {AXIAL} >> >> >>"
        )
        .as_bytes(),
    );
    pdf.page = format!("/Resources << /Font << /F {font} 0 R >> >>");
    let boxes = glyph_boxes(&pdf);
    assert!(boxes.iter().all(|bounds| bounds.area() == 0.0), "{boxes:?}");
}

/// The widths of the strokes the page draws, in the order drawn.
fn stroke_widths(interpretation: &Interpretation) -> Vec<f64> {
    placed_items(interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Stroke { stroke, .. } => Some(stroke.width),
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a glyph
/// stroked with the pen it inherits, shown under two pens). Oracle:
/// specification (ISO 32000-2 section 9.6.4: a glyph's procedure runs in
/// the graphics state of the showing, its line width included, so that
/// one glyph shown under two pens is stroked with each).
#[test]
fn a_glyph_is_stroked_with_the_showers_pen_each_time_it_is_shown() {
    let interpretation = interpreted(&type3_page(
        Pdf::page(b"BT /F 10 Tf 20 30 Td 5 w (a) Tj 7 w (a) Tj ET", ""),
        b"1000 0 0 0 1000 1000 d1 0 0 m 1000 1000 l S",
        "",
    ));
    assert_eq!(interpretation.findings.kept(), []);
    assert_eq!(stroke_widths(&interpretation), [5.0, 7.0]);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a `d0`
/// glyph's own colour under the shower's constant alpha). Oracle:
/// specification (ISO 32000-2 sections 9.6.4 and 11.6.4.4: the glyph's
/// own colours are painted under the constant alpha of the showing).
#[test]
fn a_glyphs_own_colour_carries_the_showers_constant_alpha() {
    let mut pdf = type3_page(
        Pdf::page(b"/A gs BT /F 10 Tf 20 30 Td (a) Tj ET", ""),
        b"1000 0 d0 1 0 0 rg 0 0 1000 1000 re f",
        "",
    );
    pdf.page = pdf
        .page
        .replace("/Font", "/ExtGState << /A << /ca 0.5 >> >> /Font");
    let interpretation = interpreted(&pdf);
    let alphas: Vec<f32> = placed_items(&interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Fill {
                paint: Paint::Solid(colour),
                ..
            } => Some(colour.alpha),
            _ => None,
        })
        .collect();
    assert_eq!(alphas, [0.5]);
}

/// Verifies: REQ-PDF-90, REQ-PDF-241. Technique: boundary value analysis
/// (a glyph first shown in the fortieth form, its own form one too deep,
/// then shown on the page). Oracle: specification (REQ-PDF-241 leaves out
/// the form past forty where it is too deep; a glyph's list is kept only
/// as the glyph draws anywhere, so that the showing on the page draws
/// the glyph's form whole).
#[test]
fn a_glyph_cut_short_where_it_is_shown_is_not_kept_for_the_next_showing() {
    let mut pdf = Pdf::page(b"/F0 Do BT /F 10 Tf 20 30 Td (a) Tj ET", "");
    let square = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 1000 1000] /Resources << >>",
        b"0 0 1000 1000 re f",
    );
    let glyph = pdf.stream("", b"1000 0 0 0 1000 1000 d1 /G Do");
    let font = pdf.object(font(glyph, &format!("/XObject << /G {square} 0 R >>")).as_bytes());
    let mut inner = pdf.stream(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
             /Resources << /Font << /F {font} 0 R >> >>"
        ),
        b"BT /F 10 Tf 20 30 Td (a) Tj ET",
    );
    for _ in 1..atomos_pdf_interpret::FORM_DEPTH {
        inner = pdf.stream(
            &format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
                 /Resources << /XObject << /F0 {inner} 0 R >> >>"
            ),
            b"/F0 Do",
        );
    }
    pdf.page = format!("/Resources << /XObject << /F0 {inner} 0 R >> /Font << /F {font} 0 R >> >>");
    let interpretation = interpreted(&pdf);
    let codes: Vec<_> = interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    assert_eq!(codes, [atomos_pdf_syntax::diagnostic::Code::FormTooDeep]);
    let fills = placed_items(&interpretation)
        .into_iter()
        .filter(|item| matches!(item.kind, Kind::Fill { .. }))
        .count();
    assert_eq!(fills, 1);
}
