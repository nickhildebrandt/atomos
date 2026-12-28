// SPDX-License-Identifier: Apache-2.0

//! What paints beyond a colour: soft masks of the graphics state, tiling
//! patterns coloured and uncoloured, and Type 3 glyphs drawn from their
//! lists, placed where they are shown in the shower's colours.

mod common;

use atomos_paint::kurbo::Affine;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{Item, Kind, MaskKind, Transfer};
use atomos_pdf_interpret::Interpretation;
use atomos_pdf_syntax::diagnostic::Code;

use common::{Pdf, interpreted, interpreted_within, run_length, walk};

/// The page's items that are not clips, in the order drawn.
fn drawn(interpretation: &Interpretation) -> Vec<&Item> {
    walk(&interpretation.list.items)
        .into_iter()
        .map(|(_, item)| item)
        .filter(|item| !matches!(item.kind, Kind::Clip { .. }))
        .collect()
}

/// The paint of a fill item.
fn fill_paint(item: &Item) -> &Paint {
    match &item.kind {
        Kind::Fill { paint, .. } => paint,
        other => panic!("a fill, not {other:?}"),
    }
}

/// The components of a solid paint.
fn solid(paint: &Paint) -> Vec<f32> {
    match paint {
        Paint::Solid(colour) => colour.components.to_vec(),
        other => panic!("a colour, not {other:?}"),
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a
/// luminosity mask with a backdrop and a transfer function; `/None`).
/// Oracle: specification (section 11.6.5.2, Table 144: the mask's group
/// drawn as a form in the CTM of `gs`, `/BC` in the group's space, `/TR`
/// applied; `/None` takes the mask away).
#[test]
fn a_soft_mask_is_its_group_made_a_list_with_its_backdrop_and_transfer() {
    let mut pdf = Pdf::page(b"2 0 0 2 0 0 cm /M gs 0 0 5 5 re f /N gs 0 0 6 6 re f", "");
    let group = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] \
         /Group << /S /Transparency /CS /DeviceGray >>",
        b"1 g 0 0 10 10 re f",
    );
    pdf.page = format!(
        "/Resources << /ExtGState << /M << /SMask << /S /Luminosity /G {group} 0 R /BC [0.5] \
         /TR << /FunctionType 2 /Domain [0 1] /C0 [1] /C1 [0] /N 1 >> >> >> \
         /N << /SMask /None >> >> >>"
    );
    let interpretation = interpreted(&pdf);
    let items = drawn(&interpretation);
    let Kind::Group(group) = &items[0].kind else {
        panic!("the masked fill in a group, not {:?}", items[0].kind);
    };
    let mask = group.mask.as_ref().expect("the group carries the mask");
    assert_eq!(mask.kind, MaskKind::Luminosity);
    let backdrop = mask.backdrop.as_ref().expect("a backdrop");
    assert_eq!(backdrop.components.as_ref(), [0.5]);
    let Transfer::Table(table) = &mask.transfer else {
        panic!("a sampled transfer");
    };
    assert_eq!((table[0], table[table.len() - 1]), (1.0, 0.0));
    // The mask's group: the form's fill, in the CTM of `gs`.
    let masked: Vec<&Item> = walk(&mask.group.items)
        .into_iter()
        .map(|(_, item)| item)
        .filter(|item| matches!(item.kind, Kind::Fill { .. }))
        .collect();
    let [form_fill] = masked.as_slice() else {
        panic!("the form's one fill");
    };
    let Kind::Fill { transform, .. } = &form_fill.kind else {
        unreachable!("filtered to fills");
    };
    assert_eq!(*transform, Affine::scale(2.0));
    // After `/None`, a fill is drawn as it is.
    assert!(matches!(
        items.last().map(|item| &item.kind),
        Some(Kind::Fill { .. })
    ));
    assert_eq!(interpretation.findings.kept(), []);
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (a mask of no known kind, one without a group). Oracle: specification
/// (Table 144: `/S` is `Alpha` or `Luminosity`, `/G` required).
#[test]
fn a_soft_mask_that_cannot_be_read_is_said() {
    let pdf = Pdf::page(
        b"/A gs /B gs 0 0 5 5 re f",
        "/Resources << /ExtGState << /A << /SMask << /S /Other >> >> \
         /B << /SMask << /S /Alpha >> >> >> >>",
    );
    let interpretation = interpreted(&pdf);
    let codes: Vec<Code> = interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    assert_eq!(codes, [Code::OperandsUnreadable, Code::ResourceMissing]);
    assert!(matches!(drawn(&interpretation)[0].kind, Kind::Fill { .. }));
}

/// A page filling a rectangle with the pattern `/P` of `pattern`'s
/// dictionary and cell, after `colour` set the space and the pattern.
fn patterned(pattern: &str, cell: &[u8], colour: &str, spaces: &str) -> Pdf {
    let mut pdf = Pdf::page(format!("{colour} 0 0 100 100 re f").as_bytes(), "");
    let number = pdf.stream(pattern, cell);
    pdf.page =
        format!("/Resources << /Pattern << /P {number} 0 R >> /ColorSpace << {spaces} >> >>");
    pdf
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a coloured
/// tiling pattern). Oracle: specification (section 8.7.3.1: the cell in
/// the pattern space, `/Matrix` onto the default space, `/XStep` and
/// `/YStep` its steps).
#[test]
fn a_coloured_tiling_pattern_is_its_cell_at_its_steps() {
    let pdf = patterned(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 12 /YStep 14 \
         /Matrix [2 0 0 2 5 5] /Resources << >>",
        b"1 0 0 rg 0 0 5 5 re f",
        "/Pattern cs /P scn",
        "",
    );
    let interpretation = interpreted(&pdf);
    let items = drawn(&interpretation);
    let Paint::Pattern(pattern) = fill_paint(items[0]) else {
        panic!("a pattern");
    };
    assert_eq!(pattern.step, (12.0, 14.0));
    assert_eq!(
        pattern.bounds,
        atomos_paint::kurbo::Rect::new(0.0, 0.0, 10.0, 10.0)
    );
    assert_eq!(
        pattern.transform,
        Affine::new([2.0, 0.0, 0.0, 2.0, 5.0, 5.0])
    );
    let cell: Vec<&Item> = walk(&pattern.cell.items)
        .into_iter()
        .map(|(_, item)| item)
        .collect();
    let [cell_fill] = cell.as_slice() else {
        panic!("the cell's one fill");
    };
    assert_eq!(solid(fill_paint(cell_fill)), [1.0, 0.0, 0.0]);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (`sh` within
/// a pattern's cell, beside `sh` on the page). Oracle: specification
/// (section 8.7.4.2: `sh` paints the shading over the current clip; a
/// cell's clip is its `/BBox` in pattern space, the page's its crop box in
/// the page's space).
#[test]
fn a_shading_painted_within_a_cell_covers_the_cell_and_not_the_page() {
    let mut pdf = patterned(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
         /Resources << /Shading << /A << /ShadingType 2 /ColorSpace /DeviceGray \
         /Coords [0 0 10 0] /Function << /FunctionType 2 /Domain [0 1] /N 1 >> >> >> >>",
        b"/A sh",
        "/Pattern cs /P scn",
        "",
    );
    pdf.content.extend_from_slice(b" /A sh");
    pdf.page = pdf.page.replace(
        "/Pattern <<",
        "/Shading << /A << /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 10 0] \
         /Function << /FunctionType 2 /Domain [0 1] /N 1 >> >> >> /Pattern <<",
    );
    let interpretation = interpreted(&pdf);
    let items = drawn(&interpretation);
    let Paint::Pattern(pattern) = fill_paint(items[0]) else {
        panic!("a pattern");
    };
    let cell: Vec<&Item> = walk(&pattern.cell.items)
        .into_iter()
        .map(|(_, item)| item)
        .filter(|item| !matches!(item.kind, Kind::Clip { .. }))
        .collect();
    let [shaded] = cell.as_slice() else {
        panic!("the cell's one shading, not {cell:?}");
    };
    assert_eq!(
        shaded.bounds(),
        Some(atomos_paint::kurbo::Rect::new(0.0, 0.0, 10.0, 10.0))
    );
    assert_eq!(
        items[1].bounds(),
        Some(atomos_paint::kurbo::Rect::new(0.0, 0.0, 200.0, 200.0))
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a pattern
/// under a constant alpha, beside a colour under the same). Oracle:
/// specification (section 11.6.4.4: the constant alpha applies to every
/// painting operation, a pattern's included): the pattern's fill is a group
/// of opacity 0.5, the colour's fill carries the alpha itself.
#[test]
fn a_pattern_under_a_constant_alpha_is_a_group_of_that_opacity() {
    let mut pdf = patterned(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
         /Resources << >>",
        b"0 0 5 5 re f",
        "/A gs /Pattern cs /P scn",
        "",
    );
    pdf.content.extend_from_slice(b" 1 0 0 rg 0 0 5 5 re f");
    pdf.page = pdf.page.replace(
        "/Pattern <<",
        "/ExtGState << /A << /ca 0.5 >> >> /Pattern <<",
    );
    let interpretation = interpreted(&pdf);
    let items = drawn(&interpretation);
    let Kind::Group(group) = &items[0].kind else {
        panic!("a group, not {:?}", items[0].kind);
    };
    assert_eq!(group.opacity, 0.5);
    assert!(matches!(fill_paint(items[1]), Paint::Pattern(_)));
    let Paint::Solid(colour) = fill_paint(items[2]) else {
        panic!("a colour");
    };
    assert_eq!(colour.alpha, 0.5);
    assert_eq!(items.len(), 3);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (an
/// uncoloured tiling pattern). Oracle: specification (section 8.7.3.3:
/// the cell painted in the colour `scn` gives in the underlying space, its
/// own colour operators ignored).
#[test]
fn an_uncoloured_tiling_pattern_paints_its_cell_in_the_colour_given() {
    let pdf = patterned(
        "/PatternType 1 /PaintType 2 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
         /Resources << >>",
        b"1 0 0 rg 0 0 5 5 re f",
        "/S cs 0 0 1 /P scn",
        "/S [/Pattern /DeviceRGB]",
    );
    let interpretation = interpreted(&pdf);
    let Paint::Pattern(pattern) = fill_paint(drawn(&interpretation)[0]) else {
        panic!("a pattern");
    };
    let cell: Vec<&Item> = walk(&pattern.cell.items)
        .into_iter()
        .map(|(_, item)| item)
        .collect();
    assert_eq!(solid(fill_paint(cell[0])), [0.0, 0.0, 1.0]);
}

/// Verifies: REQ-PDF-90, REQ-PDF-243, REQ-PDF-246. Technique: boundary
/// value analysis (steps whose cells on the page exceed `MOST_CELLS`, a
/// step of nought) and equivalence partitioning (a pattern that draws
/// itself; one the resources lack; one of no type). Oracle: specification
/// (the crate's bounds; section 8.7.3).
#[test]
fn a_pattern_that_cannot_be_drawn_is_said_and_paints_nothing() {
    let cases: [(&str, &[u8], Code); 4] = [
        (
            "/PatternType 1 /PaintType 1 /BBox [0 0 1 1] /XStep 0.01 /YStep 0.01",
            b"0 0 1 1 re f",
            Code::PatternUnreadable,
        ),
        (
            "/PatternType 1 /PaintType 1 /BBox [0 0 1 1] /XStep 0 /YStep 1",
            b"0 0 1 1 re f",
            Code::PatternUnreadable,
        ),
        ("/PatternType 9", b"", Code::PatternUnreadable),
        (
            "/PatternType 1 /PaintType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
             /Resources << /Pattern << /P 5 0 R >> >>",
            b"/Pattern cs /P scn 0 0 5 5 re f",
            Code::ContentSelfInvoking,
        ),
    ];
    for (pattern, cell, code) in cases {
        let interpretation = interpreted(&patterned(pattern, cell, "/Pattern cs /P scn", ""));
        assert!(
            interpretation.findings.contains(code),
            "{pattern}: {:?}",
            interpretation.findings
        );
    }
    let missing = interpreted(&Pdf::page(b"/Pattern cs /Q scn 0 0 1 1 re f", ""));
    assert!(missing.findings.contains(Code::ResourceMissing));
    assert!(drawn(&missing).is_empty());
}

/// A page showing `shown` in a Type 3 font whose glyph `a` is `procedure`.
fn type3(shown: &[u8], procedure: &[u8]) -> Pdf {
    let mut pdf = Pdf::page(shown, "");
    let glyph = pdf.stream("", procedure);
    let font = pdf.object(
        format!(
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
             /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a {glyph} 0 R >> \
             /Encoding << /Type /Encoding /Differences [97 /a] >> \
             /FirstChar 97 /LastChar 97 /Widths [1000] \
             /Resources << /Font << /F {} 0 R >> >> >>",
            glyph + 1
        )
        .as_bytes(),
    );
    pdf.page = format!("/Resources << /Font << /F {font} 0 R >> >>");
    pdf
}

/// Verifies: REQ-PDF-90, REQ-PDF-240. Technique: equivalence partitioning
/// (a glyph of `d1` shown in two colours). Oracle: specification (section
/// 9.6.4: the procedure in glyph space, the font matrix onto text space;
/// a `d1` glyph painted in the current colour; its items made by the
/// showing operation).
#[test]
fn a_type3_glyph_is_its_list_placed_in_the_showers_colour() {
    let shown = b"BT /F 10 Tf 20 30 Td 0 1 0 rg (a) Tj 1 0 0 rg (a) Tj ET";
    let interpretation = interpreted(&type3(
        shown,
        b"1000 0 0 0 1000 1000 d1 0 0 1 rg 0 0 1000 1000 re f",
    ));
    let items = drawn(&interpretation);
    let fills: Vec<&&Item> = items
        .iter()
        .filter(|item| matches!(item.kind, Kind::Fill { .. }))
        .collect();
    let [green, red] = fills.as_slice() else {
        panic!("a fill for each glyph shown, not {}", fills.len());
    };
    assert_eq!(solid(fill_paint(green)), [0.0, 1.0, 0.0]);
    assert_eq!(solid(fill_paint(red)), [1.0, 0.0, 0.0]);
    let Kind::Fill { transform, .. } = &green.kind else {
        unreachable!("a fill");
    };
    assert_eq!(*transform, Affine::new([0.01, 0.0, 0.0, 0.01, 20.0, 30.0]));
    let text = shown
        .windows(6)
        .position(|window| window == b"(a) Tj")
        .expect("shown");
    assert_eq!(green.provenance.bytes, text as u64..text as u64 + 6);
    // The text it stands for, in a run that marks nothing.
    let runs: Vec<&&Item> = items
        .iter()
        .filter(|item| matches!(item.kind, Kind::Glyphs(_)))
        .collect();
    let Kind::Glyphs(run) = &runs[0].kind else {
        unreachable!("a run");
    };
    assert!(run.rendering.fill.is_none() && run.rendering.stroke.is_none());
    assert_eq!(run.glyphs[0].text.as_ref(), "a");
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a glyph of
/// `d0` with its own colour; the invisible rendering mode; a glyph that
/// shows itself). Oracle: specification (section 9.6.4: a `d0` glyph's
/// colour operators are its own; section 9.3.6: mode 3 marks nothing).
#[test]
fn a_type3_glyph_keeps_its_own_colour_and_marks_nothing_invisible() {
    let interpretation = interpreted(&type3(
        b"BT /F 10 Tf 0 1 0 rg (a) Tj 3 Tr (a) Tj ET",
        b"1000 0 d0 0 0 1 rg 0 0 1000 1000 re f",
    ));
    let fills: Vec<&Item> = drawn(&interpretation)
        .into_iter()
        .filter(|item| matches!(item.kind, Kind::Fill { .. }))
        .collect();
    let [blue] = fills.as_slice() else {
        panic!("only the visible glyph fills, not {}", fills.len());
    };
    assert_eq!(solid(fill_paint(blue)), [0.0, 0.0, 1.0]);

    let selfish = interpreted(&type3(
        b"BT /F 10 Tf (a) Tj ET",
        b"1000 0 d0 BT /F 1 Tf (a) Tj ET",
    ));
    assert!(selfish.findings.contains(Code::ContentSelfInvoking));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (`B` opaque,
/// `B` under a constant alpha, a fill under a blend mode, an image under a
/// fill alpha). Oracle: specification (section 11.7.4.4: a fill and a
/// stroke of one object composite once, as a knockout group, where they
/// are transparent; section 11.3.5 and 11.6.4.4: an object's blend mode
/// and an image's alpha the fill's). The known failure it guards against:
/// Ghostscript bug 697532
/// (<https://bugs.ghostscript.com/show_bug.cgi?id=697532>),
/// Poppler issue 1459
/// (<https://gitlab.freedesktop.org/poppler/poppler/-/issues/1459>) and
/// Poppler issue 1683
/// (<https://gitlab.freedesktop.org/poppler/poppler/-/issues/1683>),
/// knockout drawn as an ordinary group.
#[test]
fn a_fill_and_stroke_under_transparency_composite_once() {
    let mut pdf = Pdf::page(
        b"0 0 10 10 re B /H gs 0 0 10 10 re B /M gs 20 20 5 5 re f \
          q 10 0 0 10 0 0 cm BI /W 1 /H 1 /CS /G /BPC 8 ID \x80 EI Q",
        "",
    );
    pdf.page = "/Resources << /ExtGState << /H << /ca 0.5 /CA 0.5 >> \
                /M << /BM /Multiply /ca 1 /CA 1 >> >> >>"
        .to_owned();
    let interpretation = interpreted(&pdf);
    let top: Vec<&Item> = walk(&interpretation.list.items)
        .into_iter()
        .filter(|(depth, _)| *depth == 1)
        .map(|(_, item)| item)
        .collect();
    let kinds: Vec<&str> = top.iter().map(|item| common::kind(item)).collect();
    assert_eq!(
        kinds,
        ["fill", "stroke", "group", "group", "group"],
        "opaque B as two items; the rest grouped"
    );
    let Kind::Group(knockout) = &top[2].kind else {
        unreachable!("a group");
    };
    assert!(knockout.knockout);
    assert_eq!(knockout.items.len(), 2);
    let Kind::Group(blended) = &top[3].kind else {
        unreachable!("a group");
    };
    assert_eq!(blended.blend, atomos_paint::list::Blend::Multiply);
    assert!(!blended.knockout);
    let Kind::Group(image) = &top[4].kind else {
        unreachable!("a group");
    };
    assert_eq!(image.blend, atomos_paint::list::Blend::Multiply);
    assert!(matches!(image.items[0].kind, Kind::Image(_)));
}

/// The page's one group's soft mask, with the codes of its findings, a
/// square filled under a mask of `/S /Alpha` whose `/TR` entry is
/// `transfer`; a Type 4 function of `{ pop pop }`, object 6, beside it.
fn transferred(transfer: &str) -> (Transfer, Vec<Code>) {
    let mut pdf = Pdf::page(b"/M gs 0 0 5 5 re f", "");
    let group = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10]",
        b"0 0 10 10 re f",
    );
    let function = pdf.stream("/FunctionType 4 /Domain [0 1] /Range [0 1]", b"{ pop pop }");
    assert_eq!((group, function), (5, 6));
    pdf.page = format!(
        "/Resources << /ExtGState << /M << /SMask << /S /Alpha /G {group} 0 R {transfer} >> >> >> >>"
    );
    let interpretation = interpreted(&pdf);
    let items = drawn(&interpretation);
    let Kind::Group(masked) = &items[0].kind else {
        panic!(
            "{transfer}: the masked fill in a group, not {:?}",
            items[0].kind
        );
    };
    let mask = masked.mask.as_ref().expect("the group carries the mask");
    assert_eq!(mask.kind, MaskKind::Alpha);
    let codes = interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    (mask.transfer.clone(), codes)
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (`/TR` absent, `/Identity`, no function, a function of two outputs, a
/// function whose evaluation fails). Oracle: specification (ISO 32000-2
/// section 11.6.5.2, Table 144: `/TR` a function of one input and one
/// output, `/Identity` by default; a function that cannot be used is said
/// and the identity taken; an evaluation that fails leaves its input).
#[test]
fn a_soft_masks_transfer_is_its_function_sampled_or_the_identity() {
    assert_eq!(transferred(""), (Transfer::Identity, vec![]));
    assert_eq!(transferred("/TR /Identity"), (Transfer::Identity, vec![]));
    assert_eq!(
        transferred("/TR 7"),
        (Transfer::Identity, vec![Code::OperandsUnreadable])
    );
    assert_eq!(
        transferred("/TR << /FunctionType 2 /Domain [0 1] /C0 [0 0] /C1 [1 1] /N 1 >>"),
        (Transfer::Identity, vec![Code::OperandsUnreadable])
    );
    let (transfer, codes) = transferred("/TR 6 0 R");
    assert_eq!(codes, []);
    let Transfer::Table(table) = transfer else {
        panic!("a sampled transfer, not {transfer:?}");
    };
    assert_eq!(table.len(), 256);
    for (entry, value) in table.iter().enumerate() {
        let input = f32::from(u8::try_from(entry).expect("256 entries")) / 255.0;
        assert!((value - input).abs() < 1e-6, "{entry}: {value}");
    }
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning (`/SMask`
/// neither a dictionary nor `/None`). Oracle: specification (ISO 32000-2
/// section 11.6.5.2, Table 57: `/SMask` a mask dictionary or `/None`).
#[test]
fn a_soft_mask_of_no_dictionary_is_said_and_masks_nothing() {
    let interpretation = interpreted(&Pdf::page(
        b"/M gs 0 0 5 5 re f",
        "/Resources << /ExtGState << /M << /SMask 5 >> >> >>",
    ));
    let codes: Vec<Code> = interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    assert_eq!(codes, [Code::OperandsUnreadable]);
    let items = drawn(&interpretation);
    assert_eq!(items.len(), 1);
    assert!(matches!(items[0].kind, Kind::Fill { .. }));
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (a shading pattern written as a dictionary, with its matrix; one
/// without its shading; a pattern of neither a dictionary nor a stream; a
/// tiling pattern without its box; an uncoloured one under a pattern
/// space with no underlying space). Oracle: specification (ISO 32000-2
/// sections 8.7.3 and 8.7.4.3, Tables 74 and 76: a shading pattern's
/// `/Shading` required, a tiling pattern's `/BBox`, `/XStep` and `/YStep`;
/// section 8.7.3.3: an uncoloured pattern takes its colour in an
/// underlying space).
#[test]
fn a_pattern_paints_its_shading_or_says_why_it_cannot() {
    let mut pdf = Pdf::page(b"/Pattern cs /S scn 0 0 100 100 re f", "");
    let tiling = pdf.stream("/PatternType 1 /PaintType 1 /XStep 10 /YStep 10", b"");
    let uncoloured = pdf.stream(
        "/PatternType 1 /PaintType 2 /BBox [0 0 10 10] /XStep 10 /YStep 10",
        b"0 0 5 5 re f",
    );
    let patterns = format!(
        "/Resources << /Pattern << \
         /S << /PatternType 2 /Matrix [2 0 0 2 0 0] /Shading << /ShadingType 2 \
         /ColorSpace /DeviceRGB /Coords [0 0 10 0] /Extend [true true] \
         /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >> >> \
         /N << /PatternType 2 >> /R 5 /T {tiling} 0 R /U {uncoloured} 0 R >> >>"
    );
    pdf.page.clone_from(&patterns);
    let interpretation = interpreted(&pdf);
    assert_eq!(interpretation.findings.kept(), []);
    let items = drawn(&interpretation);
    let Paint::Gradient(gradient) = fill_paint(items[0]) else {
        panic!("a gradient");
    };
    assert_eq!(gradient.transform, Affine::scale(2.0));

    for name in ["N", "R", "T", "U"] {
        let mut unusable = Pdf::page(
            format!("/Pattern cs /{name} scn 0 0 100 100 re f").as_bytes(),
            "",
        );
        unusable.objects.clone_from(&pdf.objects);
        unusable.page.clone_from(&patterns);
        let interpretation = interpreted(&unusable);
        let codes: Vec<Code> = interpretation
            .findings
            .kept()
            .iter()
            .map(|finding| finding.code)
            .collect();
        assert_eq!(codes, [Code::PatternUnreadable], "{name}");
        assert_eq!(drawn(&interpretation).len(), 0, "{name}");
    }
}

/// Verifies: REQ-PDF-246, REQ-PDF-243. Technique: boundary value analysis
/// at `PATTERN_DEPTH` lists within one another (eight patterns within
/// patterns, then a ninth and a soft mask within the eighth). Oracle:
/// specification (`atomos-paint`'s bound on patterns within patterns: one
/// deeper is left out and said once).
#[test]
fn lists_nested_past_the_pattern_depth_are_left_out_and_said_once() {
    let depth = atomos_paint::raster::PATTERN_DEPTH;
    let mut pdf = Pdf::page(b"/Pattern cs /P scn 0 0 100 100 re f", "");
    let first = 5 + 1;
    let group = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10]",
        b"0 0 1 1 re f",
    );
    assert_eq!(group, 5);
    for level in 1..=depth + 1 {
        let next = first + level;
        let cell: &[u8] = match level.cmp(&depth) {
            std::cmp::Ordering::Equal => b"/M gs /Pattern cs /P scn 0 0 10 10 re f",
            std::cmp::Ordering::Greater => b"0 0 10 10 re f",
            std::cmp::Ordering::Less => b"/Pattern cs /P scn 0 0 10 10 re f",
        };
        pdf.stream(
            &format!(
                "/PatternType 1 /PaintType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
                 /Resources << /Pattern << /P {next} 0 R >> \
                 /ExtGState << /M << /SMask << /S /Alpha /G {group} 0 R >> >> >> >>"
            ),
            cell,
        );
    }
    pdf.page = format!("/Resources << /Pattern << /P {first} 0 R >> >>");
    let interpretation = interpreted(&pdf);
    let codes: Vec<Code> = interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    assert_eq!(codes, [Code::DrawingTooDeep]);
    // Patterns within patterns, as deep as the bound: the deepest's cell
    // draws nothing, its pattern and its mask left out.
    let mut levels = 0;
    let mut paint = fill_paint(drawn(&interpretation)[0]).clone();
    while let Paint::Pattern(pattern) = paint {
        levels += 1;
        let inner: Vec<&Item> = walk(&pattern.cell.items)
            .into_iter()
            .map(|(_, item)| item)
            .collect();
        match inner.first() {
            Some(item) => paint = fill_paint(item).clone(),
            None => break,
        }
    }
    assert_eq!(levels, depth);
}

/// A page of every scope and list of its own the interpreter makes -- a
/// group of `B` under transparency, a form of a transparency group, a soft
/// mask, a tiling pattern's cell, a Type 3 glyph, an annotation -- each
/// stream filtered, so that its decode holds bytes of the budget.
fn everything() -> Pdf {
    let padding = b" ".repeat(512);
    let filtered = |content: &[u8]| {
        let mut data = content.to_vec();
        data.extend_from_slice(&padding);
        run_length(&data)
    };
    let mut pdf = Pdf::page(
        b"q /A gs 0 0 10 10 re B Q q 0 0 50 50 re W n /F Do Q \
          /M gs 0 0 5 5 re f /N gs /Pattern cs /P scn 0 0 20 20 re f \
          BT /T 10 Tf 0 0 Td (aa) Tj ET",
        "",
    );
    let form = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Group << /S /Transparency >> \
         /Filter /RunLengthDecode",
        &filtered(b"q 0 0 1 rg 0 0 1 1 re f Q"),
    );
    let group = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] /Filter /RunLengthDecode",
        &filtered(b"0 0 10 10 re f"),
    );
    let cell = pdf.stream(
        "/PatternType 1 /PaintType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
         /Filter /RunLengthDecode",
        &filtered(b"0 0 5 5 re f"),
    );
    let glyph = pdf.stream(
        "/Filter /RunLengthDecode",
        &filtered(b"1000 0 d0 0 0 m 1000 0 l 1000 1000 l h f"),
    );
    let font = pdf.object(
        format!(
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
             /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a {glyph} 0 R >> \
             /Encoding << /Type /Encoding /Differences [97 /a] >> \
             /FirstChar 97 /LastChar 97 /Widths [1000] >>"
        )
        .as_bytes(),
    );
    let appearance = pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10] /Filter /RunLengthDecode",
        &filtered(b"0 0 10 10 re f"),
    );
    pdf.page = format!(
        "/Resources << /ExtGState << /A << /ca 0.5 /CA 0.5 >> \
         /M << /SMask << /S /Luminosity /G {group} 0 R >> >> /N << /SMask /None >> >> \
         /XObject << /F {form} 0 R >> /Pattern << /P {cell} 0 R >> /Font << /T {font} 0 R >> >> \
         /Annots [<< /Type /Annot /Subtype /Square /Rect [50 50 70 70] /AP << /N {appearance} 0 R >> >>]"
    );
    pdf
}

/// Verifies: REQ-PDF-246, REQ-PDF-243. Technique: boundary value analysis
/// of the document's budget, every amount of work and every 16 bytes from
/// none to what the page takes, so that each reservation and each unit of
/// work the interpreter asks for is the one refused once. Oracle:
/// specification (REQ-PDF-246: a page past its budget keeps what it drew
/// and says so, once; the budget that suffices draws the page's whole
/// list, and a page said complete is that whole list).
#[test]
fn every_refusal_of_the_budget_stops_the_page_and_is_said_once() {
    use atomos_budget::Resource;

    let pdf = everything();
    let whole = interpreted(&pdf);
    assert!(whole.complete);
    assert_eq!(whole.findings.kept(), []);
    let wanted = common::shape(&whole);
    for (resource, step) in [(Resource::Work, 1), (Resource::Bytes, 16)] {
        let mut left = 0;
        let mut stopped = 0;
        loop {
            assert!(left < 1 << 22, "{resource}: the page never completes");
            let Some(interpretation) = interpreted_within(&pdf, resource, left) else {
                left += step;
                continue;
            };
            let said = interpretation
                .findings
                .kept()
                .iter()
                .filter(|finding| finding.code == Code::InterpretationExhausted)
                .count();
            assert_eq!(
                said,
                usize::from(!interpretation.complete),
                "{resource} {left}"
            );
            // A page that ran to its end drew all of it: a read the budget
            // refused is never a part the page lacks.
            if interpretation.complete {
                assert_eq!(common::shape(&interpretation), wanted, "{resource} {left}");
                break;
            }
            stopped += 1;
            left += step;
        }
        assert!(stopped > 0, "{resource}");
    }
}

/// The page of [`patterned`]'s pattern showing Helvetica text in render
/// mode `mode` and in `drawing`, after `/A`, a constant alpha of 0.5 for
/// fill and stroke (`/O` sets it back to one).
fn patterned_text(mode: u8, drawing: &str) -> Pdf {
    let mut pdf = patterned(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
         /Resources << >>",
        b"0 0 5 5 re f",
        "",
        "",
    );
    pdf.content = format!("/A gs {drawing} BT /H 10 Tf {mode} Tr 0 0 Td (a) Tj ET").into_bytes();
    pdf.page = pdf.page.replace(
        "/Pattern <<",
        "/ExtGState << /A << /ca 0.5 /CA 0.5 >> /O << /ca 1 /CA 1 >> >> \
         /Font << /H << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> /Pattern <<",
    );
    pdf
}

/// Each glyph run within `items`: the product of the opacities of the
/// groups around it, whether it fills with a pattern, whether it strokes
/// with one.
fn runs_drawn(items: &[Item], opacity: f32) -> Vec<(f32, Option<bool>, Option<bool>)> {
    let patterned = |paint: &Paint| matches!(paint, Paint::Pattern(_));
    let mut runs = Vec::new();
    for item in items {
        match &item.kind {
            Kind::Glyphs(run) => runs.push((
                opacity,
                run.rendering.fill.as_ref().map(patterned),
                run.rendering
                    .stroke
                    .as_ref()
                    .map(|(_, paint)| patterned(paint)),
            )),
            Kind::Group(group) => runs.extend(runs_drawn(&group.items, opacity * group.opacity)),
            Kind::Clip { items, .. } => runs.extend(runs_drawn(items, opacity)),
            _ => {}
        }
    }
    runs
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (text filled
/// with a pattern and stroked with a colour, filled with a colour and
/// stroked with a pattern, filled or stroked alone with a pattern, under a
/// constant alpha). Oracle: specification
/// (section 11.6.4.4: the constant alpha applies to every painting
/// operation, text's included; a pattern does not carry it, so its part of
/// the text is a group of opacity 0.5, the colour's part carries it
/// itself).
#[test]
fn text_painted_with_a_pattern_under_a_constant_alpha_is_translucent() {
    let filled = interpreted(&patterned_text(2, "/Pattern cs /P scn 1 0 0 RG"));
    assert_eq!(
        runs_drawn(&filled.list.items, 1.0),
        [(0.5, Some(true), None), (1.0, None, Some(false))]
    );
    let stroked = interpreted(&patterned_text(2, "1 0 0 rg /Pattern CS /P SCN"));
    assert_eq!(
        runs_drawn(&stroked.list.items, 1.0),
        [(1.0, Some(false), None), (0.5, None, Some(true))]
    );
    let opaque = interpreted(&patterned_text(2, "/Pattern cs /P scn 1 0 0 RG /O gs"));
    assert_eq!(
        runs_drawn(&opaque.list.items, 1.0),
        [(1.0, Some(true), Some(false))]
    );
    let fill_only = interpreted(&patterned_text(0, "/Pattern cs /P scn"));
    assert_eq!(
        runs_drawn(&fill_only.list.items, 1.0),
        [(0.5, Some(true), None)]
    );
    let stroke_only = interpreted(&patterned_text(1, "/Pattern CS /P SCN"));
    assert_eq!(
        runs_drawn(&stroke_only.list.items, 1.0),
        [(0.5, None, Some(true))]
    );
}
