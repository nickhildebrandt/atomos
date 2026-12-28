// SPDX-License-Identifier: Apache-2.0

//! Every operator of ISO 32000-2 Annex A, by its class -- the general and
//! the special graphics state, path construction, painting and clipping,
//! the text object, its state, positioning and showing, Type 3, colour,
//! shading, inline images, external objects, marked content and the
//! compatibility section -- each one's effect on the display list, and
//! each operand it cannot read said as `OperandsUnreadable`.

mod common;

use atomos_paint::kurbo::{Affine, PathEl, Point, Rect, Shape as _};
use atomos_paint::list::colour::ColourSpace;
use atomos_paint::list::glyph::GlyphRun;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::stroke::{Cap, Join, Stroke};
use atomos_paint::list::{Blend, FillRule, Item, Kind, NESTING};
use atomos_pdf_interpret::Interpretation;
use atomos_pdf_syntax::diagnostic::Code;

use common::{Pdf, interpreted, shape, walk};

/// The resources of a page whose `/F1` is the standard 14 Helvetica.
const HELVETICA: &str =
    "/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>";

/// A text body and the places of the glyphs it shows.
type Placed = (&'static [u8], &'static [(f64, f64)]);

/// The codes of an interpretation's findings, in their order.
fn operator_codes(interpretation: &Interpretation) -> Vec<Code> {
    interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect()
}

/// The items within the page's crop clip, depth first.
fn listed(interpretation: &Interpretation) -> Vec<&Item> {
    walk(&interpretation.list.items)
        .into_iter()
        .skip(1)
        .map(|(_, item)| item)
        .collect()
}

/// The words of the items within the page's crop clip.
fn kinds(interpretation: &Interpretation) -> Vec<&'static str> {
    listed(interpretation)
        .into_iter()
        .map(common::kind)
        .collect()
}

/// The page's one stroke: its path's elements and its pen.
fn stroke(interpretation: &Interpretation) -> (Vec<PathEl>, Stroke) {
    let found: Vec<(Vec<PathEl>, Stroke)> = listed(interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Stroke { path, stroke, .. } => Some((path.elements().to_vec(), stroke.clone())),
            _ => None,
        })
        .collect();
    let [one] = found.as_slice() else {
        panic!("one stroke, not {}", found.len());
    };
    one.clone()
}

/// The colour space and components of a solid paint.
fn space_and_components(paint: &Paint) -> (&'static str, Vec<f32>) {
    let Paint::Solid(colour) = paint else {
        panic!("a colour, not {paint:?}");
    };
    let space = match colour.space {
        ColourSpace::Grey => "grey",
        ColourSpace::Rgb => "rgb",
        ColourSpace::Cmyk => "cmyk",
        _ => "other",
    };
    (space, colour.components.to_vec())
}

/// The glyph runs of the page, in the order drawn.
fn runs(interpretation: &Interpretation) -> Vec<&GlyphRun> {
    listed(interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Glyphs(run) => Some(run),
            _ => None,
        })
        .collect()
}

/// Where each glyph of the page lies: its transform's translation.
fn places(interpretation: &Interpretation) -> Vec<(f64, f64)> {
    runs(interpretation)
        .into_iter()
        .flat_map(|run| run.glyphs.iter())
        .map(|glyph| {
            let place = glyph.transform.translation();
            (place.x, place.y)
        })
        .collect()
}

/// Whether `got` lies within a millionth of `wanted`, place by place.
fn near(got: &[(f64, f64)], wanted: &[(f64, f64)]) -> bool {
    got.len() == wanted.len()
        && got
            .iter()
            .zip(wanted)
            .all(|(got, wanted)| (got.0 - wanted.0).abs() < 1e-6 && (got.1 - wanted.1).abs() < 1e-6)
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// operator of the general graphics state and its bounds (a negative
/// width, a miter limit below one, an empty dash). Oracle: specification
/// (ISO 32000-2 section 8.4.3 and Table 56: `w`, `J`, `j`, `M`, `d`, `ri`
/// and `i`).
#[test]
fn the_general_graphics_state_operators_set_the_pen() {
    let interpretation = interpreted(&Pdf::page(
        b"3 w 2 J 1 j 7 M [3 2 1] 2 d /Perceptual ri 50 i 0 0 m 10 0 l S",
        "",
    ));
    assert_eq!(operator_codes(&interpretation), []);
    let (_, pen) = stroke(&interpretation);
    assert_eq!(pen.width, 3.0);
    assert_eq!(pen.cap, Cap::Square);
    assert_eq!(pen.join, Join::Round);
    assert_eq!(pen.miter_limit, 7.0);
    assert_eq!(pen.dash, Some((vec![3.0, 2.0, 1.0], 2.0)));

    let bounded = interpreted(&Pdf::page(b"-2 w 0.5 M [] 0 d 0 0 m 10 0 l S", ""));
    let (_, pen) = stroke(&bounded);
    assert_eq!(pen.width, 2.0);
    assert_eq!(pen.miter_limit, 1.0);
    assert_eq!(pen.dash, None);
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning, a class per
/// operand that cannot be read (too few, of another type, an integer
/// operand not whole, a value no table names). Oracle: specification
/// (ISO 32000-2 section 8.4.4, Table 56: each operator's operands; an
/// operation that cannot be read is said and the state kept).
#[test]
fn a_graphics_state_operator_it_cannot_read_is_said_and_changes_nothing() {
    for operation in [
        &b"w"[..],
        b"(x) J",
        b"3 J",
        b"1.5 j",
        b"9 j",
        b"M",
        b"[1] d",
        b"0 [1] d",
        b"1 ri",
        b"/x i",
        b"1 gs",
        b"1 2 3 4 5 cm",
    ] {
        let mut content = operation.to_vec();
        content.extend_from_slice(b" 0 0 m 10 0 l S");
        let interpretation = interpreted(&Pdf::page(&content, ""));
        let said = String::from_utf8_lossy(operation);
        assert_eq!(
            operator_codes(&interpretation),
            [Code::OperandsUnreadable],
            "{said}"
        );
        let (_, pen) = stroke(&interpretation);
        assert_eq!(pen.width, 1.0, "{said}");
        assert_eq!(pen.cap, Cap::Butt, "{said}");
        assert_eq!(pen.join, Join::Miter, "{said}");
        assert_eq!(pen.dash, None, "{said}");
        let (_, item) = walk(&interpretation.list.items)[1];
        let Kind::Stroke { transform, .. } = &item.kind else {
            panic!("a stroke");
        };
        assert_eq!(*transform, Affine::IDENTITY, "{said}");
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// entry of a graphics state parameter dictionary, and a blend mode array
/// whose first name is unknown. Oracle: specification (ISO 32000-2 section
/// 8.4.5, Table 57; section 11.6.3: the first blend mode of an array the
/// reader knows).
#[test]
fn a_graphics_state_dictionary_sets_its_parameters() {
    let interpretation = interpreted(&Pdf::page(
        b"/G gs 0 0 m 10 0 l S 0 0 5 5 re f",
        "/Resources << /ExtGState << /G << /LW 4 /LC 1 /LJ 2 /ML 3 /D [[4 2] 1] \
         /RI /Saturation /CA 0.5 /ca 0.25 /BM [/Bogus /Screen] >> >> >>",
    ));
    assert_eq!(operator_codes(&interpretation), []);
    let drawn = listed(&interpretation);
    assert_eq!(kinds(&interpretation), ["group", "stroke", "group", "fill"]);
    let Kind::Group(group) = &drawn[0].kind else {
        panic!("a group");
    };
    assert_eq!(group.blend, Blend::Screen);
    let Kind::Stroke {
        stroke: pen, paint, ..
    } = &drawn[1].kind
    else {
        panic!("a stroke");
    };
    assert_eq!(pen.width, 4.0);
    assert_eq!(pen.cap, Cap::Round);
    assert_eq!(pen.join, Join::Bevel);
    assert_eq!(pen.miter_limit, 3.0);
    assert_eq!(pen.dash, Some((vec![4.0, 2.0], 1.0)));
    let Paint::Solid(colour) = paint else {
        panic!("a colour");
    };
    assert_eq!(colour.alpha, 0.5);
    let Kind::Fill {
        paint: Paint::Solid(colour),
        ..
    } = &drawn[3].kind
    else {
        panic!("a fill of a colour");
    };
    assert_eq!(colour.alpha, 0.25);

    // Blend modes no reader knows are `Normal`, a name or an array; a dash
    // without its phase is no dash.
    let normal = interpreted(&Pdf::page(
        b"/A gs 0 0 1 1 re f /B gs 0 0 m 1 0 l S",
        "/Resources << /ExtGState << /A << /BM /Bogus >> /B << /BM [/Bogus] /D [[4 2]] >> >> >>",
    ));
    assert_eq!(kinds(&normal), ["fill", "stroke"]);
    assert_eq!(stroke(&normal).1.dash, None);
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning (a name the
/// resources lack). Oracle: specification (ISO 32000-2 section 8.4.5: `gs`
/// names a dictionary of the resources' `/ExtGState`).
#[test]
fn a_graphics_state_the_resources_lack_is_said() {
    let interpretation = interpreted(&Pdf::page(b"/Nope gs 0 0 1 1 re f", ""));
    assert_eq!(operator_codes(&interpretation), [Code::ResourceMissing]);
    assert_eq!(kinds(&interpretation), ["fill"]);
}

/// Verifies: REQ-PDF-90. Technique: state-transition testing (`q`, `cm`,
/// `Q`; a `Q` with no `q` before it, on the page and within a form).
/// Oracle: specification (ISO 32000-2 section 8.4.2: `Q` restores the
/// state `q` saved; a form's `Q` restores no state saved outside it,
/// section 8.10.1).
#[test]
fn the_special_graphics_state_operators_save_and_restore() {
    let interpretation = interpreted(&Pdf::page(
        b"Q q 2 0 0 2 5 5 cm 0 0 1 1 re f Q 0 0 1 1 re f",
        "",
    ));
    assert_eq!(operator_codes(&interpretation), []);
    let transforms: Vec<Affine> = listed(&interpretation)
        .into_iter()
        .filter_map(|item| match &item.kind {
            Kind::Fill { transform, .. } => Some(*transform),
            _ => None,
        })
        .collect();
    assert_eq!(
        transforms,
        [
            Affine::new([2.0, 0.0, 0.0, 2.0, 5.0, 5.0]),
            Affine::IDENTITY
        ]
    );

    // Within a form, a `Q` past the form's own saved states closes nothing:
    // the form's bounding box still clips what it draws after.
    let mut pdf = Pdf::page(b"/F Do", "/Resources << /XObject << /F 5 0 R >> >>");
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10]",
        b"Q Q 0 0 1 1 re f",
    );
    let form = interpreted(&pdf);
    assert_eq!(
        shape(&form)
            .into_iter()
            .map(|(depth, word, _)| (depth, word))
            .collect::<Vec<_>>(),
        [(0, "clip"), (1, "fill")]
    );
}

/// The elements of the path the page `content` strokes.
fn stroked(content: &[u8]) -> Vec<PathEl> {
    let interpretation = interpreted(&Pdf::page(content, ""));
    assert_eq!(
        operator_codes(&interpretation),
        [],
        "{}",
        String::from_utf8_lossy(content)
    );
    stroke(&interpretation).0
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// path construction operator, with and without a current point. Oracle:
/// specification (ISO 32000-2 section 8.5.2.1, Table 58: `v` replicates
/// the current point, `y` the final point; `h` returns to the subpath's
/// start; readers begin a subpath where a segment has no current point).
#[test]
fn the_path_construction_operators_build_the_path() {
    let point = Point::new;
    assert_eq!(
        stroked(b"10 20 m 30 40 l 1 2 3 4 5 6 c 7 8 9 10 v 11 12 13 14 y h 0 1 2 3 v S"),
        [
            PathEl::MoveTo(point(10.0, 20.0)),
            PathEl::LineTo(point(30.0, 40.0)),
            PathEl::CurveTo(point(1.0, 2.0), point(3.0, 4.0), point(5.0, 6.0)),
            PathEl::CurveTo(point(5.0, 6.0), point(7.0, 8.0), point(9.0, 10.0)),
            PathEl::CurveTo(point(11.0, 12.0), point(13.0, 14.0), point(13.0, 14.0)),
            PathEl::ClosePath,
            PathEl::CurveTo(point(10.0, 20.0), point(0.0, 1.0), point(2.0, 3.0)),
        ]
    );
    // Without a current point.
    assert_eq!(stroked(b"30 40 l S"), [PathEl::MoveTo(point(30.0, 40.0))]);
    assert_eq!(
        stroked(b"1 2 3 4 5 6 c S"),
        [
            PathEl::MoveTo(point(1.0, 2.0)),
            PathEl::CurveTo(point(1.0, 2.0), point(3.0, 4.0), point(5.0, 6.0)),
        ]
    );
    assert_eq!(
        stroked(b"3 4 5 6 v S"),
        [
            PathEl::MoveTo(point(3.0, 4.0)),
            PathEl::CurveTo(point(3.0, 4.0), point(3.0, 4.0), point(5.0, 6.0)),
        ]
    );
    assert_eq!(
        stroked(b"1 2 5 6 y S"),
        [
            PathEl::MoveTo(point(1.0, 2.0)),
            PathEl::CurveTo(point(1.0, 2.0), point(5.0, 6.0), point(5.0, 6.0)),
        ]
    );
    assert_eq!(stroked(b"h S"), []);
    assert_eq!(
        stroked(b"1 2 3 4 re S"),
        [
            PathEl::MoveTo(point(1.0, 2.0)),
            PathEl::LineTo(point(4.0, 2.0)),
            PathEl::LineTo(point(4.0, 6.0)),
            PathEl::LineTo(point(1.0, 6.0)),
            PathEl::ClosePath,
        ]
    );
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning, a class per
/// path construction operator without its operands. Oracle: specification
/// (upstream's rule kept: a path operator whose operands cannot be read
/// ends the stream, so that no other shape is drawn).
#[test]
fn a_path_construction_operator_it_cannot_read_ends_the_stream() {
    for operation in [&b"m"[..], b"1 l", b"1 2 3 c", b"1 v", b"1 2 3 y", b"1 2 re"] {
        let mut content = b"0 0 m 5 5 l ".to_vec();
        content.extend_from_slice(operation);
        content.extend_from_slice(b" S 0 0 1 1 re f");
        let interpretation = interpreted(&Pdf::page(&content, ""));
        let said = String::from_utf8_lossy(operation);
        assert_eq!(
            operator_codes(&interpretation),
            [Code::OperandsUnreadable],
            "{said}"
        );
        assert_eq!(shape(&interpretation), [], "{said}");
    }
}

/// Verifies: REQ-PDF-90. Technique: decision table (fill or not, by which
/// rule, stroke or not, close or not: each path painting operator).
/// Oracle: specification (ISO 32000-2 section 8.5.3, Table 59).
#[test]
fn the_path_painting_operators_fill_and_stroke_by_their_rules() {
    let cases: [(&[u8], Option<FillRule>, bool, bool); 10] = [
        (b"S", None, true, false),
        (b"s", None, true, true),
        (b"f", Some(FillRule::NonZero), false, false),
        (b"F", Some(FillRule::NonZero), false, false),
        (b"f*", Some(FillRule::EvenOdd), false, false),
        (b"B", Some(FillRule::NonZero), true, false),
        (b"B*", Some(FillRule::EvenOdd), true, false),
        (b"b", Some(FillRule::NonZero), true, true),
        (b"b*", Some(FillRule::EvenOdd), true, true),
        (b"n", None, false, false),
    ];
    for (operator, fill, stroke, closed) in cases {
        let mut content = b"0 0 m 10 0 l 10 10 l ".to_vec();
        content.extend_from_slice(operator);
        let interpretation = interpreted(&Pdf::page(&content, ""));
        let said = String::from_utf8_lossy(operator);
        assert_eq!(operator_codes(&interpretation), [], "{said}");
        let drawn = listed(&interpretation);
        let mut wanted = Vec::new();
        if fill.is_some() {
            wanted.push("fill");
        }
        if stroke {
            wanted.push("stroke");
        }
        assert_eq!(kinds(&interpretation), wanted, "{said}");
        for item in drawn {
            let (path, rule) = match &item.kind {
                Kind::Fill { path, rule, .. } => (path, Some(*rule)),
                Kind::Stroke { path, .. } => (path, None),
                other => panic!("{said}: a fill or a stroke, not {other:?}"),
            };
            if rule.is_some() {
                assert_eq!(rule, fill, "{said}");
            }
            assert_eq!(
                path.elements().last() == Some(&PathEl::ClosePath),
                closed,
                "{said}"
            );
            // The item is made by the path's construction and its painting.
            assert_eq!(item.provenance.bytes.start, 0, "{said}");
        }
    }
    // A painting operator without a path paints the empty path, made by
    // its own bytes alone.
    let empty = interpreted(&Pdf::page(b"1 0 0 rg f", ""));
    assert_eq!(shape(&empty), [(0, "fill", 9..10)]);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (`W` and
/// `W*`). Oracle: specification (ISO 32000-2 section 8.5.4: the clip by the
/// non-zero or the even-odd rule, set by the painting operator after).
#[test]
fn the_clipping_operators_clip_by_their_rules() {
    for (operator, rule) in [(&b"W"[..], FillRule::NonZero), (b"W*", FillRule::EvenOdd)] {
        let mut content = b"0 0 m 10 0 l 10 10 l ".to_vec();
        content.extend_from_slice(operator);
        content.extend_from_slice(b" n 0 0 5 5 re f");
        let interpretation = interpreted(&Pdf::page(&content, ""));
        let said = String::from_utf8_lossy(operator);
        assert_eq!(operator_codes(&interpretation), [], "{said}");
        let drawn = walk(&interpretation.list.items);
        let Kind::Clip {
            path, rule: got, ..
        } = &drawn[1].1.kind
        else {
            panic!("{said}: a clip");
        };
        assert_eq!(*got, rule, "{said}");
        assert_eq!(
            path.bounding_box(),
            Rect::new(0.0, 0.0, 10.0, 10.0),
            "{said}"
        );
        assert_eq!(drawn[2].0, 2, "{said}: the fill within the clip");
    }
}

/// Verifies: REQ-PDF-246, REQ-PDF-243. Technique: boundary value analysis
/// at `NESTING` scopes (a group opened at it, then a clip past it, and a
/// scope at one less). Oracle: specification (`atomos-paint`'s bound: a
/// scope past `NESTING` is left out with what it holds, said once).
#[test]
fn scopes_nested_past_the_lists_bound_are_left_out_and_said_once() {
    // The page's crop clip is the first scope.
    let mut content = b"q 0 0 100 100 re W n\n".repeat(NESTING - 1);
    content.extend_from_slice(b"0 0 3 3 re f /H gs 0 0 1 1 re B q 0 0 50 50 re W n 0 0 1 1 re f\n");
    content.extend_from_slice(&b"Q\n".repeat(NESTING));
    content.extend_from_slice(b"0 0 2 2 re f");
    let interpretation = interpreted(&Pdf::page(
        &content,
        "/Resources << /ExtGState << /H << /ca 0.5 >> >> >>",
    ));
    let findings = interpretation.findings.kept();
    assert_eq!(operator_codes(&interpretation), [Code::DrawingTooDeep]);
    // Said where it was met: the group of `B`.
    let at = content
        .windows(16)
        .position(|window| window == b"0 0 1 1 re B q 0")
        .expect("the B");
    assert_eq!(findings[0].provenance.bytes.start, at as u64);
    let drawn = shape(&interpretation);
    let fills: Vec<usize> = drawn
        .iter()
        .filter(|(_, word, _)| *word == "fill")
        .map(|(depth, _, _)| *depth)
        .collect();
    assert_eq!(fills, [NESTING - 1, 0]);
    assert_eq!(
        drawn.iter().filter(|(_, word, _)| *word == "group").count(),
        0
    );

    // A clip past the bound before anything else is said at the clip.
    let mut content = b"q 0 0 100 100 re W n\n".repeat(NESTING);
    content.extend_from_slice(b"0 0 1 1 re f");
    let clipped = interpreted(&Pdf::page(&content, ""));
    assert_eq!(operator_codes(&clipped), [Code::DrawingTooDeep]);
    let at = content.len() - 31;
    assert_eq!(&content[at..at + 8], b"0 0 100 ");
    assert_eq!(clipped.findings.kept()[0].provenance.bytes.start, at as u64);
    assert_eq!(shape(&clipped), []);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a stroke of
/// a shading pattern under a stroking alpha of a half). Oracle:
/// specification (ISO 32000-2 section 11.6.4.4: `/CA` is the stroke's
/// constant opacity, which a pattern's paint does not carry: a group of
/// that opacity holds the stroke).
#[test]
fn a_patterns_stroke_under_a_constant_alpha_is_a_group_of_that_opacity() {
    let interpretation = interpreted(&Pdf::page(
        b"/H gs /Pattern CS /P SCN 0 0 m 10 0 l S",
        "/Resources << /ExtGState << /H << /CA 0.5 >> >> /Pattern << /P << /PatternType 2 \
         /Shading << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 10 0] \
         /Extend [true true] /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] \
         /C1 [0 0 1] /N 1 >> >> >> >> >>",
    ));
    assert_eq!(operator_codes(&interpretation), []);
    assert_eq!(kinds(&interpretation), ["group", "stroke"]);
    let drawn = listed(&interpretation);
    let Kind::Group(group) = &drawn[0].kind else {
        panic!("a group");
    };
    assert_eq!(group.opacity, 0.5);
    let Kind::Stroke { paint, .. } = &drawn[1].kind else {
        panic!("a stroke");
    };
    assert!(matches!(paint, Paint::Gradient(_)), "{paint:?}");
}

/// The page of `body` shown within a text object in Helvetica at 10
/// points from (10, 50).
fn text(body: &[u8]) -> Pdf {
    let mut content = b"BT /F1 10 Tf 10 50 Td ".to_vec();
    content.extend_from_slice(body);
    content.extend_from_slice(b" ET");
    Pdf::page(&content, HELVETICA)
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// operator of the text state, the text positioning and the text showing.
/// Oracle: specification (ISO 32000-2 sections 9.3, 9.4.2 to 9.4.4: the
/// glyph displacement `(w0 * Tfs + Tc + Tw) * Th`; Helvetica's `a` is 556
/// units wide and its space 278, the standard 14's metrics).
#[test]
fn the_text_operators_place_each_glyph() {
    let cases: [Placed; 10] = [
        (b"2 Tc (aa) Tj", &[(10.0, 50.0), (17.56, 50.0)]),
        (
            b"3 Tw (a a) Tj",
            &[(10.0, 50.0), (15.56, 50.0), (21.34, 50.0)],
        ),
        (b"50 Tz (aa) Tj", &[(10.0, 50.0), (12.78, 50.0)]),
        (b"12 TL T* (a) Tj", &[(10.0, 38.0)]),
        (b"3 Ts (a) Tj", &[(10.0, 53.0)]),
        (b"5 -14 TD (a) Tj T* (a) Tj", &[(15.0, 36.0), (15.0, 22.0)]),
        (b"1 0 0 1 100 120 Tm (a) Tj", &[(100.0, 120.0)]),
        (b"12 TL (a) '", &[(10.0, 38.0)]),
        (
            b"12 TL 3 2 (a a) \"",
            &[(10.0, 38.0), (17.56, 38.0), (25.34, 38.0)],
        ),
        (b"[(a) -500 (a) /x] TJ", &[(10.0, 50.0), (20.56, 50.0)]),
    ];
    for (body, wanted) in cases {
        let interpretation = interpreted(&text(body));
        let said = String::from_utf8_lossy(body);
        assert_eq!(operator_codes(&interpretation), [], "{said}");
        let got = places(&interpretation);
        assert!(near(&got, wanted), "{said}: {got:?}");
    }
    // `Tz` scales the glyph across; `BT` begins at the identity matrix.
    let scaled = interpreted(&text(b"50 Tz (a) Tj ET BT (a) Tj"));
    let glyphs: Vec<Affine> = runs(&scaled)
        .into_iter()
        .flat_map(|run| run.glyphs.iter().map(|glyph| glyph.transform))
        .collect();
    assert_eq!(glyphs.len(), 2);
    assert!((glyphs[0].as_coeffs()[0] - 5.0).abs() < 1e-9);
    assert!((glyphs[0].as_coeffs()[3] - 10.0).abs() < 1e-9);
    assert!(near(&places(&scaled), &[(10.0, 50.0), (0.0, 0.0)]));
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning, a class per
/// text operator whose operands cannot be read. Oracle: specification
/// (ISO 32000-2 sections 9.3 to 9.4, Tables 103, 106 and 107: each
/// operator's operands; the state kept where they cannot be read).
#[test]
fn a_text_operator_it_cannot_read_is_said_and_changes_nothing() {
    for body in [
        &b"Tc"[..],
        b"Tw",
        b"Tz",
        b"TL",
        b"(x) Tr",
        b"1.5 Tr",
        b"Ts",
        b"/F1 Tf",
        b"1 2 Tf",
        b"1 Td",
        b"1 TD",
        b"1 2 3 4 5 Tm",
        b"1 Tj",
        b"1 '",
        b"1 2 3 \"",
        b"1 2 \"",
        b"1 TJ",
        b"d0",
        b"1 2 3 4 5 d1",
    ] {
        let mut content = body.to_vec();
        content.extend_from_slice(b" (a) Tj");
        let interpretation = interpreted(&text(&content));
        let said = String::from_utf8_lossy(body);
        assert_eq!(
            operator_codes(&interpretation),
            [Code::OperandsUnreadable],
            "{said}"
        );
        assert!(
            near(&places(&interpretation), &[(10.0, 50.0)]),
            "{said}: {:?}",
            places(&interpretation)
        );
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// text rendering mode and a value no mode has. Oracle: specification (ISO
/// 32000-2 section 9.3.6, Table 104: modes 0 to 7 fill, stroke, both or
/// neither, and 4 to 7 add the glyphs to the clip at `ET`).
#[test]
fn each_text_rendering_mode_fills_strokes_and_clips_as_it_says() {
    let cases = [
        (0, true, false, false),
        (1, false, true, false),
        (2, true, true, false),
        (3, false, false, false),
        (4, true, false, true),
        (5, false, true, true),
        (6, true, true, true),
        (7, false, false, true),
        (9, true, false, false),
    ];
    for (mode, fills, strokes, clips) in cases {
        let content = format!("BT /F1 10 Tf {mode} Tr 10 50 Td (H) Tj ET 0 0 1 1 re f");
        let interpretation = interpreted(&Pdf::page(content.as_bytes(), HELVETICA));
        assert_eq!(operator_codes(&interpretation), [], "mode {mode}");
        let found = runs(&interpretation);
        let [run] = found.as_slice() else {
            panic!("mode {mode}: one run");
        };
        assert_eq!(run.rendering.fill.is_some(), fills, "mode {mode}");
        assert_eq!(run.rendering.stroke.is_some(), strokes, "mode {mode}");
        let drawn = walk(&interpretation.list.items);
        let last = drawn.last().expect("the fill after the text");
        assert_eq!(last.0, if clips { 2 } else { 1 }, "mode {mode}");
        if clips {
            let Kind::Clip { path, .. } = &drawn[drawn.len() - 2].1.kind else {
                panic!("mode {mode}: the clip of the glyphs");
            };
            // The outline of Helvetica's `H`, 10 points high at (10, 50).
            let bounds = path.bounding_box();
            assert!(bounds.x0 >= 10.0 && bounds.x1 <= 17.3, "{bounds:?}");
            assert!(bounds.y0 >= 49.9 && bounds.y1 <= 57.3, "{bounds:?}");
        }
    }
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (a glyph with
/// an outline, the space without one, a glyph never shown). Oracle:
/// specification (`atomos-paint`'s glyph font: the outline of a glyph an
/// em one unit tall, none for a glyph it does not have; one identity for
/// the runs of one font).
#[test]
fn a_runs_font_hands_the_list_the_outlines_of_the_glyphs_shown() {
    let interpretation = interpreted(&text(b"(H) Tj ( ) Tj"));
    let found = runs(&interpretation);
    let [letter, space] = found.as_slice() else {
        panic!("two runs");
    };
    assert_eq!(letter.font.identity(), space.font.identity());
    let outline = letter
        .font
        .outline(letter.glyphs[0].id)
        .expect("the outline of H");
    let bounds = outline.bounding_box();
    assert!(bounds.height() > 0.6 && bounds.height() < 0.8, "{bounds:?}");
    assert_eq!(space.font.outline(space.glyphs[0].id), None);
    assert_eq!(letter.font.outline(u32::MAX), None);
    let described = format!("{:?}", letter.font);
    assert!(described.starts_with("Outlines"), "{described}");
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (text without a font; a font the resources lack; a font of no type the
/// font layer reads; the same font object read once for two `Tf`).
/// Oracle: specification (ISO 32000-2 section 9.2.2: `Tf` names a font of
/// the resources' `/Font`; text without one shows nothing).
#[test]
fn the_font_operator_reads_a_font_of_the_resources_or_says_why_not() {
    let fontless = interpreted(&Pdf::page(b"BT 10 50 Td (a) Tj ET", ""));
    assert_eq!(operator_codes(&fontless), []);
    assert_eq!(shape(&fontless), []);

    let missing = interpreted(&Pdf::page(b"BT /F9 10 Tf (a) Tj ET", HELVETICA));
    assert_eq!(operator_codes(&missing), [Code::ResourceMissing]);
    assert_eq!(shape(&missing), []);

    let unknown = interpreted(&Pdf::page(
        b"BT /F1 10 Tf (a) Tj ET",
        "/Resources << /Font << /F1 << /Type /Font /Subtype /Bogus >> >> >>",
    ));
    assert_eq!(operator_codes(&unknown), [Code::FontTypeUnknown]);
    assert_eq!(shape(&unknown), []);

    let mut pdf = Pdf::page(
        b"BT /F1 10 Tf (a) Tj /F1 12 Tf (a) Tj ET",
        "/Resources << /Font << /F1 5 0 R >> >>",
    );
    pdf.object(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let twice = interpreted(&pdf);
    let found = runs(&twice);
    let [first, second] = found.as_slice() else {
        panic!("two runs");
    };
    assert!(std::sync::Arc::ptr_eq(&first.font, &second.font));
    assert!((second.glyphs[0].transform.as_coeffs()[0] - 12.0).abs() < 1e-9);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a graphics
/// state dictionary's `/Font`). Oracle: specification (ISO 32000-2 section
/// 8.4.5, Table 57: `/Font` an array of a font dictionary's reference and
/// a size, as `Tf` sets them; another array sets none).
#[test]
fn a_graphics_state_dictionarys_font_is_the_text_font() {
    let mut pdf = Pdf::page(
        b"BT /G gs 10 50 Td (a) Tj ET",
        "/Resources << /ExtGState << /G << /Font [5 0 R 12] >> >> >>",
    );
    pdf.object(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let interpretation = interpreted(&pdf);
    assert_eq!(operator_codes(&interpretation), []);
    let found = runs(&interpretation);
    assert_eq!(found.len(), 1);
    assert!((found[0].glyphs[0].transform.as_coeffs()[0] - 12.0).abs() < 1e-9);

    // An array of no font's reference sets no font.
    let named = interpreted(&Pdf::page(
        b"BT /G gs 10 50 Td (a) Tj ET",
        "/Resources << /ExtGState << /G << /Font [/Helvetica 12] >> >> >>",
    ));
    assert_eq!(operator_codes(&named), []);
    assert_eq!(shape(&named), []);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (a font that
/// writes vertically, its glyphs advanced and adjusted down the line).
/// Oracle: specification (ISO 32000-2 sections 9.4.4 and 9.7.4.3: a
/// vertical font's displacement is its `/DW2` advance, `-1000` by
/// default; a `TJ` number moves along the line's direction).
#[test]
fn a_vertical_font_advances_its_glyphs_down_the_line() {
    let interpretation = interpreted(&Pdf::page(
        b"BT /V 10 Tf 10 150 Td <00240025> Tj [<0024> 500 <0025>] TJ ET",
        "/Resources << /Font << /V << /Type /Font /Subtype /Type0 /BaseFont /Helvetica \
         /Encoding /Identity-V /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 \
         /BaseFont /Helvetica /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) \
         /Supplement 0 >> >>] >> >> >>",
    ));
    let got = places(&interpretation);
    assert_eq!(got.len(), 4, "{:?}", interpretation.findings);
    for place in &got {
        assert!((place.0 - got[0].0).abs() < 1e-9, "{got:?}");
    }
    let step = got[1].1 - got[0].1;
    assert!((step + 10.0).abs() < 1e-9, "{got:?}");
    assert!((got[2].1 - got[1].1 - step).abs() < 1e-9, "{got:?}");
    // The adjustment of 500 moves the next glyph half an em further down.
    assert!((got[3].1 - got[2].1 - (step - 5.0)).abs() < 1e-9, "{got:?}");
    let run = runs(&interpretation)[0];
    let bounds = run.glyphs[0].bounds;
    assert!((bounds.width() - 10.0).abs() < 1e-9, "{bounds:?}");
    assert!((bounds.height() - 10.0).abs() < 1e-9, "{bounds:?}");
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// stroke colour operator. Oracle: specification (ISO 32000-2 section
/// 8.6.8, Table 73: `CS`, `SC`, `SCN`, `G`, `RG` and `K` set the stroking
/// colour as their non-stroking twins set the fill).
#[test]
fn each_stroke_colour_operator_sets_its_space_and_components() {
    let cases: [(&[u8], &str, &[f32]); 5] = [
        (b"/DeviceRGB CS 0 0 1 SC", "rgb", &[0.0, 0.0, 1.0]),
        (b"/DeviceGray CS 0.25 SCN", "grey", &[0.25]),
        (b"0.5 G", "grey", &[0.5]),
        (b"1 0 0 RG", "rgb", &[1.0, 0.0, 0.0]),
        (b"0 0 0 1 K", "cmyk", &[0.0, 0.0, 0.0, 1.0]),
    ];
    for (operation, space, components) in cases {
        let mut content = operation.to_vec();
        content.extend_from_slice(b" 0 0 m 10 0 l S");
        let interpretation = interpreted(&Pdf::page(&content, ""));
        let said = String::from_utf8_lossy(operation);
        assert_eq!(operator_codes(&interpretation), [], "{said}");
        let (_, item) = walk(&interpretation.list.items)[1];
        let Kind::Stroke { paint, .. } = &item.kind else {
            panic!("{said}: a stroke");
        };
        assert_eq!(
            space_and_components(paint),
            (space, components.to_vec()),
            "{said}"
        );
    }
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (an operand of no colour; too few components; a space that cannot be
/// read; a pattern space without a pattern; a space that marks nothing).
/// Oracle: specification (ISO 32000-2 section 8.6.8: a space that cannot
/// be read is said and drawn as `DeviceGray`; section 8.6.6.4: the
/// colourant `None` marks nothing).
#[test]
fn a_colour_operator_it_cannot_use_is_said_or_marks_nothing() {
    for operation in [&b"(x) sc"[..], b"0 1 RG", b"1 2 rg", b"1 2 3 k"] {
        let mut content = operation.to_vec();
        content.extend_from_slice(b" 0 0 1 1 re f");
        let interpretation = interpreted(&Pdf::page(&content, ""));
        let said = String::from_utf8_lossy(operation);
        assert_eq!(
            operator_codes(&interpretation),
            [Code::OperandsUnreadable],
            "{said}"
        );
        let (_, item) = walk(&interpretation.list.items)[1];
        let Kind::Fill { paint, .. } = &item.kind else {
            panic!("{said}: a fill");
        };
        assert_eq!(space_and_components(paint), ("grey", vec![0.0]), "{said}");
    }

    let unreadable = interpreted(&Pdf::page(b"0 0 1 rg /Nothing cs 0 0 1 1 re f", ""));
    assert_eq!(operator_codes(&unreadable), [Code::ColourSpaceUnreadable]);
    let (_, item) = walk(&unreadable.list.items)[1];
    let Kind::Fill { paint, .. } = &item.kind else {
        panic!("a fill");
    };
    assert_eq!(space_and_components(paint), ("grey", vec![0.0]));

    let patternless = interpreted(&Pdf::page(b"/Pattern cs 0.5 scn 0 0 1 1 re f", ""));
    assert_eq!(operator_codes(&patternless), []);
    assert_eq!(shape(&patternless), []);

    let none = interpreted(&Pdf::page(
        b"/S cs 1 sc 0 0 1 1 re f",
        "/Resources << /ColorSpace << /S [/Separation /None /DeviceGray \
         << /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [1] /N 1 >>] >> >>",
    ));
    assert_eq!(operator_codes(&none), []);
    assert_eq!(shape(&none), []);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a glyph
/// description operator met on a page). Oracle: specification (ISO 32000-2
/// section 9.6.4: `d0` and `d1` are a glyph procedure's, `d1` making its
/// colour operators ignored; on a page neither sets anything).
#[test]
fn the_type3_operators_set_how_colour_operators_are_read() {
    let coloured = interpreted(&Pdf::page(b"1000 0 d0 1 0 0 rg 0 0 1 1 re f", ""));
    assert_eq!(operator_codes(&coloured), []);
    let (_, item) = walk(&coloured.list.items)[1];
    let Kind::Fill { paint, .. } = &item.kind else {
        panic!("a fill");
    };
    assert_eq!(space_and_components(paint), ("rgb", vec![1.0, 0.0, 0.0]));

    let uncoloured = interpreted(&Pdf::page(
        b"1000 0 0 0 750 750 d1 1 0 0 rg 0 0 1 1 re f",
        "",
    ));
    assert_eq!(operator_codes(&uncoloured), []);
    let (_, item) = walk(&uncoloured.list.items)[1];
    let Kind::Fill { paint, .. } = &item.kind else {
        panic!("a fill");
    };
    assert_eq!(space_and_components(paint), ("rgb", vec![1.0, 0.0, 0.0]));
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (an axial shading extended at both ends; an operand of no name; a name
/// the resources lack; a shading of no dictionary; one whose space cannot
/// be read). Oracle: specification (ISO 32000-2 section 8.7.4.2: `sh`
/// paints the shading over the clip; Table 77).
#[test]
fn the_shading_operator_paints_its_shading_or_says_why_not() {
    let shadings = "/Resources << /Shading << \
        /A << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] /Extend [true true] \
        /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >> \
        /N 5 \
        /C << /ShadingType 2 /ColorSpace /Nothing /Coords [0 0 100 0] \
        /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >> >> >>";
    let painted = interpreted(&Pdf::page(b"/A sh", shadings));
    assert_eq!(operator_codes(&painted), []);
    let (_, item) = walk(&painted.list.items)[1];
    let Kind::Fill { path, paint, .. } = &item.kind else {
        panic!("a fill");
    };
    assert!(matches!(paint, Paint::Gradient(_)), "{paint:?}");
    assert_eq!(path.bounding_box(), Rect::new(0.0, 0.0, 200.0, 200.0));

    for (content, code) in [
        (&b"1 sh"[..], Code::OperandsUnreadable),
        (b"/Z sh", Code::ResourceMissing),
        (b"/N sh", Code::ShadingUnreadable),
        (b"/C sh", Code::ColourSpaceUnreadable),
    ] {
        let interpretation = interpreted(&Pdf::page(content, shadings));
        let said = String::from_utf8_lossy(content);
        assert_eq!(operator_codes(&interpretation), [code], "{said}");
        assert_eq!(shape(&interpretation), [], "{said}");
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (an inline
/// image of abbreviated keys). Oracle: specification (ISO 32000-2 section
/// 8.9.7: `BI`, `ID` and `EI` make one image on the unit square).
#[test]
fn the_inline_image_operators_draw_one_image() {
    let content = b"q 4 0 0 4 0 0 cm BI /W 1 /H 1 /CS /G /BPC 8 ID \x80 EI Q";
    let interpretation = interpreted(&Pdf::page(content, ""));
    assert_eq!(operator_codes(&interpretation), []);
    // From `BI` to `EI`, counted by hand.
    assert_eq!(shape(&interpretation), [(0, "image", 17..51)]);
    let (_, item) = walk(&interpretation.list.items)[1];
    let Kind::Image(image) = &item.kind else {
        panic!("an image");
    };
    assert_eq!(
        image.transform,
        Affine::new([4.0, 0.0, 0.0, -4.0, 0.0, 4.0])
    );
    assert_eq!(content.len(), 53);
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (a form with a matrix and no bounding box; a PostScript object; one of
/// no subtype the reader draws; a name the resources lack; an operand of
/// no name). Oracle: specification (ISO 32000-2 section 8.8: `Do`; section
/// 8.10.1: a form's `/Matrix`; section 8.8.2: a PostScript object is not
/// drawn).
#[test]
fn the_external_object_operator_draws_forms_and_says_what_it_cannot() {
    let mut pdf = Pdf::page(
        b"/F Do /P Do /O Do /Z Do 1 Do",
        "/Resources << /XObject << /F 5 0 R /P 6 0 R /O 7 0 R >> >>",
    );
    pdf.stream(
        "/Type /XObject /Subtype /Form /Matrix [2 0 0 2 1 1]",
        b"0 0 1 1 re f",
    );
    pdf.stream("/Type /XObject /Subtype /PS", b"showpage");
    pdf.stream("/Type /XObject /Subtype /Other", b"");
    let interpretation = interpreted(&pdf);
    assert_eq!(
        operator_codes(&interpretation),
        [
            Code::ResourceMissing,
            Code::ResourceMissing,
            Code::OperandsUnreadable
        ]
    );
    let findings = interpretation.findings.kept();
    assert_eq!(findings[0].object.map(|object| object.number), Some(7));
    assert_eq!(findings[1].object, None);
    // The form's fill, its matrix taken, no clip around it.
    assert_eq!(kinds(&interpretation), ["fill"]);
    let Kind::Fill { transform, .. } = &listed(&interpretation)[0].kind else {
        panic!("a fill");
    };
    assert_eq!(*transform, Affine::new([2.0, 0.0, 0.0, 2.0, 1.0, 1.0]));
}

/// Verifies: REQ-PDF-57, REQ-PDF-243. Technique: equivalence partitioning,
/// a class per marked-content operator and per operand it cannot read.
/// Oracle: specification (ISO 32000-2 section 14.6, Table 352: `MP` and
/// `DP` mark a point, no sequence; `BMC` and `BDC` begin one `EMC` ends;
/// a sequence a form leaves open ends with it).
#[test]
fn the_marked_content_operators_tag_what_they_hold() {
    let interpretation = interpreted(&Pdf::page(
        b"/X MP /X <</MCID 1>> DP EMC /OC <</Type /OCG>> BDC 0 0 1 1 re f EMC",
        "",
    ));
    assert_eq!(operator_codes(&interpretation), []);
    assert_eq!(interpretation.tags.len(), 1);
    let tag = interpretation
        .tag(listed(&interpretation)[0].provenance.tag)
        .expect("the OC sequence");
    assert_eq!(&*tag.name, "OC");
    assert_eq!(tag.optional_content, None);

    for operation in [&b"1 BMC"[..], b"1 2 BDC"] {
        let mut content = operation.to_vec();
        content.extend_from_slice(b" 0 0 1 1 re f");
        let unread = interpreted(&Pdf::page(&content, ""));
        let said = String::from_utf8_lossy(operation);
        assert_eq!(
            operator_codes(&unread),
            [Code::OperandsUnreadable],
            "{said}"
        );
        assert_eq!(listed(&unread)[0].provenance.tag, 0, "{said}");
    }

    let mut pdf = Pdf::page(
        b"/F Do 0 0 2 2 re f",
        "/Resources << /XObject << /F 5 0 R >> >>",
    );
    pdf.stream("/Type /XObject /Subtype /Form", b"/P BMC 0 0 1 1 re f");
    let open = interpreted(&pdf);
    let drawn = listed(&open);
    assert_eq!(drawn.len(), 2);
    assert_ne!(drawn[0].provenance.tag, 0);
    assert_eq!(drawn[1].provenance.tag, 0);
}

/// Verifies: REQ-PDF-243. Technique: state-transition testing (sections
/// nested, closed, and an unknown operator after the last closes). Oracle:
/// specification (ISO 32000-2 section 7.8.2: unknown operators within
/// `BX` and `EX` are ignored, outside them an error).
#[test]
fn the_compatibility_operators_bound_where_unknown_operators_are_ignored() {
    let interpretation = interpreted(&Pdf::page(b"BX BX EX foo EX EX bar 0 0 1 1 re f", ""));
    assert_eq!(operator_codes(&interpretation), [Code::OperatorUnknown]);
    assert_eq!(interpretation.findings.kept()[0].provenance.bytes, 19..22);
    assert_eq!(kinds(&interpretation), ["fill"]);
}

/// Verifies: REQ-PDF-244. Technique: equivalence partitioning (a fill and
/// stroke under transparency and an image under a fill alpha, each of
/// which a group holds, within a sequence of optional content that is
/// off). Oracle: specification (ISO 32000-2 section 8.11.3.2: content of
/// a group that is off is not drawn, nor what would hold it).
#[test]
fn optional_content_that_is_off_hides_its_groups_too() {
    let mut pdf = Pdf::page(
        b"/OC /oc1 BDC /H gs 0 0 1 1 re B \
          q 10 0 0 10 0 0 cm BI /W 1 /H 1 /CS /G /BPC 8 ID \x80 EI Q EMC 0 0 2 2 re f",
        "/Resources << /Properties << /oc1 5 0 R >> /ExtGState << /H << /ca 0.5 /CA 0.5 >> >> >>",
    );
    pdf.object(b"<< /Type /OCG /Name (off) >>");
    pdf.catalogue = "/OCProperties << /OCGs [5 0 R] /D << /OFF [5 0 R] >> >>".to_owned();
    let interpretation = interpreted(&pdf);
    assert_eq!(operator_codes(&interpretation), []);
    // The fill after the sequence, alone at the state's opacity.
    assert_eq!(kinds(&interpretation), ["fill"]);
    let Kind::Fill {
        paint: Paint::Solid(colour),
        ..
    } = &listed(&interpretation)[0].kind
    else {
        panic!("a fill of a colour");
    };
    assert_eq!(colour.alpha, 0.5);
}

/// Verifies: REQ-PDF-246. Technique: boundary value analysis (a glyph
/// placed past the range of a finite number, in a clipping mode; a glyph
/// of no outline). Oracle:
/// specification (the crate's bound: an outline whose place is no finite
/// number adds nothing to the clip, so no clip is set at `ET`).
#[test]
fn a_glyph_placed_past_finite_numbers_adds_nothing_to_the_clip() {
    let mut content = b"100000000000000000000 0 0 100000000000000000000 0 0 cm\n".repeat(16);
    content.extend_from_slice(b"BT /F1 10 Tf 7 Tr (H) Tj ET 0 0 1 1 re f");
    let interpretation = interpreted(&Pdf::page(&content, HELVETICA));
    assert_eq!(operator_codes(&interpretation), []);
    assert_eq!(kinds(&interpretation), ["glyphs", "fill"]);
    // A glyph of no outline, the space, adds nothing either.
    let space = interpreted(&Pdf::page(
        b"BT /F1 10 Tf 7 Tr ( ) Tj ET 0 0 1 1 re f",
        HELVETICA,
    ));
    assert_eq!(kinds(&space), ["glyphs", "fill"]);
}
