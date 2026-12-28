// SPDX-License-Identifier: Apache-2.0

//! A page interpreted into its display list: paths, clips, colours, the
//! pen, forms and their bounds, text, marked content, optional content,
//! annotations by their flags for the purpose, and each construct not
//! drawn as written said as a finding with the bytes of the operation
//! that met it.

mod common;

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_paint::kurbo::{Affine, Rect, Shape as _};
use atomos_paint::list::colour::ColourSpace;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::stroke::{Cap, Join};
use atomos_paint::list::{FillRule, Kind};
use atomos_pdf_interpret::provenance::SourceKind;
use atomos_pdf_interpret::{FORM_DEPTH, Purpose};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;

use common::{Pdf, interpreted, interpreted_with, shape, walk};

/// The codes of an interpretation's findings, in their order.
fn codes(pdf: &Pdf) -> Vec<Code> {
    interpreted(pdf)
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect()
}

/// Verifies: REQ-PDF-57, REQ-PDF-240. Technique: equivalence
/// partitioning. Oracle: specification (sections 8.5.2 and 8.5.3: a path
/// filled is one object; the bytes counted by hand).
#[test]
fn a_filled_rectangle_is_one_fill_made_by_its_path_and_its_painting() {
    let interpretation = interpreted(&Pdf::page(b"1 0 0 rg 10 20 30 40 re f", ""));
    assert!(interpretation.complete);
    assert_eq!(interpretation.findings.kept(), []);
    assert_eq!(shape(&interpretation), [(0, "fill", 9..25)]);
    let (_, item) = walk(&interpretation.list.items)[1];
    let Kind::Fill {
        path,
        rule,
        paint: Paint::Solid(colour),
        transform,
    } = &item.kind
    else {
        panic!("a fill of a colour: {item:?}");
    };
    assert_eq!(path.bounding_box(), Rect::new(10.0, 20.0, 40.0, 60.0));
    assert_eq!(*rule, FillRule::NonZero);
    assert_eq!(*transform, Affine::IDENTITY);
    assert!(matches!(colour.space, ColourSpace::Rgb));
    assert_eq!(&*colour.components, &[1.0, 0.0, 0.0]);
    assert_eq!(item.provenance.source, 0);
    assert!(matches!(
        interpretation.sources[0].kind,
        SourceKind::Page { ref streams } if streams.len() == 1
    ));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class
/// per parameter of the pen. Oracle: specification (section 8.4.3: the
/// line width, cap, join, miter limit and dash; section 8.4.4: `cm`).
#[test]
fn the_matrix_and_the_pen_are_the_strokes() {
    let interpretation = interpreted(&Pdf::page(
        b"2 0 0 2 5 5 cm 3 w 1 J 2 j 4 M [2 1] 0.5 d 0 0 m 10 0 l S",
        "",
    ));
    let (_, item) = walk(&interpretation.list.items)[1];
    let Kind::Stroke {
        stroke, transform, ..
    } = &item.kind
    else {
        panic!("a stroke: {item:?}");
    };
    assert_eq!(*transform, Affine::new([2.0, 0.0, 0.0, 2.0, 5.0, 5.0]));
    assert_eq!(stroke.width, 3.0);
    assert_eq!(stroke.cap, Cap::Round);
    assert_eq!(stroke.join, Join::Bevel);
    assert_eq!(stroke.miter_limit, 4.0);
    assert_eq!(stroke.dash, Some((vec![2.0, 1.0], 0.5)));
}

/// Verifies: REQ-PDF-90. Technique: state-transition testing. Oracle:
/// specification (section 8.5.4: a clip lasts until the graphics state
/// it was set in is restored).
#[test]
fn a_clip_holds_what_is_drawn_until_its_state_is_restored() {
    let interpretation = interpreted(&Pdf::page(
        b"q 0 0 50 50 re W n 0 0 100 100 re f Q 0 0 10 10 re f",
        "",
    ));
    assert_eq!(
        shape(&interpretation),
        [(0, "clip", 2..18), (1, "fill", 19..35), (0, "fill", 38..52)]
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class
/// per colour operator. Oracle: specification (section 8.6.8, Table 73:
/// each operator's space and components).
#[test]
fn each_colour_operator_sets_its_space_and_its_components() {
    for (content, components, space) in [
        (&b"0.5 g"[..], vec![0.5], "grey"),
        (b"0.1 0.2 0.3 rg", vec![0.1, 0.2, 0.3], "rgb"),
        (b"0.1 0.2 0.3 0.4 k", vec![0.1, 0.2, 0.3, 0.4], "cmyk"),
        (b"/DeviceRGB cs 0.4 0.5 0.6 sc", vec![0.4, 0.5, 0.6], "rgb"),
        (b"/DeviceCMYK cs", vec![0.0, 0.0, 0.0, 1.0], "cmyk"),
        (b"/DeviceGray cs 2 sc", vec![1.0], "grey"),
    ] {
        let mut stream = content.to_vec();
        stream.extend_from_slice(b" 0 0 1 1 re f");
        let interpretation = interpreted(&Pdf::page(&stream, ""));
        let (_, item) = walk(&interpretation.list.items)[1];
        let Kind::Fill {
            paint: Paint::Solid(colour),
            ..
        } = &item.kind
        else {
            panic!("a fill of a colour");
        };
        let named = match colour.space {
            ColourSpace::Grey => "grey",
            ColourSpace::Rgb => "rgb",
            ColourSpace::Cmyk => "cmyk",
            _ => "other",
        };
        assert_eq!(named, space, "{}", String::from_utf8_lossy(content));
        for (got, wanted) in colour.components.iter().zip(&components) {
            assert!((got - wanted).abs() < 1e-6, "{got} {wanted}");
        }
        assert_eq!(colour.components.len(), components.len());
    }
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning. Oracle:
/// specification (section 7.8.2: an unknown operator is an error outside
/// a compatibility section and ignored within one).
#[test]
fn an_unknown_operator_is_said_outside_a_compatibility_section_alone() {
    let interpretation = interpreted(&Pdf::page(b"1 foo BX bar EX", ""));
    let findings = interpretation.findings.kept();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, Code::OperatorUnknown);
    assert_eq!(findings[0].provenance.bytes, 0..5);
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning. Oracle:
/// specification (upstream's rule kept: a path operator whose operands
/// cannot be read ends the stream, so that no other shape is drawn).
#[test]
fn a_path_operator_without_its_operands_ends_the_stream() {
    let interpretation = interpreted(&Pdf::page(b"0 0 m l 10 10 5 5 re f", ""));
    assert_eq!(shape(&interpretation), []);
    assert_eq!(
        interpretation
            .findings
            .kept()
            .iter()
            .map(|finding| (finding.code, finding.provenance.bytes.clone()))
            .collect::<Vec<_>>(),
        [(Code::OperandsUnreadable, 6..7)]
    );
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning. Oracle:
/// specification (`atomos_pdf_syntax::content`'s stop, said from where
/// it stopped to the stream's end).
#[test]
fn a_stream_broken_off_is_said_where_it_breaks() {
    let interpretation = interpreted(&Pdf::page(b"0 0 1 1 re f (unclosed", ""));
    assert_eq!(shape(&interpretation), [(0, "fill", 0..12)]);
    let finding = &interpretation.findings.kept()[0];
    assert_eq!(finding.code, Code::ContentBroken);
    // To the joined content's end, the line feed after the stream within.
    assert_eq!(finding.provenance.bytes, 13..23);
}

/// A page drawing form 5 under `/F0`, forms 5 to `5 + count - 1` each a
/// filled square and the next.
fn forms(count: u32) -> Pdf {
    let mut pdf = Pdf::page(b"/F0 Do", "/Resources << /XObject << /F0 5 0 R >> >>");
    for index in 0..count {
        let next = 5 + index + 1;
        if index + 1 < count {
            pdf.stream(
                &format!(
                    "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /F0 {next} 0 R >> >>"
                ),
                b"0 0 1 1 re f /F0 Do",
            );
        } else {
            pdf.stream(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << >>",
                b"0 0 1 1 re f",
            );
        }
    }
    pdf
}

/// Verifies: REQ-PDF-241. Technique: boundary value analysis at
/// `FORM_DEPTH` and one past. Oracle: specification (REQ-PDF-241: a form
/// nested deeper than 40 is left out and said).
#[test]
fn forms_nested_past_forty_are_left_out_and_said() {
    let fills = |pdf: &Pdf| {
        walk(&interpreted(pdf).list.items)
            .iter()
            .filter(|(_, item)| matches!(item.kind, Kind::Fill { .. }))
            .count()
    };
    let depth = u32::try_from(FORM_DEPTH).expect("forty");
    let at = forms(depth);
    assert_eq!(fills(&at), FORM_DEPTH);
    assert!(!codes(&at).contains(&Code::FormTooDeep));
    let past = forms(depth + 1);
    assert_eq!(fills(&past), FORM_DEPTH);
    assert_eq!(codes(&past), [Code::FormTooDeep]);
}

/// Verifies: REQ-PDF-243. Technique: equivalence partitioning. Oracle:
/// specification (a form drawing itself is left out where it would
/// again, and said).
#[test]
fn a_form_drawing_itself_is_left_out_where_it_would_again() {
    let mut pdf = Pdf::page(b"/F0 Do", "/Resources << /XObject << /F0 5 0 R >> >>");
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /F0 5 0 R >> >>",
        b"0 0 1 1 re f /F0 Do",
    );
    let interpretation = interpreted(&pdf);
    assert_eq!(
        shape(&interpretation),
        [(0, "clip", 0..6), (1, "fill", 0..12)]
    );
    let finding = &interpretation.findings.kept()[0];
    assert_eq!(finding.code, Code::ContentSelfInvoking);
    assert_eq!(finding.provenance.bytes, 13..19);
    assert_eq!(finding.object.map(|object| object.number), Some(5));
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning. Oracle:
/// specification (section 14.6: a marked-content sequence's tag and
/// property list; 14.9.4 `ActualText`; 14.7.5.2 `MCID`).
#[test]
fn marked_content_tags_the_items_it_holds() {
    let interpretation = interpreted(&Pdf::page(
        b"/Span <</MCID 7 /ActualText (fi) /Alt (x)>> BDC /P BMC 0 0 1 1 re f EMC EMC 0 0 2 2 re f",
        "",
    ));
    let items = walk(&interpretation.list.items);
    let inner = items[1].1;
    let outer = items[2].1;
    assert_eq!(outer.provenance.tag, 0);
    let tag = interpretation
        .tag(inner.provenance.tag)
        .expect("the P sequence");
    assert_eq!(&*tag.name, "P");
    let span = interpretation.tag(tag.parent).expect("the Span sequence");
    assert_eq!(&*span.name, "Span");
    assert_eq!(span.mcid, Some(7));
    assert_eq!(span.actual_text.as_deref(), Some("fi"));
    assert_eq!(span.alternate.as_deref(), Some("x"));
    assert_eq!(span.parent, 0);
}

/// A page with optional content group 5, off in the default
/// configuration where `off`, its `Print` usage `print_state` and its
/// `View` usage `view_state` applied by the default configuration's
/// usage application dictionaries.
fn optional(off: bool, view_state: &str, print_state: &str) -> Pdf {
    let mut pdf = Pdf::page(
        b"/OC /oc1 BDC 0 0 1 1 re f EMC 0 0 2 2 re f",
        "/Resources << /Properties << /oc1 5 0 R >> >>",
    );
    let off = if off { "/OFF [5 0 R]" } else { "" };
    pdf.catalogue = format!(
        "/OCProperties << /OCGs [5 0 R] /D << {off} /AS [ \
         << /Event /View /Category [/View] /OCGs [5 0 R] >> \
         << /Event /Print /Category [/Print] /OCGs [5 0 R] >> ] >> >>"
    );
    let view = if view_state.is_empty() {
        String::new()
    } else {
        format!("/View << /ViewState /{view_state} >>")
    };
    let print = if print_state.is_empty() {
        String::new()
    } else {
        format!("/Print << /PrintState /{print_state} >>")
    };
    pdf.object(format!("<< /Type /OCG /Name (g) /Usage << {view} {print} >> >>").as_bytes());
    pdf
}

/// Verifies: REQ-PDF-244. Technique: decision table (the default state x
/// the usage for the purpose's event x the purpose). Oracle:
/// specification (section 8.11.4.4: the usage application dictionaries
/// of the event set the groups' states after the default configuration).
#[test]
fn optional_content_shows_by_its_configuration_and_its_usage_for_the_purpose() {
    for (off, view, print, purpose, shown) in [
        (false, "", "", Purpose::Display, true),
        (true, "", "", Purpose::Display, false),
        (true, "", "", Purpose::Print, false),
        (true, "ON", "", Purpose::Display, true),
        (true, "ON", "", Purpose::Print, false),
        (false, "", "OFF", Purpose::Print, false),
        (false, "", "OFF", Purpose::Display, true),
        (true, "", "ON", Purpose::Print, true),
        (false, "OFF", "ON", Purpose::Display, false),
    ] {
        let pdf = optional(off, view, print);
        let interpretation = interpreted_with(&pdf, purpose, common::context());
        let fills = walk(&interpretation.list.items)
            .iter()
            .filter(|(_, item)| matches!(item.kind, Kind::Fill { .. }))
            .count();
        assert_eq!(
            fills,
            if shown { 2 } else { 1 },
            "{off} {view} {print} {purpose:?}"
        );
    }
}

/// A page with one annotation of `flags`, its appearance a filled square.
fn annotated_page(flags: u32) -> Pdf {
    let mut pdf = Pdf::page(
        b"",
        &format!(
            "/Annots [<< /Type /Annot /Subtype /Square /Rect [10 10 30 30] /F {flags} /AP << /N 5 0 R >> >>]"
        ),
    );
    pdf.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10]",
        b"0 0 10 10 re f",
    );
    pdf
}

/// Verifies: REQ-PDF-244. Technique: decision table (the flags `Hidden`,
/// `Print` and `NoView` x the purpose). Oracle: specification (section
/// 12.5.3, Table 167: `Hidden` never drawn; on paper only with `Print`;
/// `NoView` off the screen).
#[test]
fn annotations_are_drawn_by_their_flags_for_the_purpose() {
    const HIDDEN: u32 = 2;
    const PRINT: u32 = 4;
    const NO_VIEW: u32 = 32;
    for (flags, display, print) in [
        (0, true, false),
        (HIDDEN, false, false),
        (PRINT, true, true),
        (PRINT | HIDDEN, false, false),
        (NO_VIEW, false, false),
        (NO_VIEW | PRINT, false, true),
    ] {
        for (purpose, wanted) in [(Purpose::Display, display), (Purpose::Print, print)] {
            let interpretation =
                interpreted_with(&annotated_page(flags), purpose, common::context());
            let fills: Vec<_> = walk(&interpretation.list.items)
                .into_iter()
                .filter_map(|(_, item)| match &item.kind {
                    Kind::Fill {
                        path, transform, ..
                    } => Some(transform.transform_rect_bbox(path.bounding_box())),
                    _ => None,
                })
                .collect();
            let expected: &[Rect] = if wanted {
                &[Rect::new(10.0, 10.0, 30.0, 30.0)]
            } else {
                &[]
            };
            assert_eq!(fills, expected, "flags {flags} {purpose:?}");
        }
    }
}

/// Verifies: REQ-PDF-246, REQ-PDF-243. Technique: boundary value
/// analysis of the document's work. Oracle: specification (a page that
/// exceeds its budget renders what it has and says so).
#[test]
fn a_page_past_its_budget_keeps_what_it_drew_and_says_so() {
    let squares = b"0 0 1 1 re f\n".repeat(1000);
    let budget = Budget::new(BudgetLimits {
        bytes: u64::MAX,
        work: 1000,
    });
    let context = Context::new(budget, Limits::DEFAULT);
    let interpretation = interpreted_with(&Pdf::page(&squares, ""), Purpose::Display, context);
    assert!(!interpretation.complete);
    assert!(
        interpretation
            .findings
            .contains(Code::InterpretationExhausted)
    );
    let fills = walk(&interpretation.list.items).len() - 1;
    assert!(fills > 0 && fills < 1000, "{fills}");
}

/// Verifies: REQ-PDF-56. Technique: state-transition testing. Oracle:
/// specification (REQ-PDF-56: the interpretation is an entry of the
/// document's store, kept per page and purpose).
#[test]
fn an_interpretation_is_kept_in_the_store_per_page_and_purpose() {
    use atomos_pdf_font::Fonts;
    use atomos_pdf_font::substitute::SystemFonts;
    use atomos_pdf_interpret::interpret;
    use atomos_pdf_syntax::document::Document;

    let context = common::context();
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = Arc::new(
        Document::read(Pdf::page(b"0 0 1 1 re f", "").bytes(), context.clone())
            .expect("the file reads"),
    );
    let first = interpret(&document, &fonts, 0, Purpose::Display).expect("a page");
    let again = interpret(&document, &fonts, 0, Purpose::Display).expect("a page");
    assert!(Arc::ptr_eq(&first, &again));
    let print = interpret(&document, &fonts, 0, Purpose::Print).expect("a page");
    assert!(!Arc::ptr_eq(&first, &print));
    assert!(interpret(&document, &fonts, 1, Purpose::Display).is_none());
    assert!(context.store().remove(&atomos_budget::Key {
        kind: atomos_budget::EntryKind::DisplayList,
        object: 0,
        part: 0,
    }));
    let made = interpret(&document, &fonts, 0, Purpose::Display).expect("a page");
    assert!(!Arc::ptr_eq(&first, &made));
    assert_eq!(shape(&made), shape(&first));
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning. Oracle:
/// specification (section 9.4: the text matrix and the font's widths
/// place the glyphs; Helvetica's `H` is 722 units wide, section 9.6.2.2's
/// metrics).
#[test]
fn text_is_a_run_of_glyphs_with_their_text_and_places() {
    let interpretation = interpreted(&Pdf::page(
        b"BT /F1 10 Tf 10 50 Td (Hi) Tj ET",
        "/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>",
    ));
    let (_, item) = walk(&interpretation.list.items)[1];
    let Kind::Glyphs(run) = &item.kind else {
        panic!("a run of glyphs: {item:?}");
    };
    let text: String = run
        .glyphs
        .iter()
        .map(|glyph| glyph.text.to_string())
        .collect();
    assert_eq!(text, "Hi");
    let places: Vec<f64> = run
        .glyphs
        .iter()
        .map(|glyph| glyph.transform.translation().x)
        .collect();
    assert!((places[0] - 10.0).abs() < 1e-9);
    assert!((places[1] - 17.22).abs() < 1e-9);
    assert!(run.rendering.fill.is_some());
    assert!(run.rendering.stroke.is_none());
}
