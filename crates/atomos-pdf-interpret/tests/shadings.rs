// SPDX-License-Identifier: Apache-2.0

//! Shadings painted by `sh`, all seven types: a function-based shading's
//! function over its domain, axial and radial shadings as gradients or
//! evaluated with their extensions, the free-form, lattice, Coons and
//! tensor-product meshes with their colours or a function, their packed
//! data and its faults, and the bounds on their work and their triangles.

mod common;

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::Kind;
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint, Shading};
use atomos_pdf_interpret::Purpose;
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;

use common::{Pdf, interpreted_with, walk};

/// An exponential function from grey nought to one over `[0 1]`.
const RAMP: &str = "<< /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [1] /N 1 >>";

/// How near a colour's component must be to the one worked out by hand:
/// a table's interpolation of a straight function is exact but for the
/// rounding of its floats.
const NEAR: f32 = 2e-3;

/// A page whose content is `content`, its resources' shading `/Sh` the
/// object `build` adds.
fn shaded_page(content: &str, build: impl FnOnce(&mut Pdf) -> u32) -> Pdf {
    let mut pdf = Pdf::page(content.as_bytes(), "");
    let number = build(&mut pdf);
    pdf.page = format!("/Resources << /Shading << /Sh {number} 0 R >> >>");
    pdf
}

/// A page painting the shading dictionary `body` with `sh`.
fn dictionary(body: &str) -> Pdf {
    shaded_page("/Sh sh", |pdf| pdf.object(body.as_bytes()))
}

/// A page painting the shading stream of `entries` and `data` with `sh`.
fn stream(entries: &str, data: &[u8]) -> Pdf {
    shaded_page("/Sh sh", |pdf| pdf.stream(entries, data))
}

/// The paint of the page's one fill, if it has one, and the codes of the
/// interpretation's findings.
fn painted_with(pdf: &Pdf, context: Context) -> (Option<Paint>, Vec<Code>) {
    let interpretation = interpreted_with(pdf, Purpose::Display, context);
    let paint = walk(&interpretation.list.items)
        .into_iter()
        .find_map(|(_, item)| match &item.kind {
            Kind::Fill { paint, .. } => Some(paint.clone()),
            _ => None,
        });
    let codes = interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    (paint, codes)
}

/// The paint of the page's one fill, and the findings' codes.
fn painted(pdf: &Pdf) -> (Option<Paint>, Vec<Code>) {
    painted_with(pdf, common::context())
}

/// The shading the page paints, which the producer evaluates.
fn shading(pdf: &Pdf) -> Arc<dyn Shading> {
    match painted(pdf) {
        (Some(Paint::Shading(shading)), codes) if codes.is_empty() => shading,
        other => panic!("a shading, without findings, not {other:?}"),
    }
}

/// The gradient the page paints.
fn gradient(pdf: &Pdf) -> Gradient {
    match painted(pdf) {
        (Some(Paint::Gradient(gradient)), codes) if codes.is_empty() => gradient,
        other => panic!("a gradient, without findings, not {other:?}"),
    }
}

/// The components of `shading`'s colour at `(x, y)`.
fn at(shading: &dyn Shading, x: f64, y: f64) -> Option<Vec<f32>> {
    shading
        .colour(Point::new(x, y))
        .map(|colour| colour.components.to_vec())
}

/// Asserts that `shading` paints `expected` at `(x, y)`, each component
/// within `near`.
fn paints(shading: &dyn Shading, (x, y): (f64, f64), expected: &[f32], near: f32) {
    let found = at(shading, x, y).unwrap_or_else(|| panic!("a colour at ({x}, {y})"));
    assert_eq!(found.len(), expected.len(), "at ({x}, {y})");
    for (found_component, expected_component) in found.iter().zip(expected) {
        assert!(
            (found_component - expected_component).abs() <= near,
            "at ({x}, {y}): {found:?}, not {expected:?}"
        );
    }
}

/// A writer of packed fields, most significant bit first.
#[derive(Debug, Default)]
struct Bits {
    bytes: Vec<u8>,
    used: usize,
}

impl Bits {
    /// Writes `value` in `width` bits.
    fn put(&mut self, value: u64, width: u32) -> &mut Self {
        for bit in (0..width).rev() {
            if self.used % 8 == 0 {
                self.bytes.push(0);
            }
            let set = u8::from((value >> bit) & 1 == 1);
            let shift = 7 - self.used % 8;
            if let Some(last) = self.bytes.last_mut() {
                *last |= set << shift;
            }
            self.used += 1;
        }
        self
    }

    /// Moves on to the next byte.
    fn align(&mut self) -> &mut Self {
        self.used = self.used.div_ceil(8) * 8;
        self
    }
}

/// The work an interpretation of `pdf` spends on a budget of its own.
fn work(pdf: &Pdf) -> u64 {
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    let context = Context::new(budget.clone(), Limits::DEFAULT);
    let _ = interpreted_with(pdf, Purpose::Display, context);
    budget.drawn(Resource::Work)
}

/// The paint and findings of `pdf` on a budget of `work` units.
fn painted_on(pdf: &Pdf, work: u64) -> (Option<Paint>, Vec<Code>) {
    let budget = Budget::new(BudgetLimits {
        bytes: u64::MAX,
        work,
    });
    painted_with(pdf, Context::new(budget, Limits::DEFAULT))
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a
/// function-based shading of a PostScript function, inside its domain,
/// outside it and on its edge). Oracle: specification (section 8.7.4.5.2:
/// the function of x and y over the domain, the domain taken into the
/// shading space by the matrix, nothing painted outside it).
#[test]
fn a_function_based_shading_paints_its_function_over_its_domain() {
    let pdf = shaded_page("/Sh sh", |pdf| {
        let function = pdf.stream(
            "/FunctionType 4 /Domain [0 1 0 1] /Range [0 1 0 1 0 1]",
            b"{ 0 }",
        );
        pdf.object(
            format!(
                "<< /ShadingType 1 /ColorSpace /DeviceRGB /Matrix [100 0 0 100 0 0] \
                 /Function {function} 0 R >>"
            )
            .as_bytes(),
        )
    });
    let shading = shading(&pdf);
    paints(&*shading, (50.0, 25.0), &[0.5, 0.25, 0.0], NEAR);
    paints(&*shading, (100.0, 100.0), &[1.0, 1.0, 0.0], NEAR);
    paints(&*shading, (0.0, 0.0), &[0.0, 0.0, 0.0], NEAR);
    assert_eq!(at(&*shading, 150.0, 50.0), None);
    assert_eq!(at(&*shading, 50.0, -1.0), None);
    assert_eq!(shading.bounds(), Some(Rect::new(0.0, 0.0, 100.0, 100.0)));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a
/// function-based shading of a domain other than the default, under a
/// `/BBox`). Oracle: specification (section 8.7.4.5.1, Table 77: the
/// `/BBox` clips the shading in its space).
#[test]
fn a_bounding_box_clips_a_function_based_shading() {
    // x over two, the /BBox's corners given in reverse.
    let pdf = shaded_page("/Sh sh", |pdf| {
        let function = pdf.stream(
            "/FunctionType 4 /Domain [0 2 0 2] /Range [0 1]",
            b"{ pop 2 div }",
        );
        pdf.object(
            format!(
                "<< /ShadingType 1 /ColorSpace /DeviceGray /Domain [0 2 0 2] \
                 /Matrix [50 0 0 50 0 0] /BBox [50 0 0 50] /Function {function} 0 R >>"
            )
            .as_bytes(),
        )
    });
    let shading = shading(&pdf);
    paints(&*shading, (25.0, 25.0), &[0.25], NEAR);
    assert_eq!(at(&*shading, 75.0, 25.0), None);
    assert_eq!(shading.bounds(), Some(Rect::new(0.0, 0.0, 50.0, 50.0)));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a
/// function-based shading of a sampled function, Type 0). Oracle:
/// specification (section 7.10.2: the samples, the first input varying
/// fastest, interpolated; section 8.7.4.5.2).
#[test]
fn a_function_based_shading_of_a_sampled_function_paints_its_samples() {
    let shading = shading(&sampled_surface());
    paints(&*shading, (30.0, 70.0), &[0.3], NEAR);
    paints(&*shading, (80.0, 10.0), &[0.8], NEAR);
}

/// A page painting a function-based shading of a sampled function of two
/// samples a side, grey from nought at x nought to one at x one.
fn sampled_surface() -> Pdf {
    shaded_page("/Sh sh", |pdf| {
        let function = pdf.stream(
            "/FunctionType 0 /Domain [0 1 0 1] /Range [0 1] /Size [2 2] /BitsPerSample 8",
            &[0, 255, 0, 255],
        );
        pdf.object(
            format!(
                "<< /ShadingType 1 /ColorSpace /DeviceGray /Matrix [100 0 0 100 0 0] \
                 /Function {function} 0 R >>"
            )
            .as_bytes(),
        )
    })
}

/// Verifies: REQ-PDF-90, REQ-PDF-246. Technique: boundary value analysis
/// of the document's work (a budget that ends while a function-based
/// shading's sampled function is sampled). Oracle: specification (section
/// 8.7.4.5.2, and REQ-PDF-246: a page past its budget ends and says so);
/// the known failure it guards against is Poppler issue 994
/// (<https://gitlab.freedesktop.org/poppler/poppler/-/issues/994>),
/// "Rendering of type 1 shading with sampled function never finishes".
#[test]
fn a_function_based_shading_of_a_sampled_function_ends_within_a_small_budget() {
    let pdf = sampled_surface();
    let without = work(&shaded_page("", |pdf| pdf.object(b"<< >>")));
    let whole = work(&pdf);
    assert!(whole > without + 4096, "{whole} after {without}");
    let (paint, codes) = painted_on(&pdf, without + 64);
    assert!(paint.is_none());
    assert!(codes.contains(&Code::InterpretationExhausted), "{codes:?}");
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (an axial
/// shading extended at both ends, of a straight function and of a
/// curved one). Oracle: specification (section 8.7.4.5.3: the colour of
/// t along the axis, the end colours continued past both ends -- a
/// gradient padded at both ends), its stops within half a step of an
/// eight-bit colour of the function.
#[test]
fn an_axial_shading_extended_at_both_ends_is_a_gradient_of_its_function() {
    let straight = gradient(&dictionary(&format!(
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] \
         /Extend [true true] /Function {RAMP} >>"
    )));
    assert_eq!(
        straight.geometry,
        Geometry::Linear {
            start: Point::new(0.0, 0.0),
            end: Point::new(100.0, 0.0),
        }
    );
    assert_eq!(straight.extend, Extend::Pad);
    assert_eq!(straight.transform, Affine::IDENTITY);
    let stops: Vec<(f32, Vec<f32>)> = straight
        .stops
        .iter()
        .map(|(offset, colour)| (*offset, colour.components.to_vec()))
        .collect();
    assert_eq!(stops, vec![(0.0, vec![0.0]), (1.0, vec![1.0])]);

    let curved = gradient(&dictionary(
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] \
         /Extend [true true] \
         /Function << /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [1] /N 2 >> >>",
    ));
    assert!(curved.stops.len() > 2 && curved.stops.len() <= 256);
    assert!(
        curved
            .stops
            .windows(2)
            .all(|pair| matches!(pair, [first, second] if first.0 < second.0))
    );
    for (offset, colour) in &curved.stops {
        let expected = offset * offset;
        assert!(
            (colour.components[0] - expected).abs() <= 1.0 / 255.0,
            "{offset}: {:?}",
            colour.components
        );
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (`/Extend`
/// false at both ends, true at the start only, true at the end only) and
/// boundary value analysis (points before the start, within, past the
/// end). Oracle: specification (section 8.7.4.5.3: past an end that is
/// not extended nothing is painted, past one that is the end's colour).
#[test]
fn an_axial_shading_paints_past_an_end_only_where_it_is_extended() {
    for extend in [[false, false], [true, false], [false, true]] {
        let shading = shading(&dictionary(&format!(
            "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] \
             /Extend [{} {}] /Function {RAMP} >>",
            extend[0], extend[1]
        )));
        paints(&*shading, (50.0, 30.0), &[0.5], NEAR);
        assert_eq!(at(&*shading, -10.0, 0.0).is_some(), extend[0], "{extend:?}");
        assert_eq!(at(&*shading, 110.0, 0.0).is_some(), extend[1], "{extend:?}");
        if extend[0] {
            paints(&*shading, (-10.0, 0.0), &[0.0], NEAR);
        }
        if extend[1] {
            paints(&*shading, (110.0, 0.0), &[1.0], NEAR);
        }
        assert_eq!(shading.bounds(), None);
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a `/Domain`
/// other than the default). Oracle: specification (section 8.7.4.5.3:
/// s from nought to one is t from t0 to t1 of the domain, the function's
/// input).
#[test]
fn an_axial_shading_maps_its_axis_onto_its_domain() {
    let shading = shading(&dictionary(&format!(
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] \
         /Domain [0.5 1] /Function {RAMP} >>"
    )));
    paints(&*shading, (0.0, 0.0), &[0.5], NEAR);
    paints(&*shading, (50.0, 0.0), &[0.75], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a function
/// array, one function a component; one of fewer functions than
/// components). Oracle: specification (section 8.7.4.5.1, Table 77: an
/// array of n one-output functions, n the space's components).
#[test]
fn a_function_array_gives_one_component_each() {
    let functions = "[<< /FunctionType 2 /Domain [0 1] /C0 [1] /C1 [0] /N 1 >> \
                      << /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [1] /N 1 >> \
                      << /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [0] /N 1 >>]";
    let shading = shading(&dictionary(&format!(
        "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] \
         /Function {functions} >>"
    )));
    paints(&*shading, (25.0, 0.0), &[0.75, 0.25, 0.0], NEAR);

    let (paint, codes) = painted(&dictionary(&format!(
        "<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] \
         /Function [{RAMP} {RAMP}] >>"
    )));
    assert!(paint.is_none());
    assert_eq!(codes, vec![Code::ShadingUnreadable]);
}

/// Verifies: REQ-PDF-90. Technique: error guessing (a function whose every
/// evaluation is a PostScript error). Oracle: specification (section
/// 7.10.5: an error has no result; the colour of a function without one
/// is nought, as a tint transform's).
#[test]
fn a_function_without_a_result_paints_nought() {
    let pdf = shaded_page("/Sh sh", |pdf| {
        let function = pdf.stream("/FunctionType 4 /Domain [0 1] /Range [0 1]", b"{ 0 div }");
        pdf.object(
            format!(
                "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] \
                 /Function {function} 0 R >>"
            )
            .as_bytes(),
        )
    });
    paints(&*shading(&pdf), (50.0, 0.0), &[0.0], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (concentric
/// circles not extended, extended at the end; extended at both ends, a
/// gradient). Oracle: specification (section 8.7.4.5.4: the circles from
/// the first to the second, extended by circles past the end where
/// `/Extend` says).
#[test]
fn a_radial_shading_of_concentric_circles_paints_between_them() {
    let body = |extend: &str| {
        format!(
            "<< /ShadingType 3 /ColorSpace /DeviceGray /Coords [100 100 0 100 100 50] \
             /Extend [{extend}] /Function {RAMP} >>"
        )
    };
    let inner = shading(&dictionary(&body("false false")));
    paints(&*inner, (125.0, 100.0), &[0.5], NEAR);
    paints(&*inner, (100.0, 140.0), &[0.8], NEAR);
    assert_eq!(at(&*inner, 175.0, 100.0), None);
    assert_eq!(inner.bounds(), Some(Rect::new(50.0, 50.0, 150.0, 150.0)));

    let outer = shading(&dictionary(&body("false true")));
    paints(&*outer, (175.0, 100.0), &[1.0], NEAR);
    assert_eq!(outer.bounds(), None);

    let both = gradient(&dictionary(&body("true true")));
    assert_eq!(
        both.geometry,
        Geometry::Radial {
            start: Point::new(100.0, 100.0),
            start_radius: 0.0,
            end: Point::new(100.0, 100.0),
            end_radius: 50.0,
        }
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (circles
/// apart, neither within the other: a point two circles pass through, and
/// one no circle reaches). Oracle: specification (section 8.7.4.5.4:
/// later circles paint over earlier ones, so a point takes the greatest s
/// whose circle passes through it), worked out by hand: the circles of
/// s = 0.4134 and s = 0.5866 pass through (100, 105), those of 0.4 and
/// 0.6 through (100, 100).
#[test]
fn a_radial_shading_takes_the_greatest_circle_through_a_point() {
    let shading = shading(&dictionary(&format!(
        "<< /ShadingType 3 /ColorSpace /DeviceGray /Coords [50 100 10 150 100 10] \
         /Function {RAMP} >>"
    )));
    paints(&*shading, (100.0, 100.0), &[0.6], NEAR);
    paints(&*shading, (100.0, 105.0), &[0.5866], NEAR);
    assert_eq!(at(&*shading, 100.0, 120.0), None);
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (a radial
/// shading extended before its start, whose circles shrink to a point:
/// inside the cone, past its apex, and a point whose greatest circle is
/// past the end that is not extended). Oracle: specification (section
/// 8.7.4.5.4: no circle of a negative radius is painted), worked out by
/// hand: (60, 100) lies on the circle of s = -0.75, (160, 100) on those
/// of s = 1.75 and 0.8333.
#[test]
fn a_radial_shading_extended_before_its_start_ends_at_its_apex() {
    let shading = shading(&dictionary(&format!(
        "<< /ShadingType 3 /ColorSpace /DeviceGray /Coords [100 100 10 150 100 20] \
         /Extend [true false] /Function {RAMP} >>"
    )));
    paints(&*shading, (60.0, 100.0), &[0.0], NEAR);
    assert_eq!(at(&*shading, 40.0, 100.0), None);
    paints(&*shading, (160.0, 100.0), &[0.8333], NEAR);

    // Circles tangent within each other, whose equation in s is linear:
    // (150, 100) lies on the circle of s = 0.5 alone.
    let tangent = shading_of(&dictionary(&format!(
        "<< /ShadingType 3 /ColorSpace /DeviceGray /Coords [100 100 0 150 100 50] \
         /Function {RAMP} >>"
    )));
    paints(&*tangent, (150.0, 100.0), &[0.5], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (a shading
/// drawn under a matrix that flattens its space onto a line, with and
/// without a `/BBox`). Oracle: specification (section 8.7.4.5: the
/// shading space through the CTM; a flattened one covers no area of the
/// page).
#[test]
fn a_shading_under_a_flattening_matrix_paints_nothing() {
    for bounding in ["", "/BBox [0 0 100 100]"] {
        let pdf = shaded_page("1 0 0 0 0 0 cm /Sh sh", |pdf| {
            pdf.object(
                format!(
                    "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] \
                     /Extend [true true] {bounding} /Function {RAMP} >>"
                )
                .as_bytes(),
            )
        });
        let shading = shading(&pdf);
        assert_eq!(at(&*shading, 50.0, 0.0), None);

        let lattice = shaded_page("1 0 0 0 0 0 cm /Sh sh", |pdf| {
            pdf.stream(
                &format!(
                    "/ShadingType 5 /ColorSpace /DeviceGray /BitsPerCoordinate 8 \
                     /BitsPerComponent 8 /VerticesPerRow 2 /Decode [0 255 0 255 0 1] {bounding}"
                ),
                &[0, 0, 0, 100, 0, 255, 0, 100, 0, 100, 100, 255],
            )
        });
        let shading = shading_of(&lattice);
        assert_eq!(at(&*shading, 0.0, 0.0), None);
        assert_eq!(at(&*shading, 50.0, 0.0), None);
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a free-form
/// mesh of a triangle of flag 0, one continued by flag 1 and one by flag
/// 2, and a later triangle over an earlier one). Oracle: specification
/// (section 8.7.4.5.5: flag 1 joins the vertex to the last two of the
/// triangle before, flag 2 to its first and last; the colours
/// interpolated across each triangle, later triangles over earlier).
#[test]
fn a_free_form_mesh_continues_its_strips_by_their_flags() {
    let vertices: [(u8, u8, u8, u8); 7] = [
        (0, 0, 0, 0),
        (0, 100, 0, 255),
        (0, 0, 100, 0),
        (1, 100, 100, 255),
        (2, 200, 0, 0),
        (0, 0, 0, 51),
        (0, 50, 0, 51),
    ];
    let mut data: Vec<u8> = vertices
        .iter()
        .flat_map(|(flag, x, y, grey)| [*flag, *x, *y, *grey])
        .collect();
    data.extend_from_slice(&[0, 0, 50, 51]);
    let shading = shading(&stream(
        "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
         /BitsPerFlag 8 /Decode [0 255 0 255 0 1]",
        &data,
    ));
    paints(&*shading, (50.0, 10.0), &[0.5], NEAR);
    paints(&*shading, (90.0, 50.0), &[0.9], NEAR);
    paints(&*shading, (120.0, 20.0), &[0.8], NEAR);
    paints(&*shading, (10.0, 10.0), &[0.2], NEAR);
    assert_eq!(at(&*shading, 300.0, 300.0), None);
    assert_eq!(at(&*shading, 190.0, 90.0), None);
    assert_eq!(shading.bounds(), Some(Rect::new(0.0, 0.0, 200.0, 100.0)));
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (fields of 2,
/// 16 and 4 bits, a vertex of 38 bits padded to a byte; a `/Decode` of
/// negative coordinates and a reversed colour range). Oracle:
/// specification (section 8.7.4.5.5: each value mapped onto its `/Decode`
/// pair by its bits, each vertex starting at a byte).
#[test]
fn a_mesh_maps_its_packed_values_onto_its_decode_ranges() {
    let mut bits = Bits::default();
    for (x, y, grey) in [(0, 0, 0), (65_535, 0, 15), (32_768, 65_535, 15)] {
        bits.put(0, 2).put(x, 16).put(y, 16).put(grey, 4).align();
    }
    let shading = shading(&stream(
        "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 16 /BitsPerComponent 4 \
         /BitsPerFlag 2 /Decode [-100 100 0 50 1 0]",
        &bits.bytes,
    ));
    paints(&*shading, (-90.0, 1.0), &[0.95], 0.01);
    paints(&*shading, (0.0, 1.0), &[0.49], 0.01);
    assert_eq!(at(&*shading, -90.0, 40.0), None);
    let bounds = shading.bounds().expect("a mesh's bounds");
    assert!((bounds.x0 + 100.0).abs() < 1e-9 && (bounds.x1 - 100.0).abs() < 1e-9);
    assert!((bounds.y1 - 50.0).abs() < 1e-9, "{bounds:?}");
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a free-form
/// mesh whose vertices carry a parametric value through a function).
/// Oracle: specification (section 8.7.4.5.5: t interpolated across the
/// triangle, then taken through the function).
#[test]
fn a_mesh_with_a_function_interpolates_its_parameter() {
    let data = [0, 0, 0, 0, 0, 100, 0, 255, 0, 0, 100, 0];
    let shading = shading(&stream(
        "/ShadingType 4 /ColorSpace /DeviceRGB /BitsPerCoordinate 8 /BitsPerComponent 8 \
         /BitsPerFlag 8 /Decode [0 255 0 255 0 1] \
         /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >>",
        &data,
    ));
    paints(&*shading, (50.0, 10.0), &[0.5, 0.0, 0.5], NEAR);
    paints(&*shading, (0.0, 50.0), &[1.0, 0.0, 0.0], NEAR);

    // A parameter's range of one value: every vertex is that value.
    let shading = shading_of(&stream(
        "/ShadingType 4 /ColorSpace /DeviceRGB /BitsPerCoordinate 8 /BitsPerComponent 8 \
         /BitsPerFlag 8 /Decode [0 255 0 255 0.5 0.5] \
         /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >>",
        &data,
    ));
    paints(&*shading, (50.0, 10.0), &[0.5, 0.0, 0.5], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a lattice of
/// two rows of two, and a third row the data ends within; a `/BBox`).
/// Oracle: specification (section 8.7.4.5.6: each cell of two rows and
/// two columns two triangles; section 8.7.4.5.1: the `/BBox` clips).
#[test]
fn a_lattice_mesh_paints_its_cells() {
    let data = [0, 0, 0, 100, 0, 255, 0, 100, 0, 100, 100, 255, 0, 200, 0];
    let entries = "/ShadingType 5 /ColorSpace /DeviceGray /BitsPerCoordinate 8 \
                   /BitsPerComponent 8 /VerticesPerRow 2 /Decode [0 255 0 255 0 1]";
    let shading = shading(&stream(entries, &data));
    paints(&*shading, (25.0, 75.0), &[0.25], NEAR);
    paints(&*shading, (75.0, 25.0), &[0.75], NEAR);
    assert_eq!(at(&*shading, 50.0, 150.0), None);
    assert_eq!(shading.bounds(), Some(Rect::new(0.0, 0.0, 100.0, 100.0)));

    let clipped = shading_of(&stream(&format!("{entries} /BBox [0 0 50 50]"), &data));
    paints(&*clipped, (25.0, 25.0), &[0.25], NEAR);
    assert_eq!(at(&*clipped, 75.0, 25.0), None);
    assert_eq!(clipped.bounds(), Some(Rect::new(0.0, 0.0, 50.0, 50.0)));
}

/// The shading `pdf` paints (a name the lattice's test can use beside its
/// own binding).
fn shading_of(pdf: &Pdf) -> Arc<dyn Shading> {
    shading(pdf)
}

/// The data of a patch of flag `flag`: its points and its corners'
/// greys, a byte each.
fn patch(flag: u8, points: &[(u8, u8)], greys: &[u8]) -> Vec<u8> {
    let mut data = vec![flag];
    for (x, y) in points {
        data.extend_from_slice(&[*x, *y]);
    }
    data.extend_from_slice(greys);
    data
}

/// The entries of a patch mesh of `kind`, grey, a byte to each value.
fn patch_entries(kind: u8) -> String {
    format!(
        "/ShadingType {kind} /ColorSpace /DeviceGray /BitsPerCoordinate 8 \
         /BitsPerComponent 8 /BitsPerFlag 8 /Decode [0 255 0 255 0 1]"
    )
}

/// The twelve boundary points of the square Coons patch of corners `(x,
/// y)` steps of 30 along u by `along` and along v by `across`, in the
/// data's order: p00 p01 p02 p03 p13 p23 p33 p32 p31 p30 p20 p10.
fn boundary(origin: (i32, i32), along: (i32, i32), across: (i32, i32)) -> Vec<(u8, u8)> {
    let point = |i: i32, j: i32| {
        let x = origin.0 + 30 * (i * along.0 + j * across.0);
        let y = origin.1 + 30 * (i * along.1 + j * across.1);
        (
            u8::try_from(x).expect("a point of a byte"),
            u8::try_from(y).expect("a point of a byte"),
        )
    };
    [
        (0, 0),
        (0, 1),
        (0, 2),
        (0, 3),
        (1, 3),
        (2, 3),
        (3, 3),
        (3, 2),
        (3, 1),
        (3, 0),
        (2, 0),
        (1, 0),
    ]
    .iter()
    .map(|(i, j)| point(*i, *j))
    .collect()
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a Coons
/// patch of flag 0, and one of flag 2 continuing it from its edge).
/// Oracle: specification (section 8.7.4.5.7: the boundary in the data's
/// order, the corners' colours bilinear over u and v; flag 2 starts a
/// patch with the edge from the third corner of the one before and its
/// third and fourth colours).
#[test]
fn a_coons_patch_mesh_paints_its_patches_and_shares_their_edges() {
    let mut data = patch(0, &boundary((0, 0), (1, 0), (0, 1)), &[0, 0, 255, 255]);
    // The second patch: u along x from 90, v down y from 90; its first
    // edge and colours the first patch's.
    let second = boundary((90, 90), (1, 0), (0, -1));
    data.extend(patch(2, second.get(4..).expect("eight points"), &[0, 0]));
    let shading = shading(&stream(&patch_entries(6), &data));
    paints(&*shading, (45.0, 45.0), &[0.5], NEAR);
    paints(&*shading, (30.0, 70.0), &[1.0 / 3.0], NEAR);
    paints(&*shading, (135.0, 45.0), &[0.5], NEAR);
    paints(&*shading, (150.0, 20.0), &[1.0 / 3.0], NEAR);
    assert_eq!(shading.bounds(), Some(Rect::new(0.0, 0.0, 180.0, 90.0)));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a Coons
/// patch whose corners carry a parametric value through a function).
/// Oracle: specification (section 8.7.4.5.7: t bilinear over the patch,
/// then taken through the function).
#[test]
fn a_patch_mesh_with_a_function_interpolates_its_parameter() {
    let data = patch(0, &boundary((0, 0), (1, 0), (0, 1)), &[0, 0, 255, 255]);
    let shading = shading(&stream(
        &format!(
            "{} /Function << /FunctionType 2 /Domain [0 1] /C0 [1] /C1 [0] /N 1 >>",
            patch_entries(6)
        ),
        &data,
    ));
    paints(&*shading, (60.0, 45.0), &[1.0 / 3.0], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a
/// tensor-product patch of sixteen points). Oracle: specification
/// (section 8.7.4.5.8: the sixteen points in the data's order, p11 p12
/// p22 p21 after the boundary; colours bilinear over u and v).
#[test]
fn a_tensor_product_patch_paints_its_surface() {
    let mut points = boundary((0, 0), (1, 0), (0, 1));
    points.extend([(30, 30), (30, 60), (60, 60), (60, 30)]);
    let shading = shading(&stream(
        &patch_entries(7),
        &patch(0, &points, &[0, 255, 255, 0]),
    ));
    // Grey is v: the second and third corners lie at v one.
    paints(&*shading, (60.0, 20.0), &[20.0 / 90.0], NEAR);
    paints(&*shading, (10.0, 80.0), &[80.0 / 90.0], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: error guessing (a tensor-product patch
/// that folds over itself along u, so that three of its points lie under
/// one point of the page). Oracle: specification (section 8.7.4.5.7: a
/// patch is painted in order of v and then of u, the greater over the
/// lesser, so the point takes the colour of the greatest u, here about
/// 0.93); the known failure it guards against is Poppler issue 219
/// (<https://gitlab.freedesktop.org/poppler/poppler/-/issues/219>), "When
/// a type 7 shading folds over itself, poppler lets an incorrect solution
/// be the topmost one".
#[test]
fn a_patch_that_folds_over_itself_shows_its_greatest_parameter_on_top() {
    // x along u through 200, 500, 0 and 300: the curve doubles back, so
    // x = 250 is reached at u near 0.07, 0.5 and 0.93; y is 90 v.
    let xs = [200_u64, 500, 0, 300];
    let ys = [0_u64, 30, 60, 90];
    let order = [
        (0, 0),
        (0, 1),
        (0, 2),
        (0, 3),
        (1, 3),
        (2, 3),
        (3, 3),
        (3, 2),
        (3, 1),
        (3, 0),
        (2, 0),
        (1, 0),
        (1, 1),
        (1, 2),
        (2, 2),
        (2, 1),
    ];
    let mut bits = Bits::default();
    bits.put(0, 8);
    for (i, j) in order {
        bits.put(xs[i], 16).put(ys[j], 16);
    }
    // Grey is u: the third and fourth corners lie at u one.
    for grey in [0, 0, 255, 255] {
        bits.put(grey, 8);
    }
    let shading = shading(&stream(
        "/ShadingType 7 /ColorSpace /DeviceGray /BitsPerCoordinate 16 /BitsPerComponent 8 \
         /BitsPerFlag 8 /Decode [0 65535 0 65535 0 1]",
        &bits.bytes,
    ));
    let grey = at(&*shading, 250.0, 45.0).expect("the folded patch paints the point")[0];
    assert!(grey > 0.85, "{grey}: not the greatest u on top");
}

/// Verifies: REQ-PDF-90. Technique: error guessing (a mesh's data that
/// ends within a vertex, a flag that continues nothing, a patch cut
/// short). Oracle: specification (section 8.7.4.5.5: flag 1 and 2
/// continue a triangle before them, 3 is none); the rule of this reader,
/// as a short image keeps its rows: the triangles read before the fault
/// are painted.
#[test]
fn a_broken_mesh_paints_what_was_read_before_its_fault() {
    let entries = "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 \
                   /BitsPerComponent 8 /BitsPerFlag 8 /Decode [0 255 0 255 0 1]";
    let triangle = [0, 0, 0, 0, 0, 100, 0, 255, 0, 0, 100, 0];
    for tail in [
        &[1, 50, 50][..],
        &[3, 100, 100, 0][..],
        &[0, 100, 100, 0][..],
    ] {
        let mut data = triangle.to_vec();
        data.extend_from_slice(tail);
        let shading = shading(&stream(entries, &data));
        paints(&*shading, (50.0, 10.0), &[0.5], NEAR);
        assert_eq!(at(&*shading, 90.0, 90.0), None);
    }
    let mut cut = patch(0, &boundary((0, 0), (1, 0), (0, 1)), &[0, 0, 255, 255]);
    cut.extend(patch(1, &[(1, 2)], &[]));
    let shading = shading(&stream(&patch_entries(6), &cut));
    paints(&*shading, (45.0, 45.0), &[0.5], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: error guessing and equivalence
/// partitioning (each way a shading's dictionary or data breaks its
/// type's rules). Oracle: specification (section 8.7.4.5, Tables 77 to
/// 84: the entries each type requires and their ranges; a shading of no
/// readable triangle draws nothing), said as `pdf-shading-unreadable`.
#[test]
fn a_shading_that_breaks_its_rules_is_said_and_not_drawn() {
    let mesh = "/ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
                /BitsPerFlag 8 /Decode [0 255 0 255 0 1]";
    let triangle: &[u8] = &[0, 0, 0, 0, 0, 100, 0, 255, 0, 0, 100, 0];
    let dictionaries = [
        "<< /ShadingType 8 /ColorSpace /DeviceGray >>".to_owned(),
        "<< /ColorSpace /DeviceGray >>".to_owned(),
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] >>".to_owned(),
        format!("<< /ShadingType 2 /ColorSpace /DeviceGray /Function {RAMP} >>"),
        format!("<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [5 5 5 5] /Function {RAMP} >>"),
        format!(
            "<< /ShadingType 3 /ColorSpace /DeviceGray /Coords [0 0 -1 10 0 5] /Function {RAMP} >>"
        ),
        format!(
            "<< /ShadingType 3 /ColorSpace /DeviceGray /Coords [0 0 5 0 0 5] /Function {RAMP} >>"
        ),
        format!("<< /ShadingType 3 /ColorSpace /DeviceGray /Coords [0 0 5] /Function {RAMP} >>"),
        format!(
            "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 1 0] /Domain [0 400000000000000000000000000000000000000] \
             /Function {RAMP} >>"
        ),
        format!("<< /ShadingType 1 /ColorSpace /DeviceGray /Function {RAMP} >>"),
        format!(
            "<< /ShadingType 1 /ColorSpace /DeviceGray /Domain [0 {} 0 1] /Function 5 >>",
            "9".repeat(310)
        ),
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 1 0] /Function 7 >>".to_owned(),
        format!("<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 1 0] /Function {RAMP} >>"),
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 1 0] \
         /Function [<< /FunctionType 2 /Domain [0 1] /C0 [0 0] /C1 [1 1] /N 1 >>] >>"
            .to_owned(),
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 1 0] /Function [7] >>".to_owned(),
        format!("<< /ShadingType 4 {mesh} >>"),
    ];
    let streams: [(String, &[u8]); 12] = [
        (format!("/ShadingType 4 {mesh}"), &[]),
        (format!("/ShadingType 4 {mesh}"), &[1, 0, 0, 0]),
        (format!("/ShadingType 6 {mesh}"), &[2, 0, 0]),
        (format!("/ShadingType 5 {mesh}"), triangle),
        (format!("/ShadingType 5 {mesh} /VerticesPerRow 1"), triangle),
        (
            "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerComponent 8 /BitsPerFlag 8 \
             /Decode [0 255 0 255 0 1]"
                .to_owned(),
            triangle,
        ),
        (
            "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 17 \
             /BitsPerFlag 8 /Decode [0 255 0 255 0 1]"
                .to_owned(),
            triangle,
        ),
        (
            "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
             /BitsPerFlag 9 /Decode [0 255 0 255 0 1]"
                .to_owned(),
            triangle,
        ),
        (
            "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
             /BitsPerFlag 8 /Decode [0 255 0 255]"
                .to_owned(),
            triangle,
        ),
        (
            "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
             /BitsPerFlag 8"
                .to_owned(),
            triangle,
        ),
        (
            "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
             /BitsPerFlag 8 /Decode [0 255 0 255 0 NAN]"
                .to_owned(),
            triangle,
        ),
        (
            format!(
                "/ShadingType 4 {mesh} /Function << /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [1] /N 1 /Range [0] >>"
            ),
            triangle,
        ),
    ];
    let pdfs = dictionaries
        .iter()
        .map(|body| dictionary(body))
        .chain(streams.iter().map(|(entries, data)| stream(entries, data)));
    for (case, pdf) in pdfs.enumerate() {
        let (paint, codes) = painted(&pdf);
        assert!(paint.is_none(), "case {case}");
        assert_eq!(codes, vec![Code::ShadingUnreadable], "case {case}");
    }
    let (paint, codes) = painted(&shaded_page("/Sh sh", |pdf| pdf.object(b"42")));
    assert!(paint.is_none());
    assert_eq!(codes, [Code::ShadingUnreadable]);
}

/// Verifies: REQ-PDF-90, REQ-PDF-246. Technique: boundary value analysis
/// of the document's work (a budget that ends while an axial shading's
/// function is sampled, and while a mesh's triangles are read). Oracle:
/// specification (REQ-PDF-246: a page past its budget ends and says so;
/// the shading is not drawn in part).
#[test]
fn a_shading_past_its_budget_is_not_drawn_and_is_said() {
    let without = work(&shaded_page("", |pdf| pdf.object(b"<< >>")));
    let axial = dictionary(&format!(
        "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 100 0] /Function {RAMP} >>"
    ));
    let mut strip = vec![0, 0, 0, 0, 0, 1, 10, 0, 0, 2, 0, 0];
    for x in 3..200 {
        strip.extend_from_slice(&[1, x, if x % 2 == 0 { 0 } else { 10 }, 0]);
    }
    let mesh = stream(
        "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
         /BitsPerFlag 8 /Decode [0 255 0 255 0 1]",
        &strip,
    );
    for pdf in [&axial, &mesh] {
        let whole = work(pdf);
        assert!(whole > without + 100, "{whole} after {without}");
        let (paint, codes) = painted_on(pdf, without + (whole - without) / 2);
        assert!(paint.is_none());
        assert!(codes.contains(&Code::InterpretationExhausted), "{codes:?}");
    }
    // Every budget that ends early in the shading's reading, its function
    // read among them: nothing drawn, and a finding said.
    for more in 0..40 {
        let (paint, codes) = painted_on(&axial, without + more);
        assert!(paint.is_none(), "{more}");
        assert_eq!(codes, [Code::InterpretationExhausted], "{more}");
    }
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (a free-form
/// strip of 67,998 triangles, past the 65,536 a mesh is drawn with).
/// Oracle: specification (REQ-PDF-90: shadings bounded); the bound of
/// this reader: the triangles past it are not read, those before it are
/// painted.
#[test]
fn a_mesh_is_drawn_with_at_most_its_bound_of_triangles() {
    let shading = shading(&stream(STRIP, &strip()));
    paints(&*shading, (100.5, 5.0), &[0.0], NEAR);
    paints(&*shading, (60_000.5, 5.0), &[0.0], NEAR);
    assert_eq!(at(&*shading, 67_000.5, 5.0), None);
    let bounds = shading.bounds().expect("a mesh's bounds");
    assert!(bounds.x1 <= 65_538.0, "{bounds:?}");
}

/// The entries of [`strip`]'s mesh.
const STRIP: &str = "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 32 \
                     /BitsPerComponent 8 /BitsPerFlag 8 \
                     /Decode [0 4294967295 0 4294967295 0 1]";

/// A free-form strip of 68,000 vertices, black, vertex k at x k and y
/// nought or ten: 67,998 triangles, each continuing the one before.
fn strip() -> Vec<u8> {
    let mut bits = Bits::default();
    for vertex in 0_u64..68_000 {
        let flag = u64::from(vertex >= 3);
        bits.put(flag, 8)
            .put(vertex, 32)
            .put(10 * (vertex % 2), 32)
            .put(0, 8);
    }
    bits.bytes
}

/// The most bytes an interpretation of `pdf` holds at once, on a budget
/// of its own.
fn peak(pdf: &Pdf) -> u64 {
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    let context = Context::new(budget.clone(), Limits::DEFAULT);
    let _ = interpreted_with(pdf, Purpose::Display, context);
    budget.most_held()
}

/// Verifies: REQ-PDF-90, REQ-PDF-246. Technique: boundary value analysis
/// of the document's bytes (a budget a megabyte above what the page holds
/// without its shading, below what the mesh's 65,536 triangles hold).
/// Oracle: specification (REQ-PDF-246: a page past its budget ends and
/// says so; the shading is not drawn in part).
#[test]
fn a_mesh_past_its_bytes_is_not_drawn_and_is_said() {
    let data = strip();
    let without = peak(&shaded_page("", |pdf| pdf.stream(STRIP, &data)));
    let pdf = stream(STRIP, &data);
    // Below the 680,000 bytes its data decodes to, and above them.
    for more in [100_000, 1_000_000] {
        let budget = Budget::new(BudgetLimits {
            bytes: without + more,
            work: u64::MAX,
        });
        let (paint, codes) = painted_with(&pdf, Context::new(budget, Limits::DEFAULT));
        assert!(paint.is_none(), "{more}");
        assert!(codes.contains(&Code::InterpretationExhausted), "{codes:?}");
    }
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (two thousand
/// triangles that each cover the whole mesh, more entries than the index
/// holds at a cell a triangle). Oracle: specification (section
/// 8.7.4.5.5: later triangles paint over earlier ones): the last
/// triangle's colour.
#[test]
fn a_mesh_of_many_overlapping_triangles_shows_the_last() {
    let mut data = Vec::new();
    for triangle in 0..2000 {
        let grey = if triangle == 1999 { 255 } else { 0 };
        for (x, y) in [(0, 0), (255, 0), (0, 255)] {
            data.extend_from_slice(&[0, x, y, grey]);
        }
    }
    let shading = shading(&stream(
        "/ShadingType 4 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 \
         /BitsPerFlag 8 /Decode [0 255 0 255 0 1]",
        &data,
    ));
    paints(&*shading, (10.0, 10.0), &[1.0], NEAR);
    paints(&*shading, (200.0, 50.0), &[1.0], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (a lattice of
/// three rows of 40,000 vertices: rows longer than the bound allows, and
/// a second pair of rows past it). Oracle: specification (REQ-PDF-90:
/// shadings bounded); the bound of this reader: a row read as far as
/// half the triangles reach, the cells past the bound not drawn.
#[test]
fn a_lattice_past_the_bound_of_triangles_is_drawn_up_to_it() {
    let mut bits = Bits::default();
    for row in 0_u64..3 {
        for column in 0_u64..40_000 {
            bits.put(column, 16).put(10 * row, 16).put(0, 8);
        }
    }
    let shading = shading(&stream(
        "/ShadingType 5 /ColorSpace /DeviceGray /BitsPerCoordinate 16 /BitsPerComponent 8 \
         /VerticesPerRow 40000 /Decode [0 65535 0 65535 0 1]",
        &bits.bytes,
    ));
    paints(&*shading, (100.5, 5.0), &[0.0], NEAR);
    assert_eq!(at(&*shading, 35_000.5, 5.0), None);
    assert_eq!(at(&*shading, 100.5, 15.0), None);
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (32,800
/// patches, past the 32,768 a mesh's triangles allow cut in two each).
/// Oracle: specification (REQ-PDF-90: shadings bounded; section
/// 8.7.4.5.7: later patches paint over earlier ones); the bound of this
/// reader: the patches past it, white, are not drawn over the black ones
/// before.
#[test]
fn a_patch_mesh_past_the_bound_is_drawn_up_to_it() {
    let square = boundary((0, 0), (1, 0), (0, 1));
    let mut data = Vec::new();
    for count in 0..32_800 {
        let grey = if count < 32_768 { 0 } else { 255 };
        data.extend(patch(0, &square, &[grey; 4]));
    }
    let shading = shading(&stream(&patch_entries(6), &data));
    paints(&*shading, (45.0, 45.0), &[0.0], NEAR);
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (a
/// function-based shading whose domain is of no width along x). Oracle:
/// specification (section 8.7.4.5.2: the domain taken through the
/// matrix; a domain of one x is painted on its line alone).
#[test]
fn a_function_based_shading_of_a_domain_without_width_paints_its_line() {
    let pdf = shaded_page("/Sh sh", |pdf| {
        let function = pdf.stream("/FunctionType 4 /Domain [0 1 0 1] /Range [0 1]", b"{ pop }");
        pdf.object(
            format!(
                "<< /ShadingType 1 /ColorSpace /DeviceGray /Domain [0.5 0.5 0 1] \
                 /Matrix [100 0 0 100 0 0] /Function {function} 0 R >>"
            )
            .as_bytes(),
        )
    });
    let shading = shading(&pdf);
    paints(&*shading, (50.0, 30.0), &[0.5], NEAR);
    assert_eq!(at(&*shading, 60.0, 30.0), None);
}
