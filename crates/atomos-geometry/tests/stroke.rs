// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/stroke.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md): its tests of the stroke and
// the dash, ported; the refusals, the bound, the stop and the properties
// are atomos's own.

//! The stroke and the dash as a caller meets them: kurbo's cases --
//! degenerate curves, subpaths and dashes of no length, the order of the
//! pieces, odd arrays -- and atomos's refusals, bound and stop
//! (REQ-GEOMETRY-5, REQ-GEOMETRY-6, REQ-GEOMETRY-7), and the properties of
//! a stroked rectangle's area and of the dash phase.

use atomos_budget::{Budget, Cancellation, Limits, Stop};
use atomos_geometry::{
    BezPath, Bound, Cap, Join, PathEl, Point, Quantity, Rect, Refusal, Shape as _, Stroke, dash,
    stroke,
};
use atomos_testkit::floats::within;
use proptest::prelude::*;

/// The bound of these tests: the ceiling.
fn ceiling() -> Bound {
    Bound::new(Bound::CEILING).expect("the ceiling is a bound")
}

/// A budget that never stops.
fn unstopped() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// `path` stroked with `style` within `tolerance`, at the ceiling.
fn outline(path: impl IntoIterator<Item = PathEl>, style: &Stroke, tolerance: f64) -> BezPath {
    stroke(path, style, tolerance, ceiling(), &unstopped()).expect("a stroke within the ceiling")
}

/// `path` cut by `dashes` from `offset`, at the ceiling.
fn pieces(path: impl IntoIterator<Item = PathEl>, offset: f64, dashes: &[f64]) -> Vec<PathEl> {
    dash(path, offset, dashes, ceiling(), &unstopped())
        .expect("a dash within the ceiling")
        .elements()
        .to_vec()
}

/// The path an SVG path's data of absolute `M`, `L`, `H`, `V`, `Q`, `C`
/// and `Z` writes, numbers apart by spaces.
fn drawn(data: &str) -> BezPath {
    let mut path = BezPath::new();
    let mut words = data.split_whitespace().flat_map(|word| {
        let command = word.starts_with(|letter: char| "MLHVQCZ".contains(letter));
        let (letter, rest) = word.split_at(usize::from(command));
        [letter, rest].into_iter().filter(|part| !part.is_empty())
    });
    let mut last = Point::ORIGIN;
    while let Some(command) = words.next() {
        let mut number = || -> f64 { words.next().and_then(|w| w.parse().ok()).expect("a number") };
        match command {
            "M" => {
                last = Point::new(number(), number());
                path.move_to(last);
            }
            "L" => {
                last = Point::new(number(), number());
                path.line_to(last);
            }
            "H" => {
                last = Point::new(number(), last.y);
                path.line_to(last);
            }
            "V" => {
                last = Point::new(last.x, number());
                path.line_to(last);
            }
            "Q" => {
                let p1 = Point::new(number(), number());
                last = Point::new(number(), number());
                path.quad_to(p1, last);
            }
            "C" => {
                let p1 = Point::new(number(), number());
                let p2 = Point::new(number(), number());
                last = Point::new(number(), number());
                path.curve_to(p1, p2, last);
            }
            "Z" => path.close_path(),
            other => panic!("no command {other}"),
        }
    }
    path
}

/// Holds `actual` to `expected` within 1e-9 on each side.
fn assert_rect_approx(actual: Rect, expected: Rect) {
    const EPSILON: f64 = 1e-9;
    assert!(
        (actual.x0 - expected.x0).abs() < EPSILON
            && (actual.y0 - expected.y0).abs() < EPSILON
            && (actual.x1 - expected.x1).abs() < EPSILON
            && (actual.y1 - expected.y1).abs() < EPSILON,
        "actual: {actual:?}, expected: {expected:?}",
    );
}

/// The lines of a path of moves and lines, each from where it starts to
/// where it ends.
fn lines_of(elements: &[PathEl]) -> Vec<(Point, Point)> {
    let mut last = Point::ORIGIN;
    let mut lines = Vec::new();
    for element in elements {
        match *element {
            PathEl::MoveTo(p) => last = p,
            PathEl::LineTo(p) => {
                lines.push((last, p));
                last = p;
            }
            other => panic!("a dash of lines holds no {other:?}"),
        }
    }
    lines
}

/// The lines from `(x0, y)` to `(x1, y)`.
fn along(y: f64, spans: &[(f64, f64)]) -> Vec<(Point, Point)> {
    spans
        .iter()
        .map(|&(x0, x1)| (Point::new(x0, y), Point::new(x1, y)))
        .collect()
}

/// The point at `t` of what `element` draws from `from`, by de
/// Casteljau's construction; `from` for a move or a close.
fn point_at(from: Point, element: PathEl, t: f64) -> Point {
    let mut points = match element {
        PathEl::MoveTo(_) | PathEl::ClosePath => vec![from],
        PathEl::LineTo(p) => vec![from, p],
        PathEl::QuadTo(p1, p2) => vec![from, p1, p2],
        PathEl::CurveTo(p1, p2, p3) => vec![from, p1, p2, p3],
    };
    while points.len() > 1 {
        points = points
            .windows(2)
            .map(|pair| {
                Point::new(
                    pair[0].x + (pair[1].x - pair[0].x) * t,
                    pair[0].y + (pair[1].y - pair[0].y) * t,
                )
            })
            .collect();
    }
    points[0]
}

/// The points of `path` at 256 steps along each segment, subpath by
/// subpath.
fn flattened(path: &BezPath) -> Vec<Vec<Point>> {
    let mut subpaths: Vec<Vec<Point>> = Vec::new();
    let mut last = Point::ORIGIN;
    for &element in path.elements() {
        match element {
            PathEl::MoveTo(p) => {
                subpaths.push(vec![p]);
                last = p;
            }
            PathEl::ClosePath => {
                last = subpaths.last().map_or(last, |subpath| subpath[0]);
            }
            drawn => {
                let subpath = subpaths.last_mut().expect("a path starts with a move");
                for i in 1..=256 {
                    subpath.push(point_at(last, drawn, f64::from(i) / 256.0));
                }
                last = point_at(last, drawn, 1.0);
            }
        }
    }
    subpaths
}

/// How often the outline `path`, each subpath closed as a fill closes it,
/// winds about `p`, by its edges flattened: for points not within a
/// hair of an edge.
fn winding(path: &BezPath, p: Point) -> i32 {
    let mut winding = 0;
    for subpath in flattened(path) {
        let closing = [subpath[subpath.len() - 1], subpath[0]];
        for edge in subpath.windows(2).chain([&closing[..]]) {
            let (a, b) = (edge[0], edge[1]);
            let side = (b.x - a.x) * (p.y - a.y) - (p.x - a.x) * (b.y - a.y);
            if a.y <= p.y && p.y < b.y && side > 0.0 {
                winding += 1;
            } else if b.y <= p.y && p.y < a.y && side < 0.0 {
                winding -= 1;
            }
        }
    }
    winding
}

/// The middle of `rect`.
fn middle(rect: Rect) -> Point {
    Point::new(
        f64::midpoint(rect.x0, rect.x1),
        f64::midpoint(rect.y0, rect.y1),
    )
}

/// The distance between two points.
fn apart(a: Point, b: Point) -> f64 {
    (a.x - b.x).hypot(a.y - b.y)
}

/// The path of the cubic through `points`.
fn cubic(points: [(f64, f64); 4]) -> BezPath {
    let mut path = BezPath::new();
    path.move_to(points[0]);
    path.curve_to(points[1], points[2], points[3]);
    path
}

/// The points `element` names, control points first.
fn points_of(element: &PathEl) -> Vec<Point> {
    match *element {
        PathEl::MoveTo(p) | PathEl::LineTo(p) => vec![p],
        PathEl::QuadTo(p1, p2) => vec![p1, p2],
        PathEl::CurveTo(p1, p2, p3) => vec![p1, p2, p3],
        PathEl::ClosePath => vec![],
    }
}

/// Whether every point of `path` is finite.
fn finite(path: &BezPath) -> bool {
    path.elements()
        .iter()
        .flat_map(points_of)
        .all(|p| p.x.is_finite() && p.y.is_finite())
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-8. Technique: boundary (a cubic whose cusp is at its end). Oracle: invariant (a finite outline).
#[test]
fn a_cusp_at_the_end_strokes_finite() {
    let curve = cubic([
        (602.469, 286.585),
        (641.975, 286.585),
        (562.963, 286.585),
        (562.963, 286.585),
    ]);
    assert!(finite(&outline(curve, &Stroke::new(1.), 0.001)));
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-6. Technique: worked example (kurbo issue 482: a dash across a miter join). Oracle: specification (the miter point on both sides, by hand).
#[test]
fn a_dash_keeps_its_miter_join() {
    let path: BezPath = [
        PathEl::MoveTo((70.0, 80.0).into()),
        PathEl::LineTo((0.0, 80.0).into()),
        PathEl::LineTo((0.0, 77.0).into()),
    ]
    .into_iter()
    .collect();
    let expected: BezPath = [
        PathEl::MoveTo((70.0, 90.0).into()),
        PathEl::LineTo((0.0, 90.0).into()),
        // The miter point of the forward side.
        PathEl::LineTo((-10.0, 90.0).into()),
        PathEl::LineTo((-10.0, 80.0).into()),
        PathEl::LineTo((-10.0, 77.0).into()),
        PathEl::LineTo((10.0, 77.0).into()),
        PathEl::LineTo((10.0, 80.0).into()),
        // The miter point of the backward side.
        PathEl::LineTo((0.0, 80.0).into()),
        PathEl::LineTo((0.0, 70.0).into()),
        PathEl::LineTo((70.0, 70.0).into()),
        PathEl::ClosePath,
    ]
    .into_iter()
    .collect();
    let style = Stroke::new(20.0)
        .with_join(Join::Miter)
        .with_caps(Cap::Butt)
        .with_dashes(0.0, [73.0, 12.0]);
    assert_eq!(outline(path, &style, 0.25), expected);
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-8. Technique: partition (vello's broken cubics: near-cusps, flat lines turning back once and twice, a tiny circle, a flat diagonal). Oracle: invariant (a finite outline).
#[test]
fn broken_cubics_stroke_finite() {
    let broken_cubics = [
        [
            (465.24423, 107.11105),
            (475.50754, 107.11105),
            (475.50754, 107.11105),
            (475.50754, 107.11105),
        ],
        [(0., -0.01), (128., 128.001), (128., -0.01), (0., 128.001)],
        [(0., 0.), (0., -10.), (0., -10.), (0., 10.)],
        [(10., 0.), (0., 0.), (20., 0.), (10., 0.)],
        [(39., -39.), (40., -40.), (40., -40.), (0., 0.)],
        [(40., 40.), (0., 0.), (200., 200.), (0., 0.)],
        [(0., 0.), (1e-2, 0.), (-1e-2, 0.), (0., 0.)],
        [
            (400.75, 100.05),
            (400.75, 100.05),
            (100.05, 300.95),
            (100.05, 300.95),
        ],
        [(0.5, 0.), (0., 0.), (20., 0.), (10., 0.)],
        [(10., 0.), (0., 0.), (10., 0.), (10., 0.)],
    ];
    let style = Stroke::new(30.).with_caps(Cap::Butt).with_join(Join::Miter);
    for points in &broken_cubics {
        assert!(
            finite(&outline(cubic(*points), &style, 0.001)),
            "{points:?}"
        );
    }
}

/// Verifies: REQ-GEOMETRY-5. Technique: decision table (four kinds of subpath of no length by five pairs of caps). Oracle: specification (SVG 1.1's stroke of a subpath of no length: its caps, along x).
#[test]
fn subpaths_of_no_length_stroke_their_caps() {
    let full = Rect::new(7.0, 17.0, 13.0, 23.0);
    for svg in [
        "M10 20 L10 20",
        "M10 20 Z",
        "M10 20 Q10 20 10 20",
        "M10 20 C10 20 10 20 10 20",
    ] {
        for (start_cap, end_cap, bbox) in [
            (Cap::Round, Cap::Round, Some(full)),
            (Cap::Square, Cap::Square, Some(full)),
            (
                Cap::Butt,
                Cap::Round,
                Some(Rect::new(10.0, 17.0, 13.0, 23.0)),
            ),
            (
                Cap::Round,
                Cap::Butt,
                Some(Rect::new(7.0, 17.0, 10.0, 23.0)),
            ),
            (Cap::Butt, Cap::Butt, None),
        ] {
            let style = Stroke::new(6.0)
                .with_start_cap(start_cap)
                .with_end_cap(end_cap);
            let stroked = outline(drawn(svg), &style, 0.001);
            if let Some(bbox) = bbox {
                assert_rect_approx(stroked.bounding_box(), bbox);
                assert_eq!(winding(&stroked, middle(bbox)).abs(), 1, "{svg}");
            } else {
                assert_eq!(stroked.elements(), [], "{svg}");
            }
        }
    }
    let style = Stroke::new(6.0).with_caps(Cap::Round);
    assert_eq!(outline(drawn("M10 20"), &style, 0.001).elements(), []);
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-6. Technique: decision table (a closed subpath of no length on a dash and in a gap). Oracle: specification (one dot on a dash, none in a gap).
#[test]
fn a_dashed_closed_subpath_of_no_length_is_one_dot_or_none() {
    for (svg, offset, dot) in [
        ("M10 20 Z", 0.0, true),
        ("M10 20 Z", 1.5, false),
        ("M10 20 L10 20 Z", 0.0, true),
    ] {
        let style = Stroke::new(6.0)
            .with_caps(Cap::Round)
            .with_dashes(offset, [1.0, 1.0]);
        let stroked = outline(drawn(svg), &style, 0.001);
        if dot {
            assert_rect_approx(stroked.bounding_box(), Rect::new(7.0, 17.0, 13.0, 23.0));
            assert_eq!(winding(&stroked, Point::new(10.0, 20.0)).abs(), 1, "{svg}");
        } else {
            assert_eq!(stroked.elements(), [], "{svg}");
        }
    }
}

/// Verifies: REQ-GEOMETRY-6. Technique: boundary (paths ending just short of, at and just past a dot). Oracle: specification (dashes start in `[0, length)`: no dot at an open end, one as soon as the path goes past it).
#[test]
fn dashes_of_no_length_are_dots_along_the_path() {
    let style = Stroke::new(4.0)
        .with_caps(Cap::Round)
        .with_dashes(0.0, [0.0, 10.0]);
    for (svg, dots, gaps) in [
        ("M0 0 H21", &[0.0, 10.0, 20.0][..], &[5.0, 15.0][..]),
        ("M0 0 H19.999", &[0.0, 10.0], &[20.0]),
        ("M0 0 H20", &[0.0, 10.0], &[20.0]),
        ("M0 0 H20.001", &[0.0, 10.0, 20.0], &[]),
        (
            "M0 0 H20 M100 0 H120",
            &[0.0, 10.0, 100.0, 110.0],
            &[20.0, 120.0],
        ),
    ] {
        let stroked = outline(drawn(svg), &style, 0.001);
        for &x in dots {
            assert_ne!(winding(&stroked, Point::new(x, 0.0)), 0, "{svg} at {x}");
        }
        for &x in gaps {
            assert_eq!(winding(&stroked, Point::new(x, 0.0)), 0, "{svg} at {x}");
        }
    }
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-6. Technique: worked example (square caps on dots of a diagonal, and on a dot of a segment of no length). Oracle: specification (the caps follow the path; on a segment of no length, the next segment's direction, as SVG does).
#[test]
fn square_caps_of_dots_follow_the_path() {
    let reach = 2.0 * 2.0_f64.sqrt();
    for (svg, gap, bbox) in [
        (
            "M0 0 L21 21",
            10.0 * 2.0_f64.sqrt(),
            Rect::new(-reach, -reach, 20.0 + reach, 20.0 + reach),
        ),
        (
            "M0 0 L0 0 L20 20",
            100.0,
            Rect::new(-reach, -reach, reach, reach),
        ),
    ] {
        let style = Stroke::new(4.0)
            .with_caps(Cap::Square)
            .with_dashes(0.0, [0.0, gap]);
        assert_rect_approx(outline(drawn(svg), &style, 0.001).bounding_box(), bbox);
    }
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-6. Technique: worked example (a dot first at the seam of a closed path, a dash last). Oracle: specification (the dot's round start cap covers the corner the last dash's butt cap does not).
#[test]
fn a_dot_at_the_seam_keeps_its_caps() {
    let style = Stroke::new(4.0)
        .with_start_cap(Cap::Round)
        .with_end_cap(Cap::Butt)
        .with_dashes(0.0, [0.0, 30.0, 20.0, 5.0]);
    let stroked = outline(drawn("M0 0 H10 V10 H0 Z"), &style, 0.001);
    assert_eq!(winding(&stroked, Point::new(-1.0, -1.0)).abs(), 1);
}

/// Verifies: REQ-GEOMETRY-6. Technique: worked example (a dash ending on a vertex, dots on a line, a dot at a closed seam, a dash across the seam). Oracle: specification (no piece of no length where a dash ends on a vertex; dots their own subpaths; the last dash joined to the first across the seam, ISO 32000-2 8.4.3.6).
#[test]
fn the_dash_s_pieces_are_as_specified() {
    for (svg, dashes, expected) in [
        ("M0 0 L3 0 L3 3", &[3.0, 1.0][..], "M0 0 L3 0 M3 1 L3 3"),
        (
            "M0 0 H21",
            &[0.0, 10.0],
            "M10 0 L10 0 M20 0 L20 0 M0 0 L0 0",
        ),
        (
            "M0 0 H10 V10 H0 Z",
            &[0.0, 30.0, 20.0, 5.0],
            "M0 10 L0 0 M0 0 L0 0",
        ),
        (
            "M0 0 H3 V2.5 H0 Z",
            &[3.0, 1.0],
            "M0.5 2.5 L0 2.5 L0 0 M0 0 L3 0 M3 1 L3 2.5 L1.5 2.5",
        ),
    ] {
        assert_eq!(
            pieces(drawn(svg), 0.0, dashes),
            drawn(expected).elements(),
            "{svg}"
        );
    }
}

/// Verifies: REQ-GEOMETRY-6. Technique: boundary (pieces half the dash's accuracy long). Oracle: specification (kept, not dropped).
#[test]
fn the_dash_keeps_pieces_below_its_accuracy() {
    let tiny = 1e-6 * 0.5;
    let actual = pieces(drawn("M0 0 L1 0"), 3.0 - tiny, &[3.0, 1.0]);
    let end = 3.0 - (3.0 - tiny);
    assert_eq!(
        actual,
        [
            PathEl::MoveTo(Point::ORIGIN),
            PathEl::LineTo((end, 0.0).into())
        ]
    );
    let dashes = [3.0 + tiny, 1.0];
    let actual = pieces(drawn("M0 0 L3 0 L3 1"), 0.0, &dashes);
    let expected = [
        PathEl::MoveTo(Point::ORIGIN),
        PathEl::LineTo((3.0, 0.0).into()),
        PathEl::LineTo((3.0, dashes[0] - 3.0).into()),
    ];
    assert_eq!(actual, expected);
}

/// Verifies: REQ-GEOMETRY-6, REQ-GEOMETRY-7. Technique: partition (a dash array of nought sum, a negative entry, a phase and an entry not finite, a sum past f64's range; by `dash` and by `stroke`). Oracle: specification (ISO 32000-2 8.4.3.6: the entries nonnegative and not all nought; each refused by what it names, where kurbo strokes them solid).
#[test]
fn a_dash_array_of_no_meaning_is_refused() {
    let path = drawn("M0 0 L10 0 M20 0 Q25 5 30 0");
    for (offset, pattern, refusal) in [
        (0.0, vec![0.0, 0.0], Refusal::DashOfNoLength),
        (0.0, vec![0.0], Refusal::DashOfNoLength),
        (0.0, vec![-1.0, 2.0], Refusal::Negative(Quantity::DashEntry)),
        (
            f64::NAN,
            vec![1.0, 1.0],
            Refusal::NotFinite(Quantity::DashPhase),
        ),
        (
            f64::INFINITY,
            vec![],
            Refusal::NotFinite(Quantity::DashPhase),
        ),
        (
            0.0,
            vec![1.0, f64::NAN],
            Refusal::NotFinite(Quantity::DashEntry),
        ),
        (
            0.0,
            vec![f64::NEG_INFINITY, 3.0],
            Refusal::NotFinite(Quantity::DashEntry),
        ),
        (
            0.0,
            vec![f64::MAX, f64::MAX],
            Refusal::NotFinite(Quantity::DashPeriod),
        ),
        (
            0.0,
            vec![f64::MAX],
            Refusal::NotFinite(Quantity::DashPeriod),
        ),
    ] {
        assert_eq!(
            dash(&path, offset, &pattern, ceiling(), &unstopped()),
            Err(refusal),
            "{pattern:?} from {offset}"
        );
        let style = Stroke::new(4.0).with_dashes(offset, pattern.iter().copied());
        assert_eq!(
            stroke(&path, &style, 0.001, ceiling(), &unstopped()),
            Err(refusal),
            "{pattern:?} from {offset}"
        );
    }
}

/// Verifies: REQ-GEOMETRY-6. Technique: boundary (an empty dash array with a phase). Oracle: specification (ISO 32000-2 8.4.3.6: an empty array is a solid line; the phase means nothing then).
#[test]
fn an_empty_dash_array_is_a_solid_line() {
    let path = drawn("M0 0 L10 0 M20 0 Q25 5 30 0");
    assert_eq!(pieces(&path, 2.5, &[]), path.elements());
    let style = Stroke::new(4.0).with_caps(Cap::Square);
    assert_eq!(
        outline(&path, &style.clone().with_dashes(2.5, []), 0.001),
        outline(&path, &style, 0.001)
    );
}

/// Verifies: REQ-GEOMETRY-6. Technique: worked example (a line 21 long by `[1, 5, 2, 5]`). Oracle: specification (the pieces by hand; the first, held back for a seam, comes last on an open path).
#[test]
fn a_dash_sequence_is_cut_by_hand_s_figures() {
    let actual = pieces(drawn("M0 0 L21 0"), 0., &[1., 5., 2., 5.]);
    let expansion = along(0.0, &[(6., 8.), (13., 14.), (19., 21.), (0., 1.)]);
    assert_eq!(lines_of(&actual), expansion);
}

/// Verifies: REQ-GEOMETRY-6. Technique: worked example (a square of 4 by `[5, 1]`). Oracle: specification (the last dash joined to the first across the seam, ISO 32000-2 8.4.3.6).
#[test]
fn a_closed_path_joins_its_last_dash_to_its_first() {
    let shape = drawn("M0 0 L4 0 L4 4 L0 4 Z");
    let expansion = [
        PathEl::MoveTo((4.0, 2.0).into()),
        PathEl::LineTo((4.0, 4.0).into()),
        PathEl::LineTo((1.0, 4.0).into()),
        PathEl::MoveTo((0.0, 4.0).into()),
        PathEl::LineTo((0.0, 0.0).into()),
        PathEl::LineTo((4.0, 0.0).into()),
        PathEl::LineTo((4.0, 1.0).into()),
    ];
    assert_eq!(pieces(shape, 0., &[5., 1.]), expansion);
}

/// Verifies: REQ-GEOMETRY-6. Technique: worked example (the line of `a_dash_sequence_is_cut_by_hand_s_figures` from the phase 3). Oracle: specification (the first dash skipped, the first gap cut into).
#[test]
fn a_dash_phase_cuts_into_the_pattern() {
    let actual = pieces(drawn("M0 0 L21 0"), 3., &[1., 5., 2., 5.]);
    let expansion = along(0.0, &[(3., 5.), (10., 11.), (16., 18.)]);
    assert_eq!(lines_of(&actual), expansion);
}

/// Verifies: REQ-GEOMETRY-6. Technique: metamorphic (the phases 60 and -60 over a period of 6). Oracle: relation (the same pieces, as ISO 32000-2 adds twice the sum to a negative phase).
#[test]
fn a_negative_phase_is_taken_modulo_the_period() {
    let shape = drawn("M0 0 L28 0");
    let pos = pieces(&shape, 60., &[4., 2.]);
    let neg = pieces(&shape, -60., &[4., 2.]);
    assert_eq!(lines_of(&neg), lines_of(&pos));
}

/// Verifies: REQ-GEOMETRY-6. Technique: metamorphic (arrays of one and of three entries against themselves doubled, at ten and eight phases). Oracle: relation (the same pieces: an odd array is used twice over, ISO 32000-2 Table 55's `[3] 0` and `[2 1 3] 0`).
#[test]
fn an_odd_array_dashes_as_itself_doubled() {
    let shape = drawn("M0 0 L50 0");
    for offset in [0., 5., 9., 10., 11., 15., 20., 25., 100., -7.] {
        let from_odd = pieces(&shape, offset, &[10.]);
        let from_doubled = pieces(&shape, offset, &[10., 10.]);
        assert_eq!(
            lines_of(&from_odd),
            lines_of(&from_doubled),
            "phase {offset}"
        );
    }
    let shape = drawn("M0 0 L200 0");
    for offset in [0., 15., 32., 33., 34., 50., 66., 99.] {
        let from_three = pieces(&shape, offset, &[20., 10., 3.]);
        let doubled = [20., 10., 3., 20., 10., 3.];
        let from_doubled = pieces(&shape, offset, &doubled);
        assert_eq!(
            lines_of(&from_three),
            lines_of(&from_doubled),
            "phase {offset}"
        );
    }
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-8. Technique: boundary (kurbo issue 615, kurbo issue 617 and kurbo issue 519: an exact cusp at the midpoint, a vanishing end derivative, a short closed path). Oracle: specification (the outline within the half width plus the tolerance of the curve, and finite).
#[test]
fn strokes_from_kurbo_s_open_issues_hold() {
    let path = cubic([
        (1.600_000_000_000_000_8, 310.787_665_198_237_9),
        (5.406_167_400_881_057, 306.981_497_797_356_84),
        (5.406_167_400_881_058, 310.787_665_198_237_9),
        (1.6, 306.981_497_797_356_84),
    ]);
    let stroked = outline(&path, &Stroke::new(1.2).with_join(Join::Round), 0.02);
    let start = Point::new(1.600_000_000_000_000_8, 310.787_665_198_237_9);
    let curve: Vec<Point> = (0..=20_000)
        .map(|i| point_at(start, path.elements()[1], f64::from(i) / 20_000.0))
        .collect();
    let mut worst = 0.0_f64;
    for subpath in flattened(&stroked) {
        for p in subpath {
            let nearest = curve
                .iter()
                .map(|q| apart(*q, p))
                .fold(f64::INFINITY, f64::min);
            worst = worst.max(nearest);
        }
    }
    // The curve sampled at 20,000 points is within 1e-3 of every point of
    // it, which the measure may add.
    assert!(worst <= 0.6 + 0.02 + 1e-3, "{worst}");

    let mut zero_end = BezPath::new();
    zero_end.move_to((0.5, -3.0));
    zero_end.curve_to((-0.25, -0.5), (0.0, 0.0), (0.0, 0.0));
    let short = drawn(
        "M47.5884 316.827 C47.5884 316.827 47.4321 317.6239 47.4321 317.6239 \
         C46.7915 317.7801 46.7915 317.2176 46.7915 317.2176 Z",
    );
    for tolerance in [5e-5, 0.02] {
        let style = Stroke::new(1.2)
            .with_join(Join::Round)
            .with_caps(Cap::Round);
        assert!(
            finite(&outline(&zero_end, &style, tolerance)),
            "{tolerance}"
        );
    }
    assert!(finite(&outline(&short, &Stroke::new(10.0), 0.25)));
}

/// Verifies: REQ-GEOMETRY-7. Technique: partition (a tolerance, width and miter limit not finite, negative, and a tolerance of nought). Oracle: specification (each refused by what it names, before any work).
#[test]
fn a_pen_of_no_meaning_is_refused() {
    let path = drawn("M0 0 L10 0 L10 10");
    let pen = Stroke::new(2.0);
    for (style, tolerance, refusal) in [
        (
            pen.clone(),
            f64::NAN,
            Refusal::NotFinite(Quantity::Tolerance),
        ),
        (
            pen.clone(),
            f64::INFINITY,
            Refusal::NotFinite(Quantity::Tolerance),
        ),
        (pen.clone(), 0.0, Refusal::ToleranceNotPositive),
        (pen.clone(), -0.1, Refusal::ToleranceNotPositive),
        (
            Stroke::new(f64::NAN),
            0.1,
            Refusal::NotFinite(Quantity::Width),
        ),
        (
            Stroke::new(f64::INFINITY),
            0.1,
            Refusal::NotFinite(Quantity::Width),
        ),
        (Stroke::new(-2.0), 0.1, Refusal::Negative(Quantity::Width)),
        (
            pen.clone().with_miter_limit(f64::NAN),
            0.1,
            Refusal::NotFinite(Quantity::MiterLimit),
        ),
        (
            pen.clone().with_miter_limit(-4.0),
            0.1,
            Refusal::Negative(Quantity::MiterLimit),
        ),
    ] {
        assert_eq!(
            stroke(&path, &style, tolerance, ceiling(), &unstopped()),
            Err(refusal),
            "{style:?} within {tolerance}"
        );
    }
}

/// Verifies: REQ-GEOMETRY-7. Technique: partition (a point not finite in each kind of element, stroked solid and dashed, and dashed alone; finite points whose outline, and whose dash's length, leave f64's range). Oracle: specification (each refused by what it names).
#[test]
fn a_path_of_no_meaning_is_refused() {
    for svg in [
        "M0 0 L5 NaN",
        "M0 NaN",
        "M0 0 Q1 1 inf 0",
        "M0 0 C1 1 2 2 3 NaN",
    ] {
        let path = drawn(svg);
        let refused = Err(Refusal::NotFinite(Quantity::Point));
        assert_eq!(
            stroke(&path, &Stroke::new(1.0), 0.1, ceiling(), &unstopped()),
            refused,
            "{svg}"
        );
        let dashed = Stroke::new(1.0).with_dashes(0.0, [1.0, 1.0]);
        assert_eq!(
            stroke(&path, &dashed, 0.1, ceiling(), &unstopped()),
            refused
        );
        assert_eq!(
            dash(&path, 0.0, &[1.0, 1.0], ceiling(), &unstopped()),
            refused
        );
        assert_eq!(dash(&path, 0.0, &[], ceiling(), &unstopped()), refused);
    }
    let far = drawn("M-1e308 0 L1e308 0");
    assert_eq!(
        stroke(&far, &Stroke::new(1.0), 0.1, ceiling(), &unstopped()),
        Err(Refusal::NotFinite(Quantity::Outline))
    );
    assert_eq!(
        dash(&far, 0.0, &[1.0, 1.0], ceiling(), &unstopped()),
        Err(Refusal::NotFinite(Quantity::Length))
    );
    // A short curve at the edge of f64's range, whose points between its
    // ends the sums of the Bernstein form carry past it.
    let edge = drawn("M1.7e308 0 C1.7e308 1 1.7e308 2 1.7e308 3");
    assert_eq!(
        dash(&edge, 0.0, &[0.5, 0.5], ceiling(), &unstopped()),
        Err(Refusal::NotFinite(Quantity::Outline))
    );
}

/// Verifies: REQ-GEOMETRY-7. Technique: boundary (the bound at the outline's and the dash's own count, and one below). Oracle: specification (at its count the same path; one below refused, naming the bound).
#[test]
fn the_bound_holds_exactly() {
    let path = drawn("M0 0 C10 20 30 -20 40 0 L40 30 Q20 50 0 30 Z M60 0 L70 0");
    let style = Stroke::new(3.0).with_join(Join::Round);
    let whole = outline(&path, &style, 0.01);
    let count = whole.elements().len();
    let at = Bound::new(count).expect("a bound");
    assert_eq!(stroke(&path, &style, 0.01, at, &unstopped()), Ok(whole));
    let below = Bound::new(count - 1).expect("a bound");
    assert_eq!(
        stroke(&path, &style, 0.01, below, &unstopped()),
        Err(Refusal::StrokeBound(count - 1))
    );

    let cut = pieces(&path, 0.5, &[3.0, 2.0]);
    let count = cut.len();
    let at = Bound::new(count).expect("a bound");
    assert_eq!(
        dash(&path, 0.5, &[3.0, 2.0], at, &unstopped()).map(|cut| cut.elements().to_vec()),
        Ok(cut)
    );
    let below = Bound::new(count - 1).expect("a bound");
    assert_eq!(
        dash(&path, 0.5, &[3.0, 2.0], below, &unstopped()),
        Err(Refusal::DashBound(count - 1))
    );
    // The dash of a stroke is held to the bound too, where its dots stroke
    // to nothing.
    let dots = Stroke::new(1.0)
        .with_caps(Cap::Butt)
        .with_dashes(0.0, [0.0, 1.0]);
    assert_eq!(
        stroke(
            &path,
            &dots,
            0.01,
            Bound::new(100).expect("a bound"),
            &unstopped()
        ),
        Err(Refusal::DashBound(100))
    );
    // A closed subpath held back whole past the bound.
    assert_eq!(
        dash(
            drawn("M0 0 H3 V3 Z"),
            0.0,
            &[100.0, 1.0],
            Bound::new(3).expect("a bound"),
            &unstopped()
        ),
        Err(Refusal::DashBound(3))
    );
    assert_eq!(
        Bound::new(Bound::CEILING).map(Bound::elements),
        Some(Bound::CEILING)
    );
    assert_eq!(Bound::new(Bound::CEILING + 1), None);
}

/// Verifies: REQ-GEOMETRY-7. Technique: state-transition (a request current, then stale). Oracle: specification (a stale request stops a stroke, a dashed stroke and a dash with the budget's own stop).
#[test]
fn a_stale_request_stops_the_work() {
    let path = drawn("M0 0 L10 0 L10 10");
    let document = Cancellation::new();
    let budget = Budget::new(Limits::UNLIMITED).with_ticket(document.ticket());
    let dashed = Stroke::new(1.0).with_dashes(0.0, [1.0, 1.0]);
    assert!(stroke(&path, &dashed, 0.1, ceiling(), &budget).is_ok());
    let _ = document.advance();
    let stopped = |result: Result<BezPath, Refusal>| {
        matches!(result, Err(Refusal::Stopped(Stop::Cancelled(_))))
    };
    assert!(stopped(stroke(
        &path,
        &Stroke::new(1.0),
        0.1,
        ceiling(),
        &budget
    )));
    assert!(stopped(stroke(&path, &dashed, 0.1, ceiling(), &budget)));
    assert!(stopped(dash(&path, 0.0, &[1.0, 1.0], ceiling(), &budget)));
}

/// Verifies: REQ-GEOMETRY-7. Technique: partition (every refusal). Oracle: specification (each says what it refuses; a bound names its count).
#[test]
fn each_refusal_says_what_it_refuses() {
    for (refusal, said) in [
        (
            Refusal::StrokeBound(7),
            "the stroke would exceed its bound of 7 path elements",
        ),
        (
            Refusal::DashBound(9),
            "the dash would exceed its bound of 9 path elements",
        ),
        (
            Refusal::NotFinite(Quantity::Width),
            "the stroke's width is not finite",
        ),
        (
            Refusal::NotFinite(Quantity::MiterLimit),
            "the miter limit is not finite",
        ),
        (
            Refusal::Negative(Quantity::DashEntry),
            "an entry of the dash array is negative",
        ),
        (
            Refusal::NotFinite(Quantity::DashPeriod),
            "the dash array's period is not finite",
        ),
        (
            Refusal::NotFinite(Quantity::DashPhase),
            "the dash phase is not finite",
        ),
        (
            Refusal::NotFinite(Quantity::Tolerance),
            "the tolerance is not finite",
        ),
        (
            Refusal::NotFinite(Quantity::Point),
            "a point of the path is not finite",
        ),
        (
            Refusal::NotFinite(Quantity::Length),
            "the length of a segment of the path is not finite",
        ),
        (
            Refusal::NotFinite(Quantity::Outline),
            "a point of the outline is not finite",
        ),
        (
            Refusal::ToleranceNotPositive,
            "the tolerance is not above nought",
        ),
        (
            Refusal::DashOfNoLength,
            "the dash array's entries are all nought",
        ),
    ] {
        assert_eq!(refusal.to_string(), said);
    }
    let document = Cancellation::new();
    let ticket = document.ticket();
    let _ = document.advance();
    let stale = ticket.check().expect_err("stale");
    assert_eq!(
        Refusal::Stopped(Stop::Cancelled(stale)).to_string(),
        stale.to_string()
    );
}

/// Verifies: REQ-GEOMETRY-5. Technique: decision table (each join on a left and a right turn, a turn back, a turn too slight for a join, and miter limits of 1, 1.5 and 4 against a right angle's ratio of 1.414). Oracle: specification (ISO 32000-2 8.4.3.4 and 8.4.3.5: a miter's corner where the ratio is within the limit, a bevel's otherwise, a round join's arc of the half width).
#[test]
fn each_join_meets_its_specification() {
    let tolerance = 1e-3;
    for turn in ["M0 0 L10 0 L10 10", "M0 0 L10 0 L10 -10"] {
        let path = drawn(turn);
        // The outer corner's side.
        let corner_y = if turn.ends_with("-10") { 1.0 } else { -1.0 };
        for (join, limit, reaches) in [
            (Join::Miter, 4.0, true),
            (Join::Miter, 1.5, true),
            (Join::Miter, 1.0, false),
            (Join::Bevel, 4.0, false),
            (Join::Round, 4.0, false),
        ] {
            let style = Stroke::new(2.0)
                .with_join(join)
                .with_miter_limit(limit)
                .with_caps(Cap::Butt);
            let stroked = outline(&path, &style, tolerance);
            let inside = Point::new(10.0 + 0.99, corner_y * 0.99);
            assert_eq!(
                winding(&stroked, inside) != 0,
                reaches,
                "{join:?} {limit} on {turn}"
            );
            let round = Point::new(10.0 + 0.7, corner_y * 0.7);
            assert_eq!(
                winding(&stroked, round) != 0,
                join != Join::Bevel && !(join == Join::Miter && limit < 1.4),
                "{join:?} {limit} on {turn}"
            );
        }
    }
    // A turn back: no miter, whatever the limit.
    let back = outline(
        drawn("M0 0 L10 0 L0 0"),
        &Stroke::new(2.0)
            .with_join(Join::Miter)
            .with_miter_limit(1e30),
        tolerance,
    );
    assert!(back.bounding_box().x1 <= 10.0 + 1e-9);
    // A turn of a millionth of a radian is no corner to join.
    let slight = outline(
        drawn("M0 0 L10 0 L20 0.00001"),
        &Stroke::new(2.0).with_join(Join::Round).with_caps(Cap::Butt),
        tolerance,
    );
    assert_eq!(slight.elements().len(), 7);
}

/// Verifies: REQ-GEOMETRY-5. Technique: decision table (each cap at each end of an open line). Oracle: specification (ISO 32000-2 8.4.3.3: a butt cap reaches nothing past the end, a square one half the width, a round one the half width's circle).
#[test]
fn each_cap_meets_its_specification() {
    let path = drawn("M0 0 L10 0");
    for (start_cap, end_cap, x0, x1) in [
        (Cap::Butt, Cap::Butt, 0.0, 10.0),
        (Cap::Square, Cap::Butt, -1.0, 10.0),
        (Cap::Butt, Cap::Square, 0.0, 11.0),
        (Cap::Round, Cap::Round, -1.0, 11.0),
    ] {
        let style = Stroke::new(2.0)
            .with_start_cap(start_cap)
            .with_end_cap(end_cap);
        let stroked = outline(&path, &style, 1e-3);
        assert_rect_approx(stroked.bounding_box(), Rect::new(x0, -1.0, x1, 1.0));
    }
    let round = outline(&path, &Stroke::new(2.0).with_caps(Cap::Round), 1e-3);
    assert_eq!(winding(&round, Point::new(-0.7, 0.7)).abs(), 1);
    let square = outline(&path, &Stroke::new(2.0).with_caps(Cap::Square), 1e-3);
    assert_eq!(winding(&square, Point::new(-0.9, 0.9)).abs(), 1);
    assert_eq!(winding(&round, Point::new(-0.9, 0.9)), 0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-GEOMETRY-5. Technique: property (axis-aligned rectangles of drawn sides and both turnings, stroked with miter joins narrower than their sides). Oracle: specification (the frame is covered: a point of it wound, the inner rectangle and the outside not; and the outline's signed area is the outer rectangle's less the inner's plus the four inner loops of `(pen / 2)^2` the inner joins make through the path's corners, each wound twice).
    #[test]
    fn a_stroked_rectangle_covers_the_frame(
        x in within(-100.0..100.0_f64),
        y in within(-100.0..100.0_f64),
        width in within(1.0..50.0_f64),
        height in within(1.0..50.0_f64),
        share in within(0.01..0.99_f64),
        clockwise in any::<bool>(),
    ) {
        let pen = share * width.min(height);
        let corners = [(x, y), (x + width, y), (x + width, y + height), (x, y + height)];
        let mut path = BezPath::new();
        path.move_to(corners[0]);
        let order: [usize; 3] = if clockwise { [3, 2, 1] } else { [1, 2, 3] };
        for i in order {
            path.line_to(corners[i]);
        }
        path.close_path();
        let style = Stroke::new(pen).with_join(Join::Miter).with_caps(Cap::Butt);
        let tolerance = 1e-3;
        let stroked = outline(&path, &style, tolerance);
        let half = pen / 2.0;
        for (inside, point) in [
            (true, Point::new(x + width / 2.0, y - half * 0.9)),
            (true, Point::new(x + width + half * 0.9, y + height / 2.0)),
            (true, Point::new(x - half * 0.9, y - half * 0.9)),
            (true, Point::new(x + width / 2.0, y + height - half * 0.9)),
            (false, Point::new(x + width / 2.0, y + height / 2.0)),
            (false, Point::new(x - half * 1.1, y + height / 2.0)),
            (false, Point::new(x + width + half * 1.1, y + height + half * 1.1)),
        ] {
            prop_assert_eq!(winding(&stroked, point) != 0, inside, "{:?}", point);
        }
        let outer = (width + pen) * (height + pen);
        let inner = (width - pen) * (height - pen);
        let error = (stroked.area().abs() - (outer - inner + pen * pen)).abs();
        prop_assert!(
            error <= tolerance * 2.0 * (width + height + 2.0 * pen),
            "area {} against {}",
            stroked.area(),
            outer - inner + pen * pen
        );
    }

    /// Verifies: REQ-GEOMETRY-6. Technique: metamorphic (whole-number arrays of two to six entries, phases at a whole number of dash-and-gap pairs, and a period on). Oracle: relation (the phase of the first pairs' sum cuts as the array turned by those pairs from nought; a phase a period on cuts the same pieces).
    #[test]
    fn the_dash_phase_turns_the_pattern(
        entries in proptest::collection::vec(1_u8..8, 1..4),
        gaps in proptest::collection::vec(1_u8..8, 3),
        pairs in 0_usize..3,
        corner in 1_u8..40,
    ) {
        let dashes: Vec<f64> = entries
            .iter()
            .zip(gaps.iter())
            .flat_map(|(&on, &off)| [f64::from(on), f64::from(off)])
            .collect();
        let pairs = pairs % (dashes.len() / 2);
        let phase: f64 = dashes[..2 * pairs].iter().sum();
        let mut turned = dashes[2 * pairs..].to_vec();
        turned.extend_from_slice(&dashes[..2 * pairs]);
        let path = drawn(&format!("M0 0 L{corner} 0 L{corner} 30 L-5 30"));
        let from_phase = pieces(&path, phase, &dashes);
        let from_turned = pieces(&path, 0.0, &turned);
        prop_assert_eq!(from_phase.len(), from_turned.len());
        for (a, b) in from_phase.iter().zip(&from_turned) {
            let (a, b) = (points_of(a).last().copied(), points_of(b).last().copied());
            prop_assert!(
                match (a, b) {
                    (Some(a), Some(b)) => apart(a, b) <= 1e-9,
                    (a, b) => a == b,
                },
                "{:?} against {:?}", a, b
            );
        }
        let period: f64 = dashes.iter().sum();
        prop_assert_eq!(pieces(&path, phase + period, &dashes), from_phase);
    }
}

/// Verifies: REQ-GEOMETRY-5. Technique: worked example (a corner of two lines, stroked with round joins and caps at a coarse and a fine tolerance). Oracle: specification (REQ-GEOMETRY-5's exception: round joins and caps drawn within a thousandth of the half width, whatever the caller's tolerance).
#[test]
fn round_joins_and_caps_keep_a_thousandth_of_the_half_width_whatever_the_tolerance() {
    let corner = || {
        let mut path = BezPath::new();
        path.move_to((0.0, 0.0));
        path.line_to((10.0, 0.0));
        path.line_to((10.0, 10.0));
        path
    };
    let pen = Stroke::new(20.0);
    let coarse = outline(corner(), &pen, 0.5);
    assert_eq!(
        coarse,
        outline(corner(), &pen, 1e-6),
        "the outline of lines and round joins and caps is the same at any tolerance"
    );
    let half = 10.0;
    let centres = [
        Point::new(0.0, 0.0),
        Point::new(10.0, 0.0),
        Point::new(10.0, 10.0),
    ];
    let mut from = Point::ORIGIN;
    let mut arcs = 0;
    for &element in coarse.elements() {
        if matches!(element, PathEl::CurveTo(..)) {
            arcs += 1;
            for step in 0..=64 {
                let p = point_at(from, element, f64::from(step) / 64.0);
                let off = centres
                    .iter()
                    .map(|&centre| (apart(p, centre) - half).abs())
                    .fold(f64::INFINITY, f64::min);
                assert!(
                    off <= 1e-3 * half,
                    "{p:?} lies {off} off its circle, more than a thousandth of the half width"
                );
            }
        }
        from = match element {
            PathEl::MoveTo(p)
            | PathEl::LineTo(p)
            | PathEl::QuadTo(_, p)
            | PathEl::CurveTo(_, _, p) => p,
            PathEl::ClosePath => from,
        };
    }
    assert!(
        arcs >= 3,
        "a join and two caps drawn as arcs, {arcs} curves"
    );
}
