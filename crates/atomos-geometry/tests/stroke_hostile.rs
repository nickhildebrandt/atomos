// SPDX-License-Identifier: Apache-2.0

//! What a hostile path meets (REQ-GEOMETRY-7, REQ-GEOMETRY-8): a dash of
//! a millionth over a path of a million, a miter limit of 1e30, a path of
//! ten million elements, and widths, points and dash entries that are not
//! finite -- each refused at its bound or at once, or stroked, never a
//! panic, a hang or an allocation without bound. The times in the tests'
//! comments were measured on a build VM of 64 x86-64 cores in the debug
//! build, each test run alone three times, with its largest resident set;
//! they are measurements, not verdicts (CONTRIBUTING §5d rule 45).

use atomos_budget::{Budget, Limits};
use atomos_geometry::{
    BezPath, Bound, Cap, Join, PathEl, Point, Quantity, Refusal, Shape as _, Stroke, dash, stroke,
};

/// The highest bound a caller may set.
fn highest() -> Bound {
    Bound::new(Bound::CEILING).expect("the ceiling is a bound")
}

/// A budget of no limit and no request.
fn free() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// A line a million long.
fn million() -> BezPath {
    let mut line = BezPath::new();
    line.move_to((0.0, 0.0));
    line.line_to((1e6, 0.0));
    line
}

/// `count` elements of a zigzag, made as they are read: a move, then lines
/// a unit apart turning a right angle each.
fn zigzag(count: usize) -> impl Iterator<Item = PathEl> {
    (0..count).map(|i| {
        let x = f64::from(u32::try_from(i / 2).expect("ten million fits"));
        let corner = Point::new(x, if i % 2 == 0 { 0.0 } else { 1.0 });
        if i == 0 {
            PathEl::MoveTo(corner)
        } else {
            PathEl::LineTo(corner)
        }
    })
}

/// Verifies: REQ-GEOMETRY-7, REQ-GEOMETRY-8. Technique: boundary (a dash array of period 1e-6 over a line 1e6 long: 1e12 pieces asked, at the highest bound). Oracle: specification (the dash refused at its bound of 2^22 path elements, and the stroke at its own, whose outline grows faster than its dash). Measured: both refused in 1.4 to 1.6 s, at most 232 MB resident (the 2^22 path elements held at the bound).
#[test]
fn a_dash_of_a_millionth_over_a_million_is_refused_at_its_bound() {
    let dashes = [5e-7, 5e-7];
    assert_eq!(
        dash(million(), 0.0, &dashes, highest(), &free()),
        Err(Refusal::DashBound(Bound::CEILING))
    );
    let style = Stroke::new(1e-7)
        .with_caps(Cap::Butt)
        .with_dashes(0.0, dashes);
    assert_eq!(
        stroke(million(), &style, 1e-3, highest(), &free()),
        Err(Refusal::StrokeBound(Bound::CEILING))
    );
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-8. Technique: boundary (a miter limit of 1e30 on a path that turns back twice, leaving 2e-6 radians between its segments). Oracle: specification (a finite outline whose miter reaches as far as ISO 32000-2 8.4.3.5's ratio `1 / sin(phi / 2)` of the width says: about 1e6 past the corner). Measured: under 0.01 s, 3 MB resident.
#[test]
fn a_miter_limit_of_1e30_strokes_finite() {
    let mut path = BezPath::new();
    path.move_to((0.0, 0.0));
    path.line_to((100.0, 0.0));
    // Turns leaving an angle of 2e-6 radians between the segments.
    let phi: f64 = 2e-6;
    path.line_to((100.0 - 100.0 * phi.cos(), 100.0 * phi.sin()));
    // And back.
    path.line_to((100.0, 0.0));
    let style = Stroke::new(2.0)
        .with_join(Join::Miter)
        .with_miter_limit(1e30)
        .with_caps(Cap::Butt);
    let outline = stroke(&path, &style, 1e-3, highest(), &free()).expect("stroked");
    let corners = outline
        .elements()
        .iter()
        .filter_map(|element| match *element {
            PathEl::MoveTo(p) | PathEl::LineTo(p) => Some(p),
            _ => None,
        });
    assert!(corners.clone().all(|p| p.x.is_finite() && p.y.is_finite()));
    assert_eq!(
        corners.count(),
        outline.elements().len() - 1,
        "lines only, and a close"
    );
    // The miter reaches its length, the ratio times the width, along the
    // bisector from the corner: about 1e6 past it.
    let reach = 1.0 / (phi / 2.0).sin();
    let right = outline.bounding_box().x1;
    assert!(
        (right - (100.0 + reach)).abs() < 1e-3 * reach,
        "reaches {right}, the ratio says {}",
        100.0 + reach
    );
}

/// Verifies: REQ-GEOMETRY-7, REQ-GEOMETRY-8. Technique: boundary (a path of ten million elements, taken as an iterator and made as read: a zigzag, and moves alone). Oracle: specification (the zigzag refused at the highest bound before a fifth of it is read; the moves, which stroke to nothing, stroked to an empty outline). Measured: both in 1.2 to 1.3 s, at most 232 MB resident (the zigzag's outline at its bound).
#[test]
fn a_path_of_ten_million_elements_ends() {
    let style = Stroke::new(0.5).with_join(Join::Bevel);
    let mut read = 0;
    let counted = zigzag(10_000_000).inspect(|_| read += 1);
    assert_eq!(
        stroke(counted, &style, 0.01, highest(), &free()),
        Err(Refusal::StrokeBound(Bound::CEILING))
    );
    assert!(read < 2_000_000, "{read} read");
    let moves = (0..10_000_000).map(|i| PathEl::MoveTo(Point::new(f64::from(i), 0.0)));
    let outline = stroke(moves, &style, 0.01, highest(), &free()).expect("stroked");
    assert_eq!(outline.elements(), []);
}

/// Verifies: REQ-GEOMETRY-7, REQ-GEOMETRY-8. Technique: partition (NaN and infinite widths, points -- the first and the hundred-thousandth element of a path of a million -- and dash entries and phases). Oracle: specification (each refused by what it names: the pen before any element is read, a point as it is read). Measured: 0.19 s, 48 MB resident.
#[test]
fn widths_points_and_dash_entries_not_finite_are_refused() {
    for width in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut read = 0;
        let counted = zigzag(1_000_000).inspect(|_| read += 1);
        assert_eq!(
            stroke(counted, &Stroke::new(width), 0.01, highest(), &free()),
            Err(Refusal::NotFinite(Quantity::Width))
        );
        assert_eq!(read, 0);
    }
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        for at in [0, 99_999] {
            let path = zigzag(1_000_000).enumerate().map(|(i, element)| {
                if i == at {
                    PathEl::LineTo(Point::new(bad, 0.0))
                } else {
                    element
                }
            });
            assert_eq!(
                stroke(path, &Stroke::new(0.5), 0.01, highest(), &free()),
                Err(Refusal::NotFinite(Quantity::Point)),
                "{bad} at {at}"
            );
        }
        let dashed = Stroke::new(0.5).with_dashes(0.0, [1.0, bad]);
        assert_eq!(
            stroke(million(), &dashed, 0.01, highest(), &free()),
            Err(Refusal::NotFinite(Quantity::DashEntry))
        );
        assert_eq!(
            dash(million(), 0.0, &[bad, 1.0], highest(), &free()),
            Err(Refusal::NotFinite(Quantity::DashEntry))
        );
        assert_eq!(
            dash(million(), bad, &[1.0, 1.0], highest(), &free()),
            Err(Refusal::NotFinite(Quantity::DashPhase))
        );
    }
}
