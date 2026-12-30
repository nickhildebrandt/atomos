// SPDX-License-Identifier: Apache-2.0

//! The examples of SVG 2's chapter on paths (section 9.3) and of SVG 1.1's
//! text on its grammar, read and converted as the specification draws
//! them: each point where the text puts it, each smooth curve's reflected
//! control point, each arc on its circle.

use atomos_budget::{Budget, Limits};
use atomos_geometry::{PathEl, Point};
use atomos_svg::read;

/// The elements `text` converts into within `tolerance`.
fn drawn(text: &str, tolerance: f64) -> Vec<PathEl> {
    let unbounded = Budget::new(Limits::UNLIMITED);
    let data = read(text, &unbounded)
        .unwrap_or_else(|error| panic!("{text:?} is refused: {}", atomos_error::said(&error)));
    let (path, _held) = data
        .converted(tolerance, &unbounded)
        .unwrap_or_else(|error| {
            panic!("{text:?} is unconvertible: {}", atomos_error::said(&error))
        });
    path.elements().to_vec()
}

/// A point.
fn point(x: f64, y: f64) -> Point {
    Point::new(x, y)
}

/// The end of each element of `elements`, a closepath's none.
fn ends(elements: &[PathEl]) -> Vec<Option<Point>> {
    elements
        .iter()
        .map(|element| match *element {
            PathEl::MoveTo(to)
            | PathEl::LineTo(to)
            | PathEl::QuadTo(_, to)
            | PathEl::CurveTo(_, _, to) => Some(to),
            PathEl::ClosePath => None,
        })
        .collect()
}

/// How far each point of the cubic curves of `elements` from index
/// `first` on lies from the circle about `centre` of `radius`, at the
/// most, each curve from the end of the element before.
fn farthest_off_circle(elements: &[PathEl], first: usize, centre: Point, radius: f64) -> f64 {
    let mut farthest: f64 = 0.0;
    for (place, element) in elements.iter().enumerate().skip(first) {
        let PathEl::CurveTo(one, two, to) = *element else {
            panic!("{element:?} is no cubic curve")
        };
        let Some(Some(from)) = ends(&elements[place - 1..place]).first().copied() else {
            panic!("the curve follows a point")
        };
        for step in 0..=16 {
            let t = f64::from(step) / 16.0;
            let rest = 1.0 - t;
            let weights = [
                rest * rest * rest,
                3.0 * rest * rest * t,
                3.0 * rest * t * t,
                t * t * t,
            ];
            let corners = [from, one, two, to];
            let x: f64 = weights
                .iter()
                .zip(corners)
                .map(|(weight, corner)| weight * corner.x)
                .sum();
            let y: f64 = weights
                .iter()
                .zip(corners)
                .map(|(weight, corner)| weight * corner.y)
                .sum();
            farthest = farthest.max(((x - centre.x).hypot(y - centre.y) - radius).abs());
        }
    }
    farthest
}

/// Verifies: REQ-SVG-1, REQ-SVG-4. Technique: partition. Oracle: specification (SVG 2 section 9.3.1's triangle, "M 100 100 L 300 100 L 200 300 z").
#[test]
fn the_triangle_of_the_specification_is_three_lines_closed() {
    assert_eq!(
        drawn("M 100 100 L 300 100 L 200 300 z", 0.1),
        [
            PathEl::MoveTo(point(100.0, 100.0)),
            PathEl::LineTo(point(300.0, 100.0)),
            PathEl::LineTo(point(200.0, 300.0)),
            PathEl::ClosePath,
        ]
    );
}

/// Verifies: REQ-SVG-1. Technique: partition. Oracle: specification (SVG 1.1 section 8.3.1 and SVG 2 section 9.3.9: superfluous whitespace and separators may be left out -- "M 100 100 L 200 200" as "M100 100L200 200"; "M 100-200" is 100 and -200; "M 0.6.5" is 0.6 and .5).
#[test]
fn the_compact_forms_of_the_specification_read_alike() {
    assert_eq!(
        drawn("M100 100L200 200", 0.1),
        drawn("M 100 100 L 200 200", 0.1)
    );
    assert_eq!(
        drawn("M 100-200", 0.1),
        [PathEl::MoveTo(point(100.0, -200.0))]
    );
    assert_eq!(drawn("M 0.6.5", 0.1), [PathEl::MoveTo(point(0.6, 0.5))]);
}

/// Verifies: REQ-SVG-4. Technique: partition. Oracle: specification (SVG 2 section 9.3.6's example cubic01: the smooth curveto's first control point the reflection of (250,100) about (250,200), which the figure marks at (250,300)).
#[test]
fn the_smooth_curve_of_the_specification_reflects_its_control_point() {
    assert_eq!(
        drawn("M100,200 C100,100 250,100 250,200 S400,300 400,200", 0.1),
        [
            PathEl::MoveTo(point(100.0, 200.0)),
            PathEl::CurveTo(
                point(100.0, 100.0),
                point(250.0, 100.0),
                point(250.0, 200.0)
            ),
            PathEl::CurveTo(
                point(250.0, 300.0),
                point(400.0, 300.0),
                point(400.0, 200.0)
            ),
        ]
    );
}

/// Verifies: REQ-SVG-4. Technique: partition. Oracle: specification (SVG 2 section 9.3.7's example quad01: the smooth quadratic curveto's control point the reflection of (400,50) about (600,300), which the figure marks at (800,550)).
#[test]
fn the_smooth_quadratic_curve_of_the_specification_reflects_its_control_point() {
    assert_eq!(
        drawn("M200,300 Q400,50 600,300 T1000,300", 0.1),
        [
            PathEl::MoveTo(point(200.0, 300.0)),
            PathEl::QuadTo(point(400.0, 50.0), point(600.0, 300.0)),
            PathEl::QuadTo(point(800.0, 550.0), point(1000.0, 300.0)),
        ]
    );
}

/// Verifies: REQ-SVG-4. Technique: partition. Oracle: specification (SVG 2 section 9.3.8's example arcs01: the red pie's three quarters of the circle of 150 about (300,200), the yellow pie's quarter of the circle about (275,175), each closed back to its centre).
#[test]
fn the_pies_of_the_specification_are_arcs_of_their_circles() {
    let tolerance = 0.01;
    for (text, centre) in [
        (
            "M300,200 h-150 a150,150 0 1,0 150,-150 z",
            point(300.0, 200.0),
        ),
        (
            "M275,175 v-150 a150,150 0 0,0 -150,150 z",
            point(275.0, 175.0),
        ),
    ] {
        let elements = drawn(text, tolerance);
        assert_eq!(elements[0], PathEl::MoveTo(centre), "{text}");
        assert_eq!(elements.last(), Some(&PathEl::ClosePath), "{text}");
        let curves = &elements[..elements.len() - 1];
        let off = farthest_off_circle(curves, 2, centre, 150.0);
        assert!(off <= tolerance, "{text}: {off} off its circle");
    }
    // The red pie's arc is the large one, round the circle's far side,
    // which the small one, left of x = 300, never nears.
    let red = drawn("M300,200 h-150 a150,150 0 1,0 150,-150 z", tolerance);
    let farthest_right = red
        .iter()
        .filter_map(|element| match *element {
            PathEl::CurveTo(one, two, to) => Some(one.x.max(two.x).max(to.x)),
            _ => None,
        })
        .fold(f64::NEG_INFINITY, f64::max);
    assert!(farthest_right > 440.0, "{red:?}");
}

/// Verifies: REQ-SVG-4. Technique: partition. Oracle: specification (SVG 2 section 9.3.8's example arcs02's zigzag: each lineto and arc ends where the text puts it; the first arc's radius of 25, too small for its chord, scaled up to half the chord about its midpoint, F.6.6).
#[test]
fn the_zigzag_of_the_specification_ends_each_step_where_it_is_written() {
    let tolerance = 0.01;
    let elements = drawn(
        "M600,350 l 50,-25 a25,25 -30 0,1 50,-25 l 50,-25 a25,50 -30 0,1 50,-25 l 50,-25 \
         a25,75 -30 0,1 50,-25 l 50,-25 a25,100 -30 0,1 50,-25 l 50,-25",
        tolerance,
    );
    let steps: Vec<Point> = (0..=9)
        .map(|step| {
            point(
                600.0 + 50.0 * f64::from(step),
                350.0 - 25.0 * f64::from(step),
            )
        })
        .collect();
    let ends = ends(&elements);
    for step in &steps {
        assert!(
            ends.contains(&Some(*step)),
            "{step:?} ends an element: {ends:?}"
        );
    }
    let first_arc_end = ends
        .iter()
        .position(|end| *end == Some(steps[2]))
        .expect("the first arc ends at its endpoint");
    let half_chord = 50.0_f64.hypot(25.0) / 2.0;
    let off = farthest_off_circle(
        &elements[..=first_arc_end],
        2,
        point(675.0, 312.5),
        half_chord,
    );
    assert!(
        off <= tolerance,
        "the first arc is {off} off its scaled circle"
    );
}

/// Verifies: REQ-SVG-1. Technique: partition. Oracle: specification (SVG 2 section 9.5.4: a path is drawn up to the command that holds its first error; the commands before it are handed over).
#[test]
fn a_path_is_drawn_up_to_its_first_error() {
    let unbounded = Budget::new(Limits::UNLIMITED);
    let Err(atomos_svg::Error::Malformed { malformed, before }) =
        read("M 10,10 L 20,20 L 30,30 L 40", &unbounded)
    else {
        panic!("the last lineto lacks its second number")
    };
    assert_eq!(
        malformed.to_string(),
        "path data: a number is expected at byte 28"
    );
    let (path, _held) = before.converted(0.1, &unbounded).expect("converted");
    assert_eq!(
        path.elements(),
        [
            PathEl::MoveTo(point(10.0, 10.0)),
            PathEl::LineTo(point(20.0, 20.0)),
            PathEl::LineTo(point(30.0, 30.0)),
        ]
    );
}
