// SPDX-License-Identifier: Apache-2.0

//! The stroke and the dash held to kurbo 0.13.2 as published, on a fixed
//! set of seeded inputs (REQ-GEOMETRY-5, REQ-GEOMETRY-6): random lines,
//! quadratics and cubics, open and closed, with every join and cap, miter
//! limits from 1 to 1e30, dash arrays and phases, at three tolerances.
//! kurbo's outlines and pieces for those inputs are frozen as goldens
//! (`tests/golden/stroke/`), blessed once from kurbo itself while it was a
//! development dependency, so that the comparison stands after kurbo has
//! left the workspace (decision 0423).

use std::fmt::Write as _;

use atomos_budget::{Budget, Limits};
use atomos_geometry::{BezPath, Bound, Cap, Join, PathEl, Point, Stroke, dash, stroke};

/// The inputs: how many.
const CASES: u32 = 240;

/// A small random number generator of its own, so that the inputs are the
/// same on every run.
struct Seeded(u64);

impl Seeded {
    /// A value in `[0, 1)`.
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        let top = u32::try_from(self.0 >> 40).expect("24 bits");
        f64::from(top) / f64::from(1_u32 << 24)
    }

    /// A whole number below `n`.
    fn below(&mut self, n: u32) -> u32 {
        let top = u32::try_from(self.0 >> 40).expect("24 bits");
        self.unit();
        top % n
    }

    /// A point of the square of 100, on a grid of 1/64 so that it is
    /// written exactly.
    fn point(&mut self) -> Point {
        let grid = |unit: f64| (unit * 6400.0).floor() / 64.0;
        Point::new(grid(self.unit()), grid(self.unit()))
    }
}

/// One input: the path, the pen and the tolerance.
struct Case {
    /// The path's elements.
    path: Vec<PathEl>,
    /// The pen.
    style: Stroke,
    /// The tolerance.
    tolerance: f64,
}

/// The `i`th input of the seeded set.
fn case(i: u32, seeded: &mut Seeded) -> Case {
    let mut path = Vec::new();
    for subpath in 0..=seeded.below(2) {
        let mut last = seeded.point();
        path.push(PathEl::MoveTo(last));
        for _ in 0..=seeded.below(4) {
            // Now and then a segment of no length, or one back on itself.
            let end = match seeded.below(8) {
                0 => last,
                _ => seeded.point(),
            };
            path.push(match seeded.below(3) {
                0 => PathEl::LineTo(end),
                1 => PathEl::QuadTo(seeded.point(), end),
                _ => PathEl::CurveTo(seeded.point(), seeded.point(), end),
            });
            last = end;
        }
        if seeded.below(5) < 2 || subpath == 1 && i % 7 == 0 {
            path.push(PathEl::ClosePath);
        }
    }
    let joins = [Join::Bevel, Join::Miter, Join::Round];
    let caps = [Cap::Butt, Cap::Square, Cap::Round];
    let index = |n: u32| usize::try_from(n).expect("small");
    let mut style = Stroke::new([0.5, 2.0, 8.0, 30.0][index(seeded.below(4))])
        .with_join(joins[index(i % 3)])
        .with_start_cap(caps[index(i / 3 % 3)])
        .with_end_cap(caps[index(i / 9 % 3)])
        .with_miter_limit([1.0, 1.5, 4.0, 10.0, 1e30][index(seeded.below(5))]);
    if i % 2 == 1 {
        let count = 1 + seeded.below(4);
        let entries: Vec<f64> = (0..count)
            .map(|_| f64::from(seeded.below(80)) / 4.0)
            .map(|entry| if entry == 0.0 { 0.0 } else { entry + 0.25 })
            .collect();
        let entries = if entries.iter().all(|entry| *entry == 0.0) {
            vec![3.0, 1.0]
        } else {
            entries
        };
        let phase = f64::from(seeded.below(240)) / 4.0 - 30.0;
        style = style.with_dashes(phase, entries);
    }
    let tolerance = [0.25, 0.05, 0.01][index(seeded.below(3))];
    Case {
        path,
        style,
        tolerance,
    }
}

/// Every input of the set, in order.
fn cases() -> Vec<Case> {
    let mut seeded = Seeded(0x9e37_79b9_7f4a_7c15);
    (0..CASES).map(|i| case(i, &mut seeded)).collect()
}

/// A path written a line an element, each number as Rust writes the
/// `f64` it is, exactly.
fn written(elements: &[PathEl]) -> String {
    let mut text = String::new();
    for element in elements {
        let line = match element {
            PathEl::MoveTo(p) => writeln!(text, "M {:?} {:?}", p.x, p.y),
            PathEl::LineTo(p) => writeln!(text, "L {:?} {:?}", p.x, p.y),
            PathEl::QuadTo(p1, p2) => {
                writeln!(text, "Q {:?} {:?} {:?} {:?}", p1.x, p1.y, p2.x, p2.y)
            }
            PathEl::CurveTo(p1, p2, p3) => writeln!(
                text,
                "C {:?} {:?} {:?} {:?} {:?} {:?}",
                p1.x, p1.y, p2.x, p2.y, p3.x, p3.y
            ),
            PathEl::ClosePath => writeln!(text, "Z"),
        };
        line.expect("a String takes any text");
    }
    text
}

/// The golden file `name` of this test.
fn golden(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/stroke")
        .join(name)
}

/// What atomos makes of every input: each outline, and each dashed input's
/// pieces, written case by case.
fn atomos_figures() -> (String, String) {
    let bound = Bound::new(Bound::CEILING).expect("the ceiling is a bound");
    let budget = Budget::new(Limits::UNLIMITED);
    let mut outlines = String::new();
    let mut pieces = String::new();
    for (i, case) in cases().iter().enumerate() {
        let outline = stroke(
            case.path.iter().copied(),
            &case.style,
            case.tolerance,
            bound,
            &budget,
        )
        .expect("a stroke of the set");
        writeln!(outlines, "case {i}").expect("a String takes any text");
        outlines.push_str(&written(outline.elements()));
        if !case.style.dash_pattern.is_empty() {
            let cut: BezPath = dash(
                case.path.iter().copied(),
                case.style.dash_offset,
                &case.style.dash_pattern,
                bound,
                &budget,
            )
            .expect("a dash of the set");
            writeln!(pieces, "case {i}").expect("a String takes any text");
            pieces.push_str(&written(cut.elements()));
        }
    }
    (outlines, pieces)
}

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-6. Technique: differential (240 seeded inputs against kurbo 0.13.2's outlines and pieces, frozen). Oracle: approved (kurbo's figures as its published crate made them, element by element and bit for bit).
#[test]
fn strokes_and_dashes_are_kurbo_s() {
    let (outlines, pieces) = atomos_figures();
    kurbo_s("kurbo-outlines.txt", &outlines);
    kurbo_s("kurbo-pieces.txt", &pieces);
}

/// `made` held to kurbo's figures in the golden `name`: compared, never
/// blessed, whatever the run asks -- kurbo is no longer a dependency to
/// make them again, so a golden written anew would hold the stroker to
/// itself.
#[track_caller]
fn kurbo_s(name: &str, made: &str) {
    let path = golden(name);
    let frozen = std::fs::read_to_string(&path).expect("kurbo's figures, frozen beside the test");
    let first = frozen
        .lines()
        .zip(made.lines())
        .position(|(kurbo_s, atomos_s)| kurbo_s != atomos_s);
    assert!(
        frozen == made,
        "{}: the stroker no longer makes kurbo 0.13.2's figures, which are compared and never \
         blessed; the first line apart, counted from nought: {first:?}",
        path.display()
    );
}
