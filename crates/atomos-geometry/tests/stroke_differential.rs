// SPDX-License-Identifier: Apache-2.0

//! The stroke and the dash held to kurbo 0.13.2 as published, on a fixed
//! set of inputs (REQ-GEOMETRY-5, REQ-GEOMETRY-6): random lines,
//! quadratics and cubics, open and closed, with every join and cap, miter
//! limits from 1 to 1e30, dash arrays and phases, at three tolerances.
//! The inputs and kurbo's outlines and pieces for them are frozen as
//! goldens (`tests/golden/stroke/`), drawn and blessed once from kurbo
//! itself while it was a development dependency, so that the comparison
//! stands after kurbo has left the workspace (decision 0423) and after the
//! stream they were drawn from left for the workspace's one generator
//! (CONTRIBUTING.md §5d rule 28).

use std::fmt::Write as _;

use atomos_budget::{Budget, Limits};
use atomos_geometry::{BezPath, Bound, Cap, Join, PathEl, Point, Stroke, dash, stroke};

/// The inputs: how many.
const CASES: usize = 240;

/// One input: the path, the pen and the tolerance.
struct Case {
    /// The path's elements.
    path: Vec<PathEl>,
    /// The pen.
    style: Stroke,
    /// The tolerance.
    tolerance: f64,
}

/// The frozen inputs, without the comments at their head: a case a
/// `case` line, its path's elements as [`written`] writes them, its pen
/// (`pen`: the width, the join, the caps at the start and at the end and
/// the miter limit), a dashed case's phase and entries (`dash`), and its
/// tolerance.
fn frozen_inputs() -> String {
    let text =
        std::fs::read_to_string(golden("inputs.txt")).expect("the inputs, frozen beside the test");
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .fold(String::new(), |mut body, line| {
            body.push_str(line);
            body.push('\n');
            body
        })
}

/// The `f64` a frozen input writes exactly.
fn number(word: &str) -> f64 {
    word.parse().expect("a number of the frozen inputs")
}

/// The point a frozen input writes.
fn at(x: &str, y: &str) -> Point {
    Point::new(number(x), number(y))
}

/// The join named as [`inputs_written`] names it.
fn join(name: &str) -> Join {
    match name {
        "Bevel" => Join::Bevel,
        "Miter" => Join::Miter,
        "Round" => Join::Round,
        _ => panic!("no join of the frozen inputs: {name}"),
    }
}

/// The cap named as [`inputs_written`] names it.
fn cap(name: &str) -> Cap {
    match name {
        "Butt" => Cap::Butt,
        "Square" => Cap::Square,
        "Round" => Cap::Round,
        _ => panic!("no cap of the frozen inputs: {name}"),
    }
}

/// Every input of the frozen set, in order.
fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut path = Vec::new();
    let mut style = None;
    for line in frozen_inputs().lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["case", _] => path.clear(),
            ["M", x, y] => path.push(PathEl::MoveTo(at(x, y))),
            ["L", x, y] => path.push(PathEl::LineTo(at(x, y))),
            ["Q", x1, y1, x, y] => path.push(PathEl::QuadTo(at(x1, y1), at(x, y))),
            ["C", x1, y1, x2, y2, x, y] => {
                path.push(PathEl::CurveTo(at(x1, y1), at(x2, y2), at(x, y)));
            }
            ["Z"] => path.push(PathEl::ClosePath),
            ["pen", width, joined, start, end, miter] => {
                style = Some(
                    Stroke::new(number(width))
                        .with_join(join(joined))
                        .with_start_cap(cap(start))
                        .with_end_cap(cap(end))
                        .with_miter_limit(number(miter)),
                );
            }
            ["dash", phase, entries @ ..] => {
                let entries = entries.iter().copied().map(number).collect::<Vec<_>>();
                style = style.map(|pen: Stroke| pen.with_dashes(number(phase), entries));
            }
            ["tolerance", tolerance] => cases.push(Case {
                path: std::mem::take(&mut path),
                style: style.take().expect("a pen before the tolerance"),
                tolerance: number(tolerance),
            }),
            _ => panic!("no line of the frozen inputs: {line}"),
        }
    }
    cases
}

/// `cases` written as the frozen inputs write them.
fn inputs_written(cases: &[Case]) -> String {
    let mut text = String::new();
    for (i, case) in cases.iter().enumerate() {
        writeln!(text, "case {i}").expect("a String takes any text");
        text.push_str(&written(&case.path));
        let pen = &case.style;
        writeln!(
            text,
            "pen {:?} {:?} {:?} {:?} {:?}",
            pen.width, pen.join, pen.start_cap, pen.end_cap, pen.miter_limit
        )
        .expect("a String takes any text");
        if !pen.dash_pattern.is_empty() {
            write!(text, "dash {:?}", pen.dash_offset).expect("a String takes any text");
            for entry in &pen.dash_pattern {
                write!(text, " {entry:?}").expect("a String takes any text");
            }
            text.push('\n');
        }
        writeln!(text, "tolerance {:?}", case.tolerance).expect("a String takes any text");
    }
    text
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

/// What atomos makes of every input of `cases`: each outline, and each
/// dashed input's pieces, written case by case.
fn atomos_figures(cases: &[Case]) -> (String, String) {
    let bound = Bound::new(Bound::CEILING).expect("the ceiling is a bound");
    let budget = Budget::new(Limits::UNLIMITED);
    let mut outlines = String::new();
    let mut pieces = String::new();
    for (i, case) in cases.iter().enumerate() {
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

/// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-6. Technique: differential (240 frozen inputs against kurbo 0.13.2's outlines and pieces, frozen). Oracle: approved (kurbo's figures as its published crate made them, element by element and bit for bit).
#[test]
fn strokes_and_dashes_are_kurbo_s() {
    let cases = cases();
    assert_eq!(cases.len(), CASES);
    assert!(
        inputs_written(&cases) == frozen_inputs(),
        "the frozen inputs are read as they are written, every number exactly"
    );
    let (outlines, pieces) = atomos_figures(&cases);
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
