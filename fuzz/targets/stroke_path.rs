// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-GEOMETRY-7, REQ-GEOMETRY-8.
//!
//! A path stroked and dashed as `atomos-geometry` strokes and dashes it
//! (decision 0423): the input read as a pen -- a width, a join, a cap at
//! each end, a miter limit, a dash array and phase, a tolerance, each now
//! and then nought, negative, vast, tiny or not finite -- and a path of
//! moves, lines, quadratics, cubics and closes whose coordinates are now
//! and then not finite or far beyond any page, stroked and dashed within a
//! small bound. Each ends in an outline or in a refusal, never a panic: an
//! outline within its bound and finite, a refusal that says itself, and a
//! refused bound the one asked.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits};
use atomos_geometry::{BezPath, Bound, Cap, Join, PathEl, Point, Refusal, Stroke, dash, stroke};

/// The bound of each stroke and dash: small, so that an input that would
/// grow without end is refused soon.
const ELEMENTS: usize = 4096;

/// The input, read a byte at a time; nought once it is spent.
struct Input<'a> {
    /// What is left to read.
    bytes: &'a [u8],
}

impl Input<'_> {
    /// The next byte; nought once the input is spent.
    fn byte(&mut self) -> u8 {
        match self.bytes.split_first() {
            Some((&byte, rest)) => {
                self.bytes = rest;
                byte
            }
            None => 0,
        }
    }

    /// A coordinate of the page, now and then one not finite, or far beyond
    /// any page.
    fn coordinate(&mut self) -> f64 {
        match self.byte() {
            255 => f64::NAN,
            254 => f64::INFINITY,
            253 => -1.0e12,
            252 => 1.0e12,
            251 => 1.0e300,
            byte => f64::from(byte) - 64.0,
        }
    }

    /// A quantity of the pen, now and then nought, negative, vast, tiny or
    /// not finite.
    fn quantity(&mut self) -> f64 {
        match self.byte() {
            255 => f64::NAN,
            254 => f64::INFINITY,
            253 => f64::NEG_INFINITY,
            252 => -1.0,
            251 => 0.0,
            250 => 1.0e30,
            249 => 1.0e-9,
            248 => f64::MAX,
            byte => f64::from(byte) / 16.0,
        }
    }

    /// A point of two coordinates.
    fn point(&mut self) -> Point {
        Point::new(self.coordinate(), self.coordinate())
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let mut input = Input { bytes: data };
    let shape = input.byte();
    let joins = [Join::Bevel, Join::Miter, Join::Round];
    let caps = [Cap::Butt, Cap::Square, Cap::Round];
    let mut style = Stroke::new(input.quantity())
        .with_join(joins[usize::from(shape % 3)])
        .with_start_cap(caps[usize::from(shape / 3 % 3)])
        .with_end_cap(caps[usize::from(shape / 9 % 3)])
        .with_miter_limit(input.quantity());
    let tolerance = input.quantity();
    if shape & 0x80 != 0 {
        let count = input.byte() % 6;
        let entries: Vec<f64> = (0..count).map(|_| input.quantity()).collect();
        let phase = input.quantity() - 4.0;
        style = style.with_dashes(phase, entries);
    }
    let mut path = Vec::new();
    while !input.bytes.is_empty() {
        path.push(match input.byte() % 5 {
            0 => PathEl::MoveTo(input.point()),
            1 => PathEl::LineTo(input.point()),
            2 => PathEl::QuadTo(input.point(), input.point()),
            3 => PathEl::CurveTo(input.point(), input.point(), input.point()),
            _ => PathEl::ClosePath,
        });
    }
    let bound = Bound::new(ELEMENTS).expect("below the ceiling");
    let budget = Budget::new(Limits::UNLIMITED);
    judged(stroke(
        path.iter().copied(),
        &style,
        tolerance,
        bound,
        &budget,
    ));
    judged(dash(
        path.iter().copied(),
        style.dash_offset,
        &style.dash_pattern,
        bound,
        &budget,
    ));
}

/// Whether `p` is finite.
fn finite(p: Point) -> bool {
    p.x.is_finite() && p.y.is_finite()
}

/// Holds a stroke's or a dash's result: an outline within the bound and
/// finite, or a refusal that says itself, a bound refused naming the one
/// asked.
fn judged(result: Result<BezPath, Refusal>) {
    match result {
        Ok(path) => {
            assert!(
                path.elements().len() <= ELEMENTS,
                "within its bound: {} path elements",
                path.elements().len()
            );
            assert!(
                path.elements().iter().all(|element| match *element {
                    PathEl::MoveTo(p) | PathEl::LineTo(p) => finite(p),
                    PathEl::QuadTo(p1, p2) => finite(p1) && finite(p2),
                    PathEl::CurveTo(p1, p2, p3) => finite(p1) && finite(p2) && finite(p3),
                    PathEl::ClosePath => true,
                }),
                "an outline is finite"
            );
        }
        Err(refusal) => {
            assert_ne!(refusal.to_string(), "", "a refusal says itself");
            if let Refusal::StrokeBound(elements) | Refusal::DashBound(elements) = refusal {
                assert_eq!(elements, ELEMENTS, "the bound refused is the one asked");
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
