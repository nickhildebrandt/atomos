// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SVG-5, REQ-SVG-1, REQ-SVG-3. Technique: fuzz, property. Oracle: invariant.
//! SVG's path data, read by `atomos-svg` from any drawing a program is
//! handed -- an icon, a layer's drawing, a page's vector graphics -- which
//! anyone may have written (section 7: every parser boundary): the bytes as
//! UTF-8, up to the first that is none. The reading ends in commands or a
//! refusal within its budget, never a panic: a refusal's byte within the
//! text and the commands before it begun before it, each command's byte
//! within the text and after the last's, every number finite, the first
//! command a moveto. What is read, or read before a refusal, converts
//! into the geometry within a budget of its own or stops there, every
//! point of the path finite.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits};
use atomos_geometry::{PathEl, Point};
use atomos_svg::{Error, Parameters};

/// One run: the text read, what it says held to the grammar's
/// invariants, and converted.
fn exercise(data: &[u8]) {
    let text = match std::str::from_utf8(data) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(&data[..error.valid_up_to()]).unwrap_or_default(),
    };
    let reading = Budget::new(Limits {
        bytes: 1 << 20,
        work: 1 << 14,
    });
    let read = match atomos_svg::read(text, &reading) {
        Ok(read) => read,
        Err(Error::Malformed { malformed, before }) => {
            assert!(
                malformed.offset <= text.len(),
                "a refusal's byte is within the text"
            );
            assert!(
                before
                    .commands()
                    .iter()
                    .all(|command| command.offset < malformed.offset),
                "the commands before a refusal begin before its byte"
            );
            before
        }
        Err(Error::Stopped(_)) => return,
    };
    let commands = read.commands();
    assert!(
        commands
            .windows(2)
            .all(|pair| pair[0].offset < pair[1].offset),
        "each command begins after the one before"
    );
    assert!(
        commands.iter().all(|command| command.offset < text.len()
            && command.parameters.numbers().all(f64::is_finite)),
        "each command begins within the text, its numbers finite"
    );
    assert!(
        commands
            .first()
            .is_none_or(|first| matches!(first.parameters, Parameters::Move { .. })),
        "path data begins with a moveto"
    );
    let converting = Budget::new(Limits {
        bytes: 1 << 22,
        work: 1 << 16,
    });
    if let Ok((path, _held)) = read.converted(0.25, &converting) {
        let finite = |point: Point| point.x.is_finite() && point.y.is_finite();
        assert!(
            path.elements().iter().all(|element| match *element {
                PathEl::MoveTo(to) | PathEl::LineTo(to) => finite(to),
                PathEl::QuadTo(control, to) => finite(control) && finite(to),
                PathEl::CurveTo(first, second, to) => {
                    finite(first) && finite(second) && finite(to)
                }
                PathEl::ClosePath => true,
            }),
            "every point of the path is finite"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
