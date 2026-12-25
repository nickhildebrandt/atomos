// SPDX-License-Identifier: Apache-2.0

//! A layer's drawing, the subset of SVG `atomos-openraster` reads from a
//! project file (§7: every parser boundary): the XML under its bounds, the
//! figures, their numbers, paths, paints and text. The reading ends in a
//! drawing or a refusal, never in a panic; a drawing read is one the writer
//! writes, and written it reads back the same.
//!
//! Checksums: none.

use atomos_openraster::limits::Limits;
use atomos_openraster::svg;

/// One run: the bytes read, and a drawing read written and read again.
fn exercise(data: &[u8]) {
    let Ok(read) = svg::read(data, &Limits::default()) else {
        return;
    };
    let written = svg::write(&read)
        .unwrap_or_else(|error| panic!("a drawing read is written: {}", atomos_error::said(&error)));
    let again = svg::read(written.as_bytes(), &Limits::default())
        .unwrap_or_else(|error| panic!("a drawing written is read: {}", atomos_error::said(&error)));
    assert_eq!(again, read, "a drawing written back reads the same");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_openraster_svg: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
