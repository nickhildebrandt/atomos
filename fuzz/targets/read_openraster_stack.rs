// SPDX-License-Identifier: Apache-2.0

//! An OpenRaster file's layer stack, `stack.xml`, read by
//! `atomos-openraster` (§7: every parser boundary) -- the XML reader under
//! its bounds, the image, its stacks and layers, their attributes and
//! atomos's namespace. The reading ends in a stack or a refusal, never in a
//! panic; a stack read is one the writer writes, and written it reads back
//! the same.
//!
//! Checksums: none.

use atomos_openraster::limits::Limits;
use atomos_openraster::stack;

/// One run: the bytes read, and a stack read written and read again.
fn exercise(data: &[u8]) {
    let Ok((read, _)) = stack::read(data, &Limits::default()) else {
        return;
    };
    let written = stack::write(&read)
        .unwrap_or_else(|error| panic!("a stack read is written: {}", atomos_error::said(&error)));
    let (again, notices) = stack::read(written.as_bytes(), &Limits::default())
        .unwrap_or_else(|error| panic!("a stack written is read: {}", atomos_error::said(&error)));
    assert_eq!(again, read, "a stack written back reads the same");
    assert_eq!(notices, [], "a stack written leaves nothing to pass over");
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
        eprintln!("read_openraster_stack: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
