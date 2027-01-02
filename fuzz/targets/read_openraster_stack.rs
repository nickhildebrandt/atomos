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
    let Ok((read, _)) = stack::read(data, &Limits::new(256 << 20)) else {
        return;
    };
    let written = stack::write(&read)
        .unwrap_or_else(|error| panic!("a stack read is written: {}", atomos_error::said(&error)));
    let (again, notices) = stack::read(written.as_bytes(), &Limits::new(256 << 20))
        .unwrap_or_else(|error| panic!("a stack written is read: {}", atomos_error::said(&error)));
    assert_eq!(again, read, "a stack written back reads the same");
    assert_eq!(notices, [], "a stack written leaves nothing to pass over");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
