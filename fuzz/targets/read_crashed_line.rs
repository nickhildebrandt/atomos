// SPDX-License-Identifier: Apache-2.0

//! Services crashing as a line (roadmap M0.78), read as `atomos test` reads
//! the daemon's answer off a console (§7: every parser boundary): the units
//! killed, or why none could be, or no such line, never a panic; each read
//! written back as itself.
//!
//! Checksums: none.

use atomos_test_world::crash::{Crashed, Uncrashed};

/// One run: the line read as a crash, written back and read again as
/// itself.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    match Crashed::read(&line) {
        Some(Ok(crashed)) => {
            let written = crashed.written();
            assert_eq!(Crashed::read(&written), Some(Ok(crashed)));
        }
        Some(Err(Uncrashed::Refused(why))) if !why.contains(['\n', '\r']) => {
            assert_eq!(
                Crashed::read(&Crashed::failed(&why)),
                Some(Err(Uncrashed::Refused(why)))
            );
        }
        Some(Err(_)) | None => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
