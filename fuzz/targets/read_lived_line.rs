// SPDX-License-Identifier: Apache-2.0

//! A leg of the long run as a line (roadmap M0.78), read as `atomos test`
//! reads the daemon's answer off a console (§7: every parser boundary): a
//! leg -- the span asked and what passed -- or why it could not be
//! measured, or no such line, never a panic; each read written back as
//! itself, and a span read as one the line may ask for asked again as it.
//!
//! Checksums: none.

use atomos_test_world::lived::{self, Lived, Unlived};

/// One run: the line read as a leg, written back and read again as itself;
/// and read as a span.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    match Lived::read(&line) {
        Some(Ok(leg)) => assert_eq!(Lived::read(&leg.written()), Some(Ok(leg))),
        Some(Err(Unlived::Unmeasured(why))) if !why.contains(['\n', '\r']) => {
            assert_eq!(
                Lived::read(&Lived::failed(&why)),
                Some(Err(Unlived::Unmeasured(why)))
            );
        }
        Some(Err(_)) | None => {}
    }
    if let Some(seconds) = lived::span(&line) {
        assert_eq!(
            lived::asked(seconds).strip_prefix("live "),
            Some(seconds.to_string().as_str())
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
