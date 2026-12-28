// SPDX-License-Identifier: Apache-2.0

//! Verifies: C-FORMATS-2. Technique: fuzz. Oracle: invariant.
//!
//! The effect stage's measured times, `ci/effect-times.tsv`, as the CI's
//! driver reads them to divide the stage into parts (roadmap M0.306;
//! docs/ci.md, "The effect stage in parts"): its header declaring the
//! target, the test and the seconds, and a row a test -- `<crate>/<target>`,
//! its name and its seconds to a tenth --
//! `atomos_ci::partition::Times::read`. The file is the project's,
//! anyone's who commits to it. The reading ends in the times or in the line
//! that is none; the times read are written by `Times::written`, which
//! reads back as the same times.
//!
//! Its seeds are rows of the tree's own file under its header, the largest
//! count of tenths and one past it, a test written twice, a column doubled,
//! a header of other columns, and nothing.
//!
//! Checksums: none.

use atomos_ci::partition::Times;

/// One run: the bytes as the times' file.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(times) = Times::read(text) else {
        return;
    };
    let written = times.written();
    assert!(written.is_ok(), "times read are written: {written:?}");
    assert_eq!(
        written.ok().map(|written| Times::read(&written)),
        Some(Ok(times)),
        "times written read back as others"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
