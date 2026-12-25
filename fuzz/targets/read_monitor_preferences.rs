// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-DISPLAY-10. Technique: syntax. Oracle: invariant, relation.
//!
//! A person's monitor preferences as the compositor reads them back from
//! their file, through `atomos_monitor::preference::read` (CONTRIBUTING.md
//! 7: every parser boundary; decision 0341). What is checked: it reads or
//! refuses, never panics; and what reads is written again as bytes that
//! read to the same preferences.
//!
//! Checksums: none.

use atomos_monitor::preference::read;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(preferences) = read(data) else {
        return;
    };
    let written = preferences.write();
    assert_eq!(
        read(&written).ok().as_ref(),
        Some(&preferences),
        "written again"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
