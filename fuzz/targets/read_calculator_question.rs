// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: R18.2. Technique: fuzz. Oracle: invariant.
//! The Calculator's answers helper's questions as their one reader reads them
//! (`atomos_calculator_model::answers::question::read`; §7: every parser
//! boundary; decision 0262): one datagram, bounded, UTF-8, in its form.
//!
//! What reads is written again and reads back as itself.
//!
//! Checksums: none.

use atomos_calculator_model::answers::question::read;

/// One run: read the input as a question.
fn exercise(data: &[u8]) {
    let Ok(read_once) = read(data) else {
        return;
    };
    assert_eq!(read(&read_once.bytes()).ok().as_ref(), Some(&read_once));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
