// SPDX-License-Identifier: Apache-2.0

//! The browser's history (roadmap M22.702), as atomos-web-model reads its
//! append-only log: visits, titles and pages hidden, a last record cut
//! short told apart from every other fault. The log is the person's own
//! state, which any program of theirs may write: any bytes are read as a
//! history or refused whole, never a panic, and the index read, written as
//! a fresh log, reads back as itself and whole.
//!
//! Checksums: none.

use atomos_web_model::history::{read, written};

/// One run: the bytes as the log.
fn exercise(data: &[u8]) {
    let Ok(log) = read(data) else {
        return;
    };
    let again = read(&written(&log.index)).expect("a log written whole");
    assert_eq!(again.index, log.index);
    assert_eq!(again.torn, None);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
