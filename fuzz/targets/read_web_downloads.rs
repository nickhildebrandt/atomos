// SPDX-License-Identifier: Apache-2.0

//! The downloads' list (roadmap M22.702), as atomos-web-model reads its
//! file.
//! The file is the person's own state, which any program of theirs may
//! write: any bytes are read as it or refused whole, never a panic, and
//! what is read is written and read back as itself.
//!
//! Checksums: none.

use atomos_web_model::downloads::Downloads;

/// One run: the bytes as the file.
fn exercise(data: &[u8]) {
    let Ok(downloads) = Downloads::read(data) else {
        return;
    };
    let written = downloads.written();
    assert_eq!(Downloads::read(&written).ok().as_ref(), Some(&downloads));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
