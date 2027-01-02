// SPDX-License-Identifier: Apache-2.0

//! The browser's session (roadmap M22.702), as atomos-web-model reads its
//! file: its windows and tabs, each tab's entries and their engine's page
//! states, and what was closed.
//! The file is the person's own state, which any program of theirs may
//! write: any bytes are read as it or refused whole, never a panic, and
//! what is read is written and read back as itself.
//!
//! Checksums: none.

use atomos_web_model::session::Session;

/// One run: the bytes as the file.
fn exercise(data: &[u8]) {
    let Ok(session) = Session::read(data) else {
        return;
    };
    let written = session.written();
    assert_eq!(Session::read(&written).ok().as_ref(), Some(&session));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
