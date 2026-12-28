// SPDX-License-Identifier: Apache-2.0

//! A person's bookmarks and their tags (roadmap M22.702), as
//! atomos-web-model reads their file.
//! The file is the person's own state, which any program of theirs may
//! write: any bytes are read as it or refused whole, never a panic, and
//! what is read is written and read back as itself.
//!
//! Checksums: none.

use atomos_web_model::bookmarks::Bookmarks;

/// One run: the bytes as the file.
fn exercise(data: &[u8]) {
    let Ok(bookmarks) = Bookmarks::read(data) else {
        return;
    };
    let written = bookmarks.written();
    assert_eq!(Bookmarks::read(&written).ok().as_ref(), Some(&bookmarks));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
