// SPDX-License-Identifier: Apache-2.0

//! A GNOME Web profile's bookmarks file (roadmap M22.702), as
//! atomos-web-model imports it: GVDB, its tables of bookmarks and tags,
//! each bookmark a `GVariant` of the type `(xssxbas)`, in either byte
//! order. Any bytes are read or refused, never a panic; the tags come by
//! name and the bookmarks in the order they were added.
//!
//! Checksums: none.

use atomos_web_model::import::gnome_web::bookmarks::read;

/// One run: the bytes as the file.
fn exercise(data: &[u8]) {
    let Ok(read) = read(data) else {
        return;
    };
    assert!(read.tags.is_sorted());
    assert!(
        read.bookmarks
            .is_sorted_by_key(|bookmark| (bookmark.added, bookmark.address.clone()))
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
