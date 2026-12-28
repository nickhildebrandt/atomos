// SPDX-License-Identifier: Apache-2.0

//! A Netscape bookmark file (roadmap M22.702), as atomos-web-model imports
//! one: the file another browser exported, from anyone. Any bytes are read
//! as bookmarks or refused, never a panic; the bookmarks read, taken over
//! and exported again, read back with the same addresses in the same
//! order.
//!
//! Checksums: none.

use atomos_web_model::address::Address;
use atomos_web_model::bookmarks::Bookmarks;
use atomos_web_model::bookmarks::netscape::{read, written};
use atomos_web_model::moment::Moment;

/// The name of the favourites in the file.
const FAVOURITES: &str = "Favorites";

/// One run: the bytes as the file.
fn exercise(data: &[u8]) {
    let Ok(imported) = read(data) else {
        return;
    };
    let mut bookmarks = Bookmarks::new();
    for bookmark in &imported {
        // The engine makes an address canonical; here, the text as it is
        // where the model takes it.
        let Ok(address) = Address::new(&bookmark.address, None) else {
            continue;
        };
        bookmarks
            .add_imported(address, bookmark, FAVOURITES, Moment::from_microseconds(0))
            .expect("fewer bookmarks than are kept");
    }
    let exported = written(&bookmarks, FAVOURITES);
    let again = read(exported.as_bytes()).expect("an exported file reads");
    let addresses: Vec<&str> = again
        .iter()
        .map(|bookmark| bookmark.address.as_str())
        .collect();
    let kept: Vec<&str> = bookmarks
        .bookmarks()
        .iter()
        .map(|bookmark| bookmark.address().text())
        .collect();
    assert_eq!(addresses, kept);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
