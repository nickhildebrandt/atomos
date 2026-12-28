// SPDX-License-Identifier: Apache-2.0

//! A GNOME Web profile's history (roadmap M22.702), as atomos-web-model
//! imports it: an SQLite database file, its schema's table, the tables
//! `urls` and `visits` by their B-trees, overflow pages and records. Any
//! bytes are read or refused, never a panic, a B-tree's cycle and an
//! overflow chain's among them; reading the same bytes again gives the same
//! visits.
//!
//! Checksums: none.

use atomos_web_model::import::gnome_web::history::read;

/// One run: the bytes as the database file.
fn exercise(data: &[u8]) {
    let Ok(first) = read(data) else {
        return;
    };
    let second = read(data).expect("the same bytes read again");
    assert_eq!(first, second);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
