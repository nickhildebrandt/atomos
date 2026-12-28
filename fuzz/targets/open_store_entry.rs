// SPDX-License-Identifier: Apache-2.0

//! An entry of atomos's cache as the store opens it before anything of it
//! is read: the hash noted in front of the entry -- SHA-256 over the name it
//! is kept under, its length and the SHA-256 of each mebibyte of it -- and
//! the body behind it, opened only under its own name and whole
//! (`atomos_engine::store::opened_test_image`, the store's one check of
//! every entry, Q-080). The input is a byte saying how long the name is,
//! the name, and the entry. Written by atomos, read from a directory
//! anybody who can write the cache can write to.
//!
//! Checksums: the hash noted in front of every kept entry, recomputed by `sealed`.

use atomos_engine::store::opened_test_image;

/// `body` as the store keeps it under `name`: with the hash noted for it in
/// front, as the store's own seal writes it.
fn sealed(name: &str, body: &[u8]) -> Vec<u8> {
    atomos_engine::store::sealed_test_image(name, body)
}

/// One run: the entry opened as it came -- refused, or opened as the body
/// behind its hash, which sealed again under its name is the entry -- and
/// the entry taken as a body, sealed by [`sealed`]: opened under its name
/// as exactly that body, and refused under another name or with a byte of
/// its hash changed.
fn exercise(data: &[u8]) {
    let Some((&length, rest)) = data.split_first() else {
        return;
    };
    let (name, entry) = rest.split_at(usize::from(length).min(rest.len()));
    let name = String::from_utf8_lossy(name);

    if let Some(body) = opened_test_image(&name, entry) {
        assert_eq!(sealed(&name, body), entry, "one sealing of each body");
    }

    let kept = sealed(&name, entry);
    assert_eq!(opened_test_image(&name, &kept), Some(entry));
    assert_eq!(opened_test_image(&format!("{name}."), &kept), None);
    let mut changed = kept.clone();
    if let Some(byte) = changed.get_mut(usize::from(length) % 32) {
        *byte ^= 1;
    }
    assert_eq!(opened_test_image(&name, &changed), None);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
