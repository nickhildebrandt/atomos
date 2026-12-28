// SPDX-License-Identifier: Apache-2.0

//! The project's lock list, `atomos.project.lock`, as every build reads it
//! (§7: every parser boundary): each image's configuration, keys and vault,
//! and the atomos that builds them, each with its moment; the archive's
//! state, each release file with its moment and the indexes it names, each
//! download pinned -- name, address, SHA-256, size, moment -- with the images
//! whose steps download it, and each package pinned -- name, version,
//! architecture, SHA-256, size, path -- with the images that install it,
//! and each declared account's id by image and name.
//!
//! The reader answers or refuses, never panics, and stops; what it answers
//! is written back as the very text it read, since a lock list is read only
//! as atomos writes it, and what that says of itself is nothing changed and
//! no moment moved; each image of it has a version. A seed is a lock list of
//! two machines with their keys and a vault, the same with two downloads,
//! one of no packages, and one whose state its release files do not make.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(lock) = atomos_engine::lock::read(text) else {
        return;
    };
    assert!(
        lock.text() == text,
        "a lock list read that is not written back as it was"
    );
    assert!(
        lock.changes(&lock).is_empty(),
        "a lock list that changed against itself"
    );
    // Taken again from itself, every input keeps its moment: an image's
    // version is a function of the lock list alone.
    assert!(
        lock.clone().advanced(&lock) == lock,
        "a lock list whose moments moved against itself"
    );
    // Every image's version is named, never a panic, however late a moment.
    for owned in lock.owned() {
        let inputs = lock.inputs(&owned.image);
        assert!(
            atomos_engine::lock::version(&inputs).is_some(),
            "an image with inputs and no version"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
