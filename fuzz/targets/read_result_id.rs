// SPDX-License-Identifier: Apache-2.0

//! A result's identifier as the shell hands it back to the central search
//! (§7: every parser boundary): any text read as the path of a file
//! beneath the home or refused -- never a panic -- and a path read is the
//! one the provider writes as that very identifier.
//!
//! Checksums: none.

/// One run: the identifier read, and the path read written again.
fn exercise(data: &[u8]) {
    use atomos_search::provider;
    let Ok(id) = std::str::from_utf8(data) else {
        return;
    };
    let home = std::path::Path::new("/home/a person");
    if let Ok(path) = provider::read(home, id) {
        assert_eq!(provider::identifier(home, &path).as_deref(), Ok(id));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
