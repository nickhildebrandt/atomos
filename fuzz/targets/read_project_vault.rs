// SPDX-License-Identifier: Apache-2.0

//! A project's vault as atomos reads it before any key opens it (decision
//! 0057): its first line, each recipient's fingerprint and its wrapped key,
//! the anchor's sealed line where it keeps one, each entry's name, its
//! generations' lines -- `<name>#<generation>`, each with its sealed value
//! and its marks, `generated` and a state since an instant -- read into
//! one of the shapes a rotation passes. The file is committed beside
//! the project and may be anyone's; the reading ends in what it holds, or
//! in an error. Opening it needs an administrator's key, which the property
//! tests of its crate hold.
//!
//! Checksums: none.

use atomos_vault::project;

/// One run: the bytes as a project's vault.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(sealed) = project::read(text)
    {
        let _ = sealed.recipients().count();
        for name in sealed.names() {
            let _ = sealed.is_generated(name);
            let _ = sealed
                .generations(name)
                .map(|generations| generations.kept());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
