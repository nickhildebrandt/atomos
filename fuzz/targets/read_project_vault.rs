// SPDX-License-Identifier: Apache-2.0

//! A project's vault as atomos reads it before any key opens it (decision
//! 0057): its first line, each recipient's fingerprint and its wrapped key,
//! the anchor's sealed line where it keeps one, each entry's name, its
//! generations' lines -- `<name>#<generation>`, each with its sealed value
//! and its marks, `generated` and a state since an instant, or `removed`
//! for a person's taken out -- and each
//! compartment's name and sealed body (Q-489), read into one of the shapes
//! a rotation passes, and each thing a departure left open (roadmap
//! M18.23): its kind, its subject, the instant, the fingerprint and the
//! name of who left. The file is committed beside
//! the project and may be anyone's; the reading ends in what it holds, or
//! in an error. Opening it needs an administrator's key, which the property
//! tests of its crate hold. And the same bytes as a compartment's body as
//! the vault reads one once it opened it, and as a compartment's name: the
//! two readers of what a compartment's line holds.
//!
//! Each entry's generations are read into one of the three shapes a
//! rotation passes. Its seeds are a vault of one entry, one anchored, the
//! first line alone and one whose entries are each in a shape of a
//! rotation.
//!
//! Checksums: none.

use atomos_vault::compartment::{Body, Compartment};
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
        for (_, generations) in sealed.removed() {
            let _ = generations.kept();
        }
        for compartment in sealed.compartments() {
            let _ = Compartment::named(&compartment.name());
        }
        for open in sealed.left_open().iter() {
            let _ = open.subject.to_string();
        }
    }
    if let Ok(body) = Body::read(data) {
        let _ = body.names().count();
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Compartment::named(text);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
