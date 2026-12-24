// SPDX-License-Identifier: Apache-2.0

//! A project's vault as atomos reads it before any key opens it (decision
//! 0057): its first line, each recipient's fingerprint and its wrapped key,
//! the anchor's sealed line where it keeps one, each entry's name, sealed
//! value and mark, and each compartment's name and sealed body (Q-489). The
//! file is committed beside
//! the project and may be anyone's; the reading ends in what it holds, or
//! in an error. Opening it needs an administrator's key, which the property
//! tests of its crate hold. And the same bytes as a compartment's body as
//! the vault reads one once it opened it, and as a compartment's name: the
//! two readers of what a compartment's line holds.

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
        }
        for compartment in sealed.compartments() {
            let _ = Compartment::named(&compartment.name());
        }
    }
    if let Ok(body) = Body::read(data) {
        let _ = body.names().count();
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Compartment::named(text);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_project_vault: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
