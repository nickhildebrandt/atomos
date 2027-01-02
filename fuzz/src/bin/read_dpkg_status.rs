// SPDX-License-Identifier: Apache-2.0

//! dpkg's status file, as the build reads what a tree holds after its
//! packages are installed and the CI's preflight what its host has (§7:
//! every parser boundary; decision 0273): each package's name, its want,
//! flag and state, its version and architecture, its source, and the
//! relationships and virtual packages it names.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! status file with each state dpkg writes, and one cut short.
//!
//! Checksums: none.

use atomos_debian::status;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(packages) = status::read(text) else {
        return;
    };
    for package in &packages {
        let _ = (package.architecture(), package.version());
        let _ = (
            package.status.state.files_on_disk(),
            package.status.settled(),
        );
        let _ = package.names();
        let _ = package.source();
        let _ = package.needs();
        let _ = package.relations("Conflicts");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
