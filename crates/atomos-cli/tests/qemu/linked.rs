// SPDX-License-Identifier: Apache-2.0

//! Every program a release ships, linked as its crate declares
//! (`atomos_programs::LINKAGE`; decision 0039, decision 0318): the bytes the
//! release takes, read where the effect stage built them, run by glibc's
//! loader and needing exactly the shared objects their row names. A
//! `-sys` crate that found no library and compiled a copy of its own leaves
//! that library out of what the build needs; a dependency that brings a
//! library adds one the row does not name.

use std::path::{Path, PathBuf};

/// Where the release in `release` built `program`: in the atomos Desktop's
/// tree, at its role's place, for one the Desktop root takes -- the bytes
/// an image with a desktop session carries --, and beside the command line
/// otherwise, where the Debian package takes it from and the command line
/// lays it into every other image.
fn built_at(release: &Path, program: &str) -> PathBuf {
    atomos_programs::desktop()
        .into_iter()
        .find(|desktop| desktop.name == program)
        .map_or_else(
            || release.join(program),
            |desktop| the_desktop().join(desktop.path.trim_start_matches('/')),
        )
}

/// The atomos Desktop as the effect stage lays it in the directory of the
/// programs it builds ([`atomos_testkit::measured::programs`]), `desktop`
/// there as `atomos build --programs` reads it, its compositor there.
fn the_desktop() -> PathBuf {
    let desktop = atomos_testkit::measured::programs().join("desktop");
    assert!(
        desktop.join("usr/lib/atomos/atomos-compositor").is_file(),
        "{} is not there: the effect stage lays it",
        desktop.display()
    );
    desktop
}

/// Verifies: REQ-BUILD-15, REQ-DEP-6. Technique: scenario. Oracle:
/// specification.
///
/// Every program of the table, read from the bytes the release ships: its
/// loader glibc's, and the shared objects it needs its row, each departure
/// of every program said at once.
#[test]
fn every_program_a_release_ships_is_linked_as_its_crate_declares() {
    let release = atomos_testkit::measured::programs();
    let mut departures = Vec::new();
    for row in atomos_programs::LINKAGE {
        let path = built_at(&release, row.program);
        let bytes = std::fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "{}: {}: the effect stage builds every program a release ships there",
                path.display(),
                atomos_error::said(&error)
            )
        });
        let read = atomos_elf::read(&bytes)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        departures.extend(
            row.departures(read.interpreter.as_deref(), &read.needed)
                .into_iter()
                .map(|departure| {
                    format!(
                        "{} ({}) {departure}",
                        row.program,
                        path.strip_prefix(&release).unwrap_or(&path).display()
                    )
                }),
        );
    }
    assert!(
        departures.is_empty(),
        "programs the release ships are linked otherwise than their crates declare \
         (`libraries` in [package.metadata.atomos]):\n{}",
        departures.join("\n")
    );
}
