// SPDX-License-Identifier: Apache-2.0

//! The page of the dependency tables, `docs/dependencies.md`, as the
//! repository holds it: what `cargo xtask build generated dependencies` writes
//! from the locks, the manifests, `ci/dependencies.tsv` and the licences Cargo's
//! metadata reads -- the stage-2 holder of its row of `ci/generated.tsv`,
//! since the licences are Cargo's to say and no rule of stage 1 reads them
//! from the index.
//!
//! `cargo xtask build generated dependencies` writes the page again.

use std::path::Path;

use atomos_ci::process::Program;

/// The page, in the repository.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/dependencies.md");

/// The page is what its sources write, as `cargo xtask validate generated
/// dependencies` compares it (class P, its oracle the writer run now on the
/// sources, the licences asked of Cargo offline from the locks).
///
/// Verifies: REQ-DEP-19, STD-STRUCT-15.
#[test]
fn the_page_is_what_the_locks_the_list_and_the_licences_write() {
    let root = Path::new(
        PAGE.strip_suffix(atomos_conformance::dependencies::PAGE)
            .expect("the page's path ends with its name"),
    );
    let licences = atomos_ci::generate::licences(root, &Program::cargo())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = atomos_ci::generate::dependencies(root, &licences, false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        held,
        "{} is not what its sources write; write it again with cargo xtask build generated \
         dependencies",
        atomos_conformance::dependencies::PAGE
    );
}
