// SPDX-License-Identifier: Apache-2.0

//! The build hosts' development packages held to the recipe list (roadmap
//! M24.8; rule C-RECIPES-2, class P): every package of `ci/tools.tsv` that
//! carries a library's headers and links -- a `-dev` package, as Debian
//! Policy 8.4 names one -- is one source's of the list, and every package
//! the list names is a package row of the hosts' list. So the base's SDK
//! knows each development package it takes off the hosts (M24.8, item 3).
//! A source's other packages the hosts hold -- LLVM's `libclang`, `clang`
//! -- the list may name beside them; the hosts' packages it names none of
//! are `ci/tools.tsv`'s alone.

use std::collections::BTreeSet;

/// The hosts' list, as the driver reads it.
const TOOLS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv");

/// Verifies: C-RECIPES-2. Technique: exhaustive (every package of both
/// lists, each read by its one reader). Oracle: specification (Debian
/// Policy 8.4's name of a development package, `-dev`).
///
/// Every development package of the build hosts is one the
/// recipe list's sources name, and every package they name is a package of
/// the hosts (M24.8: the recipe list checked against `ci/tools.tsv`).
#[test]
fn the_hosts_development_packages_are_the_recipe_list_s() {
    let tools = atomos_ci::tools::read_file(std::path::Path::new(TOOLS))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let packages: BTreeSet<&str> = tools
        .iter()
        .filter(|tool| tool.kind == atomos_conformance::tools::Kind::Package)
        .map(|tool| tool.name.as_str())
        .collect();
    let list =
        atomos_base_line::list().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unlisted: Vec<&str> = packages
        .iter()
        .copied()
        .filter(|package| package.ends_with("-dev") && list.developed_by(package).is_none())
        .collect();
    assert_eq!(unlisted, Vec::<&str>::new(), "-dev rows no source names");
    let named: BTreeSet<&str> = list
        .entries()
        .values()
        .flat_map(|entry| &entry.development)
        .map(atomos_recipe::list::Package::as_str)
        .collect();
    assert_ne!(named.len(), 0);
    let no_row: Vec<&str> = named.difference(&packages).copied().collect();
    assert_eq!(no_row, Vec::<&str>::new(), "named packages no row holds");
}
