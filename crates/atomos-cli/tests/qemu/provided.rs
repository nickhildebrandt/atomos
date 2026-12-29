// SPDX-License-Identifier: Apache-2.0

//! Every library a program of atomos's that ships needs is provided by the
//! base (rule C-RECIPES-1, class P): each program of the one table that an
//! image carries, or that a machine's test runs before an image carries it
//! -- the programs the effect stage builds, as they ship -- held by its
//! `DT_NEEDED` to the recipe list (roadmap M24.8). A library no source of
//! the list provides -- no recipe of the line ships it, no planned recipe
//! will and no module's recipe builds it -- and no replacement still to
//! stand takes away is one the base would lack, as the first list of the
//! base lacked Giac and its libraries (archreview-r23 §7): the stage fails,
//! naming each program and library, before any image is laid without it. A
//! replaced source provides none: once its replacement stands, its entry
//! names no library, and a program that still links one fails here (the
//! coordinator's ruling of 2026-12-29). A planned library counts as provided until the
//! base is laid from the recipes, and a module's, built from its pin, is
//! provided and not counted; the stage prints, by program, those no recipe
//! ships yet and those a replacement is still to take away, and their
//! number, and
//! fails where it is not [`atomos_base_line::UNBUILT`]'s: a rise is
//! refused, and a fall is written down there, so that the number may only
//! fall. Boots no machine: it is here because the effect stage is where the
//! programs are built as they ship.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

/// Where the effect stage builds `program`: beside the release's programs
/// ([`atomos_testkit::measured::programs`]) for the release profile, and in
/// its own profile's directory beside them for another (the compositor's
/// `release-compositor`, ci/release-flags.sh's `release_desktop`).
fn where_it_ships(program: &atomos_programs::Program) -> PathBuf {
    let release = atomos_testkit::measured::programs();
    match release.parent() {
        Some(target) if program.profile != "release" => {
            target.join(program.profile).join(program.name)
        }
        _ => release.join(program.name),
    }
}

/// Requirement: no library a shipped program of atomos's needs is missed
/// by the base's recipes, and the libraries only planned or awaited from a
/// replacement do not grow in number (M24.8: "the recipe list checked against the
/// `DT_NEEDED` of atomos's shipped binaries"; C-RECIPES-1). Technique:
/// every program the effect stage builds, read by the one reader of ELF.
/// Oracle: the recipe list, each library one source's, and the bound kept
/// beside it.
#[test]
fn every_library_a_shipped_program_needs_is_provided_by_the_base() {
    let list =
        atomos_base_line::list().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let shipped: Vec<&atomos_programs::Program> = atomos_programs::PROGRAMS
        .iter()
        .filter(|program| program.built_for_machines())
        .collect();
    assert_ne!(shipped.len(), 0);
    let mut lacking = String::new();
    let mut only_planned = String::new();
    let mut unbuilt: BTreeSet<String> = BTreeSet::new();
    for program in shipped {
        let path = where_it_ships(program);
        assert!(
            path.is_file(),
            "{} is not there. The effect stage builds it; running this test by hand needs\n  {}",
            path.display(),
            crate::common::released::lay()
        );
        let linked = atomos_testkit::linked::read(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unprovided = list.unprovided(linked.libraries.iter().map(String::as_str));
        if !unprovided.is_empty() {
            let _ = writeln!(lacking, "  {}: {}", program.name, unprovided.join(", "));
        }
        let planned = list.unbuilt(linked.libraries.iter().map(String::as_str));
        if !planned.is_empty() {
            let _ = writeln!(only_planned, "  {}: {}", program.name, planned.join(", "));
            unbuilt.extend(planned.into_iter().map(str::to_owned));
        }
    }
    let count = unbuilt.len();
    let bound = atomos_base_line::UNBUILT;
    println!(
        "{count} libraries the shipped programs need are only planned or replaced, no recipe of \
         the line ships them yet:\n{only_planned}"
    );
    assert!(
        lacking.is_empty(),
        "these programs need libraries no source of the recipe list provides \
         (crates/atomos-base-line/data/list.yaml): a recipe, or a planned one with its row, \
         is written for each\n{lacking}"
    );
    assert!(
        count <= bound,
        "{count} libraries the shipped programs need are only planned or replaced, more than \
         the {bound} of atomos_base_line::UNBUILT: that number may only fall, so a recipe \
         ships each new one\n{only_planned}"
    );
    assert!(
        count >= bound,
        "{count} libraries the shipped programs need are only planned or replaced, fewer than \
         the {bound} of atomos_base_line::UNBUILT: lower it to {count}, so that what a \
         recipe took off it cannot come back unseen\n{only_planned}"
    );
}
