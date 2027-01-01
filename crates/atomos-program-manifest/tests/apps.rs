// SPDX-License-Identifier: Apache-2.0

//! The table of apps (decision 0396), held to what it is: one row for every
//! app of the catalogue -- every app of atomos's one table of programs --,
//! by its own program and application ID; every index, short name and
//! application ID once; the rows in the order of their indexes; and each
//! row's unit, directory and the person's programs read from it as the
//! units of an app are named. That no row ever changes against the tree
//! before it is atomos-conformance's C-APPS-1.

use atomos_accounts::app::{AppIndex, ShortName};
use atomos_program_manifest::apps::{self, APPS, App};
use atomos_program_manifest::{Class, PersonCase, ProgramManifest, User};
use atomos_programs::Role;

/// An index below 999.
fn index(index: u16) -> AppIndex {
    AppIndex::new(index).expect("an index below 999")
}

/// Verifies: R18.1. Technique: exhaustive. Oracle: reference (atomos's
/// one table of its programs, whose apps with an application ID are the
/// catalogue).
#[test]
fn every_app_of_the_catalogue_has_its_row_by_its_program_and_its_id() {
    let catalogue: Vec<(&str, String)> = atomos_programs::PROGRAMS
        .iter()
        .filter(|program| program.role == Role::App)
        .filter_map(|program| Some((program.name, program.identifier?.word().to_owned())))
        .collect();
    assert!(!catalogue.is_empty(), "the catalogue holds apps");
    for (program, id) in &catalogue {
        let row = apps::of_id(id).unwrap_or_else(|| panic!("{program} ({id}) has no row"));
        assert_eq!(row.program, *program, "{id}");
        assert_eq!(
            row.retired, None,
            "{id} is carried, and its row is not retired"
        );
    }
    // And no row names an app the catalogue does not hold but a retired one.
    for row in APPS.iter().filter(|row| row.retired.is_none()) {
        assert!(
            catalogue
                .iter()
                .any(|(program, id)| *program == row.program && *id == row.id),
            "{} is no app of the catalogue",
            row.id
        );
    }
}

/// Verifies: R18.1. Technique: exhaustive. Oracle: specification (decision
/// 0396 point 1: an index is a row of an append-only table and is never
/// given twice).
#[test]
fn every_index_short_name_and_application_id_is_one_row_s_in_order() {
    for (at, row) in APPS.iter().enumerate() {
        // Indexes from 0, each the next: a row is written after the last.
        assert_eq!(usize::from(row.index.get()), at, "{}", row.id);
        assert_eq!(apps::app(row.index), Some(row));
        assert_eq!(apps::of_id(row.id), Some(row));
        assert_eq!(apps::of_short(row.short.word()), Some(row));
        assert!(
            row.id.parse::<atomos_app_id::AppId>().is_ok(),
            "{} is no application ID",
            row.id
        );
        assert_eq!(row.first, "1.0", "{}", row.id);
    }
    let count = APPS.len();
    let distinct = |key: fn(&App) -> String| {
        APPS.iter()
            .map(key)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    };
    assert_eq!(distinct(|row| row.short.word().to_owned()), count);
    assert_eq!(distinct(|row| row.id.to_owned()), count);
    assert_eq!(distinct(|row| row.program.to_owned()), count);
    // No row of what nobody wrote.
    let past = u16::try_from(count).expect("fewer than 999 rows");
    assert_eq!(apps::app(index(past)), None);
    assert_eq!(apps::of_id("de.ts13.atomos.Nothing"), None);
    assert_eq!(apps::of_short("nothing"), None);
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 points 3 and 4: `app-<AppID>@<p>.service`, the app's directory
/// under the person's apps).
#[test]
fn a_row_names_its_unit_and_its_directory_as_the_person_s_instance_does() {
    let calculator = apps::of_id("de.ts13.atomos.Calculator").expect("the Calculator's row");
    assert_eq!(
        calculator.short,
        ShortName::new("calculator").expect("a name")
    );
    assert_eq!(calculator.stem(), "app-de.ts13.atomos.Calculator");
    assert_eq!(
        calculator.template(),
        "app-de.ts13.atomos.Calculator@.service"
    );
    // Oracle: the one writer of a person's instance of an app's unit.
    assert_eq!(
        calculator.template().replace("@.", "@1000."),
        atomos_app_id::app_unit_for(calculator.id, 1000)
    );
    assert_eq!(calculator.directory("1000"), "atomos-apps/1000/calculator");
    assert_eq!(calculator.directory("%i"), "atomos-apps/%i/calculator");
    assert_eq!(apps::persons_apps("%i"), "/var/lib/atomos-apps/%i");
    assert_eq!(apps::DIRECTORY, "atomos-apps");
}

/// Verifies: R18.1. Technique: exhaustive. Oracle: specification (decision
/// 0396 point 7: the closed list of the programs of the person).
#[test]
fn every_program_of_the_person_s_is_a_row_s_and_each_case_s_alone() {
    let mut seen = Vec::new();
    for case in PersonCase::ALL {
        assert_ne!(case.because(), "");
        for program in case.programs() {
            assert!(
                APPS.iter().any(|row| row.program == *program),
                "{program} of {case:?} has no row"
            );
            assert!(!seen.contains(program), "{program} is two cases'");
            seen.push(*program);
        }
    }
    // The closed list as decision 0396 point 7 names it: Files with the
    // Archive Manager while it stands, the Console, the System Monitor and
    // System Settings.
    seen.sort_unstable();
    assert_eq!(
        seen,
        [
            "atomos-archive-manager",
            "atomos-console",
            "atomos-files",
            "atomos-system-monitor",
            "atomos-system-settings"
        ]
    );
}

/// Verifies: REQ-SEC-135. Technique: partition. Oracle: specification
/// (Q-591: an app is class A, whose walls are its unit's and its own).
#[test]
fn an_app_and_a_program_of_the_person_s_are_class_a() {
    let calculator = apps::of_id("de.ts13.atomos.Calculator").expect("the Calculator's row");
    for user in [User::App(calculator.index), User::Person(PersonCase::Files)] {
        let program = ProgramManifest {
            user,
            ..ProgramManifest::new("app-x", "An app")
        };
        assert_eq!(program.class(), Class::App);
        assert!(!program.enforced(), "no profile of files holds an app");
    }
}
