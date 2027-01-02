// SPDX-License-Identifier: Apache-2.0

//! atomos-network-manager started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-network-manager started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_network_manager_lists_its_profiles_on_a_full_place",
    laid: profile_laid,
    served: profile_served,
}];

/// That the rows here are the table's for atomos-network-manager.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-network-manager, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-network-manager", ROWS);
}

// The atomos Network Manager's profiles: its start (`program::serve`)
// takes them up (`program::profiles_at`) once its kernel is reached; it
// saves one only as a person keeps it, a later act.

fn kept_profile() -> atomos_network_manager::profile::Profile {
    use atomos_network_manager::profile::{Kind, Owner, Profile, Wired};
    Profile {
        name: "Dock".to_owned(),
        owner: Owner::User(1000),
        autoconnect: true,
        kind: Kind::Wired(Wired {
            card: atomos_network_plan::InterfaceName::try_from("enp0s31f6".to_owned())
                .expect("a card's name"),
        }),
    }
}

fn profile_laid(place: &Path) {
    atomos_network_manager::profile::store::Profiles::new(place)
        .save(&kept_profile())
        .expect("a profile kept");
}

fn profile_served(place: &Path) {
    use atomos_network_manager::profile::layer::Retained;
    use atomos_network_manager::profile::store::Profiles;
    let mut said = atomos_journal::Recording::default();
    let layer = atomos_network_manager::program::profiles_at(
        Some(&Profiles::new(place)),
        &Retained::default(),
        &atomos_network_plan::Plan::default(),
        &mut said,
    );
    let profiles: Vec<_> = layer.kept().cloned().collect();
    assert_eq!(profiles, [kept_profile()], "{said:?}");
    full_place::nothing_erred(&said).unwrap_or_else(|erred| panic!("{erred:?}"));
}
