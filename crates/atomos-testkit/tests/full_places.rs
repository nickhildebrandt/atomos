// SPDX-License-Identifier: Apache-2.0

//! The table of every program of atomos's that keeps something
//! (`atomos_testkit::full_place::KEPT`, startsonfullplace), held whole:
//! every service of atomos's table of programs is in it or in
//! `KEEPS_NOTHING`, every place the state model keeps on a pool and every
//! place of the home a session's program writes is somebody's row or named
//! foreign. Each row is started by its program's own target `full_place`,
//! which holds its rows to the table; what only a machine gives, the QEMU
//! test `full_place::MACHINE` names.

use std::process::ExitCode;

use atomos_testkit::full_place::{self, Held, KEEPS_NOTHING, KEPT, Place};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(&[], TESTS)
}

const TESTS: &[Test] = &[
    Test {
        name: "every_service_of_atomos_s_is_in_the_table_once",
        body: every_service_of_atomos_s_is_in_the_table_once,
    },
    Test {
        name: "every_place_the_state_model_keeps_is_a_row_s_or_foreign",
        body: every_place_the_state_model_keeps_is_a_row_s_or_foreign,
    },
    Test {
        name: "every_place_of_the_home_a_session_program_writes_is_a_row_s_or_foreign",
        body: every_place_of_the_home_a_session_program_writes_is_a_row_s_or_foreign,
    },
    Test {
        name: "every_row_is_started_by_its_program_s_own_target",
        body: every_row_is_started_by_its_program_s_own_target,
    },
    Test {
        name: "the_machine_the_table_names_is_a_test_of_the_machine_s",
        body: the_machine_the_table_names_is_a_test_of_the_machine_s,
    },
    Test {
        name: "a_target_cargo_test_leaves_out_is_no_full_place_target",
        body: a_target_cargo_test_leaves_out_is_no_full_place_target,
    },
];

/// The workspace's crates, beside this one.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

/// The places the state model keeps whose keeper is no program of
/// atomos's, each with whose it is.
const FOREIGN_STATE: &[(&str, &str)] = &[
    ("kea", "Kea's leases"),
    (
        "systemd/timers",
        "systemd's own, the persistent timers' stamps",
    ),
    ("bluetooth", "BlueZ's bonds"),
    ("postgresql", "PostgreSQL's databases"),
    (
        "NetworkManager",
        "NetworkManager's secret key and leases, a gap of the state model's",
    ),
    (
        "systemd/random-seed",
        "systemd's seed for the kernel's entropy pool, a gap of the state model's",
    ),
    (
        "systemd/credential.secret",
        "systemd's host key for credentials, a gap of the state model's",
    ),
];

/// The places of a person's home a session's program writes whose writer
/// is no program of atomos's.
const FOREIGN_HOME: &[(&str, &str)] = &[(".local/state/wireplumber", "WirePlumber's state")];

/// Every service of atomos's table of programs is in [`KEPT`] or in
/// [`KEEPS_NOTHING`], and in only one of them; and each program either
/// names is a service of the table.
fn every_service_of_atomos_s_is_in_the_table_once() {
    let services: Vec<&str> = atomos_programs::PROGRAMS
        .iter()
        .filter(|program| program.role == atomos_programs::Role::Service)
        .map(|program| program.name)
        .collect();
    for service in &services {
        let kept = KEPT.iter().any(|kept| kept.program == *service);
        let nothing = KEEPS_NOTHING.iter().any(|(program, _)| program == service);
        assert!(
            kept != nothing,
            "{service}: in the table of what is kept {kept}, of what keeps nothing {nothing} -- \
             a service is in one of them"
        );
    }
    for named in KEPT
        .iter()
        .map(|kept| kept.program)
        .chain(KEEPS_NOTHING.iter().map(|(program, _)| *program))
    {
        assert!(
            services.contains(&named),
            "{named} is no service of atomos's table of programs"
        );
    }
}

/// Every place the state model keeps on a pool (`PLACES`, and a module's
/// dataset of its own) and every gap it names (`GAPS`: a state directory
/// an image may carry, kept nowhere yet) is the place of a row of [`KEPT`]
/// or named foreign, with whose it is: a unit's `StateDirectory=` the
/// model keeps or names a gap is red here until it is in the table.
fn every_place_the_state_model_keeps_is_a_row_s_or_foreign() {
    use atomos_config::state::{GAPS, OWN_DATASETS, PLACES};
    let kept: Vec<&str> = PLACES
        .iter()
        .map(atomos_config::state::Place::directory)
        .chain(OWN_DATASETS.iter().map(|unkept| unkept.directory))
        .chain(GAPS.iter().map(|gap| gap.directory))
        .collect();
    for directory in &kept {
        let own = KEPT.iter().any(|row| row.place == Place::State(directory));
        let foreign = FOREIGN_STATE.iter().any(|(place, _)| place == directory);
        assert!(
            own != foreign,
            "/var/lib/{directory}: a row's {own}, foreign {foreign} -- one of them"
        );
    }
}

/// Every place of a person's home a program of the session writes
/// (`atomos_programs::SESSION_HOME_PLACES`, `SOUND_HOME_PLACES`) is the
/// place of a row of [`KEPT`] or named foreign.
fn every_place_of_the_home_a_session_program_writes_is_a_row_s_or_foreign() {
    let written = atomos_programs::SESSION_HOME_PLACES
        .iter()
        .flat_map(|places| places.iter())
        .chain(atomos_programs::SOUND_HOME_PLACES.iter())
        .filter(|place| place.writes);
    for place in written {
        let path = format!("{}/{}", place.base.directory(), place.name);
        let own = KEPT
            .iter()
            .any(|row| matches!(row.place, Place::Home(home) if home == path));
        let foreign = FOREIGN_HOME.iter().any(|(home, _)| *home == path);
        assert!(
            own != foreign,
            "~/{path}: a row's {own}, foreign {foreign} -- one of them"
        );
    }
}

/// Every row of [`KEPT`] is started: its program's crate declares the
/// target `full_place` without the test harness (`harness = false`, its
/// main `full_place::run`), run by `cargo test` and from its own file,
/// and that target names the row and holds its rows to the table
/// (`full_place::held_by`). A row whose program has no such target, or
/// whose target does not name it, is red here -- never a row no target
/// runs, which `held_by` could not see.
fn every_row_is_started_by_its_program_s_own_target() {
    for kept in KEPT {
        let Held::Row(name) = kept.held else {
            continue;
        };
        let program = format!("{CRATES}/{}", kept.program);
        let manifest = std::fs::read_to_string(format!("{program}/Cargo.toml"))
            .unwrap_or_else(|why| panic!("{}'s manifest: {why}", kept.program));
        assert!(
            a_full_place_target(&manifest),
            "{}'s manifest declares no [[test]] full_place with harness = false, which its row \
             {name} is started by",
            kept.program
        );
        let target = std::fs::read_to_string(format!("{program}/tests/full_place.rs"))
            .unwrap_or_else(|why| panic!("{}'s target full_place: {why}", kept.program));
        assert!(
            target.contains(&format!("name: \"{name}\"")),
            "{}'s target full_place names no row {name}",
            kept.program
        );
        assert!(
            target.contains(&format!("full_place::held_by(\"{}\", ROWS)", kept.program)),
            "{}'s target full_place does not hold its rows to the table",
            kept.program
        );
    }
}

/// Whether `manifest` declares the target `full_place`: a table
/// `[[test]]` of it with `name = "full_place"` and `harness = false`, not
/// left out of `cargo test` -- by `test = false`, or by
/// `required-features`, which a plain `cargo test` skips the target for
/// without a word -- and read from no other file than
/// `tests/full_place.rs` (`path =`). Each line is read without its spaces
/// and without a comment after it, as TOML reads it: `test=false` and
/// `test = false # why` are the same key as `test = false`.
fn a_full_place_target(manifest: &str) -> bool {
    format!("\n{manifest}").split("\n[").any(|table| {
        let lines: Vec<String> = table
            .lines()
            .map(|line| {
                line.split('#')
                    .next()
                    .unwrap_or_default()
                    .chars()
                    .filter(|character| !character.is_whitespace())
                    .collect()
            })
            .filter(|line: &String| !line.is_empty())
            .collect();
        let has = |wanted: &str| lines.iter().any(|line| line == wanted);
        let path = lines.iter().find(|line| line.starts_with("path="));
        lines.first().is_some_and(|first| first == "[test]]")
            && has("name=\"full_place\"")
            && has("harness=false")
            && !has("test=false")
            && !lines
                .iter()
                .any(|line| line.starts_with("required-features"))
            && path.is_none_or(|path| path == "path=\"tests/full_place.rs\"")
    })
}

/// The test [`full_place::MACHINE`] names, by its path in `atomos-cli`'s
/// target `qemu`, is there: a test of that name in the module's file.
/// A test renamed or moved is red here, never a table naming a test that
/// is no longer run.
fn the_machine_the_table_names_is_a_test_of_the_machine_s() {
    let (module, test) = full_place::MACHINE
        .rsplit_once("::")
        .expect("a test's path: <module>::<test>");
    let file = format!(
        "{CRATES}/atomos-cli/tests/qemu/{}.rs",
        module.replace("::", "/")
    );
    let source = std::fs::read_to_string(&file)
        .unwrap_or_else(|why| panic!("{}'s module, {file}: {why}", full_place::MACHINE));
    assert!(
        source.contains(&format!("#[test]\nfn {test}() {{")),
        "{file} has no test {test}: full_place::MACHINE names it"
    );
}

/// A `[[test]] full_place` table is the rows' target only where a plain
/// `cargo test` runs it from its own file: the table as the programs write
/// it is, first in its manifest or after a table before it, and the same
/// table of another name, left out of `cargo test` (`test = false`, with or
/// without its spaces or a comment after it, `required-features`) or read
/// from another file (`path =`) is not.
fn a_target_cargo_test_leaves_out_is_no_full_place_target() {
    let table = |name: &str, extra: &str| {
        format!(
            "[[test]]\n# its rows\nharness = false\nname = \"{name}\"\n{extra}\n[dependencies]\n"
        )
    };
    let after_a_package = |name: &str, extra: &str| {
        format!("[package]\nname = \"atomos-x\"\n\n{}", table(name, extra))
    };
    for manifest in [
        table("full_place", ""),
        after_a_package("full_place", ""),
        after_a_package("full_place", "path = \"tests/full_place.rs\"\n"),
    ] {
        assert!(a_full_place_target(&manifest), "refused:\n{manifest}");
    }
    for manifest in [
        after_a_package("program", ""),
        table("program", ""),
        after_a_package("full_place", "test = false\n"),
        after_a_package("full_place", "test=false\n"),
        after_a_package("full_place", "test = false # not now\n"),
        after_a_package("full_place", "required-features = [\"fault-injection\"]\n"),
        after_a_package("full_place", "path = \"tests/other.rs\"\n"),
    ] {
        assert!(
            !a_full_place_target(&manifest),
            "taken as the rows' target:\n{manifest}"
        );
    }
}
