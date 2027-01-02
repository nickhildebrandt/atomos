// SPDX-License-Identifier: Apache-2.0

//! atomos-power started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::{Priority, Recording};
use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-power started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_power_remembers_its_profile_on_a_full_place",
    laid: remembered_laid,
    served: remembered_served,
}];

/// That the rows here are the table's for atomos-power.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-power, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-power", ROWS);
}

// The power service: its start (`program::serve`, by its `Service::started`)
// reads the profile the person chose last and gives it to the firmware --
// a directory beside here stands in for sysfs; it keeps a profile only as
// a person or the firmware's key chooses one, a later act, its failure
// said.

fn remembered_laid(place: &Path) {
    // As the service keeps it: its word and a newline.
    std::fs::write(
        place.join("profile"),
        format!("{}\n", atomos_power::profile::Profile::Performance.word()),
    )
    .expect("the profile remembered");
}

fn remembered_served(place: &Path) {
    use atomos_power::machine::{PLATFORM_CHOICES, PLATFORM_PROFILE};
    use atomos_power::program::{Error, Pace, Places, serve};
    // A machine whose firmware offers the three profiles.
    let sysfs = tempfile::tempdir().expect("a sysfs of the test's");
    std::fs::create_dir_all(sysfs.path().join("firmware/acpi")).expect("the firmware's directory");
    std::fs::write(
        sysfs.path().join(PLATFORM_CHOICES),
        "low-power balanced performance\n",
    )
    .expect("the platform's choices");
    std::fs::write(sysfs.path().join(PLATFORM_PROFILE), "balanced\n").expect("its profile");
    let mut said = Recording::default();
    let status = serve(
        &Places {
            sysfs: sysfs.path().to_owned(),
            remembered: place.join("profile"),
            ..Places::machine()
        },
        Err(std::io::ErrorKind::NotConnected.into()),
        &mut atomos_journal::notify::Systemd::default(),
        // No announcements of the kernel's: the serve ends after its start.
        Err(Error::Ended),
        &mut said,
        Pace::MACHINE,
        &[],
    );
    assert_eq!(status, 1);
    let ended = format!("atomos-power: {}", atomos_error::said(&Error::Ended));
    let warned: Vec<&str> = said
        .entries
        .iter()
        .filter(|entry| entry.priority <= Priority::Warning)
        .map(|entry| entry.text.as_str())
        .collect();
    assert_eq!(warned, [ended.as_str()], "{said:?}");
    assert_eq!(
        std::fs::read_to_string(sysfs.path().join(PLATFORM_PROFILE))
            .expect("the platform profile")
            .trim(),
        "performance"
    );
}
