// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's unit, as the Console holds the owner of the service's name
//! to it (R22.35) and as the session bus starts the service by it: one name,
//! the program's. The unit itself is a unit of the person's service
//! manager, which the desktop module writes and scores
//! (`atomos_modules::desktop::console_host_unit`): a unit is written by the
//! `systemd` module alone.

/// The activation file the image lays, which has the bus start the service
/// through the person's service manager.
const ACTIVATION: &str = include_str!("../data/de.ts13.atomos.ConsoleHost.service");

/// Requirement: the unit the Console checks, the unit the bus starts and
/// the unit the image lays are one, named by the program (the coordinator's
/// ruling of 2026-12-22; atomos's one table of programs). Technique: an
/// inspection of the names. Oracle: the table's facts of the service: its
/// name, its role's place and its name on the bus.
#[test]
fn the_unit_the_console_checks_is_the_one_the_bus_starts_and_the_image_lays() {
    let host = &atomos_programs::CONSOLE_HOST;
    assert_eq!(host.name, env!("CARGO_PKG_NAME"));
    assert_eq!(host.role, atomos_programs::Role::Service);
    assert_eq!(
        atomos_console_model::unit::HOST,
        format!("{}.service", host.name)
    );
    assert_eq!(
        host.identifier,
        Some(atomos_console_model::interface::NAME.word())
    );
    let settings: Vec<&str> = ACTIVATION
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        settings,
        [
            "[D-BUS Service]",
            &format!("Name={}", atomos_console_model::interface::NAME.word()),
            "Exec=/bin/false",
            &format!("SystemdService={}", atomos_console_model::unit::HOST),
        ]
    );
}
