// SPDX-License-Identifier: Apache-2.0

//! The consoles put back on a desktop machine's screen (decision 0269
//! point 3): the unit that does it as a failure or atomos Setup asks,
//! the one a halting unit's failure starts, which the halt waits for, and
//! the drop-ins that start the first before what the rescue modes and
//! atomos Setup say.

use atomos_config::schema::desktop::{
    CONSOLES_HALTED_UNIT, CONSOLES_UNIT, CONSOLES_WORD, RESCUE_UNITS,
};
use atomos_modulekit::module::Error;
use atomos_program_manifest::{
    Device, Enforcement, Kind, Output, ProgramManifest, Restart, Root, User,
};

use super::ID;
use crate::systemd::{self, Service};

/// The drop-in over each unit the consoles' unit is started before --
/// [`RESCUE_UNITS`] and atomos Setup's -- without `.conf`.
pub const CONSOLES_DROP_IN: &str = "20-atomos-consoles";

/// The units [`consoles`]'s unit is started before, by the drop-in
/// [`CONSOLES_DROP_IN`] over each, so that every word they say is read on
/// the screen (decision 0269 point 3): what emergency and rescue mode say
/// ([`RESCUE_UNITS`]), and atomos Setup's install program's service, which
/// is no failure, and whose every line -- each disk it writes over, why it
/// stops and the way out -- would otherwise go to no screen (the point as
/// amended 2026-12-28, the coordinator's ruling C27-b).
pub(super) fn consoles_first() -> Vec<String> {
    RESCUE_UNITS
        .iter()
        .map(|unit| (*unit).to_owned())
        .chain([format!("{}.service", crate::setup::SERVICE)])
        .collect()
}

/// The unit that puts every console back on the screen of a desktop
/// machine, whose kernel line keeps them off it until the compositor shows
/// the session (decision 0269): `atomos-init`'s one word, run once as root
/// with no capability and the first framebuffer alone of the devices, by
/// its number ([`Root::Consoles`]), what it says on the console as well, and none of
/// systemd's default dependencies -- emergency mode, which runs where the
/// boot's own units failed, starts it all the same. What starts it is a
/// failure -- emergency and rescue mode ([`RESCUE_UNITS`]) and the login
/// screen's compositor once it failed for good, a session's giving the
/// screen to the login screen -- and atomos Setup's start, by the drop-in
/// [`CONSOLES_DROP_IN`]. A shutdown ends it, as it ends every unit of the
/// boot's: a login screen that fails as an ordinary power-off stops it
/// queues a start the shutdown cancels, and nothing is put on the screen.
#[must_use]
pub fn consoles() -> Service {
    consoles_run_by(CONSOLES_UNIT, Enforcement::Unprofiled)
}

/// The unit that puts every console back on the screen where a unit whose
/// failure halts the machine fails ([`CONSOLES_HALTED_UNIT`],
/// [`systemd::Halted`]): [`consoles`]'s program, started for that one
/// reason, so that its start says why and nothing is asked of systemd's
/// manager. A shutdown waits for it rather than ends it
/// ([`systemd::AtShutdown::Awaited`]): the halt is a shutdown, queued
/// after the start the failed unit asks of this one, and would cancel it.
/// It runs under its `AppArmor` profile, enforced: its loader, which a
/// shutdown waits for as well, loads it as the failure starts the unit,
/// and the unit never runs unconfined (roadmap M4.9).
#[must_use]
pub fn consoles_halted() -> Service {
    // Its profile's trace is whole -- the halting desktop's, the profile
    // in complain mode -- and it runs under it, never unconfined.
    let mut service = consoles_run_by(CONSOLES_HALTED_UNIT, Enforcement::Enforced);
    service.at_shutdown = systemd::AtShutdown::Awaited;
    service
}

/// The consoles' program as the unit `unit` runs it, as root, none of
/// systemd's default dependencies, its `AppArmor` profile as `apparmor`
/// says.
fn consoles_run_by(unit: &str, apparmor: Enforcement) -> Service {
    let mut service = Service::declared(ProgramManifest {
        apparmor,
        kind: Kind::Oneshot,
        user: User::Root(Root::Consoles),
        restart: Restart::Never,
        devices: vec![Device::Framebuffer],
        standard_error: Output::JournalAndConsole,
        ..ProgramManifest::new(
            unit.trim_end_matches(".service"),
            "Put every console back on the screen",
        )
        .program(&atomos_programs::INIT, &[CONSOLES_WORD])
    });
    service.ordering = systemd::Ordering::Early;
    service
}

/// [`consoles`]'s unit and [`consoles_halted`]'s, and over each of
/// [`consoles_first`] the drop-in that starts the first before them: before
/// what emergency and rescue mode say (the `hardening` module's
/// `MESSAGE_DROP_IN`) and before atomos Setup's first line, so that every
/// word they say, and every word before it, is read on the screen.
pub(super) fn consoles_laid(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemd::install(image, ID, &consoles())?;
    systemd::install(image, ID, &consoles_halted())?;
    for unit in &consoles_first() {
        systemd::change(
            image,
            &systemd::Changed {
                unit,
                layer: None,
                name: CONSOLES_DROP_IN,
                because: &[
                    "The consoles on the screen first (decision 0269): every word said",
                    "here -- what the mode says, atomos Setup's lines -- is read there.",
                ],
                description: None,
                requires: &[],
                after: &[CONSOLES_UNIT],
                bound_to: &[],
                wants: &[CONSOLES_UNIT],
                part_of: &[],
                start_before: &[],
                start: &[],
                then: &[],
                credentials: &[],
                environment: &[],
                groups: &[],
                stop: &[],
                reloaded: &[],
                reload_cleared: false,
                logs: None,
            },
        )?;
    }
    Ok(())
}
