// SPDX-License-Identifier: Apache-2.0

//! The power service on every machine, whatever its image (decision 0202,
//! roadmap M12.104): the part of [`super`] that lays it.
//!
//! **Power is managed by what the hardware has, never by a machine's
//! role** (Q-631): whether a machine is a server, a desktop or a kiosk
//! cannot be known (D-20261223-0828), and a laptop runs whatever image its
//! owner chose. So `atomos-power` runs on every machine, laid by this
//! module and by no other: the power profiles written to the processors'
//! and the firmware's settings, the low battery's hold of power-saver, and
//! the empty battery's power-off (roadmap M22.73) -- the one guard a
//! machine on battery has, whether anyone is logged in or not.
//!
//! **The hardware decides what it does, not this module.** The program is
//! the same on every image and its units are the same bytes: where a
//! machine has no battery and nobody chose or holds a profile -- a server,
//! a virtual machine, a desktop never switched -- it writes nothing and its
//! state says `defaults`; a machine without a setting to write, such as a
//! build VM, offers no profile at all.
//!
//! **Asked over systemd's socket.** The Settings and the settings daemon of
//! a desktop session ask it (they name it among their needs in the table of
//! programs); any other caller may read it as they do. A desktop's session
//! starts after it, so that the row of the boot is written before the
//! desktop's first frame (the desktop module's session unit).
//!
//! What its units are, and why, is [`power`]'s.

use atomos_config::layers::Layer;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Owner;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Kind, Network, Patience, ProgramManifest, Restart, Root, Shown, User,
};

use crate::systemd::{self, Framing, Listening, Service, Stage};
use crate::tries::{STOPPED, TRIED};

/// The power service's unit and socket, without `.service` and
/// `.socket` (decision 0202).
pub const SERVICE: &str = "atomos-power";

/// Where the power service keeps the profile a person chose: a directory
/// the image carries, root's, made once as the image is laid, as the
/// clock's is (the time module's) -- never by systemd at each start, which
/// a `StateDirectory=` would give its owner and mode again (§3, "A
/// state is set once").
const KEPT: &str = "/var/lib/atomos-power";

/// Of `/sys`, what the power service writes (decision 0202), a path a line
/// below its comments: the program's own file, which its tests hold every
/// place a row writes below, read as it is -- no crate but the program's
/// names a power setting's file, and the build does not link the program.
const WRITABLE: &str = include_str!("../../../atomos-power/data/writable");

/// Which of the module's steps lays the power service: the input its
/// step carries, and its value.
const PART: (&str, &str) = ("part", "power");

/// Whether `step` is the one that lays the power service.
pub(super) fn is_its(step: &Step) -> bool {
    step.inputs.get(PART.0).map(String::as_str) == Some(PART.1)
}

/// Lays the power service's units and the directory it keeps its profile
/// in ([`KEPT`]): [`step`]'s work.
pub(super) fn laid(build: &mut Build<'_>) -> Result<(), Error> {
    build
        .image
        .directory(KEPT, 0o755, Owner::ROOT)
        .map_err(|error| Error::tree(super::ID, "where the power profile is kept", error))?;
    systemd::install(build.image, super::ID, &power())
}

/// The step that lays the power service: its unit and its socket's. Not
/// a field, and not conditional (§11b): a machine whose battery empties
/// with nothing to power it off loses what it was doing. Of the image it
/// reads the preset alone, which it adds its line to (Q-106): what it
/// writes is the service's own, and no other step's file goes into it.
pub(super) fn step() -> Step {
    systemd::written_by(&power())
        .into_iter()
        .fold(
            systemd::presets::deciding(Step::new(
                super::ID,
                "Install the power service: the power profiles and the empty battery's power-off",
                crate::limits::WRITES,
            )),
            Step::writes,
        )
        .writes(Place::path(KEPT))
        .with(PART.0, PART.1)
}

/// The power service (decision 0202, roadmap M12.50, M12.104, M22.73): the
/// power profiles written to the processors' and the firmware's knobs, the
/// low battery's hold of power-saver, and the empty battery's power-off,
/// served as `de.ts13.atomos.Power` to whoever asks -- the Settings and the
/// settings daemon of a desktop session among them.
///
/// **Its socket is systemd's.** `atomos-power.socket` listens on
/// [`atomos_config::expectations::POWER_SOCKET`] from `sockets.target` on, a stream
/// socket for Varlink's messages (decision 0136), everybody's to connect
/// to -- the service judges each caller by the user the kernel names --
/// and hands it to the service as its standard input. A connection made
/// while the service is not running waits in the socket's queue until it
/// is, and starts it where it is stopped: no caller tries again
/// (D-20261223-0720-2). Started at boot all the same: the row of the boot
/// is written before it says it is ready, and the empty battery's guard
/// runs whether anyone asks or not.
///
/// **As root, without a capability** ([`Root::Power`]): the knobs are
/// root's files under `/sys`, read-only under `ProtectKernelTunables=` but
/// the processors' directory and the platform profile, where a machine has
/// one; systemd's manager takes the power-off from root over the system
/// bus without asking polkit, which no image runs, and the unit says so
/// (`X-AtomosManagerByBus=`, decision 0327's table). Of `/run` it sees one
/// of its own (decision 0327): the notify socket, the bus's directory, and
/// logind's records of the sessions and the users read-only
/// ([`atomos_program_manifest::SESSION_RECORDS`]), by which it judges who
/// is in front of the machine -- never the manager's private socket. Local
/// sockets and netlink -- the kernel's announcements of a power supply --
/// and no network. Watched by systemd: the loop that reads the battery says
/// it is alive each round, at least each minute, and a hang is a restart;
/// a failure is one too, within its start limit -- a start that hangs is
/// ended at its try's timeout and tried [`TRIED`]'s count of times --,
/// past which the socket fails and its callers say the service is not
/// there. It keeps the profile a person chose in `/var/lib/atomos-power`,
/// writable to it alone where the image carries it (`ReadWritePaths=-`), a
/// gap of the state model ([`atomos_config::state::GAPS`]): lost at a
/// start, the machine is balanced.
///
/// **In the agent's layer** (decision 0152, [`Layer::Agent`]): the empty
/// battery's guard looks after the machine, as the health watchers beside
/// it do, so it stands under the base's floor and ahead of a busy
/// workload -- never in the workload a kiosk's browser or k3s fills, which
/// is throttled and reclaimed first, so that a leak above cannot stall it
/// past its watchdog or its power-off.
#[must_use]
pub fn power() -> Service {
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Notify,
        user: User::Root(Root::Power),
        restart: Restart::OnFailure,
        start_patience: Some(Patience::Tried(TRIED)),
        stopped: STOPPED,
        families: vec![atomos_program_manifest::AddressFamily::Netlink],
        // No device of any kind: its knobs and batteries are sysfs files.
        private_devices: true,
        writable: WRITABLE
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .chain([format!("-{KEPT}")])
            .collect(),
        watchdog: Some("120s".to_owned()),
        // Who is in front of the machine, as logind records it: what the
        // service judges a change of the profile by (decision 0202 as
        // amended 2026-12-23). Never left out: systemd's own tmpfiles make
        // both directories at every start, before `sysinit.target`, which
        // the service comes after (decision 0327 as amended 2026-12-28).
        own_run: Some(
            atomos_program_manifest::SESSION_RECORDS
                .into_iter()
                .map(|path| Shown {
                    needed: true,
                    ..Shown::read(path)
                })
                .collect(),
        ),
        // Why each: a knob a profile writes, and who is in front of the
        // machine.
        reasons: WRITABLE
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                (
                    line.trim_start_matches('-').to_owned(),
                    "it writes the processors' or the firmware's power settings there, as the \
                     profile held asks"
                        .to_owned(),
                )
            })
            .chain(
                atomos_program_manifest::SESSION_RECORDS
                    .into_iter()
                    .map(|path| {
                        (
                    path.to_owned(),
                    "logind's records of who is in front of the machine, by which it judges a \
                     change of the profile"
                        .to_owned(),
                )
                    }),
            )
            .collect(),
        ..ProgramManifest::new(
            SERVICE,
            "The power profiles and the empty battery's power-off",
        )
        .program(&atomos_programs::POWER, &[])
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "the power profile is held, and an empty battery powers the machine off, whether or not \
         a person asks anything of it",
    );
    service.listening = Some(Listening {
        path: atomos_config::expectations::POWER_SOCKET.to_owned(),
        framing: Framing::Stream,
        mode: 0o666,
        owner: None,
    });
    service
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_program_manifest::Patience;

    use super::{STOPPED, TRIED, power};

    /// Requirement: a start of the power service that hangs is ended at its
    /// timeout and tried a counted number of times, then the unit fails for
    /// good, never started again for ever (the brief sessionhang,
    /// CONTRIBUTING §11d); its stop within seconds keeps the window a few
    /// minutes. Technique: the unit as written, each line once, and the
    /// bounds against the measurement. Oracle: measurement 0477 (the
    /// slowest of 462 starts, 1.28 s; of 38 stops, 0.10 s) and the unit as
    /// systemd.service(5) and systemd.unit(5) read it.
    #[test]
    fn a_start_of_the_power_service_that_hangs_is_given_up_after_its_tries() {
        let service = power();
        assert_eq!(service.program.start_patience, Some(Patience::Tried(TRIED)));
        assert_eq!(service.program.stopped, STOPPED);
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        crate::systemd::install(&mut image, super::super::ID, &service)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let written = image
            .read(&format!("/etc/systemd/system/{}.service", super::SERVICE))
            .map_or_else(|| panic!("its unit"), String::from_utf8_lossy);
        for line in [
            "TimeoutStartSec=30s",
            "TimeoutStartFailureMode=kill",
            "TimeoutStopSec=5s",
            "StartLimitIntervalSec=235s",
            "StartLimitBurst=5",
        ] {
            assert_eq!(
                written.lines().filter(|written| *written == line).count(),
                1,
                "{line} in:\n{written}"
            );
        }
        assert!(TRIED.each >= Duration::from_millis(12_800), "{TRIED:?}");
        assert!(STOPPED.bound() >= Duration::from_secs(1), "{STOPPED:?}");
    }
}
