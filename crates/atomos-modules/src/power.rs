// SPDX-License-Identifier: Apache-2.0

//! `power` -- the power service on every machine, whatever its image
//! (decision 0202, roadmap M12.104).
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
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Kind, Network, ProgramManifest, Restart, Root, User};

use crate::systemd::{self, Framing, Listening, Service};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("power");

/// The power service's unit and socket, without `.service` and
/// `.socket` (decision 0202).
pub const SERVICE: &str = "atomos-power";

/// Of `/sys`, what the power service writes (decision 0202), a path a line
/// below its comments: the program's own file, which its tests hold every
/// place a row writes below, read as it is -- no crate but the program's
/// names a power setting's file, and the build does not link the program.
const WRITABLE: &str = include_str!("../../atomos-power/data/writable");

/// The module.
#[derive(Debug)]
pub struct Power;

impl Module for Power {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The convention it writes its units through.
        &[systemd::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::POWER,
            mode: 0o755,
        }]
    }

    /// For every machine (Q-631, roadmap M12.104): what it writes is the
    /// hardware's to decide, never the configuration's.
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field, and not conditional (§11b): a machine whose battery
        // empties with nothing to power it off loses what it was doing.
        Ok(vec![step()])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        systemd::install(build.image, ID, &power())
    }
}

/// The step that lays the power service: its unit and its socket's.
fn step() -> Step {
    systemd::written_by(&power()).into_iter().fold(
        Step::new(
            ID,
            "Install the power service: the power profiles and the empty battery's power-off",
            crate::limits::WRITES,
        ),
        Step::writes,
    )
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
/// one; systemd's manager takes the power-off from root alone. Local
/// sockets and netlink -- the kernel's announcements of a power supply --
/// and no network. Watched by systemd: the loop that reads the battery says
/// it is alive each round, at least each minute, and a hang is a restart;
/// a failure is one too, within systemd's start limit, past which the
/// socket fails and its callers say the service is not there. It keeps the
/// profile a person chose under `/var/lib/atomos-power`, a gap of the state
/// model ([`atomos_config::state::GAPS`]): lost at a start, the machine is
/// balanced.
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
        netlink: true,
        // No device of any kind: its knobs and batteries are sysfs files.
        private_devices: true,
        writable: WRITABLE
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect(),
        directories: atomos_program_manifest::Directories {
            state: vec![SERVICE.to_owned()],
            ..atomos_program_manifest::Directories::default()
        },
        watchdog: Some("120s".to_owned()),
        ..ProgramManifest::new(
            SERVICE,
            "The power profiles and the empty battery's power-off",
        )
        .program(&atomos_programs::POWER, &[])
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Agent)
    .wanted_by("multi-user.target");
    service.listening = Some(Listening {
        path: atomos_config::expectations::POWER_SOCKET.to_owned(),
        framing: Framing::Stream,
        mode: 0o666,
        owner: None,
    });
    service
}
