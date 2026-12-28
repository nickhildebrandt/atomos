// SPDX-License-Identifier: Apache-2.0

//! `sleep` -- how a machine's power is managed: the power service on every
//! machine, and whether the machine may sleep (`sleep`).
//!
//! **The power service** ([`power`]; decision 0202, roadmap M12.104) runs
//! on every machine, whatever its image: the power profiles, the low
//! battery's hold of power-saver and the empty battery's power-off, each
//! where the hardware has it. Its step is the module's first, on every
//! machine, and no field turns it off.
//!
//! **Whether the machine may sleep.** A machine that works through the
//! night -- a laptop running tests with its lid shut, a kiosk nobody
//! touches, a box under a desk -- must not suspend because its lid closed,
//! a key was pressed or nothing happened for a while.
//! Two programs decide that, and each is told in its own drop-in, the place
//! systemd reads after its own defaults:
//!
//! - **logind** handles the lid and the keys: closed or pressed, it does
//!   nothing, docked or on its own power alike; idling does nothing either.
//!   The power key is left as it is: a person pressing it wants the machine
//!   off, which is not sleeping.
//! - **systemd's sleep configuration** says no kind of sleep is allowed at
//!   all, so whatever asks anyway -- a desktop's menu, `systemctl suspend`, a
//!   program of a package -- is told it is not available, rather than the
//!   machine going to sleep.
//!
//! Only `sleep: allowed` lets a machine sleep ([`Config::may_sleep`]); every
//! other machine gets both files. `sleep` is a choice on a machine that
//! provides nothing, refused there unwritten (`choice-not-written`); on one
//! that provides anything -- a network, a service of its own, a link's end,
//! its site's backups, SSH it serves to a person it holds no desktop session
//! for -- the machine never sleeps, which follows, and `sleep` written is
//! refused ([`atomos_config::choices`], decision 0100). So an absent `sleep`,
//! which only a machine that provides something builds with, gives both
//! files, as `sleep: never` does. The owner's answer to decision 0282's
//! section 9, F1 (2026-12-22), makes `sleep` a choice only where a person
//! sits at the machine; roadmap M3.180 is to build it, and until then it is
//! the choice of every machine that provides nothing.
//!
//! A machine with `sleep: allowed` gets neither file: it sleeps as the
//! system it is built from does. A machine of hardware that may sleep gets
//! one more service, `atomos-resident`, which holds every file the way to
//! sleep and back reads in memory, so that no step of it waits for a disk
//! that sleeps inside itself (decision 0400): the list is derived from the
//! finished image by the build (`atomos-engine`'s `resident`), and the
//! service holds it from early in the boot to the machine's end.

use atomos_config::expectations::{SLEEP_CONFIGURATION, SLEEP_LOGIND, SLEEP_RESIDENT_UNIT};
use atomos_config::layers::Layer;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Enforcement, Kind, Limits, Network, Patience, ProgramManifest};

use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};
use crate::tries::{STOPPED, TRIED};

pub mod power;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("sleep");

/// What logind does with the lid, the keys and idling: nothing.
const LOGIND_TEXT: &str = "\
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
HandleSuspendKey=ignore
HandleSuspendKeyLongPress=ignore
HandleHibernateKey=ignore
HandleHibernateKeyLongPress=ignore
IdleAction=ignore
";

/// No kind of sleep, whoever asks.
const SLEEP_TEXT: &str = "\
[Sleep]
AllowSuspend=no
AllowHibernation=no
AllowSuspendThenHibernate=no
AllowHybridSleep=no
";

/// The units of the way to sleep the service is ordered before: what holds
/// the way is up before the way is taken, and PID 1 keeps a unit loaded as
/// long as a loaded unit names it, so the sleep's units are never read
/// again from the disk as the machine goes to sleep.
const WAY: [&str; 3] = ["sleep.target", "suspend.target", "systemd-suspend.service"];

/// A mebibyte, the unit the service's memory is said in.
const MIB: u64 = 1024 * 1024;

/// What the holder of the way reads beside its own processes: its list,
/// and the trees every file the build lists lies in -- `/usr`, and
/// `/etc/systemd` for the sleep's settings, units and hooks; the loader's
/// cache every program reads already (`atomos-engine`'s `resident`).
const RESIDENT_READS: [&str; 3] = [
    atomos_resident_interface::list::PATH,
    "/usr",
    "/etc/systemd",
];

/// The input of the step that says which of the two it writes.
const HELD: &str = "held";

/// The service that holds the way to sleep and back in memory (decision
/// 0400): a user of the moment with no capability, no device and no
/// network -- a local socket alone, systemd's, told that it holds --, which
/// the kernel holds to [`atomos_resident_interface::list::BOUND`] bytes of locked
/// memory; its memory the bound and the program; one process of one
/// thread. Ready once it holds, and wanted by the machine's ordinary
/// start;
/// in the agents' layer, beside what else looks after the machine, so that
/// what it holds is the base's and no workload's. Under its own `AppArmor`
/// profile, enforced (decision 0323 as amended 2026-12-29; the
/// coordinator's rule that a new unit brings its own profile): it reads
/// its list and the files it names -- the image's programs, libraries and
/// units under `/usr`, and the sleep's settings, units and hooks under
/// `/etc/systemd` (`RESIDENT_READS`) -- and nothing else. Watched for a
/// sign of life, which its wait for the stop tells at each half of the
/// watchdog's time: a hang is said and the service started again
/// (D-20261224-1434-20).
#[must_use]
pub fn resident() -> Service {
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Notify,
        // A start that hangs is ended at its try's timeout and tried its
        // count of times, then the unit fails for good
        // ([`crate::tries::TRIED`]), never started again for ever.
        start_patience: Some(Patience::Tried(TRIED)),
        stopped: STOPPED,
        watchdog: Some(systemd::WATCHDOG.to_owned()),
        limits: Limits {
            // What it locks, and room for the program beside it.
            memory: Some(format!(
                "{}M",
                atomos_resident_interface::list::BOUND / MIB + 16
            )),
            tasks: Some(1),
            locked: Some(atomos_resident_interface::list::BOUND.to_string()),
            ..Limits::default()
        },
        readable: RESIDENT_READS.iter().map(|&path| path.to_owned()).collect(),
        // No device of any kind: what it holds are files.
        private_devices: true,
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new(
            SLEEP_RESIDENT_UNIT.trim_end_matches(".service"),
            "Hold every file the way to sleep and back reads in memory",
        )
        .program(&atomos_programs::RESIDENT, &[])
        // The one socket it opens: systemd told it holds (`sd_notify`).
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "what the way to sleep and back reads is in memory before the lid first closes, which no \
         request announces",
    );
    service.before = WAY.iter().map(|&unit| unit.to_owned()).collect();
    service
}

/// The module.
#[derive(Debug)]
pub struct SleepModule;

impl Module for SleepModule {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes the services' units and the sleep files
        // through.
        &[systemd::ID, systemfile::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &[
            Runs {
                program: &atomos_programs::POWER,
                mode: 0o755,
            },
            Runs {
                program: &atomos_programs::RESIDENT,
                mode: 0o755,
            },
        ]
    }

    /// The power service for every machine (Q-631, roadmap M12.104): what
    /// it writes is the hardware's to decide, never the configuration's.
    /// The way to sleep and back held where it is: a machine of hardware
    /// that may sleep (decision 0400).
    fn runs(&self, config: &Config, program: &atomos_programs::Program) -> bool {
        program.name != atomos_programs::RESIDENT.name || config.holds_the_way_to_sleep()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for SleepModule {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let mut steps = vec![power::step()];
        let declared = config.sleep.as_ref().map(at);
        if config.holds_the_way_to_sleep() {
            // What installing the service writes, the preset's line that
            // enables it among it, said as the unit module says it.
            let step = systemd::written_by(&resident()).into_iter().fold(
                systemd::presets::deciding(Step::new(
                    ID,
                    "Sleep: the way to sleep and back held in memory",
                    crate::limits::WRITES,
                )),
                Step::writes,
            );
            steps.push(step.with(HELD, "yes").declared("sleep", declared));
            return Ok(steps);
        }
        // A virtual machine that may sleep: the system's own sleep, nothing
        // of atomos's written and nothing held.
        if config.may_sleep() {
            return Ok(steps);
        }
        steps.push(
            Step::new(
                ID,
                "Never sleep: lid, keys and idling ignored",
                crate::limits::WRITES,
            )
            .writes(Place::path(SLEEP_LOGIND))
            .writes(Place::path(SLEEP_CONFIGURATION))
            .with(HELD, "no")
            .declared("sleep", declared),
        );
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if power::is_its(step) {
            return power::laid(build);
        }
        if step.inputs.get(HELD).is_some_and(|held| held == "yes") {
            return systemd::install(build.image, ID, &resident());
        }
        systemfile::install(
            build.image,
            &SystemFile {
                path: SLEEP_LOGIND.to_owned(),
                contents: LOGIND_TEXT.to_owned(),
                because: "sleep: the lid, the keys and idling".to_owned(),
            },
        )?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: SLEEP_CONFIGURATION.to_owned(),
                contents: SLEEP_TEXT.to_owned(),
                because: "sleep: no kind of sleep, whoever asks".to_owned(),
            },
        )
    }
}
