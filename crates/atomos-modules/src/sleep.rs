// SPDX-License-Identifier: Apache-2.0

//! `sleep` -- whether the machine may sleep (`sleep`).
//!
//! A machine that works through the night -- a laptop running tests with its
//! lid shut, a kiosk nobody touches, a box under a desk -- must not suspend
//! because its lid closed, a key was pressed or nothing happened for a while.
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
//! A machine that may sleep gets neither file: it sleeps as the system it
//! is built from does. It gets one service instead, `atomos-resident`,
//! which holds every file the way to sleep and back reads in memory, so
//! that no step of it waits for a disk that sleeps inside itself (decision
//! 0400): the list is derived from the finished image by the build
//! (`atomos-engine`'s `resident`), and the service holds it from early in
//! the boot to the machine's end.

use atomos_config::expectations::{SLEEP_CONFIGURATION, SLEEP_LOGIND, SLEEP_RESIDENT_UNIT};
use atomos_config::layers::Layer;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Kind, Limits, Network, ProgramManifest};

use crate::systemd::{self, Service};
use crate::systemfile::{self, SystemFile};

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

/// The input of the step that says which of the two it writes.
const HELD: &str = "held";

/// The service that holds the way to sleep and back in memory (decision
/// 0400): a user of the moment with no capability and no network -- a local
/// socket alone, systemd's, told that it holds --, which
/// the kernel holds to [`atomos_resident::list::BOUND`] bytes of locked
/// memory; its memory the bound and the program; one process of one
/// thread. Ready once it holds, and wanted by the machine's ordinary start;
/// in the agents' layer, beside what else looks after the machine, so that
/// what it holds is the base's and no workload's.
#[must_use]
pub fn resident() -> Service {
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Notify,
        limits: Limits {
            // What it locks, and room for the program beside it.
            memory: Some(format!("{}M", atomos_resident::list::BOUND / MIB + 16)),
            tasks: Some(1),
            locked: Some(atomos_resident::list::BOUND.to_string()),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            SLEEP_RESIDENT_UNIT.trim_end_matches(".service"),
            "Hold every file the way to sleep and back reads in memory",
        )
        .program(&atomos_programs::RESIDENT, &[])
        // The one socket it opens: systemd told it holds (`sd_notify`).
        .reaching(Network::Unix)
    });
    service.layer = Layer::Agent;
    service.before = WAY.iter().map(|&unit| unit.to_owned()).collect();
    service.wanted_by = vec!["multi-user.target".to_owned()];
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
        &[systemfile::ID, systemd::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::RESIDENT,
            mode: 0o755,
        }]
    }

    /// Where the way to sleep and back is held: a machine of hardware
    /// that may sleep (decision 0400).
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.holds_the_way_to_sleep()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for SleepModule {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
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
            return Ok(vec![step.with(HELD, "yes").declared("sleep", declared)]);
        }
        // A virtual machine that may sleep: the system's own sleep, nothing
        // of atomos's written and nothing held.
        if config.may_sleep() {
            return Ok(Vec::new());
        }
        Ok(vec![
            Step::new(
                ID,
                "Never sleep: lid, keys and idling ignored",
                crate::limits::WRITES,
            )
            .writes(Place::path(SLEEP_LOGIND))
            .writes(Place::path(SLEEP_CONFIGURATION))
            .with(HELD, "no")
            .declared("sleep", declared),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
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
