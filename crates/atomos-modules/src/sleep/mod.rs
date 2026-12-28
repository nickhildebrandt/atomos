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
//! **Whether the machine may sleep.** A machine that works through the night -- a laptop running tests with its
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
//! A machine with `sleep: allowed` gets neither file: it behaves as the system
//! it is built from does, and nothing of atomos's says otherwise.

use atomos_config::expectations::{SLEEP_CONFIGURATION, SLEEP_LOGIND};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;

use crate::systemd;
use crate::systemfile::{self, SystemFile};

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

/// The module.
#[derive(Debug)]
pub struct SleepModule;

impl Module for SleepModule {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes the power service's units and the
        // sleep files through.
        &[systemd::ID, systemfile::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::POWER,
            mode: 0o755,
        }]
    }

    /// For every machine (Q-631, roadmap M12.104): what the power service
    /// writes is the hardware's to decide, never the configuration's.
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for SleepModule {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let mut steps = vec![power::step()];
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
            .declared("sleep", config.sleep.as_ref().map(at)),
        );
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if power::is_its(step) {
            return power::laid(build);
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
