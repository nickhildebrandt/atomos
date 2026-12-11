// SPDX-License-Identifier: Apache-2.0

//! `sleep` -- whether the machine may sleep (`system.sleep`).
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
//! A machine that may sleep, the default, gets neither file: it behaves as
//! the system it is built from does, and nothing of atomos's says otherwise.

use atomos_config::expectations::{SLEEP_CONFIGURATION, SLEEP_LOGIND};
use atomos_config::schema::{Config, Sleep, System, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "sleep";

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
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let default = System::default();
        let system = config.system.as_ref().unwrap_or(&default);
        if system.sleep_or_default() != Sleep::Never {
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
            .declared("system.sleep", system.sleep.as_ref().map(at)),
        ])
    }

    fn run(&self, _step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        systemfile::install(
            build.image,
            &SystemFile {
                path: SLEEP_LOGIND.to_owned(),
                contents: LOGIND_TEXT.to_owned(),
                because: "system.sleep: the lid, the keys and idling".to_owned(),
            },
        )?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: SLEEP_CONFIGURATION.to_owned(),
                contents: SLEEP_TEXT.to_owned(),
                because: "system.sleep: no kind of sleep, whoever asks".to_owned(),
            },
        )
    }
}
