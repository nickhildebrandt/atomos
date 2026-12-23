// SPDX-License-Identifier: Apache-2.0

//! `bus` -- the system bus, on every image (Q-165).
//!
//! NetworkManager, logind, the keyring and `systemctl` itself talk over
//! D-Bus, and until now an image had it only where a package that needs it
//! happened to pull it in -- a machine whose bus is there because something
//! else is, which is a dependency made in the shadow. Debian's own `dbus`,
//! the reference daemon, on every image: one bus, one way.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("bus");

/// Debian's system bus.
const PACKAGE: &str = "dbus";

/// Its unit, as Debian ships it: started by its socket, and not restarted
/// when its daemon dies -- it names no `Restart=` -- so that what talks over
/// it orders itself after it, and stops before it.
pub const UNIT: &str = "dbus.service";

/// The module.
#[derive(Debug)]
pub struct Bus;

impl Module for Bus {
    fn id(&self) -> ModuleId {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [ModuleId] {
        &[apt::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field (§11b): a machine without the bus its services talk
        // over is not one this project builds.
        Ok(vec![apt::installing(
            Step::new(ID, "Install the system bus (dbus)", crate::limits::INSTALLS),
            [PACKAGE],
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::of([PACKAGE])?)
    }
}
