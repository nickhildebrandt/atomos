// SPDX-License-Identifier: Apache-2.0

//! `bus` -- the system bus, on every image (Q-165).
//!
//! NetworkManager, logind, the keyring and `systemctl` itself talk over
//! D-Bus, and until now an image had it only where a package that needs it
//! happened to pull it in -- a machine whose bus is there because something
//! else is, which is a dependency made in the shadow. Debian's own `dbus`,
//! the reference daemon, on every image: one bus, one way.
//!
//! And the one way a module proves a policy file of the system bus it
//! writes ([`compiled_policy`]): by the bus's own compiler, where its plan
//! is made, so that `atomos validate` refuses what the build would.

use atomos_bus_policy::{Accounts, Compiled, Policy, Scope, compile_text};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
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

/// `text`, the policy file `file` of the system bus that `module` writes,
/// compiled after the bus's defaults by the compiler the image build and
/// the bus's launcher run (`atomos_bus_policy::compiler`): what a module
/// asks in its `steps()` of every policy file a step it plans will write,
/// so that the plan fails where the build would (decision 0309's
/// precedent, the firewall's proof).
///
/// The accounts it is compiled with are base-passwd's, each with the id
/// every Debian image gives it (`root` is 0): the ids of atomos's own
/// service accounts are not known until the accounts' composer makes them
/// in the image -- each is the one its name leads to, or the next free one
/// where a package's account holds that (`atomos_composition`'s
/// `identifiers`) -- so a `<policy>` of one of them is set aside here, as
/// the compiler sets aside a user the machine does not have, and read whole
/// all the same.
///
/// # Errors
///
/// [`Error::Unsupported`] where the text does not compile, naming the file,
/// the line and why.
pub fn compiled_policy(module: ModuleId, file: &str, text: &str) -> Result<Compiled, Error> {
    let accounts = Accounts::of(
        atomos_config::accounts::PASSWD,
        atomos_config::accounts::GROUP,
    );
    compile_text(Policy::of(Scope::System), file, text, &accounts).map_err(|error| {
        Error::Unsupported {
            module,
            problem: format!(
                "{file}, the system bus's policy it would write, does not compile: {}",
                atomos_error::said(&error)
            ),
        }
    })
}

/// The module.
#[derive(Debug)]
pub struct Bus;

impl Module for Bus {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Bus {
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
