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
use atomos_config::memory::{BUS_ALL_CONNECTIONS, BUS_CONNECTIONS, BUS_QUEUE};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("bus");

/// Debian's system bus.
const PACKAGE: &str = "dbus";

/// The bus's limits, read with its policies (`system.d`): what it keeps
/// of one connection, of one account and of all of them.
pub const LIMITS: &str = "/etc/dbus-1/system.d/atomos-limits.conf";

/// What the bus keeps, bounded (decision 0354, amended 2026-12-30): the
/// bus stands on the protected list, out of the kernel's out-of-memory
/// killer's reach, so what it holds for others is bounded here or by
/// nothing. Debian's `system.conf` leaves `dbus-daemon`'s own limits --
/// 127 MiB queued to a connection and as much read from it, a message of
/// 32 MiB, 256 connections an account, 2 048 in all -- which let one
/// account that reads nothing make the bus hold more than a small machine
/// has.
///
/// - **A connection's queue, what is read from it and a message**
///   ([`BUS_QUEUE`] each: `max_outgoing_bytes`, `max_incoming_bytes`,
///   `max_message_size`). A queue beyond it refuses its sender with
///   `LimitsExceeded` and a signal is not sent to it; what is read from a
///   connection beyond it waits in its socket; a larger message ends its
///   sender's connection.
/// - **An account's connections** ([`BUS_CONNECTIONS`],
///   `max_connections_per_user`) and **all of them**
///   ([`BUS_ALL_CONNECTIONS`], `max_completed_connections`).
///
/// A connection so holds at most 4 MiB of the bus's memory -- its queue
/// and what is read from it, each with one message beyond -- an account
/// 384 MiB and all of them 768 MiB; and each connection's share ends with
/// its process, which the killer may take.
#[must_use]
pub fn limits_text() -> String {
    format!(
        "<?xml version=\"1.0\"?>\n\
         <!-- Written by atomos: what the bus keeps, bounded (decision 0354). -->\n\
         <busconfig>\n  \
         <limit name=\"max_outgoing_bytes\">{BUS_QUEUE}</limit>\n  \
         <limit name=\"max_incoming_bytes\">{BUS_QUEUE}</limit>\n  \
         <limit name=\"max_message_size\">{BUS_QUEUE}</limit>\n  \
         <limit name=\"max_connections_per_user\">{BUS_CONNECTIONS}</limit>\n  \
         <limit name=\"max_completed_connections\">{BUS_ALL_CONNECTIONS}</limit>\n\
         </busconfig>"
    )
}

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
/// service accounts are not known until the build makes them in the image
/// -- each is the one its name leads to, or the next free one where a
/// package's account holds that (`account::install`) -- so a `<policy>` of
/// one of them is set aside here, as the compiler sets aside a user the
/// machine does not have, and read whole all the same.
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
        // over is not one this project builds. Its limits are read as its
        // policies are, by the bus's own compiler.
        compiled_policy(ID, LIMITS, &limits_text())?;
        Ok(vec![apt::installing(
            Step::new(ID, "Install the system bus (dbus)", crate::limits::INSTALLS),
            [PACKAGE],
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::of([PACKAGE])?)?;
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: LIMITS.to_owned(),
                contents: limits_text(),
                because: "the bus stands out of the killer's reach: what it keeps, bounded \
                          (decision 0354)"
                    .to_owned(),
            },
        )
    }
}
