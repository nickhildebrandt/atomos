// SPDX-License-Identifier: Apache-2.0

//! `nss` -- every account found by asking systemd, on every image (Q-232,
//! decision 0317).
//!
//! A service that names no account of its own runs as one systemd makes up
//! for it while it runs, `DynamicUser=`; without systemd's module of the
//! name service switch nothing on the machine can say its name: a server
//! that asks who a client reaching it by peer is learns a number, and so do
//! `ps`, the journal and every other tool, where a name was.
//! Debian's `libnss-systemd`, which writes itself into `nsswitch.conf` when it
//! is installed: one way to find an account, on every image.
//!
//! And systemd's user database's multiplexer, `systemd-userdbd`: the one
//! socket, `/run/systemd/userdb/io.systemd.Multiplexer`, every atomos program
//! asks a user's or a group's record over, in JSON, as systemd's own tools do
//! -- the accounts of `/etc/passwd` and `/etc/group` and the ones systemd
//! makes up alike -- rather than reading the files themselves
//! (`atomos-user-database`). Debian's script enables its socket as the package
//! is installed, which the build takes back from every package; this module
//! enables it itself. The package also ships a fragment of `sshd`'s
//! configuration, linked into `/etc/ssh/sshd_config.d` as it is installed and
//! by systemd-tmpfiles at every boot, that would have `sshd` ask the database
//! for keys: the [`apt`] module's settings of `dpkg` leave all
//! three out, and `ssh:policy` holds the running `sshd` to asking no program
//! for keys beside the one file.
//!
//! A module of its own rather than a step of `account`'s: that one is called
//! by every module that makes an account, and each of them would then reach
//! the package module and be built as one that installs.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("nss");

/// systemd's module of the name service switch, and its user database's
/// multiplexer.
const PACKAGES: [&str; 2] = ["libnss-systemd", "systemd-userdbd"];

/// The multiplexer's socket, which starts it when it is first asked.
const UNIT: &str = "systemd-userdbd.socket";

/// The module.
#[derive(Debug)]
pub struct Nss;

impl Module for Nss {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemd::ID, apt::ID]
    }

    /// The multiplexer's socket, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Nss {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field (§11b): an account nothing can name is one nothing can
        // say who it is.
        Ok(vec![apt::installing(
            Step::new(
                ID,
                "Find every account by asking systemd (libnss-systemd, systemd-userdbd)",
                crate::limits::INSTALLS,
            ),
            PACKAGES,
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::of(PACKAGES)?)?;
        // Before `sockets.target`, as the unit's own `[Install]` has it: the
        // database answers from the moment the services that ask it start.
        systemd::presets::enable(
            build.image,
            ID,
            UNIT,
            "every program asks it who has an account, and the multiplexer starts on the first question",
        )
    }
}
