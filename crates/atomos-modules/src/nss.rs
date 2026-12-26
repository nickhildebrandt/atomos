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
//! enables it itself. The package also lays a fragment for `sshd` that has
//! it ask the database for keys, as root -- its own file, a link to it in
//! `/etc/ssh/sshd_config.d`, and a line of `tmpfiles.d` that makes the link
//! again at every boot. This module takes all three out of the image: the
//! one file of keys `users` writes stays the one, with nothing to override
//! (no line can: OpenSSH runs `AuthorizedKeysCommand none` as a command,
//! [`atomos_config::expectations::SSH_NO_KEYS_COMMAND`]).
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

/// What `systemd-userdbd` lays for `sshd` (Debian 13's 257.13-1~deb13u1):
/// the link `sshd` reads, the package's directory of the fragment it points
/// at -- `AuthorizedKeysCommand /usr/bin/userdbctl ssh-authorized-keys %u`
/// and `AuthorizedKeysCommandUser root`, the directory's one file -- and the
/// line of `tmpfiles.d` that would make the link again.
const SSH_FRAGMENT: [&str; 3] = [
    "/etc/ssh/sshd_config.d/20-systemd-userdb.conf",
    "/usr/lib/systemd/sshd_config.d",
    "/usr/lib/tmpfiles.d/20-systemd-userdb.conf",
];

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
        // Keys from the one file alone: the database's fragment for `sshd`
        // goes, with the line that would lay it again. Where a package of
        // another version lays none, nothing is taken; `ssh:policy` holds
        // the running server to asking no program at all.
        for path in SSH_FRAGMENT {
            build.image.remove(path).map_err(not_taken_out(path))?;
        }
        // Before `sockets.target`, as the unit's own `[Install]` has it: the
        // database answers from the moment the services that ask it start.
        systemd::presets::enable(
            build.image,
            ID,
            UNIT,
            "who has an account is answered from the start of the services that ask it",
        )
    }
}

/// The error of taking `path` out of the image: a path the tree cannot
/// reach, below a file or a link.
fn not_taken_out(path: &str) -> impl FnOnce(atomos_modulekit::rootfs::Error) -> Error + '_ {
    move |source| Error::tree(ID, format!("taking {path} out"), source)
}
