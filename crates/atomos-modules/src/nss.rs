// SPDX-License-Identifier: Apache-2.0

//! `nss` -- the accounts systemd makes up, found by name, on every image
//! (Q-232).
//!
//! A service that names no account of its own runs as one systemd makes up
//! for it while it runs, `DynamicUser=`; without systemd's module of the
//! name service switch nothing on the machine can say its name. PostgreSQL
//! asks exactly that, to know who a service reaching it by peer is -- and
//! `ps`, the journal and every other tool show a number where a name was.
//! Debian's `libnss-systemd`, which writes itself into `nsswitch.conf` when it
//! is installed: one way to find an account, on every image.
//!
//! A module of its own rather than a step of `account`'s: that one is called
//! by every module that makes an account, and each of them would then reach
//! the package module and be built as one that installs.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: &str = "nss";

/// systemd's module of the name service switch.
const PACKAGE: &str = "libnss-systemd";

/// The module.
#[derive(Debug)]
pub struct Nss;

impl Module for Nss {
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
        &[apt::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field (§11b): an account nothing can name is one nothing can
        // say who it is.
        Ok(vec![apt::installing(
            Step::new(
                ID,
                "Find the accounts systemd makes up by name (libnss-systemd)",
                crate::limits::INSTALLS,
            ),
            [PACKAGE],
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )
    }
}
