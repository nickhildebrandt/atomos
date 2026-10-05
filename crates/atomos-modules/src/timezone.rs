// SPDX-License-Identifier: Apache-2.0

//! `timezone` — what time the machine thinks it is.
//!
//! One link, and deliberately only one. `/etc/localtime` points at a compiled
//! zone in `/usr/share/zoneinfo`, and that is what the C library reads, what
//! `timedatectl` reports and what every process on the system sees.
//!
//! **`/etc/timezone` is not written**, though Debian has one. It is a second
//! place holding the same fact in a different notation, and [§11c] asks for
//! one place per thing: two would be one to change and one to forget. What
//! reads it is `dpkg-reconfigure tzdata`, which an immutable system does not
//! run.
//!
//! The zone is checked against the image rather than trusted. A name the
//! schema accepts can still be one this image has no zone for — `Europe/Berlin`
//! spelled `Europe/Berln` is a valid-looking name and a dangling link, and a
//! dangling `/etc/localtime` is a machine that quietly runs on UTC.
//!
//! [§11c]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_config::schema::{System, at};
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::systemfile::{self, SystemLink};
use crate::{
    apt, dnsmasq, drivers, firewall, kernel, keyboard, locale, manuals, networkmanager, networks,
    packages, ssh, time,
};

/// The name the configuration and the build log use.
pub const ID: &str = "timezone";

/// What the C library reads.
const LOCALTIME: &str = "/etc/localtime";

/// Where the compiled zones are.
const ZONEINFO: &str = "/usr/share/zoneinfo";

/// The module.
#[derive(Debug)]
pub struct Timezone;

impl Module for Timezone {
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
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. And every
        // module that installs a package comes first, though nothing here
        // needs one (Q-106): a timezone is among the things a configuration's
        // author changes most, and every step after a changed one runs again
        // -- after this one, none of the expensive ones. A module that
        // installs and is not named here may be placed after it, which a test
        // of the order refuses.
        &[
            systemfile::ID,
            apt::ID,
            dnsmasq::ID,
            drivers::ID,
            firewall::ID,
            kernel::ID,
            keyboard::ID,
            locale::ID,
            manuals::ID,
            networkmanager::ID,
            networks::ID,
            packages::ID,
            ssh::ID,
            time::ID,
        ]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // Defaulted to UTC, which is what the derived expectation claims too:
        // the two have to agree, or the image is checked against something it
        // was never asked to be.
        let default = System::default();
        let zone = config
            .system
            .as_ref()
            .unwrap_or(&default)
            .timezone_or_default();

        Ok(vec![
            Step::new(ID, format!("keep time in {zone}"))
                .with("timezone", zone)
                .declared(
                    "system.timezone",
                    config
                        .system
                        .as_ref()
                        .and_then(|system| system.timezone.as_ref())
                        .map(at),
                ),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;

        let Some(zone) = step.inputs.get("timezone") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no timezone in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        let compiled = format!("{ZONEINFO}/{zone}");
        // A region is a directory of zones and not a zone: the link would be
        // made, and the machine would run on UTC as if there were none.
        if rootfs
            .entry(&compiled)
            .is_some_and(|entry| entry.content == atomos_modulekit::rootfs::Content::Directory)
        {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "{compiled} is a directory of zones, not a zone, so {LOCALTIME} would point \
                     at nothing a clock can read and the machine would quietly run on UTC. Name \
                     a zone inside it, such as Europe/Berlin"
                ),
            });
        }
        if !rootfs.exists(&compiled) {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "the image has no zone at {compiled}, so {LOCALTIME} would point at nothing \
                     and the machine would quietly run on UTC. The name is spelled the way the \
                     zone directory spells it -- Europe/Berlin, America/Sao_Paulo -- and a zone \
                     that is not there needs the package that carries it"
                ),
            });
        }

        // Absolute, which is what the base image's own link is and what every
        // tool that rewrites it writes.
        systemfile::link(
            rootfs,
            &SystemLink {
                path: LOCALTIME.to_owned(),
                target: compiled,
                because: "system.timezone".to_owned(),
            },
        )
    }
}
