// SPDX-License-Identifier: Apache-2.0

//! `hostname` — what the machine calls itself, and what it answers to.
//!
//! Two files, and the second one is the one that is easy to forget.
//! `/etc/hostname` is the name; `/etc/hosts` is what makes the machine able to
//! *resolve* it. `hostname` reads the first and `hostname -f` resolves through
//! the second, and a machine with only the first is a machine whose own fully
//! qualified name does not exist as far as anything on it can tell — which
//! breaks a certificate request, a mail header and half of what a service logs
//! about itself.
//!
//! Both are written by **calling the system-file module** rather than by
//! writing a file, so the conventions that module carries apply here without
//! this module knowing what they are ([§5a]). `/etc/hostname` goes through the
//! entry point for a file that *is* a value: a comment inside the machine's
//! name is a comment inside the machine's name.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_config::schema::at;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::systemfile::{self, SystemFile};
use crate::{
    apt, dnsmasq, drivers, firewall, kernel, keyboard, locale, manuals, networkmanager, networks,
    packages, ssh, time,
};

/// The name the configuration and the build log use.
pub const ID: &str = "hostname";

/// Where the name lives.
const PATH: &str = "/etc/hostname";

/// Where the machine learns to resolve it.
const HOSTS: &str = "/etc/hosts";

/// The module.
#[derive(Debug)]
pub struct Hostname;

impl Module for Hostname {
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
        // needs one (Q-106): a name is among the things a configuration's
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
        let name = config.hostname_or_default();

        let mut step = Step::new(ID, format!("call the machine {name}"))
            .with("hostname", name)
            .declared(
                "system.hostname",
                config
                    .system
                    .as_ref()
                    .and_then(|system| system.hostname.as_ref())
                    .map(at),
            );
        // The domain is part of this step rather than a step of its own: what
        // `/etc/hosts` says is one line, and a machine with a domain and a
        // machine without one differ in that line rather than in a file.
        if let Some(domain) = &config.domain {
            step = step.with("domain", &domain.value);
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;

        let Some(name) = step.inputs.get("hostname") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no hostname in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        systemfile::install_value(
            rootfs,
            &SystemFile {
                path: PATH.to_owned(),
                contents: name.clone(),
                because: "system.hostname".to_owned(),
            },
        )?;

        // The loopback entries, and nothing else. A machine's own address on a
        // network it is on belongs to that network's configuration, and one
        // written here would be a second place that says where this machine is
        // (§11c). IPv6 has no line because IPv6 is off (§12).
        let itself = match step.inputs.get("domain") {
            Some(domain) => format!("{name}.{domain} {name}"),
            None => name.clone(),
        };
        let hosts = format!("127.0.0.1\tlocalhost\n127.0.1.1\t{itself}\n");

        systemfile::install(
            rootfs,
            &SystemFile {
                path: HOSTS.to_owned(),
                contents: hosts,
                because: "system.hostname and domain, which is what `hostname -f` resolves \
                          through"
                    .to_owned(),
            },
        )
    }
}
