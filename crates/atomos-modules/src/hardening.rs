// SPDX-License-Identifier: Apache-2.0

//! `hardening` — the promises every image keeps, whether or not anybody asked.
//!
//! There is no block in the configuration for this and there will not be one:
//! [§12] says hardening is the default and not switchable, so what this module
//! does is decided here and the configuration decides exactly one thing about
//! it — whether the machine forwards packets, which follows from whether it
//! runs a network of its own rather than from a field.
//!
//! Every setting here is already claimed by the derived expectations, which is
//! the order this project works in: the claim exists, and this is what makes
//! it true. A promise nothing produces is a sentence in a document.
//!
//! ## Two kinds of setting, for one reason
//!
//! Almost everything is written into `/etc/sysctl.d`, which systemd applies
//! early and once. **Locking module loading is not**, because the master
//! prompt says *after boot* and means it: `kernel.modules_disabled` cannot be
//! undone, and setting it while the machine is still finding its hardware is
//! setting it before the drivers for that hardware have loaded. So it is a
//! unit that runs when the system is up.
//!
//! That unit is the one place in this project that needs `root` and a writable
//! `/proc/sys`, which is the one thing the unit baseline exists to prevent. It
//! goes through the shared module's named exception ([`systemd::Exception`])
//! rather than around it, so the hole is in one place, has a name, and is
//! written into the unit for whoever finds it on a running machine.
//!
//! [§12]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::Role;
use atomos_modulekit::{Build, Error, Generated, Module, Rootfs, Step};

use crate::systemd::{self, Exception, Kind, Restart, Service};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "hardening";

/// Where the settings go. The number puts them after a distribution's own,
/// which is where a system's own answer belongs.
const SYSCTL: &str = "/etc/sysctl.d/90-atomos.conf";

/// What locks module loading, once the machine is up.
const SEAL: &str = "atomos-seal-kernel";

/// Where `sysctl` is on a Debian system.
const SYSCTL_BINARY: &str = "/usr/sbin/sysctl";

/// What every image gets, whatever it is for.
///
/// Each line is a promise the derived expectations already make, so the two
/// are two halves of one statement: change one and the `mechanism` stage finds
/// the other.
///
/// `rp_filter` is the strict mode. It breaks asymmetric routing, which is what
/// `WireGuard` alongside an ordinary network produces — so a `WireGuard`
/// interface
/// will need the loose mode, and that exception belongs with `WireGuard` rather
/// than as a weakening of this list.
const ALWAYS: &[(&str, &str)] = &[
    // Somebody flooding half-open connections does not get to fill the table.
    ("net.ipv4.tcp_syncookies", "1"),
    // A packet claiming to come from a direction it could not have come from
    // is dropped rather than answered.
    ("net.ipv4.conf.all.rp_filter", "1"),
    ("net.ipv4.conf.default.rp_filter", "1"),
    ("net.ipv4.conf.all.arp_filter", "1"),
    ("net.ipv4.conf.default.arp_filter", "1"),
    // Redirects are a way to be told where to send traffic by somebody who
    // does not get to decide that.
    ("net.ipv4.conf.all.accept_redirects", "0"),
    ("net.ipv4.conf.default.accept_redirects", "0"),
    ("net.ipv4.conf.all.send_redirects", "0"),
    ("net.ipv4.conf.default.send_redirects", "0"),
    // Source routing lets the sender pick the path, which is a way around
    // every rule that depends on where a packet arrived.
    ("net.ipv4.conf.all.accept_source_route", "0"),
    ("net.ipv4.conf.default.accept_source_route", "0"),
    // Impossible addresses are logged rather than ignored: they are the first
    // sign of something misconfigured or somebody probing.
    ("net.ipv4.conf.all.log_martians", "1"),
    // The three that cost nothing at all.
    ("kernel.randomize_va_space", "2"),
    ("kernel.kptr_restrict", "2"),
    ("kernel.dmesg_restrict", "1"),
    // IPv6 is not partially supported. It is off, and "off" is checkable.
    ("net.ipv6.conf.all.disable_ipv6", "1"),
    ("net.ipv6.conf.default.disable_ipv6", "1"),
];

/// The module.
#[derive(Debug)]
pub struct Hardening;

impl Module for Hardening {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The one thing the configuration decides, and it decides it without a
        // field: a machine that runs a network of its own is a router, and one
        // that only joins other people's networks is not. A consumer-only
        // machine that forwards is a router nobody asked for.
        let routes = config
            .networks
            .iter()
            .any(|network| network.role.value == Role::Provider);

        Ok(vec![
            Step::new(
                ID,
                if routes {
                    "harden the kernel, and route"
                } else {
                    "harden the kernel"
                },
            )
            .with("forwards", routes.to_string()),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let image = &mut *build.image;

        let Some(forwards) = step.inputs.get("forwards") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no forwarding answer in it, which the planner does not \
                          produce"
                    .to_owned(),
            });
        };

        let mut contents = String::with_capacity(ALWAYS.len() * 48);
        for (key, value) in ALWAYS {
            let _ = writeln!(contents, "{key} = {value}");
        }
        // Written either way, and never left out: "forwarding is off" is a
        // setting somebody can read, and an absent line is a default somebody
        // has to look up.
        let _ = writeln!(
            contents,
            "net.ipv4.ip_forward = {}",
            if forwards == "true" { "1" } else { "0" }
        );

        systemfile::install(
            image,
            &SystemFile {
                path: SYSCTL.to_owned(),
                contents,
                because: "§12, which is not a block in the configuration".to_owned(),
            },
        )?;

        seal_the_kernel(image)
    }
}

/// The unit that locks module loading once the machine is up.
fn seal_the_kernel(image: &mut Rootfs) -> Result<(), Error> {
    let service = Service {
        kind: Kind::Oneshot,
        restart: Restart::Never,
        // After the system is up, which is the whole point: a kernel sealed
        // while the machine is still finding its hardware is a machine missing
        // a driver, and nothing afterwards can load it.
        after: vec!["multi-user.target".to_owned()],
        ..Service::new(SEAL, "Lock module loading, now that the system is up").running(&[
            SYSCTL_BINARY,
            "-w",
            "kernel.modules_disabled=1",
        ])
    }
    .wanted_by("multi-user.target")
    .excepted(Exception::SealTheKernel);

    systemd::install(image, &service)
}
