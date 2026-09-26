// SPDX-License-Identifier: Apache-2.0

//! `networkmanager` — the one place that owns the network backend.
//!
//! A base module [§5a]: the package, the service and the settings that are
//! true of the machine rather than of any one network. Every module that wants
//! a network brought up goes through here, so that what "the backend" means is
//! decided once (D-31, master prompt section 11).
//!
//! What is **not** here yet is the profiles — one keyfile per network — and the
//! reason is worth reading before adding them: a keyfile's connection type and
//! a VLAN's parent both depend on which socket the operator plugged the cable
//! into, which is hardware and comes from outside the configuration (Q-034).
//! The whole design, the three candidates for who writes those keyfiles and the
//! oracle that will check them are in
//! [the network phase](../../../docs/planning/the-network-phase.md).
//!
//! ## Who writes `/etc/resolv.conf`
//!
//! Derived, never configured, and the two answers are right for two different
//! machines ([Q-053](../../../docs/QUESTIONS.md)):
//!
//! - A machine that **provides** a network runs the resolver, so it asks itself:
//!   `nameserver 127.0.0.1`, written by [`crate::networks`], and
//!   `NetworkManager` is told to keep its hands off the file.
//! - A machine that only **joins** networks has no resolver of its own and takes
//!   what DHCP or `PPPoE` offers, which is `NetworkManager`'s own job and its
//!   default.
//!
//! Both are facts about the configuration — a provider network is a provider
//! network — so neither is a field.
//!
//! ## The two decisions in this file
//!
//! **`NetworkManager` never invents a connection.** Out of the box it makes an
//! in-memory profile for any ethernet device nothing else claims and asks DHCP
//! for an address on it. On a machine whose entire premise is that addressing
//! is declared and checked, a socket nobody assigned getting an address from a
//! server nobody named is the exact opposite of the point — so
//! `no-auto-default=*`.
//!
//! **The keyfile plugin, and only it.** Debian's own configuration also lists
//! `ifupdown`, which reads `/etc/network/interfaces`. The master prompt is
//! explicit that there are no hand-written interface files, and a second place
//! interfaces could come from is a second place to look when one is wrong.
//!
//! ## Where the file goes, and why the number is high
//!
//! `/etc/NetworkManager/conf.d/90-atomos.conf`. `NetworkManager` reads
//! `/usr/lib/NetworkManager/conf.d` first, then its main file, then
//! `/etc/NetworkManager/conf.d` in alphabetical order with **later files
//! overriding earlier ones** — so a low number is a file the distribution's own
//! snippets outrank. 90 is late enough to win and leaves room for something
//! that has to be later still.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "networkmanager";

/// What owns the interfaces.
const PACKAGE: &str = "network-manager";

/// Its unit.
const UNIT: &str = "NetworkManager.service";

/// Where the settings that are about the machine go.
const CONFIGURATION: &str = "/etc/NetworkManager/conf.d/90-atomos.conf";

/// Where a network's own profile goes, for whatever comes to write them.
pub const PROFILES: &str = "/etc/NetworkManager/system-connections";

/// Who ends up writing `/etc/resolv.conf` on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// This machine runs the resolver, so it asks itself and `NetworkManager`
    /// leaves the file alone.
    ThisMachine,
    /// This machine has no resolver of its own, so `NetworkManager` writes what
    /// DHCP or `PPPoE` named.
    WhoeverAnswers,
}

impl Resolution {
    /// The two lines in `[main]` that decide who writes the resolver file.
    fn names(self) -> &'static str {
        match self {
            // `none` is not "no DNS": it is "NetworkManager does not write the
            // file". The resolver is this machine's own dnsmasq, and the file
            // that points at it belongs to the module that knows this machine
            // serves a network at all.
            Self::ThisMachine => {
                "# This machine runs the resolver, so it asks itself and this file is not\n                 # NetworkManager's to write (Q-053).\n                 dns=none\n                 rc-manager=unmanaged"
            }
            // And here NetworkManager owns it, which is what it is for: the
            // resolver a DHCP server named is something this machine learns at
            // runtime and cannot be told at build time.
            Self::WhoeverAnswers => {
                "# This machine joins networks and runs no resolver of its own, so the one\n                 # DHCP or PPPoE names is the one it asks (Q-053).\n                 dns=default"
            }
        }
    }
}

/// Install the backend and settle how it behaves.
///
/// The interface other modules call (§5a): a module that wants a network
/// brought up asks for this rather than installing a package of its own.
///
/// # Errors
///
/// [`Error::Tree`] naming the file, or whatever the package step said.
pub fn own_the_interfaces(build: &mut Build<'_>, resolution: Resolution) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )?;
    systemd::enable(build.image, UNIT, "multi-user.target")?;

    systemfile::install(
        build.image,
        &SystemFile {
            path: CONFIGURATION.to_owned(),
            contents: SETTINGS.replace("{names}", resolution.names()),
            because: "the network backend is NetworkManager for every network (D-31)".to_owned(),
        },
    )
}

/// What the machine settles about its own backend.
///
/// Written out as one constant rather than assembled, because there is nothing
/// in it that depends on the configuration: every line is a decision this
/// project makes for every machine, and a field for any of them would be a
/// field for undoing it (§11b).
const SETTINGS: &str = "\
# NetworkManager's own settings. What each network *is* -- its address, its
# VLAN, its SSID -- is one keyfile per network under system-connections, and
# none of it is here.

[main]
# The keyfile plugin and nothing else. There are no hand-written interface
# files on this machine (master prompt section 11), so ifupdown would be a
# second place an interface could come from.
plugins=keyfile
# Never invent a profile for a device nothing claims. Without this, a socket
# nobody assigned asks DHCP for an address, on a machine whose whole premise is
# that addressing is declared.
no-auto-default=*
{names}
[connectivity]
# No connectivity check. It is an HTTP request to somebody else's server on
# every boot and every carrier change, to answer a question this machine does
# not ask.
enabled=false
";

/// The module.
///
/// It contributes no steps of its own: like the other base modules, it is
/// called by the module that knows there are networks at all.
#[derive(Debug)]
pub struct NetworkManager;

impl Module for NetworkManager {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(Vec::new())
    }

    fn run(&self, step: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step arrived -- {:?} -- and this module contributes none. The backend is \
                 asked for through `networkmanager::own_the_interfaces`, by the module that \
                 knows which networks there are",
                step.summary
            ),
        })
    }
}
